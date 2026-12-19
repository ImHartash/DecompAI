"""Single-process FastAPI service for shared quick analysis."""
import asyncio
import hashlib
import json
import os
import re
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path
from typing import Annotated, Literal

import uvicorn
from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi import Path as PathParam
from fastapi.concurrency import run_in_threadpool

from .api_keys import KeyRegistry, register_routes
from .pipeline import analyze
from .static_analysis.supervisor import MAX_BYTES

SHA256 = r"^[0-9a-f]{64}$"
Digest = Annotated[str, PathParam(pattern=SHA256)]
BINARY = "application/octet-stream"


class Reports:
    def __init__(self, root):
        root.mkdir(parents=True, exist_ok=True)
        self.path = root / "reports.sqlite3"
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("CREATE TABLE IF NOT EXISTS reports "
                       "(sha256 TEXT PRIMARY KEY, payload BLOB NOT NULL)")
            if db.execute("PRAGMA user_version").fetchone()[0] == 0:
                for file in root.glob("*.json"):
                    if re.fullmatch(SHA256, file.stem):
                        data = file.read_bytes()
                        if json.loads(data)["sha256"] != file.stem:
                            raise ValueError(f"Hash mismatch in {file.name}")
                        db.execute("INSERT OR IGNORE INTO reports VALUES (?, ?)", (file.stem, data))
                db.execute("PRAGMA user_version=1")

    def get(self, digest):
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute("SELECT payload FROM reports WHERE sha256=?", (digest,)).fetchone()
            return row[0] if row else None

    def scan(self, digest, body, force):
        if not force:
            cached = self.get(digest)
            if cached is not None:
                return result(cached, "HIT")
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "sample.bin"
            sample.write_bytes(body)
            report, _ = analyze(sample, Path(tmp) / "out")
        data = json.dumps(report, ensure_ascii=False).encode()
        if (report["sha256"] != digest or report.get("static_error")
                or report.get("database", {}).get("status") == "failed"
                or any(report["stages"].get(stage) == "failed"
                       for stage in ("static", "external_yara", "certificate_lookup"))):
            return result(data, "BYPASS")
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("INSERT OR REPLACE INTO reports VALUES (?, ?)", (digest, data))
        return result(data, "MISS")


def result(data, status):
    return Response(data, media_type="application/json",
                    headers={"X-Cache": status, "Cache-Control": "no-store"})


def create_app(root, token=None, *, keys_dir=None):
    keys = KeyRegistry(keys_dir or root, token)
    reports = Reports(root)
    analysis = asyncio.Lock()
    slots = asyncio.Semaphore(4)
    app = FastAPI(title="DecompAI", version="1.0", swagger_ui_parameters={"validatorUrl": None})

    register_routes(app, keys)

    @app.get("/health")
    async def health():
        return {"ok": True}

    @app.get("/v1/reports/{sha256}", dependencies=[Depends(keys.user)])
    def lookup(sha256: Digest):
        """Return the shared report without uploading a sample."""
        data = reports.get(sha256)
        if data is None:
            raise HTTPException(404, "Report not found")
        return result(data, "HIT")

    @app.post("/v1/reports/{sha256}", dependencies=[Depends(keys.user)],
              openapi_extra={"requestBody": {"required": True, "content": {
                  BINARY: {"schema": {"type": "string", "format": "binary"}}}}})
    async def upload(request: Request, sha256: Digest,
                     x_force_reanalysis: Literal["0", "1"] = Header("0")):
        """Analyze a file up to 32 MiB. Set X-Force-Reanalysis to 1 to refresh."""
        if request.headers.get("content-type", "").split(";")[0].strip().lower() != BINARY:
            raise HTTPException(415, "Expected application/octet-stream")
        lengths = request.headers.getlist("content-length")
        if ("transfer-encoding" in request.headers or len(lengths) != 1
                or not re.fullmatch("[0-9]{1,10}", lengths[0])):
            raise HTTPException(400, "Invalid Content-Length")
        size = int(lengths[0])
        if size > MAX_BYTES:
            raise HTTPException(413, "File too large")
        if slots.locked():
            raise HTTPException(503, "Server busy", headers={"Retry-After": "5"})
        async with slots:
            try:
                body = await asyncio.wait_for(request.body(), timeout=60)
            except asyncio.TimeoutError:
                raise HTTPException(408, "Upload timed out")
            if len(body) != size or hashlib.sha256(body).hexdigest() != sha256:
                raise HTTPException(400, "Hash or length mismatch")
            async with analysis:
                return await run_in_threadpool(reports.scan, sha256, body, x_force_reanalysis == "1")

    return app


def main():
    root = Path(os.getenv("DECOMPAI_DATA", "out/server"))
    root.mkdir(parents=True, exist_ok=True)
    key = root / "token"
    version = os.getenv("DECOMPAI_CACHE_VERSION", "1")
    if not re.fullmatch("[A-Za-z0-9_-]+", version):
        raise ValueError("Invalid cache version")
    legacy = key.read_text(encoding="ascii").strip() if key.exists() else None
    app = create_app(root / version, legacy, keys_dir=root)
    uvicorn.run(app, host=os.getenv("DECOMPAI_BIND", "127.0.0.1"), port=8787,
                access_log=False, proxy_headers=False)


if __name__ == "__main__":
    main()
