"""Single-process FastAPI service for shared quick analysis."""
import asyncio
import hashlib
import json
import os
import re
import shutil
import sqlite3
import tempfile
import threading
import time
from contextlib import closing
from pathlib import Path
from typing import Annotated, Literal, Optional

import uvicorn
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi import Path as PathParam
from fastapi.concurrency import run_in_threadpool
from pydantic import ValidationError

from . import deep_share, heuristics, report_history
from .api_keys import KeyRegistry, NO_STORE, PAGE_HEADERS, WEB, register_routes
from .pipeline import analyze
from .static_analysis.supervisor import MAX_BYTES

SHA256 = r"^[0-9a-f]{64}$"
Digest = Annotated[str, PathParam(pattern=SHA256)]
BINARY = "application/octet-stream"


class Reports:
    def __init__(self, root):
        root.mkdir(parents=True, exist_ok=True)
        self.path = root / "reports.sqlite3"
        self.ruleset = heuristics.VERSION + "-" + os.getenv("DECOMPAI_RULESET", "1")
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("CREATE TABLE IF NOT EXISTS reports "
                       "(sha256 TEXT PRIMARY KEY, payload BLOB NOT NULL)")
            report_history.initialize(db)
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
            row = db.execute("""SELECT r.payload, d.info, d.payload FROM reports r
                                LEFT JOIN deep_reports d ON r.sha256=d.sha WHERE r.sha256=?""",
                             (digest,)).fetchone()
        return report_history.with_deep(*row) if row else None

    def scan(self, digest, sample, force, author):
        if not force:
            cached = self.get(digest)
            if cached is not None:
                return result(cached, "HIT")
        report, _ = analyze(sample, sample.parent / "out")
        data = json.dumps(report, ensure_ascii=False).encode()
        if (report["sha256"] != digest or report.get("static_error")
                or report.get("database", {}).get("status") == "failed"
                or any(report["stages"].get(stage) == "failed"
                       for stage in ("static", "external_yara", "certificate_lookup"))):
            return result(data, "BYPASS")
        with closing(sqlite3.connect(self.path)) as db, db:
            if not report_history.save(db, digest, report, data, author, self.ruleset):
                return result(data, "BYPASS")
            deep = db.execute("SELECT info,payload FROM deep_reports WHERE sha=?", (digest,)).fetchone()
        return result(report_history.with_deep(data, *deep) if deep else data, "MISS")


def result(data, status):
    return Response(data, media_type="application/json",
                    headers={"X-Cache": status, "Cache-Control": "no-store"})


def upload_size(request, limit):
    lengths = request.headers.getlist("content-length")
    if ("transfer-encoding" in request.headers or len(lengths) != 1
            or not re.fullmatch("[0-9]{1,10}", lengths[0])):
        raise HTTPException(400, "Invalid Content-Length")
    size = int(lengths[0])
    if size > limit:
        raise HTTPException(413, "File too large")
    return size


async def receive(request, sample, size, digest):
    check = hashlib.sha256()
    with sample.open("xb") as stream:
        async for part in request.stream():
            size -= len(part)
            if size < 0:
                raise HTTPException(400, "Length mismatch")
            check.update(part)
            stream.write(part)
    if size or check.hexdigest() != digest:
        raise HTTPException(400, "Hash or length mismatch")


def create_app(root, token=None, *, keys_dir=None):
    keys = KeyRegistry(keys_dir or root, token)
    reports = Reports(root)
    analysis = asyncio.Lock()
    slots = asyncio.Semaphore(4)
    app = FastAPI(title="DecompAI", version="1.0", swagger_ui_parameters={"validatorUrl": None})

    def stats():
        config = os.getenv("DECOMPAI_DB_CONFIG", str(Path.home() / ".config/decompai/database.json"))
        try:
            configured = bool(config) and Path(config).is_file()
        except OSError:
            configured = False
        try:
            usage = shutil.disk_usage(reports.path.parent)
            disk = dict(total=usage.total, free=usage.free, used=usage.used)
        except OSError:
            disk = None
        return dict(**report_history.totals(reports.path), ruleset=reports.ruleset,
                    db_configured=configured, disk=disk)

    register_routes(app, keys, stats)

    snapshot_lock = threading.Lock()
    snapshot = None
    expires = 0

    @app.get("/stats", include_in_schema=False)
    def public_stats():
        nonlocal snapshot, expires
        with snapshot_lock:
            if snapshot is None or time.monotonic() >= expires:
                counts = report_history.totals(reports.path)
                page = (WEB / "stats.html").read_text(encoding="utf-8")
                for field in ("files", "deep", "archived", "additions"):
                    page = page.replace("{{" + field + "}}", f"{counts[field]:,}".replace(",", " "))
                snapshot = page.replace("{{utc}}", time.strftime("%Y-%m-%d · %H:%M UTC", time.gmtime()))
                expires = time.monotonic() + 60
            return Response(snapshot, media_type="text/html", headers=PAGE_HEADERS)

    @app.get("/v1/keys/reports", dependencies=[Depends(keys.admin)], include_in_schema=False)
    def list_reports(response: Response, prefix: str = Query("", pattern=r"^([a-fA-F0-9]{4,64})?$"),
                     before: Optional[int] = Query(None, ge=1, le=2**63 - 1)):
        response.headers.update(NO_STORE)
        return report_history.catalog(reports.path, prefix.lower(), before)

    @app.get("/health")
    async def health():
        return {"ok": True}

    @app.get("/v1/reports/{sha256}/history")
    def history(sha256: Digest, response: Response, user=Depends(keys.user)):
        response.headers.update(NO_STORE)
        return dict(**report_history.history(reports.path, sha256, reports.ruleset),
                    permissions=user["permissions"], role=user["role"], key_id=user["id"])

    @app.get("/v1/reports/{sha256}/versions/{run_id}", dependencies=[Depends(keys.user)])
    def version(sha256: Digest, run_id: Annotated[str, PathParam(pattern=r"^[a-f0-9]{32}$")]):
        return Response(report_history.version(reports.path, sha256, run_id),
                        media_type="application/json", headers=NO_STORE)

    # Validate manually after enforcing the body limit and write permission.
    schema = report_history.Supplement.model_json_schema()
    schema["properties"]["stages"]["items"] = schema.pop("$defs")["StageSummary"]

    @app.post("/v1/reports/{sha256}/supplements",
              openapi_extra={"requestBody": {"required": True, "content": {
                  "application/json": {"schema": schema}}}})
    async def publish(sha256: Digest, request: Request, response: Response, user=Depends(keys.user)):
        await run_in_threadpool(keys.allow, user, "publish")
        if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
            raise HTTPException(415, "Expected JSON")
        if upload_size(request, 16384) == 0:
            raise HTTPException(400)
        try:
            raw = await asyncio.wait_for(request.body(), 10)
            payload = report_history.Supplement.model_validate_json(raw)
        except ValidationError:
            raise HTTPException(422, "Invalid summary")
        except asyncio.TimeoutError:
            raise HTTPException(408)
        await run_in_threadpool(keys.allow, user, "publish", consume=False)
        value = await run_in_threadpool(report_history.publish, reports.path, sha256, user["id"], payload)
        keys.record(user["id"], "publish")
        response.headers.update(NO_STORE)
        return value

    @app.post("/v1/reports/{sha256}/deep")
    async def publish_deep(sha256: Digest, request: Request, response: Response, user=Depends(keys.user)):
        """Attach a trusted Ghidra/Speakeasy report to an existing SHA-256, up to 12 MiB."""
        await run_in_threadpool(keys.allow, user, "publish")
        if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
            raise HTTPException(415, "Expected JSON")
        size = upload_size(request, deep_share.MAX_BYTES)
        if analysis.locked():
            raise HTTPException(503, "Server busy", headers={"Retry-After": "5"})
        async with analysis:
            try:
                raw = await asyncio.wait_for(request.body(), 30)
            except asyncio.TimeoutError:
                raise HTTPException(408)
            if not size or len(raw) != size:
                raise HTTPException(400, "Length mismatch")
            await run_in_threadpool(keys.allow, user, "publish", consume=False)
            value = await run_in_threadpool(report_history.publish_deep, reports.path, sha256, user["id"], raw)
            keys.record(user["id"], "deep")
            response.headers.update(NO_STORE)
            return value

    @app.get("/v1/reports/{sha256}")
    def lookup(sha256: Digest, user=Depends(keys.user)):
        """Return the shared report without uploading a sample."""
        data = reports.get(sha256)
        if data is None:
            raise HTTPException(404, "Report not found")
        keys.record(user["id"], "HIT")
        return result(data, "HIT")

    @app.post("/v1/reports/{sha256}",
              openapi_extra={"requestBody": {"required": True, "content": {
                  BINARY: {"schema": {"type": "string", "format": "binary"}}}}})
    async def upload(request: Request, sha256: Digest,
                     x_force_reanalysis: Literal["0", "1"] = Header("0"), user=Depends(keys.user)):
        """Analyze a file up to 32 MiB. Set X-Force-Reanalysis to 1 to refresh."""
        if request.headers.get("content-type", "").split(";")[0].strip().lower() != BINARY:
            raise HTTPException(415, "Expected application/octet-stream")
        force = x_force_reanalysis == "1"
        action = "refresh" if force else "upload"
        await run_in_threadpool(keys.allow, user, action)
        size = upload_size(request, MAX_BYTES)
        if slots.locked():
            raise HTTPException(503, "Server busy", headers={"Retry-After": "5"})
        async with slots:
            with tempfile.TemporaryDirectory() as tmp:
                sample = Path(tmp) / "sample.bin"
                try:
                    await asyncio.wait_for(receive(request, sample, size, sha256), timeout=60)
                except asyncio.TimeoutError:
                    raise HTTPException(408, "Upload timed out")
                async with analysis:
                    await run_in_threadpool(keys.allow, user, action, consume=False)
                    reply = await run_in_threadpool(reports.scan, sha256, sample, force, user["id"])
                    keys.record(user["id"], reply.headers["X-Cache"])
                    return reply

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
