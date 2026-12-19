"""Personal API keys shared across report cache versions."""
import hashlib
import hmac
import os
import secrets
import sqlite3
from contextlib import closing
from pathlib import Path

from fastapi import Depends, HTTPException, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

WEB = Path(__file__).with_name("web")
BEARER = HTTPBearer(auto_error=False)
NO_STORE = {"Cache-Control": "no-store"}
PAGE_HEADERS = {
    **NO_STORE,
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
}


def fingerprint(token):
    return hashlib.sha256(token.encode()).digest()


class NewKey(BaseModel):
    name: str = Field(min_length=1, max_length=64)


class KeyRegistry:
    def __init__(self, directory, legacy=None):
        directory.mkdir(parents=True, exist_ok=True)
        admin = directory / "admin-token"
        if not admin.exists():
            with os.fdopen(os.open(admin, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as stream:
                stream.write("admin_" + secrets.token_urlsafe(32) + "\n")
        secret = admin.read_text(encoding="ascii").strip()
        if not secret:
            raise ValueError("Empty admin-token")
        self.admin_hash = fingerprint(secret)
        self.path = directory / "keys.sqlite3"
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS api_keys (
                id INTEGER PRIMARY KEY, name TEXT NOT NULL, digest BLOB UNIQUE NOT NULL,
                created TEXT DEFAULT CURRENT_TIMESTAMP, revoked TEXT)""")
            # A revoked legacy row remains in place so a restart never reactivates it.
            if legacy:
                db.execute("INSERT OR IGNORE INTO api_keys(name, digest) VALUES (?, ?)",
                           ("Прежний общий ключ", fingerprint(legacy)))

    def user(self, auth: HTTPAuthorizationCredentials = Depends(BEARER)):
        if auth:
            with closing(sqlite3.connect(self.path)) as db:
                row = db.execute("SELECT id, name FROM api_keys WHERE digest=? AND revoked IS NULL",
                                 (fingerprint(auth.credentials),)).fetchone()
                if row:
                    return {"id": row[0], "name": row[1]}
        raise HTTPException(401, "Invalid token", headers={"WWW-Authenticate": "Bearer"})

    def admin(self, auth: HTTPAuthorizationCredentials = Depends(BEARER)):
        if not auth or not hmac.compare_digest(self.admin_hash, fingerprint(auth.credentials)):
            raise HTTPException(401, "Admin key required", headers={"WWW-Authenticate": "Bearer"})


def register_routes(app, keys):
    @app.get("/", include_in_schema=False)
    @app.get("/admin", include_in_schema=False)
    def panel():
        return Response((WEB / "admin.html").read_bytes(), media_type="text/html", headers=PAGE_HEADERS)

    @app.get("/admin.js", include_in_schema=False)
    def script():
        return Response((WEB / "admin.js").read_bytes(), media_type="text/javascript", headers=PAGE_HEADERS)

    @app.get("/admin.css", include_in_schema=False)
    def stylesheet():
        return Response((WEB / "admin.css").read_bytes(), media_type="text/css", headers=PAGE_HEADERS)

    @app.get("/v1/me")
    def identify(response: Response, user=Depends(keys.user)):
        response.headers.update(NO_STORE)
        return user

    @app.get("/v1/keys", dependencies=[Depends(keys.admin)])
    def list_keys(response: Response):
        response.headers.update(NO_STORE)
        with closing(sqlite3.connect(keys.path)) as db:
            db.row_factory = sqlite3.Row
            return [dict(row) for row in db.execute(
                "SELECT id, name, created, revoked FROM api_keys ORDER BY id DESC")]

    @app.post("/v1/keys", dependencies=[Depends(keys.admin)], status_code=201)
    def issue(data: NewKey, response: Response):
        name = data.name.strip()
        if not name or not name.isprintable():
            raise HTTPException(422, "Invalid name")
        token = "dai_" + secrets.token_urlsafe(32)
        with closing(sqlite3.connect(keys.path)) as db, db:
            key_id = db.execute("INSERT INTO api_keys(name, digest) VALUES (?, ?)",
                                (name, fingerprint(token))).lastrowid
        response.headers.update(NO_STORE)
        return {"id": key_id, "name": name, "token": token}

    @app.delete("/v1/keys/{key_id}", dependencies=[Depends(keys.admin)])
    def revoke(key_id: int):
        with closing(sqlite3.connect(keys.path)) as db, db:
            changed = db.execute("UPDATE api_keys SET revoked=CURRENT_TIMESTAMP "
                                 "WHERE id=? AND revoked IS NULL", (key_id,)).rowcount
            if not changed:
                raise HTTPException(404, "Active key not found")
        return Response(status_code=204, headers=NO_STORE)
