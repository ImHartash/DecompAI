"""Personal API keys shared across report cache versions."""
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import threading
import time
from collections import Counter, deque
from contextlib import closing
from pathlib import Path
from typing import Literal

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


PERMISSIONS = {
    "viewer": ["read"],
    "analyst": ["read", "upload"],
    "trusted": ["read", "upload", "refresh", "publish"],
    "legacy": ["read", "upload", "refresh"],
}
Role = Literal["viewer", "analyst", "trusted"]


class ChangeRole(BaseModel):
    role: Role


class NewKey(BaseModel):
    role: Role = "viewer"
    name: str = Field(min_length=1, max_length=64)


class KeyRegistry:
    def __init__(self, directory, legacy=None):
        self.lock = threading.Lock()
        self.windows = {}
        self.last_seen = {}
        self.counts = Counter()
        self.events = deque(maxlen=50)
        directory.mkdir(parents=True, exist_ok=True)
        admin = directory / "admin-token"
        if not admin.exists():
            with os.fdopen(os.open(admin, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as stream:
                stream.write("admin_" + secrets.token_urlsafe(32) + "\n")
        secret = admin.read_text(encoding="ascii").strip()
        if not secret:
            raise ValueError("Empty admin-token")
        self.admin_hash = fingerprint(secret)
        route = directory / "admin-path"
        if not route.exists():
            with os.fdopen(os.open(route, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as stream:
                stream.write("/" + secrets.token_hex(24) + "/\n")
        self.entry = route.read_text(encoding="ascii").strip()
        if not re.fullmatch(r"/[0-9a-f]{48}/", self.entry):
            raise ValueError("Invalid admin-path")
        self.path = directory / "keys.sqlite3"
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS api_keys (
                id INTEGER PRIMARY KEY, name TEXT NOT NULL, digest BLOB UNIQUE NOT NULL,
                created TEXT DEFAULT CURRENT_TIMESTAMP, revoked TEXT)""")
            if "role" not in {row[1] for row in db.execute("PRAGMA table_info(api_keys)")}:
                db.execute("ALTER TABLE api_keys ADD COLUMN role TEXT NOT NULL DEFAULT 'legacy'")
            # A revoked legacy row remains in place so a restart never reactivates it.
            if legacy:
                db.execute("INSERT OR IGNORE INTO api_keys(name, digest) VALUES (?, ?)",
                           ("Прежний общий ключ", fingerprint(legacy)))

    def user(self, auth: HTTPAuthorizationCredentials = Depends(BEARER)):
        if auth:
            with closing(sqlite3.connect(self.path)) as db:
                row = db.execute("SELECT id, name, role FROM api_keys WHERE digest=? AND revoked IS NULL",
                                 (fingerprint(auth.credentials),)).fetchone()
                if row:
                    with self.lock:
                        self.last_seen[row[0]] = int(time.time())
                    return {"id": row[0], "name": row[1], "role": row[2],
                            "permissions": PERMISSIONS[row[2]]}
        raise HTTPException(401, "Invalid token", headers={"WWW-Authenticate": "Bearer"})

    def allow(self, user, action, *, consume=True):
        # Recheck after waiting for the analysis slot. Roles can change at any time.
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute("SELECT role FROM api_keys WHERE id=? AND revoked IS NULL",
                             (user["id"],)).fetchone()
        if not row or action not in PERMISSIONS[row[0]]:
            raise HTTPException(403, "Permission denied")
        if not consume:
            return
        with self.lock:
            now = time.monotonic()
            window = self.windows.setdefault(user["id"], deque())
            while window and window[0] <= now - 60:
                window.popleft()
            if len(window) >= 10:
                raise HTTPException(429, "Write limit", headers={"Retry-After": str(int(window[0] + 61 - now))})
            window.append(now)

    def record(self, actor, action):
        with self.lock:
            self.counts[action] += 1
            if action != "HIT":
                self.events.appendleft(dict(at=int(time.time()), key=actor, action=action))

    def admin(self, auth: HTTPAuthorizationCredentials = Depends(BEARER)):
        if not auth or not hmac.compare_digest(self.admin_hash, fingerprint(auth.credentials)):
            raise HTTPException(401, "Unauthorized", headers={"WWW-Authenticate": "Bearer"})


def register_routes(app, keys, stats):
    private_headers = {**PAGE_HEADERS, "X-Robots-Tag": "noindex, nofollow, noarchive"}

    @app.get("/", include_in_schema=False)
    def about():
        return Response((WEB / "about.html").read_bytes(), media_type="text/html", headers=PAGE_HEADERS)

    @app.get("/about.css", include_in_schema=False)
    def about_style():
        return Response((WEB / "about.css").read_bytes(), media_type="text/css", headers=PAGE_HEADERS)

    @app.get(keys.entry, include_in_schema=False)
    def login():
        return Response((WEB / "login.html").read_bytes(), media_type="text/html", headers=private_headers)

    @app.get(keys.entry + "view", dependencies=[Depends(keys.admin)], include_in_schema=False)
    def panel():
        return Response((WEB / "admin.html").read_bytes(), media_type="text/html", headers=private_headers)

    @app.get(keys.entry + "app.js", include_in_schema=False)
    def script():
        return Response((WEB / "admin.js").read_bytes(), media_type="text/javascript", headers=private_headers)

    @app.get(keys.entry + "style.css", include_in_schema=False)
    def stylesheet():
        return Response((WEB / "admin.css").read_bytes(), media_type="text/css", headers=private_headers)

    @app.get("/v1/me")
    def identify(response: Response, user=Depends(keys.user)):
        response.headers.update(NO_STORE)
        return user

    @app.get("/v1/keys", dependencies=[Depends(keys.admin)], include_in_schema=False)
    def list_keys(response: Response):
        response.headers.update(NO_STORE)
        with closing(sqlite3.connect(keys.path)) as db:
            db.row_factory = sqlite3.Row
            return [dict(row) for row in db.execute(
                "SELECT id, name, created, revoked, role FROM api_keys ORDER BY id DESC")]

    @app.get("/v1/keys/stats", dependencies=[Depends(keys.admin)], include_in_schema=False)
    def statistics(response: Response):
        response.headers.update(NO_STORE)
        totals = stats()
        with keys.lock:
            return dict(**totals, counts=dict(keys.counts), last_seen=dict(keys.last_seen),
                        events=list(keys.events))

    @app.patch("/v1/keys/{key_id}", dependencies=[Depends(keys.admin)], include_in_schema=False)
    def change_role(key_id: int, change: ChangeRole):
        with closing(sqlite3.connect(keys.path)) as db, db:
            if not db.execute("UPDATE api_keys SET role=? WHERE id=? AND revoked IS NULL",
                              (change.role, key_id)).rowcount:
                raise HTTPException(404, "Active key not found")
        keys.record(key_id, "role:" + change.role)
        return Response(status_code=204, headers=NO_STORE)

    @app.post("/v1/keys", dependencies=[Depends(keys.admin)], status_code=201, include_in_schema=False)
    def issue(data: NewKey, response: Response):
        name = data.name.strip()
        if not name or not name.isprintable():
            raise HTTPException(422, "Invalid name")
        token = "dai_" + secrets.token_urlsafe(32)
        with closing(sqlite3.connect(keys.path)) as db, db:
            key_id = db.execute("INSERT INTO api_keys(name, digest, role) VALUES (?, ?, ?)",
                                (name, fingerprint(token), data.role)).lastrowid
        keys.record(key_id, "issue:" + data.role)
        response.headers.update(NO_STORE)
        return {"id": key_id, "name": name, "token": token, "role": data.role}

    @app.delete("/v1/keys/{key_id}", dependencies=[Depends(keys.admin)], include_in_schema=False)
    def revoke(key_id: int):
        with closing(sqlite3.connect(keys.path)) as db, db:
            changed = db.execute("UPDATE api_keys SET revoked=CURRENT_TIMESTAMP "
                                 "WHERE id=? AND revoked IS NULL", (key_id,)).rowcount
            if not changed:
                raise HTTPException(404, "Active key not found")
        keys.record(key_id, "revoke")
        return Response(status_code=204, headers=NO_STORE)
