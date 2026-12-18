"""Authenticated, single-process shared quick analysis API."""
import hashlib
import hmac
import json
import os
import re
import secrets
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .pipeline import analyze
from .static_analysis.supervisor import MAX_BYTES


class Server(ThreadingHTTPServer):
    def __init__(self, address, root, token):
        if not token or not token.isascii():
            raise ValueError("Invalid API token")
        self.token = ("Bearer " + token).encode()
        self.root = root
        root.mkdir(parents=True, exist_ok=True)
        self.lock = threading.Lock()
        self.slots = threading.BoundedSemaphore(4)
        super().__init__(address, Handler)

    def get_request(self):
        sock, addr = super().get_request()
        sock.settimeout(60)
        return sock, addr


class Handler(BaseHTTPRequestHandler):
    def log_request(self, code="-", size="-"):
        self.log_message("%s %s", self.command, code)

    def reply(self, status, data=b'{}', cache=None):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        if cache:
            self.send_header("X-Cache", cache)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/health" and self.command == "GET":
            return self.reply(200, b'{"ok":true}')
        auth = self.headers.get("Authorization", "").encode("latin1")
        if not hmac.compare_digest(auth, self.server.token):
            return self.reply(401)
        match = re.fullmatch(r"/v1/reports/([0-9a-f]{64})", self.path)
        if not match:
            return self.reply(404)
        digest = match[1]
        target = self.server.root / (digest + ".json")
        if self.command == "GET":
            if target.is_file():
                return self.reply(200, target.read_bytes(), "HIT")
            return self.reply(404)
        if self.headers.get_content_type() != "application/octet-stream":
            return self.reply(415)
        lengths = self.headers.get_all("Content-Length", [])
        if ("Transfer-Encoding" in self.headers or len(lengths) != 1
                or not re.fullmatch("[0-9]{1,10}", lengths[0])):
            return self.reply(400)
        size = int(lengths[0])
        if size > MAX_BYTES:
            return self.reply(413)
        if not self.server.slots.acquire(False):
            return self.reply(503)
        try:
            data, cache = self.upload(size, digest, target)
        except ValueError:
            return self.reply(400)
        except Exception as exc:
            self.log_error("analysis failed %s", type(exc).__name__)
            return self.reply(500)
        finally:
            self.server.slots.release()
        self.reply(200, data, cache)

    do_POST = do_GET

    def upload(self, size, digest, target):
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "sample.bin"
            body = self.rfile.read(size)
            if len(body) != size or hashlib.sha256(body).hexdigest() != digest:
                raise ValueError("Hash mismatch")
            sample.write_bytes(body)
            with self.server.lock:
                if target.is_file() and self.headers.get("X-Force-Reanalysis") != "1":
                    return target.read_bytes(), "HIT"
                report, _ = analyze(sample, Path(tmp) / "out")
                data = json.dumps(report, ensure_ascii=False).encode()
                if (report["sha256"] != digest or report.get("static_error")
                        or report["stages"]["static"] == "failed"):
                    return data, "BYPASS"
                with tempfile.TemporaryDirectory(dir=self.server.root) as staging:
                    pending = Path(staging) / "report.json"
                    pending.write_bytes(data)
                    pending.replace(target)
                return data, "MISS"


def main():
    root = Path(os.getenv("DECOMPAI_DATA", "out/server"))
    root.mkdir(parents=True, exist_ok=True)
    key = root / "token"
    if not key.exists():
        with key.open("x", encoding="ascii") as stream:
            stream.write(secrets.token_hex(32) + "\n")
        key.chmod(0o600)
    version = os.getenv("DECOMPAI_CACHE_VERSION", "1")
    if not re.fullmatch("[A-Za-z0-9_-]+", version):
        raise ValueError("Invalid cache version")
    with Server((os.getenv("DECOMPAI_BIND", "127.0.0.1"), 8787),
                root / version, key.read_text().strip()) as server:
        server.serve_forever()


if __name__ == "__main__":
    main()
