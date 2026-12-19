import hashlib
import importlib.util
import os
import socket
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from decompai import connection, remote

HAS_SERVER = all(importlib.util.find_spec(name) for name in ("fastapi", "uvicorn"))
if HAS_SERVER:
    import uvicorn
    from decompai.server import Reports, create_app


@unittest.skipUnless(HAS_SERVER, "Install .[server] to run API integration tests")
class SharedTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        settings = patch("decompai.connection.profile_path", return_value=self.root / "private" / "connection")
        settings.start()
        self.addCleanup(settings.stop)
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        self.addCleanup(sock.close)
        app = create_app(self.root / "cache", "secret")
        server = uvicorn.Server(uvicorn.Config(app, log_level="error", ws="none"))
        thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(setattr, server, "should_exit", True)
        deadline = time.monotonic() + 5
        while not server.started:
            if not thread.is_alive() or time.monotonic() > deadline:
                self.fail("Uvicorn did not start")
            time.sleep(0.01)
        env = patch.dict(os.environ, DECOMPAI_DB_CONFIG="", DECOMPAI_API_URL="http://127.0.0.1:%d" % port,
                         DECOMPAI_API_TOKEN="secret")
        env.start()
        self.addCleanup(env.stop)
        self.sample = Path("examples/empty.exe")
        self.digest = hashlib.sha256(self.sample.read_bytes()).hexdigest()

    def test_hash_first(self):
        first, _ = remote.scan(self.sample, self.root, "one.exe")
        with patch("decompai.remote.request", wraps=remote.request) as calls:
            second, folder = remote.scan(self.sample, self.root, "two.exe")
            calls.assert_called_once_with("GET", self.digest, profile=connection.load())
        self.assertEqual(first["server_cache"], "MISS")
        self.assertEqual(second["server_cache"], "HIT")
        self.assertEqual(first["server_run_id"], second["server_run_id"])
        self.assertEqual(second["filename"], "two.exe")
        self.assertTrue((folder / "report.json").is_file())
        fresh, _ = remote.scan(self.sample, self.root, "two.exe", True)
        self.assertNotEqual(first["server_run_id"], fresh["server_run_id"])

    def test_rejections(self):
        with self.assertRaisesRegex(ValueError, "400"):
            remote.request("POST", self.digest, b"wrong")
        self.assertIsNone(remote.request("GET", self.digest))
        os.environ["DECOMPAI_API_TOKEN"] = "wrong"
        with self.assertRaisesRegex(ValueError, "401"):
            remote.request("GET", self.digest)
        os.environ["DECOMPAI_API_URL"] = "http://example.org"
        with self.assertRaisesRegex(ValueError, "HTTPS"):
            remote.request("GET", self.digest)

    def test_ui_uses_shared_report(self):
        import json
        from http.client import HTTPConnection
        from decompai.ui import LocalServer

        ui = LocalServer(0, self.root / "ui")
        threading.Thread(target=ui.serve_forever, daemon=True).start()
        self.addCleanup(ui.server_close)
        self.addCleanup(ui.shutdown)
        conn = HTTPConnection("127.0.0.1", ui.server_port, timeout=30)
        self.addCleanup(conn.close)
        conn.request("GET", "/")
        page = conn.getresponse().read().decode()
        self.assertIn('data-remote="1"', page)
        self.assertIn("Общий сервер", page)
        self.assertNotIn("Локальный режим", page)
        self.assertNotIn("secret", page)
        conn.request("POST", "/api/analyze", self.sample.read_bytes(),
                     {"Content-Type": "application/octet-stream", "X-File-Name": "local.exe"})
        response = conn.getresponse()
        self.assertEqual(response.status, 200)
        report = json.loads(response.read())
        shared = remote.request("GET", self.digest)
        self.assertEqual(report["server_run_id"], shared["run_id"])
        self.assertEqual(shared["filename"], "sample.bin")
        self.assertEqual(report["filename"], "local.exe")

    def test_two_clients_and_invalid_key(self):
        import json
        from http.client import HTTPConnection
        from decompai.ui import LocalServer

        def submit(name):
            ui = LocalServer(0, self.root / name)
            threading.Thread(target=ui.serve_forever, daemon=True).start()
            self.addCleanup(ui.server_close)
            self.addCleanup(ui.shutdown)
            conn = HTTPConnection("127.0.0.1", ui.server_port, timeout=30)
            self.addCleanup(conn.close)
            conn.request("POST", "/api/analyze", self.sample.read_bytes(),
                         {"Content-Type": "application/octet-stream", "X-File-Name": name + ".exe"})
            response = conn.getresponse()
            self.source = response.getheader("X-Report-Source")
            return response.status, json.loads(response.read())

        with patch("decompai.ui.analyze") as local:
            status, first = submit("alice")
            self.assertEqual(status, 200)
            self.assertEqual(first["server_cache"], "MISS")
            self.assertEqual(self.source, "server_miss")
            with patch("decompai.remote.request", wraps=remote.request) as calls:
                status, second = submit("bob")
                calls.assert_called_once_with("GET", self.digest, profile=connection.load())
            self.assertEqual(status, 200)
            self.assertEqual(second["server_cache"], "HIT")
            self.assertEqual(self.source, "server_hit")
            self.assertEqual(first["server_run_id"], second["server_run_id"])
            self.assertNotEqual(first["run_id"], second["run_id"])
            os.environ["DECOMPAI_API_TOKEN"] = "invalid"
            status, error = submit("wrong-key")
            self.assertEqual(status, 400)
            self.assertIn("401", error["error"])
            local.assert_not_called()

    def test_default_api(self):
        with patch.dict(os.environ, {}, clear=True), patch("http.client.HTTPSConnection") as https:
            self.assertFalse(remote.enabled())
            os.environ["DECOMPAI_API_TOKEN"] = "secret"
            self.assertTrue(remote.enabled())
            https.return_value.getresponse.return_value.status = 404
            self.assertIsNone(remote.request("GET", self.digest))
            https.assert_called_once_with("decompai.hqhacks-software.tech", None, timeout=180)

    def test_concurrent_uploads(self):
        body = self.sample.read_bytes()
        from decompai.pipeline import analyze
        with patch("decompai.server.analyze", wraps=analyze) as scan, ThreadPoolExecutor(3) as pool:
            jobs = [pool.submit(remote.request, "POST", self.digest, body) for _ in range(3)]
            self.assertEqual(len({job.result()["run_id"] for job in jobs}), 1)
            self.assertEqual(scan.call_count, 1)
        self.assertIsNotNone(Reports(self.root / "cache").get(self.digest))

    def test_migration(self):
        root = self.root / "legacy"
        root.mkdir()
        legacy = root / (self.digest + ".json")
        payload = ('{"sha256":"' + self.digest + '"}').encode()
        legacy.write_bytes(payload)
        self.assertEqual(Reports(root).get(self.digest), payload)
        self.assertEqual(legacy.read_bytes(), payload)
        self.assertEqual(Reports(root).get(self.digest), payload)

    def test_openapi(self):
        from urllib.request import urlopen
        import json
        base = os.environ["DECOMPAI_API_URL"]
        with urlopen(base + "/openapi.json") as response:
            routes = json.load(response)["paths"]
        post = routes["/v1/reports/{sha256}"]["post"]
        self.assertIn("application/octet-stream", post["requestBody"]["content"])
        self.assertIn({"HTTPBearer": []}, post["security"])
        with urlopen(base + "/health") as response:
            self.assertTrue(json.load(response)["ok"])

    def api(self, method, path, token, body=None, *, base=None, origin=None):
        import json
        from http.client import HTTPConnection
        from urllib.parse import urlsplit
        target = urlsplit(base or os.environ["DECOMPAI_API_URL"])
        client = HTTPConnection(target.hostname, target.port, timeout=10)
        headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
        if origin:
            headers["Origin"] = origin
        try:
            client.request(method, path, json.dumps(body) if body is not None else None, headers)
            response = client.getresponse()
            data = response.read()
            if response.status in (200, 201):
                self.assertEqual(response.getheader("Cache-Control"), "no-store")
            return response.status, json.loads(data) if data else None
        finally:
            client.close()

    def test_personal_keys(self):
        admin = (self.root / "cache" / "admin-token").read_text().strip()
        self.assertEqual(self.api("GET", "/v1/me", admin)[0], 401)
        self.assertEqual(self.api("GET", "/v1/keys", "secret")[0], 401)
        self.assertEqual(self.api("POST", "/v1/keys", admin, {"name": "  "})[0], 422)
        status, alice = self.api("POST", "/v1/keys", admin, {"name": "Alice"})
        self.assertEqual(status, 201)
        status, bob = self.api("POST", "/v1/keys", admin, {"name": "Bob"})
        self.assertEqual(status, 201)
        self.assertNotEqual(alice["token"], bob["token"])
        self.assertEqual(self.api("GET", "/v1/me", bob["token"])[1]["name"], "Bob")
        self.assertEqual(self.api("POST", "/v1/keys", bob["token"], {"name": "extra"})[0], 401)
        status, rows = self.api("GET", "/v1/keys", admin)
        self.assertEqual(status, 200)
        for row in rows:
            self.assertEqual(set(row), {"id", "name", "created", "revoked"})
        os.environ["DECOMPAI_API_TOKEN"] = alice["token"]
        first, _ = remote.scan(self.sample, self.root, "one.exe")
        os.environ["DECOMPAI_API_TOKEN"] = bob["token"]
        second, _ = remote.scan(self.sample, self.root, "two.exe")
        self.assertEqual(first["server_run_id"], second["server_run_id"])
        self.assertEqual(second["server_cache"], "HIT")
        path = "/v1/keys/" + str(alice["id"])
        self.assertEqual(self.api("DELETE", path, bob["token"])[0], 401)
        self.assertEqual(self.api("DELETE", path, admin)[0], 204)
        self.assertEqual(self.api("GET", "/v1/reports/" + self.digest, alice["token"])[0], 401)
        self.assertEqual(self.api("GET", "/v1/me", bob["token"])[0], 200)
        self.assertEqual(self.api("DELETE", "/v1/keys/1", admin)[0], 204)
        create_app(self.root / "version2", "secret", keys_dir=self.root / "cache")
        self.assertEqual(self.api("GET", "/v1/me", "secret")[0], 401)
        self.assertEqual(self.api("GET", "/v1/me", alice["token"])[0], 401)
        self.assertEqual(self.api("GET", "/v1/me", bob["token"])[0], 200)

    def test_client_connection(self):
        from decompai.ui import LocalServer
        url = os.environ.pop("DECOMPAI_API_URL")
        token = os.environ.pop("DECOMPAI_API_TOKEN")
        # DPAPI is unavailable in headless Windows sandboxes. Exercise the file
        # lifecycle with a reversible test double there.
        with patch("decompai.connection._dpapi", side_effect=lambda data, **kw: data[::-1]):
            ui = LocalServer(0, self.root / "client")
            threading.Thread(target=ui.serve_forever, daemon=True).start()
            self.addCleanup(ui.server_close)
            self.addCleanup(ui.shutdown)
            base = "http://127.0.0.1:%d" % ui.server_port
            def change(body, origin=base):
                return self.api("POST", "/api/connection", "unused", body, base=base, origin=origin)
            previous_version = ui.connection_version
            data = {"url": url, "token": token}
            self.assertEqual(change(data, "http://other.example")[0], 403)
            self.assertEqual(change(data, None)[0], 403)
            self.assertIsNone(connection.load())
            status, state = change(data)
            self.assertEqual(status, 200)
            self.assertNotIn("token", state)
            self.assertNotIn(token, str(state))
            self.assertTrue(state["connected"])
            self.assertNotEqual(ui.connection_version, previous_version)
            from http.client import HTTPConnection
            stale = HTTPConnection("127.0.0.1", ui.server_port, timeout=5)
            self.addCleanup(stale.close)
            stale.request("POST", "/api/analyze", self.sample.read_bytes(), {
                "X-Connection-Version": previous_version, "Content-Type": "application/octet-stream",
                "X-File-Name": "stale.exe"})
            self.assertEqual(stale.getresponse().status, 409)
            self.assertEqual(connection.load().token, token)
            if os.name == "nt":
                self.assertNotIn(token.encode(), connection.profile_path().read_bytes())
            else:
                self.assertEqual(connection.profile_path().stat().st_mode & 0o777, 0o600)
            self.assertEqual(change({"url": url, "token": "wrong"})[0], 400)
            self.assertEqual(connection.load().token, token)
            with LocalServer(0, self.root / "client") as restarted:
                self.assertEqual(restarted.profile, ui.profile)
            with patch.dict(os.environ, DECOMPAI_API_URL="https://other.example"):
                self.assertFalse(connection.load().token)
            self.assertFalse(change({"disconnect": True})[1]["connected"])
            self.assertIsNone(connection.load())

    def test_private_entry_and_public_page(self):
        from http.client import HTTPConnection
        from urllib.parse import urlsplit
        from decompai.api_keys import KeyRegistry

        target = urlsplit(os.environ["DECOMPAI_API_URL"])
        directory = self.root / "cache"
        path = (directory / "admin-path").read_text().strip()
        admin = (directory / "admin-token").read_text().strip()
        self.assertRegex(path, r"^/[a-f0-9]{48}/$")
        self.assertEqual(KeyRegistry(directory).entry, path)
        self.assertNotEqual(KeyRegistry(self.root / "other").entry, path)

        def fetch(route, token=None):
            client = HTTPConnection(target.hostname, target.port, timeout=5)
            try:
                headers = {"Authorization": "Bearer " + token} if token else {}
                client.request("GET", route, headers=headers)
                response = client.getresponse()
                return response.status, response.read().decode(), response.headers
            finally:
                client.close()

        for route in ("/", "/about.css", "/openapi.json", "/docs", "/redoc"):
            status, public, _ = fetch(route)
            self.assertEqual(status, 200)
            self.assertNotIn(path, public)
            self.assertNotIn("/v1/keys", public)
            self.assertNotIn("admin-token", public)
        self.assertIn("https://github.com/tommyHohland/DecompAI", fetch("/")[1])
        for url in ("/admin", "/admin/", "/admin.js", "/admin.css"):
            self.assertEqual(fetch(url)[0], 404)
        status, login, headers = fetch(path)
        self.assertEqual(status, 200)
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertIn("noindex", headers["X-Robots-Tag"])
        self.assertIn('type="password"', login)
        for marker in ("admin", "администратор", "docker", "ключ", 'id="issue"'):
            self.assertNotIn(marker, login.lower())
        for token in (None, "secret", "wrong"):
            self.assertEqual(fetch(path + "view", token)[0], 401)
        status, panel, _ = fetch(path + "view", admin)
        self.assertEqual(status, 200)
        self.assertIn('id="issue"', panel)
        self.assertNotIn(admin, panel)

    def test_local_indicators_supplement_cached_report_without_changing_server(self):
        import io
        import json
        import yara
        from unittest.mock import MagicMock
        from decompai import pipeline

        original = remote.request("POST", self.digest, self.sample.read_bytes())
        self.assertEqual(original["database"]["status"], "disabled")
        cache = Reports(self.root / "cache")
        before = cache.get(self.digest)
        rules = yara.compile(source='rule FixtureMZ { strings: $s = "MZ" condition: $s at 0 }')
        compiled = io.BytesIO()
        rules.save(file=compiled)
        bundle = {"compiled": compiled.getvalue(), "version": yara.__version__,
                  "manifest": {"namespaces": {"default": "fixture.yar"}, "errors": []}}
        db = MagicMock()
        db.__enter__.return_value = db
        db.execute.return_value.fetchone.side_effect = [{"source": "fixture"}, bundle]
        with patch("decompai.database.analysis.configuration", return_value={}), \
                patch("decompai.database.analysis.connect", return_value=db), \
                patch("decompai.database.save_analysis"), \
                patch("decompai.pipeline.parse_in_worker", wraps=pipeline.parse_in_worker) as worker, \
                patch("decompai.remote.request", wraps=remote.request) as calls:
            result, folder = remote.scan(self.sample, self.root / "client", "demo.exe")
        calls.assert_called_once_with("GET", self.digest, profile=connection.load())
        worker.assert_called_once()
        self.assertTrue(worker.call_args.kwargs["yara_only"])
        self.assertEqual(result["server_cache"], "HIT")
        self.assertEqual(result["server_run_id"], original["run_id"])
        self.assertEqual(result["indicator_source"], "local")
        for stage in ("database_hash", "external_yara", "certificate_lookup"):
            self.assertEqual(result["stages"][stage], "completed")
        self.assertEqual(result["stages"]["ghidra"], "skipped")
        self.assertEqual(result["stages"]["sandbox"], "skipped")
        self.assertIn("DATABASE_SHA256", result["reason"])
        self.assertEqual(cache.get(self.digest), before)
        self.assertEqual(json.loads((folder / "report.json").read_bytes()), result)
        ids = {ev["id"]: ev for ev in result["evidence"]}
        self.assertEqual(len(ids), len(result["evidence"]))
        match = next(f for f in result["findings"] if f["rule"] == "FixtureMZ")
        self.assertEqual(ids[match["evidence_ids"][0]]["source"], "yara")
        self.assertEqual(len(set(f["id"] for f in result["findings"])), len(result["findings"]))
        with patch("decompai.database.prepare") as prepare:
            pipeline.supplement_indicators(result, self.sample.read_bytes())
            prepare.assert_not_called()

    def test_unavailable_indicator_database_keeps_static_results(self):
        from decompai import pipeline
        result = remote.request("POST", self.digest, self.sample.read_bytes())
        with patch("decompai.database.analysis.configuration", side_effect=ValueError), \
                patch("decompai.pipeline.parse_in_worker") as worker:
            pipeline.supplement_indicators(result, self.sample.read_bytes())
        worker.assert_not_called()
        self.assertEqual(result["database"]["status"], "failed")
        self.assertEqual(result["stages"]["database_hash"], "failed")
        self.assertEqual(result["stages"]["headers"], "completed")
        self.assertTrue(result["warnings"])

    def test_server_does_not_cache_indicator_failure(self):
        with patch("decompai.database.analysis.configuration", side_effect=ValueError):
            result = remote.request("POST", self.digest, self.sample.read_bytes())
        self.assertEqual(result["server_cache"], "BYPASS")
        self.assertIsNone(remote.request("GET", self.digest))
