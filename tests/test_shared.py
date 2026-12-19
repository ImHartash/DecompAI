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

from decompai import remote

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
        env = patch.dict(os.environ, DECOMPAI_API_URL="http://127.0.0.1:%d" % port,
                         DECOMPAI_API_TOKEN="secret")
        env.start()
        self.addCleanup(env.stop)
        self.sample = Path("examples/empty.exe")
        self.digest = hashlib.sha256(self.sample.read_bytes()).hexdigest()

    def test_hash_first(self):
        first, _ = remote.scan(self.sample, self.root, "one.exe")
        with patch("decompai.remote.request", wraps=remote.request) as calls:
            second, folder = remote.scan(self.sample, self.root, "two.exe")
            calls.assert_called_once_with("GET", self.digest)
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
            return response.status, json.loads(response.read())

        with patch("decompai.ui.analyze") as local:
            status, first = submit("alice")
            self.assertEqual(status, 200)
            self.assertEqual(first["server_cache"], "MISS")
            with patch("decompai.remote.request", wraps=remote.request) as calls:
                status, second = submit("bob")
                calls.assert_called_once_with("GET", self.digest)
            self.assertEqual(status, 200)
            self.assertEqual(second["server_cache"], "HIT")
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
