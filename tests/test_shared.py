import hashlib
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from decompai import remote
from decompai.server import Server


class SharedTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        server = Server(("127.0.0.1", 0), self.root / "cache", "secret")
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        env = patch.dict(os.environ, DECOMPAI_API_URL="http://127.0.0.1:%d" % server.server_port,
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
        self.assertIn(b'data-remote="1"', conn.getresponse().read())
        conn.request("POST", "/api/analyze", self.sample.read_bytes(),
                     {"Content-Type": "application/octet-stream", "X-File-Name": "local.exe"})
        response = conn.getresponse()
        self.assertEqual(response.status, 200)
        report = json.loads(response.read())
        shared = remote.request("GET", self.digest)
        self.assertEqual(report["server_run_id"], shared["run_id"])
        self.assertEqual(shared["filename"], "sample.bin")
        self.assertEqual(report["filename"], "local.exe")

    def test_default_api(self):
        with patch.dict(os.environ, {}, clear=True), patch("http.client.HTTPSConnection") as https:
            self.assertFalse(remote.enabled())
            os.environ["DECOMPAI_API_TOKEN"] = "secret"
            self.assertTrue(remote.enabled())
            https.return_value.getresponse.return_value.status = 404
            self.assertIsNone(remote.request("GET", self.digest))
            https.assert_called_once_with("decompai.hqhacks-software.tech", None, timeout=180)
