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
        supplements = routes["/v1/reports/{sha256}/supplements"]["post"]
        self.assertIn("application/json", supplements["requestBody"]["content"])
        with urlopen(base + "/health") as response:
            self.assertTrue(json.load(response)["ok"])

    def api(self, method, path, token, body=None, *, base=None, origin=None, version=None):
        import json
        from http.client import HTTPConnection
        from urllib.parse import urlsplit
        target = urlsplit(base or os.environ["DECOMPAI_API_URL"])
        client = HTTPConnection(target.hostname, target.port, timeout=10)
        headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
        if version:
            headers["X-Connection-Version"] = version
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

    def test_roles_preflight_and_limits(self):
        admin = (self.root / "cache" / "admin-token").read_text().strip()
        self.assertEqual(self.api("POST", "/v1/keys", admin, {"name": "x", "role": "legacy"})[0], 422)
        viewer = self.api("POST", "/v1/keys", admin, {"name": "Reader"})[1]
        token = viewer["token"]
        os.environ["DECOMPAI_API_TOKEN"] = token
        self.assertEqual(self.api("GET", "/v1/me", token)[1]["permissions"], ["read"])
        self.assertEqual(self.api("GET", "/v1/keys/stats", token)[0], 401)
        with patch("decompai.remote.request", wraps=remote.request) as calls:
            with self.assertRaisesRegex(ValueError, "Файл не отправлен"):
                remote.scan(self.sample, self.root, "sample.exe")
            calls.assert_called_once_with("GET", self.digest, profile=connection.load())
        with self.assertRaisesRegex(ValueError, "403"):
            remote.request("POST", self.digest, self.sample.read_bytes())
        path = "/v1/keys/" + str(viewer["id"])
        self.assertEqual(self.api("PATCH", path, token, {"role": "trusted"})[0], 401)
        self.assertEqual(self.api("PATCH", path, admin, {"role": "analyst"})[0], 204)
        with self.assertRaisesRegex(ValueError, "403"):
            remote.request("POST", self.digest, self.sample.read_bytes(), True)
        with self.assertRaisesRegex(ValueError, "реанализ"):
            remote.scan(self.sample, self.root, "sample.exe", True)
        for _ in range(10):
            with self.assertRaisesRegex(ValueError, "400"):
                remote.request("POST", self.digest, b"wrong")
        with self.assertRaisesRegex(ValueError, "429"):
            remote.request("POST", self.digest, b"wrong")
        self.assertIsNone(remote.request("GET", self.digest))
        self.assertEqual(self.api("DELETE", path, admin)[0], 204)
        self.assertEqual(self.api("PATCH", path, admin, {"role": "trusted"})[0], 404)

    def test_existing_registry_migration(self):
        import sqlite3
        from contextlib import closing
        from decompai.api_keys import KeyRegistry, fingerprint
        root = self.root / "old"
        root.mkdir()
        with closing(sqlite3.connect(root / "keys.sqlite3")) as db, db:
            db.execute("CREATE TABLE api_keys(id INTEGER PRIMARY KEY, name TEXT, digest BLOB UNIQUE, "
                       "created TEXT, revoked TEXT)")
            db.execute("INSERT INTO api_keys VALUES(1,'old',?,'then',NULL)", (fingerprint("token"),))
            db.execute("INSERT INTO api_keys VALUES(2,'gone',?,'then','now')", (fingerprint("gone"),))
        for _ in range(2):
            keys = KeyRegistry(root, "gone")
            with closing(sqlite3.connect(keys.path)) as db:
                self.assertEqual(db.execute("SELECT id,role,revoked FROM api_keys ORDER BY id").fetchall(),
                                 [(1, "legacy", None), (2, "legacy", "now")])

    def test_history_retention_and_downgrade(self):
        import json
        import sqlite3
        from contextlib import closing
        from decompai import report_history
        admin = (self.root / "cache" / "admin-token").read_text().strip()
        path = "/v1/reports/" + self.digest
        cache = Reports(self.root / "cache")
        original = dict(run_id="0"*32, stages={"static": "completed"}, sha256=self.digest)
        with closing(sqlite3.connect(cache.path)) as db, db:
            db.execute("INSERT INTO reports VALUES(?,?)", (self.digest, json.dumps(original).encode()))
        history = self.api("GET", path + "/history", "secret")[1]
        self.assertTrue(history["outdated"])
        self.assertEqual(history["role"], "legacy")
        with closing(sqlite3.connect(cache.path)) as db, db:
            for n in range(1, 8):
                item = dict(original, run_id=str(n)*32)
                self.assertTrue(report_history.save(db, self.digest, item, json.dumps(item).encode(),
                                                    1, cache.ruleset))
                db.commit()
                if n == 1:
                    self.assertEqual(self.api("GET", path + "/versions/" + "0"*32, "secret")[1], original)
        history = self.api("GET", path + "/history", "secret")[1]
        self.assertFalse(history["outdated"])
        self.assertEqual([r["run_id"] for r in history["revisions"]], [str(i)*32 for i in range(7, 1, -1)])
        self.assertEqual(self.api("GET", path + "/versions/" + "1"*32, "secret")[0], 404)
        self.assertEqual(self.api("GET", path + "/versions/" + "2"*32, "secret")[1]["run_id"], "2"*32)
        before = cache.get(self.digest)
        with patch("decompai.server.analyze", return_value=(dict(original, stages={"static": "partial"}), None)):
            result = remote.request("POST", self.digest, self.sample.read_bytes(), True)
        self.assertEqual(result["server_cache"], "BYPASS")
        self.assertEqual(cache.get(self.digest), before)
        self.assertEqual(self.api("GET", "/v1/keys/stats", admin)[1]["archived"], 5)

    def test_trusted_supplements_are_separate_and_versioned(self):
        admin = (self.root / "cache" / "admin-token").read_text().strip()
        key = self.api("POST", "/v1/keys", admin, {"name": "Tester", "role": "trusted"})[1]
        original = remote.request("POST", self.digest, self.sample.read_bytes())
        profile = connection.Connection(os.environ["DECOMPAI_API_URL"], key["token"])
        path = "/v1/reports/" + self.digest + "/supplements"
        report = dict(sha256=self.digest, stages=dict(ghidra="completed", sandbox="partial",
                      external_yara="completed", database_hash="failed"),
                      ghidra=dict(export_complete=True, functions=[{"name": "private"}]),
                      findings=[dict(rule="Demo", rule_file="/private/path")])
        history = remote.history(profile, report)
        self.assertEqual(history["key_id"], key["id"])
        self.assertEqual([s["stage"] for s in history["preview"]], ["external_yara", "ghidra"])
        self.assertNotIn("private", str(history))
        body = dict(run_id=original["run_id"], stages=history["preview"])
        self.assertEqual(self.api("POST", path, "secret", body)[0], 403)
        self.assertEqual(self.api("POST", path, key["token"], dict(body, raw="x"))[0], 422)
        with self.assertRaises(ValueError):
            remote.history(profile, report, confirmation="bad")
        for saved in (2, 0):
            self.assertEqual(remote.history(profile, report, confirmation=history["confirmation"])["saved"], saved)
        shared = remote.history(connection.load(), report)
        self.assertFalse(shared["preview"])
        self.assertEqual(len(shared["additions"]), 2)
        self.assertEqual(shared["additions"][0]["author"], key["id"])
        self.assertEqual(remote.request("GET", self.digest), dict(original, server_cache="HIT"))
        remote.request("POST", self.digest, self.sample.read_bytes(), True)
        self.assertEqual(self.api("POST", path, key["token"], body)[0], 409)
        with self.assertRaisesRegex(ValueError, "Сводка"):
            remote.history(profile, report, confirmation=history["confirmation"])
        self.assertEqual(len(remote.history(profile, report)["revisions"]), 2)

    def test_deep_publication_and_hash_only_reader(self):
        import json
        from decompai import deep_share
        from decompai.report_store import ReportStore
        admin = (self.root / "cache" / "admin-token").read_text().strip()
        url = os.environ["DECOMPAI_API_URL"]
        writer = self.api("POST", "/v1/keys", admin, {"name": "Writer", "role": "trusted"})[1]
        viewer = self.api("POST", "/v1/keys", admin, {"name": "Reader"})[1]
        trusted = connection.Connection(url, writer["token"])
        reader = connection.Connection(url, viewer["token"])
        out = self.root / "client"
        original = remote.request("POST", self.digest, self.sample.read_bytes())
        route = "/v1/reports/" + self.digest + "/deep"
        run = "b" * 32
        events = out / "sandbox" / run / "events.jsonl"
        events.parent.mkdir(parents=True)
        event = {"seq": 1, "type": "file", "action": "open", "subject": "demo"}
        events.write_text(json.dumps(event), encoding="utf8")
        fn = dict(name="entry", rva=16, calls=[])
        code = dict(status="completed", sample_sha256=self.digest, requested_rva=16,
                    functions=[dict(fn, decompiled="return 0;")], log_tail="private-log")
        deep = dict(status="completed", sample_sha256=self.digest, export_complete=True,
                    process_completed=True, functions=[fn], function_details={"16": code},
                    log_tail="private-log", call_graph={"nodes": [], "edges": []})
        sandbox = dict(sha256=self.digest, run_id=run, status="completed", requested=True,
                       event_count=1, saved_event_count=1, filename="private.exe", artifacts={"raw": "private"})
        local = dict(sha256=self.digest, run_id="a"*32, stages=dict(ghidra="completed", sandbox="completed"),
                     ghidra=deep, sandbox=sandbox, filename="private.exe", verdict="local assessment",
                     findings=[dict(id=f"F-{n}", rule=f"RULE_{n}", evidence_ids=[f"E-{n}"]) for n in range(5)],
                     evidence=[dict(id=f"E-{n}", fact=f"proof {n}") for n in range(5)])
        data = remote.history(trusted, local, out=out)
        self.assertNotIn("shared_deep", remote.request("GET", self.digest))
        checksum = data["deep_preview"]["checksum"]
        body = deep_share.build(local, original["run_id"], out)
        self.assertNotIn("private", str(body))
        self.assertEqual(self.api("POST", route, viewer["token"], body)[0], 403)
        self.assertEqual(self.api("POST", route, writer["token"], dict(body, sha256="f"*64))[0], 422)
        self.assertEqual(self.api("POST", route, writer["token"], dict(body, raw="x"))[0], 422)
        self.assertEqual(self.api("POST", route, writer["token"], dict(body, events=[]))[0], 422)
        with self.assertRaises(ValueError):
            remote.history(trusted, local, out=out, confirmation="bad", publish_deep=True)
        for saved in (1, 0):
            reply = remote.history(trusted, local, out=out, confirmation=checksum, publish_deep=True)
            self.assertEqual(reply["saved"], saved)
        with patch("decompai.remote._exchange", wraps=remote._exchange) as calls, \
                patch("decompai.database.save_analysis") as save:
            result = remote.lookup(self.digest, out, profile=reader)
            calls.assert_called_once_with(reader, "GET", "/v1/reports/" + self.digest, None, False)
            save.assert_not_called()
        self.assertEqual(result["verdict"], original["verdict"])
        self.assertEqual(result["shared_deep"]["report"], body)
        self.assertEqual(result["shared_deep"]["info"]["author"], writer["id"])
        self.assertEqual(result["shared_deep"]["report"]["events"], [event])
        catalog = self.api("GET", "/v1/keys/reports", admin)[1]["items"]
        self.assertEqual(catalog[0]["deep"]["findings"], 5)
        self.assertEqual(self.api("GET", "/v1/keys/stats", admin)[1]["deep"], 1)
        self.assertEqual(ReportStore(out).view(result["run_id"])["shared_deep"], result["shared_deep"])
        self.assertNotIn("deep_preview", remote.history(reader, result, out=out))
        hit, _ = remote.scan(self.sample, out, "other.exe", profile=reader)
        self.assertEqual(hit["shared_deep"], result["shared_deep"])
        for field in ("findings", "evidence"):
            self.assertEqual(hit["shared_deep"]["report"]["assessment"][field], local[field])
            self.assertEqual(hit[field], original[field])
        fewer = {k: v for k, v in body.items() if k not in ("sandbox", "events")}
        self.assertEqual(self.api("POST", route, writer["token"], fewer)[0], 409)
        refreshed = remote.request("POST", self.digest, self.sample.read_bytes(), True)
        self.assertNotEqual(refreshed["run_id"], original["run_id"])
        self.assertEqual(refreshed["shared_deep"], result["shared_deep"])
        self.assertEqual(self.api("POST", route, writer["token"], body)[0], 409)
        self.assertEqual(remote.request("GET", self.digest)["shared_deep"], result["shared_deep"])
        with self.assertRaisesRegex(ValueError, "нет отчёта"):
            remote.lookup("0"*64, out, profile=reader)

    def test_supplements_never_overwrite_completed_checks(self):
        import json
        import sqlite3
        from contextlib import closing
        cache = Reports(self.root / "cache")
        original = dict(run_id="a"*32, stages={"database_hash": "completed"}, sha256=self.digest)
        with closing(sqlite3.connect(cache.path)) as db, db:
            db.execute("INSERT INTO reports VALUES(?,?)", (self.digest, json.dumps(original).encode()))
        admin = (self.root / "cache" / "admin-token").read_text().strip()
        key = self.api("POST", "/v1/keys", admin, {"name": "Tester", "role": "trusted"})[1]
        path = "/v1/reports/" + self.digest
        stage = dict(stage="ghidra", count=10, version="1")
        body = dict(run_id=original["run_id"], stages=[stage, dict(stage, stage="database_hash", count=0)])
        self.assertEqual(self.api("POST", path + "/supplements", key["token"], body)[0], 409)
        self.assertFalse(self.api("GET", path + "/history", "secret")[1]["additions"])
        for n in range(6):
            body["stages"] = [dict(stage, count=n)]
            self.assertEqual(self.api("POST", path + "/supplements", key["token"], body)[0], 200)
        items = self.api("GET", path + "/history", "secret")[1]["additions"]
        self.assertEqual([item["count"] for item in items], [5, 4, 3, 2, 1])
        self.assertEqual(json.loads(cache.get(self.digest)), original)

    def test_personal_keys(self):
        admin = (self.root / "cache" / "admin-token").read_text().strip()
        self.assertEqual(self.api("GET", "/v1/me", admin)[0], 401)
        self.assertEqual(self.api("GET", "/v1/keys", "secret")[0], 401)
        self.assertEqual(self.api("POST", "/v1/keys", admin, {"name": "  "})[0], 422)
        status, alice = self.api("POST", "/v1/keys", admin, {"name": "Alice", "role": "analyst"})
        self.assertEqual(status, 201)
        status, bob = self.api("POST", "/v1/keys", admin, {"name": "Bob"})
        self.assertEqual(status, 201)
        self.assertNotEqual(alice["token"], bob["token"])
        self.assertEqual(self.api("GET", "/v1/me", bob["token"])[1]["name"], "Bob")
        self.assertEqual(self.api("POST", "/v1/keys", bob["token"], {"name": "extra"})[0], 401)
        status, rows = self.api("GET", "/v1/keys", admin)
        self.assertEqual(status, 200)
        for row in rows:
            self.assertEqual(set(row), {"id", "name", "created", "revoked", "role"})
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

    def test_local_switch_keeps_key_and_never_contacts_shared_api(self):
        import json
        from http.client import HTTPConnection
        from decompai.ui import LocalServer
        url = os.environ.pop("DECOMPAI_API_URL")
        token = os.environ.pop("DECOMPAI_API_TOKEN")
        with patch("decompai.connection._dpapi", side_effect=lambda data, **kw: data[::-1]):
            # Profiles written before the mode switch have no paused field.
            path = connection.profile_path()
            path.parent.mkdir(parents=True, exist_ok=True)
            data = json.dumps(dict(url=url, token=token, name="Test")).encode()
            path.write_bytes(data[::-1] if os.name == "nt" else data)
            ui = LocalServer(0, self.root / "client")
            threading.Thread(target=ui.serve_forever, daemon=True).start()
            self.addCleanup(ui.server_close)
            self.addCleanup(ui.shutdown)
            base = "http://127.0.0.1:%d" % ui.server_port

            def switch(mode, version):
                return self.api("POST", "/api/connection", "unused", {"mode": mode},
                                base=base, origin=base, version=version)

            def scan(version, force=False):
                client = HTTPConnection("127.0.0.1", ui.server_port, timeout=30)
                try:
                    client.request("POST", "/api/analyze", self.sample.read_bytes(), {
                        "Content-Type": "application/octet-stream", "X-File-Name": "demo.exe",
                        "X-Connection-Version": version, "X-Force-Reanalysis": "1" if force else "0"})
                    response = client.getresponse()
                    return response.status, response.getheader("X-Report-Source"), json.loads(response.read())
                finally:
                    client.close()

            old = ui.connection_version
            self.assertEqual(ui.active_profile.token, token)
            self.assertEqual(switch("local", None)[0], 409)
            self.assertEqual(switch("bad", old)[0], 400)
            with ui.analysis_slot:
                self.assertEqual(switch("local", old)[0], 409)
            with patch("decompai.remote._exchange") as exchange:
                status, state = switch("local", old)
                self.assertEqual(status, 200)
                self.assertFalse(state["connected"])
                self.assertTrue(state["configured"])
                self.assertNotIn(token, str(state))
                self.assertIsNone(connection.load())
                self.assertFalse(remote.enabled())
                self.assertEqual(connection.load(include_paused=True).token, token)
                with LocalServer(0, self.root / "client") as restarted:
                    self.assertIsNone(restarted.active_profile)
                    self.assertTrue(restarted.profile.paused)
                version = state["version"]
                self.assertEqual(self.api("POST", "/api/lookup", "unused", base=base, origin=base,
                                          version=version)[0], 409)
                self.assertEqual(scan(old)[0], 409)
                self.assertEqual(switch("server", old)[0], 409)
                for force in (False, True):
                    status, source, result = scan(version, force)
                    self.assertEqual((status, source), (200, "local_new"))
                    self.assertNotIn("server_run_id", result)
                history = "/api/history/" + result["run_id"]
                for method in ("GET", "POST"):
                    self.assertEqual(self.api(method, history, "unused", base=base, origin=base,
                                              version=version)[0], 409)
                status, state = switch("server", version)
                self.assertEqual(status, 200)
                self.assertTrue(state["connected"])
                self.assertEqual(connection.load().token, token)
                self.assertEqual(scan(version)[0], 409)
                exchange.assert_not_called()
            self.assertEqual(scan(state["version"])[1], "server_miss")
            self.assertEqual(scan(state["version"])[1], "server_hit")

    def test_environment_switch_does_not_save_credentials(self):
        from decompai.ui import LocalServer
        with LocalServer(0, self.root / "client") as ui:
            threading.Thread(target=ui.serve_forever, daemon=True).start()
            base = "http://127.0.0.1:%d" % ui.server_port
            try:
                for mode in ("local", "server"):
                    status, state = self.api("POST", "/api/connection", "unused", {"mode": mode},
                                             base=base, origin=base, version=ui.connection_version)
                    self.assertEqual(status, 200)
                    self.assertEqual(state["connected"], mode == "server")
                    self.assertTrue(state["environment"])
                    self.assertFalse(connection.profile_path().exists())
                    self.assertEqual(self.api("POST", "/api/connection", "unused", {"disconnect": True},
                                              base=base, origin=base)[0], 409)
            finally:
                ui.shutdown()

    def test_private_catalog_and_public_counters(self):
        import json
        import sqlite3
        from contextlib import closing
        from urllib.request import urlopen
        from decompai import report_history

        root = self.root / "cache"
        admin = (root / "admin-token").read_text().strip()
        route = "/v1/keys/reports"
        for role in ("viewer", "analyst", "trusted"):
            token = self.api("POST", "/v1/keys", admin, {"role": role, "name": "private-key-name"})[1]["token"]
            for path in (route, "/v1/keys/stats"):
                self.assertEqual(self.api("GET", path, token)[0], 401)
        for token in ("", "secret", "bad"):
            self.assertEqual(self.api("GET", route, token)[0], 401)
        self.assertEqual(self.api("GET", route, admin)[1], {"items": [], "before": None})
        for query in ("prefix=xyz1", "prefix=abc", "prefix=" + "a"*65, "before=0", "before=" + "9"*21):
            self.assertEqual(self.api("GET", route + "?" + query, admin)[0], 422)

        path = root / "reports.sqlite3"
        hashes = ["abcd" + f"{i:060x}" for i in range(22)]
        with closing(sqlite3.connect(path)) as db, db:
            db.executemany("INSERT INTO reports VALUES(?, ?)", [(h, b"legacy-payload") for h in hashes])
            db.commit()
            for n in range(2):
                info = dict(run_id=str(n)*32, verdict="internal-verdict", stages={}, findings=[{"rule": "private-rule"}])
                report_history.save(db, self.digest, info, json.dumps(info).encode(), 1, "private-ruleset")
                db.commit()

        page = self.api("GET", route, admin)[1]
        self.assertEqual(len(page["items"]), 20)
        newest = page["items"][0]
        self.assertEqual(newest["sha256"], self.digest)
        self.assertEqual([r["run_id"] for r in newest["revisions"]], ["1"*32, "0"*32])
        self.assertNotIn("rules", newest["revisions"][0])
        self.assertEqual(page["items"][1]["revisions"], [])
        more = self.api("GET", route + "?before=" + str(page["before"]), admin)[1]
        self.assertIsNone(more["before"])
        self.assertEqual([r["sha256"] for r in page["items"] + more["items"]], [self.digest] + hashes[::-1])
        match = self.api("GET", route + "?prefix=" + self.digest.upper(), admin)[1]
        self.assertEqual(match["items"], [newest])
        filtered = self.api("GET", route + "?prefix=ABCD", admin)[1]
        self.assertEqual(filtered["items"][0]["sha256"], hashes[-1])
        tail = self.api("GET", route + "?prefix=abcd&before=" + str(filtered["before"]), admin)[1]
        self.assertEqual([x["sha256"] for x in tail["items"]], hashes[1::-1])
        self.assertEqual(self.api("GET", route + "?prefix=ffff", admin)[1]["items"], [])

        stats = self.api("GET", "/v1/keys/stats", admin)[1]
        self.assertGreater(stats["disk"]["total"], 0)
        self.assertGreaterEqual(stats["disk"]["free"], 0)
        with patch("decompai.server.shutil.disk_usage", side_effect=OSError):
            self.assertIsNone(self.api("GET", "/v1/keys/stats", admin)[1]["disk"])
        with patch.object(report_history, "totals", wraps=report_history.totals) as totals:
            for _ in range(2):
                with urlopen(os.environ["DECOMPAI_API_URL"] + "/stats") as response:
                    page = response.read().decode()
                    self.assertIn("<strong>23</strong>", page)
                    self.assertIn("<b>1</b>", page)
                    for private in (self.digest, "abcd0000", admin, "private-", "internal-verdict", "{{", "disk"):
                        self.assertNotIn(private, page)
            totals.assert_called_once_with(path)
            with patch("decompai.server.time", wraps=time) as clock:
                clock.monotonic.return_value = time.monotonic() + 61
                with urlopen(os.environ["DECOMPAI_API_URL"] + "/stats") as response:
                    self.assertEqual(response.status, 200)
                self.assertEqual(totals.call_count, 2)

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

        for route in ("/", "/stats", "/about.css", "/openapi.json", "/docs", "/redoc"):
            status, public, _ = fetch(route)
            self.assertEqual(status, 200)
            self.assertNotIn(path, public)
            self.assertNotIn("/v1/keys", public)
            self.assertNotIn("admin-token", public)
        self.assertIn("https://github.com/tommyHohland/DecompAI", fetch("/")[1])
        self.assertIn('href="/stats"', fetch("/")[1])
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
