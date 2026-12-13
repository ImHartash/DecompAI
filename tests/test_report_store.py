"""One view for supplemental results, downloads and materialized exports."""
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from decompai.ghidra.functions import decompile
from decompai.report_store import ReportStore

RUN = "1" * 32
DIGEST = "b" * 64


def snapshot(run_id=RUN):
    return dict(run_id=run_id, sha256=DIGEST, filename="sample.exe", verdict="исходный вердикт",
                route="stop", reason="", input_reason="", sandbox=dict(reason=""), pe={},
                warnings=[], limits=[], evidence=[], findings=[],
                ghidra=dict(functions=[dict(rva=4096), dict(rva=8192)], call_graph=dict(nodes=[])))


def code(rva):
    return dict(sample_sha256=DIGEST, requested_rva=rva, status="completed",
                functions=[dict(rva=rva, decompiled="return;")])


class ReportStoreTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        env = patch.dict(os.environ, DECOMPAI_DB_CONFIG="")
        env.start()
        self.addCleanup(env.stop)
        self.store = ReportStore(Path(tmp.name))

    def test_artifacts_are_run_scoped_and_cannot_replace_verdict(self):
        original = snapshot()
        folder = self.store.save(original)
        self.store.save(snapshot("2" * 32))
        for rva in (8192, 4096):
            self.store.add_artifact(RUN, "function", str(rva), code(rva))
        review = dict(verdict="пометка аналитика")
        self.store.add_artifact(RUN, "review", "first", review)

        restored = ReportStore(self.store.out)
        self.assertEqual(restored.snapshot(RUN), original)
        view = restored.view(RUN)
        self.assertEqual(view["verdict"], original["verdict"])
        self.assertEqual(view["artifacts"]["review"]["first"], review)
        self.assertEqual(view["ghidra"]["function_details"], {"4096": code(4096), "8192": code(8192)})
        self.assertEqual(restored.view("2" * 32), snapshot("2" * 32))
        for name in ("report.json", "findings.txt"):
            self.assertEqual(restored.export(RUN, name), (folder / name).read_bytes())
            self.assertIn("пометка аналитика".encode(), restored.export(RUN, name))
        with self.assertRaises(FileExistsError):
            restored.save(snapshot())
        self.assertEqual(restored.view(RUN), view)

    def test_legacy_embedded_code_survives_first_write(self):
        folder = self.store.out / RUN
        folder.mkdir()
        old = snapshot()
        old["ghidra"]["function_details"] = {"4096": code(4096)}
        (folder / "report.json").write_text(json.dumps(old), encoding="utf-8")
        self.assertEqual(self.store.view(RUN), old)
        self.assertEqual(self.store.snapshot(RUN), snapshot())
        self.store.add_artifact(RUN, "function", "8192", code(8192))
        self.assertEqual(json.loads((folder / "snapshot.json").read_bytes()), snapshot())
        self.assertEqual(self.store.view(RUN)["ghidra"]["function_details"],
                         {"4096": code(4096), "8192": code(8192)})

    def test_decompilation_reuses_result_with_unchanged_input_snapshot(self):
        sample = self.store.out / "sample"
        sample.write_bytes(b"fixture")
        original = dict(snapshot(), sha256=hashlib.sha256(sample.read_bytes()).hexdigest())
        self.store.save(original)
        result = dict(code(4096), sample_sha256=original["sha256"])

        def fake_analysis(sample, report, *args, **kwargs):
            report["ghidra"] = result

        with patch("decompai.ghidra.functions.analyze", side_effect=fake_analysis) as runner:
            for _ in range(2):
                with tempfile.TemporaryDirectory() as work:
                    self.assertEqual(decompile(sample, original, 4096, Path(work), self.store.out), result)
            runner.assert_called_once()
        self.assertNotIn("function_details", original["ghidra"])
        self.assertEqual(self.store.snapshot(RUN), original)

    def test_rejects_mismatched_results_and_foreign_artifacts(self):
        folder = self.store.save(snapshot())
        with self.assertRaises(ValueError):
            self.store.view("../" + RUN)
        for payload in (code(8192), dict(code(4096), sample_sha256="0" * 64)):
            with self.assertRaises(ValueError):
                self.store.add_artifact(RUN, "function", "4096", payload)
        self.assertEqual(self.store.view(RUN), snapshot())
        self.store.add_artifact(RUN, "function", "4096", code(4096))
        path, = (folder / "artifacts").glob("*.json")
        item = json.loads(path.read_bytes())
        path.write_text(json.dumps(dict(item, run_id="2" * 32)), encoding="utf-8")
        with self.assertRaises(ValueError):
            self.store.view(RUN)
        self.assertEqual(self.store.snapshot(RUN), snapshot())
