import hashlib
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
from unittest.mock import patch

import yara

from decompai.pipeline import analyze
from decompai.static_analysis import supervisor, worker
from decompai.static_analysis.pe import MAX_STRING_BYTES
from decompai.static_analysis.stages import StageResult


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
# Replace only the isolated worker's entry point. Exit without Python exception
# handling or cleanup, as a native library crash would.
CRASH = """
import os, sys
sys.path.insert(0, sys.argv.pop(1))
from decompai.static_analysis import worker
worker.CodeIndex = lambda *_: os._exit(37)
worker.main()
"""


class StaticStageTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        env = patch.dict(os.environ, DECOMPAI_DB_CONFIG="")
        env.start()
        self.addCleanup(env.stop)
        self.root = Path(tmp.name)
        self.sample = self.root / "example.exe"
        self.data = (EXAMPLES / "pid.exe").read_bytes() + b"\0checkpoint-marker\0"
        self.sample.write_bytes(self.data)
        self.digest = hashlib.sha256(self.data).hexdigest()
        self.checkpoint = self.root / supervisor.RESULT_FILE
        self.trace = dict(sample_sha256=self.digest, events=[
            dict(source="fixture", kind="process_access", record_id="1")])

    @staticmethod
    def prepare(report, directory):
        report["database"] = dict(status="disabled")
        report["stages"]["database_hash"] = "completed"
        report["warnings"].append("parent warning")
        rules = yara.compile(source='rule fixture { strings: $s = "checkpoint-marker" condition: $s }')
        rules.save(str(directory / "external.yarc"))
        (directory / "external.json").write_text(json.dumps({
            "namespaces": {"default": "fixture.yar"}, "errors": []
        }), encoding="utf-8")

    def test_every_stage_publishes_a_consistent_resumable_snapshot(self):
        self.prepare(dict(stages={}, warnings=[]), self.root)
        results = []
        publish = StageResult.publish

        def capture(result, path):
            publish(result, path)
            results.append(StageResult.read(path, self.digest))

        with patch.object(StageResult, "publish", capture):
            report = worker.inspect(self.sample, self.digest, self.checkpoint, self.trace)
        names = ["strings", "properties", "context_strings", "threat_strings", "certificates",
                 "signature_check", "external_yara", "trace_events", "headers", "imports",
                 "disassembly", "static_facts", "asm_context", "code_features", "code_strings"]
        self.assertEqual([r.stage for r in results], names)
        self.assertEqual([r.next_stage for r in results], names[1:] + [None])
        for i, result in enumerate(results):
            self.assertTrue(set(names[:i + 1]) <= result.report["stages"].keys())
            self.assertNotIn(result.next_stage, result.report["stages"])
        self.assertEqual(results[-1].report, report)
        for result in results[:-1]:
            with self.subTest(resume=result.next_stage):
                result.publish(self.checkpoint)
                resumed = worker.inspect(self.sample, self.digest, self.checkpoint, self.trace, resume=True)
                self.assertEqual(resumed.pop("static_retry")["stage"], result.next_stage)
                self.assertEqual(resumed, report)

    def test_interrupted_replace_leaves_previous_result_readable(self):
        replace = Path.replace

        def fail_second_write(temp, target):
            if target.exists():
                raise OSError("interrupted write")
            return replace(temp, target)

        with patch.object(Path, "replace", fail_second_write), self.assertRaises(OSError):
            worker.inspect(self.sample, self.digest, self.checkpoint)
        previous = StageResult.read(self.checkpoint, self.digest)
        self.assertEqual(previous.stage, "strings")
        self.assertNotIn("hashes", previous.report["properties"])

    def interrupted(self, retry=False):
        trace = self.root / "events.json"
        trace.write_text(json.dumps(self.trace), encoding="utf-8")
        run = supervisor._run_worker
        deadlines = []

        def launch(command, directory, deadline):
            deadlines.append(deadline)
            if "--resume" not in command:
                command = command.copy()
                command[command.index("-c") + 1] = CRASH
            return run(command, directory, deadline)

        with (patch("decompai.pipeline.database.prepare", self.prepare),
              patch.object(supervisor, "_run_worker", launch), redirect_stderr(StringIO())):
            report, folder = analyze(self.sample, self.root / "out", trace_path=trace, retry_static=retry)
        self.assertEqual(len(deadlines), 2 if retry else 1)
        self.assertEqual(len(set(deadlines)), 1)
        return report, folder

    def test_process_exit_at_capstone_keeps_previous_findings_in_both_reports(self):
        report, folder = self.interrupted()
        saved = json.loads((folder / "report.json").read_text(encoding="utf-8"))
        self.assertEqual(saved, report)
        self.assertEqual(report["input_status"], "supported")
        self.assertEqual(report["stages"]["static"], "partial")
        self.assertEqual(report["stages"]["disassembly"], "failed")
        self.assertEqual(report["stages"]["threat_classification"], "partial")
        self.assertEqual(report["static_error"]["last_completed"], "imports")
        for stage in ("database_hash", "strings", "properties", "certificates", "external_yara",
                      "trace_events", "headers", "imports"):
            self.assertEqual(report["stages"][stage], "completed")
        self.assertEqual(report["warnings"][0], "parent warning")
        self.assertIn("37", report["warnings"][-1])
        self.assertTrue(report["pe"]["imports"])
        self.assertNotIn("disassembly", report["pe"])
        self.assertEqual(report["properties"]["hashes"]["sha256"], self.digest)
        self.assertEqual(report["properties"]["strings"], report["pe"]["strings"])
        self.assertEqual(report["signature_check"]["status"], "unsigned")
        self.assertEqual([f["rule"] for f in report["findings"]], ["fixture", "TRACE_EVENT"])
        evidence = {e["id"]: e for e in report["evidence"]}
        match, event = [evidence[f["evidence_ids"][0]] for f in report["findings"]]
        self.assertEqual(match["offset"], self.data.index(b"checkpoint-marker"))
        self.assertEqual(event["record_id"], "1")
        self.assertIn("yara", [c["key"] for c in report["heuristic"]["contributions"]])
        self.assertIn("checkpoint-marker", (folder / "findings.txt").read_text(encoding="utf-8"))

    def test_retry_uses_the_same_budget_and_preserves_unique_evidence(self):
        report, _ = self.interrupted(retry=True)
        self.assertEqual(report["static_retry"]["stage"], "disassembly")
        self.assertNotIn("static_error", report)
        self.assertEqual(report["stages"]["disassembly"], "completed")
        self.assertEqual([f["rule"] for f in report["findings"]], ["fixture", "TRACE_EVENT"])
        self.assertEqual(len(report["evidence"]), 2)

    def test_limit_before_headers_preserves_yara_without_assuming_pe_support(self):
        def stop(command, directory, deadline):
            with patch.object(worker, "parse_headers", side_effect=RuntimeError("time limit")):
                worker.inspect(directory / "sample.bin", self.digest, directory / supervisor.RESULT_FILE)

        with (patch("decompai.pipeline.database.prepare", self.prepare),
              patch.object(supervisor, "_run_worker", side_effect=stop) as run, redirect_stderr(StringIO())):
            report, _ = analyze(self.sample, self.root / "out", retry_static=True, sandbox=True)
        run.assert_called_once()
        self.assertEqual(report["stages"]["static"], "partial")
        self.assertEqual(report["stages"]["headers"], "failed")
        self.assertEqual(report["stages"]["context"], "completed")
        self.assertEqual(report["input_status"], "unread")
        self.assertEqual(report["sandbox"]["status"], "skipped")
        self.assertEqual(report["findings"][0]["rule"], "fixture")

    def test_failure_during_properties_keeps_only_bounded_strings(self):
        data = self.data + b"X" * 70000
        self.sample.write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        with patch.object(worker, "inspect_properties", side_effect=RuntimeError("stop")):
            with self.assertRaises(RuntimeError):
                worker.inspect(self.sample, digest, self.checkpoint)
        result = StageResult.read(self.checkpoint, digest)
        self.assertEqual(result.next_stage, "properties")
        self.assertEqual(result.report["input_status"], "unread")
        self.assertEqual(result.report["stages"], {"strings": "partial"})
        self.assertTrue(result.report["limits"])
        preview = result.report["properties"]["strings"][-1]
        self.assertTrue(preview["truncated"])
        self.assertEqual(len(preview["text"]), MAX_STRING_BYTES)

    def test_late_failure_does_not_publish_mutations_or_rerun_completed_checks(self):
        def fail(data, report):
            report["evidence"].clear()
            report["stages"]["code_features"] = "completed"
            raise RuntimeError("stop")

        with patch.object(worker.code_features, "inspect", fail), self.assertRaises(RuntimeError):
            worker.inspect(self.sample, self.digest, self.checkpoint, self.trace)
        result = StageResult.read(self.checkpoint, self.digest)
        self.assertEqual(result.next_stage, "code_features")
        self.assertNotIn("code_features", result.report["stages"])
        self.assertEqual(result.report["evidence"][0]["record_id"], "1")
        with (patch.object(worker, "inspect_properties") as properties,
              patch.object(worker, "CodeIndex") as disassembly):
            resumed = worker.inspect(self.sample, self.digest, self.checkpoint, self.trace, resume=True)
        properties.assert_not_called()
        disassembly.assert_not_called()
        self.assertEqual(resumed["static_retry"]["stage"], "code_features")
        self.assertEqual(resumed["stages"]["code_features"], "completed")

    def test_invalid_or_unrelated_snapshot_does_not_hide_the_original_failure(self):
        def fail(command, directory, deadline):
            (directory / supervisor.RESULT_FILE).write_bytes(payload)
            raise RuntimeError("original failure")

        worker.inspect(self.sample, "a" * 64, self.checkpoint)
        for payload in (b"{", b"[]", self.checkpoint.read_bytes()):
            with (self.subTest(size=len(payload)), patch.object(supervisor, "_run_worker", fail),
                  redirect_stderr(StringIO())):
                report, _ = analyze(self.sample, self.root / "out")
                self.assertEqual(report["input_reason"], "original failure")
                self.assertEqual(report["stages"]["static"], "failed")
                self.assertEqual(report["sha256"], self.digest)
                self.assertNotIn("properties", report)
