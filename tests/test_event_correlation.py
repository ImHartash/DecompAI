"""Synthetic journals and benign PE controls for the shared evidence pipeline."""
import hashlib
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from decompai import heuristics
from decompai.classifier import add_evidence, classify
from decompai.correlation.observations import correlate
from decompai.correlation.trace import MAX_EVENTS, attach_trace, read_trace
from decompai.pipeline import analyze
from decompai.sandbox.backend import SandboxOptions, SandboxResult
from decompai.sandbox.normalize import build_trace, normalize_report

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
PE = EXAMPLES / "pid.exe"
SHA = hashlib.sha256(PE.read_bytes()).hexdigest()
BASE = 0x180000000
TARGET = r"C:\Test\Setup.exe"


def event(kind, rva, pid=42, path=TARGET, **fields):
    return dict(event=kind, path=path, pos=dict(pid=pid, tid=88, pc=hex(BASE + rva)), **fields)


def journal(*events, status="completed", runs=None):
    raw = dict(sha256=SHA, image_base=BASE, pid=42, path="sample.exe",
               runs=runs or [dict(pid=42, events=list(events),
                                  memory=dict(modules=[dict(name="sample.exe", base=BASE, size=0x3000)]))])
    sandbox, normalized = normalize_report(
        raw, SandboxOptions(), sha256=SHA, filename=PE.name, size=PE.stat().st_size,
        run_id="a"*32, created_at="", backend_version="test", status=status, wall_time=1)
    return SandboxResult(sandbox["run_id"], "", sandbox, normalized)


def sequence():
    return journal(event("file_write", 0x1000, size=32),
                   event("process_create", 0x100a, path=TARGET.lower()))


class EventCorrelationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out = Path(tmp.name)
        env = patch.dict(os.environ, DECOMPAI_DB_CONFIG="")
        env.start()
        self.addCleanup(env.stop)

    def scan(self, result, trace=None):
        with patch("decompai.sandbox.emulator.run_sandbox", return_value=result):
            return analyze(PE, self.out, sandbox=True, trace_path=trace)

    def save_trace(self, trace):
        path = self.out / "trace.json"
        path.write_text(json.dumps(trace), encoding="utf-8")
        return path

    def test_partial_run_relocated_instruction_and_static_links(self):
        result = journal(event("api", 0x1004, api_name="kernel32.GetCurrentProcessId"),
                         event("file_create", 0x1005), status="limit")

        def deep(sample, report, directory, **kwargs):
            report["ghidra"] = dict(status="completed", functions=[
                dict(name="entry", rva=0x1000, calls=[dict(rva=0x1004, external=False)])])
            add_evidence(report, "ghidra", "test call", type="instruction", rva=0x1004)
            add_evidence(report, "pe.import", "test import", type="data", rva=0x20a0)

        with patch("decompai.pipeline.ghidra.analyze", deep):
            report, directory = self.scan(result)
        self.assertEqual(json.loads((directory / "report.json").read_text()), report)
        self.assertNotIn("_trace_blocks", report)
        self.assertTrue(report["sandbox"]["partial"])
        static, imp, observed, middle = report["evidence"]
        self.assertEqual(static["provenance"], "static")
        self.assertEqual(observed["provenance"], "emulation")
        self.assertTrue(observed["partial"])
        self.assertEqual(observed["static_evidence_ids"], [static["id"], imp["id"]])
        self.assertEqual(observed["run_id"], result.run_id)
        self.assertEqual(observed["sample_sha256"], SHA)
        self.assertEqual(observed["module_sha256"], SHA)
        self.assertEqual(observed["module_base"], BASE)
        self.assertEqual([observed[k] for k in ("pid", "tid", "run", "seq")], [42, 88, 0, 1])
        self.assertEqual(observed["instruction_va"], BASE + 0x1004)
        self.assertEqual(observed["rva"], 0x1004)
        self.assertEqual(observed["function_rva"], 0x1000)
        self.assertEqual(observed["asm_sites"][0]["lines"][-1]["offset"], 0x404)
        self.assertEqual(middle["asm_sites"], [])
        self.assertNotIn("rva", middle)
        self.assertEqual(report["sandbox"]["evidence_ids"], [observed["id"], middle["id"]])
        self.assertFalse(report["classes"])
        self.assertEqual(report["heuristic"]["score"], 0)

    def test_live_and_replayed_emulation_keep_strength_and_exact_evidence(self):
        result = sequence()
        trace = self.save_trace(build_trace(SHA, result.events, result.run_id))
        live, folder = self.scan(result)
        replay, _ = analyze(PE, self.out, trace_path=trace)
        combined, _ = self.scan(result, trace)
        for report in (live, replay, combined):
            self.assertEqual(len(report["evidence"]), 2)
            self.assertTrue(all(ev["provenance"] == "emulation" for ev in report["evidence"]))
            hypothesis, = report["classes"]
            self.assertEqual((hypothesis["category"], hypothesis["confidence"]), ("dropper", "низкая"))
            finding = report["findings"][-1]
            self.assertEqual(finding["rule"], "OBSERVED_WRITE_LAUNCH")
            self.assertEqual(finding["evidence_ids"], [ev["id"] for ev in report["evidence"]])
            contribution, = report["heuristic"]["contributions"]
            self.assertEqual(contribution["points"], 10)
            self.assertEqual(contribution["provenance"], ["emulation"])
            self.assertEqual(contribution["evidence_ids"], finding["evidence_ids"])
            self.assertEqual(contribution["finding_ids"], hypothesis["finding_ids"])
            self.assertEqual(report["verdict"], "требует проверки")
            self.assertIn(finding["id"], report["reason"])
        text = (folder / "findings.txt").read_text(encoding="utf-8")
        for value in ("Эмуляция Speakeasy", "PID: 42", result.run_id, "SB-00001", "SB-00002",
                      "instruction_va=0x180001000", TARGET):
            self.assertIn(value, text)

    def test_external_telemetry_scores_once_and_does_not_merge_with_sandbox(self):
        result = sequence()
        trace = build_trace(SHA, result.events, "sensor-run")
        trace.pop("backend")
        for record in trace["events"]:
            record.update(source="sensor", provenance="static")
        report, _ = self.scan(result, self.save_trace(trace))
        self.assertEqual([e["provenance"] for e in report["evidence"]],
                         ["external_telemetry"]*2 + ["emulation"]*2)
        self.assertEqual(report["heuristic"]["raw_score"], 20)
        contribution, = report["heuristic"]["contributions"]
        self.assertCountEqual(contribution["provenance"], ["emulation", "external_telemetry"])
        self.assertEqual(report["classes"][0]["confidence"], "средняя")
        self.assertEqual(len(report["classes"][0]["finding_ids"]), 2)
        for f in report["findings"]:
            if f["kind"] == "behavior":
                self.assertIn(f["evidence_ids"], [["E-0001", "E-0002"], ["E-0003", "E-0004"]])

    def test_non_attributable_records_do_not_prove_a_sequence(self):
        report, _ = self.scan(sequence())
        write, launch = report["evidence"]
        for mutation in (dict(pid=43), dict(run=1), dict(run_id="other"), dict(source="other"),
                         dict(seq=1), dict(record_id=write["record_id"]), dict(subject="setup.exe"),
                         dict(subject=TARGET+"x"), dict(result="failed"), dict(asm_sites=[]),
                         dict(sample_sha256="b"*64), dict(module_base=BASE+1), dict(module_sha256="c"*64)):
            with self.subTest(mutation=mutation):
                report.update(evidence=[write, dict(launch, **mutation)], findings=[])
                correlate(report)
                classify(report)
                self.assertFalse(report["classes"])
                self.assertEqual(heuristics.score(report)["raw_score"], 0)

    def test_wrong_sample_or_no_execution_preserves_static_report(self):
        for fields in (dict(sha256="b"*64), dict(run_id="other"), dict(execution_started=False),
                       dict(data_status="insufficient"), dict(status="failed", partial=False)):
            with self.subTest(fields=fields):
                result = sequence()
                result.report.update(fields)
                report, _ = self.scan(result)
                self.assertEqual(report["evidence"], [])
                self.assertFalse(report["classes"])
                self.assertEqual(report["heuristic"]["score"], 0)

    def test_foreign_process_module_and_missing_pc_remain_unlocalized(self):
        modules = [dict(base=BASE, size=0x3000, name="sample.exe")]
        result = journal(runs=[
            dict(pid=42, events=[event("file_write", 0x1000), event("process_create", 0x100a, pid=43),
                                 dict(event="file_delete", path=TARGET)],
                 memory=dict(modules=modules)),
            dict(pid=43, events=[event("process_create", 0x100a, pid=43)], memory=dict(modules=modules)),
            dict(pid=42, events=[event("process_create", 0x100a)],
                 memory=dict(modules=[dict(modules[0], sha256="d"*64)])),
            dict(pid=42, events=[event("process_create", 0x100a)], memory=dict(modules=modules*2))])
        report, _ = self.scan(result)
        first, *others = report["evidence"]
        self.assertEqual(first["rva"], 0x1000)
        self.assertEqual(len(others), 5)
        self.assertTrue(all(e["asm_reason"] and not e["asm_sites"] for e in others))
        self.assertEqual(others[-2]["module_sha256"], "d"*64)
        self.assertEqual(report["classes"], [])

    def test_failed_calls_are_not_successful_actions_and_journal_is_bounded(self):
        result = journal(*[event("api", 0x1000, api_name="kernel32.CreateProcessW", return_value="0x0")
                           for _ in range(MAX_EVENTS + 2)], event("file_write", 0x100a))
        report, _ = self.scan(result)
        self.assertEqual(len(report["evidence"]), MAX_EVENTS)
        self.assertTrue(report["sandbox"]["evidence_truncated"])
        self.assertEqual(report["evidence"][-1]["behavior"], "file_change")
        self.assertFalse(report["classes"])
        self.assertFalse(report["heuristic"]["contributions"])
        self.assertEqual(report["sandbox"]["event_count"], MAX_EVENTS + 3)

    def test_trace_validation_and_provenance_cannot_be_overridden(self):
        record = dict(source="speakeasy", record_id="one", kind="encoded_powershell_launch",
                      provenance="external_telemetry")
        path = self.save_trace(dict(sample_sha256=SHA, events=[record]))
        report = dict(sha256=SHA, evidence=[], findings=[])
        attach_trace(report, read_trace(path))
        self.assertEqual(report["evidence"][0]["provenance"], "emulation")
        self.assertFalse(heuristics.score(report)["contributions"])
        for bad in (dict(pid=-1), dict(tid=True), dict(run=2**32), dict(seq=[])):
            path = self.save_trace(dict(sample_sha256=SHA, events=[dict(record, **bad)]))
            with self.assertRaises(ValueError):
                read_trace(path)

    @unittest.skipUnless(importlib.util.find_spec("speakeasy"), "Speakeasy не установлен")
    def test_real_benign_file_activity_is_linked_and_unscored(self):
        report, _ = analyze(EXAMPLES / "file.exe", self.out, sandbox=True)
        create = next(e for e in report["evidence"] if e.get("mode") == "create")
        self.assertEqual(create["import_call"].lower(), "kernel32.dll!createfilew")
        self.assertEqual(create["module_sha256"], report["sha256"])
        self.assertEqual(report["heuristic"]["score"], 0)
        self.assertEqual(report["classes"], [])
