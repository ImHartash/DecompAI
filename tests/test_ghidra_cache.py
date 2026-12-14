"""Cache hits must avoid Ghidra, preserve coverage and remain version scoped."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import psycopg

from decompai import ghidra
from decompai.database import ghidra_cache
from decompai.ghidra.projects import ProjectSession


def export(digest="a" * 64, rva=None):
    result = dict(sample_sha256=digest, export_complete=True, process_completed=True,
                  status="completed", reason="Готово", limits=[], elapsed_seconds=18,
                  functions=[dict(name="entry", rva=4096, calls=[])])
    if rva is not None:
        result["requested_rva"] = rva
        result["functions"] = [dict(name="function", rva=rva, assembly=[dict(rva=rva, asm="RET")], decompiled="return;")]
    return result


def report():
    return dict(sha256="a" * 64, pe=dict(architecture="x86"), stages={}, warnings=[], limits=[])


class CacheTests(unittest.TestCase):
    def test_completed_and_bounded_partial_exports_only(self):
        value = export()
        self.assertTrue(ghidra_cache.valid(value, "a" * 64, None))
        value.update(status="partial", limits=["Часть вызовов не разрешена статически"])
        self.assertTrue(ghidra_cache.valid(value, "a" * 64, None))
        for fields in [dict(status="timeout"), dict(process_completed=False), dict(export_complete=False),
                       dict(sample_sha256="b" * 64), dict(error="Failed"), dict(functions=[{}])]:
            with self.subTest(fields=fields):
                self.assertFalse(ghidra_cache.valid(dict(value, **fields), "a" * 64, None))
        code = export(rva=4096)
        self.assertTrue(ghidra_cache.valid(code, "a" * 64, 4096))
        self.assertFalse(ghidra_cache.valid(code, "a" * 64, 8192))
        self.assertFalse(ghidra_cache.valid(dict(code, status="partial"), "a" * 64, 4096))

    def test_hit_skips_launcher_and_preserves_partial_coverage(self):
        cached = export()
        cached.update(status="partial", limits=["Неразрешённые вызовы"], reason="Частичный разбор")
        with tempfile.TemporaryDirectory() as tmp, \
             patch.object(ghidra, "availability", return_value=dict(available=True, version="test")), \
             patch.object(ghidra, "configuration", return_value=(Path(tmp), "")), \
             patch.object(ghidra_cache, "load", return_value=(cached, "hit")), \
             patch.object(ghidra, "supervise") as runner:
            r = report()
            ghidra.analyze(Path(tmp) / "sample.bin", r, Path(tmp), requested=True)
            runner.assert_not_called()
            self.assertEqual(r["ghidra"]["functions"], cached["functions"])
            self.assertEqual(r["ghidra"]["cache"]["status"], "hit")
            self.assertEqual(r["ghidra"]["cache"]["original_elapsed_seconds"], 18)
            self.assertEqual(r["stages"]["ghidra"], "partial")
            self.assertTrue(r["warnings"])
            self.assertEqual(r["limits"], ["Ghidra: Неразрешённые вызовы"])

    def test_database_failure_runs_fresh_analysis(self):
        def run(command, directory, env, log):
            (directory / "ghidra.json").write_text(json.dumps(export()))
            return "completed", ""
        with tempfile.TemporaryDirectory() as tmp, \
             patch.object(ghidra, "availability", return_value=dict(available=True, version="test")), \
             patch.object(ghidra, "configuration", return_value=(Path(tmp), "")), \
             patch.object(ghidra_cache, "connect", side_effect=psycopg.OperationalError), \
             patch.object(ghidra_cache, "configuration", return_value={}), \
             patch.object(ghidra, "supervise", side_effect=run) as runner:
            r = report()
            ghidra.analyze(Path(tmp) / "sample.bin", r, Path(tmp), requested=True)
            runner.assert_called_once()
            self.assertEqual(r["ghidra"]["status"], "completed")
            self.assertEqual(r["ghidra"]["cache"]["status"], "unavailable")
            self.assertTrue(r["warnings"])

    def test_engine_and_script_changes_invalidate_key(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(ghidra, "SCRIPTS", Path(tmp)):
            script = Path(tmp) / "Export.java"
            script.write_text("version one")
            first = ghidra.analyzer_key("12.2")
            self.assertNotEqual(first, ghidra.analyzer_key("12.3"))
            script.write_text("version two")
            self.assertNotEqual(first, ghidra.analyzer_key("12.2"))


class ProjectTests(unittest.TestCase):
    def setUp(self):
        self.session = ProjectSession()
        self.addCleanup(self.session.close)
        self.commands = []
        self.version = dict(available=True, version="12.2")
        for mock in (patch.object(ghidra, "availability", return_value=self.version),
                     patch.object(ghidra, "configuration", return_value=(Path("/configured"), "")),
                     patch.object(ghidra, "supervise", side_effect=self.launch),
                     patch.object(ghidra_cache, "load", return_value=(None, "disabled"))):
            self.addCleanup(mock.stop)
            mock.start()

    def launch(self, command, directory, env, log, **kwargs):
        self.commands.append(command)
        project = Path(command[1])
        if "-import" in command:
            (project / "analysis.gpr").write_bytes(b"project")
            (project / "analysis.rep").mkdir()
        log.write_text("headless")
        (directory / "ghidra.json").write_text(json.dumps(self.output))
        return "completed", ""

    def analyze(self, rva=None, run_id="1", digest="a" * 64, **fields):
        r = dict(report(), sha256=digest, run_id=run_id)
        self.output = dict(export(digest, rva), **fields)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ghidra.analyze(root / "sample.bin", r, root, requested=True, function_rva=rva,
                           session=self.session)
        return r["ghidra"]

    def test_graph_then_two_functions_imports_only_once(self):
        self.analyze(limits=["Unresolved calls"])
        for address in (4096, 8192):
            result = self.analyze(address)
            self.assertTrue(result["cache"]["project_reused"])
            self.assertEqual(result["functions"][0]["rva"], address)
        first, *reads = self.commands
        self.assertIn("-import", first)
        self.assertNotIn("-deleteProject", first)
        for command in reads:
            self.assertEqual(command[1], first[1])
            self.assertEqual(command[command.index("-process") + 1], "sample.bin")
            self.assertTrue({"-noanalysis", "-readOnly"} <= set(command))
            self.assertFalse({"-import", "-preScript", "-deleteProject"} & set(command))
        self.session.close()
        self.assertFalse(Path(first[1]).exists())

    def test_default_does_not_retain_a_project(self):
        self.session = None
        self.analyze()
        self.analyze(4096)
        for command in self.commands:
            self.assertIn("-import", command)
            self.assertIn("-deleteProject", command)
            self.assertFalse(Path(command[1]).exists())

    def test_database_hit_defers_import_to_first_uncached_function(self):
        with patch.object(ghidra_cache, "load", return_value=(export(), "hit")):
            self.assertEqual(self.analyze()["cache"]["status"], "hit")
        self.assertFalse(self.commands)
        self.assertFalse(self.analyze(4096)["cache"]["project_reused"])
        self.assertTrue(self.analyze(8192)["cache"]["project_reused"])

    def test_report_digest_and_analyzer_each_invalidate_the_project(self):
        self.analyze()
        self.analyze(4096, run_id="2")
        self.analyze(4096, run_id="2", digest="b" * 64)
        self.version["version"] = "12.3"
        self.analyze(8192, run_id="2", digest="b" * 64)
        self.assertEqual(len(self.commands), 4)
        self.assertTrue(all("-import" in command for command in self.commands))
        self.assertTrue(all(not Path(command[1]).exists() for command in self.commands[:-1]))

    def test_idle_oversize_and_incomplete_projects_are_removed(self):
        with patch("decompai.ghidra.projects.IDLE_SECONDS", 0):
            self.analyze()
            self.session.expire()
            self.assertFalse(Path(self.commands[-1][1]).exists())
        with patch("decompai.ghidra.projects.MAX_PROJECT_BYTES", 1):
            self.assertEqual(self.analyze()["status"], "completed")
            self.assertFalse(Path(self.commands[-1][1]).exists())
        for fields in (dict(analysis_timed_out=True, limits=["timeout"]), dict(export_complete=False)):
            self.assertEqual(self.analyze(**fields)["status"], "partial")
            self.assertFalse(Path(self.commands[-1][1]).exists())

    def test_timeout_keeps_partial_assembly_without_another_launch(self):
        self.analyze()
        def interrupted(command, directory, env, log):
            self.launch(command, directory, env, log)
            return "timeout", "timeout"
        with patch.object(ghidra, "supervise", side_effect=interrupted) as runner:
            result = self.analyze(4096, export_complete=False)
            runner.assert_called_once()
        self.assertEqual(result["status"], "partial")
        self.assertTrue(result["functions"][0]["assembly"])
        self.assertFalse(Path(self.commands[-1][1]).exists())

    def test_broken_project_is_discarded_before_retry_with_remaining_budget(self):
        self.analyze()
        original = Path(self.commands[0][1])
        def broken_read(command, directory, env, log, **kwargs):
            output = directory / "ghidra.json"
            if "-process" in command:
                output.write_text(json.dumps(export("b" * 64, 4096)))
                return "completed", ""
            self.assertFalse(output.exists())
            self.assertFalse(original.exists())
            self.assertTrue(0 < kwargs["timeout"] <= ghidra.SECONDS)
            return self.launch(command, directory, env, log, **kwargs)
        with patch.object(ghidra, "supervise", side_effect=broken_read) as runner:
            result = self.analyze(4096)
            self.assertEqual(runner.call_count, 2)
        self.assertEqual(result["sample_sha256"], "a" * 64)
        self.assertFalse(result["cache"]["project_reused"])
        self.assertTrue(self.analyze(8192)["cache"]["project_reused"])
