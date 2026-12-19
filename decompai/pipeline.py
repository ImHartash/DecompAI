"""Shared analysis pipeline for the CLI and the local web interface."""
import sys
import tempfile
import uuid
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from . import __version__, call_graph, database, ghidra, heuristics
from .classifier import add_evidence, add_finding, classify, decide
from .static_analysis.pe import locate
from .correlation.observations import correlate
from .correlation.trace import read_trace
from .dynamic_analysis import sandbox_status
from .report_store import ReportStore
from .reporting import safe
from .static_analysis import context_checks, threats
from .static_analysis.stages import StageResult
from .static_analysis.supervisor import RESULT_FILE, parse_in_worker, snapshot


def dependency_versions():
    """Report installed versions; a source checkout has no distribution metadata."""
    versions = {}
    for name in ("decompai", "pefile", "yara-python", "capstone"):
        try:
            versions[name] = version(name)
        except PackageNotFoundError:
            versions[name] = __version__ if name == "decompai" else "unknown"
    return versions


def _run_emulation(sample, out, report, blocks=()):
    """Run the opt-in sandbox, attach its observations and return its summary."""
    if (report.get("input_status") != "supported"
            or report.get("pe", {}).get("architecture") not in ("x86", "AMD64")):
        return dict(status="skipped", requested=True,
                    reason="Песочница поддерживает только нативные PE x86/x64.")
    from .correlation.sandbox import attach_sandbox
    from .sandbox.backend import SandboxError, SandboxOptions
    from .sandbox.emulator import run_sandbox
    from .sandbox.normalize import anti_analysis
    try:
        result = run_sandbox(sample, out, SandboxOptions())
    except (SandboxError, ValueError, OSError) as exc:
        message = safe(exc)
        return dict(status="failed", requested=True, partial=False,
                    execution_started=False, data_status="insufficient",
                    anti_analysis=anti_analysis({}, [], {}, 0, 0.0, started=False),
                    reason="Песочница не запустилась: " + message
                           + " Недостаточно данных о выполнении программы.",
                    errors=[{"type": "sandbox_failure", "message": message}])
    except Exception as exc:  # Optional emulator must not hide the static report.
        message = safe("%s: %s" % (type(exc).__name__, exc))
        return dict(status="failed", requested=True, partial=False,
                    execution_started=False, data_status="insufficient",
                    anti_analysis=anti_analysis({}, [], {}, 0, 0.0, started=False),
                    reason="Песочница не запустилась: " + message
                           + " Недостаточно данных о выполнении программы.",
                    errors=[{"type": "sandbox_failure", "message": message}])
    sandbox = dict(result.report)
    sandbox["requested"] = True
    status = sandbox.get("status")
    errors = [item for item in sandbox.get("errors") or [] if isinstance(item, dict)]
    detail = (errors[0].get("message") or errors[0].get("type")) if errors else ""
    limit = sandbox.get("execution_limit") or {}
    if status == "limit":
        reason = "Песочница Speakeasy остановлена по лимиту"
        if limit.get("type"):
            reason += " " + safe(limit["type"])
        if limit.get("limit") is not None:
            reason += " (значение %s)" % limit["limit"]
        if limit.get("api"):
            reason += ", последний API: " + safe(limit["api"])
        sandbox["reason"] = reason + "; результаты частичные."
    elif status == "completed" and sandbox.get("data_status") == "insufficient":
        sandbox["reason"] = "Эмуляция завершилась, но данных о выполнении программы нет."
    elif status == "completed":
        sandbox["reason"] = "Песочница Speakeasy завершила эмуляцию."
    else:
        reason = ("Песочница завершилась со статусом "
                  + safe(status or "unknown")
                  + ("." if not detail else ": " + safe(detail)))
        if sandbox.get("data_status") == "insufficient":
            reason += " Недостаточно данных о выполнении программы."
        sandbox["reason"] = reason
    attach_sandbox(report, sandbox, result, blocks)
    return sandbox


def _merge_static(report, parsed):
    parsed["warnings"] = report["warnings"] + parsed["warnings"]
    parsed["limits"] = report["limits"] + parsed["limits"]
    parsed["stages"] = {**report["stages"], **parsed["stages"]}
    report.update(parsed)


def _recover_static(report, directory, error):
    checkpoint = StageResult.recover(directory / RESULT_FILE, report["sha256"])
    if checkpoint is None:
        report["input_reason"] = str(error)
        report["stages"]["static"] = "failed"
        return
    _merge_static(report, checkpoint.report)
    report["static_error"] = dict(stage=checkpoint.next_stage, last_completed=checkpoint.stage,
                                  reason=str(error))
    stages = report["stages"]
    stages["static"] = "partial"
    if checkpoint.next_stage:
        stages[checkpoint.next_stage] = "failed"
    coverage = (f"Статический анализ прерван на этапе {checkpoint.next_stage}."
                if checkpoint.next_stage else "Процесс завершился со сбоем после последнего этапа.")
    report["warnings"].append(str(error))
    report["input_reason"] = (report["input_reason"] + " " + coverage).strip()


def analyze(path, out, static_only=False, trace_path=None, *, display_name=None, deep=False,
            sandbox=False, ghidra_session=None, retry_static=False):
    run_id = uuid.uuid4().hex
    report = dict(schema_version=1, run_id=run_id, filename=display_name or path.name,
                  sha256=None, size=None, pe={}, warnings=[], limits=[],
                  input_status="unread", input_reason="", evidence=[], findings=[], stages={},
                  versions=dependency_versions())
    with tempfile.TemporaryDirectory(prefix="decompai-") as tmp:
        directory = Path(tmp)
        sample = directory / "sample.bin"
        try:
            report["sha256"], report["size"] = snapshot(path, sample)
            trace = None
            if trace_path is not None:
                try:
                    candidate = read_trace(trace_path)
                    if candidate["sample_sha256"] != report["sha256"]:
                        raise ValueError("SHA-256 образца в манифесте относится к другому файлу.")
                    trace = candidate
                except (ValueError, OSError) as exc:
                    report["trace_error"] = str(exc)
            database.prepare(report, directory)
            parsed = parse_in_worker(sample, report["sha256"], directory, trace,
                                     retry=retry_static, trace_blocks=sandbox)
            _merge_static(report, parsed)
        except (OSError, ValueError, RuntimeError) as exc:
            _recover_static(report, directory, exc)
            print("Статический анализ: " + safe(exc), file=sys.stderr)
        blocks = report.pop("_trace_blocks", [])
        ghidra.analyze(sample, report, directory, requested=deep, session=ghidra_session)
        call_graph.annotate(report, version=heuristics.VERSION)
        if sandbox:
            report["sandbox"] = _run_emulation(sample, out, report, blocks)
    stages = report["stages"]
    if "static" not in stages:
        if report["input_status"] == "supported":
            stages["static"] = "partial" if "partial" in stages.values() or "failed" in stages.values() else "completed"
        else:
            stages["static"] = stages.get("headers", "failed")
    if sandbox:
        stages["sandbox"] = report["sandbox"]["status"]
    database.apply_hash_match(report)
    if report["sha256"]:
        database.match_certificates(report)
    context_checks.inspect(report)
    threats.inspect(report)
    correlate(report)
    _finalize(report, sandbox, static_only)
    return report, ReportStore(out).save(report)


def _finalize(report, sandbox, static_only):
    classify(report)
    report["heuristic"] = heuristics.score(report)
    report["verdict"], report["route"], report["reason"] = decide(report)
    if not sandbox:
        report["sandbox"] = sandbox_status(report["route"], static_only)
        report["stages"]["sandbox"] = report["sandbox"]["status"]


def _append_yara(report, matches):
    """Attach worker findings without changing IDs already used by the shared report."""
    report["stages"]["external_yara"] = matches["stages"]["external_yara"]
    report["warnings"].extend(matches["warnings"])
    report["limits"].extend(matches["limits"])
    refs = {}
    for item in matches["evidence"]:
        original = item.pop("id")
        if "offset" in item:
            item.update(locate(item["offset"], report["pe"].get("sections", [])))
        refs[original] = add_evidence(report, **item)
    for finding in matches["findings"]:
        finding.pop("id")
        evidence = [refs[key] for key in finding.pop("evidence_ids")]
        add_finding(report, refs=evidence, **finding)


def supplement_indicators(report, body):
    """Complete an unconfigured server's quick report against the client's indicator DB."""
    if report.get("database", {}).get("status") != "disabled":
        return
    stages = report["stages"]
    if any(key in stages for key in ("database_hash", "external_yara", "certificate_lookup")):
        return
    with tempfile.TemporaryDirectory(prefix="decompai-indicators-") as tmp:
        directory = Path(tmp)
        database.prepare(report, directory)
        if report["database"]["status"] == "disabled":
            return
        report["indicator_source"] = "local"
        if (directory / "external.yarc").is_file():
            try:
                sample = directory / "sample.bin"
                sample.write_bytes(body)
                matches = parse_in_worker(sample, report["sha256"], directory, yara_only=True)
                _append_yara(report, matches)
            except (OSError, RuntimeError, ValueError):
                stages["external_yara"] = "failed"
                report["warnings"].append("Не удалось выполнить локальную проверку YARA.")
    database.apply_hash_match(report)
    database.match_certificates(report)
    if stages.get("static") == "completed" and stages.get("external_yara") in ("failed", "partial"):
        stages["static"] = "partial"
    _finalize(report, sandbox=False, static_only=False)
