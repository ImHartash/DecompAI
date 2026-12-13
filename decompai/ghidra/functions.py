"""On-demand function code, scoped to a saved analysis and a verified upload."""
import json
import re

from . import analyze
from ..reporting import describe
from ..static_analysis.supervisor import snapshot


def load_request(out, run_id, address):
    if not re.fullmatch(r"[a-f0-9]{32}", run_id) or not re.fullmatch(r"0x[0-9a-fA-F]{1,8}", address):
        raise ValueError("Некорректный идентификатор отчёта или RVA функции.")
    report = json.loads((out / run_id / "report.json").read_text(encoding="utf-8"))
    rva = int(address, 16)
    deep = report.get("ghidra", {})
    candidates = [fn.get("rva") for fn in deep.get("functions", [])]
    candidates.extend(node.get("rva") for node in deep.get("call_graph", {}).get("nodes", [])
                      if node.get("kind") != "api")
    if (report.get("run_id") != run_id or report.get("pe", {}).get("architecture") not in ("x86", "AMD64")
            or rva not in candidates):
        raise ValueError("Выберите внутреннюю функцию из углублённого отчёта.")
    return report, rva


def decompile(upload, report, rva, directory, out, *, ghidra_session=None):
    sample = directory / "sample.bin"
    digest, _ = snapshot(upload, sample)
    if digest != report["sha256"]:
        raise ValueError("SHA-256 файла не совпадает с исходным отчётом. Загрузите исходный файл.")
    details = report["ghidra"].setdefault("function_details", {})
    cached = details.get(str(rva))
    if cached and cached.get("status") == "completed":
        return cached
    partial = dict(run_id=report["run_id"], sha256=digest, pe=report["pe"], stages={}, warnings=[], limits=[])
    analyze(sample, partial, directory, requested=True, function_rva=rva, session=ghidra_session)
    result = partial["ghidra"]
    # Keep supplemental code separate: a user request does not re-score the sample
    # or replace the original call graph and its coverage counters.
    details[str(rva)] = result
    destination = out / report["run_id"]
    for name, content in (("report.json", json.dumps(report, ensure_ascii=False, indent=2) + "\n"),
                          ("findings.txt", describe(report))):
        pending = destination / ("." + name + ".tmp")
        pending.write_text(content, encoding="utf-8", errors="backslashreplace")
        pending.replace(destination / name)
    return result
