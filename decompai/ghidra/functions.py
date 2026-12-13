"""On-demand function code, scoped to a saved analysis and a verified upload."""
import re

from . import analyze
from ..report_store import ReportStore
from ..static_analysis.supervisor import snapshot


def load_request(out, run_id, address):
    if not re.fullmatch(r"0x[0-9a-fA-F]{1,8}", address):
        raise ValueError("Некорректный идентификатор отчёта или RVA функции.")
    report = ReportStore(out).snapshot(run_id)
    rva = int(address, 16)
    deep = report.get("ghidra", {})
    candidates = [fn.get("rva") for fn in deep.get("functions", [])]
    candidates.extend(node.get("rva") for node in deep.get("call_graph", {}).get("nodes", [])
                      if node.get("kind") != "api")
    if report.get("pe", {}).get("architecture") not in ("x86", "AMD64") or rva not in candidates:
        raise ValueError("Выберите внутреннюю функцию из углублённого отчёта.")
    return report, rva


def decompile(upload, report, rva, directory, out, *, ghidra_session=None):
    sample = directory / "sample.bin"
    digest, _ = snapshot(upload, sample)
    # Direct callers may reuse the original snapshot across several requests.
    store = ReportStore(out)
    current = store.view(report["run_id"])
    if digest != report["sha256"] or digest != current["sha256"]:
        raise ValueError("SHA-256 файла не совпадает с исходным отчётом. Загрузите исходный файл.")
    cached = current["ghidra"].get("function_details", {}).get(str(rva))
    if cached and cached.get("status") == "completed":
        return cached
    partial = dict(run_id=report["run_id"], sha256=digest, pe=current["pe"], stages={}, warnings=[], limits=[])
    analyze(sample, partial, directory, requested=True, function_rva=rva, session=ghidra_session)
    view = store.add_artifact(report["run_id"], "function", str(rva), partial["ghidra"])
    return view["ghidra"]["function_details"][str(rva)]
