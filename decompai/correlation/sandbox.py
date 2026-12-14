"""Adapt one live Speakeasy journal without reading back files from the output tree."""
from .trace import MAX_EVENTS, attach_trace, context_rows, parse_event, trace_site
from ..sandbox.normalize import build_trace


def attach_sandbox(report, sandbox, result, blocks):
    events = getattr(result, "events", None)
    if (not events or sandbox.get("execution_started") is False
            or sandbox.get("data_status") == "insufficient"
            or sandbox.get("status") in ("unavailable", "skipped")
            or sandbox.get("status") == "failed" and not sandbox.get("partial")):
        return
    digest = report["sha256"]
    emulator = sandbox.get("emulator") or {}
    run_id = sandbox.get("run_id")
    if (not digest or sandbox.get("sha256") != digest
            or emulator.get("sha256") not in (None, digest)
            or not run_id or getattr(result, "run_id", run_id) != run_id):
        sandbox.setdefault("warnings", []).append(
            "События пропущены. Не удалось подтвердить SHA-256 образца или идентификатор запуска.")
        return
    trace = build_trace(digest, events, run_id, limit=MAX_EVENTS, include_api=True)
    trace["partial"] = sandbox.get("partial") or sandbox.get("events_truncated")
    # A --trace replay of this same run is not an independent sensor.
    replay = {e["record_id"]: e for e in report["evidence"]
              if e.get("provenance") == "emulation" and e.get("run_id") == run_id}
    seen = set()
    records = []
    refs = []
    for item in trace["events"]:
        record_id = item["record_id"]
        if record_id in seen:
            continue
        try:
            record = parse_event(item)
        except ValueError:
            sandbox.setdefault("warnings", []).append("Пропущено некорректное событие " + record_id)
            continue
        seen.add(record_id)
        previous = replay.get(record_id)
        if previous and all(previous.get("behavior" if key == "kind" else key) == value
                            for key, value in record.items()):
            refs.append(previous["id"])
        else:
            records.append(record)
    trace["events"] = records
    index = {row["rva"]: (block, i) for block in blocks for i, row in enumerate(block)}

    def lines_for(rva):
        return context_rows(*index[rva]) if rva in index else []

    for ev in attach_trace(report, trace, channel="sandbox"):
        refs.append(ev["id"])
        if emulator.get("pid") is not None and ev.get("pid") != emulator["pid"]:
            sites, reason = [], "PID события не совпал с PID образца или отсутствует."
        else:
            sites, reason = trace_site(ev, digest, lines_for)
        ev["asm_sites"] = sites
        if reason:
            ev["asm_reason"] = reason
    sandbox["evidence_ids"] = refs
    sandbox["evidence_truncated"] = trace["truncated"] or bool(sandbox.get("events_truncated"))
    if trace["truncated"]:
        report["limits"].append(f"В общий отчёт вошло до {MAX_EVENTS} событий Speakeasy.")
