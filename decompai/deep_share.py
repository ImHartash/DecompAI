"""Portable, bounded Ghidra and Speakeasy results. Never unpack client files."""
import hashlib
import json
import re

MAX_BYTES = 12 * 1024 * 1024
MAX_EVENTS = 5000
RUN = re.compile(r"[a-f0-9]{32}")
GHIDRA = {"status", "reason", "sample_sha256", "process_completed", "export_complete",
          "function_count", "exported_functions", "call_count", "unresolved_calls", "elapsed_seconds",
          "limits", "functions", "call_graph", "function_details", "requested_rva", "version",
          "language", "image_base", "instruction_count", "analysis_timed_out"}
SANDBOX = {"status", "reason", "sha256", "requested", "partial", "data_status", "execution_limit",
           "backend", "runtime_seconds", "event_count", "saved_event_count", "events_truncated",
           "interaction_count", "counts", "anti_analysis", "warnings", "errors", "dropped_files",
           "execution_started", "api_calls", "emulator", "isolation", "limits", "trace_event_count"}
ASSESSMENT = {"verdict", "reason", "heuristic", "classes", "findings", "evidence", "limits", "stages"}


def pick(source, keys):
    return {key: source[key] for key in keys if key in source}


def encode(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False,
                      separators=(",", ":")).encode()


def build(report, base_run_id, out):
    if report.get("server_run_id") or not out:
        return None
    data = dict(sha256=report["sha256"], run_id=report["run_id"], base_run_id=base_run_id,
                assessment=pick(report, ASSESSMENT))
    deep = report.get("ghidra") or {}
    if deep.get("status") in ("completed", "partial") and deep.get("sample_sha256") == report["sha256"]:
        data["ghidra"] = pick(deep, GHIDRA)
        data["ghidra"]["function_details"] = {
            rva: pick(item, GHIDRA - {"function_details"}) for rva, item in deep.get("function_details", {}).items()
            if item.get("status") in ("completed", "partial")
        }
    sandbox = report.get("sandbox") or {}
    if (sandbox.get("requested") and sandbox.get("status") in ("completed", "partial", "limit")
            and sandbox.get("sha256") == report["sha256"] and sandbox.get("data_status") != "insufficient"):
        run = sandbox.get("run_id", "")
        if not RUN.fullmatch(run):
            raise ValueError("Некорректный запуск песочницы.")
        path = out / "sandbox" / run / "events.jsonl"
        with path.open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError("Журнал песочницы превышает 12 МиБ.")
        data["events"] = [json.loads(line) for line in raw.splitlines() if line.strip()]
        data["sandbox"] = pick(sandbox, SANDBOX)
    if "ghidra" not in data and "sandbox" not in data:
        return None
    return data


def check(condition):
    if not condition:
        raise ValueError("Некорректный формат углублённого отчёта.")


def records(items, limit):
    check(isinstance(items, list) and len(items) <= limit and all(isinstance(x, dict) for x in items))
    return items


def validate(data, digest):
    check(isinstance(data, dict) and set(data) <= {
        "sha256", "run_id", "base_run_id", "ghidra", "sandbox", "events", "assessment"})
    check(data["sha256"] == digest and RUN.fullmatch(data["run_id"]) and RUN.fullmatch(data["base_run_id"]))
    assessment = data["assessment"]
    check(isinstance(assessment, dict) and set(assessment) <= ASSESSMENT)
    check(isinstance(assessment.get("verdict", ""), str))
    for finding in records(assessment.get("findings", []), 10000):
        check(isinstance(finding.get("rule"), str) and isinstance(finding.get("description", ""), str))
    records(assessment.get("evidence", []), 10000)
    stages = assessment["stages"]
    check(isinstance(stages, dict) and ("ghidra" in data or "sandbox" in data))
    if "ghidra" in data:
        deep = data["ghidra"]
        check(isinstance(deep, dict) and set(deep) <= GHIDRA and deep["sample_sha256"] == digest)
        check(deep["status"] in ("completed", "partial") and deep["status"] == stages["ghidra"])
        if deep["status"] == "completed":
            check(deep.get("export_complete") is True and not deep.get("limits"))
        check(isinstance(deep.get("limits", []), list) and all(isinstance(s, str) for s in deep.get("limits", [])))
        check(isinstance(deep.get("reason", ""), str))
        functions = records(deep["functions"], 20000)
        for fn in functions:
            check(type(fn["rva"]) is int and isinstance(fn["name"], str))
            records(fn["calls"], 20000)
        graph = deep.get("call_graph", {})
        nodes = records(graph.get("nodes", []), 40000)
        names = {node["id"] for node in nodes}
        check(len(names) == len(nodes))
        for node in nodes:
            check(isinstance(node["id"], str) and isinstance(node["name"], str))
        for edge in records(graph.get("edges", []), 100000):
            check(edge["source"] in names and edge["target"] in names and isinstance(edge["sites"], list))
        details = deep.get("function_details", {})
        check(isinstance(details, dict) and len(details) <= 10000)
        for key, item in details.items():
            check(re.fullmatch(r"[0-9]{1,10}", key) and set(item) <= GHIDRA - {"function_details"}
                  and item["sample_sha256"] == digest and item["requested_rva"] == int(key))
            for fn in records(item["functions"], 1):
                check(fn["rva"] == int(key))
                records(fn.get("assembly", []), 10000)
    if "sandbox" in data:
        sandbox = data["sandbox"]
        check(isinstance(sandbox, dict) and set(sandbox) <= SANDBOX and sandbox["sha256"] == digest)
        check(sandbox["status"] in ("completed", "partial", "limit") and sandbox["requested"] is True
              and sandbox["status"] == stages["sandbox"] and sandbox.get("data_status") != "insufficient")
        check(isinstance(sandbox.get("reason", ""), str))
        events = records(data["events"], MAX_EVENTS)
        check(len(events) == sandbox["saved_event_count"] and sandbox["event_count"] >= len(events))
        for event in events:
            check(isinstance(event.get("type"), str))
        for key in ("errors", "dropped_files"):
            records(sandbox.get(key, []), MAX_EVENTS)
    else:
        check("events" not in data)


def describe(data, raw=None):
    if raw is None:
        raw = encode(data)
    if len(raw) > MAX_BYTES:
        raise ValueError("Углублённый отчёт превышает 12 МиБ. Можно опубликовать только сводку.")
    deep = data.get("ghidra", {})
    return dict(run_id=data["run_id"], base_run_id=data["base_run_id"],
                stages={k: data[k]["status"] for k in ("ghidra", "sandbox") if k in data},
                functions=len(deep.get("functions", [])), code=len(deep.get("function_details", {})),
                events=len(data.get("events", [])), size=len(raw),
                checksum=hashlib.sha256(raw).hexdigest())
