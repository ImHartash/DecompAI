"""Join observed instructions to static evidence and evaluate scoped sequences."""
import ntpath
from collections import defaultdict

from ..classifier import add_finding


def correlate(report):
    events = [ev for ev in report["evidence"] if ev["type"] == "event"
              and ev.get("sample_sha256") == report["sha256"] and ev.get("asm_sites")]
    if not events:
        return
    instructions, imports, functions = defaultdict(list), defaultdict(list), defaultdict(set)
    for ev in report["evidence"]:
        if ev.get("provenance") != "static" or ev.get("rva") is None:
            continue
        if ev["type"] == "instruction":
            instructions[ev["rva"]].append(ev["id"])
        elif ev["source"] == "pe.import":
            imports[ev["rva"]].append(ev["id"])
    calls = {call["rva"]: call for call in report["pe"].get("import_calls", [])}
    deep = report.get("ghidra", {})
    if (deep.get("status") in ("completed", "partial")
            and deep.get("sample_sha256", report["sha256"]) == report["sha256"]):
        for fn in deep.get("functions", []):
            for call in fn.get("calls", []):
                functions[call["rva"]].add(fn["rva"])
    for ev in events:
        site = ev["asm_sites"][0]
        rva = site["rva"]
        row = next(line for line in site["lines"] if line["rva"] == rva)
        ev.update(rva=rva, offset=row["offset"], section=row["section"])
        refs = list(instructions[rva])
        if rva in calls:
            call = calls[rva]
            ev["import_call"] = call["dll"] + "!" + call["name"]
            refs.extend(imports[call["iat_rva"]])
        if len(functions[rva]) == 1:
            ev["function_rva"] = next(iter(functions[rva]))
        if refs:
            ev["static_evidence_ids"] = refs
    _write_launch(report, events)


def _write_launch(report, events):
    """A path match is a triage lead, not proof of file identity or intent."""
    writes = {}
    for ev in events:
        if not ev.get("run_id") or not ev.get("pid") or ev.get("seq") is None:
            continue
        subject = ev.get("subject", "")
        path = ntpath.normcase(subject)
        if (len(path) >= 256 or not path.endswith(".exe") or not ntpath.isabs(path)
                or not ntpath.splitdrive(path)[0]):
            continue
        key = (ev["provenance"], ev["channel"], ev["source"], ev["run_id"], ev.get("run"), ev["pid"],
               ev["module_sha256"], ev["module_base"], path)
        action = (ev["behavior"], ev.get("mode"))
        if action in (("file_change", "delete"), ("file_change", "create")):
            writes.pop(key, None)
            continue
        result = ev.get("result", "").casefold()
        if result not in ("", "ok", "success"):
            try:
                if int(result, 0) <= 0:
                    continue
            except ValueError:
                continue
        if action == ("file_change", "write"):
            writes[key] = ev
            continue
        if action != ("process_create", "create"):
            continue
        write = writes.pop(key, None)
        if not write or write["seq"] >= ev["seq"] or write["record_id"] == ev["record_id"]:
            continue
        emulated = ev["provenance"] == "emulation"
        origin = "В эмуляторе" if emulated else "Во внешнем журнале"
        add_finding(report, "OBSERVED_WRITE_LAUNCH", "behavior",
                    f"{origin} процесс {ev['pid']} записал EXE и затем запустил программу по тому же пути. "
                    "Так могут действовать и установщики. Содержимое файла между действиями не сверялось.",
                    [write["id"], ev["id"]], category="dropper", subject=subject,
                    provenance=ev["provenance"], strength="низкая" if emulated else "средняя",
                    capability_labels=["запись EXE", "запуск по тому же пути"])
