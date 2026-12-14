"""Validate, attach and localize sample-bound event records."""
import json
import os
import re
import stat

from ..classifier import BEHAVIORS, add_evidence, add_finding

MAX_TRACE_BYTES = 256 * 1024
MAX_EVENTS = 128
CONTEXT = 2


def read_trace(path):
    flags = (os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
             | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(os.open(path, flags), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("На входе ожидается обычный файл JSON.")
        raw = stream.read(MAX_TRACE_BYTES + 1)
    if len(raw) > MAX_TRACE_BYTES:
        raise ValueError("Файл событий превышает 256 КиБ.")
    try:
        trace = json.loads(raw.decode("utf-8"))
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise ValueError("Ожидается JSON в UTF-8.") from exc
    if not isinstance(trace, dict) or not valid_hash(trace.get("sample_sha256")):
        raise ValueError("В манифесте требуется sample_sha256 из 64 шестнадцатеричных знаков.")
    events = trace.get("events")
    if not isinstance(events, list) or len(events) > MAX_EVENTS:
        raise ValueError(f"Ожидается список events длиной до {MAX_EVENTS}.")
    result = dict(sample_sha256=trace["sample_sha256"].lower(), events=[parse_event(ev) for ev in events])
    if trace.get("backend") == "speakeasy":
        result["backend"] = "speakeasy"
    for key in ("partial", "truncated"):
        if trace.get(key) is True:
            result[key] = True
    if "run_id" in trace:
        result["run_id"] = _text(trace["run_id"], "run_id")
    return result


def valid_hash(value):
    return isinstance(value, str) and bool(re.fullmatch(r"[a-fA-F0-9]{64}", value))


def _text(value, field):
    if not isinstance(value, str) or not 0 < len(value) <= 256:
        raise ValueError(f"Поле события {field} должно содержать от 1 до 256 символов.")
    if "\0" in value or re.search(r"[\ud800-\udfff]", value):
        raise ValueError(f"Недопустимый символ в поле события {field}.")
    return value


def parse_event(ev):
    if not isinstance(ev, dict):
        raise ValueError("Запись в events должна быть объектом.")
    result = {}
    for field in ("source", "record_id", "kind", "subject", "requested_access", "result", "mode",
                  "event_type", "module_name"):
        value = ev.get(field)
        if value is None and field not in ("source", "record_id", "kind"):
            continue
        result[field] = _text(value, field)
    for field in ("pid", "tid", "run", "seq"):
        value = ev.get(field)
        if value is not None:
            if type(value) is not int or not 0 <= value < 2**32:
                raise ValueError(f"Некорректное поле события {field}.")
            result[field] = value
    for field in ("instruction_va", "module_base"):
        value = ev.get(field)
        if value is None:
            continue
        if isinstance(value, str) and re.fullmatch(r"0x[0-9a-fA-F]{1,16}", value):
            value = int(value, 16)
        if type(value) is not int or not 0 <= value < 2**64:
            raise ValueError(f"Поле {field} должно содержать 64-битный адрес.")
        result[field] = value
    module = ev.get("module_sha256")
    if module is not None:
        if not valid_hash(module):
            raise ValueError("Некорректный module_sha256.")
        result["module_sha256"] = module.lower()
    return result


def context_rows(block, index):
    return block[max(0, index - CONTEXT):index + CONTEXT + 1]


def trace_site(ev, digest, lines_for):
    """Resolve only exact decoded instruction starts in the identified module."""
    va, base = ev.get("instruction_va"), ev.get("module_base")
    if va is None:
        return [], "У события отсутствует адрес инструкции."
    if ev.get("provenance") == "emulation" and not ev.get("pid"):
        return [], "У события эмулятора отсутствует PID."
    if not digest or ev.get("module_sha256") != digest:
        return [], "SHA-256 загруженного модуля не совпал с SHA-256 образца или отсутствует."
    if base is None or va < base:
        return [], "Загрузочная база модуля отсутствует или превышает VA инструкции."
    rva = va - base
    lines = lines_for(rva)
    if not lines:
        return [], "VA не соответствует восстановленному началу инструкции в файле."
    origin = ("Карта памяти Speakeasy указывает на образец." if ev.get("provenance") == "emulation"
              else "SHA-256 модуля в журнале совпадает с SHA-256 образца.")
    return [dict(rva=rva, relation="trace_ip", lines=lines,
                 explanation=f"{origin} VA 0x{va:x} − база 0x{base:x} = RVA 0x{rva:x}.")], ""


def attach_trace(report, trace, *, channel="trace"):
    """Attach sample-bound observations and their optional instruction coordinates."""
    if report["sha256"] != trace["sample_sha256"]:
        raise ValueError("Манифест событий относится к другому EXE (SHA-256).")
    attached = []
    for ev in trace["events"]:
        # A replay of an exported emulator trace is still an emulated observation.
        emulated = (channel == "sandbox" or trace.get("backend") == "speakeasy"
                    or ev["source"].casefold() == "speakeasy")
        provenance = "emulation" if emulated else "external_telemetry"
        details = {k: v for k, v in ev.items() if k not in ("source", "kind")}
        if trace.get("run_id"):
            details["run_id"] = trace["run_id"]
        if trace.get("partial") or trace.get("truncated"):
            details["partial"] = True
        fact = BEHAVIORS.get(ev["kind"], ev["kind"])
        ref = add_evidence(report, ev["source"], fact, type="event", behavior=ev["kind"],
                           sample_sha256=report["sha256"], provenance=provenance, channel=channel, **details)
        attached.append(report["evidence"][-1])
        rule = "SANDBOX_EVENT" if channel == "sandbox" else "TRACE_EVENT"
        description = "Наблюдение в эмуляторе Speakeasy." if emulated else "Данные из приложенной записи."
        if details.get("partial"):
            description += " Журнал неполный."
        add_finding(report, rule, "observation", description,
                    [ref], source=ev["source"], scope="observations", provenance=provenance,
                    strength="информационная")
    return attached
