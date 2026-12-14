"""Versioned, additive triage score. Points are not a probability of malware."""
import re
from dataclasses import dataclass

from .call_graph import CALL_GROUPS, CALL_LABELS, annotate
from .static_analysis.threats import CAPABILITY_RULES

VERSION = "6"
WRITE_LAUNCH_WEIGHTS = {"emulation": 10, "external_telemetry": 20}
# Common import combinations also occur together in ordinary development tools.
COMMON_API = {"memory_loader", "api_staging", "process_inspection", "crypto_files", "anti_debug"}
LEVELS = ("elevated", "high", "very_high")


@dataclass(frozen=True)
class RatingProfile:
    api_percent: int = 100
    yara_minimum: int = 30
    thresholds: tuple = (20, 40, 70)

    def weight(self, key, points):
        if key in COMMON_API:
            return (points * self.api_percent + 50) // 100
        if key == "yara" and points == 30:
            return self.yara_minimum
        return points

    def level(self, points):
        if points is None:
            return "unavailable"
        return ("low", *LEVELS)[sum(points >= cutoff for cutoff in self.thresholds)]


BASELINE = RatingProfile()
# Offline comparison only. The family-held-out evaluation did not justify deployment.
PILOT = RatingProfile(api_percent=50, yara_minimum=25, thresholds=(40, 50, 60))

# Normalized Windows sensor records supplied via --trace, scoped to sample_sha256.
TRACE_WEIGHTS = {
    "fileless_executable_module": (45, "Исполняемый модуль без файла"),
    "system_name_outside_windows": (45, "Системное имя вне каталога Windows"),
    "office_spawned_shell": (40, "Word или Excel запустил оболочку"),
    "encoded_powershell_launch": (35, "Запуск PowerShell с закодированной командой"),
    "running_image_deleted": (30, "Файл работающего процесса удалён"),
    "image_in_temp": (20, "Неподписанная программа во временной папке"),
    "image_in_autostart": (15, "Неподписанная программа в автозагрузке"),
}
# Each bucket contributes once per file, regardless of rule/certificate/function count.
WEIGHTS = {
    "disguise": 35, "system_lookalike": 30, "encoded_command": 35, "system_tool": 15,
    "malwarebazaar": 100, "damaged": 50, "verified": -20,
    "wx": 10, "entry": 10, "packed_code": 10, "yara": 30,
    "certificate": 15, "injection": 30, "memory_loader": 20,
    "crypto_files": 15, "anti_debug": 5,
    "threat_type": 25, "write_launch": min(WRITE_LAUNCH_WEIGHTS.values()),
}
WEIGHTS.update({key: value[0] for key, value in TRACE_WEIGHTS.items()})
WEIGHTS.update({key: value[1] for key, value in CAPABILITY_RULES.items()})
LABELS = {
    **{key: value[1] for key, value in TRACE_WEIGHTS.items()},
    "system_lookalike": "Имя похоже на системное",
    "malwarebazaar": "Точное совпадение SHA-256 в локальной базе MalwareBazaar",
    "damaged": "Дайджест подписи не совпадает с вычисленным",
    "verified": "Цифровая подпись проверена",
    "disguise": "Маскировка расширения файла",
    "encoded_command": "Закодированная команда PowerShell в строках",
    "system_tool": "Подозрительная команда системного инструмента в строках",
    "wx": "Секция одновременно доступна для записи и исполнения",
    "entry": "Необычное расположение точки входа",
    "packed_code": "Высокая энтропия исполняемой секции",
    "yara": "Совпадения специализированных YARA-правил",
    "threat_type": "Сочетание общих признаков типа угрозы",
    "write_launch": "Запись EXE и последующий запуск по тому же пути",
    "certificate": "Сертификат из блок-листа CSCB",
    **CALL_LABELS,
}
LABELS.update({key: value[0] for key, value in CAPABILITY_RULES.items()})
STAGES = {
    "context": "Имя и команды в содержимом",
    "properties": "Свойства содержимого", "headers": "Заголовки PE",
    "imports": "Импорты", "strings": "Строки", "disassembly": "ASM", "ghidra": "Ghidra",
    "threat_classification": "Определение типа угрозы",
    "code_features": "Константы и возможности кода",
}


def add_code_findings(report):
    """Compatibility entry point for analysis of resolved Ghidra calls."""
    annotate(report, version=VERSION)


def resolve_overlaps(buckets):
    """Apply the same replacement rules in production and source ablations."""
    if "encoded_powershell_launch" in buckets:
        buckets.pop("encoded_command", None)
    if "memory_loader" in buckets:
        buckets.pop("api_staging", None)


def score(report, *, profile=BASELINE):
    buckets = {}

    def credit(key, finding_ids=(), facts=(), weight=None, events=()):
        item = buckets.setdefault(key, dict(key=key, label=LABELS[key], points=WEIGHTS[key],
                                            finding_ids=[], facts=[]))
        if weight is not None:
            item["points"] = max(item["points"], weight)
        item["finding_ids"] = list(dict.fromkeys(item["finding_ids"] + list(finding_ids)))
        item["facts"] = list(dict.fromkeys(item["facts"] + list(facts)))[:16]
        if events:
            item.setdefault("evidence_ids", []).extend(ev["id"] for ev in events)
            item["provenance"] = list(dict.fromkeys(item.get("provenance", []) + [ev["provenance"] for ev in events]))

    evidence = {e["id"]: e for e in report.get("evidence", [])}
    signature = report.get("signature_check", {})
    if signature.get("status") == "verified":
        credit("verified", facts=[signature.get("reason", "Authenticode")])
    elif signature.get("digest_mismatch"):
        credit("damaged", facts=["osslsigncode: calculated message digest mismatch"])
    for finding in report.get("findings", []):
        kind, rule = finding["kind"], finding["rule"]
        if kind == "known_sample" and rule == "DATABASE_SHA256" and report.get("database", {}).get("hash_source") == "MalwareBazaar":
            credit("malwarebazaar", [finding["id"]])
        if kind == "observation":
            for ref in finding["evidence_ids"]:
                event = evidence[ref]
                key = event.get("behavior")
                if (rule != "TRACE_EVENT" or event.get("type") != "event"
                        or event.get("provenance") != "external_telemetry" or key not in TRACE_WEIGHTS):
                    continue
                if key in ("image_in_temp", "image_in_autostart") and signature.get("status") != "unsigned":
                    continue
                credit(key, [finding["id"]], [event["source"] + " · " + event["record_id"]], events=[event])
            continue
        if kind == "behavior" and rule == "OBSERVED_WRITE_LAUNCH":
            events = [evidence[ref] for ref in finding["evidence_ids"]]
            origin = finding["provenance"]
            source = "Эмуляция Speakeasy" if origin == "emulation" else "Внешняя телеметрия"
            records = " → ".join(ev["record_id"] for ev in events)
            weight = WRITE_LAUNCH_WEIGHTS[origin]
            credit("write_launch", [finding["id"]],
                   [f"{source} ({weight} баллов) · PID {events[0]['pid']} · {records} · {finding['subject']}"],
                   weight=weight, events=events)
            continue
        if kind in ("information", "test", "known_sample", "behavior"):
            continue
        refs = [evidence[e] for e in finding.get("evidence_ids", []) if e in evidence]
        # Source evidence matters; a third-party rule named PE_WX_SECTION or
        # GHIDRA_INJECTION must not impersonate a local detector.
        if (finding.get("classification_method") == "static-capability-rules"
                and finding.get("source", "").startswith("DecompAI static threat rules v")
                and len(finding.get("capabilities", [])) >= 2
                and any(e["source"] in ("pe.import", "ghidra", "static.code") for e in refs)):
            credit("threat_type", [finding["id"]])
        elif (finding.get("capability_bucket") in CAPABILITY_RULES
              and finding.get("source", "").startswith("DecompAI static threat rules v")
              and any(e["source"] in ("pe.import", "ghidra", "static.code") for e in refs)):
            credit(finding["capability_bucket"], [finding["id"]])
        elif finding.get("context_bucket") in ("disguise", "system_lookalike", "encoded_command", "system_tool") and any(e["source"] == "static.context" for e in refs):
            credit(finding["context_bucket"], [finding["id"]])
        elif rule == "PE_WX_SECTION" and any(e["source"] == "pe.section" for e in refs):
            credit("wx", [finding["id"]])
        elif rule == "PE_ENTRY_LOCATION" and any(e["source"] == "pe.entry" for e in refs):
            credit("entry", [finding["id"]])
        elif any(e["source"] == "certificate_blocklist" for e in refs):
            credit("certificate", [finding["id"]])
        elif finding.get("heuristic_bucket") in CALL_GROUPS and any(e["source"] == "ghidra" for e in refs):
            credit(finding["heuristic_bucket"], [finding["id"]])
        elif (kind == "family_hint" or finding.get("rule_file")) and any(e["source"] == "yara" for e in refs):
            value = finding.get("metadata", {}).get("score", finding.get("score"))
            weight = int(value) if re.fullmatch(r"[+-]?[0-9]{1,9}", str(value)) else 30
            weight = max(30, min(100, weight))
            credit("yara", [finding["id"]], [f"{rule}: {profile.weight('yara', weight)}"], weight=weight)
    pe = (report.get("properties") or {}).get("pe") or {}
    for section in pe.get("sections", []):
        if "X" in section["rights"] and section["raw_size"] >= 4096 and section["entropy"] >= 7.2:
            credit("packed_code", facts=[f"{section['name']} · RVA 0x{section['rva']:x} · энтропия {section['entropy']}"])
    stages = report.get("stages", {})
    checks = dict(STAGES)
    sandbox = report.get("sandbox") or {}
    if sandbox.get("requested"):
        checks["sandbox"] = "Эмуляция Speakeasy"
    if report.get("database", {}).get("status") != "disabled":
        checks.update(external_yara="Внешние YARA", certificate_lookup="Блок-лист сертификатов")
    completed = sum(stages.get(key) == "completed" for key in checks)
    gaps = [label for key, label in checks.items() if stages.get(key) != "completed"]
    constraints = list(dict.fromkeys(report.get("warnings", []) + report.get("limits", [])))
    if sandbox.get("requested"):
        if sandbox.get("data_status") == "insufficient" or sandbox.get("partial"):
            constraints.append(sandbox.get("reason", "Эмуляция дала неполные данные."))
        constraints.extend(sandbox.get("warnings", []))
    if report.get("input_status") != "supported":
        constraints.insert(0, report.get("input_reason") or "Неподдерживаемый тип кода.")
    positive = any(item["points"] > 0 for item in buckets.values())
    available = positive or (report.get("input_status") == "supported" and stages.get("static") == "completed")
    resolve_overlaps(buckets)
    for key, item in buckets.items():
        item["points"] = profile.weight(key, item["points"])
    raw = sum(item["points"] for item in buckets.values())
    points = max(0, min(100, raw)) if available else None
    return dict(version=VERSION, score=points, max_score=100, raw_score=raw, level=profile.level(points),
        profile="baseline" if profile == BASELINE else "pilot" if profile == PILOT else "custom",
        thresholds=dict(zip(LEVELS, profile.thresholds)),
        contributions=list(buckets.values()), coverage=dict(
            completed=completed, total=len(checks), gaps=gaps,
            status="limited" if gaps or constraints else "completed", constraints=constraints[:30]),
        note="Баллы подозрительных признаков, не вероятность заражения. Низкий балл не подтверждает безопасность. "
             "Повторения в одной группе не суммируются; для YARA берётся наибольший вес.")
