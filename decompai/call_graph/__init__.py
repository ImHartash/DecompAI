"""Select functions for review and attach their call graph to a deep report."""
import re
from collections import defaultdict

from ..classifier import add_evidence, add_finding
from .builder import build

CALL_LABELS = {
    "injection": "Вызовы API удалённой памяти и запуска потока в одной функции",
    "memory_loader": "Выделение памяти, изменение защиты и разрешение API в одной функции",
    "crypto_files": "Файловые операции и шифрование в одной функции",
    "anti_debug": "Вызов API проверки отладчика",
}
# All groups must occur in the same function. This does not establish argument
# values, execution order, reachability, or malicious intent.
CALL_GROUPS = {
    "injection": ({"WriteProcessMemory", "NtWriteVirtualMemory"},
                  {"CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx", "RtlCreateUserThread"}),
    "memory_loader": ({"VirtualAlloc", "VirtualAllocEx", "NtAllocateVirtualMemory"},
                      {"VirtualProtect", "VirtualProtectEx", "NtProtectVirtualMemory"},
                      {"GetProcAddress", "LdrGetProcedureAddress"}),
    "crypto_files": ({"CryptEncrypt", "BCryptEncrypt"}, {"WriteFile", "NtWriteFile"},
                     {"FindFirstFileA", "FindFirstFileW", "FindFirstFileExA", "FindFirstFileExW"}),
    "anti_debug": ({"IsDebuggerPresent", "CheckRemoteDebuggerPresent"},),
}
# A lead for manual review (installers can also do this). No score is assigned.
FILE_WRITE_LAUNCH = ({"CreateFileA", "CreateFileW"}, {"WriteFile"},
                     {"CreateProcessA", "CreateProcessW"})
FILE_WRITE_LAUNCH_NOTE = ("В функции есть вызовы открытия или создания файла, записи и запуска процесса. "
                          "Связь между записанным файлом и запущенной программой требует проверки.")


def api_name(value):
    return re.sub(r"@\d+$", "", value.rsplit("!", 1)[-1]).lstrip("_")


def annotate(report, *, version):
    """Consume only statically resolved external call sites exported by Ghidra."""
    deep = report.get("ghidra", {})
    if deep.get("status") not in ("completed", "partial"):
        return
    grouped = {key: [] for key in CALL_GROUPS}
    matched_apis = defaultdict(set)
    notes = {}
    for function in deep.get("functions", []):
        calls = [c for c in function.get("calls", []) if c.get("external") and (
            c.get("library", "").lower() in ("kernel32.dll", "kernelbase.dll", "ntdll.dll", "advapi32.dll", "bcrypt.dll")
            or c.get("library", "").lower().startswith("api-ms-win-"))]
        names = {api_name(c["name"]) for c in calls}
        for key, groups in CALL_GROUPS.items():
            if all(names & group for group in groups):
                selected = [c for c in calls if api_name(c["name"]) in set.union(*groups)]
                grouped[key].append((function, selected))
        file_apis = {(c["library"].lower(), c["name"]) for c in calls
                     if c["library"].lower() in ("kernel32.dll", "kernelbase.dll")
                     or c["library"].lower().startswith("api-ms-win-")}
        file_names = {api_name(name) for _, name in file_apis}
        if all(file_names & group for group in FILE_WRITE_LAUNCH):
            notes[function["rva"]] = FILE_WRITE_LAUNCH_NOTE
            relevant = set.union(*FILE_WRITE_LAUNCH)
            matched_apis[function["rva"]].update(api for api in file_apis if api_name(api[1]) in relevant)
    finding_ids = defaultdict(list)
    for key, matches in grouped.items():
        if not matches:
            continue
        refs = []
        for function, calls in matches[:8]:
            for call in calls[:12]:
                refs.append(add_evidence(report, "ghidra", function["name"] + ": вызов " + call["name"],
                    type="instruction", rva=call["rva"], function_rva=function["rva"],
                    asm_reason="Статически разрешённая ссылка Ghidra. Выполнение и аргументы не подтверждены."))
        finding_id = add_finding(report, "GHIDRA_" + key.upper(), "heuristic", CALL_LABELS[key]
                    + ". Возможны легитимные применения. Граф вызовов не доказывает выполнение.", refs,
                    source="Ghidra / DecompAI heuristics v" + version, heuristic_bucket=key,
                    matched_functions=len(matches), scope="static-code")
        for function, calls in matches:
            rva = function["rva"]
            finding_ids[rva].append(finding_id)
            matched_apis[rva].update((c["library"].lower(), c["name"]) for c in calls)
    deep["call_graph"] = build(deep.get("functions", []), finding_ids, matched_apis, notes)
