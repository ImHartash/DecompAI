# Лимиты анализа

[← README](../README.md)

Файл генерируется из исходников; вручную его не редактируйте.

```sh
python3 scripts/generate_limits.py
python3 scripts/generate_limits.py --check
```

Именованные пределы вычисляются из числовых выражений без импорта приложения. Для встроенных ограничений приведены выражения из кода и ссылки на строки. Байты обозначены именами `BYTES`, RSS и размерами буферов; `SECONDS` и `timeout` — секунды, `memory_mb` — МиБ. Параметры песочницы приведены по умолчанию и могут переопределяться.

Справочник охватывает числовые константы ограничений, параметры SandboxOptions, проверки диапазонов и встроенные ограничения размеров/времени. Семантические ограничения форматов и эмуляции описаны в [типах угроз](threats.md), [Ghidra](ghidra.md) и [песочнице](sandbox.md).

## decompai/call_graph/__init__.py

| Параметр / выражение | Значение | Источник |
|---|---|---|
| `matches[:8]` | встроенный предел | [L67](../decompai/call_graph/__init__.py#L67) |
| `calls[:12]` | встроенный предел | [L68](../decompai/call_graph/__init__.py#L68) |

## decompai/correlation/observations.py

| Параметр / выражение | Значение | Источник |
|---|---|---|
| `len(path) >= 256` | встроенный предел | [L53](../decompai/correlation/observations.py#L53) |

## decompai/correlation/trace.py

| Параметр / выражение | Значение | Источник |
|---|---|---|
| `MAX_TRACE_BYTES` | 262144 | [L9](../decompai/correlation/trace.py#L9) |
| `MAX_EVENTS` | 128 | [L10](../decompai/correlation/trace.py#L10) |
| `0 < len(value) <= 256` | встроенный предел | [L48](../decompai/correlation/trace.py#L48) |

## decompai/database/connection.py

| Параметр / выражение | Значение | Источник |
|---|---|---|
| `connect_timeout=3` | встроенный предел | [L86](../decompai/database/connection.py#L86) |
| `options="-c statement_timeout=" + ("0" if importing else "10000"))` | настройка ресурса | [L87](../decompai/database/connection.py#L87) |

## decompai/database/ghidra_cache.py

| Параметр / выражение | Значение | Источник |
|---|---|---|
| `MAX_RESULT` | 8388608 | [L19](../decompai/database/ghidra_cache.py#L19) |

## decompai/feeds/sources.py

| Параметр / выражение | Значение | Источник |
|---|---|---|
| `MAX_DOWNLOAD` | 134217728 | [L21](../decompai/feeds/sources.py#L21) |
| `MAX_EXPANDED` | 268435456 | [L22](../decompai/feeds/sources.py#L22) |
| `timeout=20` | встроенный предел | [L58](../decompai/feeds/sources.py#L58) |
| `limit=32 * 1024 * 1024` | встроенный предел | [L90](../decompai/feeds/sources.py#L90) |
| `len(entries) > 20000` | встроенный предел | [L112](../decompai/feeds/sources.py#L112) |
| `limit=4 * 1024 * 1024` | встроенный предел | [L146](../decompai/feeds/sources.py#L146) |

## decompai/ghidra/__init__.py

| Параметр / выражение | Значение | Источник |
|---|---|---|
| `MAX_RESULT` | 8388608 | [L16](../decompai/ghidra/__init__.py#L16) |
| `"-loader-libraryLoadDepth", "0", "-analysisTimeoutPerFile", "50"])` | настройка ресурса | [L65](../decompai/ghidra/__init__.py#L65) |
| `env["GHIDRA_HEADLESS_MAXMEM"] = "1024M"` | настройка ресурса | [L180](../decompai/ghidra/__init__.py#L180) |
| `max(0, log.stat().st_size - 16384)` | ограничение диапазона | [L192](../decompai/ghidra/__init__.py#L192) |

## decompai/ghidra/process.py

| Параметр / выражение | Значение | Источник |
|---|---|---|
| `SECONDS` | 120 | [L10](../decompai/ghidra/process.py#L10) |
| `MAX_RSS` | 2147483648 | [L11](../decompai/ghidra/process.py#L11) |
| `MAX_LOG` | 1048576 | [L12](../decompai/ghidra/process.py#L12) |
| `timeout=5` | встроенный предел | [L33](../decompai/ghidra/process.py#L33) |

## decompai/ghidra/projects.py

| Параметр / выражение | Значение | Источник |
|---|---|---|
| `IDLE_SECONDS` | 900 | [L12](../decompai/ghidra/projects.py#L12) |
| `MAX_PROJECT_BYTES` | 268435456 | [L13](../decompai/ghidra/projects.py#L13) |

## decompai/ghidra/scripts/DecompAIExport.java

| Параметр / выражение | Значение | Источник |
|---|---|---|
| `private String bounded(String s) { return s == null ? "" : s.substring(0, Math.min(s.length(), 512)); }` | встроенный предел | [L18](../decompai/ghidra/scripts/DecompAIExport.java#L18) |
| `if (functions.size() >= 20000) {` | встроенный предел | [L43](../decompai/ghidra/scripts/DecompAIExport.java#L43) |
| `while (insns.hasNext() && instructions < 100000 && calls < 20000) {` | встроенный предел | [L57](../decompai/ghidra/scripts/DecompAIExport.java#L57) |
| `if (calls >= 20000) break;` | встроенный предел | [L65](../decompai/ghidra/scripts/DecompAIExport.java#L65) |
| `if (instructions >= 100000 &#124;&#124; calls >= 20000) limits.add("Проверка кода достигла лимита инструкций или ссылок вызовов.");` | встроенный предел | [L88](../decompai/ghidra/scripts/DecompAIExport.java#L88) |

## decompai/ghidra/scripts/DecompAIFunction.java

| Параметр / выражение | Значение | Источник |
|---|---|---|
| `while (instructions.hasNext() && assembly.size() < 4096) {` | встроенный предел | [L47](../decompai/ghidra/scripts/DecompAIFunction.java#L47) |
| `DecompileResults decomp = decompiler.decompileFunction(fn, 15, monitor);` | встроенный предел | [L64](../decompai/ghidra/scripts/DecompAIFunction.java#L64) |
| `row.addProperty("decompiled", code.substring(0, Math.min(64000, code.length())));` | встроенный предел | [L67](../decompai/ghidra/scripts/DecompAIFunction.java#L67) |

## decompai/heuristics.py

| Параметр / выражение | Значение | Источник |
|---|---|---|
| `list(dict.fromkeys(item['facts'] + list(facts)))[:16]` | встроенный предел | [L109](../decompai/heuristics.py#L109) |
| `len(finding.get('capabilities', [])) >= 2` | встроенный предел | [L152](../decompai/heuristics.py#L152) |
| `max(30, min(100, weight))` | ограничение диапазона | [L172](../decompai/heuristics.py#L172) |
| `min(100, weight)` | ограничение диапазона | [L172](../decompai/heuristics.py#L172) |
| `section['raw_size'] >= 4096` | встроенный предел | [L176](../decompai/heuristics.py#L176) |
| `max(0, min(100, raw))` | ограничение диапазона | [L200](../decompai/heuristics.py#L200) |
| `min(100, raw)` | ограничение диапазона | [L200](../decompai/heuristics.py#L200) |
| `coverage=dict(completed=completed, total=len(checks), gaps=gaps, status='limited' if gaps or constraints else 'completed', constraints=constraints[:30])` | встроенный предел | [L204](../decompai/heuristics.py#L204) |
| `constraints[:30]` | встроенный предел | [L206](../decompai/heuristics.py#L206) |

## decompai/sandbox/backend.py

| Параметр / выражение | Значение | Источник |
|---|---|---|
| `MAX_SAMPLE_BYTES` | 67108864 | [L9](../decompai/sandbox/backend.py#L9) |
| `MAX_RAW_BYTES` | 33554432 | [L10](../decompai/sandbox/backend.py#L10) |
| `MAX_DROPPED_BYTES` | 33554432 | [L11](../decompai/sandbox/backend.py#L11) |
| `MAX_DROPPED_FILE_BYTES` | 10485760 | [L12](../decompai/sandbox/backend.py#L12) |
| `MAX_DROPPED_FILES` | 64 | [L13](../decompai/sandbox/backend.py#L13) |
| `MAX_LOG_BYTES` | 1048576 | [L14](../decompai/sandbox/backend.py#L14) |
| `SandboxOptions.timeout` | 30.0 | [L33](../decompai/sandbox/backend.py#L33) |
| `SandboxOptions.memory_mb` | 512 | [L34](../decompai/sandbox/backend.py#L34) |
| `SandboxOptions.api_calls` | 5000 | [L35](../decompai/sandbox/backend.py#L35) |
| `SandboxOptions.events` | 5000 | [L36](../decompai/sandbox/backend.py#L36) |
| `SandboxOptions.max_raw_bytes` | 33554432 | [L41](../decompai/sandbox/backend.py#L41) |
| `SandboxOptions.max_dropped_bytes` | 33554432 | [L42](../decompai/sandbox/backend.py#L42) |
| `SandboxOptions.max_dropped_file_bytes` | 10485760 | [L43](../decompai/sandbox/backend.py#L43) |
| `SandboxOptions.max_dropped_files` | 64 | [L44](../decompai/sandbox/backend.py#L44) |
| `0 < self.timeout <= 600` | встроенный предел | [L47](../decompai/sandbox/backend.py#L47) |
| `64 <= self.memory_mb <= 8192` | встроенный предел | [L49](../decompai/sandbox/backend.py#L49) |
| `0 <= self.api_calls <= 1000000` | встроенный предел | [L51](../decompai/sandbox/backend.py#L51) |
| `1 <= self.events <= 100000` | встроенный предел | [L53](../decompai/sandbox/backend.py#L53) |

## decompai/sandbox/config.py

| Параметр / выражение | Значение | Источник |
|---|---|---|
| `min(api_calls, 2000)` | ограничение диапазона | [L49](../decompai/sandbox/config.py#L49) |

## decompai/sandbox/describe.py

| Параметр / выражение | Значение | Источник |
|---|---|---|
| `DESCRIPTION_LIMIT` | 240 | [L12](../decompai/sandbox/describe.py#L12) |
| `_args(event)[:2]` | встроенный предел | [L437](../decompai/sandbox/describe.py#L437) |

## decompai/sandbox/emulator.py

| Параметр / выражение | Значение | Источник |
|---|---|---|
| `MONITOR_GRACE_SECONDS` | 10.0 | [L23](../decompai/sandbox/emulator.py#L23) |
| `sys.version_info[:3]` | встроенный предел | [L66](../decompai/sandbox/emulator.py#L66) |
| `timeout=10` | встроенный предел | [L203](../decompai/sandbox/emulator.py#L203) |

## decompai/sandbox/isolation.py

| Параметр / выражение | Значение | Источник |
|---|---|---|
| `# Speakeasy keeps a probe engine alive next to the real one.  RLIMIT_AS counts` | настройка ресурса | [L21](../decompai/sandbox/isolation.py#L21) |
| `MIN_VIRTUAL_MEMORY_BYTES` | 8589934592 | [L25](../decompai/sandbox/isolation.py#L25) |
| `"""Return the RLIMIT_AS ceiling for one sandbox run."""` | настройка ресурса | [L29](../decompai/sandbox/isolation.py#L29) |
| `max(MIN_VIRTUAL_MEMORY_BYTES, memory_mb * 4 * 1024 * 1024)` | ограничение диапазона | [L30](../decompai/sandbox/isolation.py#L30) |
| `timeout=10` | встроенный предел | [L46](../decompai/sandbox/isolation.py#L46) |
| `("RLIMIT_CPU", int(math.ceil(options.timeout)) + 1),` | настройка ресурса | [L83](../decompai/sandbox/isolation.py#L83) |
| `("RLIMIT_FSIZE", options.max_raw_bytes + options.max_dropped_bytes + 16 * 1024 * 1024),` | настройка ресурса | [L84](../decompai/sandbox/isolation.py#L84) |
| `("RLIMIT_NOFILE", 128),` | настройка ресурса | [L85](../decompai/sandbox/isolation.py#L85) |
| `limit = getattr(resource, "RLIMIT_AS", None)` | настройка ресурса | [L98](../decompai/sandbox/isolation.py#L98) |

## decompai/sandbox/normalize.py

| Параметр / выражение | Значение | Источник |
|---|---|---|
| `len(raw) > 4 * 1024 * 1024` | встроенный предел | [L123](../decompai/sandbox/normalize.py#L123) |
| `sum((1 for b in head if 32 <= b < 127 or b in (9, 10, 13))) >= len(head) * 0.8` | встроенный предел | [L132](../decompai/sandbox/normalize.py#L132) |
| `value[:16]` | встроенный предел | [L170](../decompai/sandbox/normalize.py#L170) |
| `(ev.get('args') or [])[:16]` | встроенный предел | [L173](../decompai/sandbox/normalize.py#L173) |
| `api_calls < 5` | встроенный предел | [L431](../decompai/sandbox/normalize.py#L431) |
| `timing[:8]` | встроенный предел | [L435](../decompai/sandbox/normalize.py#L435) |
| `probing[:8]` | встроенный предел | [L438](../decompai/sandbox/normalize.py#L438) |
| `api_calls >= 10` | встроенный предел | [L447](../decompai/sandbox/normalize.py#L447) |
| `dropped[:16]` | встроенный предел | [L577](../decompai/sandbox/normalize.py#L577) |
| `len(text) == 64` | встроенный предел | [L607](../decompai/sandbox/normalize.py#L607) |

## decompai/sandbox/report.py

| Параметр / выражение | Значение | Источник |
|---|---|---|
| `min(256 * 1024, limit - written)` | ограничение диапазона | [L48](../decompai/sandbox/report.py#L48) |
| `path.stat().st_size > 8 * 1024 * 1024` | встроенный предел | [L66](../decompai/sandbox/report.py#L66) |

## decompai/sandbox/worker.py

| Параметр / выражение | Значение | Источник |
|---|---|---|
| `MAX_ARTIFACT_BYTES` | 16777216 | [L20](../decompai/sandbox/worker.py#L20) |
| `len(sys.argv) != 5` | встроенный предел | [L188](../decompai/sandbox/worker.py#L188) |

## decompai/static_analysis/certificates.py

| Параметр / выражение | Значение | Источник |
|---|---|---|
| `len(directories) <= 4` | встроенный предел | [L21](../decompai/static_analysis/certificates.py#L21) |
| `size > 8 * 1024 * 1024` | встроенный предел | [L29](../decompai/static_analysis/certificates.py#L29) |
| `count > 128` | встроенный предел | [L34](../decompai/static_analysis/certificates.py#L34) |
| `data[start + 8:start + length]` | встроенный предел | [L41](../decompai/static_analysis/certificates.py#L41) |
| `len(seen) >= 128` | встроенный предел | [L50](../decompai/static_analysis/certificates.py#L50) |
| `len(dirs) > 4` | встроенный предел | [L87](../decompai/static_analysis/certificates.py#L87) |
| `len(dirs) > 4` | встроенный предел | [L90](../decompai/static_analysis/certificates.py#L90) |
| `timeout=3` | встроенный предел | [L119](../decompai/static_analysis/certificates.py#L119) |
| `log[:32768]` | встроенный предел | [L126](../decompai/static_analysis/certificates.py#L126) |
| `len(log) > 32768` | встроенный предел | [L132](../decompai/static_analysis/certificates.py#L132) |

## decompai/static_analysis/code_features.py

| Параметр / выражение | Значение | Источник |
|---|---|---|
| `MAX_INSTRUCTIONS` | 100000 | [L15](../decompai/static_analysis/code_features.py#L15) |
| `MAX_CODE_BYTES` | 2097152 | [L16](../decompai/static_analysis/code_features.py#L16) |
| `MAX_MEMORY` | 8192 | [L17](../decompai/static_analysis/code_features.py#L17) |
| `MAX_STRINGS` | 256 | [L18](../decompai/static_analysis/code_features.py#L18) |
| `MAX_CALLS` | 128 | [L19](../decompai/static_analysis/code_features.py#L19) |
| `len(name) == 2` | встроенный предел | [L59](../decompai/static_analysis/code_features.py#L59) |
| `len(left) == 2` | встроенный предел | [L68](../decompai/static_analysis/code_features.py#L68) |
| `text[:2048]` | встроенный предел | [L144](../decompai/static_analysis/code_features.py#L144) |
| `rvas[:16]` | встроенный предел | [L145](../decompai/static_analysis/code_features.py#L145) |
| `pushes[-12:]` | встроенный предел | [L190](../decompai/static_analysis/code_features.py#L190) |
| `pushes[-16:]` | встроенный предел | [L226](../decompai/static_analysis/code_features.py#L226) |
| `len(operands) == 2` | встроенный предел | [L233](../decompai/static_analysis/code_features.py#L233) |
| `dest.size < 4` | встроенный предел | [L258](../decompai/static_analysis/code_features.py#L258) |

## decompai/static_analysis/context_checks.py

| Параметр / выражение | Значение | Источник |
|---|---|---|
| `len(differences) == 2` | встроенный предел | [L27](../decompai/static_analysis/context_checks.py#L27) |
| `match.group()[:512]` | встроенный предел | [L59](../decompai/static_analysis/context_checks.py#L59) |
| `decoded[:2048]` | встроенный предел | [L67](../decompai/static_analysis/context_checks.py#L67) |

## decompai/static_analysis/disasm.py

| Параметр / выражение | Значение | Источник |
|---|---|---|
| `MAX_INSTRUCTIONS` | 4096 | [L14](../decompai/static_analysis/disasm.py#L14) |
| `MAX_SITES` | 8 | [L15](../decompai/static_analysis/disasm.py#L15) |
| `MAX_TLS_CALLBACKS` | 128 | [L16](../decompai/static_analysis/disasm.py#L16) |
| `len(directories) <= 9` | встроенный предел | [L23](../decompai/static_analysis/disasm.py#L23) |
| `pointer_size == 4` | встроенный предел | [L29](../decompai/static_analysis/disasm.py#L29) |
| `pointer_size == 4` | встроенный предел | [L30](../decompai/static_analysis/disasm.py#L30) |
| `len(directories) > 3` | встроенный предел | [L80](../decompai/static_analysis/disasm.py#L80) |
| `table.Size >= 40` | встроенный предел | [L99](../decompai/static_analysis/disasm.py#L99) |
| `data[offset:offset + min(15, mapped_size(section) - delta)]` | встроенный предел | [L136](../decompai/static_analysis/disasm.py#L136) |
| `min(15, mapped_size(section) - delta)` | ограничение диапазона | [L136](../decompai/static_analysis/disasm.py#L136) |

## decompai/static_analysis/pe.py

| Параметр / выражение | Значение | Источник |
|---|---|---|
| `MAX_IMPORTS` | 2048 | [L7](../decompai/static_analysis/pe.py#L7) |
| `MAX_STRINGS` | 400 | [L8](../decompai/static_analysis/pe.py#L8) |
| `MAX_STRING_BYTES` | 256 | [L9](../decompai/static_analysis/pe.py#L9) |
| `MAX_ANALYSIS_STRING_BYTES` | 65536 | [L10](../decompai/static_analysis/pe.py#L10) |
| `MAX_ANALYSIS_STRINGS` | 100000 | [L11](../decompai/static_analysis/pe.py#L11) |
| `MAX_ANALYSIS_TEXT_BYTES` | 16777216 | [L12](../decompai/static_analysis/pe.py#L12) |
| `data[:2]` | встроенный предел | [L22](../decompai/static_analysis/pe.py#L22) |
| `len(data) < 64` | встроенный предел | [L22](../decompai/static_analysis/pe.py#L22) |
| `data[nt:nt + 4]` | встроенный предел | [L25](../decompai/static_analysis/pe.py#L25) |
| `nt + 24 > len(data)` | встроенный предел | [L25](../decompai/static_analysis/pe.py#L25) |
| `1 <= count <= 96` | встроенный предел | [L30](../decompai/static_analysis/pe.py#L30) |
| `opt_size < 2` | встроенный предел | [L30](../decompai/static_analysis/pe.py#L30) |
| `table + 40 * count > len(data)` | встроенный предел | [L30](../decompai/static_analysis/pe.py#L30) |
| `dirs > (opt_size - dir_offset) // 8` | встроенный предел | [L41](../decompai/static_analysis/pe.py#L41) |
| `len(directories) > 14` | встроенный предел | [L51](../decompai/static_analysis/pe.py#L51) |
| `table + 40 * count <= header_size <= len(data)` | встроенный предел | [L56](../decompai/static_analysis/pe.py#L56) |
| `counts[label] > MAX_STRINGS // 2` | встроенный предел | [L149](../decompai/static_analysis/pe.py#L149) |

## decompai/static_analysis/properties.py

| Параметр / выражение | Значение | Источник |
|---|---|---|
| `len(result) >= 200` | встроенный предел | [L48](../decompai/static_analysis/properties.py#L48) |
| `subprocess.run([str(file_tool), '-b', '--', str(path)], capture_output=True, text=True, errors='replace', timeout=2, check=True).stdout.strip()[:1000]` | встроенный предел | [L66](../decompai/static_analysis/properties.py#L66) |
| `timeout=2` | встроенный предел | [L68](../decompai/static_analysis/properties.py#L68) |
| `len(details['indicators']) == 200` | встроенный предел | [L77](../decompai/static_analysis/properties.py#L77) |
| `exports.symbols[:512]` | встроенный предел | [L112](../decompai/static_analysis/properties.py#L112) |
| `len(exports.symbols) > 512` | встроенный предел | [L115](../decompai/static_analysis/properties.py#L115) |
| `len(info['resources']) >= 512` | встроенный предел | [L124](../decompai/static_analysis/properties.py#L124) |
| `min(size, 64 * 1024)` | ограничение диапазона | [L133](../decompai/static_analysis/properties.py#L133) |
| `len(directories) > 4` | встроенный предел | [L145](../decompai/static_analysis/properties.py#L145) |
| `pe.get_warnings()[:32]` | встроенный предел | [L152](../decompai/static_analysis/properties.py#L152) |

## decompai/static_analysis/supervisor.py

| Параметр / выражение | Значение | Источник |
|---|---|---|
| `MAX_BYTES` | 33554432 | [L18](../decompai/static_analysis/supervisor.py#L18) |
| `MAX_RSS` | 503316480 | [L19](../decompai/static_analysis/supervisor.py#L19) |
| `WORKER_SECONDS` | 15 | [L20](../decompai/static_analysis/supervisor.py#L20) |
| `max(0, errors.seek(0, os.SEEK_END) - 4096)` | ограничение диапазона | [L108](../decompai/static_analysis/supervisor.py#L108) |

## decompai/static_analysis/threats.py

| Параметр / выражение | Значение | Источник |
|---|---|---|
| `MAX_EXAMPLES` | 2 | [L16](../decompai/static_analysis/threats.py#L16) |
| `match.group()[:256]` | встроенный предел | [L163](../decompai/static_analysis/threats.py#L163) |
| `len(call['strings']) < 2` | встроенный предел | [L200](../decompai/static_analysis/threats.py#L200) |

## decompai/static_analysis/worker.py

| Параметр / выражение | Значение | Источник |
|---|---|---|
| `matches[:100]` | встроенный предел | [L36](../decompai/static_analysis/worker.py#L36) |
| `len(report['evidence']) >= 1000` | встроенный предел | [L37](../decompai/static_analysis/worker.py#L37) |
| `string.instances[:8]` | встроенный предел | [L42](../decompai/static_analysis/worker.py#L42) |
| `len(report['evidence']) >= 1000` | встроенный предел | [L43](../decompai/static_analysis/worker.py#L43) |
| `data[key[0]:key[0] + min(48, key[1])]` | встроенный предел | [L47](../decompai/static_analysis/worker.py#L47) |
| `min(48, key[1])` | ограничение диапазона | [L47](../decompai/static_analysis/worker.py#L47) |
| `len(raw) >= 2` | встроенный предел | [L48](../decompai/static_analysis/worker.py#L48) |
| `raw[1::2]` | встроенный предел | [L48](../decompai/static_analysis/worker.py#L48) |
| `len(string.instances) > 8` | встроенный предел | [L58](../decompai/static_analysis/worker.py#L58) |
| `timeout=6` | встроенный предел | [L193](../decompai/static_analysis/worker.py#L193) |
| `len(matches) > 100` | встроенный предел | [L196](../decompai/static_analysis/worker.py#L196) |
| `len(result['evidence']) >= 1000` | встроенный предел | [L196](../decompai/static_analysis/worker.py#L196) |
| `pe.get_warnings()[:32]` | встроенный предел | [L256](../decompai/static_analysis/worker.py#L256) |

## decompai/ui.py

| Параметр / выражение | Значение | Источник |
|---|---|---|
| `len(filename) > 255` | встроенный предел | [L159](../decompai/ui.py#L159) |
| `min(remaining, 256 * 1024)` | ограничение диапазона | [L179](../decompai/ui.py#L179) |

## decompai/web/app.js

| Параметр / выражение | Значение | Источник |
|---|---|---|
| `return name.length > 1 && (name.endsWith("a") &#124;&#124; name.endsWith("w")) ? name.slice(0, -1) : name;` | встроенный предел | [L504](../decompai/web/app.js#L504) |
| `? details.args.slice(0, 2).map(a => (a.name &#124;&#124; "arg") + "=" + (a.display ?? a.value ?? "?")).join(", ")` | встроенный предел | [L564](../decompai/web/app.js#L564) |
| `return parts.join(" · ").slice(0, 300);` | встроенный предел | [L616](../decompai/web/app.js#L616) |
| `return order.slice(0, 12).map(action => selected.get(action));` | встроенный предел | [L639](../decompai/web/app.js#L639) |
| `const top = [...counters.entries()].sort((a, b) => b[1] - a[1]).slice(0, 10);` | встроенный предел | [L661](../decompai/web/app.js#L661) |
| `const shown = groups.slice(0, 800);` | встроенный предел | [L729](../decompai/web/app.js#L729) |

## decompai/web/call-graph.js

| Параметр / выражение | Значение | Источник |
|---|---|---|
| `function selectCallGraph(graph, root, depth, includeApis, whole = false, limit = 120) {` | встроенный предел | [L5](../decompai/web/call-graph.js#L5) |
| `edges: visibleEdges.slice(0, 400), totalNodes: levels.size,` | встроенный предел | [L32](../decompai/web/call-graph.js#L32) |
| `omittedEdges: visibleEdges.length > 400};` | встроенный предел | [L33](../decompai/web/call-graph.js#L33) |
| `function selectSuspiciousCallGraph(graph, root, depth, includeApis, expanded = new Set(), limit = 120) {` | встроенный предел | [L38](../decompai/web/call-graph.js#L38) |
| `edges: visibleEdges.slice(0, 400), totalNodes: levels.size,` | встроенный предел | [L70](../decompai/web/call-graph.js#L70) |
| `totalSuspicious: seeds.length, omittedEdges: visibleEdges.length > 400};` | встроенный предел | [L71](../decompai/web/call-graph.js#L71) |
| `const short = text => text.length > 27 ? text.slice(0, 26) + "…" : text;` | встроенный предел | [L201](../decompai/web/call-graph.js#L201) |
| `for (const node of matches.slice(0, 20)) {` | встроенный предел | [L346](../decompai/web/call-graph.js#L346) |
| `if (matches.length > 20) results.append(element("span", "Показаны первые 20 результатов; уточните запрос."));` | встроенный предел | [L351](../decompai/web/call-graph.js#L351) |
| `const size = Math.max(300, Math.min(3000, old * factor));` | встроенный предел | [L368](../decompai/web/call-graph.js#L368) |
| `canvas.setAttribute("width", Math.min(viewport.clientWidth, 480 * box.width / box.height));` | встроенный предел | [L380](../decompai/web/call-graph.js#L380) |
