[← README](../README.md) · [Быстрый запуск](quickstart.md) · [Лимиты](limits.md)

# Быстрый запуск

Команды выполняются из корня проекта, где находится `pyproject.toml`. Для базового анализа достаточно Python; PostgreSQL, Ghidra и Speakeasy подключаются отдельно.

## Установка

**Windows x64, PowerShell** с установленным Python 3.12 x64

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\decompai.exe analyze .\examples\empty.exe --static-only
.\.venv\Scripts\decompai.exe ui
```

**macOS и Linux** с Python 3.12

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/decompai analyze examples/empty.exe --static-only
.venv/bin/decompai ui
```

Установка из `requirements.txt` использует editable-режим: команда `decompai` и веб-ресурсы берутся из текущего checkout. После изменения Python-кода перезапустите сервер и обновите страницу. Если проект был установлен раньше как обычный пакет, один раз выполните `.venv/bin/python -m pip install --no-deps -e .` (Windows: `.\.venv\Scripts\python.exe -m pip install --no-deps -e .`). В отчёте после повторного анализа должна отображаться методика v5.

Окно терминала с командой `ui` должно оставаться открытым. Интерфейс доступен по адресу [127.0.0.1:8765](http://127.0.0.1:8765/).

## Восстановление после сбоя

Если процесс статического анализа аварийно завершится, в отчёте останутся результаты сохранённых этапов. При таком сбое CLI возвращает код 2. Чтобы разрешить одну попытку продолжить с прерванного этапа в пределах того же запуска, добавьте `--retry-static` к команде `analyze`.

```sh
.venv/bin/decompai analyze examples/empty.exe --static-only --retry-static
```

При успешном продолжении поле `static_retry.stage` в `report.json` указывает, с какого этапа возобновился анализ. Подробнее о [контрольных точках и лимитах](architecture.md#контрольные-точки-статического-анализа).

## Работа в интерфейсе

```sh
.venv/bin/decompai ui
```

Откройте [локальный интерфейс](http://127.0.0.1:8765/). Для проверки загрузите учебный файл `examples/empty.exe`. В отчёте этапы «База MalwareBazaar» и «Загруженные правила» показывают состояние проверок. Для полного анализа включите «Песочница Speakeasy» и нажмите «Полный анализ»: вкладка «Песочница» покажет сводку, анти-анализ и журнал событий, а вкладка «Код Ghidra» — функции и псевдокод. Кнопка **«Реанализ»** повторяет проверку того же файла в том же режиме, пока файл остаётся выбранным в текущей вкладке; для углублённого режима используется текущее состояние флажка песочницы. Для остановки нажмите Ctrl+C. При следующем запуске достаточно запустить PostgreSQL и повторить команду этого шага.

## Дополнительные компоненты

- [PostgreSQL, импорт и обновления индикаторов](feeds.md).
- [Ghidra, JDK и кэш](ghidra.md). Для просмотра нескольких функций одного файла можно запустить `decompai ui --reuse-ghidra-project`. Проект с данными образца хранится до 15 минут простоя.
- [Песочница Speakeasy](sandbox.md).
- [Типы угроз и интерпретация рейтинга](threats.md).

## Проверка Authenticode в Windows

Установите `osslsigncode` и перезапустите терминал, чтобы обновился `PATH`:

```powershell
winget install --id MichalTrojnara.osslsigncode -e
```
