[← README](../README.md) · [Общий анализ](shared-analysis.md) · [Развёртывание сервера](deployment.md)

# Общий сервер анализа

Для первой установки откройте [пошаговый гайд по Ubuntu VPS](deployment.md). Ниже собраны параметры запуска, настройки клиента и примеры HTTP-запросов.

В корне проекта на машине с Docker и Compose v2 выполните одну команду.

- Linux — `sh scripts/deploy.sh`
- Windows PowerShell с Linux-контейнерами — `.\scripts\deploy.ps1`
- Напрямую на обеих системах — `docker compose up -d --build --wait`

Сборка устанавливает Python и зависимости в образ. Сервер генерирует общий секрет при первом запуске. Прочитайте его на сервере командой `docker compose exec -T api cat /data/token`. Передавайте ключ только доверенным пользователям. Проверка готовности — `curl http://127.0.0.1:8787/health`.

## FastAPI и Uvicorn

После запуска откройте [Swagger UI](http://127.0.0.1:8787/docs) и нажмите Authorize. Введите только ключ, без префикса Bearer. Схема доступна по пути [OpenAPI](http://127.0.0.1:8787/openapi.json). Документация и проверка готовности доступны без ключа. Для загрузки интерфейса Swagger нужен доступ к CDN.

Для разработки без Docker используйте Python 3.12. Выполните в виртуальном окружении из корня проекта

```sh
python -m pip install -e ".[server]"
python -m decompai.server
```

По умолчанию ключ лежит в `out/server/token`. Переменная DECOMPAI_DATA меняет каталог данных. Запускайте один процесс Uvicorn на каталог. Блокировка анализа и лимит загрузок действуют внутри процесса. Анализ выполняется в отдельном потоке, поэтому готовые отчёты можно получать во время сканирования.

## Подключение клиента

Порт 8787 открыт только на самом сервере. Для другой машины откройте SSH-туннель командой `ssh -N -L 8787:127.0.0.1:8787 user@server` и оставьте его запущенным. Вместо туннеля можно настроить HTTPS через обратный прокси с лимитом тела 32 МиБ и тайм-аутом 180 секунд. Ограничьте частоту запросов и доступ по сети. Не выставляйте Python-сервер напрямую в интернет.

По умолчанию клиент использует https://decompai.hqhacks-software.tech. Для тестового сервера достаточно задать DECOMPAI_API_TOKEN. Строка с DECOMPAI_API_URL ниже нужна только для локального сервера или SSH-туннеля.

В PowerShell на клиенте после установки из README выполните

```powershell
$env:DECOMPAI_API_URL = "http://127.0.0.1:8787"
$env:DECOMPAI_API_TOKEN = Read-Host "Ключ API" -MaskInput
.\.venv\Scripts\decompai.exe ui
```

Команда с `-MaskInput` требует PowerShell 7.1+. В Windows PowerShell 5.1 используйте `$env:DECOMPAI_API_TOKEN = (Get-Credential -UserName api -Message "Ключ API в поле пароля").GetNetworkCredential().Password`. Для CLI запустите `.\.venv\Scripts\decompai.exe analyze examples/empty.exe`. Для HTTPS укажите свой адрес, например `https://scan.example.org`. Пересборка клиента не нужна. Удалите обе переменные DECOMPAI_API_URL и DECOMPAI_API_TOKEN и перезапустите клиент для локальной работы.

Быстрый анализ в UI и обычный analyze проверяют сервер по SHA-256. При отсутствии отчёта клиент отправляет содержимое файла. Кнопка повторного анализа заново загружает файл и обновляет общий результат. Сервер использует имя sample.bin, поэтому проверки маскировки исходного имени пропускаются. Клиент сохраняет копию с исходным именем и собственным run_id. Углублённый анализ, песочница, декомпиляция и CLI с --trace, --static-only или --retry-static работают локально.

## HTTP API

Передавайте заголовок `Authorization: Bearer <ключ>`. В пути используйте SHA-256 из 64 строчных шестнадцатеричных символов.

- `GET /v1/reports/{sha256}` возвращает JSON отчёта или 404 при отсутствии.
- `POST /v1/reports/{sha256}` принимает байты файла с Content-Type application/octet-stream и Content-Length до 32 МиБ. Сервер сверяет хеш. Заголовок X-Force-Reanalysis со значением 1 принудительно обновляет отчёт.
- X-Cache принимает HIT, MISS или BYPASS (ошибка анализа без сохранения). Коды ошибок включают 400 при несовпадении хеша, 401 при ошибке ключа, 422 при некорректном формате SHA-256 или флага повторного анализа, 413 при превышении размера и 503 при перегрузке. Один процесс выполняет анализы по очереди, до четырёх загрузок одновременно.

Пример для PowerShell

```powershell
$hash = (Get-FileHash examples/empty.exe -Algorithm SHA256).Hash.ToLowerInvariant()
$base = if ($env:DECOMPAI_API_URL) { $env:DECOMPAI_API_URL } else { "https://decompai.hqhacks-software.tech" }
$uri = "$base/v1/reports/$hash"
$headers = @{ Authorization = "Bearer $env:DECOMPAI_API_TOKEN" }
Invoke-RestMethod $uri -Headers $headers -Method Post -InFile examples/empty.exe -ContentType application/octet-stream
Invoke-RestMethod $uri -Headers $headers
```

## Хранение и обновления

Кэш SQLite хранится в `/data/<DECOMPAI_CACHE_VERSION>/reports.sqlite3` внутри контейнера. При первом запуске каждой версии сервер импортирует JSON-отчёты из того же каталога одной транзакцией. Исходные JSON остаются на диске. Перед обновлением сделайте резервную копию тома при остановленном сервере.

Все обладатели ключа могут читать отчёты по хешу и обновлять их. Отчёты могут содержать конфиденциальные строки из файлов. Образцы обрабатываются во временной папке и удаляются после запроса. Том reports хранит ключ и отчёты без автоматической очистки. Следите за свободным местом. Для остановки используйте `docker compose down` без флага -v. Для обновления повторите запуск. После изменения правил задайте новое значение DECOMPAI_CACHE_VERSION в окружении Compose и повторите запуск, чтобы старые отчёты не использовались. Старые версии останутся в томе.
