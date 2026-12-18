[← README](../README.md) · [Общий анализ](shared-analysis.md) · [Серверный API](server.md)

# Как развернуть DecompAI на Ubuntu VPS

В результате на сервере будет работать API быстрого анализа. Пользователь открывает веб-интерфейс **на своём компьютере**. На VPS по адресу `/docs` доступна документация Swagger, а по адресу `/health` — проверка готовности. Для закрытой команды достаточно SSH. Для доступа по домену потребуется HTTPS.

## 1. Подготовьте VPS

Пример рассчитан на Ubuntu 24.04 LTS, Bash и пользователя с sudo. Контейнер ограничен 2 ГиБ памяти. Оставьте запас для ОС, сборки и файлов базы. Серверный Python, Ghidra и PostgreSQL устанавливать отдельно не требуется.

Установите Git и curl. Если Docker ещё не установлен, следуйте [инструкции Docker для Ubuntu](https://docs.docker.com/engine/install/ubuntu/#install-using-the-apt-repository) с установкой плагина Compose. Проверьте доступ к Docker.

```bash
sudo apt update
sudo apt install -y git curl
sudo docker version
sudo docker compose version
```

## 2. Скачайте ветку форка и запустите API

Серверный код находится в ветке `feature/shared-analysis-server`. Следующие команды выполняйте на VPS. Для уже скачанного проекта перейдите в его корень и проверьте ветку через `git branch --show-current`.

```bash
git clone --branch feature/shared-analysis-server https://github.com/ImHartash/DecompAI.git decompai-server
cd decompai-server
sudo sh scripts/deploy.sh
```

Скрипт собирает образ, запускает контейнер в фоне и ждёт успешной проверки готовности. Повторный запуск использует тот же том с ключом и отчётами, если сохранить имя проекта Compose. Проверка после запуска

```bash
sudo docker compose ps
curl -fsS http://127.0.0.1:8787/health
```

Ожидайте статус `healthy` и ответ `{"ok":true}`. Порт 8787 привязан к loopback. Не открывайте его в панели провайдера.

## 3. Проверьте анализ и кэш

Следующий пример читает ключ из контейнера и передаёт его curl через стандартный ввод. Используйте Bash из корня проекта. Тест отправляет только демонстрационный файл из репозитория.

```bash
base=http://127.0.0.1:8787
sample=examples/empty.exe
hash=$(sha256sum "$sample" | cut -d ' ' -f1)
token=$(sudo docker compose exec -T api cat /data/token)
api_request() {
  printf 'Authorization: Bearer %s\n' "$token" |
    curl -fsS -H @- -D - -o /dev/null "$@" "$base/v1/reports/$hash"
}
api_request -H 'Content-Type: application/octet-stream' --data-binary "@$sample"
api_request
unset token
```

Оба ответа должны иметь статус 200. При первом запуске на пустой базе POST возвращает `X-Cache: MISS`, затем GET возвращает `X-Cache: HIT`. Если отчёт уже есть, оба запроса могут вернуть HIT. Обычный клиент сначала делает GET и отправляет файл только после 404 или при принудительном повторе.

## 4. Подключите пользователей

Выберите один вариант. Для обоих нужен ключ. Посмотреть его можно в приватной SSH-сессии на VPS.

```bash
sudo docker compose exec -T api cat /data/token
```

Передайте ключ по защищённому каналу. Не помещайте его в Git, скриншоты или клиентскую сборку. Ключ общий для команды. Каждый его обладатель может читать отчёты по хешу и обновлять их. Отчёт может содержать строки из файла.

### Вариант A. Закрытый доступ по SSH

На компьютере пользователя замените `user@server` логином и адресом VPS. Оставьте терминал открытым.

```bash
ssh -N -L 8787:127.0.0.1:8787 user@server
```

Используйте адрес `http://127.0.0.1:8787` в следующем шаге. Проверьте [Swagger UI](http://127.0.0.1:8787/docs) на компьютере пользователя.

### Вариант B. HTTPS на своём домене

Пример использует тестовый домен проекта. Если вы разворачиваете собственный сервер, замените домен во всех командах, включая настройку клиента.

1. Создайте DNS-запись A для `decompai.hqhacks-software.tech` с публичным IPv4 VPS. Добавляйте AAAA только при работающем IPv6.
2. Разрешите входящие TCP 80 и 443 у провайдера и в локальном firewall. Сохраните доступ по SSH. Проверьте, что порты свободны. Если на них уже работает прокси, добавьте маршрут в его конфигурацию.
3. [Установите Caddy на хост Ubuntu](https://caddyserver.com/docs/install#debian-ubuntu-raspbian). Откройте `sudoedit /etc/caddy/Caddyfile` и добавьте блок ниже. На чистой установке замените приветственный блок `:80`. Сохраните конфигурацию других сайтов.

```caddyfile
decompai.hqhacks-software.tech {
    reverse_proxy 127.0.0.1:8787 {
        transport http {
            response_header_timeout 180s
        }
    }
}
```

Проверьте конфигурацию и примените её. Caddy [получает и обновляет сертификаты автоматически](https://caddyserver.com/docs/automatic-https).

```bash
sudo caddy validate --config /etc/caddy/Caddyfile && sudo systemctl reload caddy
curl -fsS https://decompai.hqhacks-software.tech/health
```

Проверьте тот же URL с другой машины. В Swagger по пути `/docs` нажмите **Authorize** и введите ключ без слова Bearer. Документация, схема OpenAPI и проверка готовности доступны без ключа. Для закрытого сервиса ограничьте доступ на прокси по IP или VPN. При публичном доступе настройте ограничение частоты запросов у провайдера или на прокси. Этот пример Caddy сам по себе такого ограничения не вводит.

## 5. Запустите клиент Windows

На компьютере с Python 3.12 скачайте ту же ветку, как в шаге 2, и перейдите в каталог проекта. В PowerShell выполните

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
$env:DECOMPAI_API_URL = "https://decompai.hqhacks-software.tech"
$env:DECOMPAI_API_TOKEN = (Get-Credential -UserName api -Message "Ключ API в поле пароля").GetNetworkCredential().Password
.\.venv\Scripts\decompai.exe analyze examples/empty.exe
.\.venv\Scripts\decompai.exe ui
```

Для SSH подставьте URL из варианта A. Переменные действуют в текущем терминале. Проверьте адрес перед отправкой ключа. Без URL при наличии ключа клиент обращается к тестовому домену проекта. Для локального режима закройте клиент и запустите его в терминале без обеих переменных.

## 6. Обновляйте сервер с резервной копией

В корне проекта на VPS остановите API на время копирования. Архив содержит секрет и данные отчётов. Храните его вне репозитория с ограниченным доступом.

```bash
umask 077
backup="$HOME/decompai-$(date +%Y%m%d-%H%M%S).tar.gz"
sudo docker compose stop api
sudo docker compose run --rm --no-deps -T api tar -C /data -czf - . > "$backup" &&
  tar -tzf "$backup" >/dev/null && echo "Архив проверен: $backup"
sudo docker compose start api
```

Продолжайте только после успешной проверки архива. Сохраните идентификатор текущего коммита для отката.

```bash
git rev-parse HEAD
git pull --ff-only origin feature/shared-analysis-server && sudo sh scripts/deploy.sh
curl -fsS http://127.0.0.1:8787/health
```

При смене правил анализа задайте новое значение `DECOMPAI_CACHE_VERSION` в файле `.env` рядом с compose.yaml и повторите запуск. Например, `DECOMPAI_CACHE_VERSION=2` создаст отдельный кэш. Старые данные останутся в томе. Команда `sudo docker compose down` остановит сервис и сохранит том. **Флаг `-v` удалит том с отчётами и ключом.**

## Если что-то пошло не так

| Симптом | Что проверить |
|---|---|
| Контейнер не стал healthy | Выполните `sudo docker compose logs --tail=100 api`, проверьте память и место на диске. |
| Домен недоступен, локальный health работает | Проверьте DNS, порты 80/443 и `sudo journalctl -u caddy -n 50`. При 502 проверьте адрес прокси. |
| 401 | Сверьте ключ с `/data/token` и перезапустите клиент из терминала с актуальными переменными. |
| 404 при GET по хешу | В текущей версии кэша отчёта ещё нет. Отправьте POST с файлом. |
| 413 | Лимит API равен 32 МиБ. Проверьте также лимит прокси. |
| 503 | Заняты четыре места для запросов загрузки. Повторите через несколько секунд. |

Подробнее о форматах запросов, локальном запуске и SQLite см. в [справочнике API](server.md).
