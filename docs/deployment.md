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

## 3. Создайте персональный ключ и проверьте кэш

В каталоге проекта на VPS прочитайте относительный путь и пароль в приватной SSH-сессии.

```bash
sudo docker compose exec -T api cat /data/admin-path
sudo docker compose exec -T api cat /data/admin-token
```

До настройки HTTPS на своём компьютере откройте туннель `ssh -N -L 8787:127.0.0.1:8787 user@server`, подставив логин и адрес VPS. Добавьте путь из первой команды к `http://127.0.0.1:8787` или к своему HTTPS-домену, если он уже настроен. Сохраните слеш в конце. На странице **Вход** введите пароль из второй команды и [создайте персональный ключ](access.md) для проверки. При обычном открытии домена видна только страница о проекте.

На VPS из корня проекта выполните команды в Bash. Введите полученный персональный ключ `dai_…`. Проверка отправляет только демонстрационный файл из репозитория.

```bash
base=http://127.0.0.1:8787
sample=examples/empty.exe
hash=$(sha256sum "$sample" | cut -d ' ' -f1)
read -rsp 'Персональный ключ: ' token
echo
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

Выберите один вариант подключения. Выдайте каждому пользователю [собственный ключ](access.md) и передайте его вместе с адресом сервера по защищённому каналу. Отчёты доступны всем активным пользователям и могут содержать строки из файлов.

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

Проверьте тот же URL с другой машины. В Swagger по пути `/docs` нажмите **Authorize** и введите персональный ключ без слова Bearer. Документация, схема OpenAPI и проверка готовности доступны без ключа. Для закрытого сервиса ограничьте доступ на прокси по IP или VPN. При публичном доступе настройте ограничение частоты запросов у провайдера или на прокси. Этот пример Caddy сам по себе такого ограничения не вводит.

## 5. Запустите клиент Windows

На компьютере с Python 3.12 скачайте ту же ветку, как в шаге 2, и перейдите в каталог проекта. В Git Bash выполните

```bash
py -3.12 -m venv .venv
./.venv/Scripts/python.exe -m pip install -r requirements.txt
unset DECOMPAI_API_URL DECOMPAI_API_TOKEN
./.venv/Scripts/python.exe -m decompai ui
```

Нажмите **Подключение**, проверьте адрес и вставьте персональный ключ. Для SSH укажите `http://127.0.0.1:8787`. Для HTTPS укажите свой домен. Нажмите **Проверить и сохранить**. После перезагрузки страницы выберите `examples/empty.exe`. Клиент запомнит адрес и ключ для следующих запусков.

## Дополнительно. Общая база индикаторов

По умолчанию контейнер использует SQLite для кэша отчётов. Для одинаковых проверок известных хешей, правил YARA и блок-листа сертификатов у всех пользователей подключите сервер к отдельной PostgreSQL. Это необязательно, если каждый клиент использует [свою базу](shared-analysis.md).

1. Подготовьте PostgreSQL, доступную контейнеру по закрытой сети. `127.0.0.1` внутри контейнера указывает на сам контейнер. Не открывайте порт PostgreSQL в интернет. Замените `db.internal` и роль в примере. Для `db init` нужны права на создание базы и таблиц.
2. Запустите обновлённый Compose и выполните команды ниже. Пароль вводится по запросу. Файл `/data/database.json` сохраняется в томе и содержит учётные данные. Защищайте резервные копии тома.

```bash
sudo docker compose exec api decompai db init --host db.internal --port 5432 --user decompai --name decompai
sudo docker compose exec api decompai db status
```

3. Если база пустая, подготовьте [три источника](feeds.md) в каталоге `indicators` на VPS. Для импорта подключите его к временному контейнеру только для чтения. Набор YARA следует компилировать в той же среде, что и API.

```bash
sudo docker compose run --rm -v "$PWD/indicators:/indicators:ro" api decompai db import \
  --hashes /indicators/full_sha256.txt --certificates /indicators/signature.txt --rules /indicators/rules
sudo docker compose exec api decompai db status
```

4. Проверьте, что `known_hashes`, `certificate_blocklist` и `yara_sources` заполнены. После импорта измените `DECOMPAI_CACHE_VERSION` в `.env` на новое значение и повторите `sudo sh scripts/deploy.sh`. Для проверки одного ранее загруженного файла можно вместо смены версии нажать **Реанализ**. Старые отчёты SQLite не получают новые проверки задним числом.

## 6. Обновляйте сервер с резервной копией

В корне проекта на VPS остановите API на время копирования. Архив содержит секрет администратора, реестр ключей и отчёты. Восстановление старого архива может снова разрешить доступ по отозванным ключам. Храните его вне репозитория с ограниченным доступом.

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
| 401 | Проверьте в панели, не отозван ли персональный ключ. Для входа используйте [случайный путь и отдельный пароль](access.md). |
| 404 при GET по хешу | В текущей версии кэша отчёта ещё нет. Отправьте POST с файлом. |
| 413 | Лимит API равен 32 МиБ. Проверьте также лимит прокси. |
| 503 | Заняты четыре места для запросов загрузки. Повторите через несколько секунд. |

Подробнее о форматах запросов, локальном запуске и SQLite см. в [справочнике API](server.md).
