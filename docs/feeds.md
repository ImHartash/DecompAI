[← README](../README.md) · [Быстрый запуск](quickstart.md) · [Лимиты](limits.md)

# Базы индикаторов и обновления

Сначала выполните [установку приложения](quickstart.md). PostgreSQL требуется для хранения индикаторов и истории.

## PostgreSQL на macOS и Linux

**macOS с Homebrew**

```sh
brew install python@3.12 postgresql@16
brew services start postgresql@16
export PATH="$(brew --prefix postgresql@16)/bin:$PATH"
```

В свежей установке Homebrew роль администратора PostgreSQL обычно совпадает с именем пользователя macOS. Проверьте подключение и задайте этой роли пароль для приложения.

```sh
psql -d postgres -c 'SELECT current_user'
psql -d postgres -c '\password'
```

**Ubuntu 24.04**, в том числе в WSL

```sh
sudo apt update
sudo apt install python3.12 python3.12-venv python3.12-dev build-essential postgresql postgresql-client
sudo service postgresql start
sudo -u postgres psql -c '\password postgres'
```

Если PostgreSQL уже настроен, используйте существующую роль с правом создавать базы и её пароль.

## Подготовка источников

Скачайте репозиторий или распакуйте его архив. Перейдите в каталог с `pyproject.toml`. Для сборки базы с нуля в нём нужны три источника. Если они уже есть в вашей копии проекта, переходите к инициализации базы.

- `rules/` — каталог правил YARA с исходной структурой вложенных папок.
- `full_sha256.txt` — выгрузка SHA-256 MalwareBazaar.
- `signature.txt` — блок-лист сертификатов MalwareBazaar CSCB.

## Инициализация и импорт

Выберите команду инициализации для своей установки. Она создаст базу `decompai` и таблицы, запросит пароль роли и сохранит подключение в `~/.config/decompai/database.json`.

```sh
# macOS с новым сервером Homebrew
.venv/bin/decompai db init --host 127.0.0.1 --port 5432 --user "$(id -un)" --name decompai

# Ubuntu или существующий сервер с ролью postgres
.venv/bin/decompai db init --host 127.0.0.1 --port 5432 --user postgres --name decompai
```

Импортируйте все три источника и проверьте результат.

```sh
.venv/bin/decompai db import --hashes full_sha256.txt --certificates signature.txt --rules rules
.venv/bin/decompai db status
```

В выводе импорта `active_files` показывает число файлов с успешно скомпилированными правилами. В выводе статуса проверьте, что `known_hashes`, `certificate_blocklist` и `yara_sources` больше нуля. В `rule_errors` перечислены ошибки компиляции. После импорта приложение использует данные из PostgreSQL.

## Windows

После установки и запуска сервера PostgreSQL создайте базу командой ниже. Введите пароль существующей роли `postgres` по запросу.

```powershell
.\.venv\Scripts\decompai.exe db init --host 127.0.0.1 --port 5432 --user postgres --name decompai
```

Если есть своя коллекция правил, импортируйте её через `db import --rules .\rules`. Для обновлений скопируйте шаблон конфигурации в профиль пользователя и впишите ключ MalwareBazaar.

```powershell
$config = Join-Path $HOME '.config\decompai\feeds.json'
if (!(Test-Path $config)) { Copy-Item .\feeds.example.json $config }
notepad $config
.\.venv\Scripts\decompai.exe db update
.\.venv\Scripts\decompai.exe db status
```

## Обновление баз из интернета

Для существующей установки используйте отдельную команду:

```sh
.venv/bin/decompai db update
.venv/bin/decompai db status
```

Она использует сохранённое подключение `~/.config/decompai/database.json`, автоматически добавляет необходимые поля и таблицу состояния обновлений. Настройки PostgreSQL и уже накопленные SHA-256 сохраняются. Новую установку сначала настройте через `db init`; исторические хеши импортируйте из `full_sha256.txt`.

Скопируйте `feeds.example.json` в `~/.config/decompai/feeds.json`, задайте свой ключ в поле `malwarebazaar_api_key` и ограничьте доступ:

```sh
mkdir -p ~/.config/decompai
# Выполняйте копирование только если конфигурация ещё не создана.
cp -n feeds.example.json ~/.config/decompai/feeds.json
chmod 600 ~/.config/decompai/feeds.json
```

Альтернативы: `--config /путь/к/config.json` или переменная `DECOMPAI_FEEDS_CONFIG`. Ключ из `DECOMPAI_BAZAAR_API_KEY` имеет приоритет над JSON. Ключ передаётся только в заголовке `Auth-Key` запросов к MalwareBazaar. Реальные ключи и пароли не добавляйте в Git; корневые `config.json` и `feeds.json` исключены из репозитория.

Обновляемые источники:

- **YARA:** [YARA Forge latest, пакет full](https://github.com/YARAHQ/yara-forge/releases/latest). Проверяется SHA-256 архива, если GitHub публикует его; распакованные исходники и скомпилированный набор сохраняются в PostgreSQL. При обновлении новый релиз Forge компилируется вместе с локальными правилами из PostgreSQL. Если предыдущая версия уже заменила ваши локальные правила, один раз выполните `.venv/bin/decompai db import --rules rules` из каталога проекта, затем `.venv/bin/decompai db update --only yara`. Неизменившийся архив повторно не компилируется; `--force` принудительно пересобирает его.
- **SHA-256 и сведения об образцах:** [MalwareBazaar recent_detections](https://bazaar.abuse.ch/api/#recent_detections), по умолчанию за 168 часов. Это образцы с определённым семейством за ограниченное окно, а не полная выгрузка. Старые хеши остаются в БД, новые добавляются, сведения обновляются. При перерыве дольше выбранного окна команда предупреждает о пропуске; для исторического покрытия снова импортируйте полную SHA-256 выгрузку. Полная выгрузка хешей не содержит семейства; оно появляется для записей, полученных из API.
- **Сертификаты:** [MalwareBazaar CSCB](https://bazaar.abuse.ch/api/#cscb), `query=get_cscb`. Обновляется полный снимок этого источника, включая удаление снятых с блокировки сертификатов. Пустой или некорректный ответ не заменяет рабочий список.

При анализе точное совпадение SHA-256 связывает файл с известным образцом: в `report.json` появляется `database.known_sample` с семейством (`signature`), тегами и ссылкой на MalwareBazaar, если эти сведения доступны. Семейство отображается в обычном отчёте и интерфейсе. Совпадение сертификата остаётся отдельной эвристикой и не доказывает тождество файлов. Анализ использует только локальную БД; сетевые обращения выполняет команда обновления.

Можно выбрать источники и окно:

```sh
.venv/bin/decompai db update --only hashes certificates --hours 48
.venv/bin/decompai db update --only yara --force
```

Все выбранные источники публикуются одной транзакцией: при сетевой ошибке, некорректных данных или любой ошибке компиляции YARA изменения индикаторов откатываются. Миграция схемы выполняется отдельно. Повторный запуск не создаёт дубликатов, одновременные обновления блокируются, временные файлы удаляются. Успех возвращает код 0 и JSON; ошибка — код 2. `db status` показывает время и результаты последних успешных обновлений в поле `updates`.

Команда выполняет одно обновление и завершается. Для автоматического запуска по расписанию добавьте её в системный планировщик, например в `crontab -e` каждый день в 04:00 по часовому поясу системы (замените путь на свой):

```cron
0 4 * * * /absolute/path/DecompAI/.venv/bin/decompai db update >> /absolute/path/DecompAI/feed-update.log 2>&1
```

PostgreSQL должен работать во время запуска. Если окружение называется `venv`, используйте `venv/bin/decompai` вместо `.venv/bin/decompai`.
