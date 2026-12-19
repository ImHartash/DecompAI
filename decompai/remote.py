"""Hash-first client for the shared analysis service."""
import hashlib
import http.client
import json
import re
import uuid
from urllib.parse import urlsplit

from . import __version__, connection, deep_share
from .pipeline import supplement_indicators
from .report_store import ReportStore
from .static_analysis.supervisor import MAX_BYTES


def enabled():
    return connection.load() is not None


def _exchange(profile, method, path, body=None, force=False, *, check=False):
    if not profile or profile.paused:
        raise ValueError("Общий сервер не настроен.")
    url = urlsplit(profile.url)
    token = profile.token
    if (not token or not token.isascii() or not token.isprintable() or " " in token
            or not url.hostname or url.username is not None or url.query or url.fragment):
        raise ValueError("Проверьте адрес сервера и ключ API.")
    if url.scheme == "https":
        client = http.client.HTTPSConnection
    elif url.scheme == "http" and url.hostname in ("localhost", "127.0.0.1", "::1"):
        client = http.client.HTTPConnection
    else:
        raise ValueError("Для удалённого API требуется HTTPS")
    conn = client(url.hostname, url.port, timeout=10 if check else 180)
    headers = {"Authorization": "Bearer " + token, "Content-Type": "application/octet-stream"}
    if isinstance(body, dict):
        headers["Content-Type"] = "application/json"
        body = deep_share.encode(body)
    if force:
        headers["X-Force-Reanalysis"] = "1"
    try:
        conn.request(method, url.path.rstrip("/") + path, body, headers)
        response = conn.getresponse()
        if response.status == 404 and method == "GET":
            if check:
                raise ValueError("Сервер не поддерживает проверку ключа. Обновите API.")
            return None, None
        if response.status == 401:
            raise ValueError("Сервер отклонил ключ (HTTP 401). Проверьте персональный ключ.")
        if response.status == 403:
            raise ValueError("Ключ не разрешает эту операцию (HTTP 403).")
        if response.status == 409 and path.endswith("/deep"):
            raise ValueError("Версия изменилась или новый отчёт потеряет опубликованные данные. Обновите историю.")
        if response.status == 409:
            raise ValueError("Отчёт изменился. Откройте историю повторно.")
        if response.status == 429:
            raise ValueError("Достигнут лимит записи. Повторите через минуту (HTTP 429).")
        if response.status != 200:
            raise ValueError(f"Ошибка API DecompAI (HTTP {response.status})")
        data = response.read(4096) if check else response.read()
        payload = json.loads(data)
        if not isinstance(payload, dict):
            raise ValueError("Некорректный ответ API.")
        return payload, response.getheader("X-Cache")
    except (OSError, http.client.HTTPException) as exc:
        raise ValueError("Нет связи с API DecompAI") from exc
    finally:
        conn.close()


def verify(url, token):
    if token.startswith("admin_"):
        raise ValueError("Введите персональный ключ, выданный в панели администратора.")
    candidate = connection.Connection(url, token)
    user, _ = _exchange(candidate, "GET", "/v1/me", check=True)
    if not isinstance(user, dict) or not isinstance(user.get("name"), str) or not user["name"]:
        raise ValueError("Сервер не подтвердил ключ.")
    return connection.Connection(url, token, user["name"])


def request(method, digest, body=None, force=False, *, profile=None):
    report, cache = _exchange(profile or connection.load(), method,
                              "/v1/reports/" + digest, body, force)
    if report is None and cache is None:
        return None
    if not isinstance(report, dict) or report.get("sha256") != digest:
        raise ValueError("SHA-256 ответа API не совпадает")
    report["server_cache"] = cache if cache in ("HIT", "MISS", "BYPASS") else "UNKNOWN"
    return report


def lookup(digest, out, *, profile):
    """Fetch by hash alone. There is no sample to upload or check locally."""
    if not re.fullmatch("[a-f0-9]{64}", digest):
        raise ValueError("Введите SHA-256 из 64 шестнадцатеричных символов.")
    report = request("GET", digest, profile=profile)
    if report is None:
        raise ValueError("На сервере нет отчёта для этого SHA-256. Нужна первая проверка файла.")
    report.update(server_run_id=report["run_id"], run_id=uuid.uuid4().hex)
    ReportStore(out).save(report, persist=False)
    return report


def scan(path, out, filename, force=False, *, profile=None):
    profile = profile or connection.load()
    with path.open("rb") as stream:
        body = stream.read(MAX_BYTES + 1)
    if len(body) > MAX_BYTES:
        raise ValueError("Лимит API — 32 МиБ")
    digest = hashlib.sha256(body).hexdigest()
    report = None if force else request("GET", digest, profile=profile)
    if report is None:
        user, _ = _exchange(profile, "GET", "/v1/me", check=True)
        action = "refresh" if force else "upload"
        # Older servers return only the name and allow both operations.
        if "permissions" in user and action not in user["permissions"]:
            message = "Ключ не разрешает реанализ." if force else "Отчёта на сервере нет. Ключ только для чтения."
            raise ValueError(message + " Файл не отправлен.")
        report = request("POST", digest, body, force, profile=profile)
    report["server_run_id"] = report["run_id"]
    report.update(filename=filename, run_id=uuid.uuid4().hex)
    supplement_indicators(report, body)
    return report, ReportStore(out).save(report)


def preview(report, current):
    """Only share bounded counts and external rule identifiers, never evidence or paths."""
    shared = report.get("server_run_id")
    if shared and (shared != current["run_id"] or report.get("indicator_source") != "local"):
        return []
    findings = report.get("findings", [])
    rules = [f["rule"] for f in findings if f.get("rule_file")]
    counts = {
        "database_hash": int(bool(report.get("database", {}).get("hash_match"))),
        "external_yara": len(rules),
        "certificate_lookup": sum(f["rule"].startswith("CSCB_") for f in findings),
    }
    if not shared:
        ghidra = report.get("ghidra") or {}
        if ghidra.get("export_complete"):
            counts["ghidra"] = len(ghidra.get("functions", []))
        sandbox = report.get("sandbox") or {}
        if sandbox.get("requested") and sandbox.get("data_status") != "insufficient":
            counts["sandbox"] = sandbox.get("event_count", 0)
    result = []
    for stage, count in counts.items():
        if (report["stages"].get(stage) != "completed"
                or current["stages"].get(stage) == "completed"):
            continue
        entry = dict(stage=stage, count=count, version=__version__)
        if stage == "external_yara":
            entry["rules"] = sorted({r for r in rules if re.fullmatch(r"[a-zA-Z0-9_]{1,96}", r)})[:20]
        result.append(entry)
    return result


def history(profile, report, *, version=None, confirmation=None, out=None, publish_deep=False):
    digest = report.get("sha256") or ""
    if not re.fullmatch("[a-f0-9]{64}", digest):
        raise ValueError("Нет SHA-256 для поиска на сервере.")
    path = "/v1/reports/" + digest
    suffix = "/versions/" + version if version else "/history"
    data, _ = _exchange(profile, "GET", path + suffix)
    if not data:
        raise ValueError("На сервере нет этой версии. Сначала выполните быструю проверку в режиме «Сервер» и проверьте версию API.")
    if data.get("sha256") != digest or (version and data.get("run_id") != version):
        raise ValueError("Ответ сервера не соответствует запросу.")
    if version:
        return data
    current = data["revisions"][0]
    if "shared_deep" in data and "publish" in data["permissions"] and (confirmation is None or publish_deep):
        try:
            deep = deep_share.build(report, current["run_id"], out)
            if deep:
                deep_share.validate(deep, digest)
                info = deep_share.describe(deep)
                if publish_deep:
                    if not confirmation or confirmation != info["checksum"]:
                        raise ValueError("Отчёт изменился. Откройте историю повторно.")
                    return _exchange(profile, "POST", path + "/deep", deep)[0]
                data["deep_preview"] = info
        except (ValueError, KeyError, TypeError, AttributeError, OSError) as exc:
            if publish_deep:
                raise
            data["deep_error"] = str(exc) if isinstance(exc, ValueError) else "Проверьте локальный журнал и отчёт."
    if publish_deep:
        raise ValueError("Нет доступа к публикации или углублённый отчёт недоступен.")
    stages = preview(report, current) if "publish" in data["permissions"] else []
    payload = dict(run_id=current["run_id"], stages=stages)
    checksum = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
    if confirmation is not None:
        if not stages or confirmation != checksum:
            raise ValueError("Сводка изменилась или недоступна. Обновите историю.")
        return _exchange(profile, "POST", path + "/supplements", payload)[0]
    data.update(preview=stages, confirmation=checksum)
    return data
