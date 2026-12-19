"""Hash-first client for the shared analysis service."""
import hashlib
import http.client
import json
import uuid
from urllib.parse import urlsplit

from . import connection
from .pipeline import supplement_indicators
from .report_store import ReportStore
from .static_analysis.supervisor import MAX_BYTES


def enabled():
    return connection.load() is not None


def _exchange(profile, method, path, body=None, force=False, *, check=False):
    if not profile:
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


def scan(path, out, filename, force=False, *, profile=None):
    profile = profile or connection.load()
    with path.open("rb") as stream:
        body = stream.read(MAX_BYTES + 1)
    if len(body) > MAX_BYTES:
        raise ValueError("Лимит API — 32 МиБ")
    digest = hashlib.sha256(body).hexdigest()
    report = None if force else request("GET", digest, profile=profile)
    if report is None:
        report = request("POST", digest, body, force, profile=profile)
    report["server_run_id"] = report["run_id"]
    report.update(filename=filename, run_id=uuid.uuid4().hex)
    supplement_indicators(report, body)
    return report, ReportStore(out).save(report)
