"""Hash-first client for the shared analysis service."""
import hashlib
import http.client
import json
import os
import uuid
from urllib.parse import urlsplit

from .report_store import ReportStore
from .static_analysis.supervisor import MAX_BYTES


DEFAULT_API_URL = "https://decompai.hqhacks-software.tech"


def enabled():
    return bool(os.getenv("DECOMPAI_API_URL") or os.getenv("DECOMPAI_API_TOKEN"))


def request(method, digest, body=None, force=False):
    url = urlsplit(os.getenv("DECOMPAI_API_URL", DEFAULT_API_URL))
    token = os.getenv("DECOMPAI_API_TOKEN")
    if not token or not url.hostname or url.username or url.query or url.fragment:
        raise ValueError("Проверьте DECOMPAI_API_URL и DECOMPAI_API_TOKEN")
    if url.scheme == "https":
        client = http.client.HTTPSConnection
    elif url.scheme == "http" and url.hostname in ("localhost", "127.0.0.1", "::1"):
        client = http.client.HTTPConnection
    else:
        raise ValueError("Для удалённого API требуется HTTPS")
    conn = client(url.hostname, url.port, timeout=180)
    headers = {"Authorization": "Bearer " + token, "Content-Type": "application/octet-stream"}
    if force:
        headers["X-Force-Reanalysis"] = "1"
    try:
        conn.request(method, url.path.rstrip("/") + "/v1/reports/" + digest, body, headers)
        response = conn.getresponse()
        if response.status == 404 and method == "GET":
            return None
        if response.status == 401:
            raise ValueError("Сервер отклонил ключ (HTTP 401). Проверьте DECOMPAI_API_TOKEN.")
        if response.status != 200:
            raise ValueError(f"Ошибка API DecompAI (HTTP {response.status})")
        report = json.loads(response.read())
        if not isinstance(report, dict) or report.get("sha256") != digest:
            raise ValueError("SHA-256 ответа API не совпадает")
        cache = response.getheader("X-Cache")
        report["server_cache"] = cache if cache in ("HIT", "MISS", "BYPASS") else "UNKNOWN"
        return report
    except (OSError, http.client.HTTPException) as exc:
        raise ValueError("Нет связи с API DecompAI") from exc
    finally:
        conn.close()


def scan(path, out, filename, force=False):
    with path.open("rb") as stream:
        body = stream.read(MAX_BYTES + 1)
    if len(body) > MAX_BYTES:
        raise ValueError("Лимит API — 32 МиБ")
    digest = hashlib.sha256(body).hexdigest()
    report = None if force else request("GET", digest)
    if report is None:
        report = request("POST", digest, body, force)
    report["server_run_id"] = report["run_id"]
    report.update(filename=filename, run_id=uuid.uuid4().hex)
    return report, ReportStore(out).save(report)
