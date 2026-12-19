"""Loopback-only browser interface to the same analysis pipeline as the CLI."""
import hashlib
import json
import re
import secrets
import tempfile
import threading
import webbrowser
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlsplit

from . import connection, remote
from .errors import ArtifactStorageError
from .pipeline import analyze
from .report_store import ReportStore
from .sandbox.emulator import check_environment
from .static_analysis.supervisor import MAX_BYTES
from .ghidra import availability
from .ghidra.functions import decompile, load_request
from .ghidra.projects import ProjectSession

WEB = Path(__file__).with_name("web")
ASSETS = {
    "/": ("index.html", "text/html"),
    "/app.css": ("app.css", "text/css"),
    "/call-graph.js": ("call-graph.js", "text/javascript"),
    "/connection.js": ("connection.js", "text/javascript"),
    "/history.js": ("history.js", "text/javascript"),
    "/app.js": ("app.js", "text/javascript"),
}
HISTORY = re.compile(r"/api/history/([a-f0-9]{32})(?:/([a-f0-9]{32}))?")
DOWNLOAD = re.compile(r"/reports/([a-f0-9]{32})/(report\.json|findings\.txt)")
SANDBOX_ASSET = re.compile(
    r"/sandbox/([a-f0-9]{32})/(sandbox\.json|events\.jsonl|summary\.txt|trace\.json"
    r"|raw/(?:worker\.json|stdout\.log|stderr\.log))"
)


def sandbox_mime(name):
    if name.endswith(".json"):
        return "application/json"
    if name == "events.jsonl":
        return "application/x-ndjson"
    return "text/plain"


class LocalServer(ThreadingHTTPServer):
    def __init__(self, port, out, *, reuse_ghidra_project=False):
        self.profile = connection.load(include_paused=True)
        self.connection_version = secrets.token_hex(12)
        self.ghidra_session = ProjectSession() if reuse_ghidra_project else None
        super().__init__(("127.0.0.1", port), Handler)
        self.out = out.resolve()
        self.reports = ReportStore(self.out)
        self.analysis_slot = threading.BoundedSemaphore(1)

    @property
    def active_profile(self):
        profile = self.profile
        return profile if profile and not profile.paused else None

    def service_actions(self):
        if self.ghidra_session:
            self.ghidra_session.expire()

    def server_close(self):
        super().server_close()
        if self.ghidra_session:
            self.ghidra_session.close()


class Handler(BaseHTTPRequestHandler):
    timeout = 30

    def reply(self, status, body, mime="application/json", download=None, *, report_created_at=None, report_source=None):
        self.send_response(status)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; object-src 'none'; "
                         "base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
        if download:
            self.send_header("Content-Disposition", f'attachment; filename="{download}"')
        if report_source:
            self.send_header("X-Report-Source", report_source)
        if report_created_at is not None:
            self.send_header("X-Report-Created-At", report_created_at.isoformat())
        self.end_headers()
        self.wfile.write(body)

    def error(self, status, message):
        self.reply(status, json.dumps({"error": message}, ensure_ascii=False).encode())

    def local_request(self):
        port = self.server.server_port
        host = self.headers.get("Host")
        if host not in (f"127.0.0.1:{port}", f"localhost:{port}"):
            self.error(403, "Используйте локальный адрес, указанный при запуске.")
            return False
        origin = self.headers.get("Origin")
        if origin is not None and origin != "http://" + host:
            self.error(403, "Запрос должен исходить из локального интерфейса.")
            return False
        return True

    def do_GET(self):
        if not self.local_request():
            return
        path = urlsplit(self.path).path
        if path in ASSETS:
            file, mime = ASSETS[path]
            data = (WEB / file).read_bytes()
            if file == "index.html":
                version = self.server.connection_version
                mode = "Локальный режим"
                notice = "Быстрый анализ выполняется на этом компьютере. Общий сервер не настроен."
                if self.server.profile:
                    data = data.replace(b'<body>', b'<body data-configured="1">')
                    notice = "Локальный режим. Файл и SHA-256 не отправляются на общий сервер."
                if self.server.active_profile:
                    mode = "Общий сервер"
                    notice = "Быстрый анализ отправляет SHA-256 и при необходимости файл на общий сервер."
                    data = data.replace(b'<body ', b'<body data-remote="1" ', 1)
                data = data.replace(b"<body", b'<body data-connection="' + version.encode() + b'"', 1)
                data = data.replace(b"{{mode}}", mode.encode()).replace(b"{{upload_notice}}", notice.encode())
            self.reply(200, data, mime)
        elif match := HISTORY.fullmatch(path):
            self.history(*match.groups())
        elif path == "/api/connection":
            self.connection_status()
        elif path == "/api/engine":
            self.reply(200, json.dumps(availability(), ensure_ascii=False).encode())
        elif path == "/api/sandbox":
            self.reply(200, json.dumps(check_environment(), ensure_ascii=False).encode())
        else:
            match = DOWNLOAD.fullmatch(path)
            if match:
                run_id, name = match.groups()
                try:
                    body = self.server.reports.export(run_id, name)
                except (OSError, ValueError):
                    self.error(404, "Отчёт недоступен.")
                    return
                self.reply(200, body, "application/json" if name == "report.json" else "text/plain", name)
                return
            match = SANDBOX_ASSET.fullmatch(path)
            if match:
                run_id, name = match.groups()
                try:
                    body = (self.server.out / "sandbox" / run_id / name).read_bytes()
                except OSError:
                    self.error(404, "Отчёт песочницы недоступен.")
                    return
                self.reply(200, body, sandbox_mime(name))
                return
            self.error(404, "Страница не найдена.")

    def lookup(self):
        if self.headers.get("Origin") != "http://" + self.headers["Host"]:
            return self.error(403, "Откройте локальный интерфейс.")
        if not self.server.analysis_slot.acquire(blocking=False):
            return self.error(409, "Дождитесь завершения текущего запроса.")
        try:
            profile = self.server.active_profile
            if not profile or self.headers.get("X-Connection-Version") != self.server.connection_version:
                return self.error(409, "Проверьте подключение и обновите страницу.")
            digest = self.headers.get("X-SHA256", "").strip().lower()
            report = remote.lookup(digest, self.server.out, profile=profile)
            self.reply(200, json.dumps(report, ensure_ascii=False).encode(), report_source="server_hit")
        except ValueError as exc:
            self.error(400, str(exc))
        except (KeyError, TypeError, OSError, ArtifactStorageError):
            self.error(400, "Не удалось открыть серверный отчёт.")
        finally:
            self.server.analysis_slot.release()

    def history(self, run_id, version, confirmation=None, *, publish_deep=False):
        if not self.server.analysis_slot.acquire(blocking=False):
            return self.error(409, "Дождитесь завершения текущего запроса.")
        try:
            profile = self.server.active_profile
            if not profile or self.headers.get("X-Connection-Version") != self.server.connection_version:
                return self.error(409, "Проверьте подключение и обновите страницу.")
            snapshot = self.server.reports.view(run_id)
            value = remote.history(profile, snapshot, version=version, confirmation=confirmation,
                                   out=self.server.out, publish_deep=publish_deep)
            self.reply(200, json.dumps(value, ensure_ascii=False).encode(),
                       download=version + ".json" if version else None)
        except ValueError as exc:
            self.error(400, str(exc))
        except (KeyError, IndexError, TypeError, OSError, ArtifactStorageError):
            self.error(400, "Не удалось прочитать отчёт или историю.")
        finally:
            self.server.analysis_slot.release()

    def connection_status(self):
        profile = self.server.profile
        external = bool(profile and profile.environment)
        return self.reply(200, json.dumps({
            "connected": bool(self.server.active_profile),
            "configured": bool(profile),
            "version": self.server.connection_version,
            "environment": external,
            "url": profile.url if profile and not external else connection.DEFAULT_API_URL,
            "name": profile.name if profile else "",
        }).encode())

    def configure(self):
        if (self.headers.get("Origin") != "http://" + self.headers["Host"]
                or self.headers.get("Content-Type") != "application/json"):
            return self.error(403, "Откройте настройки в локальном интерфейсе.")
        if not self.server.analysis_slot.acquire(blocking=False):
            return self.error(409, "Дождитесь завершения анализа.")
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 4096 or self.headers.get("Transfer-Encoding"):
                return self.error(400, "Недопустимый размер запроса.")
            data = json.loads(self.rfile.read(length))
            if not isinstance(data, dict):
                return self.error(400, "Проверьте параметры подключения.")
            profile = self.server.profile
            version = self.headers.get("X-Connection-Version")
            if version is not None and version != self.server.connection_version:
                return self.error(409, "Настройки подключения изменились. Обновите страницу.")
            if set(data) == {"mode"} and data["mode"] in ("local", "server"):
                if not profile or not version:
                    return self.error(409, "Проверьте подключение и обновите страницу.")
                updated = replace(profile, paused=data["mode"] == "local")
                if not profile.environment:
                    if connection.load(include_paused=True) != profile:
                        return self.error(409, "Профиль изменён в другом окне. Перезапустите клиент.")
                    connection.save(updated)
                self.server.profile = updated
            elif profile and profile.environment:
                return self.error(409, "Настройки заданы через переменные окружения.")
            elif data == {"disconnect": True}:
                connection.profile_path().unlink(missing_ok=True)
                self.server.profile = None
            elif all(isinstance(data.get(key), str) for key in ("url", "token")):
                profile = remote.verify(data["url"].strip().rstrip("/"), data["token"].strip())
                connection.save(profile)
                self.server.profile = profile
            else:
                return self.error(400, "Укажите адрес и ключ.")
            self.server.connection_version = secrets.token_hex(12)
            self.connection_status()
        except (json.JSONDecodeError, UnicodeError):
            return self.error(400, "Проверьте адрес сервера и формат ключа.")
        except ValueError as exc:
            return self.error(400, str(exc))
        except OSError:
            return self.error(500, "Не удалось изменить настройки в профиле пользователя.")
        finally:
            self.server.analysis_slot.release()

    def do_POST(self):
        if not self.local_request():
            return
        if self.path == "/api/lookup":
            return self.lookup()
        match = HISTORY.fullmatch(self.path)
        if match and not match[2]:
            if self.headers.get("Origin") != "http://" + self.headers["Host"]:
                return self.error(403, "Требуется подтверждение в локальном интерфейсе.")
            if "X-Confirm-Deep" in self.headers:
                return self.history(*match.groups(), confirmation=self.headers["X-Confirm-Deep"], publish_deep=True)
            return self.history(*match.groups(), confirmation=self.headers.get("X-Confirm-Summary", ""))
        if self.path == "/api/connection":
            return self.configure()
        if self.path not in ("/api/analyze", "/api/decompile"):
            return self.error(404, "Неизвестная операция.")
        if self.headers.get("Content-Type") != "application/octet-stream":
            return self.error(415, "Ожидаются байты одного файла.")
        try:
            size = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return self.error(411, "Не указан размер файла.")
        if size < 0 or self.headers.get("Transfer-Encoding"):
            return self.error(400, "Некорректный размер запроса.")
        if size > MAX_BYTES:
            return self.error(413, "Файл превышает лимит 32 МиБ.")
        function_request = self.path == "/api/decompile"
        if self.headers.get("X-Analysis-Profile", "standard") != "standard":
            return self.error(400, "Неизвестный профиль анализа.")
        mode = self.headers.get("X-Analysis-Mode", "quick")
        if mode not in ("quick", "deep"):
            return self.error(400, "Неизвестный режим анализа.")
        force = self.headers.get("X-Force-Reanalysis", "0")
        if force not in ("0", "1"):
            return self.error(400, "Некорректный параметр реанализа.")
        sandbox = self.headers.get("X-Sandbox", "0")
        if sandbox not in ("0", "1"):
            return self.error(400, "Некорректный параметр песочницы.")
        if sandbox == "1" and mode != "deep":
            return self.error(400, "Песочница доступна только вместе с углублённым анализом.")
        filename = unquote(self.headers.get("X-File-Name", "")).replace("\\", "/").split("/")[-1]
        if not function_request and (not filename or len(filename) > 255 or not filename.isprintable()):
            return self.error(400, "Некорректное имя файла.")
        if not self.server.analysis_slot.acquire(blocking=False):
            return self.error(409, "Идёт другой анализ. Повторите загрузку после его завершения.")
        report_created_at = None
        report_source = None
        try:
            # A different tab may have enabled uploads after this page was loaded.
            version = self.headers.get("X-Connection-Version")
            if version is not None and version != self.server.connection_version:
                return self.error(409, "Настройки подключения изменились. Обновите страницу.")
            if function_request:
                try:
                    original, rva = load_request(self.server.out, self.headers.get("X-Report-Id", ""),
                                                 self.headers.get("X-Function-RVA", ""))
                except FileNotFoundError:
                    return self.error(404, "Исходный отчёт недоступен. Повторите углублённый анализ.")
                except (ValueError, OSError):
                    return self.error(400, "Отчёт или RVA недоступны. Выберите внутреннюю функцию из углублённого отчёта.")
            with tempfile.TemporaryDirectory(prefix="decompai-upload-") as tmp:
                path = Path(tmp) / "upload.bin"
                digest = hashlib.sha256() if not function_request and force == "0" else None
                with path.open("xb") as stream:
                    remaining = size
                    while remaining:
                        block = self.rfile.read(min(remaining, 256 * 1024))
                        if not block:
                            return self.error(400, "Загрузка файла прервана.")
                        stream.write(block)
                        if digest is not None:
                            digest.update(block)
                        remaining -= len(block)
                saved = None
                shared = self.server.active_profile is not None and mode == "quick" and not function_request
                if digest is not None and not shared:
                    saved = self.server.reports.find_upload(digest.hexdigest(), filename, size,
                                                            deep=mode == "deep", sandbox=sandbox == "1")
                if function_request:
                    report = decompile(path, original, rva, Path(tmp), self.server.out,
                                       ghidra_session=self.server.ghidra_session)
                elif shared:
                    report, _ = remote.scan(path, self.server.out, filename, force == "1",
                                            profile=self.server.active_profile)
                    report_source = {"HIT": "server_hit", "MISS": "server_miss",
                                     "BYPASS": "server_bypass"}.get(report.get("server_cache"), "server")
                elif saved is not None:
                    report, report_created_at = saved
                    report_source = "local_db"
                else:
                    report_source = "local_new"
                    report, _ = analyze(path, self.server.out, display_name=filename,
                                        deep=mode == "deep", sandbox=sandbox == "1",
                                        ghidra_session=self.server.ghidra_session)
        except ValueError as exc:
            return self.error(400, str(exc))
        except ArtifactStorageError as exc:
            return self.error(503, str(exc))
        except OSError:
            return self.error(500, "Не удалось прочитать загрузку или сохранить отчёт.")
        except Exception as exc:  # Unexpected analyzer failure must still answer the page.
            self.log_error("analysis failed: %s", type(exc).__name__)
            return self.error(500, "Внутренняя ошибка анализа.")
        finally:
            self.server.analysis_slot.release()
        self.reply(200, json.dumps(report, ensure_ascii=False).encode(),
                   report_created_at=report_created_at, report_source=report_source)


def serve(port, out, open_browser=True, *, reuse_ghidra_project=False):
    with LocalServer(port, out, reuse_ghidra_project=reuse_ghidra_project) as server:
        url = f"http://127.0.0.1:{server.server_port}/"
        print(f"DecompAI · {url}  (Ctrl+C для остановки)", flush=True)
        if open_browser:
            webbrowser.open(url)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
