"""Per-user API connection. The endpoint and its token are stored as a pair."""
import json
import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_API_URL = "https://decompai.hqhacks-software.tech"


@dataclass(frozen=True)
class Connection:
    url: str
    token: str = field(repr=False)
    name: str = ""
    environment: bool = False


def profile_path():
    return Path.home() / ".decompai" / "connection"


def _dpapi(data, *, decrypt):
    import ctypes as c
    from ctypes import wintypes as w

    class Blob(c.Structure):
        _fields_ = [("size", w.DWORD), ("data", c.c_void_p)]

    source = c.create_string_buffer(data)
    original = Blob(len(data), c.cast(source, c.c_void_p))
    output = Blob()
    api = c.windll.crypt32
    fn = api.CryptUnprotectData if decrypt else api.CryptProtectData
    # Current user scope, CRYPTPROTECT_UI_FORBIDDEN.
    if not fn(c.byref(original), None, None, None, None, 1, c.byref(output)):
        raise OSError("Не удалось открыть хранилище ключей Windows.")
    try:
        return c.string_at(output.data, output.size)
    finally:
        c.windll.kernel32.LocalFree(c.c_void_p(output.data))


def save(connection):
    data = json.dumps(dict(url=connection.url, token=connection.token,
                           name=connection.name)).encode()
    if os.name == "nt":
        data = _dpapi(data, decrypt=False)
    path = profile_path()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, pending = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
        os.replace(pending, path)
    finally:
        Path(pending).unlink(missing_ok=True)


def load():
    if os.getenv("DECOMPAI_API_URL") or os.getenv("DECOMPAI_API_TOKEN"):
        return Connection(os.getenv("DECOMPAI_API_URL", DEFAULT_API_URL),
                          os.getenv("DECOMPAI_API_TOKEN", ""), environment=True)
    try:
        data = profile_path().read_bytes()
    except FileNotFoundError:
        return None
    if os.name == "nt":
        data = _dpapi(data, decrypt=True)
    try:
        obj = json.loads(data)
        if not all(isinstance(obj[key], str) for key in ("url", "token", "name")):
            raise ValueError()
        return Connection(obj["url"], obj["token"], obj["name"])
    except (ValueError, KeyError, TypeError) as exc:
        raise ValueError("Повреждены настройки подключения. Удалите ~/.decompai/connection.") from exc
