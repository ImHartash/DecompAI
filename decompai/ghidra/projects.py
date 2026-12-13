"""One private headless project per opt-in UI server, leased to one request at a time."""
import logging
import os
import stat
import tempfile
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

IDLE_SECONDS = 15 * 60
MAX_PROJECT_BYTES = 256 * 1024 ** 2


def _usable(path):
    """Only keep a complete local project within the retention budget."""
    try:
        if (path.is_symlink() or not (path / "analysis.gpr").is_file()
                or not (path / "analysis.rep").is_dir()):
            return False
        total = 0
        pending = [path]
        while pending:
            with os.scandir(pending.pop()) as entries:
                for entry in entries:
                    info = entry.stat(follow_symlinks=False)
                    if stat.S_ISDIR(info.st_mode):
                        pending.append(entry.path)
                    elif stat.S_ISREG(info.st_mode):
                        total += info.st_size
                        if total > MAX_PROJECT_BYTES:
                            return False
                    else:
                        return False
        return True
    except OSError:
        return False


@dataclass
class Project:
    path: Path
    reused: bool = False
    keep: bool = False


class ProjectSession:
    def __init__(self):
        self._lock = threading.Lock()
        self._workspace = None
        self._key = None
        self._deadline = 0
        self._closed = False

    def _discard(self):
        if self._workspace is not None:
            workspace, self._workspace = self._workspace, None
            try:
                workspace.cleanup()
            except OSError:
                logging.getLogger(__name__).warning("Не удалось удалить временный проект Ghidra %s", workspace.name)

    @contextmanager
    def open(self, key):
        # The HTTP housekeeping loop must never delete a project used by Ghidra.
        with self._lock:
            if self._closed:
                raise ValueError("Сессия Ghidra закрыта.")
            if self._workspace and (self._key != key or time.monotonic() >= self._deadline
                                    or not _usable(Path(self._workspace.name))):
                self._discard()
            reused = self._workspace is not None
            if not reused:
                self._workspace = tempfile.TemporaryDirectory(prefix="decompai-ghidra-")
                self._key = key
            project = Project(Path(self._workspace.name), reused)
            try:
                yield project
            finally:
                if project.keep and _usable(project.path):
                    self._deadline = time.monotonic() + IDLE_SECONDS
                else:
                    self._discard()

    def expire(self):
        if self._lock.acquire(blocking=False):
            try:
                if time.monotonic() >= self._deadline:
                    self._discard()
            finally:
                self._lock.release()

    def close(self):
        with self._lock:
            self._closed = True
            self._discard()
