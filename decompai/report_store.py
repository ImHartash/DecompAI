"""Immutable analysis snapshots, supplemental artifacts and derived exports."""
import json
import re
import tempfile
import threading
from pathlib import Path

import psycopg

from . import database
from .database import artifacts
from .reporting import render

_EXPORTS = ("report.json", "findings.txt")
_WRITE_LOCK = threading.Lock()


def _record(run_id, kind, key, payload):
    return dict(run_id=run_id, kind=kind, artifact_key=key, payload=payload)


def _validate(record, snapshot):
    if not isinstance(record, dict):
        raise ValueError("Некорректный артефакт запуска.")
    kind, key, payload = record.get("kind"), record.get("artifact_key"), record.get("payload")
    if (record.get("run_id") != snapshot["run_id"] or not isinstance(payload, dict)
            or not isinstance(kind, str) or not kind or not isinstance(key, str) or not key):
        raise ValueError("Некорректный артефакт запуска.")
    if kind == "function":
        functions = payload.get("functions", [])
        if (not re.fullmatch(r"0|[1-9][0-9]{0,9}", key) or int(key) > 0xffffffff
                or payload.get("sample_sha256", snapshot["sha256"]) != snapshot["sha256"]
                or payload.get("requested_rva", int(key)) != int(key)
                or not isinstance(functions, list)
                or any(not isinstance(fn, dict) or fn.get("rva") != int(key) for fn in functions)):
            raise ValueError("Код функции не соответствует образцу или RVA.")


def _compose(snapshot, records):
    """Project additions into reserved fields only, without modifying the snapshot."""
    report = dict(snapshot)
    details = {}
    research = {}
    for record in records:
        _validate(record, snapshot)
        kind, key, payload = record["kind"], record["artifact_key"], record["payload"]
        if kind == "function":
            details[key] = payload
        else:
            research.setdefault(kind, {})[key] = payload
    if details:
        report["ghidra"] = dict(snapshot["ghidra"], function_details=details)
    if research:
        report["artifacts"] = research
    return report


def _local_snapshot(folder):
    path = folder / "snapshot.json"
    if not path.exists():
        if (folder / "artifacts").is_dir():
            return None, []
        path = folder / "report.json"
        if not path.exists():
            return None, []
    snapshot = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(snapshot, dict) or snapshot.get("run_id") != folder.name:
        raise ValueError("Снимок относится к другому запуску.")
    legacy = []
    if path.name == "report.json":
        # Old reports embedded additions in the exported JSON.
        details = snapshot.get("ghidra", {}).pop("function_details", {})
        legacy = [_record(folder.name, "function", key, value) for key, value in details.items()]
    return snapshot, legacy


def _publish(folder, snapshot, records, report):
    """Publish artifacts first so a reader never needs to trust a derived export."""
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=folder, prefix=".pending-") as scratch:
        staging = Path(scratch)
        for name in _EXPORTS:
            (staging / name).write_bytes(render(report, name))
        directory = folder / "artifacts"
        migrating = not directory.exists()
        if migrating:
            directory = staging / "artifacts"
            directory.mkdir(mode=0o700)
        for record in records:
            path = directory / f"{record['artifact_id']:020d}.json"
            if not path.exists():
                pending = staging / path.name
                pending.write_bytes(render(record, "report.json"))
                pending.rename(path)
        # First write to a legacy directory or a run restored from PostgreSQL.
        if not (folder / "snapshot.json").exists():
            pending = staging / "snapshot.json"
            pending.write_bytes(render(snapshot, "report.json"))
            pending.rename(folder / "snapshot.json")
        if migrating:
            directory.rename(folder / "artifacts")
        for name in _EXPORTS:
            (staging / name).replace(folder / name)


class ReportStore:
    """Use PostgreSQL for saved runs and the local snapshot for file-only runs."""

    def __init__(self, out):
        self.out = Path(out)

    def _folder(self, run_id):
        if not re.fullmatch(r"[a-f0-9]{32}", run_id):
            raise ValueError("Некорректный идентификатор отчёта.")
        return self.out / run_id

    def save(self, report, *, persist=True):
        """Publish the initial snapshot and both exports as one directory."""
        folder = self._folder(report["run_id"])
        if folder.exists():
            raise FileExistsError("Запуск с таким идентификатором уже сохранён.")
        self.out.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=self.out, prefix=".pending-") as scratch:
            staging = Path(scratch) / "report"
            staging.mkdir(mode=0o700)
            (staging / "artifacts").mkdir(mode=0o700)
            if persist:
                database.save_analysis(report)
            data = render(report, "report.json")
            (staging / "snapshot.json").write_bytes(data)
            (staging / "report.json").write_bytes(data)
            (staging / "findings.txt").write_bytes(render(report, "findings.txt"))
            staging.rename(folder)
        return folder

    def _load(self, run_id, *, snapshot_only=False):
        folder = self._folder(run_id)
        snapshot, legacy = _local_snapshot(folder)
        if snapshot is None or snapshot.get("database", {}).get("storage") == "saved":
            try:
                saved = artifacts.load_run(run_id, snapshot_only=snapshot_only)
            except (psycopg.Error, OSError, ValueError, TypeError):
                # The last local copy remains readable during an outage.
                saved = None
            if saved is not None:
                original, records = saved
                if (original.get("run_id") != run_id
                        or snapshot is not None and original.get("sha256") != snapshot["sha256"]):
                    raise ValueError("Запуск в PostgreSQL не соответствует отчёту.")
                return original, records, legacy
        if snapshot is None:
            raise FileNotFoundError("Исходный отчёт недоступен.")
        if snapshot_only:
            return snapshot, [], legacy
        records = [json.loads(file.read_text(encoding="utf-8"))
                   for file in sorted((folder / "artifacts").glob("*.json"))]
        return snapshot, records, legacy

    def snapshot(self, run_id):
        """Read the initial result independently of any later research."""
        return self._load(run_id, snapshot_only=True)[0]

    def view(self, run_id):
        snapshot, records, legacy = self._load(run_id)
        return _compose(snapshot, legacy + records)

    def find_upload(self, digest, filename, size, *, deep, sandbox):
        """A missing or unusable saved result must not prevent a new analysis."""
        try:
            saved = artifacts.find_upload(digest, filename, size, deep=deep, sandbox=sandbox)
            if saved is None:
                return None
            snapshot, records, created_at = saved
            folder = self._folder(snapshot["run_id"])
            if sandbox:
                sandbox_id = snapshot["sandbox"]["run_id"]
                if not re.fullmatch(r"[a-f0-9]{32}", sandbox_id):
                    return None
                assets = self.out / "sandbox" / sandbox_id
                if not all((assets / name).is_file() for name in
                           ("sandbox.json", "events.jsonl", "summary.txt", "trace.json")):
                    return None
            if not (folder / "snapshot.json").exists():
                local, legacy = _local_snapshot(folder)
                if local is not None and local.get("sha256") != digest:
                    return None
                records = legacy + records
            return _compose(snapshot, records), created_at
        except (psycopg.Error, OSError, ValueError, TypeError, KeyError, AttributeError):
            return None

    def export(self, run_id, name):
        return render(self.view(run_id), name)

    def add_artifact(self, run_id, kind, key, payload):
        """Append an attempt and publish the latest payload for each (kind, key)."""
        folder = self._folder(run_id)
        with _WRITE_LOCK:
            snapshot, records, legacy = self._load(run_id)
            additions = legacy + [_record(run_id, kind, key, payload)]
            for record in additions:
                _validate(record, snapshot)
            if snapshot.get("database", {}).get("storage") == "saved":
                records = artifacts.append(run_id, snapshot["sha256"], additions)
            else:
                last = records[-1]["artifact_id"] if records else 0
                for number, item in enumerate(additions, last + 1):
                    records.append(dict(item, artifact_id=number))
            report = _compose(snapshot, records)
            _publish(folder, snapshot, records, report)
            return report
