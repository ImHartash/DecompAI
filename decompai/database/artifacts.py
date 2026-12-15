"""Append-only research results belonging to a single analysis run."""
import psycopg
from psycopg.types.json import Jsonb

from ..errors import ArtifactStorageError
from . import ghidra_cache
from .connection import ARTIFACT_SCHEMA, configuration, connect


def _has_artifacts_table(conn):
    return conn.execute("SELECT to_regclass('analysis_artifacts') AS name").fetchone()["name"] is not None


def _latest(conn, run_id):
    return conn.execute("""
        SELECT DISTINCT ON (kind, artifact_key) artifact_id, run_id, kind, artifact_key, payload
        FROM analysis_artifacts WHERE run_id=%s
        ORDER BY kind, artifact_key, artifact_id DESC
    """, (run_id,)).fetchall()


def load_run(run_id, *, snapshot_only=False):
    """Read the snapshot and latest results, including pre-artifact installations."""
    config = configuration()
    if config is None:
        return None
    with connect(config) as conn:
        row = conn.execute("SELECT report FROM analysis_runs WHERE run_id=%s", (run_id,)).fetchone()
        if not row:
            return None
        if snapshot_only or not _has_artifacts_table(conn):
            return row["report"], []
        return row["report"], _latest(conn, run_id)


def find_upload(digest, filename, size, *, deep, sandbox):
    """Return the newest compatible snapshot and its additions in one connection."""
    config = configuration()
    if config is None:
        return None
    # Filename affects disguise checks. Never mix emulation with a static request.
    required = dict(schema_version=1, sha256=digest, filename=filename, size=size,
                    sandbox=dict(status="completed" if sandbox else "skipped"))
    if deep:
        required["ghidra"] = dict(export_complete=True, sample_sha256=digest)
    with connect(config) as conn, conn.cursor(name="uploads") as cursor:
        # A server-side cursor avoids transferring the whole history of large reports.
        cursor.itersize = 1
        cursor.execute("""
            SELECT run_id, created_at, report FROM analysis_runs
            WHERE sha256=%s AND report @> %s
            ORDER BY created_at DESC, run_id DESC
        """, (digest, Jsonb(required)))
        for row in cursor:
            report = row["report"]
            if report.get("run_id") != row["run_id"] or not _ready(report, deep):
                continue
            records = _latest(conn, row["run_id"]) if _has_artifacts_table(conn) else []
            return report, records, row["created_at"]
    return None


def _ready(report, deep):
    """Keep normal coverage limits, but exclude worker crashes and external traces."""
    if (not report.get("verdict") or not isinstance(report.get("pe"), dict)
            or not isinstance(report.get("evidence"), list) or not isinstance(report.get("findings"), list)):
        return False
    if report.get("stages", {}).get("static") not in ("completed", "partial") or "static_error" in report:
        return False
    if "trace_error" in report or any(item.get("rule") == "TRACE_EVENT" for item in report["findings"]):
        return False
    ghidra = report.get("ghidra", {})
    if ghidra.get("status", "skipped") == "skipped":
        return not deep
    # Older completed exports predate the process_completed flag.
    if "process_completed" not in ghidra and ghidra["status"] == "completed":
        ghidra = dict(ghidra, process_completed=True)
    return ghidra_cache.valid(ghidra, report["sha256"], None)


def append(run_id, digest, records):
    """Serialize writes per run and return the committed state for publication."""
    try:
        config = configuration()
        if config is None:
            raise ArtifactStorageError("Для дополнения этого отчёта требуется PostgreSQL.")
        with connect(config) as conn:
            if not conn.execute("SELECT 1 FROM analysis_runs WHERE run_id=%s AND sha256=%s FOR UPDATE",
                                (run_id, digest)).fetchone():
                raise ArtifactStorageError("Исходный запуск не найден в PostgreSQL.")
            if not _has_artifacts_table(conn):
                conn.execute(ARTIFACT_SCHEMA)
            for record in records:
                conn.execute("""
                    INSERT INTO analysis_artifacts(run_id,kind,artifact_key,payload)
                    VALUES(%s,%s,%s,%s)
                """, (run_id, record["kind"], record["artifact_key"], Jsonb(record["payload"])))
            return _latest(conn, run_id)
    except (psycopg.Error, ValueError, TypeError) as exc:
        raise ArtifactStorageError("Не удалось сохранить дополнение к отчёту в PostgreSQL.") from exc
