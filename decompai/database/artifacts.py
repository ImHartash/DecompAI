"""Append-only research results belonging to a single analysis run."""
import psycopg
from psycopg.types.json import Jsonb

from ..errors import ArtifactStorageError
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
