"""Bounded, transactional history for a single shared report cache."""
import json
import re
import sqlite3
import zlib
from contextlib import closing
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

from . import deep_share

MAX_PREVIOUS = 5
PAGE_SIZE = 20


class StageSummary(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    stage: Literal["database_hash", "external_yara", "certificate_lookup", "ghidra", "sandbox"]
    count: int = Field(ge=0, le=10_000_000)
    version: str = Field(max_length=60, pattern=r"^[a-zA-Z0-9._+ -]+$")
    rules: list[str] = Field(default_factory=list, max_length=20)


class Supplement(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    run_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    stages: list[StageSummary] = Field(min_length=1, max_length=5)


def initialize(db):
    db.executescript("""
        CREATE TABLE IF NOT EXISTS revisions (
            id INTEGER PRIMARY KEY, sha TEXT NOT NULL, run TEXT NOT NULL,
            info TEXT NOT NULL, archive BLOB, UNIQUE(sha,run));
        CREATE INDEX IF NOT EXISTS revisions_by_sha ON revisions(sha,id);
        CREATE INDEX IF NOT EXISTS archived ON revisions(id) WHERE archive IS NOT NULL;
        CREATE TABLE IF NOT EXISTS deep_reports (
            sha TEXT PRIMARY KEY, info TEXT NOT NULL, payload BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS additions (
            id INTEGER PRIMARY KEY, sha TEXT NOT NULL, run TEXT NOT NULL,
            stage TEXT NOT NULL, author INTEGER NOT NULL, content TEXT NOT NULL,
            created TEXT DEFAULT CURRENT_TIMESTAMP);
        CREATE INDEX IF NOT EXISTS additions_by_sha ON additions(sha,stage,id);
    """)


def summary(report, created=None, author=None, ruleset=None):
    return dict(run_id=report.get("run_id"), created=created, author=author, ruleset=ruleset,
                score=(report.get("heuristic") or {}).get("score"), verdict=report.get("verdict"),
                stages=report.get("stages", {}), findings=len(report.get("findings", [])),
                rules=sorted({item["rule"] for item in report.get("findings", [])})[:100])


def current_info(db, digest, payload=None):
    """Use the compact metadata, except on first access to a pre-upgrade report."""
    row = db.execute("SELECT info FROM revisions WHERE sha=? ORDER BY id DESC LIMIT 1",
                     (digest,)).fetchone()
    if row:
        return json.loads(row[0])
    if payload is None:
        row = db.execute("SELECT payload FROM reports WHERE sha256=?", (digest,)).fetchone()
        if not row:
            raise HTTPException(404, "Report not found")
        payload = row[0]
    return summary(json.loads(payload))


def save(db, digest, report, data, author, ruleset):
    """Keep the live payload in its original table and compress old versions only."""
    db.execute("BEGIN IMMEDIATE")
    old = db.execute("SELECT payload FROM reports WHERE sha256=?", (digest,)).fetchone()
    if old:
        prior = current_info(db, digest, old[0])
        # Do not silently downgrade an existing result when a dependency disappears.
        if any(state == "completed" and report["stages"].get(stage) != "completed"
               for stage, state in prior.get("stages", {}).items()):
            return False
        run = prior.get("run_id")
        if run:
            db.execute("INSERT OR IGNORE INTO revisions(sha,run,info) VALUES(?,?,?)",
                       (digest, run, json.dumps(prior)))
            db.execute("UPDATE revisions SET archive=? WHERE sha=? AND run=?",
                       (zlib.compress(old[0], 1), digest, run))
    stamp = db.execute("SELECT CURRENT_TIMESTAMP").fetchone()[0]
    db.execute("INSERT INTO revisions(sha,run,info) VALUES(?,?,?)",
               (digest, report["run_id"], json.dumps(summary(report, stamp, author, ruleset))))
    db.execute("INSERT OR REPLACE INTO reports VALUES (?, ?)", (digest, data))
    db.execute("""DELETE FROM revisions WHERE sha=? AND id IN (
        SELECT id FROM revisions WHERE sha=? ORDER BY id DESC LIMIT -1 OFFSET ?)""",
               (digest, digest, MAX_PREVIOUS + 1))
    return True


def history(path, digest, ruleset):
    with closing(sqlite3.connect(path)) as db:
        db.execute("BEGIN")
        revisions = [json.loads(row[0]) for row in db.execute(
            "SELECT info FROM revisions WHERE sha=? ORDER BY id DESC", (digest,))]
        if not revisions:
            revisions = [current_info(db, digest)]
        additions = [dict(run_id=run, author=author, created=created, **json.loads(content))
                     for run, author, created, content in db.execute(
                         "SELECT run,author,created,content FROM additions WHERE sha=? ORDER BY id DESC",
                         (digest,))]
        deep = db.execute("SELECT info FROM deep_reports WHERE sha=?", (digest,)).fetchone()
    return dict(sha256=digest, revisions=revisions, additions=additions, ruleset=ruleset,
                shared_deep=json.loads(deep[0]) if deep else None,
                outdated=revisions[0]["ruleset"] != ruleset)


def version(path, digest, run):
    with closing(sqlite3.connect(path)) as db:
        db.execute("BEGIN")
        row = db.execute("SELECT archive FROM revisions WHERE sha=? AND run=?", (digest, run)).fetchone()
        if row and row[0] is not None:
            return zlib.decompress(row[0])
        latest = db.execute("SELECT payload FROM reports WHERE sha256=?", (digest,)).fetchone()
        if latest and (row or current_info(db, digest, latest[0])["run_id"] == run):
            return latest[0]
    raise HTTPException(404, "Version not found")


def publish(path, digest, user, payload):
    if len({s.stage for s in payload.stages}) != len(payload.stages):
        raise HTTPException(422, "Duplicate stage")
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        current = current_info(db, digest)
        if current.get("run_id") != payload.run_id:
            raise HTTPException(409, "Server version changed")
        saved = 0
        for item in payload.stages:
            if current["stages"].get(item.stage) == "completed":
                raise HTTPException(409, "Stage already completed")
            if item.stage == "database_hash" and item.count > 1:
                raise HTTPException(422, "Invalid hash match count")
            if (item.rules and item.stage != "external_yara"
                    or len(item.rules) > item.count
                    or any(not re.fullmatch("[a-zA-Z0-9_]{1,96}", rule) for rule in item.rules)):
                raise HTTPException(422, "Invalid rule")
            content = item.model_dump_json()
            previous = db.execute("""SELECT content FROM additions WHERE sha=? AND stage=?
                                   AND author=? AND run=? ORDER BY id DESC LIMIT 1""",
                                  (digest, item.stage, user, payload.run_id)).fetchone()
            if previous and previous[0] == content:
                continue
            db.execute("INSERT INTO additions(sha,run,stage,author,content) VALUES (?,?,?,?,?)",
                       (digest, payload.run_id, item.stage, user, content))
            db.execute("""DELETE FROM additions WHERE id IN (SELECT id FROM additions
                        WHERE sha=? AND stage=? ORDER BY id DESC LIMIT -1 OFFSET 5)""",
                       (digest, item.stage))
            saved += 1
        return {"saved": saved}


def publish_deep(path, digest, author, raw):
    try:
        data = json.loads(raw)
        deep_share.validate(data, digest)
        normalized = deep_share.encode(data)
        info = deep_share.describe(data, normalized)
        if "findings" in data["assessment"]:
            info["findings"] = len(data["assessment"]["findings"])
        compressed = zlib.compress(normalized, 1)
    except (ValueError, KeyError, TypeError, RecursionError, AttributeError, OverflowError):
        raise HTTPException(422, "Invalid deep report")
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        current = current_info(db, digest)
        if current["run_id"] != info["base_run_id"]:
            raise HTTPException(409, "Server version changed")
        row = db.execute("SELECT info FROM deep_reports WHERE sha=?", (digest,)).fetchone()
        if row:
            previous = json.loads(row[0])
            if previous["checksum"] == info["checksum"]:
                return {"saved": 0}
            if (any(stage not in info["stages"] or
                    (status == "completed" and info["stages"][stage] != "completed")
                    for stage, status in previous["stages"].items())
                    or previous["code"] > info["code"]):
                raise HTTPException(409, "Would lose published results")
        info.update(author=author, created=db.execute("SELECT CURRENT_TIMESTAMP").fetchone()[0])
        db.execute("INSERT OR REPLACE INTO deep_reports VALUES(?,?,?)",
                   (digest, json.dumps(info), compressed))
    return {"saved": 1}


def with_deep(payload, info, compressed):
    # Server findings, score, and stage statuses stay authoritative and unchanged.
    if not compressed:
        return payload
    return b"".join((payload.rstrip()[:-1], b', "shared_deep":{"info":', info.encode(),
                     b',"report":', zlib.decompress(compressed), b'}}'))


def totals(path):
    with closing(sqlite3.connect(path)) as db:
        db.execute("BEGIN")
        return dict(files=db.execute("SELECT count(*) FROM reports").fetchone()[0],
                    deep=db.execute("SELECT count(*) FROM deep_reports").fetchone()[0],
                    archived=db.execute("SELECT count(*) FROM revisions WHERE archive IS NOT NULL").fetchone()[0],
                    additions=db.execute("SELECT count(*) FROM additions").fetchone()[0])


def catalog(path, prefix, before):
    """Page by last successful save. Never read report or archive payloads here."""
    where, params = [], []
    if prefix:
        where.append("sha256 >= ? AND sha256 < ?")
        params.extend([prefix, prefix + "g"])
    if before is not None:
        where.append("rowid < ?")
        params.append(before)
    clause = " WHERE " + " AND ".join(where) if where else ""
    # reports is written with INSERT OR REPLACE. A refresh moves the hash to the front.
    with closing(sqlite3.connect(path)) as db:
        db.execute("BEGIN")
        page = db.execute("SELECT rowid, sha256 FROM reports" + clause +
                          " ORDER BY rowid DESC LIMIT ?", (*params, PAGE_SIZE + 1)).fetchall()
        if not page:
            return dict(items=[], before=None)
        items = {sha: dict(sha256=sha, revisions=[], deep=None) for _, sha in page[:PAGE_SIZE]}
        digests = tuple(items)
        marks = ",".join("?" for _ in digests)
        fields = ("created", "author", "verdict", "score", "findings", "ruleset", "run_id")
        for sha, raw in db.execute(f"SELECT sha,info FROM revisions WHERE sha IN ({marks}) ORDER BY sha,id DESC",
                                   digests):
            info = json.loads(raw)
            items[sha]["revisions"].append({k: info.get(k) for k in fields})
        for sha, raw in db.execute(f"SELECT sha,info FROM deep_reports WHERE sha IN ({marks})", digests):
            items[sha]["deep"] = json.loads(raw)
    return dict(items=list(items.values()), before=page[PAGE_SIZE - 1][0] if len(page) > PAGE_SIZE else None)
