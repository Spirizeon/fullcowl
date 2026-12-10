"""Small SQLite layer. One connection, guarded by a lock, rows as dicts."""
from __future__ import annotations

import datetime as _dt
import json
import sqlite3
import threading
from typing import Any

from . import config

_lock = threading.RLock()
_conn: sqlite3.Connection | None = None

SCHEMA = """
CREATE TABLE IF NOT EXISTS tenants (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    industry TEXT,
    compliance TEXT,
    policy TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    role TEXT,
    approves TEXT
);

CREATE TABLE IF NOT EXISTS repos (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    path TEXT NOT NULL,
    language TEXT,
    enabled INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    repo_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    file TEXT NOT NULL,
    line INTEGER NOT NULL,
    message TEXT,
    fingerprint TEXT NOT NULL,
    source TEXT,
    catalog_id TEXT,
    raw TEXT
);

CREATE TABLE IF NOT EXISTS cases (
    id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL,
    repo_id TEXT NOT NULL,
    title TEXT NOT NULL,
    state TEXT NOT NULL,
    tier TEXT NOT NULL DEFAULT 'T1',
    expected TEXT NOT NULL DEFAULT 'attested',
    approver TEXT,
    repro_kind TEXT,
    repro_path TEXT,
    fix_dir TEXT,
    variant_of TEXT,
    reason TEXT,
    baseline TEXT,
    baseline_tests TEXT,
    patch_path TEXT,
    verification TEXT,
    lines INTEGER,
    commit_sha TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL,
    station TEXT NOT NULL,
    attempt INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL,
    detail TEXT,
    log_sha TEXT,
    started_at TEXT NOT NULL,
    ended_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL,
    type TEXT NOT NULL,
    payload TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS approvals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    decision TEXT NOT NULL,
    reason TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS bundles (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL,
    path TEXT NOT NULL,
    digest TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""


def now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")


def connect() -> sqlite3.Connection:
    global _conn
    if _conn is None:
        config.DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        _conn = sqlite3.connect(str(config.DB_PATH), check_same_thread=False)
        _conn.row_factory = sqlite3.Row
        _conn.execute("PRAGMA journal_mode=WAL")
        _conn.execute("PRAGMA foreign_keys=ON")
    return _conn


def close() -> None:
    global _conn
    with _lock:
        if _conn is not None:
            _conn.close()
            _conn = None


def init() -> None:
    conn = connect()
    with _lock:
        conn.executescript(SCHEMA)
        conn.commit()


def rows(sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    with _lock:
        cur = connect().execute(sql, params)
        return [dict(row) for row in cur.fetchall()]


def one(sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
    result = rows(sql, params)
    return result[0] if result else None


def execute(sql: str, params: tuple[Any, ...] = ()) -> int:
    with _lock:
        conn = connect()
        cur = conn.execute(sql, params)
        conn.commit()
        return int(cur.lastrowid or 0)


def dumps(value: Any) -> str:
    return json.dumps(value, sort_keys=True)


def loads(value: str | None, default: Any = None) -> Any:
    if not value:
        return default
    try:
        return json.loads(value)
    except json.JSONDecodeError:
        return default
