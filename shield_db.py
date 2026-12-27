"""Local SQLite store for Shield policies, sessions, and audit events."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator


ROOT = Path(__file__).resolve().parent
DATABASE_PATH = ROOT / "shield.db"
_LOCK = threading.Lock()


@contextmanager
def _connect(path: Path = DATABASE_PATH) -> Iterator[sqlite3.Connection]:
    connection = sqlite3.connect(path, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA journal_mode = WAL")
    connection.execute("PRAGMA synchronous = FULL")
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def initialize_database(
    policy: dict[str, Any] | None = None,
    path: Path = DATABASE_PATH,
    audit_log: Path | None = None,
) -> dict[str, int]:
    """Create the schema and import existing JSONL audit rows idempotently."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with _connect(path) as db:
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS policies (
                name TEXT PRIMARY KEY,
                sha256 TEXT NOT NULL,
                content_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sessions (
                id TEXT PRIMARY KEY,
                agent_name TEXT NOT NULL,
                executable TEXT NOT NULL,
                workspace TEXT NOT NULL,
                policy_sha256 TEXT NOT NULL,
                status TEXT NOT NULL CHECK (status IN
                    ('created', 'running', 'stopped', 'failed')),
                created_at TEXT NOT NULL,
                started_at TEXT,
                ended_at TEXT,
                error TEXT
            );
            CREATE TABLE IF NOT EXISTS audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                time_utc TEXT NOT NULL,
                session_id TEXT REFERENCES sessions(id),
                decision TEXT NOT NULL CHECK (decision IN ('allow', 'deny')),
                action TEXT NOT NULL,
                target TEXT NOT NULL,
                reason TEXT NOT NULL,
                previous_hash TEXT NOT NULL,
                event_hash TEXT NOT NULL UNIQUE
            );
            CREATE INDEX IF NOT EXISTS audit_events_session_id
                ON audit_events(session_id, id);
            """
        )
        if policy is not None:
            content = json.dumps(policy, sort_keys=True, separators=(",", ":"))
            digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
            db.execute(
                """INSERT INTO policies(name, sha256, content_json, updated_at)
                   VALUES ('active', ?, ?, ?)
                   ON CONFLICT(name) DO UPDATE SET sha256=excluded.sha256,
                       content_json=excluded.content_json, updated_at=excluded.updated_at""",
                (digest, content, _utc_now()),
            )
        if audit_log is not None and audit_log.is_file():
            for line in audit_log.read_text(encoding="utf-8").splitlines():
                try:
                    row = json.loads(line)
                    db.execute(
                        """INSERT OR IGNORE INTO audit_events
                           (time_utc, decision, action, target, reason,
                            previous_hash, event_hash)
                           VALUES (?, ?, ?, ?, ?, ?, ?)""",
                        (
                            row["time_utc"], row["decision"], row["action"],
                            row["target"], row["reason"], row["previous_hash"],
                            row["hash"],
                        ),
                    )
                except (KeyError, TypeError, json.JSONDecodeError):
                    continue
        return {
            "policies": db.execute("SELECT COUNT(*) FROM policies").fetchone()[0],
            "sessions": db.execute("SELECT COUNT(*) FROM sessions").fetchone()[0],
            "audit_events": db.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0],
        }


def record_audit_event(
    decision: str,
    action: str,
    target: str,
    reason: str,
    *,
    path: Path = DATABASE_PATH,
    audit_log: Path | None = None,
    session_id: str | None = None,
) -> dict[str, str]:
    """Persist a hash-linked event in SQLite and append its JSONL export."""
    if decision not in {"allow", "deny"}:
        raise ValueError("decision must be allow or deny")
    timestamp = _utc_now()
    with _LOCK, _connect(path) as db:
        db.execute("BEGIN IMMEDIATE")
        latest = db.execute(
            "SELECT event_hash FROM audit_events ORDER BY id DESC LIMIT 1"
        ).fetchone()
        previous = latest["event_hash"] if latest else "0" * 64
        entry = {
            "time_utc": timestamp,
            "decision": decision,
            "action": action,
            "target": target,
            "reason": reason,
            "previous_hash": previous,
        }
        canonical = json.dumps(entry, sort_keys=True, separators=(",", ":"))
        event_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        db.execute(
            """INSERT INTO audit_events
               (time_utc, session_id, decision, action, target, reason,
                previous_hash, event_hash)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (timestamp, session_id, decision, action, target, reason, previous, event_hash),
        )
        entry["hash"] = event_hash
        if audit_log is not None:
            audit_log.parent.mkdir(parents=True, exist_ok=True)
            with audit_log.open("a", encoding="utf-8") as stream:
                stream.write(json.dumps(entry, sort_keys=True) + "\n")
        return entry


def _utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
