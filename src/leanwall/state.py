"""Durable cross-process state: approval requests and idempotency records.

SQLite (stdlib, WAL mode) rather than in-memory, because the MCP server (spawned by Claude
Desktop / Cursor over stdio), the dashboard and the `leanwall approve` CLI are separate
processes that must agree on what has been approved and what has already executed.
"""

from __future__ import annotations

import json
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_SCHEMA = """
CREATE TABLE IF NOT EXISTS approvals (
    request_id  TEXT PRIMARY KEY,
    server_id   TEXT NOT NULL,
    tool        TEXT NOT NULL,
    args_json   TEXT NOT NULL,
    args_hash   TEXT NOT NULL,
    status      TEXT NOT NULL,          -- pending | approved | denied | consumed
    created_at  REAL NOT NULL,
    decided_at  REAL,
    expires_at  REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS approvals_hash ON approvals(args_hash, status);
CREATE TABLE IF NOT EXISTS idempotency (
    key         TEXT PRIMARY KEY,
    status      TEXT NOT NULL,          -- in_progress | done
    result_json TEXT,
    created_at  REAL NOT NULL
);
"""

IDEMPOTENCY_TTL_S = 24 * 3600


@dataclass
class Approval:
    request_id: str
    server_id: str
    tool: str
    args: dict[str, Any]
    args_hash: str
    status: str
    created_at: float
    decided_at: float | None
    expires_at: float

    @property
    def expired(self) -> bool:
        return time.time() > self.expires_at


class StateDB:
    def __init__(self, path: Path):
        self.path = path
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None, timeout=10)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.executescript(_SCHEMA)

    def close(self) -> None:
        self._conn.close()

    # --- approvals ---------------------------------------------------------------------------

    def create_approval(self, server_id: str, tool: str, args: dict[str, Any], args_hash: str, ttl_s: int) -> Approval:
        """Return the open request for these exact args, or create one (so retries don't spam)."""
        now = time.time()
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM approvals WHERE args_hash=? AND status IN ('pending','approved') AND expires_at>?"
                " ORDER BY created_at DESC LIMIT 1",
                (args_hash, now),
            ).fetchone()
            if row:
                return self._row(row)
            rid = "req_" + secrets.token_hex(6)
            self._conn.execute(
                "INSERT INTO approvals VALUES (?,?,?,?,?,'pending',?,NULL,?)",
                (rid, server_id, tool, json.dumps(args, sort_keys=True), args_hash, now, now + ttl_s),
            )
        return self.get_approval(rid)  # type: ignore[return-value]

    def get_approval(self, request_id: str) -> Approval | None:
        row = self._conn.execute("SELECT * FROM approvals WHERE request_id=?", (request_id,)).fetchone()
        return self._row(row) if row else None

    def list_approvals(self, status: str | None = None, limit: int = 100) -> list[Approval]:
        q, p = "SELECT * FROM approvals", ()
        if status:
            q, p = q + " WHERE status=?", (status,)
        rows = self._conn.execute(q + " ORDER BY created_at DESC LIMIT ?", (*p, limit)).fetchall()
        return [self._row(r) for r in rows]

    def decide(self, request_id: str, approve: bool, ttl_s: int) -> Approval | None:
        """Human decision. Only pending, unexpired requests can be decided."""
        now = time.time()
        with self._lock:
            cur = self._conn.execute(
                "UPDATE approvals SET status=?, decided_at=?, expires_at=? "
                "WHERE request_id=? AND status='pending' AND expires_at>?",
                ("approved" if approve else "denied", now, now + ttl_s, request_id, now),
            )
        return self.get_approval(request_id) if cur.rowcount else None

    def find_approved(self, args_hash: str) -> Approval | None:
        row = self._conn.execute(
            "SELECT * FROM approvals WHERE args_hash=? AND status='approved' AND expires_at>?"
            " ORDER BY decided_at DESC LIMIT 1",
            (args_hash, time.time()),
        ).fetchone()
        return self._row(row) if row else None

    def consume(self, request_id: str, args_hash: str) -> bool:
        """Atomically spend an approval. Returns False if already used, expired or mismatched."""
        with self._lock:
            cur = self._conn.execute(
                "UPDATE approvals SET status='consumed' "
                "WHERE request_id=? AND args_hash=? AND status='approved' AND expires_at>?",
                (request_id, args_hash, time.time()),
            )
        return cur.rowcount == 1

    @staticmethod
    def _row(row: tuple) -> Approval:
        rid, server_id, tool, args_json, args_hash, status, created, decided, expires = row
        return Approval(rid, server_id, tool, json.loads(args_json), args_hash, status, created, decided, expires)

    # --- idempotency -------------------------------------------------------------------------

    def idem_begin(self, key: str) -> tuple[str, Any]:
        """Claim a key. Returns ("new", None), ("done", result) or ("in_progress", None)."""
        now = time.time()
        with self._lock:
            self._conn.execute("DELETE FROM idempotency WHERE created_at<?", (now - IDEMPOTENCY_TTL_S,))
            cur = self._conn.execute("INSERT OR IGNORE INTO idempotency VALUES (?, 'in_progress', NULL, ?)", (key, now))
            if cur.rowcount == 1:
                return "new", None
            status, result_json = self._conn.execute(
                "SELECT status, result_json FROM idempotency WHERE key=?", (key,)
            ).fetchone()
        return status, json.loads(result_json) if result_json else None

    def idem_peek(self, key: str) -> tuple[str | None, Any]:
        row = self._conn.execute(
            "SELECT status, result_json FROM idempotency WHERE key=? AND created_at>?",
            (key, time.time() - IDEMPOTENCY_TTL_S),
        ).fetchone()
        if not row:
            return None, None
        return row[0], json.loads(row[1]) if row[1] else None

    def idem_finish(self, key: str, result: Any) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE idempotency SET status='done', result_json=? WHERE key=?",
                (json.dumps(result, default=str), key),
            )

    def idem_release(self, key: str) -> None:
        """Forget a failed attempt so a genuine retry can run."""
        with self._lock:
            self._conn.execute("DELETE FROM idempotency WHERE key=? AND status='in_progress'", (key,))
