"""
SQLite Outbox Ring Buffer (`~/.local/state/fritnet-client/outbox.db`).

Decouples local workstation scanning from Host network transmission by queuing
validated `client_telemetry_digest` payloads in SQLite and flushing asynchronously
with exponential backoff. 100% Python 3 standard library (`sqlite3`).
"""

from __future__ import annotations

import json
import os
import sqlite3
import time
from typing import Any, Dict, List, Optional

DEFAULT_OUTBOX_DB_PATH = os.path.expanduser("~/.local/state/fritnet-client/outbox.db")
DEFAULT_MAX_OUTBOX_ROWS = 500


class OutboxStore:
    """Thread-safe SQLite ring-buffer outbox for signed `client_telemetry_digest` payloads."""

    def __init__(
        self,
        db_path: str = DEFAULT_OUTBOX_DB_PATH,
        max_rows: int = DEFAULT_MAX_OUTBOX_ROWS,
    ) -> None:
        self.db_path = os.path.abspath(os.path.expanduser(db_path))
        self.max_rows = max(10, int(max_rows))
        parent = os.path.dirname(self.db_path)
        if parent:
            os.makedirs(parent, mode=0o700, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS outbox (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    digest_id TEXT UNIQUE NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_epoch REAL NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    next_retry_epoch REAL NOT NULL DEFAULT 0.0
                )
                """
            )
            conn.commit()

    def enqueue(self, digest: Dict[str, Any]) -> str:
        """Queues a validated `client_telemetry_digest` and trims the ring buffer."""
        digest_id = str(digest.get("digest_id") or "")
        if not digest_id:
            raise ValueError("Digest missing digest_id")
        payload_json = json.dumps(digest, separators=(",", ":"), default=str)
        now = time.time()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO outbox (digest_id, payload_json, created_epoch, attempts, next_retry_epoch)
                VALUES (?, ?, ?, 0, 0.0)
                """,
                (digest_id, payload_json, now),
            )
            conn.execute(
                """
                DELETE FROM outbox WHERE id NOT IN (
                    SELECT id FROM outbox ORDER BY id DESC LIMIT ?
                )
                """,
                (self.max_rows,),
            )
            conn.commit()
        return digest_id

    def pending(self, limit: int = 10, now: Optional[float] = None) -> List[Dict[str, Any]]:
        """Returns due digests ordered oldest-first."""
        ts = time.time() if now is None else float(now)
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT digest_id, payload_json, attempts
                FROM outbox
                WHERE next_retry_epoch <= ?
                ORDER BY id ASC
                LIMIT ?
                """,
                (ts, max(1, int(limit))),
            ).fetchall()
        items: List[Dict[str, Any]] = []
        for row in rows:
            try:
                items.append({
                    "digest_id": row["digest_id"],
                    "attempts": int(row["attempts"]),
                    "digest": json.loads(row["payload_json"]),
                })
            except Exception:
                continue
        return items

    def mark_sent(self, digest_id: str) -> None:
        """Removes a successfully transmitted digest from the outbox."""
        with self._connect() as conn:
            conn.execute("DELETE FROM outbox WHERE digest_id = ?", (digest_id,))
            conn.commit()

    def mark_failed(self, digest_id: str) -> None:
        """Increments retry count and applies exponential backoff (5s .. 300s)."""
        now = time.time()
        with self._connect() as conn:
            row = conn.execute("SELECT attempts FROM outbox WHERE digest_id = ?", (digest_id,)).fetchone()
            attempts = (int(row["attempts"]) + 1) if row else 1
            backoff = min(300.0, 5.0 * (2 ** min(attempts - 1, 6)))
            conn.execute(
                "UPDATE outbox SET attempts = ?, next_retry_epoch = ? WHERE digest_id = ?",
                (attempts, now + backoff, digest_id),
            )
            conn.commit()

    def stats(self) -> Dict[str, Any]:
        """Returns current outbox queue count."""
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM outbox").fetchone()
            return {"queued": int(row["cnt"]) if row else 0}
