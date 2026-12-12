"""
SQLite Outbox Ring Buffer (`~/.local/state/fritnet-client/outbox.db`).

Decouples local workstation scanning from Host network transmission by queuing
validated `client_telemetry_digest` payloads in SQLite and flushing asynchronously
with exponential backoff.

Hardening (R2 Forensic Preservation):
- Enables SQLite WAL mode (`PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;`).
- Maintains an append-only SHA-256 hash-chained `forensic_events` table
  (`prev_hash` + canonical event record) with tamper-detection via
  `verify_forensic_chain()`.
- In `CONTAINMENT` mode (`set_containment_mode(True)`), disables any pruning or
  deletion of `forensic_events`, forces `PRAGMA wal_checkpoint(FULL)` on every
  append, and queues `priority=1` breach alerts for Host transmission.
"""

from __future__ import annotations

from contextlib import closing
import hashlib
import hmac
import json
import os
import sqlite3
import threading
import time
import uuid
from typing import Any, Dict, Iterable, List, Optional, Tuple

try:
    from sentinel_modules.security_utils import redact_secrets_in_obj
except Exception:  # pragma: no cover - standalone fallback
    def redact_secrets_in_obj(value: Any, extra_secrets: Optional[Iterable[str]] = None) -> Any:  # type: ignore[misc]
        return value


DEFAULT_OUTBOX_DB_PATH = os.path.expanduser("~/.local/state/fritnet-client/outbox.db")
DEFAULT_MAX_OUTBOX_ROWS = 500
GENESIS_HASH = "0" * 64


def _canonical_json(obj: Any) -> str:
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def _compute_forensic_entry_hash(prev_hash: str, record_without_hashes: Dict[str, Any]) -> str:
    material = f"{prev_hash}|{_canonical_json(record_without_hashes)}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


class OutboxStore:
    """Thread-safe SQLite ring-buffer outbox + append-only hash-chained forensic store."""

    def __init__(
        self,
        db_path: str = DEFAULT_OUTBOX_DB_PATH,
        max_rows: int = DEFAULT_MAX_OUTBOX_ROWS,
    ) -> None:
        if os.path.islink(db_path):
            raise ValueError(f"Refusing symlink outbox database path: {db_path}")
        self.db_path = os.path.abspath(os.path.expanduser(db_path))
        self.max_rows = max(10, int(max_rows))
        self._lock = threading.RLock()
        self._containment_mode = False
        parent = os.path.dirname(self.db_path)
        if parent:
            os.makedirs(parent, mode=0o700, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=FULL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _init_db(self) -> None:
        with self._lock, closing(self._connect()) as conn:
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
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS forensic_events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT UNIQUE NOT NULL,
                    timestamp TEXT NOT NULL,
                    epoch REAL NOT NULL,
                    event_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    priority INTEGER NOT NULL DEFAULT 5,
                    payload_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL,
                    delivered INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_forensic_events_delivered
                ON forensic_events(delivered, priority, seq)
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS outbox_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                )
                """
            )
            row = conn.execute(
                "SELECT value FROM outbox_meta WHERE key = 'containment_mode'"
            ).fetchone()
            if row is not None:
                self._containment_mode = str(row["value"]).strip() == "1"
            conn.commit()
        try:
            os.chmod(self.db_path, 0o600)
        except OSError:
            pass

    @property
    def containment_mode(self) -> bool:
        with self._lock:
            return self._containment_mode

    def set_containment_mode(self, enabled: bool) -> None:
        """Enables or disables forensic containment mode (persisted in SQLite metadata)."""
        if not isinstance(enabled, bool):
            raise ValueError("enabled must be bool")
        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                """
                INSERT INTO outbox_meta (key, value) VALUES ('containment_mode', ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """,
                ("1" if enabled else "0",),
            )
            conn.commit()
            if enabled:
                conn.execute("PRAGMA wal_checkpoint(FULL);")
            self._containment_mode = enabled

    def enqueue(self, digest: Dict[str, Any]) -> str:
        """Queues a validated `client_telemetry_digest` and trims the ring buffer."""
        digest_id = str(digest.get("digest_id") or "")
        if not digest_id:
            raise ValueError("Digest missing digest_id")
        payload_json = json.dumps(digest, separators=(",", ":"), default=str)
        now = time.time()
        with self._lock, closing(self._connect()) as conn:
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
            if self._containment_mode:
                conn.execute("PRAGMA wal_checkpoint(FULL);")
        return digest_id

    def pending(self, limit: int = 10, now: Optional[float] = None) -> List[Dict[str, Any]]:
        """Returns due digests ordered oldest-first."""
        ts = time.time() if now is None else float(now)
        with closing(self._connect()) as conn:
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
        with self._lock, closing(self._connect()) as conn:
            conn.execute("DELETE FROM outbox WHERE digest_id = ?", (digest_id,))
            conn.commit()

    def mark_failed(self, digest_id: str) -> None:
        """Increments retry count and applies exponential backoff (5s .. 300s)."""
        now = time.time()
        with self._lock, closing(self._connect()) as conn:
            row = conn.execute("SELECT attempts FROM outbox WHERE digest_id = ?", (digest_id,)).fetchone()
            attempts = (int(row["attempts"]) + 1) if row else 1
            backoff = min(300.0, 5.0 * (2 ** min(attempts - 1, 6)))
            conn.execute(
                "UPDATE outbox SET attempts = ?, next_retry_epoch = ? WHERE digest_id = ?",
                (attempts, now + backoff, digest_id),
            )
            conn.commit()

    def record_forensic_event(
        self,
        event_type: str,
        payload: Optional[Dict[str, Any]] = None,
        *,
        severity: str = "high",
        priority: int = 1,
        event_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Appends a tamper-evident hash-chained forensic event to `forensic_events`.
        In containment mode, immediately checkpoints WAL via `PRAGMA wal_checkpoint(FULL)`.
        """
        if not isinstance(event_type, str) or not event_type.strip():
            raise ValueError("event_type must be a non-empty string")
        if isinstance(priority, bool) or not isinstance(priority, int):
            raise ValueError("priority must be an integer")

        ev_id = str(event_id or uuid.uuid4())
        epoch = round(time.time(), 6)
        ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))
        safe_payload = redact_secrets_in_obj(dict(payload or {}))
        payload_json = json.dumps(
            safe_payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            default=str,
        )
        sev_norm = str(severity or "high").strip().lower()

        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                last = conn.execute(
                    "SELECT seq, entry_hash FROM forensic_events ORDER BY seq DESC LIMIT 1"
                ).fetchone()
                if last is not None:
                    next_seq = int(last["seq"]) + 1
                    prev_hash = str(last["entry_hash"])
                else:
                    anchor_seq, anchor_hash = self._get_forensic_anchor(conn)
                    next_seq = anchor_seq + 1
                    prev_hash = anchor_hash

                record_without_hashes = {
                    "seq": next_seq,
                    "event_id": ev_id,
                    "timestamp": ts,
                    "epoch": epoch,
                    "event_type": event_type.strip(),
                    "severity": sev_norm,
                    "priority": int(priority),
                    "payload_json": payload_json,
                }
                entry_hash = _compute_forensic_entry_hash(prev_hash, record_without_hashes)

                conn.execute(
                    """
                    INSERT INTO forensic_events (
                        seq, event_id, timestamp, epoch, event_type, severity,
                        priority, payload_json, prev_hash, entry_hash, delivered
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
                    """,
                    (
                        next_seq,
                        ev_id,
                        ts,
                        epoch,
                        event_type.strip(),
                        sev_norm,
                        int(priority),
                        payload_json,
                        prev_hash,
                        entry_hash,
                    ),
                )
                conn.commit()
            except Exception:
                try:
                    conn.rollback()
                except sqlite3.Error:
                    pass
                raise

            if self._containment_mode:
                conn.execute("PRAGMA wal_checkpoint(FULL);")

        return {
            **record_without_hashes,
            "payload": safe_payload,
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
            "delivered": 0,
        }

    def pending_breach_alerts(self, limit: int = 20) -> List[Dict[str, Any]]:
        """Returns undelivered forensic breach alerts ordered by priority ASC, seq ASC."""
        with self._lock, closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT seq, event_id, timestamp, epoch, event_type, severity,
                       priority, payload_json, prev_hash, entry_hash
                FROM forensic_events
                WHERE delivered = 0
                ORDER BY priority ASC, seq ASC
                LIMIT ?
                """,
                (max(1, int(limit)),),
            ).fetchall()

        alerts: List[Dict[str, Any]] = []
        for row in rows:
            try:
                parsed_payload = json.loads(row["payload_json"])
            except Exception:
                parsed_payload = {"raw": row["payload_json"]}
            alerts.append(
                {
                    "seq": int(row["seq"]),
                    "event_id": row["event_id"],
                    "timestamp": row["timestamp"],
                    "epoch": float(row["epoch"]),
                    "event_type": row["event_type"],
                    "severity": row["severity"],
                    "priority": int(row["priority"]),
                    "payload": parsed_payload,
                    "prev_hash": row["prev_hash"],
                    "entry_hash": row["entry_hash"],
                }
            )
        return alerts

    def mark_forensic_delivered(self, event_ids: Iterable[str]) -> int:
        """Marks delivered forensic events without deleting or pruning rows."""
        ids = [str(eid) for eid in event_ids if eid]
        if not ids:
            return 0
        placeholders = ",".join("?" for _ in ids)
        with self._lock, closing(self._connect()) as conn:
            cur = conn.execute(
                f"UPDATE forensic_events SET delivered = 1 WHERE event_id IN ({placeholders})",
                ids,
            )
            conn.commit()
            if self._containment_mode:
                conn.execute("PRAGMA wal_checkpoint(FULL);")
            return int(cur.rowcount)

    @staticmethod
    def _get_forensic_anchor(conn: sqlite3.Connection) -> Tuple[int, str]:
        seq_row = conn.execute(
            "SELECT value FROM outbox_meta WHERE key = 'forensic_pruned_through_seq'"
        ).fetchone()
        hash_row = conn.execute(
            "SELECT value FROM outbox_meta WHERE key = 'forensic_pruned_anchor_hash'"
        ).fetchone()
        anchor_seq = int(seq_row["value"]) if seq_row is not None else 0
        anchor_hash = str(hash_row["value"]) if hash_row is not None else GENESIS_HASH
        return anchor_seq, anchor_hash

    def prune_forensic_events(self, keep_last: int = 1000) -> int:
        """
        Prunes only a contiguous delivered prefix of `forensic_events` beyond the
        newest `keep_last` rows and updates the hash-chain anchor in `outbox_meta`
        atomically so `verify_forensic_chain()` remains 100% verifiable.
        Refuses any pruning while containment mode is active.
        """
        if self.containment_mode:
            raise RuntimeError("Cannot prune forensic_events while containment mode is active")
        keep = max(0, int(keep_last))
        if keep == 0:
            return 0
        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                anchor_seq, anchor_hash = self._get_forensic_anchor(conn)
                rows = conn.execute(
                    "SELECT seq, entry_hash, delivered FROM forensic_events ORDER BY seq ASC"
                ).fetchall()
                if len(rows) <= keep:
                    conn.rollback()
                    return 0

                max_prune_candidates = len(rows) - keep
                expected_seq = anchor_seq + 1
                new_anchor_seq = anchor_seq
                new_anchor_hash = anchor_hash

                for row in rows[:max_prune_candidates]:
                    seq = int(row["seq"])
                    if seq != expected_seq or int(row["delivered"]) != 1:
                        break
                    new_anchor_seq = seq
                    new_anchor_hash = str(row["entry_hash"])
                    expected_seq += 1

                if new_anchor_seq <= anchor_seq:
                    conn.rollback()
                    return 0

                cur = conn.execute(
                    "DELETE FROM forensic_events WHERE seq > ? AND seq <= ?",
                    (anchor_seq, new_anchor_seq),
                )
                conn.execute(
                    """
                    INSERT INTO outbox_meta (key, value) VALUES ('forensic_pruned_through_seq', ?)
                    ON CONFLICT(key) DO UPDATE SET value = excluded.value
                    """,
                    (str(new_anchor_seq),),
                )
                conn.execute(
                    """
                    INSERT INTO outbox_meta (key, value) VALUES ('forensic_pruned_anchor_hash', ?)
                    ON CONFLICT(key) DO UPDATE SET value = excluded.value
                    """,
                    (new_anchor_hash,),
                )
                conn.commit()
                return int(cur.rowcount)
            except Exception:
                try:
                    conn.rollback()
                except sqlite3.Error:
                    pass
                raise

    def verify_forensic_chain(self) -> Tuple[bool, int, str]:
        """
        Verifies the full SHA-256 hash chain in `forensic_events` from the
        genesis/pruned-prefix anchor to the tip.
        Returns `(is_valid, entry_count, message)`.
        """
        with self._lock, closing(self._connect()) as conn:
            anchor_seq, anchor_hash = self._get_forensic_anchor(conn)
            rows = conn.execute(
                """
                SELECT seq, event_id, timestamp, epoch, event_type, severity,
                       priority, payload_json, prev_hash, entry_hash
                FROM forensic_events
                ORDER BY seq ASC
                """
            ).fetchall()

        if anchor_seq < 0 or len(anchor_hash) != 64:
            return False, 0, "Invalid forensic prune anchor metadata."

        if not rows:
            if anchor_seq > 0:
                return True, 0, f"Forensic event chain intact (0 remaining entries, pruned through seq {anchor_seq})."
            return True, 0, "Forensic event chain intact (0 entries)."

        expected_prev = anchor_hash
        expected_seq = anchor_seq + 1
        count = 0

        for row in rows:
            seq = int(row["seq"])
            if seq != expected_seq:
                return (
                    False,
                    count,
                    f"Sequence gap in forensic_events: expected seq {expected_seq}, found {seq}.",
                )
            if str(row["prev_hash"]) != expected_prev:
                return (
                    False,
                    count,
                    f"Hash chain break at seq {seq}: prev_hash mismatch.",
                )

            record_without_hashes = {
                "seq": seq,
                "event_id": str(row["event_id"]),
                "timestamp": str(row["timestamp"]),
                "epoch": float(row["epoch"]),
                "event_type": str(row["event_type"]),
                "severity": str(row["severity"]),
                "priority": int(row["priority"]),
                "payload_json": str(row["payload_json"]),
            }
            computed = _compute_forensic_entry_hash(expected_prev, record_without_hashes)
            stored_hash = str(row["entry_hash"])
            if not hmac.compare_digest(computed.lower(), stored_hash.lower()):
                return (
                    False,
                    count,
                    f"Tampering detected at seq {seq}: entry_hash mismatch.",
                )

            expected_prev = stored_hash
            expected_seq += 1
            count += 1

        return (
            True,
            count,
            f"Forensic event chain intact ({count} verified entries, tip {expected_prev[:12]}...).",
        )

    def stats(self) -> Dict[str, Any]:
        """Returns current outbox queue count and forensic event telemetry."""
        with self._lock, closing(self._connect()) as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM outbox").fetchone()
            f_row = conn.execute(
                "SELECT COUNT(*) AS total, SUM(CASE WHEN delivered = 0 THEN 1 ELSE 0 END) AS pending FROM forensic_events"
            ).fetchone()
            return {
                "queued": int(row["cnt"]) if row else 0,
                "forensic_events": int(f_row["total"] or 0) if f_row else 0,
                "forensic_pending": int(f_row["pending"] or 0) if f_row else 0,
                "containment_mode": self._containment_mode,
            }
