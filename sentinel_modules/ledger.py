"""
Tamper-evident SHA-256 hash-chained forensic ledger.
Every recorded security event links cryptographically to the previous entry so any
post-compromise truncation, edit, or deletion is detectable via `verify()`.
Uses cross-process `fcntl.flock` locking to prevent concurrent CLI/daemon race conditions.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import socket
import threading
import time
from typing import Any, Dict, Optional, Tuple

from .security_utils import redact_secrets, redact_secrets_in_obj


GENESIS_HASH = "0" * 64


class ForensicLedger:
    """Append-only JSONL ledger with SHA-256 hash chaining and cross-process file locking."""

    def __init__(self, ledger_path: str = "/var/lib/sentinel-healer/forensic_ledger.jsonl"):
        self.ledger_path = ledger_path
        self._lock = threading.Lock()
        self._hostname = socket.gethostname()

    def _ensure_parent(self) -> None:
        parent = os.path.dirname(os.path.abspath(self.ledger_path))
        if parent:
            os.makedirs(parent, mode=0o700, exist_ok=True)

    @staticmethod
    def _compute_entry_hash(prev_hash: str, payload: Dict[str, Any]) -> str:
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
        material = f"{prev_hash}|{canonical}".encode("utf-8")
        return hashlib.sha256(material).hexdigest()

    def _read_last_hash_from_handle(self, f: Any) -> Tuple[str, int]:
        last_hash = GENESIS_HASH
        seq = 0
        f.seek(0)
        for line_num, line in enumerate(f, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Forensic ledger corrupted on line {line_num}: {exc}") from exc
            last_hash = str(record.get("entry_hash", GENESIS_HASH))
            seq = int(record.get("seq", seq))
        return last_hash, seq

    def append(
        self,
        event_type: str,
        severity: str,
        component: str,
        code: str,
        description: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Appends a hash-chained forensic record under an exclusive file lock."""
        with self._lock:
            self._ensure_parent()
            flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(self.ledger_path, flags, 0o600)
            try:
                try:
                    os.fchmod(fd, 0o600)
                except OSError:
                    pass
                with os.fdopen(fd, "r+", encoding="utf-8") as f:
                    fcntl.flock(f.fileno(), fcntl.LOCK_EX)
                    try:
                        prev_hash, last_seq = self._read_last_hash_from_handle(f)
                        payload = {
                            "seq": last_seq + 1,
                            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                            "epoch": round(time.time(), 3),
                            "host": self._hostname,
                            "event_type": redact_secrets(str(event_type)),
                            "severity": str(severity).lower(),
                            "component": redact_secrets(str(component)),
                            "code": redact_secrets(str(code)),
                            "description": redact_secrets(str(description)),
                            "metadata": redact_secrets_in_obj(metadata or {}),
                        }
                        entry_hash = self._compute_entry_hash(prev_hash, payload)
                        record = {
                            **payload,
                            "prev_hash": prev_hash,
                            "entry_hash": entry_hash,
                        }
                        f.seek(0, os.SEEK_END)
                        f.write(json.dumps(record, sort_keys=True, default=str) + "\n")
                        f.flush()
                        try:
                            os.fsync(f.fileno())
                        except OSError:
                            pass
                        return record
                    finally:
                        fcntl.flock(f.fileno(), fcntl.LOCK_UN)
            except Exception:
                raise

    def _verify_and_get_tip(self) -> Tuple[bool, int, str, str]:
        """
        Verifies the full hash chain from genesis to tip.
        Returns `(is_valid, entry_count, tip_hash, message)`.
        """
        if not os.path.isfile(self.ledger_path):
            return True, 0, GENESIS_HASH, "Ledger file does not exist yet (0 entries)."

        expected_prev = GENESIS_HASH
        expected_seq = 1
        count = 0

        try:
            with open(self.ledger_path, "r", encoding="utf-8") as f:
                fcntl.flock(f.fileno(), fcntl.LOCK_SH)
                try:
                    for line_num, raw_line in enumerate(f, start=1):
                        line = raw_line.strip()
                        if not line:
                            continue
                        try:
                            record = json.loads(line)
                        except json.JSONDecodeError as exc:
                            return False, count, expected_prev, f"Corrupted JSON on line {line_num}: {exc}"

                        if record.get("prev_hash") != expected_prev:
                            return (
                                False,
                                count,
                                expected_prev,
                                f"Chain break at line {line_num} (seq {record.get('seq')}): prev_hash mismatch.",
                            )

                        if record.get("seq") != expected_seq:
                            return (
                                False,
                                count,
                                expected_prev,
                                f"Sequence gap at line {line_num}: expected seq {expected_seq}, found {record.get('seq')}.",
                            )

                        stored_hash = record.get("entry_hash")
                        payload = {k: v for k, v in record.items() if k not in ("prev_hash", "entry_hash")}
                        computed = self._compute_entry_hash(expected_prev, payload)
                        if stored_hash != computed:
                            return (
                                False,
                                count,
                                expected_prev,
                                f"Tampering detected at line {line_num} (seq {expected_seq}): entry_hash mismatch.",
                            )

                        expected_prev = stored_hash
                        expected_seq += 1
                        count += 1
                finally:
                    fcntl.flock(f.fileno(), fcntl.LOCK_UN)
        except OSError as exc:
            return False, count, expected_prev, f"Unable to read ledger {self.ledger_path}: {exc}"

        return True, count, expected_prev, f"Forensic ledger intact ({count} verified entries, tip {expected_prev[:12]}...)."

    def verify(self) -> Tuple[bool, int, str]:
        """
        Verifies the full hash chain from genesis to tip.
        Returns (is_valid, entry_count, message).
        """
        ok, count, _, msg = self._verify_and_get_tip()
        return ok, count, msg

    def get_tip_checkpoint(self) -> Dict[str, Any]:
        """Returns a verified tip-hash checkpoint summary for off-box anchoring."""
        ok, count, tip_hash, msg = self._verify_and_get_tip()
        return {
            "valid": ok,
            "seq": count,
            "tip_hash": tip_hash,
            "host": self._hostname,
            "detail": msg,
        }
