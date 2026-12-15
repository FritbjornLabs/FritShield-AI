"""
Collective Breach Fallback State Machine & Allowlisted C2 Command Dispatcher.

Implements R2 (Collective Breach Fallback State Machine) and R1/R3 (5-command
allowlisted C2 dispatcher with zero shell execution):
- `NodePosture`: `NORMAL`, `ELEVATED`, `CONTAINMENT`.
- `BreachTrigger`: `INVALID_SIGNATURE_FLOOD`, `HASH_DRIFT`, `LOCAL_PRIVESC_INDICATOR`.
- `CollectiveBreachStateMachine`:
  - Persistent `posture_state.json` (`0600`) + runtime `/run/fritshield/containment.lock` (`0644`).
  - Fail-closed startup/reboot reconciliation (`reconcile_startup()`): corrupt,
    symlinked, or invalid `posture_state.json` fails closed into `CONTAINMENT`;
    existing `CONTAINMENT` state re-applies `containment.lock`, `nftables`
    lockdown (`arm_rollback=False`), AI lock callback, and `OutboxStore` WAL
    containment mode.
  - Dead-man's switch (`NORMAL -> ELEVATED -> CONTAINMENT`) after `N` missed
    authenticated heartbeats or elapsed deadline; never auto-recovers out of
    `CONTAINMENT`.
  - Local high-confidence breach triggers + Host Ed25519-signed quorum check
    with immediate fail-closed `CONTAINMENT` on quorum failure.
- `C2CommandDispatcher`:
  - Strict 5-command dictionary allowlist (`ENFORCE_POSTURE`, `QUARANTINE_NODE`,
    `ATTEST_INTEGRITY`, `ROTATE_NODE_KEYS`, `PURGE_LOCAL_CONTEXT`).
  - Zero `shell=True`, `os.system`, `eval`, `exec`, `bash`, or `sh`.
"""

from __future__ import annotations

from enum import Enum
import hashlib
import hmac
import inspect
import json
import logging
import os
import secrets
import stat
import subprocess
import tempfile
import threading
import time
import uuid
from typing import Any, Callable, Dict, List, Literal, Optional, Sequence, Tuple, Union

from pydantic import BaseModel, ConfigDict, Field, field_validator

from client.outbox import OutboxStore
from .c2_protocol import (
    ALLOWED_C2_ACTIONS,
    ATTEST_ALLOWED_PREFIXES,
    AttestIntegrityParams,
    C2DirectiveEnvelope,
    DEFAULT_HOST_PUBKEY_PATH,
    EnforcePostureParams,
    PurgeLocalContextParams,
    QuarantineNodeParams,
    QuorumCheckResponse,
    RotateNodeKeysParams,
    StrictFloat,
    StrictInt,
    StrictStr,
    WorkstationC2Verifier,
    parse_json_payload_bounded,
    parse_utc_timestamp,
    resolve_host_pubkey_path,
    seal_node_hmac_token,
    utc_iso_now,
    verify_key_rotation_pop,
)
from .nftables_containment import (
    DEFAULT_HIVE_PORT,
    DEFAULT_SSH_PORT,
    NftablesContainmentManager,
    validate_host_ip,
)


DEFAULT_POSTURE_STATE_PATH = "/var/lib/fritshield/posture_state.json"
DEFAULT_CONTAINMENT_LOCK_PATH = "/run/fritshield/containment.lock"
DEFAULT_PENDING_ROTATION_PATH = "/var/lib/fritshield/pending_rotation.json"
DEFAULT_NODE_TOKEN_PATH = "/var/lib/fritshield/node.token"
DEFAULT_KEY_PROMOTE_HELPER = "/usr/local/libexec/fritshield-key-promote"
DEFAULT_SUDO_BIN = "/usr/bin/sudo"

logger = logging.getLogger(__name__)


class NodePosture(str, Enum):
    NORMAL = "NORMAL"
    ELEVATED = "ELEVATED"
    CONTAINMENT = "CONTAINMENT"


class BreachTrigger(str, Enum):
    INVALID_SIGNATURE_FLOOD = "INVALID_SIGNATURE_FLOOD"
    HASH_DRIFT = "HASH_DRIFT"
    LOCAL_PRIVESC_INDICATOR = "LOCAL_PRIVESC_INDICATOR"


class PostureStateModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    posture: Literal["NORMAL", "ELEVATED", "CONTAINMENT"]
    updated_at_utc: StrictStr
    reason: StrictStr = ""
    trigger_source: StrictStr = "startup_default"
    missed_heartbeats: StrictInt = Field(default=0, ge=0)
    last_auth_heartbeat_epoch: Optional[StrictFloat] = None
    hive_host_ip: Optional[StrictStr] = None

    @field_validator("updated_at_utc")
    @classmethod
    def _check_updated_at(cls, v: str) -> str:
        parse_utc_timestamp(v)
        return v

    @field_validator("hive_host_ip")
    @classmethod
    def _check_hive_host_ip(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        return validate_host_ip(v)


def _atomic_write_json_nofollow(path: str, data: Dict[str, Any], mode: int) -> None:
    if os.path.islink(path):
        raise ValueError(f"Refusing symlink target path: {path}")
    abs_path = os.path.abspath(path)
    parent = os.path.dirname(abs_path)
    if parent:
        os.makedirs(parent, mode=0o755 if (mode & 0o044) else 0o700, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".fritshield_state_", dir=parent)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.write("\n")
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        os.replace(tmp_path, abs_path)
        try:
            os.chmod(abs_path, mode)
        except OSError:
            pass
    except Exception:
        try:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _atomic_write_text_nofollow(path: str, content: str, mode: int) -> None:
    if os.path.islink(path):
        raise ValueError(f"Refusing symlink target path: {path}")
    abs_path = os.path.abspath(path)
    parent = os.path.dirname(abs_path)
    if parent:
        os.makedirs(parent, mode=0o700, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".fritshield_tok_", dir=parent)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        os.replace(tmp_path, abs_path)
        try:
            os.chmod(abs_path, mode)
        except OSError:
            pass
    except Exception:
        try:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _read_json_nofollow(path: str, *, max_bytes: int = 65536, reject_group_world_write: bool = False) -> Dict[str, Any]:
    if os.path.islink(path):
        raise ValueError(f"Refusing symlink path: {path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    fh = None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Path is not a regular file: {path}")
        if reject_group_world_write and (st.st_mode & 0o022) != 0:
            raise ValueError(
                f"File permissions too permissive (group/world writable): {oct(stat.S_IMODE(st.st_mode))}"
            )
        if st.st_size <= 0 or st.st_size > max_bytes:
            raise ValueError(f"Invalid JSON file size ({st.st_size}) at {path}")
        fh = os.fdopen(fd, "rb")
        raw = fh.read(max_bytes + 1)
    finally:
        if fh is not None:
            fh.close()
        else:
            try:
                os.close(fd)
            except OSError:
                pass
    if len(raw) > max_bytes:
        raise ValueError(f"File exceeds {max_bytes} bytes: {path}")
    return parse_json_payload_bounded(raw, max_bytes=max_bytes)


def _is_under_allowed_prefix(real_path: str, allowed_prefixes: Sequence[str]) -> bool:
    for prefix in allowed_prefixes:
        if not prefix:
            continue
        try:
            prefix_real = os.path.realpath(prefix)
            if os.path.commonpath([real_path, prefix_real]) == prefix_real and real_path != prefix_real:
                return True
        except (ValueError, OSError):
            continue
    return False


def _sha256_regular_nofollow(path: str, allowed_prefixes: Sequence[str]) -> Tuple[bool, str, str]:
    """
    Safely hashes a file with SHA-256 after enforcing:
    1. `not os.path.islink(path)`
    2. `realpath(path)` contained within `allowed_prefixes`
    3. `os.open(real, O_RDONLY | O_NOFOLLOW)` and `stat.S_ISREG`
    Returns `(ok, sha256_or_empty, reason)`.
    """
    if not isinstance(path, str) or not path or "\x00" in path or not path.startswith("/"):
        return False, "", "invalid_path"
    if ".." in path.split("/"):
        return False, "", "path_traversal_forbidden"
    if os.path.islink(path):
        return False, "", "symlink_rejected"
    try:
        real = os.path.realpath(path)
    except OSError as exc:
        return False, "", f"realpath_error:{exc}"
    if not _is_under_allowed_prefix(real, allowed_prefixes):
        return False, "", "outside_allowed_prefixes"

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(real, flags)
    except FileNotFoundError:
        return False, "", "missing"
    except OSError as exc:
        return False, "", f"open_error:{exc}"

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return False, "", "not_regular_file"
        hasher = hashlib.sha256()
        with os.fdopen(fd, "rb") as fh:
            while True:
                chunk = fh.read(65536)
                if not chunk:
                    break
                hasher.update(chunk)
        return True, hasher.hexdigest(), "ok"
    except OSError as exc:
        return False, "", f"read_error:{exc}"


class CollectiveBreachStateMachine:
    """
    Deterministic workstation posture state machine (`NORMAL` / `ELEVATED` / `CONTAINMENT`)
    with startup reconciliation, dead-man's switch, local breach quorum checking, and
    atomic containment enforcement.
    """

    def __init__(
        self,
        *,
        node_id: str,
        state_path: str = DEFAULT_POSTURE_STATE_PATH,
        lock_path: Optional[str] = None,
        nft_manager: Optional[NftablesContainmentManager] = None,
        outbox: Optional[OutboxStore] = None,
        ai_lock_callback: Optional[Callable[[bool, str], Any]] = None,
        quorum_checker: Optional[Callable[..., Any]] = None,
        verifier: Optional[WorkstationC2Verifier] = None,
        elevate_on_missed_heartbeat: bool = True,
        deadman_contain_on_missed_heartbeat: bool = True,
        heartbeat_interval_sec: float = 30.0,
        deadman_missed_heartbeats: int = 3,
        invalid_sig_threshold: int = 5,
        invalid_sig_window_sec: float = 60.0,
        default_ssh_port: int = DEFAULT_SSH_PORT,
        default_hive_port: int = DEFAULT_HIVE_PORT,
        clock_fn: Optional[Callable[[], float]] = None,
    ) -> None:
        if not isinstance(node_id, str) or not node_id.strip():
            raise ValueError("node_id must be a non-empty string")
        if heartbeat_interval_sec <= 0:
            raise ValueError("heartbeat_interval_sec must be > 0")
        if deadman_missed_heartbeats < 1:
            raise ValueError("deadman_missed_heartbeats must be >= 1")
        if invalid_sig_threshold < 1:
            raise ValueError("invalid_sig_threshold must be >= 1")
        if invalid_sig_window_sec <= 0:
            raise ValueError("invalid_sig_window_sec must be > 0")

        self.node_id = node_id.strip()
        self.state_path = os.path.abspath(os.path.expanduser(state_path))
        resolved_lock = lock_path or os.environ.get("FRITSHIELD_CONTAINMENT_LOCK") or DEFAULT_CONTAINMENT_LOCK_PATH
        self.lock_path = os.path.abspath(os.path.expanduser(resolved_lock))
        self.nft_manager = nft_manager
        self.outbox = outbox
        self.ai_lock_callback = ai_lock_callback
        self.quorum_checker = quorum_checker
        self.verifier = verifier

        self.elevate_on_missed_heartbeat = bool(elevate_on_missed_heartbeat)
        self.deadman_contain_on_missed_heartbeat = bool(deadman_contain_on_missed_heartbeat)
        self.heartbeat_interval_sec = float(heartbeat_interval_sec)
        self.deadman_missed_heartbeats = int(deadman_missed_heartbeats)
        self.invalid_sig_threshold = int(invalid_sig_threshold)
        self.invalid_sig_window_sec = float(invalid_sig_window_sec)
        self.default_ssh_port = int(default_ssh_port)
        self.default_hive_port = int(default_hive_port)
        self._clock_fn = clock_fn or time.time
        self._lock = threading.RLock()

        self._posture: NodePosture = NodePosture.NORMAL
        self._updated_at_utc: str = utc_iso_now(self._clock_fn())
        self._reason: str = "Initial normal posture"
        self._trigger_source: str = "startup_default"
        self._missed_heartbeats: int = 0
        self._last_auth_heartbeat_epoch: Optional[float] = None
        self._hive_host_ip: Optional[str] = None
        self._invalid_sig_timestamps: List[float] = []

        self.reconcile_startup()

    @property
    def posture(self) -> NodePosture:
        with self._lock:
            return self._posture

    @property
    def missed_heartbeats(self) -> int:
        with self._lock:
            return self._missed_heartbeats

    @property
    def last_auth_heartbeat_epoch(self) -> Optional[float]:
        with self._lock:
            return self._last_auth_heartbeat_epoch

    @property
    def hive_host_ip(self) -> Optional[str]:
        with self._lock:
            return self._hive_host_ip

    @property
    def trigger_source(self) -> str:
        with self._lock:
            return self._trigger_source

    @property
    def reason(self) -> str:
        with self._lock:
            return self._reason

    @property
    def is_contained(self) -> bool:
        with self._lock:
            return self._posture == NodePosture.CONTAINMENT

    def state_dict(self) -> Dict[str, Any]:
        with self._lock:
            model = PostureStateModel(
                posture=self._posture.value,
                updated_at_utc=self._updated_at_utc,
                reason=self._reason,
                trigger_source=self._trigger_source,
                missed_heartbeats=self._missed_heartbeats,
                last_auth_heartbeat_epoch=self._last_auth_heartbeat_epoch,
                hive_host_ip=self._hive_host_ip,
            )
            return model.model_dump()

    def _persist_state(self, *, allow_symlink_skip: bool = False) -> None:
        payload = self.state_dict()
        if allow_symlink_skip and os.path.islink(self.state_path):
            return
        _atomic_write_json_nofollow(self.state_path, payload, 0o600)

    def _write_containment_lock(
        self, *, reason: str, trigger_source: str, now_epoch: float
    ) -> Tuple[bool, Optional[str]]:
        lock_payload = {
            "locked": True,
            "posture": NodePosture.CONTAINMENT.value,
            "node_id": self.node_id,
            "trigger_source": trigger_source,
            "reason": reason,
            "timestamp": utc_iso_now(now_epoch),
        }
        try:
            _atomic_write_json_nofollow(self.lock_path, lock_payload, 0o644)
            return True, None
        except (OSError, ValueError) as exc:
            logger.warning(
                "Unable to write containment lock %s (%s); continuing containment enforcement",
                self.lock_path,
                exc,
            )
            return False, str(exc)

    def _remove_containment_lock(self) -> None:
        if os.path.islink(self.lock_path):
            os.unlink(self.lock_path)
            return
        if os.path.exists(self.lock_path):
            os.unlink(self.lock_path)

    def _record_forensic(
        self,
        event_type: str,
        payload: Dict[str, Any],
        *,
        severity: str = "high",
        priority: int = 1,
    ) -> Optional[Dict[str, Any]]:
        if self.outbox is None:
            return None
        return self.outbox.record_forensic_event(
            event_type,
            payload,
            severity=severity,
            priority=priority,
        )

    def _apply_ai_lock(self, locked: bool, reason: str) -> None:
        if self.ai_lock_callback is not None:
            self.ai_lock_callback(bool(locked), reason)

    def _apply_containment_effects(
        self,
        *,
        reason: str,
        trigger_source: str,
        host_ip: Optional[str],
        ssh_port: int,
        hive_port: int,
        arm_rollback: bool,
        now_epoch: float,
        evidence: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        lock_ok, lock_err = self._write_containment_lock(
            reason=reason, trigger_source=trigger_source, now_epoch=now_epoch
        )
        if self.outbox is not None:
            self.outbox.set_containment_mode(True)
            if not lock_ok:
                self._record_forensic(
                    "containment_lock_tamper_warning",
                    {
                        "node_id": self.node_id,
                        "lock_path": self.lock_path,
                        "error": lock_err or "unknown",
                    },
                    severity="critical",
                    priority=1,
                )
            self._record_forensic(
                "containment_entered",
                {
                    "node_id": self.node_id,
                    "posture": NodePosture.CONTAINMENT.value,
                    "trigger_source": trigger_source,
                    "reason": reason,
                    "hive_host_ip": host_ip,
                    "containment_lock_written": lock_ok,
                    "evidence": evidence or {},
                },
                severity="critical",
                priority=1,
            )
        self._apply_ai_lock(True, reason)

        fw_result: Dict[str, Any] = {"ok": False, "skipped": True, "reason": "no_nft_manager"}
        if self.nft_manager is not None:
            fw_result = self.nft_manager.apply_lockdown(
                host_ip=host_ip,
                ssh_port=ssh_port,
                hive_port=hive_port,
                dry_run=False,
                arm_rollback=arm_rollback,
            )
        return fw_result

    def reconcile_startup(self) -> Dict[str, Any]:
        """
        Loads `posture_state.json` safely (`O_NOFOLLOW`).
        - Corrupt, symlinked, or schema-invalid state fails closed into `CONTAINMENT`
          (`trigger_source="corrupt_posture_state"`).
        - Existing `CONTAINMENT` state immediately re-applies `containment.lock`,
          `nftables` lockdown (`arm_rollback=False`), AI lock callback, and `OutboxStore`
          containment mode.
        """
        with self._lock:
            now = float(self._clock_fn())
            if os.path.islink(self.state_path):
                corrupt_reason = f"Refusing symlink posture_state.json at {self.state_path}"
                self._posture = NodePosture.CONTAINMENT
                self._updated_at_utc = utc_iso_now(now)
                self._reason = corrupt_reason
                self._trigger_source = "corrupt_posture_state"
                fw = self._apply_containment_effects(
                    reason=corrupt_reason,
                    trigger_source="corrupt_posture_state",
                    host_ip=self._hive_host_ip,
                    ssh_port=self.default_ssh_port,
                    hive_port=self.default_hive_port,
                    arm_rollback=False,
                    now_epoch=now,
                )
                return {
                    "ok": True,
                    "reconciled": True,
                    "failed_closed": True,
                    "posture": self._posture.value,
                    "trigger_source": self._trigger_source,
                    "firewall": fw,
                }

            if not os.path.lexists(self.state_path):
                self._posture = NodePosture.NORMAL
                self._updated_at_utc = utc_iso_now(now)
                self._reason = "Initialized default normal posture"
                self._trigger_source = "startup_default"
                self._missed_heartbeats = 0
                self._persist_state()
                return {
                    "ok": True,
                    "reconciled": True,
                    "failed_closed": False,
                    "posture": self._posture.value,
                    "trigger_source": self._trigger_source,
                }

            try:
                raw_state = _read_json_nofollow(self.state_path)
                loaded = PostureStateModel.model_validate(raw_state)
            except Exception as exc:
                corrupt_reason = f"Corrupt or invalid posture_state.json: {exc}"
                self._posture = NodePosture.CONTAINMENT
                self._updated_at_utc = utc_iso_now(now)
                self._reason = corrupt_reason
                self._trigger_source = "corrupt_posture_state"
                self._persist_state(allow_symlink_skip=True)
                fw = self._apply_containment_effects(
                    reason=corrupt_reason,
                    trigger_source="corrupt_posture_state",
                    host_ip=self._hive_host_ip,
                    ssh_port=self.default_ssh_port,
                    hive_port=self.default_hive_port,
                    arm_rollback=False,
                    now_epoch=now,
                )
                return {
                    "ok": True,
                    "reconciled": True,
                    "failed_closed": True,
                    "posture": self._posture.value,
                    "trigger_source": self._trigger_source,
                    "firewall": fw,
                }

            self._posture = NodePosture(loaded.posture)
            self._updated_at_utc = loaded.updated_at_utc
            self._reason = loaded.reason
            self._trigger_source = loaded.trigger_source
            self._missed_heartbeats = loaded.missed_heartbeats
            self._last_auth_heartbeat_epoch = loaded.last_auth_heartbeat_epoch
            self._hive_host_ip = loaded.hive_host_ip

            if self._posture == NodePosture.CONTAINMENT:
                fw = self._apply_containment_effects(
                    reason=self._reason or "Reconciled persisted CONTAINMENT posture on startup",
                    trigger_source=self._trigger_source or "startup_reconcile",
                    host_ip=self._hive_host_ip,
                    ssh_port=self.default_ssh_port,
                    hive_port=self.default_hive_port,
                    arm_rollback=False,
                    now_epoch=now,
                )
                return {
                    "ok": True,
                    "reconciled": True,
                    "failed_closed": False,
                    "posture": self._posture.value,
                    "trigger_source": self._trigger_source,
                    "firewall": fw,
                }

            return {
                "ok": True,
                "reconciled": True,
                "failed_closed": False,
                "posture": self._posture.value,
                "trigger_source": self._trigger_source,
            }

    def _enter_containment(
        self,
        *,
        reason: str,
        trigger_source: str,
        host_ip: Optional[str] = None,
        ssh_port: Optional[int] = None,
        hive_port: Optional[int] = None,
        dry_run: bool = False,
        arm_rollback: bool = False,
        evidence: Optional[Dict[str, Any]] = None,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        ts = float(self._clock_fn()) if now is None else float(now)
        norm_ip = validate_host_ip(host_ip) if host_ip is not None else self._hive_host_ip
        eff_ssh = self.default_ssh_port if ssh_port is None else int(ssh_port)
        eff_hive = self.default_hive_port if hive_port is None else int(hive_port)

        if dry_run:
            fw_preview: Dict[str, Any] = {"ok": True, "dry_run": True, "skipped": self.nft_manager is None}
            if self.nft_manager is not None:
                fw_preview = self.nft_manager.apply_lockdown(
                    host_ip=norm_ip,
                    ssh_port=eff_ssh,
                    hive_port=eff_hive,
                    dry_run=True,
                    arm_rollback=arm_rollback,
                )
            return {
                "ok": bool(fw_preview.get("ok", True)),
                "dry_run": True,
                "posture": self._posture.value,
                "planned_posture": NodePosture.CONTAINMENT.value,
                "trigger_source": trigger_source,
                "firewall": fw_preview,
            }

        self._posture = NodePosture.CONTAINMENT
        self._updated_at_utc = utc_iso_now(ts)
        self._reason = reason
        self._trigger_source = trigger_source
        if norm_ip is not None:
            self._hive_host_ip = norm_ip
        self._persist_state(allow_symlink_skip=True)

        fw = self._apply_containment_effects(
            reason=reason,
            trigger_source=trigger_source,
            host_ip=self._hive_host_ip,
            ssh_port=eff_ssh,
            hive_port=eff_hive,
            arm_rollback=arm_rollback,
            now_epoch=ts,
            evidence=evidence,
        )
        return {
            "ok": True,
            "dry_run": False,
            "posture": self._posture.value,
            "trigger_source": self._trigger_source,
            "reason": self._reason,
            "hive_host_ip": self._hive_host_ip,
            "firewall": fw,
        }

    def record_authenticated_heartbeat(
        self,
        *,
        host_ip: Optional[str] = None,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Records a valid Ed25519-authenticated Host heartbeat/directive.
        Resets `missed_heartbeats = 0` and updates `last_auth_heartbeat_epoch` and
        persisted `hive_host_ip`. NEVER auto-recovers out of `CONTAINMENT`.
        """
        with self._lock:
            ts = float(self._clock_fn()) if now is None else float(now)
            if host_ip is not None:
                self._hive_host_ip = validate_host_ip(host_ip)
            self._missed_heartbeats = 0
            self._last_auth_heartbeat_epoch = ts
            self._updated_at_utc = utc_iso_now(ts)
            if (
                self._posture == NodePosture.ELEVATED
                and self._trigger_source in ("missed_heartbeat", "deadman_switch_elevated")
            ):
                self._posture = NodePosture.NORMAL
                self._reason = "Authenticated Hive Host heartbeat restored"
                self._trigger_source = ""
                if self.ai_lock_callback is not None:
                    try:
                        self.ai_lock_callback(False, self._reason)
                    except Exception:
                        pass
            self._persist_state(allow_symlink_skip=True)
            return {
                "ok": True,
                "posture": self._posture.value,
                "missed_heartbeats": self._missed_heartbeats,
                "last_auth_heartbeat_epoch": self._last_auth_heartbeat_epoch,
                "hive_host_ip": self._hive_host_ip,
            }

    def record_missed_heartbeat(
        self,
        *,
        now: Optional[float] = None,
        reason: str = "Missed authenticated Hive Host heartbeat",
    ) -> Dict[str, Any]:
        """
        Records a missed authenticated heartbeat.
        Steps `NORMAL -> ELEVATED` (when `elevate_on_missed_heartbeat=True`) and
        `ELEVATED -> CONTAINMENT` (`deadman_switch`, `arm_rollback=False`) when
        `missed_heartbeats >= deadman_missed_heartbeats`.
        """
        with self._lock:
            ts = float(self._clock_fn()) if now is None else float(now)
            self._missed_heartbeats += 1
            self._updated_at_utc = utc_iso_now(ts)

            if self._posture == NodePosture.CONTAINMENT:
                self._persist_state(allow_symlink_skip=True)
                return {
                    "ok": True,
                    "posture": self._posture.value,
                    "missed_heartbeats": self._missed_heartbeats,
                    "trigger_source": self._trigger_source,
                }

            if self._missed_heartbeats >= self.deadman_missed_heartbeats:
                if self.deadman_contain_on_missed_heartbeat:
                    if self._posture == NodePosture.ELEVATED or self.elevate_on_missed_heartbeat:
                        return self._enter_containment(
                            reason=f"Dead-man's switch triggered after {self._missed_heartbeats} missed authenticated heartbeats",
                            trigger_source="deadman_switch",
                            arm_rollback=False,
                            evidence={"missed_heartbeats": self._missed_heartbeats},
                            now=ts,
                        )
                elif self.elevate_on_missed_heartbeat:
                    already_elevated = (
                        self._posture == NodePosture.ELEVATED
                        and self._trigger_source == "deadman_switch_elevated"
                    )
                    self._posture = NodePosture.ELEVATED
                    self._reason = (
                        f"Host unreachable after {self._missed_heartbeats} missed heartbeats "
                        "(laptop-safe ELEVATED audit_lock; nftables drop-all reserved for cryptographic/tamper triggers)"
                    )
                    self._trigger_source = "deadman_switch_elevated"
                    if self.ai_lock_callback is not None:
                        try:
                            self.ai_lock_callback(True, self._reason)
                        except Exception:
                            pass
                    self._persist_state(allow_symlink_skip=True)
                    if not already_elevated:
                        self._record_forensic(
                            "posture_elevated_deadman_laptop",
                            {
                                "node_id": self.node_id,
                                "missed_heartbeats": self._missed_heartbeats,
                                "reason": self._reason,
                            },
                            severity="medium",
                            priority=2,
                        )
                    return {
                        "ok": True,
                        "posture": self._posture.value,
                        "missed_heartbeats": self._missed_heartbeats,
                        "trigger_source": self._trigger_source,
                        "audit_lock": True,
                    }

            if self._posture == NodePosture.NORMAL and self.elevate_on_missed_heartbeat:
                self._posture = NodePosture.ELEVATED
                self._reason = reason
                self._trigger_source = "missed_heartbeat"
                self._persist_state(allow_symlink_skip=True)
                self._record_forensic(
                    "posture_elevated_missed_heartbeat",
                    {
                        "node_id": self.node_id,
                        "missed_heartbeats": self._missed_heartbeats,
                        "reason": reason,
                    },
                    severity="medium",
                    priority=2,
                )
            else:
                self._persist_state(allow_symlink_skip=True)

            return {
                "ok": True,
                "posture": self._posture.value,
                "missed_heartbeats": self._missed_heartbeats,
                "trigger_source": self._trigger_source,
            }

    def tick_heartbeat(
        self,
        *,
        now: Optional[float] = None,
        poll_failed: bool = False,
    ) -> Dict[str, Any]:
        """
        Evaluates dead-man's switch heartbeat timers.
        - If `poll_failed=True`, records a missed heartbeat immediately.
        - Otherwise compares `now - last_auth_heartbeat_epoch` against
          `heartbeat_interval_sec` and `deadman_missed_heartbeats * heartbeat_interval_sec`.
        """
        with self._lock:
            ts = float(self._clock_fn()) if now is None else float(now)
            if poll_failed:
                return self.record_missed_heartbeat(now=ts)

            if self._last_auth_heartbeat_epoch is None:
                return self.record_missed_heartbeat(now=ts)

            elapsed = ts - self._last_auth_heartbeat_epoch
            if elapsed <= self.heartbeat_interval_sec:
                return {
                    "ok": True,
                    "posture": self._posture.value,
                    "missed_heartbeats": self._missed_heartbeats,
                    "elapsed_sec": round(elapsed, 3),
                }

            intervals_missed = int(elapsed // self.heartbeat_interval_sec)
            if elapsed > (self.deadman_missed_heartbeats * self.heartbeat_interval_sec):
                self._missed_heartbeats = max(self._missed_heartbeats, self.deadman_missed_heartbeats)
                if self._posture != NodePosture.CONTAINMENT:
                    return self._enter_containment(
                        reason=f"Dead-man's switch timeout ({elapsed:.1f}s > {self.deadman_missed_heartbeats * self.heartbeat_interval_sec:.1f}s)",
                        trigger_source="deadman_switch",
                        arm_rollback=False,
                        evidence={"elapsed_sec": round(elapsed, 3), "missed_heartbeats": self._missed_heartbeats},
                        now=ts,
                    )
                self._persist_state(allow_symlink_skip=True)
                return {
                    "ok": True,
                    "posture": self._posture.value,
                    "missed_heartbeats": self._missed_heartbeats,
                    "trigger_source": self._trigger_source,
                }

            if intervals_missed > self._missed_heartbeats:
                self._missed_heartbeats = intervals_missed
                if self._posture == NodePosture.NORMAL and self.elevate_on_missed_heartbeat:
                    self._posture = NodePosture.ELEVATED
                    self._updated_at_utc = utc_iso_now(ts)
                    self._reason = f"Heartbeat interval exceeded ({elapsed:.1f}s)"
                    self._trigger_source = "missed_heartbeat"
                    self._persist_state(allow_symlink_skip=True)
                    self._record_forensic(
                        "posture_elevated_missed_heartbeat",
                        {
                            "node_id": self.node_id,
                            "elapsed_sec": round(elapsed, 3),
                            "missed_heartbeats": self._missed_heartbeats,
                        },
                        severity="medium",
                        priority=2,
                    )
                else:
                    self._updated_at_utc = utc_iso_now(ts)
                    self._persist_state(allow_symlink_skip=True)

            return {
                "ok": True,
                "posture": self._posture.value,
                "missed_heartbeats": self._missed_heartbeats,
                "trigger_source": self._trigger_source,
            }

    def _invoke_quorum_checker(
        self,
        checker: Callable[..., Any],
        *,
        request_id: str,
        trigger: str,
        challenge_nonce: str,
        evidence: Dict[str, Any],
    ) -> Any:
        sig = inspect.signature(checker)
        params = list(sig.parameters.values())
        has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params)
        has_varpos = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in params)
        param_names = {p.name for p in params}

        if has_varkw or {"request_id", "trigger", "challenge_nonce", "evidence"}.issubset(param_names):
            return checker(
                request_id=request_id,
                trigger=trigger,
                challenge_nonce=challenge_nonce,
                evidence=evidence,
            )
        if {"trigger", "challenge_nonce", "evidence"}.issubset(param_names):
            return checker(trigger=trigger, challenge_nonce=challenge_nonce, evidence=evidence)

        pos_count = sum(
            1
            for p in params
            if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        )
        if has_varpos or pos_count >= 4:
            return checker(request_id, trigger, challenge_nonce, evidence)
        if pos_count == 3:
            return checker(trigger, challenge_nonce, evidence)
        if pos_count == 2:
            return checker(trigger, challenge_nonce)
        if pos_count == 1:
            return checker(
                {
                    "request_id": request_id,
                    "node_id": self.node_id,
                    "trigger": trigger,
                    "challenge_nonce": challenge_nonce,
                    "evidence_summary": evidence,
                }
            )
        return checker()

    def _verify_quorum_result(
        self,
        raw_resp: Any,
        *,
        expected_request_id: str,
        expected_challenge_nonce: str,
        now_epoch: float,
    ) -> Tuple[bool, str, Optional[QuorumCheckResponse]]:
        if raw_resp is None:
            return False, "quorum_unreachable_or_none", None

        if isinstance(raw_resp, QuorumCheckResponse):
            raw_payload: Union[Dict[str, Any], str, bytes] = raw_resp.model_dump()
        elif isinstance(raw_resp, (dict, str, bytes)):
            raw_payload = raw_resp
        else:
            return False, f"invalid_quorum_response_type:{type(raw_resp).__name__}", None

        if self.verifier is None:
            return False, "no_c2_verifier_configured", None

        ver = self.verifier.verify_quorum_response(
            raw_payload,
            expected_request_id=expected_request_id,
            expected_challenge_nonce=expected_challenge_nonce,
            now_epoch=now_epoch,
        )
        if not ver.ok or ver.envelope is None:
            return False, f"quorum_verification_failed:{ver.error_code}", None
        resp_model = ver.envelope

        if resp_model.breach_confirmed or resp_model.status in ("breach_confirmed", "containment"):
            return False, f"quorum_breach_confirmed:{resp_model.status}", resp_model
        if resp_model.status != "quorum_healthy":
            return False, f"quorum_unexpected_status:{resp_model.status}", resp_model
        return True, "ok", resp_model

    def trigger_local_breach(
        self,
        trigger: Union[BreachTrigger, str],
        evidence: Optional[Dict[str, Any]] = None,
        *,
        quorum_checker: Optional[Callable[..., Any]] = None,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Handles a local high-confidence breach signal (`INVALID_SIGNATURE_FLOOD`,
        `HASH_DRIFT`, `LOCAL_PRIVESC_INDICATOR`).
        Steps posture to at least `ELEVATED`, performs a Host quorum check, and
        immediately transitions to `CONTAINMENT` (`arm_rollback=False`) if quorum
        check fails or confirms a breach.
        """
        with self._lock:
            ts = float(self._clock_fn()) if now is None else float(now)
            trig = trigger if isinstance(trigger, BreachTrigger) else BreachTrigger(str(trigger))
            ev_dict = dict(evidence or {})

            if self._posture == NodePosture.NORMAL:
                self._posture = NodePosture.ELEVATED
                self._updated_at_utc = utc_iso_now(ts)
                self._reason = f"Local breach trigger detected: {trig.value}"
                self._trigger_source = f"local_breach:{trig.value}"
                self._persist_state(allow_symlink_skip=True)

            self._record_forensic(
                "local_breach_triggered",
                {
                    "node_id": self.node_id,
                    "trigger": trig.value,
                    "evidence": ev_dict,
                },
                severity="high",
                priority=1,
            )

            checker = quorum_checker if quorum_checker is not None else self.quorum_checker
            request_id = str(uuid.uuid4())
            challenge_nonce = secrets.token_hex(24)

            quorum_ok = False
            quorum_reason = "no_quorum_checker"
            if checker is not None:
                try:
                    raw_resp = self._invoke_quorum_checker(
                        checker,
                        request_id=request_id,
                        trigger=trig.value,
                        challenge_nonce=challenge_nonce,
                        evidence=ev_dict,
                    )
                    quorum_ok, quorum_reason, _ = self._verify_quorum_result(
                        raw_resp,
                        expected_request_id=request_id,
                        expected_challenge_nonce=challenge_nonce,
                        now_epoch=ts,
                    )
                except Exception as exc:
                    quorum_ok = False
                    quorum_reason = f"quorum_exception:{exc}"

            if not quorum_ok:
                containment_res = self._enter_containment(
                    reason=f"Local breach ({trig.value}) failed Host quorum check ({quorum_reason})",
                    trigger_source="local_breach_quorum_failed",
                    arm_rollback=False,
                    evidence={
                        "trigger": trig.value,
                        "quorum_reason": quorum_reason,
                        "request_id": request_id,
                        **ev_dict,
                    },
                    now=ts,
                )
                containment_res["quorum_passed"] = False
                containment_res["quorum_reason"] = quorum_reason
                containment_res["trigger"] = trig.value
                return containment_res

            self._record_forensic(
                "quorum_check_healthy",
                {
                    "node_id": self.node_id,
                    "trigger": trig.value,
                    "request_id": request_id,
                },
                severity="info",
                priority=2,
            )
            return {
                "ok": True,
                "quorum_passed": True,
                "quorum_reason": "ok",
                "trigger": trig.value,
                "posture": self._posture.value,
                "trigger_source": self._trigger_source,
            }

    def record_invalid_signature(
        self,
        *,
        now: Optional[float] = None,
        detail: str = "",
        quorum_checker: Optional[Callable[..., Any]] = None,
    ) -> Dict[str, Any]:
        """
        Records an invalid C2/HMAC signature event in a sliding window.
        Triggers `INVALID_SIGNATURE_FLOOD` breach check once `>= invalid_sig_threshold`
        failures occur within `invalid_sig_window_sec`.
        """
        with self._lock:
            ts = float(self._clock_fn()) if now is None else float(now)
            cutoff = ts - self.invalid_sig_window_sec
            self._invalid_sig_timestamps = [t for t in self._invalid_sig_timestamps if t >= cutoff]
            self._invalid_sig_timestamps.append(ts)
            count = len(self._invalid_sig_timestamps)

            self._record_forensic(
                "invalid_signature_observed",
                {
                    "node_id": self.node_id,
                    "count_in_window": count,
                    "threshold": self.invalid_sig_threshold,
                    "detail": detail,
                },
                severity="high",
                priority=1,
            )

            if count >= self.invalid_sig_threshold:
                return self.trigger_local_breach(
                    BreachTrigger.INVALID_SIGNATURE_FLOOD,
                    evidence={
                        "count": count,
                        "window_sec": self.invalid_sig_window_sec,
                        "detail": detail,
                    },
                    quorum_checker=quorum_checker,
                    now=ts,
                )

            return {
                "ok": True,
                "threshold_reached": False,
                "count_in_window": count,
                "threshold": self.invalid_sig_threshold,
                "posture": self._posture.value,
            }

    def apply_host_posture(
        self,
        posture: Union[NodePosture, str],
        *,
        reason: str = "",
        trigger_source: str = "host_directive",
        host_ip: Optional[str] = None,
        ssh_port: Optional[int] = None,
        hive_port: Optional[int] = None,
        dry_run: bool = False,
        arm_rollback: bool = False,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Applies an authenticated Host-signed posture directive (`NORMAL`, `ELEVATED`,
        or `CONTAINMENT`). Only valid signed Host directives can exit `CONTAINMENT`.
        """
        with self._lock:
            ts = float(self._clock_fn()) if now is None else float(now)
            target = posture if isinstance(posture, NodePosture) else NodePosture(str(posture))

            if target == NodePosture.CONTAINMENT:
                return self._enter_containment(
                    reason=reason or "Host directive enforced CONTAINMENT",
                    trigger_source=trigger_source,
                    host_ip=host_ip,
                    ssh_port=ssh_port,
                    hive_port=hive_port,
                    dry_run=dry_run,
                    arm_rollback=arm_rollback,
                    now=ts,
                )

            if dry_run:
                fw_preview: Dict[str, Any] = {"ok": True, "dry_run": True, "skipped": self.nft_manager is None}
                if self.nft_manager is not None:
                    fw_preview = self.nft_manager.remove_lockdown(dry_run=True)
                return {
                    "ok": bool(fw_preview.get("ok", True)),
                    "dry_run": True,
                    "posture": self._posture.value,
                    "planned_posture": target.value,
                    "trigger_source": trigger_source,
                    "firewall": fw_preview,
                }

            was_contained = self._posture == NodePosture.CONTAINMENT
            if host_ip is not None:
                self._hive_host_ip = validate_host_ip(host_ip)
            self._posture = target
            self._updated_at_utc = utc_iso_now(ts)
            self._reason = reason or f"Host directive set posture to {target.value}"
            self._trigger_source = trigger_source
            if target == NodePosture.NORMAL:
                self._missed_heartbeats = 0
                self._invalid_sig_timestamps.clear()
            self._persist_state(allow_symlink_skip=True)

            self._remove_containment_lock()
            fw_res: Dict[str, Any] = {"ok": True, "skipped": True}
            if self.nft_manager is not None:
                fw_res = self.nft_manager.remove_lockdown(dry_run=False)
            self._apply_ai_lock(False, self._reason)
            if self.outbox is not None:
                self.outbox.set_containment_mode(False)
                self._record_forensic(
                    "posture_changed",
                    {
                        "node_id": self.node_id,
                        "previous_contained": was_contained,
                        "posture": target.value,
                        "trigger_source": trigger_source,
                        "reason": self._reason,
                    },
                    severity="info",
                    priority=2,
                )

            return {
                "ok": True,
                "dry_run": False,
                "posture": self._posture.value,
                "trigger_source": self._trigger_source,
                "reason": self._reason,
                "firewall": fw_res,
            }


class C2CommandDispatcher:
    """
    Allowlisted 5-command dispatcher for Ed25519-signed Hive Host C2 directives.

    Zero shell/bash execution: dispatches strictly via static dictionary mapping
    over `ALLOWED_C2_ACTIONS`.
    """

    def __init__(
        self,
        *,
        verifier: WorkstationC2Verifier,
        state_machine: CollectiveBreachStateMachine,
        nft_manager: Optional[NftablesContainmentManager] = None,
        outbox: Optional[OutboxStore] = None,
        token_path: str = DEFAULT_NODE_TOKEN_PATH,
        pending_rotation_path: str = DEFAULT_PENDING_ROTATION_PATH,
        host_pubkey_path: Optional[str] = None,
        key_promote_helper: str = DEFAULT_KEY_PROMOTE_HELPER,
        token_update_callback: Optional[Callable[[str, Optional[str], float], Any]] = None,
        context_purge_callback: Optional[Callable[[List[str]], Dict[str, Any]]] = None,
        key_promoter: Optional[Callable[[str, str, str], Tuple[bool, str]]] = None,
        attest_allowed_prefixes: Optional[Tuple[str, ...]] = None,
        attest_default_targets: Optional[Dict[str, Sequence[str]]] = None,
        sudo_bin: str = DEFAULT_SUDO_BIN,
        euid_provider: Optional[Callable[[], int]] = None,
        clock_fn: Optional[Callable[[], float]] = None,
    ) -> None:
        self.verifier = verifier
        self.state_machine = state_machine
        if nft_manager is not None and self.state_machine.nft_manager is None:
            self.state_machine.nft_manager = nft_manager
        self.nft_manager = nft_manager or self.state_machine.nft_manager
        self.outbox = outbox or self.state_machine.outbox
        self.token_path = os.path.abspath(os.path.expanduser(token_path))
        self.pending_rotation_path = os.path.abspath(os.path.expanduser(pending_rotation_path))
        self.host_pubkey_path = os.path.abspath(
            resolve_host_pubkey_path(host_pubkey_path or verifier.host_pubkey_path)
        )
        self.key_promote_helper = key_promote_helper
        self.token_update_callback = token_update_callback
        self.context_purge_callback = context_purge_callback
        self._key_promoter = key_promoter
        self.attest_allowed_prefixes = tuple(attest_allowed_prefixes or ATTEST_ALLOWED_PREFIXES)
        self.attest_default_targets = attest_default_targets
        self.sudo_bin = sudo_bin
        self._euid_provider = euid_provider or os.geteuid
        self._clock_fn = clock_fn or time.time

        self._handlers: Dict[
            str, Callable[[C2DirectiveEnvelope, Dict[str, Any], float], Dict[str, Any]]
        ] = {
            "ENFORCE_POSTURE": self._handle_enforce_posture,
            "QUARANTINE_NODE": self._handle_quarantine_node,
            "ATTEST_INTEGRITY": self._handle_attest_integrity,
            "ROTATE_NODE_KEYS": self._handle_rotate_node_keys,
            "PURGE_LOCAL_CONTEXT": self._handle_purge_local_context,
        }
        assert tuple(self._handlers.keys()) == ALLOWED_C2_ACTIONS

    def dispatch_directive(
        self,
        raw_payload: Union[bytes, str, Dict[str, Any]],
        *,
        now_epoch: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Verifies and dispatches a single signed `C2DirectiveEnvelope`."""
        ts = float(self._clock_fn()) if now_epoch is None else float(now_epoch)
        ver = self.verifier.verify_directive(raw_payload, now_epoch=ts)
        if not ver.ok or ver.envelope is None:
            if ver.is_auth_failure:
                self.state_machine.record_invalid_signature(now=ts, detail=ver.reason)
            elif self.outbox is not None:
                self.outbox.record_forensic_event(
                    "c2_directive_rejected",
                    {"error_code": ver.error_code, "reason": ver.reason},
                    severity="medium",
                    priority=2,
                )
            return {
                "ok": False,
                "status": "rejected",
                "error_code": ver.error_code,
                "detail": ver.reason,
                "posture": self.state_machine.posture.value,
                "command_id": None,
                "action": None,
            }

        envelope: C2DirectiveEnvelope = ver.envelope
        raw_dict = parse_json_payload_bounded(raw_payload)
        handler = self._handlers.get(envelope.action)
        if handler is None:
            return {
                "ok": False,
                "status": "rejected",
                "error_code": "UNKNOWN_COMMAND",
                "detail": f"Unsupported action: {envelope.action}",
                "posture": self.state_machine.posture.value,
                "command_id": envelope.command_id,
                "action": envelope.action,
            }

        # Valid Ed25519-signed directive counts as authenticated host contact
        self.state_machine.record_authenticated_heartbeat(now=ts)
        result = handler(envelope, raw_dict, ts)
        if self.outbox is not None:
            self.outbox.record_forensic_event(
                "c2_directive_executed",
                {
                    "command_id": envelope.command_id,
                    "action": envelope.action,
                    "status": result.get("status", "applied"),
                    "posture": self.state_machine.posture.value,
                },
                severity="info" if result.get("ok") else "high",
                priority=2 if result.get("ok") else 1,
            )
        return result

    def _handle_enforce_posture(
        self,
        envelope: C2DirectiveEnvelope,
        _raw_dict: Dict[str, Any],
        now_epoch: float,
    ) -> Dict[str, Any]:
        params = envelope.params
        if not isinstance(params, EnforcePostureParams):
            raise TypeError("Expected EnforcePostureParams")
        trig_src = "host_broadcast" if envelope.target_node_id == "BROADCAST" else "host_directive"
        res = self.state_machine.apply_host_posture(
            params.posture,
            reason=params.reason,
            trigger_source=trig_src,
            host_ip=params.host_ip,
            ssh_port=params.ssh_port,
            hive_port=params.hive_port,
            dry_run=params.dry_run,
            arm_rollback=params.arm_rollback,
            now=now_epoch,
        )
        ok = bool(res.get("ok"))
        return {
            "ok": ok,
            "status": "applied" if ok else "failed",
            "command_id": envelope.command_id,
            "action": envelope.action,
            "posture": self.state_machine.posture.value,
            "detail": res.get("reason", f"ENFORCE_POSTURE -> {params.posture}"),
            "result": res,
        }

    def _handle_quarantine_node(
        self,
        envelope: C2DirectiveEnvelope,
        _raw_dict: Dict[str, Any],
        now_epoch: float,
    ) -> Dict[str, Any]:
        params = envelope.params
        if not isinstance(params, QuarantineNodeParams):
            raise TypeError("Expected QuarantineNodeParams")
        trig_src = "host_broadcast" if envelope.target_node_id == "BROADCAST" else "host_directive"
        res = self.state_machine.apply_host_posture(
            NodePosture.CONTAINMENT,
            reason=params.reason or "Host QUARANTINE_NODE directive",
            trigger_source=trig_src,
            host_ip=params.host_ip,
            ssh_port=params.ssh_port,
            hive_port=params.hive_port,
            dry_run=params.dry_run,
            arm_rollback=params.arm_rollback,
            now=now_epoch,
        )
        ok = bool(res.get("ok"))
        return {
            "ok": ok,
            "status": "applied" if ok else "failed",
            "command_id": envelope.command_id,
            "action": envelope.action,
            "posture": self.state_machine.posture.value,
            "detail": res.get("reason", "QUARANTINE_NODE applied"),
            "result": res,
        }

    def _default_attest_targets(self) -> Dict[str, List[str]]:
        if self.attest_default_targets is not None:
            return {k: list(v) for k, v in self.attest_default_targets.items()}

        binaries = [
            "/opt/sentinel-healer/fritnet_hive.py",
            "/usr/local/bin/sentinel-healer",
        ]
        mod_dir = "/opt/sentinel-healer/sentinel_modules"
        if os.path.isdir(mod_dir) and not os.path.islink(mod_dir):
            try:
                for name in sorted(os.listdir(mod_dir)):
                    if name.endswith(".py"):
                        binaries.append(os.path.join(mod_dir, name))
            except OSError:
                pass
        return {
            "binaries": binaries,
            "systemd": [
                "/etc/systemd/system/fritnet-client-ai.service",
                "/etc/systemd/system/sentinel-healer.service",
            ],
            "keys": [self.host_pubkey_path],
        }

    def _handle_attest_integrity(
        self,
        envelope: C2DirectiveEnvelope,
        _raw_dict: Dict[str, Any],
        _now_epoch: float,
    ) -> Dict[str, Any]:
        params = envelope.params
        if not isinstance(params, AttestIntegrityParams):
            raise TypeError("Expected AttestIntegrityParams")

        defaults = self._default_attest_targets()
        targets: List[Tuple[str, bool]] = []
        if params.include_binaries:
            targets.extend((p, False) for p in defaults.get("binaries", []))
        if params.include_systemd:
            targets.extend((p, False) for p in defaults.get("systemd", []))
        if params.include_keys:
            targets.extend((p, False) for p in defaults.get("keys", []))
        targets.extend((p, True) for p in params.extra_paths)

        hashes: Dict[str, str] = {}
        missing: List[str] = []
        rejected: Dict[str, str] = {}
        all_regular_files = True

        for path, is_extra in targets:
            ok, digest, reason = _sha256_regular_nofollow(path, self.attest_allowed_prefixes)
            if ok:
                hashes[path] = digest
            elif reason == "missing" and not is_extra:
                missing.append(path)
            else:
                all_regular_files = False
                rejected[path] = reason

        overall_ok = len(rejected) == 0
        attestation = {
            "hashes": hashes,
            "files": hashes,
            "missing": missing,
            "rejected": rejected,
            "all_regular_files": all_regular_files,
        }
        return {
            "ok": overall_ok,
            "status": "applied" if overall_ok else "failed",
            "command_id": envelope.command_id,
            "action": envelope.action,
            "posture": self.state_machine.posture.value,
            "detail": (
                f"Attested {len(hashes)} file(s)"
                if overall_ok
                else f"Attestation rejected {len(rejected)} target(s)"
            ),
            "attestation": attestation,
        }

    def _read_current_token(self) -> Optional[str]:
        if os.path.islink(self.token_path) or not os.path.exists(self.token_path):
            return None
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(self.token_path, flags)
        except OSError:
            return None
        fh = None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return None
            fh = os.fdopen(fd, "r", encoding="utf-8")
            return fh.read(4096).strip()
        except Exception:
            return None
        finally:
            if fh is not None:
                fh.close()
            else:
                try:
                    os.close(fd)
                except OSError:
                    pass

    def _run_key_promote_helper(self, rotation_id: str) -> Tuple[bool, str]:
        if self._key_promoter is not None:
            return self._key_promoter(rotation_id, self.host_pubkey_path, self.pending_rotation_path)

        is_root = int(self._euid_provider()) == 0
        cmd = (
            [self.key_promote_helper, rotation_id]
            if is_root
            else [self.sudo_bin, "-n", self.key_promote_helper, rotation_id]
        )
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=False,
            shell=False,
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()
            return False, err
        return True, (proc.stdout or "promoted").strip()

    def _handle_rotate_node_keys(
        self,
        envelope: C2DirectiveEnvelope,
        raw_dict: Dict[str, Any],
        now_epoch: float,
    ) -> Dict[str, Any]:
        params = envelope.params
        if not isinstance(params, RotateNodeKeysParams):
            raise TypeError("Expected RotateNodeKeysParams")

        if params.key_type == "node_hmac":
            if params.stage == "propose":
                new_token = secrets.token_hex(32)
                sealed = seal_node_hmac_token(
                    new_token,
                    params.host_x25519_pubkey_b64 or "",
                    params.rotation_id,
                    self.verifier.node_id,
                )
                expires_at = now_epoch + float(max(60, params.grace_seconds))
                pending_obj = {
                    "schema_version": "1.0",
                    "rotation_id": params.rotation_id,
                    "key_type": "node_hmac",
                    "stage": "proposed",
                    "pending_token": new_token,
                    "key_commitment_sha256": sealed["key_commitment_sha256"],
                    "grace_seconds": params.grace_seconds,
                    "created_at_epoch": now_epoch,
                    "expires_at_epoch": expires_at,
                }
                _atomic_write_json_nofollow(self.pending_rotation_path, pending_obj, 0o600)
                if self.token_update_callback is not None:
                    cur = self._read_current_token() or ""
                    self.token_update_callback(cur, new_token, now_epoch + float(params.grace_seconds))
                return {
                    "ok": True,
                    "status": "applied",
                    "command_id": envelope.command_id,
                    "action": envelope.action,
                    "posture": self.state_machine.posture.value,
                    "detail": f"Staged node_hmac rotation {params.rotation_id}",
                    "rotation_response": sealed,
                }

            if params.stage == "commit":
                try:
                    pending = _read_json_nofollow(self.pending_rotation_path, reject_group_world_write=True)
                except Exception as exc:
                    return {
                        "ok": False,
                        "status": "failed",
                        "command_id": envelope.command_id,
                        "action": envelope.action,
                        "posture": self.state_machine.posture.value,
                        "detail": f"Cannot load pending_rotation.json: {exc}",
                    }
                if (
                    pending.get("rotation_id") != params.rotation_id
                    or pending.get("key_type") != "node_hmac"
                    or now_epoch > float(pending.get("expires_at_epoch", 0.0))
                ):
                    return {
                        "ok": False,
                        "status": "failed",
                        "command_id": envelope.command_id,
                        "action": envelope.action,
                        "posture": self.state_machine.posture.value,
                        "detail": "Pending node_hmac rotation missing, mismatched, or expired",
                    }
                expected_comm = str(pending.get("key_commitment_sha256", "")).lower()
                provided_comm = str(params.key_commitment_sha256 or "").lower()
                if not expected_comm or not hmac.compare_digest(expected_comm, provided_comm):
                    return {
                        "ok": False,
                        "status": "failed",
                        "command_id": envelope.command_id,
                        "action": envelope.action,
                        "posture": self.state_machine.posture.value,
                        "detail": "key_commitment_sha256 mismatch on commit",
                    }

                new_token = str(pending.get("pending_token", ""))
                old_token = self._read_current_token()
                _atomic_write_text_nofollow(self.token_path, new_token + "\n", 0o600)
                if self.token_update_callback is not None:
                    self.token_update_callback(
                        new_token,
                        old_token,
                        now_epoch + float(params.grace_seconds),
                    )
                if os.path.exists(self.pending_rotation_path) and not os.path.islink(self.pending_rotation_path):
                    os.unlink(self.pending_rotation_path)
                return {
                    "ok": True,
                    "status": "applied",
                    "command_id": envelope.command_id,
                    "action": envelope.action,
                    "posture": self.state_machine.posture.value,
                    "detail": f"Committed node_hmac rotation {params.rotation_id}",
                }

            # abort
            if os.path.exists(self.pending_rotation_path) and not os.path.islink(self.pending_rotation_path):
                os.unlink(self.pending_rotation_path)
            if self.token_update_callback is not None:
                cur = self._read_current_token() or ""
                self.token_update_callback(cur, None, 0.0)
            return {
                "ok": True,
                "status": "applied",
                "command_id": envelope.command_id,
                "action": envelope.action,
                "posture": self.state_machine.posture.value,
                "detail": f"Aborted node_hmac rotation {params.rotation_id}",
            }

        # key_type == "host_ed25519"
        if params.stage == "propose":
            if not verify_key_rotation_pop(
                params.new_host_pubkey_pem or "",
                params.new_key_pop_signature or "",
                challenge_nonce=params.challenge_nonce or "",
                rotation_id=params.rotation_id,
            ):
                return {
                    "ok": False,
                    "status": "rejected",
                    "error_code": "INVALID_POP_SIGNATURE",
                    "command_id": envelope.command_id,
                    "action": envelope.action,
                    "posture": self.state_machine.posture.value,
                    "detail": "New host_ed25519 Proof-of-Possession signature verification failed",
                }
            expires_at = now_epoch + float(max(60, params.grace_seconds))
            pending_obj = {
                "schema_version": "1.0",
                "rotation_id": params.rotation_id,
                "key_type": "host_ed25519",
                "stage": "proposed",
                "new_host_pubkey_pem": params.new_host_pubkey_pem,
                "propose_directive": raw_dict,
                "created_at_epoch": now_epoch,
                "expires_at_epoch": expires_at,
            }
            _atomic_write_json_nofollow(self.pending_rotation_path, pending_obj, 0o600)
            return {
                "ok": True,
                "status": "applied",
                "command_id": envelope.command_id,
                "action": envelope.action,
                "posture": self.state_machine.posture.value,
                "detail": f"Staged host_ed25519 rotation {params.rotation_id}",
            }

        if params.stage == "commit":
            try:
                pending = _read_json_nofollow(self.pending_rotation_path, reject_group_world_write=True)
            except Exception as exc:
                return {
                    "ok": False,
                    "status": "failed",
                    "command_id": envelope.command_id,
                    "action": envelope.action,
                    "posture": self.state_machine.posture.value,
                    "detail": f"Cannot load pending_rotation.json: {exc}",
                }
            if (
                pending.get("rotation_id") != params.rotation_id
                or pending.get("key_type") != "host_ed25519"
                or now_epoch > float(pending.get("expires_at_epoch", 0.0))
            ):
                return {
                    "ok": False,
                    "status": "failed",
                    "command_id": envelope.command_id,
                    "action": envelope.action,
                    "posture": self.state_machine.posture.value,
                    "detail": "Pending host_ed25519 rotation missing, mismatched, or expired",
                }
            pending["stage"] = "commit_ready"
            pending["commit_directive"] = raw_dict
            _atomic_write_json_nofollow(self.pending_rotation_path, pending, 0o600)
            ok, msg = self._run_key_promote_helper(params.rotation_id)
            return {
                "ok": ok,
                "status": "applied" if ok else "failed",
                "command_id": envelope.command_id,
                "action": envelope.action,
                "posture": self.state_machine.posture.value,
                "detail": msg if ok else f"host_ed25519 promotion failed: {msg}",
            }

        # abort
        if os.path.exists(self.pending_rotation_path) and not os.path.islink(self.pending_rotation_path):
            os.unlink(self.pending_rotation_path)
        return {
            "ok": True,
            "status": "applied",
            "command_id": envelope.command_id,
            "action": envelope.action,
            "posture": self.state_machine.posture.value,
            "detail": f"Aborted host_ed25519 rotation {params.rotation_id}",
        }

    def _handle_purge_local_context(
        self,
        envelope: C2DirectiveEnvelope,
        _raw_dict: Dict[str, Any],
        _now_epoch: float,
    ) -> Dict[str, Any]:
        params = envelope.params
        if not isinstance(params, PurgeLocalContextParams):
            raise TypeError("Expected PurgeLocalContextParams")

        purged: Dict[str, Any] = {}
        if self.context_purge_callback is not None:
            purged = dict(self.context_purge_callback(list(params.targets)))
        else:
            for tgt in params.targets:
                purged[tgt] = "cleared"

        if self.outbox is not None:
            self.outbox.record_forensic_event(
                "local_context_purged",
                {
                    "node_id": self.verifier.node_id,
                    "targets": list(params.targets),
                    "preserve_forensics": True,
                },
                severity="info",
                priority=2,
            )

        return {
            "ok": True,
            "status": "applied",
            "command_id": envelope.command_id,
            "action": envelope.action,
            "posture": self.state_machine.posture.value,
            "detail": f"Purged transient context targets: {', '.join(params.targets)}",
            "purged": purged,
            "preserve_forensics": True,
        }


__all__ = [
    "BreachTrigger",
    "C2CommandDispatcher",
    "CollectiveBreachStateMachine",
    "DEFAULT_CONTAINMENT_LOCK_PATH",
    "DEFAULT_KEY_PROMOTE_HELPER",
    "DEFAULT_NODE_TOKEN_PATH",
    "DEFAULT_PENDING_ROTATION_PATH",
    "DEFAULT_POSTURE_STATE_PATH",
    "NodePosture",
    "PostureStateModel",
]
