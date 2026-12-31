"""
FritShield Unified Policy & Approval Service (P0-1).

Provides a single, deny-by-default policy evaluation, provenance-checking,
human-approval, and global Safe Mode / Kill Switch layer for all FritShield
components (Sentinel, Sniper, BashCraft, HUD, Updater, and the Privileged
Execution Broker).

Key invariants:
- Deny-by-default: only explicitly allowlisted typed actions can be evaluated.
- Global Safe Mode / Kill Switch: symlink-safe, fail-closed lockfile that
  immediately blocks all mutating actions while monitoring continues.
- Proposer != Approver: AI, Sniper, and remote nodes are proposers only and
  can NEVER approve their own actions.
- Untrusted telemetry provenance: proposals originating from untrusted node
  telemetry or LLM output can NEVER auto-approve high/critical actions.
- Nonce-bound, expiring, HMAC-signed, single-use decisions persisted in
  SQLite WAL (`synchronous=FULL`) so the Privileged Execution Broker can
  verify and atomically consume a decision exactly once.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from sentinel_modules.security_utils import redact_secrets, redact_secrets_in_obj

POLICY_SCHEMA_VERSION = "1.0"

POLICY_PROFILES = frozenset({
    "monitor_only",
    "recommend_only",
    "auto_heal_low",
    "full_autonomous",
})

RISK_LEVELS = ("low", "medium", "high", "critical")
RISK_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}

PROPOSER_KINDS = frozenset({"ai", "node", "system", "human"})

PROVENANCE_LEVELS = frozenset({
    "host_observed",
    "corroborated_multi_node",
    "untrusted_node_telemetry",
    "llm_proposal",
    "operator_direct",
})

# Typed allowlisted operations governed by the Policy Service (deny-by-default)
ALLOWED_POLICY_ACTIONS = frozenset({
    # Read-only / observe operations
    "observe_telemetry",
    "service_status",
    "read_file",
    "git_status",
    "git_diff",
    "endpoint_check",
    "hash_lookup",
    "sniper_probe",
    "attest_integrity",
    # Low/medium reversible operations
    "restart_unit",
    "clam_scan",
    "reapply_tier",
    "restore_vault_file",
    "enforce_posture_elevated",
    "purge_local_context",
    # High/critical mutating operations (always require explicit human approval)
    "apply_ufw_rule",
    "write_sysctl",
    "quarantine_file",
    "write_unit_file",
    "enforce_posture_containment",
    "enforce_posture_normal",
    "quarantine_node",
    "revoke_node",
    "suite_update",
    "suite_rollback",
    "bashcraft_remote_session",
    "promote_skill_delta",
    "apply_config_rule",
})

# Server-side minimum risk & mutability catalogue (cannot be downgraded by caller)
ACTION_RISK_CATALOGUE: Dict[str, Tuple[str, bool]] = {
    "observe_telemetry": ("low", False),
    "service_status": ("low", False),
    "read_file": ("low", False),
    "git_status": ("low", False),
    "git_diff": ("low", False),
    "endpoint_check": ("low", False),
    "hash_lookup": ("low", False),
    "sniper_probe": ("low", False),
    "attest_integrity": ("low", False),
    "restart_unit": ("low", True),
    "clam_scan": ("low", True),
    "reapply_tier": ("medium", True),
    "restore_vault_file": ("medium", True),
    "enforce_posture_elevated": ("medium", True),
    "purge_local_context": ("medium", True),
    "apply_ufw_rule": ("high", True),
    "write_sysctl": ("high", True),
    "quarantine_file": ("high", True),
    "write_unit_file": ("high", True),
    "enforce_posture_containment": ("critical", True),
    "enforce_posture_normal": ("high", True),
    "quarantine_node": ("critical", True),
    "revoke_node": ("critical", True),
    "suite_update": ("high", True),
    "suite_rollback": ("high", True),
    "bashcraft_remote_session": ("high", True),
    "promote_skill_delta": ("high", True),
    "apply_config_rule": ("high", True),
}

ALWAYS_OPERATOR_REQUIRED_ACTIONS = frozenset({
    "apply_ufw_rule",
    "write_sysctl",
    "quarantine_file",
    "write_unit_file",
    "enforce_posture_containment",
    "enforce_posture_normal",
    "quarantine_node",
    "revoke_node",
    "suite_update",
    "suite_rollback",
    "bashcraft_remote_session",
    "promote_skill_delta",
    "apply_config_rule",
})

# Server-side minimum risk & mutability catalogue (cannot be downgraded by caller)
ACTION_RISK_CATALOGUE: Dict[str, Tuple[str, bool]] = {
    "observe_telemetry": ("low", False),
    "service_status": ("low", False),
    "read_file": ("low", False),
    "git_status": ("low", False),
    "git_diff": ("low", False),
    "endpoint_check": ("low", False),
    "hash_lookup": ("low", False),
    "sniper_probe": ("low", False),
    "attest_integrity": ("low", False),
    "restart_unit": ("low", True),
    "clam_scan": ("low", True),
    "reapply_tier": ("medium", True),
    "restore_vault_file": ("medium", True),
    "enforce_posture_elevated": ("medium", True),
    "purge_local_context": ("medium", True),
    "apply_ufw_rule": ("high", True),
    "write_sysctl": ("high", True),
    "quarantine_file": ("high", True),
    "write_unit_file": ("high", True),
    "enforce_posture_containment": ("critical", True),
    "enforce_posture_normal": ("high", True),
    "quarantine_node": ("critical", True),
    "revoke_node": ("critical", True),
    "suite_update": ("high", True),
    "suite_rollback": ("high", True),
    "bashcraft_remote_session": ("high", True),
    "promote_skill_delta": ("high", True),
    "apply_config_rule": ("high", True),
}

DEFAULT_SAFE_MODE_LOCK = "/run/fritshield/safe_mode.lock"


def is_safe_mode_active(lock_path: str = DEFAULT_SAFE_MODE_LOCK) -> bool:
    """
    Symlink-safe, fail-closed Safe Mode / Kill Switch check.
    Returns True if:
    - `lock_path` is a symlink (fail closed against symlink tampering),
    - `lock_path` exists as a regular file, or
    - `lstat` fails with a non-ENOENT OS error (fail closed).
    """
    try:
        st = os.lstat(lock_path)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    if os.path.islink(lock_path):
        return True
    return True if st else False


def enable_safe_mode(
    reason: str = "operator_kill_switch",
    *,
    actor: str = "operator",
    lock_path: str = DEFAULT_SAFE_MODE_LOCK,
) -> Dict[str, Any]:
    """Activates global Safe Mode atomically (symlink-safe, mode 0644)."""
    p = Path(lock_path)
    if p.is_symlink():
        raise ValueError(f"Refusing symlink safe_mode lock path: {lock_path}")
    p.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "safe_mode": True,
        "actor": str(actor)[:64],
        "reason": redact_secrets(str(reason))[:240],
        "activated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "epoch": round(time.time(), 3),
    }
    tmp = str(p) + f".tmp.{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
    try:
        os.write(fd, (json.dumps(payload, sort_keys=True) + "\n").encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, str(p))
    return payload


def disable_safe_mode(lock_path: str = DEFAULT_SAFE_MODE_LOCK) -> bool:
    """Clears global Safe Mode if present (refusing symlinks)."""
    p = Path(lock_path)
    if p.is_symlink():
        raise ValueError(f"Refusing to remove symlink safe_mode lock: {lock_path}")
    try:
        p.unlink()
        return True
    except FileNotFoundError:
        return False


@dataclass(frozen=True)
class ActionProposal:
    """Typed, validated intent submitted by any proposer (AI, node, system, or human)."""
    proposer: str
    proposer_kind: str
    action: str
    resource: str
    risk_level: str
    mutating: bool = True
    provenance: str = "llm_proposal"
    summary: str = ""
    command_preview: str = ""
    diff_preview: str = ""
    rollback_plan: str = ""
    ttl_sec: int = 900
    context: Dict[str, Any] = field(default_factory=dict)

    def validate(self) -> Tuple[bool, str]:
        if not self.proposer or len(self.proposer) > 128:
            return False, "invalid_proposer"
        if self.proposer_kind not in PROPOSER_KINDS:
            return False, f"invalid_proposer_kind:{self.proposer_kind}"
        if self.action not in ALLOWED_POLICY_ACTIONS:
            return False, f"action_not_allowlisted:{self.action}"
        if not self.resource or len(self.resource) > 256:
            return False, "invalid_resource"
        if self.risk_level not in RISK_RANK:
            return False, f"invalid_risk_level:{self.risk_level}"
        if self.provenance not in PROVENANCE_LEVELS:
            return False, f"invalid_provenance:{self.provenance}"
        if not isinstance(self.mutating, bool):
            return False, "invalid_mutating_flag"
        if not (30 <= int(self.ttl_sec) <= 86400):
            return False, "ttl_out_of_range"
        return True, "ok"


@dataclass
class PolicyDecision:
    """Signed, nonce-bound, expiring policy evaluation / approval record."""
    decision_id: str
    approval_id: Optional[str]
    nonce: str
    status: str  # approved | pending_approval | denied | expired | consumed | revoked
    reason: str
    action: str
    resource: str
    risk_level: str
    mutating: bool
    proposer: str
    proposer_kind: str
    provenance: str
    approver: Optional[str]
    profile: str
    summary: str
    command_preview: str
    diff_preview: str
    rollback_plan: str
    created_at: float
    expires_at: float
    signature: str = ""
    context_json: str = "{}"
    schema_version: str = POLICY_SCHEMA_VERSION

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class PolicyApprovalService:
    """
    Unified, deny-by-default Policy & Approval Service backed by SQLite WAL.
    """

    def __init__(
        self,
        db_path: str,
        *,
        profile: str = "recommend_only",
        signing_key: Optional[str] = None,
        safe_mode_lock_path: str = DEFAULT_SAFE_MODE_LOCK,
        audit_sink: Optional[Any] = None,
    ) -> None:
        if profile not in POLICY_PROFILES:
            raise ValueError(f"Unsupported policy profile: {profile!r}")
        self.db_path = str(db_path)
        self.profile = profile
        self.safe_mode_lock_path = str(safe_mode_lock_path)
        self.audit_sink = audit_sink
        self._lock = threading.Lock()
        if signing_key:
            self._signing_key = str(signing_key).encode("utf-8")
        else:
            key_path = Path(self.db_path).with_suffix(".key")
            if key_path.is_symlink():
                raise ValueError(f"Refusing symlink policy signing key: {key_path}")
            if key_path.exists():
                self._signing_key = key_path.read_bytes().strip()
            else:
                key_path.parent.mkdir(parents=True, exist_ok=True)
                raw_key = secrets.token_hex(32).encode("utf-8")
                fd = os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                try:
                    os.write(fd, raw_key + b"\n")
                    os.fsync(fd)
                finally:
                    os.close(fd)
                self._signing_key = raw_key
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        p = Path(self.db_path)
        if p.is_symlink():
            raise ValueError(f"Refusing symlink policy DB: {self.db_path}")
        p.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.db_path, timeout=10.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("PRAGMA busy_timeout=5000")
        return conn

    def _init_db(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS policy_decisions (
                        decision_id TEXT PRIMARY KEY,
                        approval_id TEXT UNIQUE,
                        nonce TEXT NOT NULL,
                        status TEXT NOT NULL,
                        reason TEXT NOT NULL,
                        action TEXT NOT NULL,
                        resource TEXT NOT NULL,
                        risk_level TEXT NOT NULL,
                        mutating INTEGER NOT NULL,
                        proposer TEXT NOT NULL,
                        proposer_kind TEXT NOT NULL,
                        provenance TEXT NOT NULL,
                        approver TEXT,
                        profile TEXT NOT NULL,
                        summary TEXT NOT NULL,
                        command_preview TEXT NOT NULL,
                        diff_preview TEXT NOT NULL,
                        rollback_plan TEXT NOT NULL,
                        context_json TEXT NOT NULL,
                        created_at REAL NOT NULL,
                        expires_at REAL NOT NULL,
                        consumed_at REAL,
                        signature TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_policy_status_exp ON policy_decisions(status, expires_at)"
                )
            finally:
                conn.close()
            try:
                os.chmod(self.db_path, 0o600)
            except OSError:
                pass

    def _sign_fields(
        self,
        *,
        decision_id: str,
        approval_id: Optional[str],
        nonce: str,
        status: str,
        action: str,
        resource: str,
        risk_level: str,
        mutating: bool,
        proposer: str,
        approver: Optional[str],
        expires_at: float,
        reason: str = "",
        summary: str = "",
        command_preview: str = "",
        diff_preview: str = "",
        rollback_plan: str = "",
        context_json: str = "{}",
        profile: str = "",
        provenance: str = "",
        proposer_kind: str = "",
        created_at: float = 0.0,
    ) -> str:
        canonical = json.dumps(
            {
                "v": POLICY_SCHEMA_VERSION,
                "decision_id": decision_id,
                "approval_id": approval_id,
                "nonce": nonce,
                "status": status,
                "reason": reason,
                "action": action,
                "resource": resource,
                "risk_level": risk_level,
                "mutating": bool(mutating),
                "proposer": proposer,
                "proposer_kind": proposer_kind,
                "provenance": provenance,
                "approver": approver,
                "profile": profile,
                "summary": summary,
                "command_preview": command_preview,
                "diff_preview": diff_preview,
                "rollback_plan": rollback_plan,
                "context_json": context_json,
                "created_at": round(float(created_at), 3),
                "expires_at": round(float(expires_at), 3),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hmac.new(self._signing_key, b"FRITSHIELD_POLICY_V1\x00" + canonical, hashlib.sha256).hexdigest()

    def verify_decision_signature(self, dec: PolicyDecision) -> bool:
        expected = self._sign_fields(
            decision_id=dec.decision_id,
            approval_id=dec.approval_id,
            nonce=dec.nonce,
            status=dec.status,
            action=dec.action,
            resource=dec.resource,
            risk_level=dec.risk_level,
            mutating=dec.mutating,
            proposer=dec.proposer,
            approver=dec.approver,
            expires_at=dec.expires_at,
            reason=dec.reason,
            summary=dec.summary,
            command_preview=dec.command_preview,
            diff_preview=dec.diff_preview,
            rollback_plan=dec.rollback_plan,
            context_json=dec.context_json,
            profile=dec.profile,
            provenance=dec.provenance,
            proposer_kind=dec.proposer_kind,
            created_at=dec.created_at,
        )
        return hmac.compare_digest(str(dec.signature or ""), expected)

    def _emit_audit(self, event_type: str, severity: str, code: str, description: str, metadata: Dict[str, Any]) -> None:
        if self.audit_sink is not None:
            try:
                self.audit_sink(event_type, severity, code, description, redact_secrets_in_obj(metadata))
            except Exception:
                pass

    def set_profile(self, profile: str, *, actor: str = "operator") -> None:
        if profile not in POLICY_PROFILES:
            raise ValueError(f"Unsupported policy profile: {profile!r}")
        with self._lock:
            old = self.profile
            self.profile = profile
        self._emit_audit(
            "policy_profile_changed",
            "medium",
            "POLICY_PROFILE_UPDATED",
            f"Operator {actor} changed policy profile {old} -> {profile}",
            {"actor": actor, "old_profile": old, "new_profile": profile},
        )

    def _row_to_decision(self, row: sqlite3.Row) -> PolicyDecision:
        return PolicyDecision(
            decision_id=row["decision_id"],
            approval_id=row["approval_id"],
            nonce=row["nonce"],
            status=row["status"],
            reason=row["reason"],
            action=row["action"],
            resource=row["resource"],
            risk_level=row["risk_level"],
            mutating=bool(row["mutating"]),
            proposer=row["proposer"],
            proposer_kind=row["proposer_kind"],
            provenance=row["provenance"],
            approver=row["approver"],
            profile=row["profile"],
            summary=row["summary"],
            command_preview=row["command_preview"],
            diff_preview=row["diff_preview"],
            rollback_plan=row["rollback_plan"],
            created_at=float(row["created_at"]),
            expires_at=float(row["expires_at"]),
            signature=row["signature"],
            context_json=row["context_json"] if "context_json" in row.keys() else "{}",
        )

    def evaluate(self, proposal: ActionProposal) -> PolicyDecision:
        """
        Evaluates an `ActionProposal` against the active policy profile, global Safe Mode,
        action allowlist, and provenance rules. Persists and signs the decision.
        """
        now = time.time()
        decision_id = f"dec-{uuid.uuid4()}"
        nonce = secrets.token_hex(16)
        ttl = max(30, min(86400, int(proposal.ttl_sec))) if isinstance(proposal.ttl_sec, int) else 900
        expires_at = round(now + ttl, 3)

        ok, val_err = proposal.validate()
        if not ok:
            return self._persist_decision(
                decision_id=decision_id,
                approval_id=None,
                nonce=nonce,
                status="denied",
                reason=f"validation_failed:{val_err}",
                proposal=proposal,
                approver=None,
                created_at=now,
                expires_at=expires_at,
            )

        # Server-enforced risk & mutability from ACTION_RISK_CATALOGUE (never trust caller downgrade)
        cat_risk, cat_mutating = ACTION_RISK_CATALOGUE.get(proposal.action, ("high", True))
        effective_risk = (
            cat_risk if RISK_RANK[cat_risk] >= RISK_RANK[proposal.risk_level] else proposal.risk_level
        )
        effective_mutating = bool(proposal.mutating or cat_mutating)
        if effective_risk != proposal.risk_level or effective_mutating != proposal.mutating:
            proposal = ActionProposal(
                proposer=proposal.proposer,
                proposer_kind=proposal.proposer_kind,
                action=proposal.action,
                resource=proposal.resource,
                risk_level=effective_risk,
                mutating=effective_mutating,
                provenance=proposal.provenance,
                summary=proposal.summary,
                command_preview=proposal.command_preview,
                diff_preview=proposal.diff_preview,
                rollback_plan=proposal.rollback_plan,
                ttl_sec=proposal.ttl_sec,
                context=proposal.context,
            )

        # 1. Global Safe Mode blocks ALL mutating actions immediately (monitoring stays allowed)
        if effective_mutating and is_safe_mode_active(self.safe_mode_lock_path):
            return self._persist_decision(
                decision_id=decision_id,
                approval_id=None,
                nonce=nonce,
                status="denied",
                reason="SAFE_MODE_ACTIVE: all mutating automation is halted",
                proposal=proposal,
                approver=None,
                created_at=now,
                expires_at=expires_at,
            )

        # 2. Read-only / non-mutating allowlisted actions are permitted across all profiles
        if not proposal.mutating and proposal.action not in ALWAYS_OPERATOR_REQUIRED_ACTIONS:
            return self._persist_decision(
                decision_id=decision_id,
                approval_id=None,
                nonce=nonce,
                status="approved",
                reason="read_only_action_allowed",
                proposal=proposal,
                approver="policy:read_only",
                created_at=now,
                expires_at=expires_at,
            )

        # 3. Profile: monitor_only denies all mutating actions
        if self.profile == "monitor_only":
            return self._persist_decision(
                decision_id=decision_id,
                approval_id=None,
                nonce=nonce,
                status="denied",
                reason="profile=monitor_only denies mutating actions",
                proposal=proposal,
                approver=None,
                created_at=now,
                expires_at=expires_at,
            )

        # 4. High/critical actions, always-operator actions, or untrusted provenance NEVER auto-approve
        untrusted_prov = proposal.provenance in ("untrusted_node_telemetry", "llm_proposal")
        needs_human = (
            proposal.action in ALWAYS_OPERATOR_REQUIRED_ACTIONS
            or proposal.risk_level in ("high", "critical")
            or self.profile == "recommend_only"
            or untrusted_prov
        )

        if not needs_human:
            if self.profile == "auto_heal_low" and proposal.risk_level == "low":
                return self._persist_decision(
                    decision_id=decision_id,
                    approval_id=None,
                    nonce=nonce,
                    status="approved",
                    reason="auto_approved_under_auto_heal_low",
                    proposal=proposal,
                    approver="policy:auto_heal_low",
                    created_at=now,
                    expires_at=expires_at,
                )
            if self.profile == "full_autonomous" and proposal.risk_level in ("low", "medium"):
                return self._persist_decision(
                    decision_id=decision_id,
                    approval_id=None,
                    nonce=nonce,
                    status="approved",
                    reason=f"auto_approved_under_full_autonomous ({proposal.risk_level})",
                    proposal=proposal,
                    approver="policy:full_autonomous",
                    created_at=now,
                    expires_at=expires_at,
                )

        # 5. Stage for explicit human operator approval (proposer cannot self-approve)
        approval_id = f"apr-{uuid.uuid4()}"
        return self._persist_decision(
            decision_id=decision_id,
            approval_id=approval_id,
            nonce=nonce,
            status="pending_approval",
            reason=f"operator_approval_required (profile={self.profile}, risk={proposal.risk_level}, provenance={proposal.provenance})",
            proposal=proposal,
            approver=None,
            created_at=now,
            expires_at=expires_at,
        )

    def _persist_decision(
        self,
        *,
        decision_id: str,
        approval_id: Optional[str],
        nonce: str,
        status: str,
        reason: str,
        proposal: ActionProposal,
        approver: Optional[str],
        created_at: float,
        expires_at: float,
    ) -> PolicyDecision:
        safe_summary = redact_secrets(str(proposal.summary or ""))[:300]
        safe_cmd = redact_secrets(str(proposal.command_preview or ""))[:400]
        safe_diff = redact_secrets(str(proposal.diff_preview or ""))[:600]
        safe_rb = redact_secrets(str(proposal.rollback_plan or ""))[:400]
        safe_ctx = redact_secrets_in_obj(proposal.context or {})
        context_json = json.dumps(safe_ctx, sort_keys=True)
        sig = self._sign_fields(
            decision_id=decision_id,
            approval_id=approval_id,
            nonce=nonce,
            status=status,
            action=proposal.action,
            resource=proposal.resource,
            risk_level=proposal.risk_level,
            mutating=proposal.mutating,
            proposer=proposal.proposer,
            approver=approver,
            expires_at=expires_at,
            reason=reason,
            summary=safe_summary,
            command_preview=safe_cmd,
            diff_preview=safe_diff,
            rollback_plan=safe_rb,
            context_json=context_json,
            profile=self.profile,
            provenance=proposal.provenance,
            proposer_kind=proposal.proposer_kind,
            created_at=created_at,
        )
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    INSERT INTO policy_decisions (
                        decision_id, approval_id, nonce, status, reason,
                        action, resource, risk_level, mutating,
                        proposer, proposer_kind, provenance, approver, profile,
                        summary, command_preview, diff_preview, rollback_plan,
                        context_json, created_at, expires_at, consumed_at, signature
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)
                    """,
                    (
                        decision_id,
                        approval_id,
                        nonce,
                        status,
                        reason,
                        proposal.action,
                        proposal.resource,
                        proposal.risk_level,
                        1 if proposal.mutating else 0,
                        proposal.proposer,
                        proposal.proposer_kind,
                        proposal.provenance,
                        approver,
                        self.profile,
                        safe_summary,
                        safe_cmd,
                        safe_diff,
                        safe_rb,
                        context_json,
                        created_at,
                        expires_at,
                        sig,
                    ),
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

        dec = PolicyDecision(
            decision_id=decision_id,
            approval_id=approval_id,
            nonce=nonce,
            status=status,
            reason=reason,
            action=proposal.action,
            resource=proposal.resource,
            risk_level=proposal.risk_level,
            mutating=proposal.mutating,
            proposer=proposal.proposer,
            proposer_kind=proposal.proposer_kind,
            provenance=proposal.provenance,
            approver=approver,
            profile=self.profile,
            summary=safe_summary,
            command_preview=safe_cmd,
            diff_preview=safe_diff,
            rollback_plan=safe_rb,
            created_at=created_at,
            expires_at=expires_at,
            signature=sig,
            context_json=context_json,
        )
        self._emit_audit(
            "policy_decision",
            proposal.risk_level if status != "approved" else "info",
            f"POLICY_{status.upper()}",
            f"Policy {status} for {proposal.action} on {proposal.resource} (proposer={proposal.proposer}): {reason}",
            {"decision_id": decision_id, "approval_id": approval_id, "action": proposal.action, "resource": proposal.resource},
        )
        return dec

    def approve(
        self,
        approval_id: str,
        *,
        approver: str,
        approver_kind: str = "human",
        authenticated_principal: Optional[str] = None,
    ) -> Tuple[bool, str, Optional[PolicyDecision]]:
        """
        Explicitly approves a pending approval_id.
        Enforces:
        - `approver_kind == "human"` (AI/Sniper/node can NEVER approve)
        - `approver != proposer` (proposer cannot self-approve)
        - `approver == authenticated_principal` when principal is provided
        - Not expired, not already consumed/revoked, and Safe Mode is NOT active
        """
        if approver_kind != "human":
            return False, "non_human_approver_forbidden", None
        clean_approver = str(approver or "").strip()[:64]
        if not clean_approver:
            return False, "missing_approver", None
        if authenticated_principal is not None:
            clean_principal = str(authenticated_principal).strip()[:64]
            if not clean_principal or clean_approver != clean_principal:
                return False, "approver_principal_mismatch", None
        if is_safe_mode_active(self.safe_mode_lock_path):
            return False, "SAFE_MODE_ACTIVE", None

        now = time.time()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT * FROM policy_decisions WHERE approval_id = ?",
                    (approval_id,),
                ).fetchone()
                if row is None:
                    conn.execute("ROLLBACK")
                    return False, f"unknown_approval_id:{approval_id}", None
                if row["status"] != "pending_approval":
                    conn.execute("ROLLBACK")
                    return False, f"invalid_status:{row['status']}", None
                if float(row["expires_at"]) <= now:
                    conn.execute(
                        "UPDATE policy_decisions SET status = 'expired' WHERE decision_id = ?",
                        (row["decision_id"],),
                    )
                    conn.execute("COMMIT")
                    return False, "approval_expired", None
                if clean_approver == str(row["proposer"]):
                    conn.execute("ROLLBACK")
                    return False, "proposer_cannot_self_approve", None

                new_reason = f"approved_by:{clean_approver}"
                new_sig = self._sign_fields(
                    decision_id=row["decision_id"],
                    approval_id=row["approval_id"],
                    nonce=row["nonce"],
                    status="approved",
                    action=row["action"],
                    resource=row["resource"],
                    risk_level=row["risk_level"],
                    mutating=bool(row["mutating"]),
                    proposer=row["proposer"],
                    approver=clean_approver,
                    expires_at=float(row["expires_at"]),
                    reason=new_reason,
                    summary=row["summary"],
                    command_preview=row["command_preview"],
                    diff_preview=row["diff_preview"],
                    rollback_plan=row["rollback_plan"],
                    context_json=row["context_json"],
                    profile=row["profile"],
                    provenance=row["provenance"],
                    proposer_kind=row["proposer_kind"],
                    created_at=float(row["created_at"]),
                )
                conn.execute(
                    "UPDATE policy_decisions SET status = 'approved', approver = ?, reason = ?, signature = ? WHERE decision_id = ?",
                    (clean_approver, new_reason, new_sig, row["decision_id"]),
                )
                updated = conn.execute(
                    "SELECT * FROM policy_decisions WHERE decision_id = ?",
                    (row["decision_id"],),
                ).fetchone()
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

        dec = self._row_to_decision(updated)
        self._emit_audit(
            "policy_approved",
            dec.risk_level,
            "POLICY_OPERATOR_APPROVED",
            f"Operator {clean_approver} approved {dec.action} on {dec.resource} ({approval_id})",
            {"decision_id": dec.decision_id, "approval_id": approval_id, "approver": clean_approver},
        )
        return True, "approved", dec

    def revoke(self, decision_or_approval_id: str, *, actor: str = "operator", reason: str = "operator_revoked") -> Tuple[bool, str]:
        """Revokes a pending or approved decision before execution."""
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT decision_id, status FROM policy_decisions WHERE decision_id = ? OR approval_id = ?",
                    (decision_or_approval_id, decision_or_approval_id),
                ).fetchone()
                if row is None:
                    conn.execute("ROLLBACK")
                    return False, "not_found"
                if row["status"] == "consumed":
                    conn.execute("ROLLBACK")
                    return False, "already_consumed"
                conn.execute(
                    "UPDATE policy_decisions SET status = 'revoked', reason = ? WHERE decision_id = ?",
                    (f"revoked_by:{actor}:{reason[:120]}", row["decision_id"]),
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
        self._emit_audit(
            "policy_revoked",
            "medium",
            "POLICY_REVOKED",
            f"Operator {actor} revoked {decision_or_approval_id}: {reason}",
            {"id": decision_or_approval_id, "actor": actor},
        )
        return True, "revoked"

    def consume_decision(
        self,
        decision_id: str,
        *,
        nonce: str,
        expected_action: str,
        expected_resource: str,
    ) -> Tuple[bool, str, Optional[PolicyDecision]]:
        """
        Atomically verifies and consumes a signed, approved, unexpired, nonce-bound
        `PolicyDecision` for execution by the Privileged Execution Broker.
        Prevents replay (single-use) and fails closed if Safe Mode is active.
        """
        now = time.time()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT * FROM policy_decisions WHERE decision_id = ?",
                    (decision_id,),
                ).fetchone()
                if row is None:
                    conn.execute("ROLLBACK")
                    return False, "unknown_decision_id", None
                dec = self._row_to_decision(row)
                if dec.mutating and is_safe_mode_active(self.safe_mode_lock_path):
                    conn.execute("ROLLBACK")
                    return False, "SAFE_MODE_ACTIVE", None
                if dec.status != "approved":
                    conn.execute("ROLLBACK")
                    return False, f"decision_not_approved:{dec.status}", None
                if dec.expires_at <= now:
                    conn.execute(
                        "UPDATE policy_decisions SET status = 'expired' WHERE decision_id = ?",
                        (decision_id,),
                    )
                    conn.execute("COMMIT")
                    return False, "decision_expired", None
                if not hmac.compare_digest(dec.nonce, str(nonce or "")):
                    conn.execute("ROLLBACK")
                    return False, "nonce_mismatch", None
                if dec.action != expected_action or dec.resource != expected_resource:
                    conn.execute("ROLLBACK")
                    return False, "intent_mismatch", None
                if not self.verify_decision_signature(dec):
                    conn.execute("ROLLBACK")
                    return False, "invalid_decision_signature", None

                conn.execute(
                    "UPDATE policy_decisions SET status = 'consumed', consumed_at = ? WHERE decision_id = ?",
                    (now, decision_id),
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

        dec.status = "consumed"
        self._emit_audit(
            "policy_consumed",
            "info",
            "POLICY_DECISION_CONSUMED",
            f"Consumed approved decision {decision_id} for {expected_action} on {expected_resource}",
            {"decision_id": decision_id, "action": expected_action, "resource": expected_resource},
        )
        return True, "consumed", dec

    def list_pending(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Returns the unified operator inbox of unexpired pending approvals."""
        now = time.time()
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    """
                    SELECT * FROM policy_decisions
                    WHERE status = 'pending_approval' AND expires_at > ?
                    ORDER BY created_at DESC LIMIT ?
                    """,
                    (now, max(1, min(200, int(limit)))),
                ).fetchall()
            finally:
                conn.close()
        return [self._row_to_decision(r).to_dict() for r in rows]
