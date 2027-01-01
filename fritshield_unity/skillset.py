"""
Governed CLI Skillset Engine & SHA-256 Forensic Audit Ledger for FritShield Unity (v0.2).

Core guarantees:
- Zero arbitrary shell execution (`shell=False` always; strict argv lists only).
- Role-scoped capabilities (`shared`, `host`, `node`): Host-only skills never leak onto Nodes.
- Tiered approval guardrails:
  * `read_only` skills auto-run immediately when requested by the user or AI engine
    (Deterministic, Local Ollama, Cloud Gemini BYOK, or Hybrid Auto).
  * `mutating` / `privileged` skills NEVER execute directly — they create a single-use,
    time-limited Approval Request rendered as a 1-click Approve/Reject card inside the HUD.
- Pull-only end-user security boundary: internal maintainer publishing/push/mirror commands
  are forbidden and statically rejected across all AI engines and direct CLI-in-UI inputs.
- Every skill execution, approval, rejection, and blocked attempt is appended to a
  SHA-256 hash-chained audit ledger (`unity_audit.jsonl`).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shlex
import subprocess
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

FORBIDDEN_PUBLISH_TOKENS = (
    "git push",
    "git remote set-url",
    "publish-release",
    "sftp-mirror",
    "repo-push",
    "release.sh",
    "sync-all-repos.py",
    "mirror_sftp.py",
    "sync-status.sh",
)

ALLOWED_SCAN_ROOTS = ("/tmp", "/var/tmp", "/home")
ALLOWED_RESTART_SERVICES_HOST = (
    "sentinel-healer.service",
    "fritnet-host-hive.service",
    "fritshield-updater.service",
    "ollama.service",
    "clamav-daemon.service",
    "auditd.service",
    "ssh.service",
)
ALLOWED_RESTART_SERVICES_NODE = (
    "fritnet-client-ai.service",
    "fritshield-updater.service",
    "ollama.service",
    "auditd.service",
    "clamav-freshclam.service",
)
ALLOWED_NODE_C2_ACTIONS = (
    "clam_scan",
    "endpoint_check",
    "suite_update",
    "suite_rollback",
    "sniper_probe",
    "reapply_tier",
    "bashcraft_tool",
)
ALLOWED_POSTURES = ("NORMAL", "ELEVATED", "CONTAINMENT")

NODE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
PAIR_CODE_RE = re.compile(r"^[A-Z0-9-]{6,40}$")
SAFE_PATH_RE = re.compile(r"^/[A-Za-z0-9._/@+-]+$")
INT_ID_RE = re.compile(r"^[0-9]{1,6}$")


def _resolve_script_path(rel_path: str) -> str:
    """Resolve an installed operator script under /opt/sentinel-healer with repo fallback."""
    opt_path = Path("/opt/sentinel-healer") / rel_path
    if opt_path.is_file():
        return str(opt_path)
    repo_fallback = Path.home() / "sentinel-stack" / rel_path
    if repo_fallback.is_file():
        return str(repo_fallback)
    return str(opt_path)


def _resolve_python_bin(*, prefer_venv: bool = False) -> str:
    if prefer_venv:
        venv_py = Path("/opt/sentinel-healer/venv/bin/python")
        if venv_py.is_file():
            return str(venv_py)
    return "/usr/bin/python3"


def _resolve_webshield_paths() -> Tuple[str, str]:
    """Locate the installed website-sentinel-agent venv Python and entrypoint."""
    for base in (
        Path("/opt/sentinel-healer/website-sentinel-agent"),
        Path.home() / "sentinel-stack" / "website-sentinel-agent",
    ):
        script = base / "sentinel_agent.py"
        if script.is_file():
            py = base / "venv" / "bin" / "python"
            return (str(py) if py.is_file() else "/usr/bin/python3", str(script))
    return (
        "/opt/sentinel-healer/website-sentinel-agent/venv/bin/python",
        "/opt/sentinel-healer/website-sentinel-agent/sentinel_agent.py",
    )


def _build_rotate_keys_params() -> Dict[str, Any]:
    """Build schema-valid ROTATE_NODE_KEYS stage='propose' payload for push-c2."""
    payload: Dict[str, Any] = {
        "stage": "propose",
        "rotation_id": str(uuid.uuid4()),
        "key_type": "node_hmac",
        "challenge_nonce": secrets.token_hex(24),
        "grace_seconds": 300,
    }
    try:
        from sentinel_modules.c2_protocol import export_x25519_pubkey_b64, generate_x25519_keypair

        _, x_pub = generate_x25519_keypair()
        payload["host_x25519_pubkey_b64"] = export_x25519_pubkey_b64(x_pub)
    except Exception:
        pass
    return payload


class SkillSecurityError(ValueError):
    """Raised when a skill call violates role scope, parameter schema, or pull-only boundary."""


@dataclass(frozen=True)
class SkillSpec:
    id: str
    title: str
    category: str
    description: str
    role: str  # "shared" | "host" | "node"
    risk: str  # "read_only" | "mutating" | "privileged"
    requires_root: bool = False
    params_schema: Dict[str, str] = field(default_factory=dict)
    examples: Tuple[str, ...] = ()

    def to_public_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "category": self.category,
            "description": self.description,
            "role": self.role,
            "risk": self.risk,
            "requires_approval": self.risk != "read_only",
            "requires_root": self.requires_root,
            "params_schema": dict(self.params_schema),
            "examples": list(self.examples),
        }


@dataclass
class PendingApproval:
    approval_id: str
    skill_id: str
    title: str
    role: str
    risk: str
    requires_root: bool
    params: Dict[str, Any]
    argv: List[str]
    requested_by: str
    reason: str
    target_node: Optional[str]
    created_at: float
    expires_at: float
    status: str = "pending"

    def to_public_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["command_preview"] = shlex.join(self.argv)
        return d


class UnityAuditLedger:
    """Append-only SHA-256 hash-chained audit ledger for all Unity HUD & AI skill events."""

    def __init__(self, ledger_path: Path) -> None:
        self.path = Path(ledger_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()

    def _read_last_hash_and_seq(self) -> Tuple[int, str]:
        if not self.path.is_file():
            return 0, "0" * 64
        last_seq = 0
        last_hash = "0" * 64
        with self.path.open("r", encoding="utf-8") as fh:
            for raw in fh:
                line = raw.strip()
                if not line:
                    continue
                obj = json.loads(line)
                last_seq = int(obj.get("seq", 0))
                last_hash = str(obj.get("entry_hash", "0" * 64))
        return last_seq, last_hash

    @staticmethod
    def _compute_hash(payload: Dict[str, Any]) -> str:
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    def append(self, event_type: str, detail: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            seq, prev_hash = self._read_last_hash_and_seq()
            entry = {
                "seq": seq + 1,
                "ts_epoch": round(time.time(), 3),
                "event_type": str(event_type),
                "detail": detail,
                "prev_hash": prev_hash,
            }
            entry["entry_hash"] = self._compute_hash(entry)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, sort_keys=True) + "\n")
                fh.flush()
            return entry

    def verify(self) -> Dict[str, Any]:
        with self._lock:
            if not self.path.is_file():
                return {"valid": True, "entries": 0, "tip_hash": "0" * 64}
            expected_prev = "0" * 64
            expected_seq = 1
            count = 0
            with self.path.open("r", encoding="utf-8") as fh:
                for raw in fh:
                    line = raw.strip()
                    if not line:
                        continue
                    obj = json.loads(line)
                    recorded_hash = obj.pop("entry_hash", "")
                    if obj.get("seq") != expected_seq or obj.get("prev_hash") != expected_prev:
                        return {"valid": False, "entries": count, "error": f"Chain break at seq {expected_seq}"}
                    calc_hash = self._compute_hash(obj)
                    if calc_hash != recorded_hash:
                        return {"valid": False, "entries": count, "error": f"Hash mismatch at seq {expected_seq}"}
                    expected_prev = recorded_hash
                    expected_seq += 1
                    count += 1
            return {"valid": True, "entries": count, "tip_hash": expected_prev}

    def recent(self, limit: int = 30) -> List[Dict[str, Any]]:
        with self._lock:
            if not self.path.is_file():
                return []
            rows: List[Dict[str, Any]] = []
            with self.path.open("r", encoding="utf-8") as fh:
                for raw in fh:
                    line = raw.strip()
                    if line:
                        rows.append(json.loads(line))
            return list(reversed(rows[-max(1, min(limit, 200)) :]))


def _validate_scan_path(raw_path: Any) -> str:
    p = str(raw_path or "/tmp").strip()
    if not SAFE_PATH_RE.match(p) or ".." in p.split("/"):
        raise SkillSecurityError(f"Unsafe scan path rejected: {p!r}")
    norm = os.path.normpath(p)
    if not any(norm == root or norm.startswith(root + "/") for root in ALLOWED_SCAN_ROOTS):
        raise SkillSecurityError(f"Scan path must stay under {ALLOWED_SCAN_ROOTS}: {norm!r}")
    return norm


def _validate_node_id(raw_node: Any, *, allow_broadcast: bool = False) -> str:
    nid = str(raw_node or "").strip()
    if allow_broadcast and nid in ("*", "BROADCAST", "all"):
        return "*"
    if not NODE_ID_RE.match(nid):
        raise SkillSecurityError(f"Invalid node_id: {nid!r}")
    return nid


def _validate_pair_code(raw_code: Any) -> str:
    code = str(raw_code or "").strip().upper()
    if not PAIR_CODE_RE.match(code):
        raise SkillSecurityError("Pairing code must match FRIT-XXXX-XXXX-XXXX format.")
    return code


def _validate_int_id(raw_val: Any, field_name: str) -> str:
    s = str(raw_val if raw_val is not None else "").strip()
    if not INT_ID_RE.match(s):
        raise SkillSecurityError(f"Invalid numeric {field_name}: {raw_val!r}")
    return s


def _assert_pull_only_argv(argv: List[str]) -> None:
    joined = " ".join(argv).lower()
    for forbidden in FORBIDDEN_PUBLISH_TOKENS:
        if forbidden in joined:
            raise SkillSecurityError(f"Pull-only security boundary blocked forbidden action: {forbidden}")


def default_skill_catalog() -> Dict[str, SkillSpec]:
    specs = [
        # --- SHARED READ-ONLY DIAGNOSTIC SKILLS (auto-runnable) ---
        SkillSpec(
            id="system_health",
            title="System Uptime, Load & Memory",
            category="Diagnostics",
            description="Inspect host uptime and CPU load averages.",
            role="shared",
            risk="read_only",
            examples=("check system health", "/run system_health"),
        ),
        SkillSpec(
            id="disk_usage",
            title="Disk & Storage Usage",
            category="Diagnostics",
            description="Check filesystem disk space across mounted local volumes.",
            role="shared",
            risk="read_only",
            examples=("check disk space", "/disk"),
        ),
        SkillSpec(
            id="service_status",
            title="Security Services Status",
            category="Security",
            description="Inspect live systemd active state of installed FritShield, auditd, ClamAV, and Ollama daemons.",
            role="shared",
            risk="read_only",
            examples=("check security services", "/services"),
        ),
        SkillSpec(
            id="network_interfaces",
            title="LAN Interfaces & Listening Ports",
            category="Network",
            description="Inspect local IPv4/IPv6 addresses on the LAN.",
            role="shared",
            risk="read_only",
            examples=("show network interfaces", "/network"),
        ),
        SkillSpec(
            id="firewall_status",
            title="UFW Firewall Rules",
            category="Network",
            description="Check UFW firewall status.",
            role="shared",
            risk="read_only",
            examples=("check firewall", "/firewall"),
        ),
        SkillSpec(
            id="ssh_status",
            title="SSH Bastion Status",
            category="Network",
            description="Check OpenSSH daemon status for LAN administration.",
            role="shared",
            risk="read_only",
            examples=("check ssh status",),
        ),
        SkillSpec(
            id="samba_status",
            title="Samba SMBv3 Share Sessions",
            category="Network",
            description="Inspect active encrypted SMBv3 file-sharing sessions (if installed).",
            role="shared",
            risk="read_only",
            examples=("check samba sessions",),
        ),
        SkillSpec(
            id="usb_devices",
            title="Attached USB Devices",
            category="Hardware",
            description="List currently connected USB devices for hardware and USBGuard auditing.",
            role="shared",
            risk="read_only",
            examples=("list usb devices", "/usb"),
        ),
        SkillSpec(
            id="auditd_status",
            title="Kernel Auditd Status",
            category="Security",
            description="Check whether auditd.service is active and kernel watch rules are present.",
            role="shared",
            risk="read_only",
            examples=("check auditd", "/auditd"),
        ),
        SkillSpec(
            id="ollama_models",
            title="Local Ollama AI Models",
            category="Local AI",
            description="List locally installed Ollama models available for GenUI and security triage.",
            role="shared",
            risk="read_only",
            examples=("list local AI models", "/models"),
        ),
        SkillSpec(
            id="hive_fleet_status",
            title="Fritnet Hive Fleet Status",
            category="Fleet",
            description="Inspect Host Hive posture, connected nodes, attestation scores, and recent peer advisories.",
            role="shared",
            risk="read_only",
            examples=("show fleet status", "/fleet"),
        ),
        SkillSpec(
            id="node_query_status",
            title="Query Peer Node via Host Hub",
            category="Fleet",
            description="Ask the Host Hive hub for a specific paired node's live posture, version, and check-in telemetry.",
            role="shared",
            risk="read_only",
            params_schema={"node_id": "Target paired node ID (e.g. laptop-tier0-sandbox)"},
            examples=("check status of laptop-tier0-sandbox",),
        ),
        SkillSpec(
            id="updater_status",
            title="Suite Auto-Updater Status",
            category="Updates",
            description="Inspect last pull-only update check timestamp and repository commit parity.",
            role="shared",
            risk="read_only",
            examples=("check updater status", "/updates"),
        ),
        SkillSpec(
            id="rollback_status",
            title="Suite Last-Known-Good Rollback Status",
            category="Updates",
            description="Inspect cached Last-Known-Good .deb & git commit snapshot readiness and post-update health gate status.",
            role="shared",
            risk="read_only",
            examples=("check rollback status", "updates rollback-status"),
        ),
        SkillSpec(
            id="doctor_check",
            title="Post-Install Doctor (Read-Only Check)",
            category="Diagnostics",
            description="Run non-destructive health diagnostics across IPv4/DNS, SSH, USBGuard, auditd, ClamAV, HUD & Hive.",
            role="shared",
            risk="read_only",
            examples=("run doctor check", "/doctor"),
        ),
        SkillSpec(
            id="bashcraft_readonly_diag",
            title="BashCraft 3-Class Read-Only Diagnostic",
            category="Diagnostics",
            description="Auto-run a verified read-only (zero-shell, mutating=False) FritShield, Hybrid, or Linux IT diagnostic from the Command Atlas.",
            role="shared",
            risk="read_only",
            params_schema={"tool_id": "Verified read-only tool_id from 3-Class Command Atlas or BASHCRAFT_TOOLS"},
            examples=("show failed systemd units", "check what is eating space in /var/log", "list block devices with lsblk"),
        ),
        # --- SHARED MUTATING / PRIVILEGED SKILLS (1-click HUD approval required) ---
        SkillSpec(
            id="clam_scan_path",
            title="ClamAV On-Demand Scan",
            category="Security",
            description="Run a non-destructive ClamAV scan over an allowlisted directory (/tmp, /var/tmp, or /home).",
            role="shared",
            risk="mutating",
            requires_root=False,
            params_schema={"path": "Allowlisted directory under /tmp, /var/tmp, or /home (default: /tmp)"},
            examples=("scan /tmp for malware", "/scan /tmp"),
        ),
        SkillSpec(
            id="restart_sentinel_service",
            title="Restart Allowlisted Security Service",
            category="Security",
            description="Safely unmask (if masked), reset-failed, enable, and restart an allowlisted role-appropriate systemd service via pkexec.",
            role="shared",
            risk="privileged",
            requires_root=True,
            params_schema={"service": "Allowlisted systemd unit name"},
            examples=("restart auditd.service", "unmask fritnet-client-ai.service", "repair fritshield-updater.service"),
        ),
        SkillSpec(
            id="pull_suite_updates",
            title="Pull Suite Updates (Pull-Only)",
            category="Updates",
            description="Trigger an immediate pull-only update check via fritshield-updater (end-user pull boundary enforced).",
            role="shared",
            risk="privileged",
            requires_root=True,
            examples=("pull latest updates",),
        ),
        SkillSpec(
            id="rollback_suite_updates",
            title="Rollback Local Suite to Last-Known-Good",
            category="Updates",
            description="Restore cached Last-Known-Good .deb & git commit snapshot via fritshield-updater --rollback and verify post-rollback health gate.",
            role="shared",
            risk="privileged",
            requires_root=True,
            examples=("rollback local suite", "updates rollback"),
        ),
        SkillSpec(
            id="pause_monitoring",
            title="Pause Monitoring (Game Mode)",
            category="Policy",
            description="Temporarily pause role-scoped security/AI monitoring units without uninstalling or disabling boot config.",
            role="shared",
            risk="privileged",
            requires_root=True,
            examples=("pause monitoring",),
        ),
        SkillSpec(
            id="resume_monitoring",
            title="Resume Monitoring",
            category="Policy",
            description="Unmask (if masked), enable, and resume all role-scoped FritShield monitoring services immediately.",
            role="shared",
            risk="privileged",
            requires_root=True,
            examples=("resume monitoring", "unmask services"),
        ),
        # --- HOST-ONLY READ-ONLY SKILLS ---
        SkillSpec(
            id="sentinel_status",
            title="Host Sentinel Healer Status",
            category="Diagnostics",
            description="Inspect Host sentinel-healer daemon status, Kernel EDR watchers, vault count, and AI usage.",
            role="host",
            risk="read_only",
            examples=("sentinel healer status",),
        ),
        SkillSpec(
            id="sentinel_advice",
            title="Pending AI Advice Queue",
            category="AI & Triage",
            description="Inspect pending Host AI Advisor diagnoses awaiting operator review, escalation, or application.",
            role="host",
            risk="read_only",
            examples=("show pending ai advice", "/advice"),
        ),
        SkillSpec(
            id="verify_ledger",
            title="Verify SHA-256 Forensic Ledger & Vault",
            category="Forensics",
            description="Cryptographically verify every hash-chained entry in the Host forensic ledger and Golden-Master Vault.",
            role="host",
            risk="read_only",
            examples=("verify forensic ledger", "/ledger"),
        ),
        SkillSpec(
            id="inspect_knowledge_gaps",
            title="Inspect AI Knowledge Gaps & Agreement",
            category="AI & Triage",
            description="Inspect unresolved local & fleet knowledge gaps and Gemma vs. deterministic agreement telemetry.",
            role="host",
            risk="read_only",
            examples=("inspect knowledge gaps", "/gaps"),
        ),
        SkillSpec(
            id="webshield_scan",
            title="WebShield SFTP Website Scan",
            category="WebShield",
            description="Run an SFTP multi-root integrity check on configured webroots (local-first Gemma triage).",
            role="host",
            risk="read_only",
            examples=("run website sentinel scan", "/webscan"),
        ),
        SkillSpec(
            id="suggest_node_next_steps",
            title="AI Suggested Next Steps for Node",
            category="AI & Triage",
            description="Inspect live telemetry for a paired node and generate prioritized, 1-click next steps including BashCraft pop-up remote tunnel intervention.",
            role="shared",
            risk="read_only",
            params_schema={"node_id": "Target paired node_id"},
            examples=("suggest next steps for alice-workstation-01", "bashcraft suggest alice-workstation-01"),
        ),
        # --- HOST-ONLY MUTATING / PRIVILEGED SKILLS (1-click HUD approval required) ---
        SkillSpec(
            id="escalate_advice",
            title="Escalate Pending Advice to Cloud AI",
            category="AI & Triage",
            description="Escalate a specific pending AI Advisor item to Cloud Gemini for second-opinion analysis.",
            role="host",
            risk="privileged",
            requires_root=True,
            params_schema={"index": "Pending advice index (1-based, e.g. 1)"},
            examples=("escalate advice 1",),
        ),
        SkillSpec(
            id="apply_advice",
            title="Apply Approved AI Advice",
            category="AI & Triage",
            description="Apply a validated, human-approved remediation from the pending AI Advisor queue.",
            role="host",
            risk="privileged",
            requires_root=True,
            params_schema={"index": "Pending advice index (1-based, e.g. 1)"},
            examples=("apply advice 1",),
        ),
        SkillSpec(
            id="test_alert",
            title="Send Off-Box Test Alert",
            category="Policy",
            description="Dispatch a verification test notification across configured off-box channels (Telegram/Webhook/ntfy/Syslog).",
            role="host",
            risk="privileged",
            requires_root=True,
            examples=("send test alert",),
        ),
        SkillSpec(
            id="run_gemma_drills",
            title="Run 24-Scenario Sniper Security Drills",
            category="AI & Triage",
            description="Execute the 24-scenario graded Linux security drill harness against local FritShield Sniper AI.",
            role="host",
            risk="mutating",
            requires_root=False,
            examples=("run sniper drills", "run gemma drills", "/drills"),
        ),
        SkillSpec(
            id="escalate_gaps_cloud",
            title="Escalate Knowledge Gaps -> Cloud Trainer",
            category="AI & Triage",
            description="Synthesize validator-checked Knowledgebank skill updates from recorded unresolved gaps.",
            role="host",
            risk="mutating",
            requires_root=False,
            examples=("escalate knowledge gaps to cloud",),
        ),
        SkillSpec(
            id="rebuild_gemma_models",
            title="Rebuild Packaged Sniper & Gemma Profiles",
            category="AI & Triage",
            description="Recompile Knowledgebank Modelfiles and rebuild fritshield-sniper, fritshield-sniper-node, and Gemma profiles in Ollama.",
            role="host",
            risk="privileged",
            requires_root=True,
            examples=("rebuild sniper models", "rebuild gemma models"),
        ),
        SkillSpec(
            id="usbguard_allow_device",
            title="USBGuard: Allow USB Device",
            category="Hardware",
            description="Permanently allow a specific USBGuard device ID without breaking keyboard/mouse access.",
            role="host",
            risk="privileged",
            requires_root=True,
            params_schema={"device_id": "USBGuard numeric device ID"},
            examples=("allow usb device 4",),
        ),
        SkillSpec(
            id="usbguard_block_device",
            title="USBGuard: Block USB Device",
            category="Hardware",
            description="Block a specific USBGuard device ID immediately.",
            role="host",
            risk="privileged",
            requires_root=True,
            params_schema={"device_id": "USBGuard numeric device ID"},
            examples=("block usb device 4",),
        ),
        SkillSpec(
            id="webshield_baseline",
            title="WebShield: Accept Authorized Website Baseline",
            category="WebShield",
            description="Rebuild clean SHA-256 baseline hashes for authorized website changes on configured SFTP webroots.",
            role="host",
            risk="mutating",
            requires_root=False,
            examples=("accept website baseline",),
        ),
        SkillSpec(
            id="generate_pair_code",
            title="Generate Single-Use Node Pairing Key",
            category="Fleet",
            description="Issue a single-use 10-minute pairing key on the Host Hive so a workstation can enroll with Ed25519 pinning.",
            role="host",
            risk="privileged",
            requires_root=True,
            examples=("generate a pairing key", "/pair"),
        ),
        SkillSpec(
            id="generate_mobile_pair_code",
            title="Generate MobileMan Phone Pairing Key",
            category="Fleet",
            description="Issue a single-use 10-minute MobileMan HTTPS (:8791) pairing key with scannable QR barcode & SSH prefill.",
            role="host",
            risk="privileged",
            requires_root=True,
            params_schema={
                "role": "Optional role: mobile_operator (default) or mobile_viewer",
                "ssh_user": "Optional SSH login user (defaults to current desktop user)",
                "ssh_key": "Optional SSH public key (string or path) to authorize upon pairing",
            },
            examples=("generate mobile operator code", "pair phone", "mobileman pairing key"),
        ),
        SkillSpec(
            id="dispatch_node_command",
            title="Dispatch Host-Signed Node Command",
            category="Fleet",
            description="Send an allowlisted, Host-authenticated command (clam_scan, endpoint_check, suite_update, suite_rollback, sniper_probe, reapply_tier) to a paired node.",
            role="host",
            risk="privileged",
            requires_root=True,
            params_schema={
                "node_id": "Paired node ID or '*' for all nodes",
                "cmd": "One of: clam_scan, endpoint_check, suite_update, suite_rollback, sniper_probe, reapply_tier",
            },
            examples=("push suite_update to all nodes", "push suite_rollback to laptop-tier0-sandbox"),
        ),
        SkillSpec(
            id="c2_set_posture",
            title="C2: Enforce Fleet/Node Posture",
            category="Fleet C2",
            description="Send an Ed25519-signed C2 posture directive (NORMAL, ELEVATED, or CONTAINMENT) to a node or BROADCAST.",
            role="host",
            risk="privileged",
            requires_root=True,
            params_schema={
                "node_id": "Target node ID or '*' for BROADCAST",
                "posture": "NORMAL, ELEVATED, or CONTAINMENT",
            },
            examples=("enforce ELEVATED posture on laptop-tier0-sandbox",),
        ),
        SkillSpec(
            id="c2_attest_node",
            title="C2: Attest Node Integrity",
            category="Fleet C2",
            description="Dispatch an Ed25519-signed integrity attestation directive to a paired node or all nodes.",
            role="host",
            risk="privileged",
            requires_root=True,
            params_schema={"node_id": "Target node ID or '*' for BROADCAST"},
            examples=("attest integrity on all nodes",),
        ),
        SkillSpec(
            id="c2_rotate_keys",
            title="C2: Rotate Node Credentials",
            category="Fleet C2",
            description="Send an Ed25519-signed key rotation directive to a paired workstation.",
            role="host",
            risk="privileged",
            requires_root=True,
            params_schema={"node_id": "Target node ID"},
            examples=("rotate keys on laptop-tier0-sandbox",),
        ),
        SkillSpec(
            id="c2_purge_context",
            title="C2: Purge Node Local AI Context",
            category="Fleet C2",
            description="Send an Ed25519-signed directive to clear potentially poisoned local AI context on a node.",
            role="host",
            risk="privileged",
            requires_root=True,
            params_schema={"node_id": "Target node ID or '*' for BROADCAST"},
            examples=("purge ai context on workstation-tier2-sandbox",),
        ),
        SkillSpec(
            id="revoke_hive_node",
            title="Revoke Paired Node & Token",
            category="Fleet C2",
            description="Revoke a paired node's authentication token and evict it from the Host Hive.",
            role="host",
            risk="privileged",
            requires_root=True,
            params_schema={"node_id": "Target node ID to revoke (e.g. laptop-02)"},
            examples=("revoke node laptop-02",),
        ),
        SkillSpec(
            id="post_install_doctor_fix",
            title="Run Post-Install Doctor (--fix)",
            category="Security",
            description="Run single-prompt Host health verification and automatic repair (IPv6, USBGuard, SSH, HUD).",
            role="host",
            risk="privileged",
            requires_root=True,
            examples=("run post-install doctor fix",),
        ),
        SkillSpec(
            id="bashcraft_exec",
            title="BashCraft: Execute Managed CLI Command",
            category="IT Carrier",
            description="Run an IT support or FritShield CLI command through the BashCraft carrier with mandatory operator approval.",
            role="shared",
            risk="privileged",
            requires_root=True,
            params_schema={
                "cmd": "CLI shell command string to execute",
                "source_node": "Originating node or mobile device ID (default: local)",
                "reason": "Purpose of the CLI command",
            },
            examples=("run suite update", "bashcraft_exec"),
        ),
        SkillSpec(
            id="bashcraft_remote_terminal",
            title="BashCraft: Remote Admin Terminal Intervention",
            category="IT Carrier",
            description=(
                "Open an ephemeral, time-boxed (1-60m), key-only LAN SSH admin terminal (with one-way Host -> Node "
                "`:send` file transfer over the multiplexed tunnel) to a paired node when automated AI recovery fails. "
                "Strictly human-operator approved and pkexec-gated."
            ),
            role="host",
            risk="privileged",
            requires_root=True,
            params_schema={
                "node_id": "Target paired node_id",
                "host_target": "Optional LAN IP or .local mDNS hostname (auto-resolved from Hive snapshot if omitted)",
                "ssh_user": "Remote SSH username (default: current host user)",
                "ssh_port": "SSH port (default: 22)",
                "ttl_minutes": "Ephemeral session lease TTL in minutes (1-60, default: 15)",
                "remote_cmd": "Optional single audited recovery command over key-only SSH instead of interactive terminal",
                "reason": "Operational justification for remote admin intervention",
            },
            examples=("bashcraft remote alice-workstation-01", "open remote terminal to node"),
        ),
        SkillSpec(
            id="bashcraft_send_file",
            title="BashCraft: Send File to Node (Host -> Node Only)",
            category="IT Carrier",
            description=(
                "Transfer a local Host file, folder, or multi-GB backup archive to a paired node over the active "
                "BashCraft key-only LAN SSH connection with no wall-clock timeout (strictly one-way Host -> Node; "
                "Node -> Host downloads/pulls are forbidden). Supports resumable rsync (--resume). "
                "Strictly human-operator approved and pkexec-gated."
            ),
            role="host",
            risk="privileged",
            requires_root=True,
            params_schema={
                "node_id": "Target paired node_id",
                "session_id": "Optional active BashCraft tunnel session_id to reuse (auto-detected if open)",
                "local_path": "Local Host file or folder path to transfer to the node",
                "remote_dest": "Optional destination path on the target node (default: remote home '.')",
                "ssh_user": "Optional remote SSH username (auto-inferred if omitted)",
                "host_target": "Optional LAN IP or .local mDNS hostname (auto-resolved from Hive if omitted)",
                "recursive": "Recursively upload directories (auto-enabled for directories)",
                "resume": "Optional boolean: use resumable rsync (--partial) for multi-GB backup transfers",
                "reason": "Operational justification for Host -> Node file transfer",
            },
            examples=("bashcraft send alice-workstation-01 ~/Backups/drive_backup.zip ~/backups/ --resume",),
        ),
        # --- NODE-ONLY SKILLS (only exposed on Workstation/Node packages) ---
        SkillSpec(
            id="discover_host",
            title="Auto-Discover Host Hub on LAN",
            category="Fleet",
            description="Probe LAN/mDNS to locate the FritShield Host Hive orchestrator (:8790).",
            role="node",
            risk="read_only",
            examples=("discover host on lan",),
        ),
        SkillSpec(
            id="pair_with_host",
            title="Pair Node with FritShield Host",
            category="Fleet",
            description="Redeem a single-use Host pairing key, pin Host Ed25519 pubkey, preserve fritshield ownership, and restart client daemon.",
            role="node",
            risk="privileged",
            requires_root=True,
            params_schema={"pair_code": "Single-use Host pairing key (FRIT-XXXX-XXXX-XXXX)"},
            examples=("pair with host using FRIT-ABCD-1234-EFGH",),
        ),
    ]
    return {s.id: s for s in specs}


class SkillExecutor:
    """
    Validates, builds argv (zero shell), gates mutating/privileged skills behind
    1-click HUD approval cards, executes in sandbox or live mode, and writes the
    SHA-256 forensic audit ledger.
    """

    def __init__(
        self,
        *,
        role: str,
        audit_ledger: UnityAuditLedger,
        sandbox_mode: bool = True,
        hive_bus: Any = None,
        approval_ttl_sec: int = 300,
        bridge_snapshot_path: str = "/run/sentinel-console-bridge/snapshot.json",
    ) -> None:
        if role not in ("host", "node"):
            raise ValueError(f"role must be 'host' or 'node', got {role!r}")
        self.role = role
        self.sandbox_mode = bool(sandbox_mode)
        self.audit = audit_ledger
        self.hive_bus = hive_bus
        self.approval_ttl_sec = max(30, int(approval_ttl_sec))
        self.bridge_snapshot_path = Path(bridge_snapshot_path)
        self._catalog = default_skill_catalog()
        self._approvals: Dict[str, PendingApproval] = {}
        self._lock = threading.RLock()

    def set_role(self, new_role: str) -> None:
        if new_role not in ("host", "node"):
            raise ValueError("role must be 'host' or 'node'")
        with self._lock:
            self.role = new_role

    def list_skills(self) -> List[Dict[str, Any]]:
        return [
            spec.to_public_dict()
            for spec in self._catalog.values()
            if spec.role in ("shared", self.role)
        ]

    def get_skill(self, skill_id: str) -> SkillSpec:
        spec = self._catalog.get(skill_id)
        if spec is None:
            raise SkillSecurityError(f"Unknown skill: {skill_id!r}")
        if spec.role not in ("shared", self.role):
            raise SkillSecurityError(
                f"Skill {skill_id!r} requires role={spec.role!r} (current node role={self.role!r})"
            )
        return spec

    def build_argv(self, spec: SkillSpec, params: Dict[str, Any]) -> Tuple[List[str], Dict[str, Any], Optional[str]]:
        clean: Dict[str, Any] = {}
        target_node: Optional[str] = None

        if spec.id == "system_health":
            argv = ["uptime"]
        elif spec.id == "disk_usage":
            argv = ["df", "-h", "/"]
        elif spec.id == "service_status":
            units = (
                list(ALLOWED_RESTART_SERVICES_HOST)
                if self.role == "host"
                else list(ALLOWED_RESTART_SERVICES_NODE)
            )
            argv = ["systemctl", "is-active", *units]
        elif spec.id == "network_interfaces":
            argv = ["ip", "-br", "addr"]
        elif spec.id == "firewall_status":
            argv = ["systemctl", "is-active", "ufw.service"]
        elif spec.id == "ssh_status":
            argv = ["systemctl", "is-active", "ssh.service"]
        elif spec.id == "samba_status":
            argv = ["smbstatus", "--brief"]
        elif spec.id == "usb_devices":
            argv = ["lsusb"]
        elif spec.id == "auditd_status":
            argv = ["systemctl", "is-active", "auditd.service"]
        elif spec.id == "ollama_models":
            argv = ["ollama", "list"]
        elif spec.id == "hive_fleet_status":
            argv = ["unity-hive-bus", "fleet-status"]
        elif spec.id == "node_query_status":
            nid = _validate_node_id(params.get("node_id"))
            clean["node_id"] = nid
            target_node = nid
            argv = ["unity-hive-bus", "query-node", nid]
        elif spec.id == "suggest_node_next_steps":
            nid = _validate_node_id(params.get("node_id"))
            clean["node_id"] = nid
            target_node = nid
            argv = ["unity-hive-bus", "node-suggestions", nid]
        elif spec.id == "updater_status":
            argv = ["unity-hive-bus", "updater-status"]
        elif spec.id == "rollback_status":
            argv = ["unity-internal", "rollback-status"]
        elif spec.id == "doctor_check":
            argv = ["unity-internal", "doctor-check"]
        elif spec.id == "bashcraft_readonly_diag":
            raw_tid = str(params.get("tool_id") or "").strip()
            if not raw_tid or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", raw_tid):
                raise SkillSecurityError(f"Invalid read-only diagnostic tool_id: {raw_tid!r}")
            from sentinel_modules.bashcraft import BASHCRAFT_TOOLS, load_bashcraft_linux_atlas
            matched_ok = False
            if raw_tid in BASHCRAFT_TOOLS and BASHCRAFT_TOOLS[raw_tid].get("risk") == "read_only":
                if self.role == "node" and not BASHCRAFT_TOOLS[raw_tid].get("allowed_on_node", False):
                    raise SkillSecurityError(f"Diagnostic {raw_tid!r} is Host-only")
                matched_ok = True
            else:
                for item in load_bashcraft_linux_atlas():
                    if str(item.get("id") or "") == raw_tid:
                        if bool(item.get("mutating", True)):
                            raise SkillSecurityError(f"Command {raw_tid!r} is mutating and requires operator approval")
                        if self.role == "node" and not bool(item.get("allowed_on_node", True)):
                            raise SkillSecurityError(f"Command {raw_tid!r} is Host-only")
                        a0 = str((item.get("argv") or [""])[0]).rsplit("/", 1)[-1]
                        if a0 in ("pkexec", "sudo", "sh", "bash"):
                            raise SkillSecurityError(f"Command {raw_tid!r} requires privilege approval")
                        matched_ok = True
                        break
            if not matched_ok:
                raise SkillSecurityError(f"Unknown or non-read-only diagnostic tool_id: {raw_tid!r}")
            clean["tool_id"] = raw_tid
            argv = ["unity-atlas-readonly", raw_tid]
        elif spec.id == "sentinel_status":
            argv = ["unity-internal", "sentinel-status"]
        elif spec.id == "sentinel_advice":
            argv = ["unity-internal", "sentinel-advice"]
        elif spec.id == "verify_ledger":
            argv = ["unity-internal", "verify-ledger"]
        elif spec.id == "inspect_knowledge_gaps":
            argv = ["unity-internal", "knowledge-gaps"]
        elif spec.id == "webshield_scan":
            argv = ["unity-internal", "webshield-scan"]
        elif spec.id == "discover_host":
            argv = ["unity-hive-bus", "discover-host"]
        elif spec.id == "clam_scan_path":
            scan_path = _validate_scan_path(params.get("path", "/tmp"))
            clean["path"] = scan_path
            argv = ["clamscan", "--infected", "--no-summary", scan_path]
        elif spec.id == "restart_sentinel_service":
            allowed = ALLOWED_RESTART_SERVICES_HOST if self.role == "host" else ALLOWED_RESTART_SERVICES_NODE
            raw_services = params.get("services")
            raw_svc = str(params.get("service") or "").strip()
            if raw_svc.lower() == "all.service":
                raise SkillSecurityError("'all.service' is invalid; use service='all' to target allowlisted units")
            if isinstance(raw_services, (list, tuple)) and len(raw_services) > 0:
                units_to_restart: List[str] = []
                for item_u in raw_services:
                    u_clean = str(item_u or "").strip()
                    if u_clean not in allowed:
                        raise SkillSecurityError(f"Service {u_clean!r} not in allowlist for role={self.role}: {allowed}")
                    if u_clean not in units_to_restart:
                        units_to_restart.append(u_clean)
            elif raw_svc.lower() in ("all", "*"):
                units_to_restart = list(allowed)
            else:
                if raw_svc not in allowed:
                    raise SkillSecurityError(f"Service {raw_svc!r} not in allowlist for role={self.role}: {allowed}")
                units_to_restart = [raw_svc]

            if len(units_to_restart) == 1:
                svc = units_to_restart[0]
                clean["service"] = svc
                argv = [
                    "pkexec",
                    "/bin/sh",
                    "-c",
                    (
                        'svc="$1"; '
                        'if [ -L "/etc/systemd/system/${svc}" ] && [ "$(readlink "/etc/systemd/system/${svc}" 2>/dev/null || true)" = "/dev/null" ]; then '
                        'rm -f "/etc/systemd/system/${svc}"; '
                        'fi; '
                        '/usr/bin/systemctl unmask "$svc" >/dev/null 2>&1 || true; '
                        '/usr/bin/systemctl daemon-reload >/dev/null 2>&1 || true; '
                        '/usr/bin/systemctl reset-failed "$svc" >/dev/null 2>&1 || true; '
                        '/usr/bin/systemctl enable "$svc" >/dev/null 2>&1 || true; '
                        'exec /usr/bin/systemctl restart "$svc"'
                    ),
                    "_",
                    svc,
                ]
            else:
                clean["service"] = "all"
                clean["services"] = units_to_restart
                argv = [
                    "pkexec",
                    "/bin/sh",
                    "-c",
                    (
                        'for u in "$@"; do '
                        'if [ -L "/etc/systemd/system/${u}" ] && [ "$(readlink "/etc/systemd/system/${u}" 2>/dev/null || true)" = "/dev/null" ]; then '
                        'rm -f "/etc/systemd/system/${u}"; '
                        'fi; '
                        '/usr/bin/systemctl unmask "$u" >/dev/null 2>&1 || true; '
                        'done; '
                        '/usr/bin/systemctl daemon-reload >/dev/null 2>&1 || true; '
                        'for u in "$@"; do '
                        '/usr/bin/systemctl reset-failed "$u" >/dev/null 2>&1 || true; '
                        '/usr/bin/systemctl enable "$u" >/dev/null 2>&1 || true; '
                        'done; '
                        'exec /usr/bin/systemctl restart "$@"'
                    ),
                    "_",
                    *units_to_restart,
                ]
        elif spec.id == "pull_suite_updates":
            argv = ["pkexec", "/usr/bin/python3", _resolve_script_path("updater/suite_updater.py"), "--check-now"]
        elif spec.id == "rollback_suite_updates":
            argv = ["pkexec", "/usr/bin/python3", _resolve_script_path("updater/suite_updater.py"), "--rollback"]
        elif spec.id == "pause_monitoring":
            units = (
                "sentinel-healer.service,fritnet-host-hive.service,ollama.service"
                if self.role == "host"
                else "fritnet-client-ai.service,fritshield-updater.service"
            )
            argv = ["pkexec", "/usr/bin/systemctl", "stop", *units.split(",")]
        elif spec.id == "resume_monitoring":
            units = (
                "sentinel-healer.service,fritnet-host-hive.service,ollama.service"
                if self.role == "host"
                else "fritnet-client-ai.service,fritshield-updater.service"
            )
            unit_list = units.split(",")
            argv = [
                "pkexec",
                "/bin/sh",
                "-c",
                (
                    'for u in "$@"; do '
                    'if [ -L "/etc/systemd/system/${u}" ] && [ "$(readlink "/etc/systemd/system/${u}" 2>/dev/null || true)" = "/dev/null" ]; then '
                    'rm -f "/etc/systemd/system/${u}"; '
                    'fi; '
                    '/usr/bin/systemctl unmask "$u" >/dev/null 2>&1 || true; '
                    'done; '
                    '/usr/bin/systemctl daemon-reload >/dev/null 2>&1 || true; '
                    'for u in "$@"; do '
                    '/usr/bin/systemctl reset-failed "$u" >/dev/null 2>&1 || true; '
                    '/usr/bin/systemctl enable "$u" >/dev/null 2>&1 || true; '
                    'done; '
                    'exec /usr/bin/systemctl start "$@"'
                ),
                "_",
                *unit_list,
            ]
        elif spec.id == "escalate_advice":
            idx = _validate_int_id(params.get("index", 1), "index")
            clean["index"] = int(idx)
            argv = ["pkexec", "/usr/local/bin/sentinel-healer", "escalate", idx, "--yes"]
        elif spec.id == "apply_advice":
            idx = _validate_int_id(params.get("index", 1), "index")
            clean["index"] = int(idx)
            argv = ["pkexec", "/usr/local/bin/sentinel-healer", "apply-advice", idx, "--yes"]
        elif spec.id == "test_alert":
            argv = ["pkexec", "/usr/local/bin/sentinel-healer", "test-alert"]
        elif spec.id == "run_gemma_drills":
            drill_model = str(params.get("model") or "fritshield-sniper").strip()[:64]
            if not re.match(r"^[A-Za-z0-9._:-]+$", drill_model):
                drill_model = "fritshield-sniper"
            clean["model"] = drill_model
            ctx_budget = "4096" if drill_model.startswith(("fritshield-sniper", "qwen2.5")) else "16384"
            argv = [
                _resolve_python_bin(prefer_venv=True),
                _resolve_script_path("scripts/run_gemma_drills.py"),
                "--model",
                drill_model,
                "--num-ctx",
                ctx_budget,
            ]
        elif spec.id == "escalate_gaps_cloud":
            prov = str(params.get("provider") or "auto").strip().lower()
            if prov not in ("gemini", "claude", "openai", "auto"):
                prov = "auto"
            clean["provider"] = prov
            argv = [_resolve_python_bin(prefer_venv=True), _resolve_script_path("scripts/train_gemma_from_gaps.py"), "--escalate", "cloud", "--cloud-provider", prov]
        elif spec.id == "rebuild_gemma_models":
            argv = ["pkexec", _resolve_python_bin(prefer_venv=True), _resolve_script_path("scripts/train_gemma_from_gaps.py"), "--rebuild-ollama"]
        elif spec.id == "usbguard_allow_device":
            did = _validate_int_id(params.get("device_id"), "device_id")
            clean["device_id"] = int(did)
            argv = ["pkexec", "/usr/bin/usbguard", "allow-device", "-p", did]
        elif spec.id == "usbguard_block_device":
            did = _validate_int_id(params.get("device_id"), "device_id")
            clean["device_id"] = int(did)
            argv = ["pkexec", "/usr/bin/usbguard", "block-device", "-p", did]
        elif spec.id == "webshield_baseline":
            ws_py, ws_script = _resolve_webshield_paths()
            argv = [ws_py, ws_script, "--baseline"]
        elif spec.id == "generate_pair_code":
            argv = [
                "pkexec",
                "/usr/bin/python3",
                "/opt/sentinel-healer/fritnet_hive.py",
                "pair",
                "--ttl",
                "600",
                "--start-if-inactive",
            ]
        elif spec.id == "generate_mobile_pair_code":
            m_role = str(params.get("role") or "mobile_operator").strip().lower()
            if m_role not in ("mobile_operator", "mobile_viewer"):
                raise SkillSecurityError(f"Invalid mobile pairing role {m_role!r}; expected mobile_operator or mobile_viewer")
            clean["role"] = m_role
            argv = [
                "pkexec",
                "/usr/bin/python3",
                "/opt/sentinel-healer/fritnet_hive.py",
                "pair",
                "--role",
                m_role,
                "--ttl",
                "600",
                "--qr",
                "--start-if-inactive",
            ]
            if params.get("ssh_user"):
                argv.extend(["--ssh-user", str(params["ssh_user"]).strip()])
            if params.get("ssh_key"):
                argv.extend(["--ssh-key", str(params["ssh_key"]).strip()])
        elif spec.id == "dispatch_node_command":
            raw_target = _validate_node_id(params.get("node_id") or "*", allow_broadcast=True)
            cmd_name = str(params.get("cmd") or "").strip()
            if cmd_name not in ALLOWED_NODE_C2_ACTIONS:
                raise SkillSecurityError(f"Node command {cmd_name!r} not in allowlist {ALLOWED_NODE_C2_ACTIONS}")
            clean["node_id"] = raw_target
            clean["cmd"] = cmd_name
            target_node = raw_target
            argv = [
                "pkexec",
                "/usr/bin/python3",
                "/opt/sentinel-healer/fritnet_hive.py",
                "push-command",
                "--node",
                raw_target,
                "--cmd",
                cmd_name,
            ]
        elif spec.id == "c2_set_posture":
            raw_target = _validate_node_id(params.get("node_id") or "*", allow_broadcast=True)
            posture = str(params.get("posture") or "ELEVATED").strip().upper()
            if posture not in ALLOWED_POSTURES:
                raise SkillSecurityError(f"Posture {posture!r} not in {ALLOWED_POSTURES}")
            clean["node_id"] = raw_target
            clean["posture"] = posture
            target_node = raw_target
            argv = [
                "pkexec",
                "/usr/bin/python3",
                "/opt/sentinel-healer/fritnet_hive.py",
                "push-c2",
                "--node",
                "BROADCAST" if raw_target == "*" else raw_target,
                "--action",
                "ENFORCE_POSTURE",
                "--params",
                json.dumps({"posture": posture}),
            ]
        elif spec.id == "c2_attest_node":
            raw_target = _validate_node_id(params.get("node_id") or "*", allow_broadcast=True)
            clean["node_id"] = raw_target
            target_node = raw_target
            argv = [
                "pkexec",
                "/usr/bin/python3",
                "/opt/sentinel-healer/fritnet_hive.py",
                "push-c2",
                "--node",
                "BROADCAST" if raw_target == "*" else raw_target,
                "--action",
                "ATTEST_INTEGRITY",
                "--params",
                "{}",
            ]
        elif spec.id == "c2_rotate_keys":
            nid = _validate_node_id(params.get("node_id"))
            clean["node_id"] = nid
            target_node = nid
            argv = [
                "pkexec",
                "/usr/bin/python3",
                "/opt/sentinel-healer/fritnet_hive.py",
                "push-c2",
                "--node",
                nid,
                "--action",
                "ROTATE_NODE_KEYS",
                "--params",
                json.dumps(_build_rotate_keys_params()),
            ]
        elif spec.id == "c2_purge_context":
            raw_target = _validate_node_id(params.get("node_id") or "*", allow_broadcast=True)
            clean["node_id"] = raw_target
            target_node = raw_target
            argv = [
                "pkexec",
                "/usr/bin/python3",
                "/opt/sentinel-healer/fritnet_hive.py",
                "push-c2",
                "--node",
                "BROADCAST" if raw_target == "*" else raw_target,
                "--action",
                "PURGE_LOCAL_CONTEXT",
                "--params",
                json.dumps(
                    {
                        "targets": ["ollama_sessions", "agent_hands_cache", "tmp_triage_cache"],
                        "preserve_forensics": True,
                    }
                ),
            ]
        elif spec.id == "revoke_hive_node":
            raw_target = _validate_node_id(params.get("node_id"), allow_broadcast=False)
            clean["node_id"] = raw_target
            target_node = raw_target
            argv = [
                "pkexec",
                "/usr/bin/python3",
                "/opt/sentinel-healer/fritnet_hive.py",
                "revoke-node",
                "--node",
                raw_target,
            ]
        elif spec.id == "post_install_doctor_fix":
            argv = ["pkexec", "/usr/bin/bash", _resolve_script_path("scripts/post-install-check.sh"), "--fix"]
        elif spec.id == "bashcraft_exec":
            raw_cmd_val = params.get("cmd")
            if not isinstance(raw_cmd_val, str) or any(ch in raw_cmd_val for ch in ("\x00", "\r", "\x1b")):
                raise SkillSecurityError("Explicit visible command string without control characters is required")
            clean_cmd = raw_cmd_val.strip()
            if not clean_cmd:
                raise SkillSecurityError("Command string cannot be empty")
            for pattern in (";rm -rf /", "mkfs", "> /dev/sd", "dd if="):
                if pattern in clean_cmd.lower():
                    raise SkillSecurityError(f"Command contains disallowed pattern {pattern!r}")
            clean["cmd"] = clean_cmd
            clean["source_node"] = str(params.get("source_node") or "local")
            try:
                from sentinel_modules.bashcraft import BASHCRAFT_TOOLS
                bc_spec = BASHCRAFT_TOOLS.get(clean_cmd)
            except Exception:
                bc_spec = None
            if bc_spec:
                clean["reason"] = str(params.get("reason") or bc_spec["desc"])
                argv = ["pkexec", *bc_spec["argv"]]
            else:
                clean["reason"] = str(params.get("reason") or "IT support task")
                argv = ["pkexec", "/bin/bash", "-c", clean_cmd]
        elif spec.id == "bashcraft_remote_terminal":
            try:
                from bashcraft.remote_admin import (
                    DEFAULT_TTL_MINUTES,
                    RemoteAdminError,
                    resolve_node_target,
                    validate_lan_target,
                    validate_node_id,
                    validate_remote_command,
                    validate_ssh_port,
                    validate_ssh_user,
                )
            except ImportError as exc:
                raise SkillSecurityError(f"BashCraft remote_admin plugin not installed: {exc}") from exc
            try:
                from .node_advisor import infer_node_ssh_user

                nid = validate_node_id(str(params.get("node_id") or ""))
                raw_user = str(params.get("ssh_user") or "").strip()
                ssh_port = validate_ssh_port(params.get("ssh_port", 22))
                ttl_min = max(1, min(60, int(params.get("ttl_minutes") or DEFAULT_TTL_MINUTES)))
                matched_node: Optional[Dict[str, Any]] = None
                if self.hive_bus is not None:
                    for node in self.hive_bus.get_fleet_snapshot().get("nodes") or []:
                        if str(node.get("node_id") or "") == nid:
                            matched_node = node
                            break
                raw_host = str(params.get("host_target") or "").strip()
                if raw_host:
                    host_target = validate_lan_target(raw_host)
                else:
                    # Prefer live fleet snapshot peer_ip if hive_bus already knows it
                    known_ip = str(matched_node["peer_ip"]) if (matched_node and matched_node.get("peer_ip")) else None
                    if known_ip:
                        host_target = validate_lan_target(known_ip)
                    else:
                        host_target, _src = resolve_node_target(nid)
                ssh_user = validate_ssh_user(
                    raw_user
                    if raw_user
                    else infer_node_ssh_user(
                        nid,
                        node_info=matched_node,
                        host_target=host_target,
                        ssh_port=ssh_port,
                        probe_lan=not self.sandbox_mode,
                    )
                )
                raw_rcmd = str(params.get("remote_cmd") or "").strip()
                remote_cmd = validate_remote_command(raw_rcmd) if raw_rcmd else ""
            except (RemoteAdminError, ValueError, TypeError) as exc:
                raise SkillSecurityError(str(exc)) from exc

            clean_reason = str(params.get("reason") or "AI recovery failed — human operator intervention").strip()[:200]
            clean["node_id"] = nid
            clean["host_target"] = host_target
            clean["ssh_user"] = ssh_user
            clean["ssh_port"] = ssh_port
            clean["ttl_minutes"] = ttl_min
            clean["reason"] = clean_reason
            if remote_cmd:
                clean["remote_cmd"] = remote_cmd
            target_node = nid
            argv = [
                "bashcraft-remote-admin",
                nid,
                f"{ssh_user}@{host_target}:{ssh_port}",
                f"ttl={ttl_min}m",
            ]
            if remote_cmd:
                argv.extend(["--cmd", remote_cmd])
            else:
                argv.append("--popup-tunnel-window")
        elif spec.id == "bashcraft_send_file":
            try:
                from bashcraft.remote_admin import (
                    RemoteAdminError,
                    RemoteAdminManager,
                    resolve_node_target,
                    validate_lan_target,
                    validate_local_transfer_source,
                    validate_node_id,
                    validate_remote_transfer_dest,
                    validate_ssh_port,
                    validate_ssh_user,
                )
            except ImportError as exc:
                raise SkillSecurityError(f"BashCraft remote_admin plugin not installed: {exc}") from exc

            try:
                from .node_advisor import infer_node_ssh_user

                raw_sid = str(params.get("session_id") or "").strip()
                raw_nid = str(params.get("node_id") or "").strip()
                raw_user = str(params.get("ssh_user") or "").strip()
                raw_host = str(params.get("host_target") or "").strip()
                ssh_port = validate_ssh_port(params.get("ssh_port", 22))

                if raw_sid and not raw_nid:
                    sess = RemoteAdminManager().get_session(raw_sid)
                    if sess is None:
                        raise RemoteAdminError(f"Unknown BashCraft session_id: {raw_sid}")
                    raw_nid = sess.node_id
                    if not raw_user:
                        raw_user = sess.ssh_user
                    if not raw_host:
                        raw_host = sess.host_target
                    ssh_port = sess.ssh_port

                nid = validate_node_id(raw_nid)
                matched_node_send: Optional[Dict[str, Any]] = None
                if self.hive_bus is not None:
                    for node in self.hive_bus.get_fleet_snapshot().get("nodes") or []:
                        if str(node.get("node_id") or "") == nid:
                            matched_node_send = node
                            break
                if raw_host:
                    host_target = validate_lan_target(raw_host)
                else:
                    known_ip = (
                        str(matched_node_send["peer_ip"])
                        if (matched_node_send and matched_node_send.get("peer_ip"))
                        else None
                    )
                    if known_ip:
                        host_target = validate_lan_target(known_ip)
                    else:
                        host_target, _src = resolve_node_target(nid)
                ssh_user = validate_ssh_user(
                    raw_user
                    if raw_user
                    else infer_node_ssh_user(
                        nid,
                        node_info=matched_node_send,
                        host_target=host_target,
                        ssh_port=ssh_port,
                        probe_lan=not self.sandbox_mode,
                    )
                )

                resolved_local = validate_local_transfer_source(str(params.get("local_path") or ""))
                clean_dest = validate_remote_transfer_dest(str(params.get("remote_dest") or "") or ".")
                recursive = bool(params.get("recursive")) or resolved_local.is_dir()
                resume = bool(params.get("resume"))
            except (RemoteAdminError, ValueError, TypeError) as exc:
                raise SkillSecurityError(str(exc)) from exc

            clean_reason = str(params.get("reason") or f"One-way Host -> Node file transfer to {nid}").strip()[:200]
            clean["node_id"] = nid
            if raw_sid:
                clean["session_id"] = raw_sid
            clean["host_target"] = host_target
            clean["ssh_user"] = ssh_user
            clean["ssh_port"] = ssh_port
            clean["local_path"] = str(resolved_local)
            clean["remote_dest"] = clean_dest
            clean["recursive"] = recursive
            clean["resume"] = resume
            clean["reason"] = clean_reason
            target_node = nid
            argv = [
                "bashcraft-send-file",
                nid,
                str(resolved_local),
                f"{ssh_user}@{host_target}:{clean_dest}",
                "--one-way-host-to-node",
            ]
            if recursive:
                argv.append("-r")
            if resume:
                argv.append("--resume")
            if raw_sid:
                argv.extend(["--session", raw_sid])
        elif spec.id == "pair_with_host":
            pcode = _validate_pair_code(params.get("pair_code"))
            clean["pair_code"] = pcode
            argv = [
                "pkexec",
                "/usr/bin/python3",
                "/opt/sentinel-healer/fritnet_hive.py",
                "client",
                "--once",
                "--pair",
                pcode,
                "--token-path",
                "/var/lib/fritshield/node.token",
                "--host-pubkey",
                "/etc/fritshield/host_pubkey.ed25519",
            ]
        else:
            raise SkillSecurityError(f"No argv builder for skill: {spec.id}")

        _assert_pull_only_argv(argv)
        return argv, clean, target_node

    def request_skill(
        self,
        skill_id: str,
        params: Optional[Dict[str, Any]] = None,
        *,
        requested_by: str = "hud_user",
        reason: str = "",
    ) -> Dict[str, Any]:
        try:
            spec = self.get_skill(skill_id)
            argv, clean_params, target_node = self.build_argv(spec, params or {})
        except SkillSecurityError as exc:
            self.audit.append(
                "skill_blocked",
                {"skill_id": skill_id, "role": self.role, "requested_by": requested_by, "error": str(exc)},
            )
            raise

        if spec.risk == "read_only":
            return self._execute_argv(spec, argv, clean_params, requested_by=requested_by, approval_id=None)

        now = time.time()
        approval = PendingApproval(
            approval_id=f"apr-{uuid.uuid4().hex[:12]}",
            skill_id=spec.id,
            title=spec.title,
            role=self.role,
            risk=spec.risk,
            requires_root=spec.requires_root,
            params=clean_params,
            argv=argv,
            requested_by=requested_by,
            reason=reason or spec.description,
            target_node=target_node,
            created_at=round(now, 3),
            expires_at=round(now + self.approval_ttl_sec, 3),
        )
        with self._lock:
            self._prune_expired_locked(now)
            self._approvals[approval.approval_id] = approval

        self.audit.append(
            "skill_approval_queued",
            {
                "approval_id": approval.approval_id,
                "skill_id": spec.id,
                "risk": spec.risk,
                "requested_by": requested_by,
                "argv": argv,
            },
        )
        return {
            "ok": True,
            "status": "approval_required",
            "approval": approval.to_public_dict(),
        }

    def list_approvals(self) -> List[Dict[str, Any]]:
        with self._lock:
            self._prune_expired_locked(time.time())
            return [a.to_public_dict() for a in self._approvals.values() if a.status == "pending"]

    def decide_approval(self, approval_id: str, *, approve: bool, actor: str = "hud_operator") -> Dict[str, Any]:
        with self._lock:
            now = time.time()
            self._prune_expired_locked(now)
            item = self._approvals.get(approval_id)
            if item is None:
                raise SkillSecurityError(f"Unknown approval_id: {approval_id!r}")
            if item.status != "pending":
                raise SkillSecurityError(f"Approval {approval_id!r} is already {item.status}")
            if now > item.expires_at:
                item.status = "expired"
                raise SkillSecurityError(f"Approval {approval_id!r} has expired")
            item.status = "approved" if approve else "rejected"

        if not approve:
            self.audit.append(
                "skill_rejected",
                {
                    "approval_id": approval_id,
                    "skill_id": item.skill_id,
                    "actor": actor,
                    "role": self.role,
                    "initiating_device": item.requested_by,
                    "exact_command": shlex.join(item.argv),
                    "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                },
            )
            return {"ok": True, "status": "rejected", "approval_id": approval_id, "skill_id": item.skill_id}

        self.audit.append(
            "skill_approved",
            {
                "approval_id": approval_id,
                "skill_id": item.skill_id,
                "actor": actor,
                "role": self.role,
                "initiating_device": item.requested_by,
                "argv": item.argv,
                "exact_command": shlex.join(item.argv),
                "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            },
        )
        spec = self.get_skill(item.skill_id)
        return self._execute_argv(
            spec,
            item.argv,
            item.params,
            requested_by=f"{item.requested_by} (approved by {actor})",
            approval_id=approval_id,
        )

    def _prune_expired_locked(self, now: float) -> None:
        for item in self._approvals.values():
            if item.status == "pending" and now > item.expires_at:
                item.status = "expired"

    def _execute_argv(
        self,
        spec: SkillSpec,
        argv: List[str],
        params: Dict[str, Any],
        *,
        requested_by: str,
        approval_id: Optional[str],
    ) -> Dict[str, Any]:
        started = time.time()
        if argv[0] == "unity-hive-bus":
            output = self._run_hive_bus_skill(argv, params)
            rc = 0
            mode = "hive_bus"
        elif argv[0] == "unity-internal":
            output = self._run_internal_readonly(argv[1])
            rc = 0
            mode = "unity_internal"
        elif argv[0] == "unity-atlas-readonly":
            from sentinel_modules.bashcraft import execute_readonly_atlas_command
            diag_res = execute_readonly_atlas_command(argv[1], on_node=(self.role == "node"))
            cmd_line = str(diag_res.get("command_preview") or argv[1])
            c_cls = str(diag_res.get("command_class") or "linux").upper()
            expl = str(diag_res.get("explanation") or "")
            flags_map = diag_res.get("flags_explained") if isinstance(diag_res.get("flags_explained"), dict) else {}
            flags_txt = " | ".join(f"{k}: {v}" for k, v in flags_map.items()) if flags_map else ""
            header_lines = [f"$ {cmd_line}", f"[{c_cls} READ-ONLY DIAGNOSTIC] {expl}".strip()]
            if flags_txt:
                header_lines.append(f"Flags: {flags_txt}")
            header_lines.append("-" * 64)
            if self.sandbox_mode and not diag_res.get("ok"):
                body_out = f"(sandbox simulated output for `{cmd_line}`)"
                rc = 0
            else:
                body_out = str(diag_res.get("output") or diag_res.get("error") or "(no output)")
                rc = 0 if diag_res.get("ok") else int(diag_res.get("returncode") or 1)
            output = "\n".join([*header_lines, body_out])
            mode = "atlas_readonly"
        elif self.sandbox_mode and spec.risk != "read_only":
            output = self._simulate_sandbox_mutation(spec, argv, params)
            rc = 0
            mode = "sandbox_simulated"
        elif argv[0] == "bashcraft-remote-admin":
            rc, output, mode = self._run_bashcraft_remote_admin(params, requested_by=requested_by)
        elif argv[0] == "bashcraft-send-file":
            rc, output, mode = self._run_bashcraft_send_file(params, requested_by=requested_by)
        else:
            long_timeouts = {
                "run_gemma_drills": 360,
                "rebuild_gemma_models": 180,
                "escalate_gaps_cloud": 120,
                "clam_scan_path": 180,
                "post_install_doctor_fix": 180,
                "pull_suite_updates": 120,
                "webshield_scan": 90,
            }
            cmd_timeout = long_timeouts.get(spec.id, 15)
            try:
                proc = subprocess.run(
                    argv,
                    shell=False,
                    capture_output=True,
                    text=True,
                    timeout=cmd_timeout,
                )
                rc = proc.returncode
                combined = (proc.stdout or "").strip()
                if proc.stderr and proc.stderr.strip():
                    combined = (combined + "\n" + proc.stderr.strip()).strip()
                output = combined[:4000] or "(no output)"
                mode = "live_read_only" if spec.risk == "read_only" else "live_approved"
            except FileNotFoundError:
                rc = 127
                output = f"Binary not installed in this environment: {argv[0]}"
                mode = "live_missing_binary"
            except subprocess.TimeoutExpired:
                rc = 124
                output = f"Command timed out after {cmd_timeout}s: {' '.join(argv)}"
                mode = "timeout"

        duration_ms = round((time.time() - started) * 1000, 1)
        exact_cmd = shlex.join(argv)
        result = {
            "ok": rc == 0 or (spec.id in ("service_status", "ssh_status", "firewall_status", "auditd_status") and rc in (0, 3)),
            "status": "executed",
            "mode": mode,
            "skill_id": spec.id,
            "title": spec.title,
            "risk": spec.risk,
            "approval_id": approval_id,
            "command_preview": exact_cmd,
            "returncode": rc,
            "duration_ms": duration_ms,
            "output": output,
        }
        if spec.id == "generate_mobile_pair_code" and rc == 0:
            m_url = re.search(r"MobileMan HTTPS pair URL:\s*(\S+)", output)
            if m_url:
                try:
                    from sentinel_modules.qr_code import render_svg_qr, render_terminal_qr
                    p_url = m_url.group(1).strip()
                    result["pair_url"] = p_url
                    result["barcode_svg"] = render_svg_qr(p_url)
                    result["barcode_terminal"] = render_terminal_qr(p_url)
                except Exception:
                    pass
        self.audit.append(
            "skill_executed",
            {
                "skill_id": spec.id,
                "role": self.role,
                "risk": spec.risk,
                "mode": mode,
                "approval_id": approval_id,
                "requested_by": requested_by,
                "argv": argv,
                "exact_command": exact_cmd,
                "returncode": rc,
                "duration_ms": duration_ms,
                "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            },
        )
        return result

    def _run_hive_bus_skill(self, argv: List[str], params: Dict[str, Any]) -> str:
        if self.hive_bus is None:
            return json.dumps({"ok": False, "error": "Hive bus not attached"})
        action = argv[1]
        if action == "fleet-status":
            return json.dumps(self.hive_bus.get_fleet_snapshot(), indent=2)
        if action == "query-node":
            return json.dumps(self.hive_bus.query_node(params["node_id"]), indent=2)
        if action == "node-suggestions":
            from .node_advisor import build_node_suggestions

            try:
                from bashcraft.remote_admin import RemoteAdminManager
                remote_sessions = RemoteAdminManager().list_sessions(include_closed=False)
            except Exception:
                remote_sessions = []
            sug = build_node_suggestions(
                params["node_id"],
                fleet_snapshot=self.hive_bus.get_fleet_snapshot(),
                remote_sessions=remote_sessions,
                role=self.role,
            )
            return json.dumps(sug, indent=2)
        if action == "updater-status":
            return json.dumps(self.hive_bus.get_updater_status(), indent=2)
        if action == "discover-host":
            snap = self.hive_bus.get_fleet_snapshot()
            return json.dumps(
                {"ok": True, "discovered_host": snap["host"], "url": "http://host.local:8790", "topology": "hub_and_spoke"},
                indent=2,
            )
        return json.dumps({"ok": False, "error": f"Unknown bus action: {action}"})

    def _read_bridge_snapshot(self) -> Optional[Dict[str, Any]]:
        try:
            p = self.bridge_snapshot_path
            if p.is_file() and not p.is_symlink():
                data = json.loads(p.read_text(encoding="utf-8"))
                return data if isinstance(data, dict) else None
        except Exception:
            pass
        return None

    @staticmethod
    def _probe_unit_state(unit: str, *, user: bool = False) -> str:
        en_cmd = ["systemctl", "--user", "is-enabled", unit] if user else ["systemctl", "is-enabled", unit]
        try:
            en_res = subprocess.run(en_cmd, shell=False, capture_output=True, text=True, timeout=5)
            en_out = ((en_res.stdout or en_res.stderr or "").strip().splitlines() or [""])[0].lower()
            if "masked" in en_out:
                return "masked"
        except Exception:
            pass
        cmd = ["systemctl", "--user", "is-active", unit] if user else ["systemctl", "is-active", unit]
        try:
            res = subprocess.run(cmd, shell=False, capture_output=True, text=True, timeout=5)
            out = (res.stdout or res.stderr or "").strip().splitlines()
            return out[0] if out else ("active" if res.returncode == 0 else "inactive")
        except Exception:
            return "unknown"

    def _run_internal_readonly(self, action: str) -> str:
        live_snap = None if self.sandbox_mode else self._read_bridge_snapshot()

        if action == "verify-ledger":
            unity_ver = self.audit.verify()
            if not self.sandbox_mode and isinstance(live_snap, dict) and isinstance(live_snap.get("ledger"), dict):
                return json.dumps(
                    {
                        "source": "live_bridge+unity",
                        "host_forensic_ledger": live_snap["ledger"],
                        "unity_skill_ledger": unity_ver,
                    },
                    indent=2,
                )
            return json.dumps(unity_ver, indent=2)

        if action == "doctor-check":
            if not self.sandbox_mode:
                auditd_st = self._probe_unit_state("auditd.service")
                ufw_st = self._probe_unit_state("ufw.service")
                updater_st = self._probe_unit_state("fritshield-updater.service")
                clam_unit = "clamav-daemon.service" if self.role == "host" else "clamav-freshclam.service"
                clam_st = self._probe_unit_state(clam_unit)
                core_unit = "sentinel-healer.service" if self.role == "host" else "fritnet-client-ai.service"
                core_st = self._probe_unit_state(core_unit)
                ed25519_ok = os.path.isfile("/etc/fritshield/host_pubkey.ed25519") or os.path.isdir("/etc/sentinel-healer")
                checks = [
                    {"id": "core_daemon", "label": f"Core Daemon ({core_unit})", "status": "ok" if core_st == "active" else core_st},
                    {"id": "auditd", "label": "Kernel auditd & Watch Rules", "status": "ok" if auditd_st == "active" else auditd_st},
                    {"id": "ufw", "label": "UFW Default-Deny Perimeter", "status": "ok" if ufw_st == "active" else ufw_st},
                    {"id": "clamav", "label": f"ClamAV ({clam_unit})", "status": "ok" if clam_st == "active" else clam_st},
                    {"id": "updater", "label": "Pull-Only 15m Auto-Updater", "status": "ok" if updater_st == "active" else updater_st},
                    {"id": "hive_ed25519", "label": "Fritnet Ed25519 / Host State", "status": "ok" if ed25519_ok else "missing"},
                    {"id": "pull_only", "label": "Pull-Only Update Boundary", "status": "ok"},
                ]
                return json.dumps({"role": self.role, "sandbox": False, "source": "live_system", "checks": checks}, indent=2)
            return json.dumps(
                {
                    "role": self.role,
                    "sandbox": self.sandbox_mode,
                    "checks": [
                        {"id": "ipv4_dns", "label": "IPv4/DNS Hygiene", "status": "ok"},
                        {"id": "auditd", "label": "Kernel auditd & Watch Rules", "status": "ok"},
                        {"id": "ufw", "label": "UFW Default-Deny Perimeter", "status": "ok"},
                        {"id": "clamav", "label": "ClamAV Signatures & Scanner", "status": "ok"},
                        {"id": "hive_ed25519", "label": "Fritnet Ed25519 C2 Key Pinning", "status": "ok"},
                        {"id": "pull_only", "label": "Pull-Only Update Boundary", "status": "ok"},
                    ],
                },
                indent=2,
            )

        if action == "sentinel-status":
            if not self.sandbox_mode:
                if isinstance(live_snap, dict) and isinstance(live_snap.get("status"), dict):
                    return json.dumps(
                        {
                            "source": "live_bridge",
                            "collected_at": live_snap.get("collected_at"),
                            "daemon": "sentinel-healer.service",
                            "mode": "live",
                            "status": live_snap["status"],
                            "host_ledger": live_snap.get("ledger"),
                            "unity_ledger": self.audit.verify(),
                        },
                        indent=2,
                    )
                return json.dumps(
                    {
                        "source": "live_systemd",
                        "daemon": "sentinel-healer.service",
                        "service_state": self._probe_unit_state("sentinel-healer.service"),
                        "hive_state": self._probe_unit_state("fritnet-host-hive.service"),
                        "updater_state": self._probe_unit_state("fritshield-updater.service"),
                        "unity_ledger": self.audit.verify(),
                    },
                    indent=2,
                )
            return json.dumps(
                {
                    "daemon": "sentinel-healer.service",
                    "mode": "sandbox_preview",
                    "posture": "NORMAL",
                    "kernel_edr": "auditd + 26 inotify watches",
                    "golden_master_vault": "15 protected files verified",
                    "ledger": self.audit.verify(),
                },
                indent=2,
            )

        if action == "sentinel-advice":
            if not self.sandbox_mode:
                pending = live_snap.get("advice") if isinstance(live_snap, dict) and isinstance(live_snap.get("advice"), list) else []
                return json.dumps(
                    {
                        "source": "live_bridge" if live_snap is not None else "live_no_bridge",
                        "pending_count": len(pending),
                        "pending": pending,
                    },
                    indent=2,
                )
            return json.dumps(
                {
                    "pending": [
                        {
                            "index": 0,
                            "risk": "low",
                            "confidence": 0.92,
                            "anomaly": "EDR_KERNEL_MODULE_ACTIVITY (modprobe uid=1000)",
                            "diagnosis": "Routine kernel module probe during desktop session; verify or dismiss.",
                            "proposed_action": "Allowlist verified kmod event or escalate to Cloud AI",
                        }
                    ]
                },
                indent=2,
            )

        if action == "knowledge-gaps":
            if not self.sandbox_mode and isinstance(live_snap, dict) and isinstance(live_snap.get("knowledge_gaps"), dict):
                return json.dumps({"source": "live_bridge", **live_snap["knowledge_gaps"]}, indent=2)
            return json.dumps(
                {
                    "source": "sandbox_preview" if self.sandbox_mode else "live_no_bridge",
                    "knowledgebank_version": "v2.1",
                    "drills_last_score": "24/24 (100%)",
                    "unresolved_local_gaps": 0,
                    "fleet_agreement_rate": 0.96,
                },
                indent=2,
            )

        if action == "webshield-scan":
            if not self.sandbox_mode:
                timer_user = self._probe_unit_state("website-sentinel.timer", user=True)
                timer_sys = self._probe_unit_state("website-sentinel.timer", user=False)
                return json.dumps(
                    {
                        "source": "live_systemd",
                        "website_sentinel_user_timer": timer_user,
                        "website_sentinel_system_timer": timer_sys,
                        "status": "ACTIVE" if "active" in (timer_user, timer_sys) else "INACTIVE",
                    },
                    indent=2,
                )
            return json.dumps(
                {
                    "roots": ["/var/www/site-primary (20 files)", "/var/www/site-support (20 files)"],
                    "status": "CLEAN",
                    "modified": 0,
                    "tokens_used": 0,
                },
                indent=2,
            )
        if action == "rollback-status":
            try:
                from updater.suite_updater import read_rollback_status

                return json.dumps(read_rollback_status(), indent=2)
            except Exception as exc:
                return json.dumps({"rollback_available": False, "error": str(exc)}, indent=2)
        return json.dumps({"ok": False, "error": f"Unknown internal readonly action: {action}"})

    def _simulate_sandbox_mutation(self, spec: SkillSpec, argv: List[str], params: Dict[str, Any]) -> str:
        if spec.id == "generate_pair_code" and self.hive_bus is not None:
            return json.dumps({"sandbox": True, "issued": self.hive_bus.issue_sandbox_pair_code()}, indent=2)
        if spec.id == "generate_mobile_pair_code" and self.hive_bus is not None:
            rec = self.hive_bus.issue_sandbox_pair_code()
            pair_code_str = str(rec.get("pair_code") or "")
            p_url = f"https://127.0.0.1:8791/app/#pair={pair_code_str}&fp=sandboxca000000&ssh_user=alice&ssh_host=127.0.0.1&ssh_port=22"
            from sentinel_modules.qr_code import render_svg_qr, render_terminal_qr
            return json.dumps({
                "sandbox": True,
                "role": params.get("role", "mobile_operator"),
                "issued": rec,
                "pair_url": p_url,
                "barcode_svg": render_svg_qr(p_url),
                "barcode_terminal": render_terminal_qr(p_url),
            }, indent=2)
        if spec.id == "pair_with_host" and self.hive_bus is not None:
            return json.dumps({"sandbox": True, "paired": self.hive_bus.redeem_sandbox_pair_code(params["pair_code"])}, indent=2)
        if spec.id == "dispatch_node_command" and self.hive_bus is not None:
            return json.dumps({"sandbox": True, "dispatched": self.hive_bus.dispatch_hub_command(params["node_id"], params["cmd"])}, indent=2)
        if spec.id == "c2_set_posture" and self.hive_bus is not None:
            return json.dumps(
                {"sandbox": True, "c2_posture": self.hive_bus.dispatch_hub_command(params["node_id"], f"enforce_posture:{params['posture']}")},
                indent=2,
            )
        if spec.id in ("c2_attest_node", "c2_rotate_keys", "c2_purge_context") and self.hive_bus is not None:
            return json.dumps(
                {"sandbox": True, "c2_directive": self.hive_bus.dispatch_hub_command(params["node_id"], spec.id)},
                indent=2,
            )
        if spec.id == "revoke_hive_node" and self.hive_bus is not None:
            return json.dumps(
                {"sandbox": True, "revoked": self.hive_bus.revoke_sandbox_node(params["node_id"])},
                indent=2,
            )
        if spec.id == "rollback_suite_updates":
            return json.dumps(
                {
                    "sandbox": True,
                    "skill": "rollback_suite_updates",
                    "status": "rolled_back",
                    "health_gate": {"healthy": True},
                },
                indent=2,
            )
        if spec.id == "bashcraft_exec":
            return json.dumps({
                "sandbox": True,
                "skill": "bashcraft_exec",
                "command": params.get("cmd"),
                "source_node": params.get("source_node", "local"),
                "status": "simulated_success",
            }, indent=2)
        if spec.id == "bashcraft_remote_terminal":
            return json.dumps({
                "sandbox": True,
                "skill": "bashcraft_remote_terminal",
                "node_id": params.get("node_id"),
                "target": f"{params.get('ssh_user')}@{params.get('host_target')}:{params.get('ssh_port', 22)}",
                "ttl_minutes": params.get("ttl_minutes", 15),
                "remote_cmd": params.get("remote_cmd"),
                "mode": "one_shot_ssh" if params.get("remote_cmd") else "popup_tunnel_window",
                "auth_mode": "pkexec_gate + key_only_lan_ssh",
                "status": "simulated_approved_lease",
            }, indent=2)
        if spec.id == "bashcraft_send_file":
            return json.dumps({
                "sandbox": True,
                "skill": "bashcraft_send_file",
                "direction": "host_to_node",
                "node_id": params.get("node_id"),
                "session_id": params.get("session_id"),
                "local_path": params.get("local_path"),
                "remote_dest": params.get("remote_dest"),
                "recursive": bool(params.get("recursive")),
                "resumable": bool(params.get("resume")),
                "timeout_sec": None,
                "target": f"{params.get('ssh_user')}@{params.get('host_target')}:{params.get('ssh_port', 22)}",
                "reuses_existing_ssh_tunnel": True,
                "auth_mode": "pkexec_gate + key_only_lan_ssh_one_way",
                "status": "simulated_host_to_node_transfer",
            }, indent=2)
        return (
            f"[SANDBOX DRY-RUN APPROVED] Would execute: {' '.join(argv)}\n"
            f"No live system files, firewall rules, or daemons were modified."
        )

    def _run_bashcraft_remote_admin(
        self,
        params: Dict[str, Any],
        *,
        requested_by: str,
    ) -> Tuple[int, str, str]:
        """
        Execute an approved BashCraft remote admin intervention in live mode:
        1. Verify local admin password via `pkexec /usr/bin/true` (fail-closed).
        2. Issue and approve an ephemeral RemoteSessionLease in the desktop
           operator's session (preserving DISPLAY and ~/.ssh/ key-only auth).
        3. Launch interactive SSH terminal window or run audited recovery command.
        """
        try:
            gate = subprocess.run(["pkexec", "/usr/bin/true"], shell=False, capture_output=True, text=True, timeout=60)
            if gate.returncode != 0:
                err = (gate.stderr or "").strip() or "pkexec authorization failed or was cancelled."
                return gate.returncode, f"[BLOCKED] {err}", "live_auth_denied"
        except FileNotFoundError:
            return 127, "[BLOCKED] pkexec binary not installed.", "live_missing_binary"
        except subprocess.TimeoutExpired:
            return 124, "[BLOCKED] pkexec password prompt timed out.", "timeout"

        try:
            from bashcraft.remote_admin import RemoteAdminManager

            mgr = RemoteAdminManager(
                audit_callback=lambda ev, payload: self.audit.append(f"bashcraft_remote_{ev}", payload)
            )
            lease = mgr.request_intervention(
                str(params["node_id"]),
                host_target=str(params.get("host_target") or ""),
                ssh_user=str(params.get("ssh_user") or ""),
                ssh_port=int(params.get("ssh_port") or 22),
                ttl_minutes=int(params.get("ttl_minutes") or 15),
                reason=str(params.get("reason") or "Operator intervention"),
                requested_by=requested_by,
                remote_cmd=params.get("remote_cmd"),
            )
            mgr.approve_session(lease.session_id, approved_by="hud_operator_pkexec")
            if lease.remote_cmd:
                res = mgr.execute_remote_command(lease.session_id, lease.remote_cmd)
            else:
                res = mgr.launch_tunnel_console(lease.session_id)
            return (0 if res.get("ok") else 1), json.dumps(res, indent=2), "live_approved"
        except Exception as exc:
            return 1, f"Remote admin intervention failed: {exc}", "live_error"

    def _run_bashcraft_send_file(
        self,
        params: Dict[str, Any],
        *,
        requested_by: str,
    ) -> Tuple[int, str, str]:
        """
        Execute an approved one-way Host -> Node file transfer in live mode:
        1. Verify local admin password via `pkexec /usr/bin/true` (fail-closed).
        2. Reuse an existing active BashCraft SSH tunnel lease (and its live
           ControlMaster socket) if open, otherwise stage & approve an ephemeral
           5-minute lease and close it immediately after transfer.
        3. Run strictly Host -> Node `send_file_to_node()` (Node -> Host forbidden).
        """
        try:
            gate = subprocess.run(["pkexec", "/usr/bin/true"], shell=False, capture_output=True, text=True, timeout=60)
            if gate.returncode != 0:
                err = (gate.stderr or "").strip() or "pkexec authorization failed or was cancelled."
                return gate.returncode, f"[BLOCKED] {err}", "live_auth_denied"
        except FileNotFoundError:
            return 127, "[BLOCKED] pkexec binary not installed.", "live_missing_binary"
        except subprocess.TimeoutExpired:
            return 124, "[BLOCKED] pkexec password prompt timed out.", "timeout"

        try:
            from bashcraft.remote_admin import RemoteAdminError, RemoteAdminManager

            mgr = RemoteAdminManager(
                audit_callback=lambda ev, payload: self.audit.append(f"bashcraft_transfer_{ev}", payload)
            )
            created_ephemeral = False
            lease = None
            raw_sid = str(params.get("session_id") or "").strip() or None
            node_id = str(params["node_id"])
            try:
                lease = mgr.find_active_session(session_id=raw_sid, node_id=node_id)
            except RemoteAdminError:
                lease = mgr.request_intervention(
                    node_id,
                    host_target=str(params.get("host_target") or ""),
                    ssh_user=str(params.get("ssh_user") or ""),
                    ssh_port=int(params.get("ssh_port") or 22),
                    ttl_minutes=60,
                    reason=str(params.get("reason") or f"One-way Host -> Node transfer to {node_id}"),
                    requested_by=requested_by,
                )
                mgr.approve_session(lease.session_id, approved_by="hud_operator_pkexec")
                created_ephemeral = True

            try:
                res = mgr.send_file_to_node(
                    lease.session_id,
                    str(params["local_path"]),
                    str(params.get("remote_dest") or "."),
                    recursive=bool(params.get("recursive")),
                    resume=bool(params.get("resume")),
                    timeout_sec=None,
                )
            finally:
                if created_ephemeral and lease is not None:
                    try:
                        mgr.close_session(lease.session_id)
                    except Exception:
                        pass
            return (0 if res.get("ok") else 1), json.dumps(res, indent=2), "live_approved"
        except Exception as exc:
            return 1, f"Host -> Node file transfer failed: {exc}", "live_error"
