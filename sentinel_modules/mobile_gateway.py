"""
MobileMan Gateway — hardened, LAN-only phone + chat surface of the Fritnet Host Hive.

Security model
--------------
* Served only over TLS (local FritShield CA, see `mobile_tls`), same-origin PWA -> no CORS.
* Each phone owns a non-extractable WebCrypto key (Ed25519, or ECDSA P-256 fallback).
  Pairing (role-scoped single-use code) registers the public key; every request is then
  signed over `FSv1\\nMETHOD\\nPATH\\nTS\\nNONCE\\nSHA256(body)` with +-120 s skew and a
  single-use nonce (replay-proof even if TLS were stripped).
* Roles: `mobile_viewer` (read/ask/chat) and `mobile_operator` (+ fleet commands).
  Workstation HMAC tokens are NOT accepted on mobile endpoints.
* Destructive actions need a server-side two-step confirmation (one-time id, 60 s).
* Per-device rate limits; every mobile action lands in the forensic ledger + event feed.
* Revocation = deleting `<mobile_device_dir>/<id>.json` (also via `fritnet_hive.py revoke-node`),
  checked on every request, so it is immediate.
"""

from __future__ import annotations

import base64
import calendar
import hashlib
import hmac
import ipaddress
import json
import mimetypes
import os
import re
import secrets
import shlex
import shutil
import socket
import subprocess
import threading
import time
import urllib.parse
from collections import deque
from http import HTTPStatus
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from .hive_chat import HiveChatRelay
from .hive_protocol import sanitize_node_id
from . import host_query_tools

DEFAULT_MOBILE_TLS_PORT = 8791
SIG_SKEW_MS = 120_000
NONCE_TTL_SEC = 300
CONFIRM_TTL_SEC = 60
ONLINE_WINDOW_SEC = 300
PHONE_SILENT_SEC = 900
MAX_BODY = 64 * 1024
ROLE_RANK = {"mobile_viewer": 1, "mobile_operator": 2}
DESTRUCTIVE_ACTIONS = {
    "suite_update",
    "suite_rollback",
    "lockdown",
    "revoke_node",
    "bashcraft_exec",
    "posture_normal",
    "posture_elevated",
    "posture_containment",
    "quarantine_node",
    "purge_context",
}
NODE_TASK_ACTIONS = {
    "endpoint_check": "endpoint_check",
    "hash_lookup": "hash_lookup",
    "sniper_probe": "sniper_probe",
    "bashcraft_tool": "bashcraft_tool",
    "clam_scan": "clam_scan",
    "suite_update": "suite_update",
    "suite_rollback": "suite_rollback",
    "lockdown": "reapply_tier",
}
C2_POSTURE_MAP = {
    "posture_normal": "NORMAL",
    "posture_elevated": "ELEVATED",
    "posture_containment": "CONTAINMENT",
}
ALL_ACTIONS = set(NODE_TASK_ACTIONS) | set(C2_POSTURE_MAP) | {
    "attest",
    "revoke_node",
    "bashcraft_exec",
    "quarantine_node",
    "purge_context",
}

_FORBIDDEN_CLI_PATTERNS = (
    ";rm -rf /",
    "mkfs",
    "> /dev/sd",
    "dd if=",
    "git push",
    "release.sh",
    "sync-all-repos.py",
    "mirror_sftp.py",
    "sync-status.sh",
)


def _utc_iso(ts: Optional[float] = None) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts if ts is not None else time.time()))


def _resolve_quarantine_host_ip(hive: Any) -> str:
    cand = str(getattr(hive, "host_ip", "") or os.environ.get("FRITNET_HOST_IP", "")).strip()
    if cand:
        try:
            ipaddress.ip_address(cand)
            return cand
        except ValueError:
            pass
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 1))
            ip = str(s.getsockname()[0] or "").strip()
            if ip:
                ipaddress.ip_address(ip)
                return ip
    except OSError:
        pass
    return "127.0.0.1"


def _parse_node_timestamp(raw_ts: Any) -> float:
    if isinstance(raw_ts, (int, float)):
        return float(raw_ts)
    txt = str(raw_ts or "").strip()
    if not txt:
        return 0.0
    try:
        return float(txt)
    except ValueError:
        pass
    try:
        if txt.endswith("Z"):
            return float(calendar.timegm(time.strptime(txt, "%Y-%m-%dT%H:%M:%SZ")))
    except ValueError:
        pass
    return 0.0


_ALLOWED_OPERATOR_CLI_BINS = frozenset({
    "systemctl",
    "journalctl",
    "ss",
    "ip",
    "nft",
    "ufw",
    "df",
    "free",
    "uptime",
    "ps",
    "ls",
    "clamscan",
    "freshclam",
    "sentinel-healer",
})
_ALLOWED_OPERATOR_SYSTEMCTL_RO_VERBS = frozenset({
    "status",
    "is-active",
    "is-enabled",
    "list-units",
    "list-timers",
    "--failed",
})
_ALLOWED_OPERATOR_SYSTEMCTL_RESTART_VERBS = frozenset({"restart", "start", "reload"})
_ALLOWED_OPERATOR_SYSTEMCTL_UNITS = frozenset({
    "sentinel-healer.service",
    "fritnet-host-hive.service",
    "fritnet-client-ai.service",
    "fritshield-updater.service",
    "ollama.service",
    "auditd.service",
    "ufw.service",
    "clamav-daemon.service",
    "clamav-freshclam.service",
    "usbguard.service",
    "ssh.service",
})
_ALLOWED_SENTINEL_HEALER_SUBCMDS = frozenset({"status", "advice", "verify-ledger", "check-health"})
_SENSITIVE_ARG_TOKENS = (
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/sentinel-healer/.env",
    "/etc/fritshield",
    ".ssh/id_",
    "hive_chat.token",
    "hud_session.token",
    ".ed25519",
    ".pem",
    ".key",
)
_SHELL_METACHARS = frozenset({";", "&", "|", "`", "$", "(", ")", "<", ">", "\n", "\\"})


def _validate_operator_cli_args(bin_name: str, args: List[str]) -> Tuple[bool, str]:
    """Strict per-binary argument policy for `bashcraft_exec` (F-05 defense-in-depth)."""
    for a in args:
        low_a = a.lower()
        if ".." in a.split("/"):
            return False, f"path traversal argument {a!r} is forbidden"
        if any(sens in low_a for sens in _SENSITIVE_ARG_TOKENS):
            return False, f"sensitive path argument {a!r} is forbidden"

    if bin_name == "sentinel-healer":
        if len(args) != 1 or args[0] not in _ALLOWED_SENTINEL_HEALER_SUBCMDS:
            return False, f"sentinel-healer only permits read-only subcommands {sorted(_ALLOWED_SENTINEL_HEALER_SUBCMDS)} without extra flags"
        return True, "ok"

    if bin_name == "systemctl":
        if not args:
            return False, "systemctl requires a subcommand"
        if any(a.startswith(("--root", "--host", "-H", "-M", "--machine")) for a in args):
            return False, "systemctl remote/root override flags are forbidden"
        verb = args[0]
        rest = [a for a in args[1:] if a != "--no-pager"]
        if verb in _ALLOWED_OPERATOR_SYSTEMCTL_RO_VERBS:
            if any(a.startswith("-") and a not in ("--no-pager", "--all", "--failed", "--type=service", "--state=running", "--user") for a in args):
                return False, "unsupported systemctl diagnostic flag"
            return True, "ok"
        if verb in _ALLOWED_OPERATOR_SYSTEMCTL_RESTART_VERBS:
            if not rest or any(u not in _ALLOWED_OPERATOR_SYSTEMCTL_UNITS for u in rest):
                return False, f"systemctl {verb} only permits allowlisted security units"
            return True, "ok"
        return False, f"systemctl subcommand {verb!r} is not permitted via bashcraft_exec"

    if bin_name == "journalctl":
        for a in args:
            if a.startswith(("--vacuum", "--rotate", "--flush", "--relinquish", "--sync", "--file", "--directory", "-D", "--root", "--verify-key")):
                return False, f"journalctl flag {a!r} is not permitted"
        return True, "ok"

    if bin_name == "ufw":
        if args not in (["status"], ["status", "verbose"], ["status", "numbered"]):
            return False, "ufw only permits read-only 'status [verbose|numbered]'"
        return True, "ok"

    if bin_name == "nft":
        if args not in (["list", "ruleset"], ["list", "tables"]):
            return False, "nft only permits read-only 'list ruleset' or 'list tables'"
        return True, "ok"

    if bin_name == "ip":
        if not args:
            return False, "ip requires a read-only subcommand"
        if any(tok in ("add", "del", "delete", "set", "replace", "change", "flush", "down", "up", "netns", "-b", "-batch") for tok in args):
            return False, "mutating ip subcommands are forbidden"
        return True, "ok"

    if bin_name == "clamscan":
        if any(a.startswith(("--remove", "--move", "--copy")) for a in args):
            return False, "mutating clamscan flags are forbidden"
        return True, "ok"

    return True, "ok"


def _validate_operator_cli_cmd(raw_cmd: Any) -> Tuple[bool, str, List[str], str]:
    """
    Validates an operator CLI command for `bashcraft_exec` without invoking a shell.
    Accepts registered BashCraft tool IDs or allowlisted diagnostic binaries with
    strict per-binary argument validation and shell metacharacters rejected.
    Returns `(ok, clean_cmd_or_error, exec_argv, exact_command_preview)`.
    """
    if not isinstance(raw_cmd, str):
        return False, "missing explicit cmd string", [], ""
    if any(ch in raw_cmd for ch in ("\x00", "\r", "\x1b")):
        return False, "command contains disallowed control or escape characters", [], ""
    clean = raw_cmd.strip()
    if not clean:
        return False, "missing explicit cmd string", [], ""
    low = clean.lower()
    for pat in _FORBIDDEN_CLI_PATTERNS:
        if pat in low:
            return False, f"command contains disallowed or internal-only pattern {pat!r}", [], ""
    bc_spec = None
    try:
        from .bashcraft import BASHCRAFT_TOOLS
        bc_spec = BASHCRAFT_TOOLS.get(clean)
    except Exception:
        bc_spec = None
    if bc_spec:
        bc_argv = list(bc_spec["argv"])
        if bc_argv and bc_argv[0] in ("pkexec", "/usr/bin/pkexec", "/usr/bin/sudo", "sudo"):
            argv = bc_argv
        else:
            argv = ["pkexec", *bc_argv]
        return True, clean, argv, shlex.join(argv)
    if any(ch in clean for ch in _SHELL_METACHARS):
        return False, "command contains disallowed shell metacharacters", [], ""
    try:
        parts = shlex.split(clean)
    except ValueError as exc:
        return False, f"invalid command quoting: {exc}", [], ""
    if not parts:
        return False, "missing explicit cmd string", [], ""
    bin_name = os.path.basename(parts[0])
    if parts[0] != bin_name or bin_name not in _ALLOWED_OPERATOR_CLI_BINS:
        return False, f"command binary {parts[0]!r} is not in allowlisted operator CLI tools", [], ""
    args_ok, args_err = _validate_operator_cli_args(bin_name, parts[1:])
    if not args_ok:
        return False, args_err, [], ""
    resolved = shutil.which(bin_name) or f"/usr/bin/{bin_name}"
    argv = ["pkexec", resolved, *parts[1:]]
    return True, clean, argv, shlex.join(argv)

_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
    "connect-src 'self' https:; manifest-src 'self'; worker-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
)


def _b64d(s: str) -> bytes:
    s = str(s or "").strip().replace("-", "+").replace("_", "/")
    return base64.b64decode(s + "=" * (-len(s) % 4))


# ---------------------------------------------------------------------------
# Device registry
# ---------------------------------------------------------------------------
class MobileDeviceRegistry:
    def __init__(self, device_dir: str) -> None:
        self.device_dir = device_dir
        self._live: Dict[str, Dict[str, Any]] = {}  # device_id -> {last_seen, sensors}
        self._lock = threading.RLock()

    def _path(self, device_id: str) -> str:
        return os.path.join(self.device_dir, f"{sanitize_node_id(device_id)}.json")

    def load(self, device_id: str) -> Optional[Dict[str, Any]]:
        try:
            path = self._path(device_id)
        except ValueError:
            return None
        if os.path.islink(path) or not os.path.isfile(path):
            with self._lock:
                self._live.pop(device_id, None)
            return None
        try:
            with open(path, "r", encoding="utf-8") as fh:
                rec = json.load(fh)
            return rec if isinstance(rec, dict) else None
        except (OSError, ValueError):
            return None

    def register(self, device_id: str, pubkey_b64: str, alg: str, role: str, label: str, platform: str) -> Dict[str, Any]:
        did = sanitize_node_id(device_id)
        raw = _b64d(pubkey_b64)
        if alg == "Ed25519":
            ed25519.Ed25519PublicKey.from_public_bytes(raw)
        elif alg == "ECDSA-P256":
            ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)
        else:
            raise ValueError("unsupported key algorithm")
        os.makedirs(self.device_dir, mode=0o700, exist_ok=True)
        rec = {
            "device_id": did,
            "pubkey": base64.b64encode(raw).decode(),
            "alg": alg,
            "role": role,
            "label": str(label or did)[:64],
            "platform": str(platform or "")[:64],
            "paired_at": round(time.time(), 3),
            "key_fingerprint": hashlib.sha256(raw).hexdigest()[:16],
        }
        path = self._path(did)
        if os.path.islink(path):
            raise ValueError("refusing symlink device path")
        fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(rec, fh)
        os.replace(path + ".tmp", path)
        return rec

    def verify(self, rec: Dict[str, Any], message: bytes, sig_b64: str) -> bool:
        try:
            raw = base64.b64decode(rec["pubkey"])
            sig = _b64d(sig_b64)
            if rec.get("alg") == "Ed25519":
                ed25519.Ed25519PublicKey.from_public_bytes(raw).verify(sig, message)
                return True
            if rec.get("alg") == "ECDSA-P256":
                pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)
                if len(sig) == 64:  # WebCrypto P1363 r||s -> DER
                    sig = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
                pub.verify(sig, message, ec.ECDSA(hashes.SHA256()))
                return True
        except (InvalidSignature, ValueError, KeyError, TypeError):
            return False
        return False

    def touch(self, device_id: str, sensors: Optional[Dict[str, Any]] = None, ip: str = "") -> None:
        with self._lock:
            live = self._live.setdefault(device_id, {})
            live["last_seen"] = time.time()
            if ip:
                live["ip"] = ip
            if sensors is not None:
                live["sensors"] = sensors

    def live(self, device_id: str) -> Dict[str, Any]:
        with self._lock:
            return dict(self._live.get(device_id) or {})

    def forget_live(self, device_id: str) -> None:
        with self._lock:
            self._live.pop(device_id, None)

    def list(self) -> List[Dict[str, Any]]:
        out = []
        if not os.path.isdir(self.device_dir):
            return out
        for fname in sorted(os.listdir(self.device_dir)):
            if not fname.endswith(".json") or fname.startswith("."):
                continue
            rec = self.load(fname[:-5])
            if not rec:
                continue
            live = self.live(rec["device_id"])
            out.append({
                "device_id": rec["device_id"], "role": rec.get("role"), "label": rec.get("label"),
                "platform": rec.get("platform"), "paired_at": rec.get("paired_at"),
                "key_fingerprint": rec.get("key_fingerprint"),
                "last_seen": live.get("last_seen"), "sensors": live.get("sensors"), "ip": live.get("ip"),
            })
        return out


# ---------------------------------------------------------------------------
# Event bus
# ---------------------------------------------------------------------------
class EventBus:
    def __init__(self, maxlen: int = 500) -> None:
        self._events: Deque[Dict[str, Any]] = deque(maxlen=maxlen)
        self._seq = 0
        self._cond = threading.Condition()

    def emit(self, kind: str, severity: str, title: str, detail: str = "", node: Optional[str] = None) -> Dict[str, Any]:
        with self._cond:
            self._seq += 1
            ev = {"seq": self._seq, "ts": round(time.time(), 3), "kind": kind,
                  "severity": severity if severity in ("info", "warning", "critical") else "info",
                  "title": str(title)[:200], "detail": str(detail)[:600], "node": node}
            self._events.append(ev)
            self._cond.notify_all()
            return ev

    def since(self, seq: int, wait: float = 0.0) -> Tuple[List[Dict[str, Any]], int]:
        deadline = time.time() + max(0.0, min(25.0, wait))
        with self._cond:
            while True:
                evs = [e for e in self._events if e["seq"] > seq]
                rem = deadline - time.time()
                if evs or rem <= 0:
                    break
                self._cond.wait(timeout=min(rem, 5.0))
            nxt = evs[-1]["seq"] if evs else (self._seq if seq > self._seq else seq)
            return evs[-100:], nxt

    def recent(self, n: int = 20) -> List[Dict[str, Any]]:
        with self._cond:
            return list(self._events)[-n:]


# ---------------------------------------------------------------------------
# LAN neighbour watch (new devices on the network)
# ---------------------------------------------------------------------------
class LanWatch:
    def __init__(self, state_path: Optional[str]) -> None:
        self.state_path = state_path
        self.known: Dict[str, Dict[str, Any]] = {}
        self._baselined = False
        if state_path and os.path.isfile(state_path):
            try:
                with open(state_path, "r", encoding="utf-8") as fh:
                    self.known = json.load(fh)
                self._baselined = True
            except (OSError, ValueError):
                self.known = {}

    @staticmethod
    def read_arp(path: str = "/proc/net/arp") -> List[Tuple[str, str, str]]:
        out = []
        try:
            with open(path, "r", encoding="utf-8") as fh:
                for line in fh.readlines()[1:]:
                    p = line.split()
                    if len(p) >= 6 and p[3] != "00:00:00:00:00:00" and p[2] != "0x0":
                        out.append((p[0], p[3].lower(), p[5]))
        except OSError:
            pass
        return out

    def scan(self, arp_path: str = "/proc/net/arp") -> List[Dict[str, Any]]:
        new = []
        now = time.time()
        for ip, mac, dev in self.read_arp(arp_path):
            if mac not in self.known:
                self.known[mac] = {"ip": ip, "dev": dev, "first_seen": now}
                if self._baselined:
                    new.append({"ip": ip, "mac": mac, "dev": dev})
            self.known[mac]["ip"] = ip
            self.known[mac]["last_seen"] = now
        if not self._baselined:
            self._baselined = True
        if self.state_path:
            try:
                fd = os.open(self.state_path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    json.dump(self.known, fh)
                os.replace(self.state_path + ".tmp", self.state_path)
            except OSError:
                pass
        return new


# ---------------------------------------------------------------------------
# Gateway
# ---------------------------------------------------------------------------
class MobileGateway:
    def __init__(
        self,
        hive: Any,
        *,
        device_dir: Optional[str] = None,
        static_dir: Optional[str] = None,
        tls_authority: Any = None,
        tls_port: int = DEFAULT_MOBILE_TLS_PORT,
        chat_log_path: Optional[str] = None,
        lan_state_path: Optional[str] = None,
        local_token_path: Optional[str] = None,
        local_token_gid: Optional[int] = None,
        ask_fn: Optional[Callable[..., Dict[str, Any]]] = None,
    ) -> None:
        self.hive = hive
        self.device_dir = device_dir or getattr(hive, "mobile_device_dir", None) or "/etc/sentinel-healer/mobile_devices"
        hive.mobile_device_dir = self.device_dir
        self.devices = MobileDeviceRegistry(self.device_dir)
        self.static_dir = static_dir
        self.tls = tls_authority
        self.tls_port = int(tls_port)
        self.events = EventBus()
        self.lan = LanWatch(lan_state_path)
        self.ask_fn = ask_fn or host_query_tools.answer_question
        self._nonces: Dict[str, float] = {}
        self._confirms: Dict[str, Dict[str, Any]] = {}
        self._rate: Dict[str, Deque[float]] = {}
        self._lock = threading.RLock()
        self._prev_online: Optional[set] = None
        self._prev_posture: Dict[str, str] = {}
        self._prev_alerts = 0
        self._prev_adv = 0
        self._silent: Dict[str, bool] = {}
        self._last_lan_scan = 0.0
        self._last_cert_check = 0.0
        self.local_token: Optional[str] = None
        if local_token_path:
            self.local_token = self._init_local_token(local_token_path, local_token_gid)

        self.chat = HiveChatRelay(
            log_path=chat_log_path,
            host_name=getattr(hive, "hostname", "host"),
            ai_nodes_provider=self._ai_nodes,
            on_message=self._on_chat_message,
            delegate_provider=self._is_delegated_node,
        )
        self.chat.set_host_ai_handler(self._host_ai_chat_reply)
        self.chat.set_proxy_handler(self._node_proxy_chat_reply)

        hive.event_sink = self._on_ledger
        hive.on_mobile_revoked = self._on_mobile_revoked
        hive.mobile_devices_provider = self._mobile_registered_nodes
        hive.sniper_chat_sink = self._on_sniper_dialogue
        hive.on_digest_ingested = self._on_node_digest_ingested
        self._last_proactive_chat: float = 0.0
        self._digest_lock = threading.Lock()
        self._ai_digest_busy = False
        self._last_ai_digest_ts = 0.0
        self._last_benign_chat_ts: Dict[str, float] = {}
        self._assets_hash_cache: Tuple[float, str] = (0.0, "")
        self._digest_count_since_last: int = 0
        self._digest_total_processed: int = 0
        self._digest_nodes_since_last: Dict[str, Dict[str, Any]] = {}
        self._last_host_digest_post: float = 0.0
        self.host_digest_interval_sec: float = 300.0

    # ------------------------------------------------------------- wiring
    def _init_local_token(self, path: str, gid: Optional[int]) -> Optional[str]:
        try:
            parent = os.path.dirname(path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            tok = secrets.token_hex(32)
            if os.path.islink(path):
                return None
            # Strict owner-only 0600 permissions (never grant group 'adm' read access to local Hive token).
            mode = 0o600
            fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), mode)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(tok + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(path + ".tmp", mode)
            os.replace(path + ".tmp", path)
            return tok
        except OSError:
            return None

    def _ai_nodes(self) -> List[str]:
        with self.hive._state_lock:
            return [nid for nid, info in self.hive.nodes.items() if info.get("inference_mode") != "mobile_companion"]

    def _is_delegated_node(self, node_id: str) -> bool:
        """Returns True if the node is Tier-0 / deterministic_only and cannot run local inference."""
        with self.hive._state_lock:
            info = self.hive.nodes.get(node_id) or {}
            return info.get("inference_mode") == "deterministic_only"

    def _recent_tasks(self) -> List[Dict[str, Any]]:
        with self.hive._state_lock:
            return list(self.hive.tasks.values())

    def _mobile_registered_nodes(self) -> List[Dict[str, Any]]:
        out = []
        now = time.time()
        for d in self.devices.list():
            ls = d.get("last_seen")
            online = bool(ls and now - ls < ONLINE_WINDOW_SEC)
            out.append({
                "node_id": d["device_id"], "kind": "mobile", "role": d.get("role"), "label": d.get("label"),
                "online": online, "posture": "MOBILE" if online else "OFFLINE", "software_version": (d.get("sensors") or {}).get("app_version"),
                "inference_mode": None, "attestation_score": None, "last_seen_epoch": ls,
                "resource_metrics": None, "sensors": d.get("sensors"),
            })
        return out

    def _on_ledger(self, event_type: str, severity: str, code: str, description: str, metadata: Dict[str, Any]) -> None:
        kind_map = {"hive_node_revoked": "node_revoked", "hive_node_paired": "node_paired"}
        sev = {"warning": "warning", "critical": "critical", "error": "critical", "high": "critical"}.get(str(severity).lower(), "info")
        kind = kind_map.get(event_type, "ledger")
        if kind == "ledger" and sev == "info" and event_type in ("hive_command_pushed",):
            kind = "mobile_action" if (metadata or {}).get("via") == "mobile" else "ledger"
        node_id = (metadata or {}).get("node_id") or (metadata or {}).get("target_node")
        self.events.emit(kind, sev, description, code, node_id)
        try:
            # Rate-limit repetitive benign advisory heartbeats in chat (once per 30 min per node)
            # so they don't flood out real human/AI/security history.
            if code == "AI_ADVISORY_BENIGN" and sev == "info":
                now_b = time.time()
                b_key = str(node_id or "host")
                if now_b - self._last_benign_chat_ts.get(b_key, 0.0) < 1800.0:
                    return
                self._last_benign_chat_ts[b_key] = now_b
            sender = f"node:{node_id}" if node_id else "host-system"
            tag = f"[{sev.upper()}] [{code or event_type}]"
            self.chat.post(
                room="fleet",
                sender=sender,
                sender_type="system",
                text=f"{tag} {description}"[:1800],
                auth="system-ledger",
                quiet=True,
            )
        except Exception:
            pass

    def _on_mobile_revoked(self, device_id: str) -> None:
        self.devices.forget_live(device_id)

    def _on_sniper_dialogue(self, sender: str, sender_type: str, text: str) -> None:
        """Bridges proactive Node <-> Host Sniper AI dialogue and receipts into the Fleet Chat mesh."""
        try:
            self.chat.post(
                room="fleet",
                sender=sender,
                sender_type=sender_type if sender_type in ("ai", "system") else "ai",
                text=str(text or "")[:1800],
                auth="sniper-comm-bridge",
                quiet=True,
            )
        except Exception:
            pass

    def _on_chat_message(self, msg: Dict[str, Any]) -> None:
        pass

    def _is_chat_trigger_operator(self, trigger: Dict[str, Any]) -> Tuple[bool, str, str]:
        sender = str((trigger or {}).get("from") or "").strip()
        auth = str((trigger or {}).get("auth") or "").strip()
        if auth == "local-hud-token":
            return True, sender or "hud@local", "host_hud"
        if sender and auth.startswith("device-sig:"):
            rec = self.devices.load(sender)
            if rec and ROLE_RANK.get(str(rec.get("role") or ""), 0) >= ROLE_RANK["mobile_operator"]:
                return True, sender, "mobile_operator"
        return False, sender or "chat-viewer", "mobile_viewer"

    def _on_node_digest_ingested(
        self,
        node_id: str,
        digest: Dict[str, Any],
        advisory: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Tracks ingested node responses and triggers periodic or urgent Host AI Fleet Chat digests."""
        now = time.time()
        adv = advisory if isinstance(advisory, dict) else {}
        verdict = str(adv.get("verdict") or "benign").strip().lower()
        risk = str(adv.get("risk_level") or "low").strip().lower()
        score = digest.get("attestation_score")
        escalated = int(digest.get("escalated_count") or 0)
        urgent = verdict in ("suspicious", "malicious") or risk in ("high", "critical") or escalated > 0

        should_post = False
        with self._digest_lock:
            self._digest_count_since_last += 1
            self._digest_total_processed += 1
            self._digest_nodes_since_last[node_id] = {
                "verdict": verdict,
                "risk": risk,
                "score": score,
                "escalated": escalated,
                "seen_at": now,
            }
            if urgent and (now - self._last_host_digest_post >= 30.0):
                should_post = True
            elif (now - self._last_host_digest_post) >= self.host_digest_interval_sec:
                should_post = True

        if should_post:
            note = f"Urgent remote anomaly from {node_id} (verdict={verdict}, risk={risk})" if urgent else "Periodic remote log & handshake digest"
            threading.Thread(
                target=self._post_host_ai_digest_reaction,
                kwargs={"room": "fleet", "trigger_note": note, "include_local_ai": urgent},
                daemon=True,
                name="host-ai-digest",
            ).start()

    def _build_host_ai_digest_report(
        self,
        *,
        room: str = "fleet",
        trigger_note: str = "",
        include_local_ai: bool = False,
    ) -> str:
        """Builds a structured Host AI reaction summarizing processed node responses, human-action need, recommendations, and cloud escalation status."""
        now = time.time()
        with self._digest_lock:
            batch_count = self._digest_count_since_last
            total_count = self._digest_total_processed
            nodes_batch = dict(self._digest_nodes_since_last)
            self._digest_count_since_last = 0
            self._digest_nodes_since_last.clear()
            self._last_host_digest_post = now

        with self.hive._state_lock:
            pending_approvals = list(getattr(self.hive, "pending_operator_sniper_requests", {}).values())
            recent_cloud = list(getattr(self.hive, "cloud_escalations", [])[-5:])
            recent_tasks = list(getattr(self.hive, "tasks", {}).values())[-10:]
            all_nodes = dict(self.hive.nodes)
            advisories = dict(self.hive.last_advisories_by_node)

        if not nodes_batch and all_nodes:
            for nid, info in all_nodes.items():
                adv = advisories.get(nid) or {}
                nodes_batch[nid] = {
                    "verdict": str(adv.get("verdict") or "benign"),
                    "risk": str(adv.get("risk_level") or "low"),
                    "score": info.get("attestation_score"),
                    "escalated": int(info.get("escalated_count") or 0),
                }

        node_bits = [
            f"{nid} ({st.get('verdict', 'benign')}, score={st.get('score', '?')})"
            for nid, st in sorted(nodes_batch.items())
        ]
        failed_tasks = [t for t in recent_tasks if t.get("status") == "failed"]
        flagged_nodes = [
            nid for nid, st in nodes_batch.items()
            if st.get("verdict") in ("suspicious", "malicious") or st.get("risk") in ("high", "critical") or int(st.get("escalated") or 0) > 0
        ]

        # Recommended actions
        rec_actions: List[str] = []
        for nid in flagged_nodes:
            adv = advisories.get(nid) or {}
            for act in (adv.get("recommended_tasks") or []):
                lbl = f"{act} on {nid}"
                if lbl not in rec_actions:
                    rec_actions.append(lbl)
        if pending_approvals:
            rec_actions.append(f"Review {len(pending_approvals)} pending operator approval(s)")
        if failed_tasks:
            rec_actions.append(f"Inspect {len(failed_tasks)} recent failed task(s)")

        # Human response needed?
        human_reasons: List[str] = []
        if pending_approvals:
            human_reasons.append(f"{len(pending_approvals)} pending operator approval(s)")
        if flagged_nodes:
            human_reasons.append(f"elevated/suspicious telemetry on {', '.join(flagged_nodes)}")
        if failed_tasks:
            human_reasons.append(f"{len(failed_tasks)} failed task(s)")
        human_line = f"YES ({'; '.join(human_reasons)})" if human_reasons else "NO (all nodes nominal)"

        # Cloud escalation status
        if recent_cloud:
            last_c = recent_cloud[-1]
            c_verdict = (last_c.get("verdict") or {}).get("verdict", "reviewed")
            c_prov = (last_c.get("verdict") or {}).get("provider", "cloud")
            cloud_line = f"ALREADY ESCALATED ({len(recent_cloud)} recent; latest={c_verdict} via {c_prov})"
        elif flagged_nodes:
            cloud_line = f"RECOMMENDED (escalate {', '.join(flagged_nodes)} for second-opinion triage)"
        else:
            cloud_line = "Not needed (handled locally)"

        lines = [
            f"[Host AI Digest]{f' — {trigger_note}' if trigger_note else ''}",
            f"- Processed: {batch_count} node response(s) this window ({total_count} total) across {len(nodes_batch)} node(s): {', '.join(node_bits) if node_bits else 'none yet'}",
            f"- Human response needed: {human_line}",
            f"- Recommended actions: {', '.join(rec_actions) if rec_actions else 'None'}",
            f"- Cloud escalation: {cloud_line}",
        ]

        if include_local_ai:
            try:
                recent_chat = self.chat.history(room, limit=6) if hasattr(self.chat, "history") else []
                chat_snip = "\n".join(f"{m.get('from')}: {str(m.get('text') or '')[:160]}" for m in recent_chat)
                prompt = (
                    f"Summarize in 1-2 concise sentences what happened across these remote node logs and chat messages, "
                    f"confirming whether human action or cloud escalation is needed:\n{chr(10).join(lines)}\n\nRecent chat:\n{chat_snip}"
                )
                ai_res = self.ask_fn(
                    prompt,
                    role_desc=self._host_role_desc(chat=True),
                    ctx=self._tool_ctx(allow_actions=False, initiator="host-ai-digest", initiator_role="host_hud"),
                    history=[],
                )
                ai_note = str((ai_res or {}).get("reply") or "").strip()
                if ai_note:
                    lines.append(f"- Local AI note: {ai_note[:420]}")
            except Exception:
                lines.append("- Local AI note: Deterministic local triage active (Ollama busy/unavailable).")

        return "\n".join(lines)

    def _post_host_ai_digest_reaction(
        self,
        *,
        room: str = "fleet",
        trigger_note: str = "",
        include_local_ai: bool = False,
    ) -> None:
        try:
            summary = self._build_host_ai_digest_report(
                room=room,
                trigger_note=trigger_note,
                include_local_ai=include_local_ai,
            )
            self.chat.post(
                room=room,
                sender="host",
                sender_type="ai",
                text=summary[:1800],
                auth="host-ai-digest",
                quiet=True,
            )
        except Exception:
            pass

    def _host_ai_chat_reply(self, trigger: Dict[str, Any], history: List[Dict[str, Any]]) -> str:
        hist = []
        for m in history[:-1]:
            hist.append({"role": "assistant" if m.get("from") == "host" else "user",
                         "content": f"{m.get('from')}: {m.get('text')}"})
        is_op, sender, role = self._is_chat_trigger_operator(trigger)
        res = self.ask_fn(
            str(trigger.get("text") or ""),
            role_desc=self._host_role_desc(chat=True),
            ctx=self._tool_ctx(allow_actions=is_op, initiator=sender, initiator_role=role),
            history=hist,
        )
        return str(res.get("reply") or "")

    def _node_proxy_chat_reply(self, node_id: str, trigger: Dict[str, Any], history: List[Dict[str, Any]]) -> str:
        hist = []
        for m in history[:-1]:
            hist.append({"role": "assistant" if m.get("from") == node_id else "user",
                         "content": f"{m.get('from')}: {m.get('text')}"})
        role_desc = self._node_role_desc(node_id)
        is_op, sender, role = self._is_chat_trigger_operator(trigger)
        res = self.ask_fn(
            str(trigger.get("text") or ""),
            role_desc=role_desc,
            ctx=self._tool_ctx(focus_node=node_id, allow_actions=is_op, initiator=sender, initiator_role=role),
            history=hist,
        )
        ans = str(res.get("reply") or "(no data)")
        return f"[{node_id} (via Host AI)]\n{ans}"

    def _node_role_desc(self, node_id: str) -> str:
        return (
            f"You are the security agent on workstation/laptop node '{node_id}', answering on its behalf. "
            f"Ground your reply strictly in node '{node_id}' telemetry and tool results. Answer concisely."
        )

    def _host_role_desc(self, chat: bool = False) -> str:
        base = f"You are the FritShield Host AI on '{getattr(self.hive, 'hostname', 'host')}', the hub of a LAN security hive."
        if chat:
            base += (" You are in the Hive Chat with humans and other node AIs (addressed with @name). "
                     "Always digest remote node logs and chat sessions and explicitly state: "
                     "(1) how many node responses/digests you processed, (2) whether human response/approval is needed, "
                     "(3) any recommended actions, and (4) whether cloud escalation was performed or is recommended. "
                     "Mention another node AI with @<node_id> only if its local data is genuinely needed.")
        return base

    def _tool_ctx(
        self,
        focus_node: Optional[str] = None,
        *,
        allow_actions: bool = False,
        initiator: str = "ai-agent",
        initiator_role: str = "mobile_operator",
    ) -> Dict[str, Any]:
        ctx: Dict[str, Any] = {
            "snapshot": self.hive.build_hud_snapshot,
            "recent_events": self.events.recent,
            "tasks": self._recent_tasks,
            "lan_devices": lambda: getattr(self.lan, "devices", {}),
        }
        if allow_actions:
            ctx["request_action"] = lambda action, target_node, reason, cmd="": self._handle_ai_request_action(
                action,
                target_node,
                reason,
                cmd=cmd,
                initiator=initiator,
                initiator_role=initiator_role,
            )
        if focus_node:
            ctx["focus_node"] = focus_node
        return ctx

    @staticmethod
    def _action_command_preview(action: str, target: str, targets: List[str], exact_cli_preview: str = "") -> str:
        if action == "bashcraft_exec":
            return exact_cli_preview
        if action == "revoke_node":
            return f"fritnet_hive.py revoke-node {target}"
        if action == "suite_update":
            return f"hive.enqueue_task('suite_update', targets={targets})"
        if action == "suite_rollback":
            return f"hive.enqueue_task('suite_rollback[ed25519]', targets={targets})"
        if action == "lockdown":
            return f"hive.issue_c2_directive('ENFORCE_POSTURE:CONTAINMENT', targets={targets})"
        if action in C2_POSTURE_MAP:
            return f"hive.issue_c2_directive('ENFORCE_POSTURE:{C2_POSTURE_MAP[action]}', targets={targets})"
        if action == "quarantine_node":
            return f"hive.issue_c2_directive('QUARANTINE_NODE', targets={targets})"
        if action == "purge_context":
            return f"hive.issue_c2_directive('PURGE_LOCAL_CONTEXT', targets={targets})"
        return f"{action} -> {target}"

    def _handle_ai_request_action(
        self,
        action: str,
        target_node: str,
        reason: str,
        *,
        cmd: str = "",
        initiator: str = "ai-agent",
        initiator_role: str = "mobile_operator",
    ) -> Dict[str, Any]:
        if ROLE_RANK.get(initiator_role, 0) < ROLE_RANK["mobile_operator"] and initiator_role not in ("ai", "host_hud"):
            return {"status": "error", "error": "forbidden_role: mobile_viewer is read-only"}
        action = str(action or "").strip().lower()
        target = str(target_node or "*").strip()
        if target != "*":
            try:
                target = sanitize_node_id(target)
            except ValueError:
                return {"status": "error", "error": f"invalid target_node: {target}"}

        with self.hive._state_lock:
            online_nodes = [n for n, i in self.hive.nodes.items() if i.get("inference_mode") != "mobile_companion"]

        targets = online_nodes if target == "*" else [target]
        if target != "*" and target not in online_nodes and action in NODE_TASK_ACTIONS:
            return {"status": "error", "error": f"node '{target}' is not online"}

        clean_cmd = ""
        exec_argv: List[str] = []
        exact_preview = ""
        if action == "bashcraft_exec":
            ok_cmd, cmd_or_err, exec_argv, exact_preview = _validate_operator_cli_cmd(cmd)
            if not ok_cmd:
                return {"status": "error", "error": cmd_or_err}
            clean_cmd = cmd_or_err

        if action in DESTRUCTIVE_ACTIONS:
            cid = secrets.token_hex(6)
            now = time.time()
            cmd_preview = self._action_command_preview(action, target, targets, exact_preview)
            with self._lock:
                self._confirms[cid] = {
                    "device": initiator,
                    "initiator": initiator,
                    "initiator_role": initiator_role,
                    "action": action,
                    "target": target,
                    "exp": now + CONFIRM_TTL_SEC,
                    "reason": reason,
                    "cmd": clean_cmd,
                    "argv": exec_argv,
                    "command_preview": cmd_preview,
                    "requested_at": round(now, 3),
                }
            summary = {
                "revoke_node": f"Revoke '{target}' and evict from Hive ({cmd_preview})",
                "suite_update": f"Pull-only suite update on {', '.join(targets)} ({cmd_preview})",
                "suite_rollback": f"Ed25519-signed rollback to Last-Known-Good snapshot on {', '.join(targets)} ({cmd_preview})",
                "lockdown": f"Re-apply security tier (lockdown) on {', '.join(targets)} ({cmd_preview})",
                "bashcraft_exec": f"Execute CLI command via pkexec: {exact_preview}",
            }.get(action, f"{action} on {', '.join(targets) or target} ({cmd_preview})")
            return {
                "status": "approval_required",
                "confirm_id": cid,
                "action": action,
                "target_node": target,
                "command": clean_cmd or None,
                "command_preview": cmd_preview,
                "summary": summary,
                "reason": reason,
                "message": (
                    f"Operator approval required to run `{cmd_preview}` on {target}. "
                    f"Authenticated mobile_operator reply 'approve {cid}' or 'deny {cid}'."
                ),
            }

        try:
            if action == "attest":
                if target == "*":
                    for nid in online_nodes:
                        self.hive.issue_c2_directive(nid, "ATTEST_INTEGRITY", {})
                    res = {"issued": len(online_nodes), "targets": online_nodes}
                else:
                    res = self.hive.issue_c2_directive(target, "ATTEST_INTEGRITY", {})
            elif action in NODE_TASK_ACTIONS:
                ttype = NODE_TASK_ACTIONS[action]
                payload = {"paths": ["/tmp", "/var/tmp", "/dev/shm"]} if ttype == "clam_scan" else {}
                for nid in targets:
                    self.hive.enqueue_task(ttype, payload, priority=1, max_runtime_sec=120, assigned_to=nid)
                res = {"queued": len(targets), "targets": targets}
            else:
                return {"status": "error", "error": f"unsupported action '{action}'"}

            self.hive._record_ledger("ai_action", "info", f"AI_{action.upper()}",
                                     f"Host AI ran {action} on {target}: {reason}",
                                     {"action": action, "target_node": target, "via": "ai_agent",
                                      "initiating_device": initiator, "initiating_role": initiator_role,
                                      "timestamp_utc": _utc_iso()})
            self.events.emit("ai_action", "info", f"Host AI: {action} → {target}", node=target if target != "*" else None)
            self.hive.export_hud_snapshot()
            return {"status": "queued" if action in NODE_TASK_ACTIONS else "executed", "action": action, "target_node": target, "result": res}
        except Exception as exc:
            return {"status": "error", "error": str(exc)}

    @staticmethod
    def _parse_approval_command(text: str) -> Optional[Tuple[str, str]]:
        low = str(text or "").strip().lower()
        m_app = re.match(r"^approve\s+([a-f0-9]{6,32})$", low)
        if m_app:
            return "approve", m_app.group(1)
        m_deny = re.match(r"^deny\s+([a-f0-9]{6,32})$", low)
        if m_deny:
            return "deny", m_deny.group(1)
        return None

    def _check_chat_approval(
        self,
        sender: str,
        text: str,
        room: str = "fleet",
        *,
        auth_rec: Optional[Dict[str, Any]] = None,
    ) -> Optional[str]:
        parsed = self._parse_approval_command(text)
        if not parsed:
            return None
        verb, cid = parsed

        # Strictly require a cryptographically authenticated mobile_operator device.
        live_rec = self.devices.load(sender) if sender else None
        is_verified_operator = (
            isinstance(auth_rec, dict)
            and auth_rec.get("device_id") == sender
            and ROLE_RANK.get(str(auth_rec.get("role") or ""), 0) >= ROLE_RANK["mobile_operator"]
            and isinstance(live_rec, dict)
            and live_rec.get("device_id") == sender
            and ROLE_RANK.get(str(live_rec.get("role") or ""), 0) >= ROLE_RANK["mobile_operator"]
        )
        if not is_verified_operator:
            caller_role = (live_rec or auth_rec or {}).get("role") or "unauthenticated"
            self.hive._record_ledger(
                "operator_action_rejected",
                "warning",
                "UNAUTHORIZED_CHAT_APPROVAL",
                f"Rejected chat {verb} {cid} from '{sender}' (role={caller_role}): cryptographically authenticated mobile_operator required",
                {"sender": sender, "role": caller_role, "verb": verb, "cid": cid, "room": room, "timestamp_utc": _utc_iso()},
            )
            self.events.emit("approval_rejected", "warning",
                             f"Rejected {verb} {cid} from unauthorized sender '{sender}'", node=sender or None)
            return None

        with self._lock:
            pending = self._confirms.pop(cid, None)
        if not pending or pending.get("exp", 0) < time.time():
            return f"No pending approval request found for code '{cid}' (or it has expired)."

        action, target = pending["action"], pending["target"]
        initiator = str(pending.get("initiator") or pending.get("device") or sender)
        initiator_role = str(pending.get("initiator_role") or "mobile_operator")
        exact_preview = str(pending.get("command_preview") or action)
        now_iso = _utc_iso()

        if verb == "deny":
            msg = f"Action '{action}' (`{exact_preview}`) on '{target}' was DENIED by operator '{sender}' (id: {cid})."
            self.hive._record_ledger(
                "operator_action_denied",
                "warning",
                f"OPERATOR_DENIED_{action.upper()}",
                msg,
                {
                    "operator": sender,
                    "operator_role": "mobile_operator",
                    "initiating_device": initiator,
                    "initiating_role": initiator_role,
                    "action": action,
                    "target_node": target,
                    "exact_command": exact_preview,
                    "cid": cid,
                    "timestamp_utc": now_iso,
                },
            )
            self.events.emit("action_denied", "warning", msg, node=target if target != "*" else None)
            return msg

        try:
            with self.hive._state_lock:
                online_nodes = [n for n, i in self.hive.nodes.items() if i.get("inference_mode") != "mobile_companion"]
            targets = online_nodes if target == "*" else [target]
            exec_note = ""
            rc_val: Optional[int] = None
            if action == "revoke_node":
                self.hive.revoke_node(target)
            elif action == "suite_update":
                for nid in targets:
                    self.hive.enqueue_task("suite_update", {}, priority=1, max_runtime_sec=300, assigned_to=nid)
            elif action == "suite_rollback":
                for nid in targets:
                    rb_payload = self.hive.build_signed_rollback_task_payload(nid, reason=f"chat_approved:{sender}")
                    self.hive.enqueue_task("suite_rollback", rb_payload, priority=1, max_runtime_sec=300, assigned_to=nid)
            elif action == "lockdown":
                for nid in targets:
                    self.hive.issue_c2_directive(
                        nid,
                        "ENFORCE_POSTURE",
                        {"posture": "CONTAINMENT", "reason": f"Operator {sender} enforced lockdown"},
                    )
            elif action in C2_POSTURE_MAP:
                lvl = C2_POSTURE_MAP[action]
                for nid in targets:
                    self.hive.issue_c2_directive(nid, "ENFORCE_POSTURE", {"posture": lvl, "reason": f"Operator {sender} enforced {lvl}"})
            elif action == "quarantine_node":
                q_host_ip = _resolve_quarantine_host_ip(self.hive)
                for nid in targets:
                    self.hive.issue_c2_directive(
                        nid,
                        "QUARANTINE_NODE",
                        {"reason": f"Operator {sender} quarantined node", "host_ip": q_host_ip, "arm_rollback": True},
                    )
            elif action == "purge_context":
                for nid in targets:
                    self.hive.issue_c2_directive(
                        nid,
                        "PURGE_LOCAL_CONTEXT",
                        {"targets": ["ollama_sessions", "agent_hands_cache", "tmp_triage_cache"], "preserve_forensics": True},
                    )
            elif action == "bashcraft_exec":
                # Never execute hidden text or fall back to pending.get("reason").
                raw_cmd = pending.get("cmd")
                ok_cmd, clean_cmd, exec_argv, exact_preview = _validate_operator_cli_cmd(raw_cmd)
                if not ok_cmd:
                    return f"Refused to execute bashcraft_exec (id: {cid}): {clean_cmd}"
                proc = subprocess.run(exec_argv, shell=False, capture_output=True, text=True, timeout=120)
                rc_val = proc.returncode
                out = (proc.stdout or "").strip()
                if proc.stderr and proc.stderr.strip():
                    out += ("\n" if out else "") + proc.stderr.strip()
                exec_note = f" (`{exact_preview}`, rc={proc.returncode}: {out[:300]})"
            else:
                return f"Unsupported pending action '{action}' (id: {cid})."

            self.hive._record_ledger(
                "operator_action_approved",
                "warning",
                f"OPERATOR_APPROVED_{action.upper()}",
                f"Operator '{sender}' approved {action} (`{exact_preview}`) on {target} (id: {cid})",
                {
                    "operator": sender,
                    "operator_role": "mobile_operator",
                    "initiating_device": initiator,
                    "initiating_role": initiator_role,
                    "action": action,
                    "target_node": target,
                    "command": pending.get("cmd") or None,
                    "exact_command": exact_preview,
                    "returncode": rc_val,
                    "cid": cid,
                    "timestamp_utc": now_iso,
                },
            )
            self.events.emit("action_approved", "info",
                             f"Operator '{sender}' approved {action} (`{exact_preview}`) on {target}",
                             node=target if target != "*" else None)
            self.hive.export_hud_snapshot()
            return f"Action '{action}' on '{target}' APPROVED and executed by '{sender}' (id: {cid}){exec_note}."
        except Exception as exc:
            return f"Execution of approved action '{action}' on '{target}' failed: {exc}"

    # ------------------------------------------------------------ monitor
    def tick(self, now: Optional[float] = None) -> None:
        """Called periodically by the Host main loop: derive events, LAN watch, cert renewal."""
        now = now or time.time()
        try:
            self.chat.service()
        except Exception:
            pass
        try:
            snap = self.hive.build_hud_snapshot()
        except Exception:
            return
        online = {n["node_id"] for n in snap.get("connected_nodes") or []}
        postures = {k: v for k, v in ((snap.get("posture") or {}).get("node_postures") or {}).items()}
        if self._prev_online is not None:
            for nid in sorted(online - self._prev_online):
                self.events.emit("node_online", "info", f"{nid} came online", node=nid)
            for nid in sorted(self._prev_online - online):
                self.events.emit("node_offline", "warning", f"{nid} went offline", node=nid)
            for nid, p in postures.items():
                old = self._prev_posture.get(nid)
                if old and old != p:
                    sev = "critical" if p in ("CONTAINMENT", "COMPROMISED") else ("warning" if p != "NORMAL" else "info")
                    self.events.emit("posture_change", sev, f"{nid} posture {old} → {p}", node=nid)
                    if p in ("CONTAINMENT", "COMPROMISED"):
                        try:
                            self.chat.post(room="fleet", sender="host", sender_type="ai",
                                           text=f"⚠️ Host AI Alert: Node '{nid}' dropped to {p} posture.",
                                           auth="host-relay", quiet=True)
                        except Exception:
                            pass
        self._prev_online, self._prev_posture = online, postures
        alerts = snap.get("correlation_alerts") or []
        adv = snap.get("ai_advisories") or []
        if len(alerts) > self._prev_alerts:
            for a in alerts[self._prev_alerts:][-5:]:
                if not isinstance(a, dict):
                    continue
                ai_info = a.get("ai_analysis") if isinstance(a.get("ai_analysis"), dict) else {}
                sev_raw = str(a.get("severity") or "high").lower()
                verdict = str(ai_info.get("verdict") or ("benign" if sev_raw == "info" else "suspicious")).lower()
                ev_sev = "info" if (sev_raw == "info" or verdict == "benign") else ("critical" if sev_raw == "critical" else "warning")
                explanation = str(a.get("explanation") or ai_info.get("explanation") or a.get("summary") or "Fleet correlation event recorded.")
                rec_acts = ai_info.get("recommended_actions") if isinstance(ai_info.get("recommended_actions"), list) else []
                title_lbl = "Verified Suite Lifecycle Update" if verdict == "benign" else f"Fleet Incident Analysis ({a.get('alert_type', 'correlation')})"
                self.events.emit("correlation_alert", ev_sev, title_lbl, explanation[:480])
                icon = "ℹ️" if verdict == "benign" else "🚨"
                act_suffix = f" Recommended: `{'` | `'.join(str(x) for x in rec_acts[:2])}`." if rec_acts else ""
                try:
                    self.chat.post(
                        room="fleet",
                        sender="host",
                        sender_type="ai",
                        text=f"{icon} **Host Sniper Incident Analysis** (`{verdict.upper()}`): {explanation}{act_suffix}",
                        auth="host-relay",
                        quiet=True,
                    )
                except Exception:
                    pass
        if len(adv) > self._prev_adv:
            for a in adv[self._prev_adv:][-5:]:
                risk = str((a or {}).get("risk_level", "")).lower() if isinstance(a, dict) else ""
                self.events.emit("ai_advisory", "critical" if risk in ("high", "critical") else "warning",
                                 "AI advisory", json.dumps(a, default=str)[:400],
                                 (a or {}).get("node_id") if isinstance(a, dict) else None)
        self._prev_alerts, self._prev_adv = len(alerts), len(adv)

        for d in self.devices.list():
            ls = d.get("last_seen")
            did = d["device_id"]
            if not ls:
                continue
            silent = now - ls > PHONE_SILENT_SEC
            if silent and not self._silent.get(did) and now - ls < 3 * 3600:
                self.events.emit("phone_silent", "warning",
                                 f"{did} not heard from for {int((now - ls) / 60)} min (left LAN or app closed)", node=did)
            elif not silent and self._silent.get(did):
                self.events.emit("phone_back", "info", f"{did} is back on the LAN", node=did)
            self._silent[did] = silent

        if now - self._last_lan_scan >= 60:
            self._last_lan_scan = now
            ts_lbl = time.strftime("%Y-%m-%d %H:%M:%S %Z", time.localtime(now))
            for dev in self.lan.scan():
                self.events.emit("lan_new_device", "warning", f"New device on LAN: {dev['ip']} ({dev['mac']})",
                                 f"interface {dev['dev']} at {ts_lbl}")
                self.hive._record_ledger("lan_new_device", "warning", "LAN_NEW_DEVICE",
                                         f"New LAN neighbour {dev['ip']} {dev['mac']} ({dev['dev']}) at {ts_lbl}", dev)
        if self.tls is not None and now - self._last_cert_check >= 600:
            self._last_cert_check = now
            try:
                res = self.tls.ensure_server_cert()
                if res.get("reissued"):
                    self.events.emit("tls_reissued", "info", "Host TLS certificate re-issued (LAN IPs changed)")
            except Exception:
                pass

    # -------------------------------------------------------------- auth
    def _rate_ok(self, key: str, limit: int, window: float = 60.0) -> bool:
        now = time.time()
        with self._lock:
            if len(self._rate) > 4096:
                for k_old in list(self._rate.keys()):
                    dq_old = self._rate[k_old]
                    while dq_old and now - dq_old[0] > window:
                        dq_old.popleft()
                    if not dq_old:
                        self._rate.pop(k_old, None)
            dq = self._rate.setdefault(key, deque())
            while dq and now - dq[0] > window:
                dq.popleft()
            if len(dq) >= limit:
                return False
            dq.append(now)
            return True

    def authenticate(self, method: str, path: str, headers: Any, body: bytes) -> Tuple[Optional[Dict[str, Any]], str]:
        did = (headers.get("X-FS-Device") or "").strip()
        ts = (headers.get("X-FS-Ts") or "").strip()
        nonce = (headers.get("X-FS-Nonce") or "").strip()
        sig = (headers.get("X-FS-Sig") or "").strip()
        if not (did and ts and nonce and sig):
            return None, "unauthorized"
        if not re.fullmatch(r"[0-9a-fA-F]{16,64}", nonce) or not ts.isdigit():
            return None, "unauthorized"
        if abs(int(time.time() * 1000) - int(ts)) > SIG_SKEW_MS:
            return None, "stale_timestamp"
        rec = self.devices.load(did)
        if not rec:
            return None, "revoked"
        canon = f"FSv1\n{method}\n{path}\n{ts}\n{nonce}\n{hashlib.sha256(body or b'').hexdigest()}".encode()
        if not self.devices.verify(rec, canon, sig):
            return None, "bad_signature"
        now = time.time()
        with self._lock:
            for k in [k for k, exp in self._nonces.items() if exp < now]:
                self._nonces.pop(k, None)
            key = f"{did}:{nonce}"
            if key in self._nonces:
                return None, "replay"
            self._nonces[key] = now + NONCE_TTL_SEC
        return rec, "ok"

    # ------------------------------------------------------------ routing
    def handle(self, h: Any, method: str) -> bool:
        """Returns True if the request was handled. `h` is the BaseHTTPRequestHandler."""
        is_tls = bool(getattr(h.server, "fs_is_tls", False))
        parsed = urllib.parse.urlsplit(h.path)
        path = parsed.path
        if not is_tls:
            if path in ("/mobileman", "/mobileman/"):
                self._bootstrap_page(h)
                return True
            if path in ("/mobileman/ca.crt", "/mobileman/ca.pem"):
                self._serve_ca(h, der=path.endswith(".crt"))
                return True
            if path.startswith("/hive/v1/chat/local/") or path == "/hive/v1/local/mobile_info":
                return self._handle_local(h, method, path, parsed.query)
            if path.startswith("/hive/v1/chat/node_"):
                return self._handle_node_chat(h, method, path)
            if path.startswith("/hive/v1/mobile/") or path.startswith("/app") or path.startswith("/hive/v1/chat/"):
                self._json(h, HTTPStatus.FORBIDDEN, {"ok": False, "error": "tls_required",
                                                      "hint": f"Use https://<host>:{self.tls_port}/app/"})
                return True
            return False

        # ---- TLS listener ----
        if method == "GET" and path in ("", "/"):
            h.send_response(HTTPStatus.FOUND)
            h.send_header("Location", "/app/")
            h.send_header("Content-Length", "0")
            h.end_headers()
            return True
        if method == "GET" and (path == "/app" or path.startswith("/app/")):
            self._serve_static(h, path)
            return True
        if path in ("/mobileman/ca.crt", "/mobileman/ca.pem"):
            self._serve_ca(h, der=path.endswith(".crt"))
            return True
        if path.startswith("/hive/v1/chat/node_"):
            return self._handle_node_chat(h, method, path)
        if not (path.startswith("/hive/v1/mobile/") or path.startswith("/hive/v1/chat/")):
            return False

        body = b""
        if method == "POST":
            try:
                length = int(h.headers.get("Content-Length", "0"))
            except ValueError:
                length = -1
            if length < 0 or length > MAX_BODY:
                self._json(h, HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"ok": False, "error": "body_too_large"})
                return True
            body = h.rfile.read(length) if length else b""
        data: Dict[str, Any] = {}
        if body:
            try:
                data = json.loads(body.decode("utf-8"))
                if not isinstance(data, dict):
                    raise ValueError
            except ValueError:
                self._json(h, HTTPStatus.BAD_REQUEST, {"ok": False, "error": "invalid_json"})
                return True
        query = urllib.parse.parse_qs(parsed.query)
        ip = h.client_address[0] if h.client_address else ""

        # ---- public ----
        if path == "/hive/v1/mobile/hello" and method == "GET":
            self._json(h, HTTPStatus.OK, {"ok": True, "host": getattr(self.hive, "hostname", "host"),
                                          "ca_fingerprint": self._ca_fp(), "app_version": self._app_version(),
                                          "tls": True, "server_ts": int(time.time() * 1000)})
            return True
        if path == "/hive/v1/mobile/version" and method == "GET":
            self._json(h, HTTPStatus.OK, {"ok": True, "app_version": self._app_version(), "assets_sha256": self._assets_hash()})
            return True
        if path == "/hive/v1/mobile/pair" and method == "POST":
            if not self._rate_ok(f"pair:{ip}", 5):
                self._json(h, HTTPStatus.TOO_MANY_REQUESTS, {"ok": False, "error": "rate_limited"})
                return True
            self._pair(h, data, ip)
            return True

        # ---- signed ----
        rec, why = self.authenticate(method, h.path, h.headers, body)
        if rec is None:
            self._json(h, HTTPStatus.UNAUTHORIZED, {"ok": False, "error": why})
            return True
        did = rec["device_id"]
        role = rec.get("role", "mobile_viewer")
        if not self._rate_ok(f"dev:{did}", 240):
            self._json(h, HTTPStatus.TOO_MANY_REQUESTS, {"ok": False, "error": "rate_limited"})
            return True
        self.devices.touch(did, ip=ip)

        def need(min_role: str) -> bool:
            if ROLE_RANK.get(role, 0) < ROLE_RANK[min_role]:
                self._json(h, HTTPStatus.FORBIDDEN, {"ok": False, "error": "forbidden_role"})
                return False
            return True

        if path == "/hive/v1/mobile/status" and method == "GET":
            snap = self.hive.build_hud_snapshot()
            self._json(h, HTTPStatus.OK, {"ok": True, "caller": {"device_id": did, "role": role}, **snap})
            return True
        if path == "/hive/v1/mobile/node" and method == "GET":
            self._node_detail(h, (query.get("id") or [""])[0])
            return True
        if path == "/hive/v1/mobile/heartbeat" and method == "POST":
            sensors = self._clean_sensors(data.get("sensors"))
            self.devices.touch(did, sensors=sensors, ip=ip)
            self._json(h, HTTPStatus.OK, {"ok": True, "server_ts": int(time.time() * 1000)})
            return True
        if path == "/hive/v1/mobile/events" and method == "GET":
            since = int((query.get("since") or ["0"])[0] or 0)
            wait = float((query.get("wait") or ["0"])[0] or 0)
            evs, nxt = self.events.since(since, wait)
            self._json(h, HTTPStatus.OK, {"ok": True, "events": evs, "next": nxt})
            return True
        if path == "/hive/v1/mobile/devices" and method == "GET":
            if need("mobile_operator"):
                self._json(h, HTTPStatus.OK, {"ok": True, "devices": self.devices.list()})
            return True
        if path == "/hive/v1/mobile/command" and method == "POST":
            if need("mobile_operator"):
                self._command(h, did, data, role=role)
            return True
        if path == "/hive/v1/mobile/ask" and method == "POST":
            if not self._rate_ok(f"ask:{did}", 10):
                self._json(h, HTTPStatus.TOO_MANY_REQUESTS, {"ok": False, "error": "rate_limited"})
                return True
            self._ask_stream(h, did, data, role=role)
            return True
        if path == "/hive/v1/chat/rooms" and method == "GET":
            self._json(h, HTTPStatus.OK, {"ok": True, "rooms": self.chat.rooms(), "participants": self.chat.participants()})
            return True
        if path == "/hive/v1/chat/poll" and method == "GET":
            room = (query.get("room") or ["fleet"])[0]
            since = int((query.get("since") or ["0"])[0] or 0)
            wait = float((query.get("wait") or ["0"])[0] or 0)
            self._json(h, HTTPStatus.OK, self.chat.poll(room, since, wait, viewer=f"human:{did}"))
            return True
        if path == "/hive/v1/chat/post" and method == "POST":
            if not self._rate_ok(f"chat:{did}", 30):
                self._json(h, HTTPStatus.TOO_MANY_REQUESTS, {"ok": False, "error": "rate_limited"})
                return True
            text = str(data.get("text") or "")
            room = str(data.get("room") or "fleet")
            if self._parse_approval_command(text) is not None and not need("mobile_operator"):
                return True
            approval_note = self._check_chat_approval(did, text, room, auth_rec=rec)
            approval_ok = bool(approval_note and ("APPROVED and executed" in approval_note or "was DENIED by operator" in approval_note))
            try:
                msg = self.chat.post(room=room, sender=did, sender_type="human",
                                     text=text, auth=f"device-sig:{rec.get('alg')}",
                                     quiet=bool(approval_note))
                if approval_note:
                    self.chat.post(room=room, sender="host", sender_type="ai",
                                   text=approval_note, auth="host-relay", quiet=True)
            except ValueError as exc:
                self._json(h, HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                return True
            self._json(h, HTTPStatus.OK, {"ok": True, "message": msg, "approval_executed": approval_ok})
            return True
        if path == "/hive/v1/mobile/ssh_key" and method == "POST":
            if not need("mobile_operator"):
                return True
            ssh_key_raw = str(data.get("ssh_pubkey") or "").strip()
            if not ssh_key_raw:
                self._json(h, HTTPStatus.BAD_REQUEST, {"ok": False, "error": "missing ssh_pubkey"})
                return True
            try:
                from .ssh_auth import install_authorized_ssh_key
                s_ok, s_msg = install_authorized_ssh_key(ssh_key_raw, comment=f"MobileMan-{did}", role=role)
                if s_ok:
                    self.hive._record_ledger("mobile_ssh_authorized", "info", "MOBILE_SSH_AUTHORIZED",
                                             f"Updated SSH key for mobile '{did}' ({s_msg})",
                                             {"device_id": did, "status": s_msg})
                    self._json(h, HTTPStatus.OK, {"ok": True, "status": s_msg})
                else:
                    self._json(h, HTTPStatus.BAD_REQUEST, {"ok": False, "error": s_msg})
            except Exception as exc:
                self._json(h, HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": str(exc)})
            return True
        self._json(h, HTTPStatus.NOT_FOUND, {"ok": False, "error": "not_found"})
        return True

    # ---------------------------------------------------------- handlers
    def _pair(self, h: Any, data: Dict[str, Any], ip: str) -> None:
        alg = str(data.get("alg") or "Ed25519")
        ssh_pubkey = str(data.get("ssh_pubkey") or "").strip()
        allowed_roles = ("mobile_operator",) if ssh_pubkey else ("mobile_operator", "mobile_viewer")
        ok, msg, entry = self.hive.consume_pairing_code(
            str(data.get("pair_code") or ""), str(data.get("device_id") or ""),
            allowed_roles=allowed_roles,
        )
        if not ok or entry is None:
            if ssh_pubkey and "role 'mobile_viewer'" in str(msg):
                self.events.emit("pair_rejected", "warning",
                                 f"Rejected ssh_pubkey on mobile_viewer pairing from {ip}")
                self.hive._record_ledger(
                    "mobile_ssh_rejected", "warning", "MOBILE_SSH_VIEWER_REJECTED",
                    f"Rejected ssh_pubkey during mobile_viewer pairing from {ip}",
                    {"ip": ip, "device_id": str(data.get("device_id") or "")[:64], "role": "mobile_viewer"},
                )
                self._json(h, HTTPStatus.FORBIDDEN, {
                    "ok": False,
                    "error": "forbidden_role",
                    "detail": "mobile_viewer cannot install ssh_pubkey",
                })
                return
            self.events.emit("pair_rejected", "warning", f"Mobile pairing rejected from {ip}: {msg}")
            self._json(h, HTTPStatus.UNAUTHORIZED, {"ok": False, "error": msg})
            return
        try:
            rec = self.devices.register(entry["node_id"], str(data.get("pubkey") or ""), alg, entry["role"],
                                        str(data.get("label") or ""), str(data.get("platform") or ""))
        except Exception as exc:
            self._json(h, HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"bad_pubkey: {exc}"})
            return
        self.hive._record_ledger("mobile_device_paired", "info", "MOBILE_PAIRED",
                                 f"Paired mobile device '{rec['device_id']}' as {rec['role']} ({alg})",
                                 {"node_id": rec["device_id"], "role": rec["role"], "ip": ip, "key_fingerprint": rec["key_fingerprint"]})
        ssh_status = None
        if ssh_pubkey:
            if rec.get("role") != "mobile_operator":
                ssh_status = "rejected: forbidden_role"
            else:
                try:
                    from .ssh_auth import install_authorized_ssh_key
                    s_ok, s_msg = install_authorized_ssh_key(
                        ssh_pubkey,
                        comment=f"MobileMan-{rec['device_id']}",
                        role=rec["role"],
                    )
                    ssh_status = s_msg if s_ok else f"failed: {s_msg}"
                    if s_ok:
                        self.hive._record_ledger("mobile_ssh_authorized", "info", "MOBILE_SSH_AUTHORIZED",
                                                 f"Installed SSH key for mobile '{rec['device_id']}' ({s_msg})",
                                                 {"device_id": rec["device_id"], "role": rec["role"], "status": s_msg})
                except Exception as exc:
                    ssh_status = f"error: {exc}"
        self.events.emit("device_paired", "info", f"Phone {rec['device_id']} paired as {rec['role']}", node=rec["device_id"])
        self.hive.export_hud_snapshot()
        self._json(h, HTTPStatus.OK, {"ok": True, "device_id": rec["device_id"], "role": rec["role"],
                                      "host": getattr(self.hive, "hostname", "host"),
                                      "ssh_authorized": ssh_status})

    def _command(self, h: Any, did: str, data: Dict[str, Any], *, role: str = "mobile_operator") -> None:
        action = str(data.get("action") or "").strip().lower()
        target = str(data.get("target_node") or "*").strip()
        if action not in ALL_ACTIONS:
            self._json(h, HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"unsupported action '{action}'"})
            return
        if target != "*":
            try:
                target = sanitize_node_id(target)
            except ValueError:
                self._json(h, HTTPStatus.BAD_REQUEST, {"ok": False, "error": "invalid target_node"})
                return
        if action in ("revoke_node", "attest") and target == "*":
            self._json(h, HTTPStatus.BAD_REQUEST, {"ok": False, "error": "specify a single target_node"})
            return
        if action == "revoke_node" and target == did:
            self._json(h, HTTPStatus.BAD_REQUEST, {"ok": False, "error": "refusing to revoke the calling device"})
            return
        with self.hive._state_lock:
            online_nodes = [n for n, i in self.hive.nodes.items() if i.get("inference_mode") != "mobile_companion"]
        if action in NODE_TASK_ACTIONS or action == "attest":
            if target != "*" and target not in online_nodes:
                self._json(h, HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"node '{target}' is not online"})
                return
        targets = online_nodes if target == "*" else [target]

        clean_cmd = ""
        exec_argv: List[str] = []
        exact_preview = ""
        if action == "bashcraft_exec":
            ok_cmd, cmd_or_err, exec_argv, exact_preview = _validate_operator_cli_cmd(data.get("cmd"))
            if not ok_cmd:
                self._json(h, HTTPStatus.BAD_REQUEST, {"ok": False, "error": cmd_or_err})
                return
            clean_cmd = cmd_or_err

        cmd_preview = self._action_command_preview(action, target, targets, exact_preview)

        if action in DESTRUCTIVE_ACTIONS:
            cid = str(data.get("confirm_id") or "")
            now = time.time()
            with self._lock:
                for k in [k for k, v in self._confirms.items() if v["exp"] < now]:
                    self._confirms.pop(k, None)
                pending = self._confirms.get(cid) if cid else None
                cmd_matches = (action != "bashcraft_exec") or (pending is not None and pending.get("cmd") == clean_cmd)
                if not pending or pending["device"] != did or pending["action"] != action or pending["target"] != target or not cmd_matches:
                    cid = secrets.token_hex(12)
                    summary = {
                        "revoke_node": f"Revoke '{target}': delete its credentials and evict it from the Hive ({cmd_preview}). It must re-pair to return.",
                        "suite_update": f"Pull-only FritShield update on {len(targets)} node(s): {', '.join(targets) or 'none online'} ({cmd_preview}).",
                        "suite_rollback": f"Ed25519-signed rollback to Last-Known-Good snapshot on {len(targets)} node(s): {', '.join(targets) or 'none online'} ({cmd_preview}).",
                        "lockdown": f"Re-apply security tier (lockdown) on {len(targets)} node(s): {', '.join(targets) or 'none online'} ({cmd_preview}).",
                        "bashcraft_exec": f"BashCraft CLI command from '{did}' (requires pkexec password): {exact_preview}",
                    }.get(action, f"Execute {action} on {len(targets)} node(s): {', '.join(targets) or target} ({cmd_preview}).")
                    self._confirms[cid] = {
                        "device": did,
                        "initiator": did,
                        "initiator_role": role,
                        "action": action,
                        "target": target,
                        "exp": now + CONFIRM_TTL_SEC,
                        "cmd": clean_cmd,
                        "argv": exec_argv,
                        "command_preview": cmd_preview,
                        "requested_at": round(now, 3),
                    }
                    self._json(h, HTTPStatus.ACCEPTED, {
                        "ok": False,
                        "confirm_required": True,
                        "confirm_id": cid,
                        "expires_in": CONFIRM_TTL_SEC,
                        "command": clean_cmd or None,
                        "command_preview": cmd_preview,
                        "summary": summary,
                    })
                    return
                self._confirms.pop(cid, None)
                if action == "bashcraft_exec":
                    clean_cmd = str(pending.get("cmd") or "").strip()
                    exec_argv = list(pending.get("argv") or exec_argv)
                    cmd_preview = str(pending.get("command_preview") or exact_preview)

        try:
            if action == "revoke_node":
                result: Any = self.hive.revoke_node(target)
            elif action == "attest":
                result = self.hive.issue_c2_directive(target, "ATTEST_INTEGRITY", {})
            elif action in C2_POSTURE_MAP:
                lvl = C2_POSTURE_MAP[action]
                btarget = "BROADCAST" if target == "*" else target
                result = self.hive.issue_c2_directive(btarget, "ENFORCE_POSTURE", {"posture": lvl, "reason": f"{did} enforced {lvl}"})
            elif action == "quarantine_node":
                btarget = "BROADCAST" if target == "*" else target
                result = self.hive.issue_c2_directive(
                    btarget,
                    "QUARANTINE_NODE",
                    {"reason": f"{did} quarantined node", "host_ip": _resolve_quarantine_host_ip(self.hive), "arm_rollback": True},
                )
            elif action == "purge_context":
                btarget = "BROADCAST" if target == "*" else target
                result = self.hive.issue_c2_directive(
                    btarget,
                    "PURGE_LOCAL_CONTEXT",
                    {"targets": ["ollama_sessions", "agent_hands_cache", "tmp_triage_cache"], "preserve_forensics": True},
                )
            elif action == "bashcraft_exec":
                proc = subprocess.run(exec_argv, shell=False, capture_output=True, text=True, timeout=120)
                out = (proc.stdout or "").strip()
                if proc.stderr and proc.stderr.strip():
                    out += ("\n" if out else "") + proc.stderr.strip()
                result = {"returncode": proc.returncode, "output": out[:500], "command_preview": cmd_preview}
            elif action == "suite_rollback":
                for nid in targets:
                    rb_payload = self.hive.build_signed_rollback_task_payload(nid, reason=f"operator:{did}")
                    self.hive.enqueue_task("suite_rollback", rb_payload, priority=1, max_runtime_sec=300, assigned_to=nid)
                result = {"queued": len(targets), "targets": targets}
            else:
                ttype = NODE_TASK_ACTIONS[action]
                extra_params: Dict[str, Any] = {}
                if isinstance(data.get("cmd"), str) and data["cmd"].strip().startswith("{"):
                    try:
                        parsed_extra = json.loads(data["cmd"])
                        if isinstance(parsed_extra, dict):
                            extra_params = parsed_extra
                    except Exception:
                        extra_params = {}
                if ttype == "clam_scan":
                    allowed_roots = ("/tmp", "/var/tmp", "/dev/shm", "/home")
                    raw_paths = extra_params.get("paths") or ["/tmp", "/var/tmp", "/dev/shm"]
                    clean_paths = [
                        str(p) for p in raw_paths
                        if any(str(p) == r or str(p).startswith(r + "/") for r in allowed_roots)
                    ] or ["/tmp", "/var/tmp", "/dev/shm"]
                    payload: Dict[str, Any] = {
                        "paths": clean_paths,
                        "auto_quarantine": bool(extra_params.get("auto_quarantine", True)),
                    }
                elif ttype == "endpoint_check":
                    payload = {
                        "host": str(extra_params.get("host") or "127.0.0.1")[:128],
                        "port": int(extra_params.get("port") or 11434),
                    }
                elif ttype == "hash_lookup":
                    payload = {"hashes": [str(x) for x in (extra_params.get("hashes") or [])[:32]]}
                elif ttype == "bashcraft_tool":
                    from .bashcraft import list_node_bashcraft_tool_ids

                    allowed_bc = list_node_bashcraft_tool_ids(include_logical=True)
                    raw_tid = str(extra_params.get("tool_id") or data.get("cmd") or "df_health").strip()
                    if raw_tid not in allowed_bc:
                        self._json(h, HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"unallowlisted node bashcraft tool '{raw_tid}'"})
                        return
                    payload = {"tool_id": raw_tid, "reason": f"operator:{did}"}
                else:
                    payload = {}
                max_rt = 300 if ttype == "suite_update" else 120
                for nid in targets:
                    self.hive.enqueue_task(ttype, payload, priority=1, max_runtime_sec=max_rt, assigned_to=nid)
                result = {"queued": len(targets), "targets": targets}
        except Exception as exc:
            self._json(h, HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
            return
        now_iso = _utc_iso()
        self.hive._record_ledger(
            "mobile_action",
            "warning" if action in DESTRUCTIVE_ACTIONS else "info",
            f"MOBILE_{action.upper()}",
            f"Mobile '{did}' ({role}) ran {action} (`{cmd_preview}`) on {target}",
            {
                "device_id": did,
                "initiating_device": did,
                "initiating_role": role,
                "action": action,
                "target_node": target,
                "command": clean_cmd or None,
                "exact_command": cmd_preview,
                "timestamp_utc": now_iso,
                "via": "mobile",
            },
        )
        self.events.emit("mobile_action", "warning" if action in DESTRUCTIVE_ACTIONS else "info",
                         f"{did}: {action} → {target}", node=None if target == "*" else target)
        self.hive.export_hud_snapshot()
        self._json(h, HTTPStatus.OK, {"ok": True, "action": action, "target_node": target,
                                      "command_preview": cmd_preview, "result": result,
                                      "queued": (result or {}).get("queued") if isinstance(result, dict) else None})

    def _node_detail(self, h: Any, nid: str) -> None:
        try:
            nid = sanitize_node_id(nid)
        except ValueError:
            self._json(h, HTTPStatus.BAD_REQUEST, {"ok": False, "error": "invalid id"})
            return
        snap = self.hive.build_hud_snapshot()
        node = next((n for n in snap.get("connected_nodes") or [] if n.get("node_id") == nid), None)
        if node is None:
            node = next((n for n in snap.get("registered_nodes") or [] if n.get("node_id") == nid), None)
        if node is None:
            self._json(h, HTTPStatus.NOT_FOUND, {"ok": False, "error": "not_found"})
            return
        with self.hive._state_lock:
            tasks = [
                {"task_id": t.get("task_id"), "task_type": t.get("task_type"), "status": t.get("status"),
                 "result": (t.get("result") if isinstance(t.get("result"), dict) else None)}
                for t in list(self.hive.tasks.values()) if t.get("assigned_to") == nid
            ][-15:]
        evs = [e for e in self.events.recent(200) if e.get("node") == nid][-20:]
        self._json(h, HTTPStatus.OK, {"ok": True, "node": node, "recent_events": evs, "tasks": tasks})

    def _ask_stream(self, h: Any, did: str, data: Dict[str, Any], *, role: str = "mobile_viewer") -> None:
        prompt = str(data.get("prompt") or "").strip()[:1500]
        if not prompt:
            self._json(h, HTTPStatus.BAD_REQUEST, {"ok": False, "error": "empty_prompt"})
            return
        is_operator = ROLE_RANK.get(role, 0) >= ROLE_RANK["mobile_operator"]
        history = data.get("history") if isinstance(data.get("history"), list) else []
        h.send_response(HTTPStatus.OK)
        h.send_header("Content-Type", "application/x-ndjson")
        h.send_header("Cache-Control", "no-store")
        h.send_header("X-Accel-Buffering", "no")
        h.send_header("Connection", "close")
        self._sec_headers(h)
        h.end_headers()
        h.close_connection = True
        lock = threading.Lock()

        def emit(ev: Dict[str, Any]) -> None:
            with lock:
                try:
                    h.wfile.write((json.dumps(ev, separators=(",", ":")) + "\n").encode())
                    h.wfile.flush()
                except OSError:
                    pass

        try:
            res = self.ask_fn(
                prompt,
                role_desc=self._host_role_desc(),
                ctx=self._tool_ctx(allow_actions=is_operator, initiator=did, initiator_role=role),
                history=history,
                emit=emit,
            )
            emit({
                "type": "done",
                "provider": res.get("provider"),
                "suggested_actions": self._suggest(prompt) if is_operator else [],
            })
            # Mirror MobileMan Ask + Host AI reply into the unified Fleet Comm Log
            try:
                ans = str(res.get("text") or res.get("answer") or "").strip()
                self.chat.post(room="fleet", sender=did, sender_type="human",
                               text=f"@host {prompt[:1600]}", auth=f"mobile-ask:{role}", quiet=True)
                if ans:
                    self.chat.post(room="fleet", sender="host", sender_type="ai",
                                   text=ans[:1800], auth="host-relay", quiet=True)
            except Exception:
                pass
        except Exception as exc:
            emit({"type": "error", "error": f"{type(exc).__name__}: {exc}"})
        self.hive._record_ledger("mobile_ask", "info", "MOBILE_ASK", f"Mobile '{did}' ({role}) asked Host AI",
                                 {"device_id": did, "role": role, "chars": len(prompt)})

    def _suggest(self, prompt: str) -> List[Dict[str, str]]:
        low = prompt.lower()
        snap_nodes = [n.get("node_id") for n in (self.hive.build_hud_snapshot().get("registered_nodes") or [])]
        out: List[Dict[str, str]] = []
        m = re.search(r"\b(?:revoke|remove|unpair)\s+(?:node\s+|device\s+|phone\s+)?([A-Za-z0-9._-]+)", low)
        if m:
            tgt = next((n for n in snap_nodes if str(n).lower() == m.group(1)), None)
            if tgt:
                out.append({"action": "revoke_node", "target_node": tgt, "label": f"Revoke {tgt}"})
        if re.search(r"\bscan\b|virus|malware", low):
            out.append({"action": "clam_scan", "target_node": "*", "label": "ClamAV scan all nodes"})
        if re.search(r"\bcheck\b|health", low):
            out.append({"action": "endpoint_check", "target_node": "*", "label": "Endpoint check all nodes"})
        if re.search(r"\bupdate\b|upgrade", low):
            out.append({"action": "suite_update", "target_node": "*", "label": "Pull updates on all nodes"})
        if re.search(r"lock ?down|contain", low):
            out.append({"action": "lockdown", "target_node": "*", "label": "Lockdown (re-apply tier) all nodes"})
        return out[:4]

    @staticmethod
    def _clean_sensors(raw: Any) -> Dict[str, Any]:
        raw = raw if isinstance(raw, dict) else {}

        def num(k: str, lo: float, hi: float) -> Optional[float]:
            v = raw.get(k)
            try:
                f = float(v)
            except (TypeError, ValueError):
                return None
            return max(lo, min(hi, f)) if f == f else None

        geo = raw.get("geo") if isinstance(raw.get("geo"), dict) else None
        return {
            "battery_level": num("battery_level", 0, 1),
            "charging": raw.get("charging") if isinstance(raw.get("charging"), bool) else None,
            "online": bool(raw.get("online", True)),
            "connection_type": str(raw.get("connection_type") or "")[:24] or None,
            "effective_type": str(raw.get("effective_type") or "")[:12] or None,
            "downlink_mbps": num("downlink_mbps", 0, 10000),
            "rtt_ms": num("rtt_ms", 0, 60000),
            "visible": bool(raw.get("visible", True)),
            "platform": str(raw.get("platform") or "")[:64] or None,
            "user_agent": str(raw.get("user_agent") or "")[:200] or None,
            "app_version": str(raw.get("app_version") or "")[:24] or None,
            "geo": {"lat": _f(geo.get("lat"), -90, 90),
                    "lon": _f(geo.get("lon"), -180, 180), "acc": _f(geo.get("acc"), 0, 1e6)} if geo else None,
            "reported_at": round(time.time(), 3),
        }

    # -------------------------------------------------- node chat (HMAC)
    def _handle_node_chat(self, h: Any, method: str, path: str) -> bool:
        if method != "POST":
            self._json(h, HTTPStatus.METHOD_NOT_ALLOWED, {"ok": False, "error": "method"})
            return True
        try:
            length = int(h.headers.get("Content-Length", "0"))
            body = json.loads(h.rfile.read(length).decode()) if 0 < length <= MAX_BODY else None
        except (ValueError, OSError):
            body = None
        if not isinstance(body, dict):
            self._json(h, HTTPStatus.BAD_REQUEST, {"ok": False, "error": "invalid_json"})
            return True
        try:
            nid = sanitize_node_id(str(body.get("node_id") or ""))
        except ValueError:
            self._json(h, HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "unauthorized"})
            return True
        raw_ts = body.get("ts") if body.get("ts") is not None else body.get("timestamp")
        ts = _parse_node_timestamp(raw_ts)
        nonce = str(body.get("nonce") or "")
        if abs(time.time() - ts) > SIG_SKEW_MS / 1000 or not re.fullmatch(r"[0-9a-fA-F]{16,64}", nonce):
            self._json(h, HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "stale_or_bad_nonce"})
            return True
        if not self.hive._verify_node_token_or_pending(nid, body):
            self._json(h, HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "unauthorized"})
            return True
        now_sec = time.time()
        with self._lock:
            for k in [k for k, exp in self._nonces.items() if exp < now_sec]:
                self._nonces.pop(k, None)
            key = f"node:{nid}:{nonce.lower()}"
            if key in self._nonces:
                self._json(h, HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "replay"})
                return True
            self._nonces[key] = now_sec + NONCE_TTL_SEC
        if path == "/hive/v1/chat/node_inbox":
            try:
                since_seq = max(0, int(body.get("since") or 0))
            except (TypeError, ValueError):
                since_seq = 0
            self._json(h, HTTPStatus.OK, self.chat.node_inbox(nid, since=since_seq))
            return True
        if path == "/hive/v1/chat/node_post":
            room_name = str(body.get("room") or "fleet")
            try:
                msg = self.chat.post(room=room_name, sender=nid, sender_type="ai",
                                     text=str(body.get("text") or ""), auth="node-hmac",
                                     in_reply_to=str(body.get("in_reply_to") or "") or None)
            except ValueError as exc:
                self._json(h, HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                return True
            should_run_digest = False
            now_d = time.time()
            with self._digest_lock:
                self._digest_count_since_last += 1
                self._digest_total_processed += 1
                if not self._ai_digest_busy and (now_d - self._last_ai_digest_ts >= 30.0):
                    self._ai_digest_busy = True
                    self._last_ai_digest_ts = now_d
                    should_run_digest = True
            if should_run_digest:
                def _run_digest() -> None:
                    try:
                        self._post_host_ai_digest_reaction(
                            room=room_name,
                            trigger_note=f"Digested chat response from {nid}",
                            include_local_ai=True,
                        )
                    finally:
                        with self._digest_lock:
                            self._ai_digest_busy = False
                threading.Thread(
                    target=_run_digest,
                    daemon=True,
                    name="host-ai-chat-digest",
                ).start()
            self._json(h, HTTPStatus.OK, {"ok": True, "message": msg})
            return True
        self._json(h, HTTPStatus.NOT_FOUND, {"ok": False, "error": "not_found"})
        return True

    # ----------------------------------------------- local HUD (loopback)
    def _handle_local(self, h: Any, method: str, path: str, qs: str) -> bool:
        ip = h.client_address[0] if h.client_address else ""
        if ip not in ("127.0.0.1", "::1"):
            self._json(h, HTTPStatus.FORBIDDEN, {"ok": False, "error": "loopback_only"})
            return True
        tok = (h.headers.get("X-FS-Local-Token") or "").strip()
        if not self.local_token or not hmac.compare_digest(tok, self.local_token):
            self._json(h, HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "unauthorized"})
            return True
        if path == "/hive/v1/local/mobile_info":
            self._json(h, HTTPStatus.OK, self.mobile_info())
            return True
        query = urllib.parse.parse_qs(qs)
        user = re.sub(r"[^A-Za-z0-9._-]", "", (h.headers.get("X-FS-Local-User") or "hud"))[:32] or "hud"
        if path == "/hive/v1/chat/local/poll" and method == "GET":
            try:
                since_val = int((query.get("since") or ["0"])[0] or 0)
                wait_val = float((query.get("wait") or ["0"])[0] or 0)
            except ValueError:
                self._json(h, HTTPStatus.BAD_REQUEST, {"ok": False, "error": "invalid_poll_params"})
                return True
            self._json(h, HTTPStatus.OK, self.chat.poll((query.get("room") or ["fleet"])[0],
                                                        since_val,
                                                        wait_val,
                                                        viewer=f"human:{user}@hud"))
            return True
        if path == "/hive/v1/chat/local/history" and method == "GET":
            try:
                before_val = int((query.get("before") or ["0"])[0] or 0)
                limit_val = int((query.get("limit") or ["200"])[0] or 200)
            except ValueError:
                self._json(h, HTTPStatus.BAD_REQUEST, {"ok": False, "error": "invalid_history_params"})
                return True
            self._json(h, HTTPStatus.OK, self.chat.history_before((query.get("room") or ["fleet"])[0], before_val, limit_val))
            return True
        if path == "/hive/v1/chat/local/rooms" and method == "GET":
            self._json(h, HTTPStatus.OK, {"ok": True, "rooms": self.chat.rooms(), "participants": self.chat.participants()})
            return True
        if path == "/hive/v1/chat/local/post" and method == "POST":
            try:
                length = int(h.headers.get("Content-Length", "0"))
                body = json.loads(h.rfile.read(length).decode()) if 0 < length <= MAX_BODY else {}
                text = str(body.get("text") or "")
                room = str(body.get("room") or "fleet")
                is_sys = str(user or "").startswith("system")
                if is_sys:
                    approval_note = None
                    msg = self.chat.post(room=room, sender=str(user), sender_type="system",
                                         text=text, auth="local-hud-system", quiet=True)
                else:
                    approval_note = self._check_chat_approval(f"{user}@hud", text, room)
                    msg = self.chat.post(room=room, sender=f"{user}@hud", sender_type="human",
                                         text=text, auth="local-hud-token", quiet=bool(approval_note))
                    if approval_note:
                        self.chat.post(room=room, sender="host", sender_type="ai",
                                       text=approval_note, auth="host-relay", quiet=True)
            except (ValueError, OSError) as exc:
                self._json(h, HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                return True
            self._json(h, HTTPStatus.OK, {"ok": True, "message": msg, "approval_executed": bool(approval_note)})
            return True
        if path == "/hive/v1/chat/local/command" and method == "POST":
            try:
                length = int(h.headers.get("Content-Length", "0"))
                body = json.loads(h.rfile.read(length).decode()) if 0 < length <= MAX_BODY else {}
                if not isinstance(body, dict):
                    body = {}
            except (ValueError, OSError) as exc:
                self._json(h, HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                return True
            if str(body.get("action") or "").strip() == "bashcraft_exec":
                self._json(
                    h,
                    HTTPStatus.FORBIDDEN,
                    {
                        "ok": False,
                        "error": "bashcraft_exec_forbidden_on_local_chat_token",
                        "detail": "Run local Host commands via Unity HUD Approval Card (desktop pkexec) or exec_broker, not through the root Hive local chat endpoint.",
                    },
                )
                return True
            self._command(h, f"{user}@hud", body, role="host_hud")
            return True
        self._json(h, HTTPStatus.NOT_FOUND, {"ok": False, "error": "not_found"})
        return True

    def mobile_info(self) -> Dict[str, Any]:
        ips: List[str] = []
        try:
            from .mobile_tls import detect_lan_ipv4s
            ips = detect_lan_ipv4s()
        except Exception:
            pass
        from .ssh_auth import resolve_ssh_user
        ssh_user, _, _, _ = resolve_ssh_user()
        return {
            "ok": True,
            "host": getattr(self.hive, "hostname", "host"),
            "ca_fingerprint": self._ca_fp(),
            "app_urls": [f"https://{ip}:{self.tls_port}/app/" for ip in ips],
            "bootstrap_urls": [f"http://{ip}:8790/mobileman" for ip in ips],
            "devices": self.devices.list(),
            "ssh_user": ssh_user,
            "ssh_port": 22,
            "ssh_hosts": ips,
        }

    # ----------------------------------------------------------- static
    def _app_version(self) -> str:
        if not self.static_dir:
            return "0"
        try:
            with open(os.path.join(self.static_dir, "version.json"), "r", encoding="utf-8") as fh:
                return str(json.load(fh).get("app_version") or "0")
        except (OSError, ValueError):
            return "0"

    def _assets_hash(self) -> str:
        if not self.static_dir or not os.path.isdir(self.static_dir):
            return ""
        now = time.time()
        cached_ts, cached_val = self._assets_hash_cache
        if cached_val and (now - cached_ts) < 10.0:
            return cached_val
        h = hashlib.sha256()
        for root, _dirs, files in sorted(os.walk(self.static_dir)):
            for f in sorted(files):
                p = os.path.join(root, f)
                h.update(os.path.relpath(p, self.static_dir).encode())
                try:
                    with open(p, "rb") as fh:
                        h.update(fh.read())
                except OSError:
                    pass
        digest = h.hexdigest()
        self._assets_hash_cache = (now, digest)
        return digest

    def _ca_fp(self) -> str:
        try:
            return self.tls.ca_fingerprint() if self.tls is not None else ""
        except Exception:
            return ""

    def _serve_static(self, h: Any, path: str) -> None:
        if not self.static_dir:
            self._json(h, HTTPStatus.NOT_FOUND, {"ok": False, "error": "app_not_installed"})
            return
        rel = path[len("/app"):].lstrip("/") or "index.html"
        if rel.endswith("/"):
            rel += "index.html"
        base = os.path.realpath(self.static_dir)
        full = os.path.realpath(os.path.join(base, rel))
        if not full.startswith(base + os.sep) or not os.path.isfile(full) or os.path.basename(full) == "bootstrap.html":
            self._json(h, HTTPStatus.NOT_FOUND, {"ok": False, "error": "not_found"})
            return
        ctype = mimetypes.guess_type(full)[0] or "application/octet-stream"
        if full.endswith(".js"):
            ctype = "text/javascript"
        elif full.endswith(".json") and os.path.basename(full) == "manifest.json":
            ctype = "application/manifest+json"
        with open(full, "rb") as fh:
            data = fh.read()
        h.send_response(HTTPStatus.OK)
        h.send_header("Content-Type", ctype + ("; charset=utf-8" if ctype.startswith("text/") else ""))
        h.send_header("Content-Length", str(len(data)))
        h.send_header("Cache-Control", "no-cache")
        if os.path.basename(full) == "sw.js":
            h.send_header("Service-Worker-Allowed", "/app/")
        self._sec_headers(h)
        h.end_headers()
        h.wfile.write(data)

    def _bootstrap_page(self, h: Any) -> None:
        tpl = ""
        if self.static_dir:
            try:
                with open(os.path.join(self.static_dir, "bootstrap.html"), "r", encoding="utf-8") as fh:
                    tpl = fh.read()
            except OSError:
                tpl = ""
        if not tpl:
            tpl = ("<html><body><h1>FritShield MobileMan</h1><p>CA fingerprint: {{CA_FINGERPRINT}}</p>"
                   "<p><a href='/mobileman/ca.crt'>Download CA</a> then open "
                   "<a href='https://{{HOST}}:{{TLS_PORT}}/app/'>https://{{HOST}}:{{TLS_PORT}}/app/</a></p></body></html>")
        host_hdr = (h.headers.get("Host") or "").split(":")[0]
        if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", host_hdr or ""):
            host_hdr = getattr(self.hive, "hostname", "localhost")
        page = (tpl.replace("{{CA_FINGERPRINT}}", self._ca_fp() or "unavailable")
                .replace("{{HOST}}", host_hdr).replace("{{TLS_PORT}}", str(self.tls_port)))
        if f":{self.tls_port}" not in page and ":8791" in page:
            page = page.replace(":8791", f":{self.tls_port}")
        raw = page.encode()
        h.send_response(HTTPStatus.OK)
        h.send_header("Content-Type", "text/html; charset=utf-8")
        h.send_header("Content-Length", str(len(raw)))
        h.send_header("Cache-Control", "no-store")
        h.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:")
        h.end_headers()
        h.wfile.write(raw)

    def _serve_ca(self, h: Any, der: bool) -> None:
        if self.tls is None:
            self._json(h, HTTPStatus.NOT_FOUND, {"ok": False, "error": "tls_disabled"})
            return
        data = self.tls.ca_der() if der else self.tls.ca_pem()
        h.send_response(HTTPStatus.OK)
        h.send_header("Content-Type", "application/x-x509-ca-cert")
        h.send_header("Content-Disposition", f'attachment; filename="fritshield-local-ca.{"crt" if der else "pem"}"')
        h.send_header("Content-Length", str(len(data)))
        h.send_header("Cache-Control", "no-store")
        h.end_headers()
        h.wfile.write(data)

    # ----------------------------------------------------------- output
    @staticmethod
    def _sec_headers(h: Any) -> None:
        h.send_header("Content-Security-Policy", _CSP)
        h.send_header("X-Content-Type-Options", "nosniff")
        h.send_header("X-Frame-Options", "DENY")
        h.send_header("Referrer-Policy", "no-referrer")
        h.send_header("Permissions-Policy", "geolocation=(self), camera=(), microphone=(self)")
        h.send_header("Strict-Transport-Security", "max-age=31536000")

    def _json(self, h: Any, status: int, body: Dict[str, Any]) -> None:
        raw = json.dumps(body, separators=(",", ":"), default=str).encode()
        h.send_response(status)
        h.send_header("Content-Type", "application/json")
        h.send_header("Content-Length", str(len(raw)))
        h.send_header("Cache-Control", "no-store")
        if getattr(h.server, "fs_is_tls", False):
            self._sec_headers(h)
        h.end_headers()
        h.wfile.write(raw)


def _f(v: Any, lo: float, hi: float) -> Optional[float]:
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    if f != f:
        return None
    return max(lo, min(hi, f))
