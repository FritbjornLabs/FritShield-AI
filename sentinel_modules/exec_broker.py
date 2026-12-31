"""
FritShield Small Privileged Execution Broker (P0-2).

Isolates privileged OS mutations behind a small, typed-intent-only broker
accessible over a Unix domain socket with `SO_PEERCRED` peer-credential
verification and mandatory `PolicyApprovalService` single-use decision
consumption.

Key invariants:
- Typed operations ONLY: `restart_unit`, `apply_ufw_rule`, `restore_vault_file`,
  `write_sysctl`, `quarantine_file`, `write_unit_file`.
- Zero shell strings (`shell=False` always), zero arbitrary file paths, zero
  raw config dot-paths.
- Every execution requires a signed, approved, unexpired, nonce-bound,
  single-use `decision_id` from `PolicyApprovalService` (and fails closed if
  global Safe Mode is active).
- Every call gets a `transaction_id` + `decision_id` recorded to the audit sink.
- Unix socket server verifies caller `(pid, uid, gid)` via `SO_PEERCRED`.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import socket
import socketserver
import struct
import subprocess
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from sentinel_modules.policy_service import PolicyApprovalService
from sentinel_modules.security_utils import redact_secrets, redact_secrets_in_obj

BROKER_SCHEMA_VERSION = "1.0"
MAX_BROKER_FRAME_BYTES = 65536
DEFAULT_BROKER_SOCKET = "/run/fritshield/exec-broker.sock"

ALLOWED_BROKER_OPERATIONS = frozenset({
    "restart_unit",
    "apply_ufw_rule",
    "restore_vault_file",
    "write_sysctl",
    "quarantine_file",
    "write_unit_file",
})

ALLOWED_BROKER_UNITS = frozenset({
    "sentinel-healer.service",
    "fritnet-host-hive.service",
    "fritnet-client-ai.service",
    "fritshield-updater.service",
    "ollama.service",
    "auditd.service",
    "clamav-daemon.service",
    "clamav-freshclam.service",
    "ufw.service",
    "ssh.service",
    "sshd.service",
})

ALLOWED_RESTORE_TARGETS = frozenset({
    "/etc/ssh/sshd_config",
    "/etc/hosts",
    "/etc/crontab",
    "/etc/sudoers",
})

ALLOWED_SYSCTL_PREFIXES = (
    "net.ipv4.conf.",
    "net.ipv4.tcp_",
    "net.ipv6.conf.",
    "kernel.kptr_restrict",
    "kernel.dmesg_restrict",
    "kernel.yama.ptrace_scope",
    "fs.protected_hardlinks",
    "fs.protected_symlinks",
    "fs.suid_dumpable",
)

ALLOWED_QUARANTINE_ROOTS = ("/tmp/", "/var/tmp/", "/dev/shm/")

ALLOWED_UNIT_WRITE_RE = re.compile(
    r"^(?:fritshield-[a-z0-9_-]+\.service|fritnet-[a-z0-9_-]+\.service|sentinel-[a-z0-9_-]+\.service|ollama\.service\.d/[0-9]{2}-[a-z0-9_-]+\.conf)$"
)
_SYSCTL_KEY_RE = re.compile(r"^[a-z0-9_.-]{3,96}$")
_SYSCTL_VAL_RE = re.compile(r"^[0-9]{1,8}$")


@dataclass(frozen=True)
class BrokerIntent:
    """Typed, validated privileged operation intent."""
    operation: str
    resource: str
    decision_id: str
    nonce: str
    params: Dict[str, Any] = field(default_factory=dict)
    schema_version: str = BROKER_SCHEMA_VERSION


@dataclass
class BrokerResult:
    ok: bool
    transaction_id: str
    decision_id: str
    operation: str
    resource: str
    status: str
    detail: str
    argv_preview: List[str] = field(default_factory=list)
    peer_uid: Optional[int] = None
    peer_pid: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _default_subprocess_runner(argv: List[str], timeout: int = 15) -> Tuple[int, str, str]:
    res = subprocess.run(argv, shell=False, capture_output=True, text=True, timeout=timeout)
    return res.returncode, res.stdout or "", res.stderr or ""


class PrivilegedExecutionBroker:
    """
    Executes strictly typed, allowlisted privileged operations after verifying
    and consuming a single-use signed decision from `PolicyApprovalService`.
    """

    def __init__(
        self,
        policy_service: PolicyApprovalService,
        *,
        dry_run: bool = False,
        runner: Optional[Callable[[List[str], int], Tuple[int, str, str]]] = None,
        vault_root: str = "/var/lib/sentinel-healer/vault",
        quarantine_dir: str = "/var/lib/fritshield/quarantine",
        quarantine_allowed_roots: Optional[Tuple[str, ...]] = None,
        systemd_unit_dir: str = "/etc/systemd/system",
        sysctl_dropin_path: str = "/etc/sysctl.d/99-fritshield-broker.conf",
        audit_sink: Optional[Any] = None,
    ) -> None:
        self.policy_service = policy_service
        self.dry_run = bool(dry_run)
        self.runner = runner or _default_subprocess_runner
        self.vault_root = str(vault_root)
        self.quarantine_dir = str(quarantine_dir)
        self.quarantine_allowed_roots = quarantine_allowed_roots or ALLOWED_QUARANTINE_ROOTS
        self.systemd_unit_dir = str(systemd_unit_dir)
        self.sysctl_dropin_path = str(sysctl_dropin_path)
        self.audit_sink = audit_sink

    def _emit_audit(self, event_type: str, severity: str, code: str, description: str, metadata: Dict[str, Any]) -> None:
        if self.audit_sink is not None:
            try:
                self.audit_sink(event_type, severity, code, description, redact_secrets_in_obj(metadata))
            except Exception:
                pass

    def _validate_and_plan(self, intent: BrokerIntent) -> Tuple[bool, str, Dict[str, Any]]:
        op = str(intent.operation or "").strip()
        if op not in ALLOWED_BROKER_OPERATIONS:
            return False, f"operation_not_allowlisted:{op}", {}
        res = str(intent.resource or "").strip()
        if not res or "\x00" in res or "\n" in res or ".." in res.split("/"):
            return False, "invalid_resource_path", {}
        params = intent.params if isinstance(intent.params, dict) else {}

        if op == "restart_unit":
            if res not in ALLOWED_BROKER_UNITS:
                return False, f"unit_not_allowlisted:{res}", {}
            return True, "ok", {"argv": ["/usr/bin/systemctl", "restart", res]}

        if op == "apply_ufw_rule":
            action = str(params.get("action") or "deny").strip().lower()
            direction = str(params.get("direction") or "in").strip().lower()
            if action not in ("allow", "deny", "reject"):
                return False, f"invalid_ufw_action:{action}", {}
            if direction not in ("in", "out"):
                return False, f"invalid_ufw_direction:{direction}", {}
            try:
                net = ipaddress.ip_network(res, strict=False)
            except ValueError:
                return False, f"invalid_ufw_cidr:{res}", {}
            argv = ["/usr/sbin/ufw", action, direction, "from", str(net)]
            port = params.get("port")
            if port is not None:
                try:
                    p_int = int(port)
                except (TypeError, ValueError):
                    return False, "invalid_ufw_port", {}
                if not (1 <= p_int <= 65535):
                    return False, "ufw_port_out_of_range", {}
                proto = str(params.get("proto") or "tcp").strip().lower()
                if proto not in ("tcp", "udp"):
                    return False, f"invalid_ufw_proto:{proto}", {}
                argv.extend(["to", "any", "port", str(p_int), "proto", proto])
            return True, "ok", {"argv": argv}

        if op == "restore_vault_file":
            if res not in ALLOWED_RESTORE_TARGETS:
                return False, f"restore_target_not_allowlisted:{res}", {}
            vault_src = Path(self.vault_root) / res.lstrip("/")
            if vault_src.is_symlink() or not vault_src.is_file():
                return False, f"vault_backup_missing_or_symlink:{vault_src}", {}
            if Path(res).is_symlink():
                return False, f"refusing_symlink_target:{res}", {}
            return True, "ok", {"vault_src": str(vault_src), "target": res}

        if op == "write_sysctl":
            if not _SYSCTL_KEY_RE.fullmatch(res) or not any(res.startswith(p) for p in ALLOWED_SYSCTL_PREFIXES):
                return False, f"sysctl_key_not_allowlisted:{res}", {}
            val = str(params.get("value", "")).strip()
            if not _SYSCTL_VAL_RE.fullmatch(val):
                return False, f"invalid_sysctl_value:{val}", {}
            return True, "ok", {"key": res, "value": val, "argv": ["/usr/sbin/sysctl", "-w", f"{res}={val}"]}

        if op == "quarantine_file":
            p = Path(res)
            if p.is_symlink():
                return False, f"refusing_symlink_quarantine:{res}", {}
            resolved = str(p.resolve())
            if not any(resolved.startswith(r) for r in self.quarantine_allowed_roots):
                return False, f"quarantine_path_outside_allowed_roots:{resolved}", {}
            if not p.is_file():
                return False, f"quarantine_file_not_found:{resolved}", {}
            return True, "ok", {"source": resolved}

        if op == "write_unit_file":
            if not ALLOWED_UNIT_WRITE_RE.fullmatch(res):
                return False, f"unit_write_target_not_allowlisted:{res}", {}
            content = str(params.get("content") or "")
            if not content or len(content) > 16384 or "\x00" in content:
                return False, "invalid_unit_content", {}
            # Schema-validate systemd drop-in lines: forbid Exec* command injection and LD_PRELOAD
            _ALLOWED_DROPIN_KEYS = frozenset({
                "Environment", "LimitNOFILE", "LimitNPROC", "MemoryMax", "MemoryHigh",
                "CPUQuota", "Nice", "Restart", "RestartSec", "TimeoutStartSec", "TimeoutStopSec",
                "Description", "After", "Wants", "Requires",
                "NoNewPrivileges", "PrivateTmp", "ProtectSystem", "ProtectHome",
                "CapabilityBoundingSet", "RestrictAddressFamilies", "MemoryDenyWriteExecute",
                "LockPersonality", "ReadWritePaths", "ReadOnlyPaths", "SystemCallFilter",
                "ProtectKernelTunables", "ProtectKernelModules", "ProtectControlGroups",
            })
            for raw_line in content.splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#") or line.startswith(";"):
                    continue
                if line.startswith("[") and line.endswith("]"):
                    if line not in ("[Service]", "[Unit]", "[Install]"):
                        return False, f"disallowed_unit_section:{line}", {}
                    continue
                if "=" not in line:
                    return False, "invalid_unit_line", {}
                key, val = [x.strip() for x in line.split("=", 1)]
                if key not in _ALLOWED_DROPIN_KEYS:
                    return False, f"disallowed_unit_key:{key}", {}
                if key == "Environment" and any(bad in val.upper() for bad in ("LD_PRELOAD", "LD_LIBRARY_PATH", "PATH=")):
                    return False, "disallowed_unit_environment_var", {}
            dest = Path(self.systemd_unit_dir) / res
            if dest.is_symlink():
                return False, f"refusing_symlink_unit_dest:{dest}", {}
            return True, "ok", {"dest": str(dest), "content": content, "argv": ["/usr/bin/systemctl", "daemon-reload"]}

        return False, "unsupported_operation", {}

    def execute(
        self,
        intent: BrokerIntent,
        *,
        peer_uid: Optional[int] = None,
        peer_pid: Optional[int] = None,
    ) -> BrokerResult:
        """
        Validates typed intent, atomically consumes the signed `PolicyDecision`,
        executes the operation (or dry-runs it), and logs to the audit sink.
        """
        tx_id = f"tx-{uuid.uuid4()}"

        # 1. Validate typed operation & resource allowlists BEFORE touching policy or OS
        plan_ok, plan_err, plan = self._validate_and_plan(intent)
        if not plan_ok:
            res = BrokerResult(
                ok=False,
                transaction_id=tx_id,
                decision_id=intent.decision_id,
                operation=intent.operation,
                resource=intent.resource,
                status="rejected",
                detail=plan_err,
                peer_uid=peer_uid,
                peer_pid=peer_pid,
            )
            self._emit_audit("broker_rejected", "high", "BROKER_INTENT_REJECTED", plan_err, res.to_dict())
            return res

        # 2. Atomically verify and consume signed single-use PolicyDecision (enforces Safe Mode!)
        cons_ok, cons_err, _dec = self.policy_service.consume_decision(
            intent.decision_id,
            nonce=intent.nonce,
            expected_action=intent.operation,
            expected_resource=intent.resource,
        )
        if not cons_ok:
            res = BrokerResult(
                ok=False,
                transaction_id=tx_id,
                decision_id=intent.decision_id,
                operation=intent.operation,
                resource=intent.resource,
                status="denied",
                detail=f"policy_rejected:{cons_err}",
                argv_preview=list(plan.get("argv") or []),
                peer_uid=peer_uid,
                peer_pid=peer_pid,
            )
            self._emit_audit("broker_denied", "high", "BROKER_POLICY_DENIED", cons_err, res.to_dict())
            return res

        # 3. Execute typed operation (or dry-run)
        argv = list(plan.get("argv") or [])
        if self.dry_run:
            res = BrokerResult(
                ok=True,
                transaction_id=tx_id,
                decision_id=intent.decision_id,
                operation=intent.operation,
                resource=intent.resource,
                status="dry_run_ok",
                detail="dry_run_simulated",
                argv_preview=argv,
                peer_uid=peer_uid,
                peer_pid=peer_pid,
            )
            self._emit_audit("broker_dry_run", "info", "BROKER_DRY_RUN", f"Dry-run {intent.operation} on {intent.resource}", res.to_dict())
            return res

        try:
            op = intent.operation
            if op in ("restart_unit", "apply_ufw_rule"):
                rc, out, err = self.runner(argv, 15)
                ok = rc == 0
                detail = redact_secrets((out + " " + err).strip())[:300] or f"rc={rc}"
            elif op == "restore_vault_file":
                src, dst = plan["vault_src"], plan["target"]
                tmp = dst + f".broker.tmp.{os.getpid()}"
                shutil.copy2(src, tmp)
                os.replace(tmp, dst)
                ok, detail = True, f"restored {dst} from vault"
            elif op == "write_sysctl":
                key, val = plan["key"], plan["value"]
                dropin = Path(self.sysctl_dropin_path)
                if dropin.is_symlink():
                    raise ValueError(f"Refusing symlink sysctl dropin: {dropin}")
                dropin.parent.mkdir(parents=True, exist_ok=True)
                existing_lines = dropin.read_text(encoding="utf-8").splitlines() if dropin.is_file() else []
                filtered = [ln for ln in existing_lines if not ln.strip().startswith(f"{key} =")]
                filtered.append(f"{key} = {val}")
                tmp = str(dropin) + f".tmp.{os.getpid()}"
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
                try:
                    os.write(fd, ("\n".join(filtered) + "\n").encode("utf-8"))
                finally:
                    os.close(fd)
                os.replace(tmp, str(dropin))
                rc, out, err = self.runner(argv, 10)
                ok = rc == 0
                detail = redact_secrets((out + " " + err).strip())[:300] or f"sysctl {key}={val} (rc={rc})"
            elif op == "quarantine_file":
                src = Path(plan["source"])
                qdir = Path(self.quarantine_dir)
                qdir.mkdir(parents=True, exist_ok=True)
                os.chmod(qdir, 0o700)
                dest = qdir / f"{tx_id}_{src.name}.quarantined"
                shutil.move(str(src), str(dest))
                os.chmod(dest, 0o000)
                ok, detail = True, f"quarantined to {dest}"
            elif op == "write_unit_file":
                dest = Path(plan["dest"])
                dest.parent.mkdir(parents=True, exist_ok=True)
                tmp = str(dest) + f".tmp.{os.getpid()}"
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
                try:
                    os.write(fd, plan["content"].encode("utf-8"))
                finally:
                    os.close(fd)
                os.replace(tmp, str(dest))
                rc, out, err = self.runner(argv, 15)
                ok = rc == 0
                detail = redact_secrets((out + " " + err).strip())[:300] or f"wrote {dest} (rc={rc})"
            else:
                ok, detail = False, "unsupported_operation"
        except Exception as exc:
            ok, detail = False, f"execution_error:{redact_secrets(str(exc))[:240]}"

        res = BrokerResult(
            ok=ok,
            transaction_id=tx_id,
            decision_id=intent.decision_id,
            operation=intent.operation,
            resource=intent.resource,
            status="executed" if ok else "failed",
            detail=detail,
            argv_preview=argv,
            peer_uid=peer_uid,
            peer_pid=peer_pid,
        )
        self._emit_audit(
            "broker_executed" if ok else "broker_failed",
            "info" if ok else "high",
            "BROKER_EXEC_OK" if ok else "BROKER_EXEC_FAILED",
            f"Broker {res.status} {intent.operation} on {intent.resource} ({tx_id})",
            res.to_dict(),
        )
        return res


def _get_peer_cred(conn: socket.socket) -> Tuple[int, int, int]:
    """Extracts `(pid, uid, gid)` from a connected Linux Unix domain socket via `SO_PEERCRED`."""
    raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    pid, uid, gid = struct.unpack("3i", raw)
    return int(pid), int(uid), int(gid)


class ExecBrokerServer:
    """Unix domain socket server for `PrivilegedExecutionBroker` with `SO_PEERCRED` auth."""

    def __init__(
        self,
        broker: PrivilegedExecutionBroker,
        socket_path: str = DEFAULT_BROKER_SOCKET,
        *,
        allowed_uids: Optional[Iterable[int]] = None,
        socket_mode: int = 0o660,
    ) -> None:
        self.broker = broker
        self.socket_path = str(socket_path)
        self.allowed_uids: Set[int] = set(allowed_uids) if allowed_uids is not None else {0, os.geteuid()}
        self.socket_mode = int(socket_mode)
        self._server: Optional[socketserver.ThreadingUnixStreamServer] = None
        self._thread: Optional[threading.Thread] = None

    def start(self) -> str:
        sock_p = Path(self.socket_path)
        if sock_p.is_symlink():
            raise ValueError(f"Refusing symlink broker socket: {self.socket_path}")
        sock_p.parent.mkdir(parents=True, exist_ok=True)
        if sock_p.exists():
            sock_p.unlink()

        broker = self.broker
        allowed_uids = self.allowed_uids

        class _UnixHandler(socketserver.StreamRequestHandler):
            def handle(self) -> None:
                self.request.settimeout(10.0)
                try:
                    pid, uid, _gid = _get_peer_cred(self.request)
                except OSError:
                    self._reply({"ok": False, "status": "rejected", "detail": "peercred_unavailable"})
                    return
                if uid not in allowed_uids:
                    self._reply({"ok": False, "status": "forbidden", "detail": f"unauthorized_peer_uid:{uid}"})
                    return
                raw = self.rfile.readline(MAX_BROKER_FRAME_BYTES + 1)
                if not raw or len(raw) > MAX_BROKER_FRAME_BYTES:
                    self._reply({"ok": False, "status": "rejected", "detail": "invalid_frame_size"})
                    return
                try:
                    data = json.loads(raw.decode("utf-8"))
                    if not isinstance(data, dict):
                        raise ValueError("intent must be JSON object")
                    intent = BrokerIntent(
                        operation=str(data.get("operation") or ""),
                        resource=str(data.get("resource") or ""),
                        decision_id=str(data.get("decision_id") or ""),
                        nonce=str(data.get("nonce") or ""),
                        params=data.get("params") if isinstance(data.get("params"), dict) else {},
                    )
                except Exception as exc:
                    self._reply({"ok": False, "status": "rejected", "detail": f"invalid_json:{exc}"})
                    return
                res = broker.execute(intent, peer_uid=uid, peer_pid=pid)
                self._reply(res.to_dict())

            def _reply(self, obj: Dict[str, Any]) -> None:
                self.wfile.write((json.dumps(obj, separators=(",", ":")) + "\n").encode("utf-8"))
                self.wfile.flush()

        self._server = socketserver.ThreadingUnixStreamServer(self.socket_path, _UnixHandler)
        os.chmod(self.socket_path, self.socket_mode)
        self._thread = threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self._thread.start()
        return self.socket_path

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        try:
            Path(self.socket_path).unlink(missing_ok=True)
        except OSError:
            pass


def send_broker_intent(
    intent: BrokerIntent,
    socket_path: str = DEFAULT_BROKER_SOCKET,
    *,
    timeout: float = 10.0,
) -> Dict[str, Any]:
    """Unprivileged client helper to submit a typed `BrokerIntent` over the Unix socket."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(socket_path)
        payload = (json.dumps(asdict(intent), separators=(",", ":")) + "\n").encode("utf-8")
        sock.sendall(payload)
        buf = b""
        while not buf.endswith(b"\n") and len(buf) < MAX_BROKER_FRAME_BYTES:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
    return json.loads(buf.decode("utf-8"))
