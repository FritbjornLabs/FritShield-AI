"""
Fritnet Two-Tier Hive LAN/VPN Transport, Auto-Discovery & Self-Configuration.

Enables modular, zero-touch deployment across laptops/workstations on the same
LAN or overlay VPN (Tailscale / WireGuard):
- `FritnetHiveServer`: Host-side authenticated HTTP/JSON transport (default port 8790)
  that ingests signed `client_telemetry_digest` payloads, returns signed
  `host_rule_broadcast` updates, dispatches `hive_task_delegation` jobs, and
  exports sanitized snapshots for `FritShield-HUD` (`127.0.0.1:8787`).
- `discover_hive_host`: Automatically locates the Fritnet Host on the LAN/VPN via
  explicit config, mDNS (`.local`), Tailscale peers, or fast local `/24` subnet probe.
- `configure_local_hive_network`: Inspects local interfaces/subnets and applies
  LAN/VPN-scoped UFW rules (via `pkexec` when needed) so nodes can see each other
  without exposing `127.0.0.1:8787` (HUD) or `127.0.0.1:11434` (Ollama).
"""

from __future__ import annotations

import concurrent.futures
import ipaddress
import json
import os
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple

from .fritnet_client_ai import FritnetClientAI
from .fritnet_host_hive import FritnetHostHive
from .hive_protocol import (
    HIVE_SCHEMA_VERSION,
    _has_non_finite_float,
    build_hive_task_delegation,
    sanitize_node_id,
    sign_hive_payload,
    verify_hive_payload,
)
from .nftables_containment import validate_host_ip
from .security_utils import redact_secrets

DEFAULT_HIVE_PORT = 8790
MAX_HIVE_BODY_BYTES = 512 * 1024


def _reject_non_finite_json(val: str) -> Any:
    raise ValueError(f"Non-finite JSON constant not allowed: {val}")


def _sanitize_log_token(value: Any, max_len: int = 160) -> str:
    """Redacts secrets and strips newlines/control characters for single-line journal logging."""
    redacted = redact_secrets("" if value is None else str(value))
    cleaned = "".join(
        " " if (ch in "\r\n\t\x00" or ord(ch) < 32 or ord(ch) == 127 or not ch.isprintable()) else ch
        for ch in redacted
    )
    return " ".join(cleaned.split())[:max_len]


def detect_local_lan_subnets() -> List[str]:
    """Detects active IPv4 LAN/VPN subnets from `ip -j addr show`."""
    subnets: List[str] = []
    try:
        out = subprocess.check_output(["ip", "-j", "addr", "show"], text=True, timeout=3, stderr=subprocess.DEVNULL)
        ifaces = json.loads(out)
        if isinstance(ifaces, list):
            for iface in ifaces:
                if iface.get("ifname") == "lo":
                    continue
                for addr in iface.get("addr_info", []):
                    if addr.get("family") != "inet":
                        continue
                    local_ip = addr.get("local")
                    prefix = addr.get("prefixlen")
                    if not local_ip or prefix is None:
                        continue
                    net = ipaddress.ip_network(f"{local_ip}/{prefix}", strict=False)
                    if net.is_private and str(net) not in subnets:
                        subnets.append(str(net))
    except Exception:
        pass
    return subnets or ["192.168.12.0/24"]


def build_ufw_hive_commands(
    port: int = DEFAULT_HIVE_PORT,
    subnets: Optional[List[str]] = None,
    include_vpn: bool = False,
) -> List[List[str]]:
    """Builds LAN-scoped UFW allow commands for the authenticated Hive transport port."""
    cmds: List[List[str]] = []
    seen = set()
    cidrs = list(subnets or detect_local_lan_subnets())
    if include_vpn:
        cidrs.extend(["100.64.0.0/10", "10.88.0.0/24"])
    for cidr in cidrs:
        if cidr in seen:
            continue
        seen.add(cidr)
        cmds.append([
            "ufw", "allow", "in", "from", cidr, "to", "any",
            "port", str(int(port)), "proto", "tcp",
            "comment", "Fritnet Hive Transport",
        ])
    return cmds


def configure_local_hive_network(
    port: int = DEFAULT_HIVE_PORT,
    apply: bool = False,
) -> Dict[str, Any]:
    """
    Prepares (and optionally applies via root/`pkexec`) LAN/VPN-scoped UFW rules
    for the Fritnet Hive transport port without touching router settings or
    exposing loopback-only HUD/Ollama ports.
    """
    subnets = detect_local_lan_subnets()
    cmds = build_ufw_hive_commands(port=port, subnets=subnets)
    applied: List[str] = []
    errors: List[str] = []

    if apply:
        is_root = os.geteuid() == 0
        for cmd in cmds:
            full_cmd = cmd if is_root else ["pkexec", "/usr/sbin/ufw", *cmd[1:]]
            try:
                res = subprocess.run(full_cmd, capture_output=True, text=True, timeout=30)
                if res.returncode == 0:
                    applied.append(" ".join(cmd))
                else:
                    errors.append(f"{' '.join(cmd)}: {res.stderr.strip() or res.stdout.strip()}")
            except Exception as exc:
                errors.append(f"{' '.join(cmd)}: {exc}")

    return {
        "port": int(port),
        "detected_subnets": subnets,
        "commands": [" ".join(c) for c in cmds],
        "applied": applied,
        "errors": errors,
    }


def _probe_hive_endpoint(host: str, port: int, timeout: float = 0.4) -> Optional[Dict[str, Any]]:
    """Probes `http://<host>:<port>/hive/v1/discover` and returns metadata if it is a Fritnet Host."""
    url = f"http://{host}:{int(port)}/hive/v1/discover"
    try:
        req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status != 200:
                return None
            data = json.loads(resp.read(8192).decode("utf-8"), parse_constant=_reject_non_finite_json)
            if isinstance(data, dict) and data.get("service") == "fritnet-host-hive":
                return {
                    "url": f"http://{host}:{int(port)}",
                    "host": host,
                    "port": int(port),
                    "hostname": data.get("hostname", host),
                    "schema_version": data.get("schema_version"),
                }
    except Exception:
        return None
    return None


def discover_hive_host(
    port: int = DEFAULT_HIVE_PORT,
    candidates: Optional[List[str]] = None,
    scan_local_subnet: bool = True,
    timeout: float = 0.4,
) -> Optional[Dict[str, Any]]:
    """
    Discovers a reachable Fritnet Host Hive on the LAN or overlay VPN:
    1. Explicit `candidates` (e.g. `FRITNET_HOST`, mDNS `.local`, or Tailscale IP)
    2. Tailscale peers (`tailscale status --json`) if available
    3. Fast parallel probe of the local `/24` LAN subnet
    """
    probe_hosts: List[str] = []
    for c in candidates or []:
        c = str(c).strip()
        if c and c not in probe_hosts:
            probe_hosts.append(c)

    # Check Tailscale peers only if an active tailscaled socket exists (Tailscale is retired by default)
    if os.path.exists("/run/tailscale/tailscaled.sock"):
        try:
            out = subprocess.check_output(["tailscale", "status", "--json"], text=True, timeout=2, stderr=subprocess.DEVNULL)
            ts = json.loads(out)
            for peer in (ts.get("Peer") or {}).values():
                for ip in peer.get("TailscaleIPs", []):
                    if ":" not in str(ip) and str(ip) not in probe_hosts:
                        probe_hosts.append(str(ip))
        except Exception:
            pass

    for host in probe_hosts:
        found = _probe_hive_endpoint(host, port, timeout=max(timeout, 0.8))
        if found:
            return found

    if not scan_local_subnet:
        return None

    subnet_hosts: List[str] = []
    scan_cidrs: List[str] = []
    try:
        out = subprocess.check_output(["ip", "-j", "addr", "show"], text=True, timeout=3, stderr=subprocess.DEVNULL)
        ifaces = json.loads(out)
        if isinstance(ifaces, list):
            for iface in ifaces:
                if iface.get("ifname") == "lo":
                    continue
                for addr in iface.get("addr_info", []):
                    if addr.get("family") != "inet":
                        continue
                    local_ip = addr.get("local")
                    prefix = addr.get("prefixlen")
                    if not local_ip or prefix is None:
                        continue
                    net = ipaddress.ip_network(f"{local_ip}/{prefix}", strict=False)
                    if not net.is_private:
                        continue
                    eff_net = net if net.prefixlen >= 24 else ipaddress.ip_network(f"{local_ip}/24", strict=False)
                    c_str = str(eff_net)
                    if c_str not in scan_cidrs:
                        scan_cidrs.append(c_str)
    except Exception:
        pass
    if not scan_cidrs:
        scan_cidrs = detect_local_lan_subnets()

    for cidr in scan_cidrs:
        try:
            net = ipaddress.ip_network(cidr, strict=False)
            if net.prefixlen >= 24:
                for ip in net.hosts():
                    s = str(ip)
                    if s not in probe_hosts and s not in subnet_hosts:
                        subnet_hosts.append(s)
        except ValueError:
            continue

    if not subnet_hosts:
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool:
        futures = {pool.submit(_probe_hive_endpoint, ip, port, timeout): ip for ip in subnet_hosts[:254]}
        for fut in concurrent.futures.as_completed(futures):
            res = fut.result()
            if res:
                return res
    return None


class FritnetHiveServer:
    """Host-side authenticated HTTP/JSON transport for Fritnet Client nodes."""

    def __init__(
        self,
        hive: FritnetHostHive,
        bind_host: str = "0.0.0.0",
        port: int = DEFAULT_HIVE_PORT,
    ) -> None:
        self.hive = hive
        self.bind_host = bind_host
        self.port = int(port)
        self._httpd: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    def start(self) -> Tuple[str, int]:
        hive = self.hive

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def setup(self) -> None:
                self.request.settimeout(30.0)
                super().setup()

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _send_cors_headers(self) -> None:
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
                self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Fritnet-Token, X-Fritnet-Node")
                self.send_header("Access-Control-Allow-Private-Network", "true")

            def _auth_mobile_header(self) -> Optional[str]:
                raw_nid = (self.headers.get("X-Fritnet-Node") or "").strip()
                raw_tok = (self.headers.get("X-Fritnet-Token") or "").strip()
                if not raw_nid or not raw_tok:
                    return None
                try:
                    nid = sanitize_node_id(raw_nid)
                except ValueError:
                    return None
                cands = hive._get_candidate_node_tokens(nid)
                if not cands:
                    return None
                import hmac as _hmac
                if any(_hmac.compare_digest(raw_tok, tok) for tok in cands):
                    return nid
                return None

            def do_OPTIONS(self) -> None:
                self.send_response(HTTPStatus.NO_CONTENT)
                self._send_cors_headers()
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()
                self.close_connection = True

            def _send_json(self, status: int, body: Dict[str, Any]) -> None:
                raw = json.dumps(body, separators=(",", ":"), default=str).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                self._send_cors_headers()
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(raw)
                self.close_connection = True

            def _read_json(self) -> Optional[Dict[str, Any]]:
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    return None
                if length <= 0 or length > MAX_HIVE_BODY_BYTES:
                    return None
                raw = self.rfile.read(length)
                try:
                    data = json.loads(raw.decode("utf-8"), parse_constant=_reject_non_finite_json)
                    return data if isinstance(data, dict) else None
                except Exception:
                    return None

            def do_GET(self) -> None:
                if self.path == "/hive/v1/discover":
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "service": "fritnet-host-hive",
                            "schema_version": HIVE_SCHEMA_VERSION,
                            "hostname": hive.hostname,
                            "rule_version": hive.rule_version,
                        },
                    )
                    return
                if self.path == "/hive/v1/mobile/status":
                    nid = self._auth_mobile_header()
                    if not nid:
                        self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "unauthorized_mobile_token"})
                        return
                    snap = hive.build_hud_snapshot()
                    self._send_json(HTTPStatus.OK, {"ok": True, "caller": nid, **snap})
                    return
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

            def do_POST(self) -> None:
                body = self._read_json()
                if body is None:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_json"})
                    return

                if self.path == "/hive/v1/pair":
                    pair_code = str(body.get("pair_code", "")).strip()
                    nid_raw = str(body.get("node_id", "")).strip()
                    try:
                        nid = sanitize_node_id(nid_raw)
                    except ValueError:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "invalid_node_id"})
                        return
                    ok, msg, tok = hive.redeem_pairing_code(pair_code, nid)
                    if not ok or not tok:
                        self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": msg})
                        return
                    hive.export_hud_snapshot()
                    pair_resp: Dict[str, Any] = {"ok": True, "node_id": nid, "token": tok, "message": msg}
                    if hasattr(hive, "get_c2_pubkey_info"):
                        pair_resp.update(hive.get_c2_pubkey_info())
                    self._send_json(HTTPStatus.OK, pair_resp)
                    return

                if self.path == "/hive/v1/handshake":
                    if _has_non_finite_float(body):
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "non_finite_float"})
                        return
                    ok, msg, broadcast = hive.ingest_client_digest(body)
                    if not ok:
                        status = HTTPStatus.UNAUTHORIZED if "signature" in msg.lower() or "unregistered" in msg.lower() else HTTPStatus.BAD_REQUEST
                        self._send_json(status, {"ok": False, "error": msg})
                        return
                    nid = sanitize_node_id(body["node_id"])
                    signed_bcast = None
                    with hive._state_lock:
                        latest = hive.rule_broadcasts[-1] if hive.rule_broadcasts else None
                    if latest is not None and (
                        broadcast is None
                        or int(latest.get("rule_version", 0)) > int(broadcast.get("rule_version", 0))
                    ):
                        broadcast = latest
                    if broadcast:
                        signed_bcast = hive.sign_broadcast_for_node(broadcast, nid)
                    hive.export_hud_snapshot()
                    with hive._state_lock:
                        node_info = dict(hive.nodes.get(nid, {}))
                        advisory = hive.last_advisories_by_node.get(nid)
                    sec_tel = node_info.get("security_telemetry") or {}
                    print(
                        f"[fritnet-host-hive] [HANDSHAKE] node={nid} ver={node_info.get('software_version') or 'unknown'} "
                        f"posture={sec_tel.get('posture_state', 'NORMAL')} score={node_info.get('attestation_score')} "
                        f"mode={node_info.get('inference_mode')} ports_exp={sec_tel.get('exposed_ports_count', 0)} "
                        f"auth_fail={sec_tel.get('auth_failures_5m', 0)} escalated={node_info.get('escalated_count', 0)} "
                        f"filtered={node_info.get('noise_filtered_count', 0)}",
                        flush=True,
                    )
                    if isinstance(body.get("ai_report"), dict) or isinstance(advisory, dict):
                        ai_rep = body.get("ai_report") if isinstance(body.get("ai_report"), dict) else {}
                        adv_obj = advisory if isinstance(advisory, dict) else {}
                        risk_str = _sanitize_log_token(adv_obj.get("risk_level") or ai_rep.get("risk_level") or "low", 24)
                        verdict_str = _sanitize_log_token(adv_obj.get("verdict") or "benign", 32)
                        skills_raw = adv_obj.get("skill_refs") or ai_rep.get("skill_refs") or []
                        skills_str = _sanitize_log_token(",".join(str(s) for s in skills_raw[:12]) or "none", 128)
                        q_count = len(ai_rep.get("peer_questions") or [])
                        summary_str = _sanitize_log_token(adv_obj.get("summary") or ai_rep.get("summary") or "", 160)
                        print(
                            f"[fritnet-host-hive] [AI_REPORT] node={nid} risk={risk_str} verdict={verdict_str} "
                            f"skills={skills_str} questions={q_count} summary={summary_str}",
                            flush=True,
                        )
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            "message": msg,
                            "rule_version": hive.rule_version,
                            "host_rule_broadcast": signed_bcast,
                            "host_ai_advisory": advisory,
                        },
                    )
                    return

                if self.path == "/hive/v1/tasks/poll":
                    nid_raw = body.get("node_id", "")
                    try:
                        nid = sanitize_node_id(nid_raw)
                    except ValueError:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_node_id"})
                        return
                    if not hive._verify_node_token_or_pending(nid, body):
                        self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized"})
                        return
                    dispatched = hive.dispatch_pending_tasks()
                    with hive._state_lock:
                        assigned = [
                            dict(t) for t in hive.tasks.values()
                            if t.get("status") == "dispatched" and t.get("assigned_to") == nid
                        ]
                    if dispatched:
                        hive.export_hud_snapshot()
                    self._send_json(HTTPStatus.OK, {"ok": True, "tasks": assigned})
                    return

                if self.path == "/hive/v1/tasks/result":
                    ok, msg = hive.submit_task_result(body)
                    if not ok:
                        status = HTTPStatus.UNAUTHORIZED if "signature" in msg.lower() else HTTPStatus.BAD_REQUEST
                        self._send_json(status, {"ok": False, "error": msg})
                        return
                    hive.export_hud_snapshot()
                    print(
                        f"[fritnet-host-hive] [TASK] {msg}",
                        flush=True,
                    )
                    if body.get("task_type") == "clam_scan":
                        res = body.get("result") if isinstance(body.get("result"), dict) else {}
                        payload_obj = body.get("payload") if isinstance(body.get("payload"), dict) else {}
                        c_nid = _sanitize_log_token(body.get("assigned_to") or "unknown", 64)
                        c_status = _sanitize_log_token(res.get("status") or body.get("status") or "unknown", 24)
                        c_scanner = _sanitize_log_token(res.get("scanner") or "unknown", 24)
                        c_infected = len(res.get("infected") or [])
                        c_quarantined = len(res.get("quarantined") or [])
                        c_paths_list = res.get("scanned_paths") or payload_obj.get("paths") or []
                        c_paths = _sanitize_log_token(",".join(str(p) for p in c_paths_list[:8]) or "none", 160)
                        print(
                            f"[fritnet-host-hive] [CLAM_RESULT] node={c_nid} status={c_status} "
                            f"scanner={c_scanner} infected={c_infected} quarantined={c_quarantined} paths={c_paths}",
                            flush=True,
                        )
                    self._send_json(HTTPStatus.OK, {"ok": True, "message": msg})
                    return

                if self.path == "/hive/v1/cloud_escalate":
                    ok, msg, record = hive.handle_cloud_escalation(body)
                    if not ok or not record:
                        status = HTTPStatus.UNAUTHORIZED if "unauthorized" in msg.lower() else HTTPStatus.BAD_REQUEST
                        self._send_json(status, {"ok": False, "error": msg})
                        return
                    hive.export_hud_snapshot()
                    print(
                        f"[fritnet-host-hive] [CLOUD_PROXY] node={record.get('node_id')} "
                        f"verdict={(record.get('verdict') or {}).get('verdict')}",
                        flush=True,
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, "escalation": record})
                    return

                if self.path == "/hive/v1/c2/poll":
                    res = hive.handle_c2_poll(body)
                    if not res.get("ok"):
                        err_code = str(res.get("error_code", ""))
                        if err_code in ("INVALID_SIGNATURE", "UNREGISTERED_NODE"):
                            status = HTTPStatus.UNAUTHORIZED
                        elif err_code == "C2_KEY_UNCONFIGURED":
                            status = HTTPStatus.SERVICE_UNAVAILABLE
                        else:
                            status = HTTPStatus.BAD_REQUEST
                        self._send_json(status, res)
                        return
                    hive.export_hud_snapshot()
                    self._send_json(HTTPStatus.OK, res)
                    return

                if self.path == "/hive/v1/c2/ack":
                    res = hive.handle_c2_ack(body)
                    if not res.get("ok"):
                        err_code = str(res.get("error_code", ""))
                        if err_code in ("INVALID_SIGNATURE", "UNREGISTERED_NODE"):
                            status = HTTPStatus.UNAUTHORIZED
                        elif err_code == "LEDGER_COMMIT_FAILED":
                            status = HTTPStatus.INTERNAL_SERVER_ERROR
                        else:
                            status = HTTPStatus.BAD_REQUEST
                        self._send_json(status, res)
                        return
                    hive.export_hud_snapshot()
                    self._send_json(HTTPStatus.OK, res)
                    return

                if self.path == "/hive/v1/c2/quorum_check":
                    res = hive.handle_quorum_check(body)
                    if res.get("schema_type") == "c2_quorum_response":
                        hive.export_hud_snapshot()
                        self._send_json(HTTPStatus.OK, res)
                        return
                    err_code = str(res.get("error_code", ""))
                    if err_code in ("INVALID_SIGNATURE", "UNREGISTERED_NODE"):
                        status = HTTPStatus.UNAUTHORIZED
                    elif err_code == "C2_KEY_UNCONFIGURED":
                        status = HTTPStatus.SERVICE_UNAVAILABLE
                    else:
                        status = HTTPStatus.BAD_REQUEST
                    self._send_json(status, res)
                    return

                if self.path == "/hive/v1/mobile/command":
                    caller = self._auth_mobile_header()
                    if not caller:
                        self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "unauthorized_mobile_token"})
                        return
                    action = str(body.get("action") or "").strip().lower()
                    target = str(body.get("target_node") or "*").strip()
                    if action == "heartbeat":
                        now_ep = round(time.time(), 3)
                        with hive._state_lock:
                            hive.nodes[caller] = {
                                "node_id": caller,
                                "hostname": str(body.get("hostname") or caller)[:64],
                                "last_seen_epoch": now_ep,
                                "attestation_score": 100.0,
                                "inference_mode": "mobile_companion",
                                "hardware_tier": 0,
                                "active_model": None,
                                "software_version": str(body.get("version") or "mobileman-0.2")[:32],
                                "posture": "NORMAL",
                                "resource_metrics": {
                                    "cpu_percent": float(body.get("cpu_percent") or 0.0),
                                    "ram_percent": float(body.get("ram_percent") or 0.0),
                                    "mem_available_mb": float(body.get("mem_available_mb") or 0.0),
                                },
                            }
                        hive.export_hud_snapshot()
                        self._send_json(HTTPStatus.OK, {"ok": True, "action": "heartbeat", "node_id": caller, "snapshot": hive.build_hud_snapshot()})
                        return
                    if action in ("endpoint_check", "clam_scan", "suite_update"):
                        targets = list(hive.nodes.keys()) if target == "*" else [target]
                        if not targets:
                            self._send_json(HTTPStatus.OK, {"ok": True, "action": action, "queued": 0, "message": "No online nodes currently active to receive task."})
                            return
                        payload = {"paths": ["/tmp", "/var/tmp", "/dev/shm"]} if action == "clam_scan" else {}
                        queued = 0
                        for tnid in targets:
                            try:
                                tid = hive.queue_node_task(tnid, action, payload)
                                if tid:
                                    queued += 1
                            except Exception:
                                pass
                        hive.export_hud_snapshot()
                        self._send_json(HTTPStatus.OK, {"ok": True, "action": action, "target_node": target, "queued": queued})
                        return
                    if action == "attest":
                        try:
                            res = hive.issue_c2_directive(target, "ATTEST_INTEGRITY", {})
                            hive.export_hud_snapshot()
                            self._send_json(HTTPStatus.OK, {"ok": True, "action": "attest", "target_node": target, "result": res})
                        except Exception as exc:
                            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                        return
                    if action == "revoke_node":
                        if not target or target == "*":
                            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Specify a single node_id to revoke."})
                            return
                        if target == caller:
                            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Refusing to revoke the active caller session itself."})
                            return
                        try:
                            res = hive.revoke_node(target)
                            self._send_json(HTTPStatus.OK, {"ok": True, "action": "revoke_node", "target_node": target, "result": res, "snapshot": hive.build_hud_snapshot()})
                        except Exception as exc:
                            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                        return
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"Unsupported mobile action: {action}"})
                    return

                if self.path == "/hive/v1/mobile/ask":
                    caller = self._auth_mobile_header()
                    if not caller:
                        self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "unauthorized_mobile_token"})
                        return
                    prompt = str(body.get("prompt") or "").strip()[:1500]
                    if not prompt:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "empty_prompt"})
                        return
                    snap = hive.build_hud_snapshot()
                    online_cnt = int(snap.get("node_count") or 0)
                    reg_nodes = snap.get("registered_nodes") or []
                    node_summary = ", ".join(
                        f"{n.get('node_id')}({'online' if n.get('online') else 'offline'}:{n.get('posture')})"
                        for n in reg_nodes[:12]
                    ) or "none"
                    sys_msg = (
                        f"You are the FritShield Host AI assistant on '{snap.get('host', 'host')}'. "
                        f"Host posture: {(snap.get('posture') or {}).get('host_posture', 'NORMAL')}, "
                        f"rule_version: {snap.get('rule_version', 0)}, online_nodes: {online_cnt}, "
                        f"registered_nodes: [{node_summary}]. "
                        "Answer the operator's question concisely using only verified facts."
                    )
                    reply = ""
                    provider = "host_deterministic"
                    raw_hist = body.get("history") if isinstance(body.get("history"), list) else []
                    chat_msgs = [{"role": "system", "content": sys_msg}]
                    for h in raw_hist[-6:]:
                        if isinstance(h, dict) and h.get("role") in ("user", "assistant") and str(h.get("content") or "").strip():
                            chat_msgs.append({"role": h["role"], "content": str(h["content"])[:800]})
                    chat_msgs.append({"role": "user", "content": prompt})
                    for model_name, ctx_size in (("gemma4:e2b", 4096), ("gemma4-fast", 8192)):
                        try:
                            req = urllib.request.Request(
                                "http://127.0.0.1:11434/api/chat",
                                data=json.dumps({
                                    "model": model_name,
                                    "stream": False,
                                    "think": False,
                                    "keep_alive": "10m",
                                    "messages": chat_msgs,
                                    "options": {"num_ctx": ctx_size, "num_predict": 384, "temperature": 0.3},
                                }).encode("utf-8"),
                                headers={"Content-Type": "application/json"},
                                method="POST",
                            )
                            with urllib.request.urlopen(req, timeout=60) as resp:
                                odata = json.loads(resp.read().decode("utf-8"))
                                content = str(((odata.get("message") or {}).get("content")) or "").strip()
                                if content:
                                    reply = content
                                    provider = f"ollama:{model_name}"
                                    break
                        except Exception:
                            continue
                    if not reply:
                        reply = (
                            f"Host '{snap.get('host', 'host')}' is {(snap.get('posture') or {}).get('host_posture', 'NORMAL')} "
                            f"(rule v{snap.get('rule_version', 0)}). "
                            f"Online nodes: {online_cnt}/{len(reg_nodes)} [{node_summary}]."
                        )
                    suggested_action = None
                    low_p = prompt.lower()
                    m_rev = re.search(r"\b(?:revoke|remove|delete|unpair)\s+(?:node\s+|key\s+(?:for\s+)?)?([A-Za-z0-9._-]+)", low_p)
                    if m_rev:
                        cand_node = m_rev.group(1)
                        matched = next((n.get("node_id") for n in reg_nodes if str(n.get("node_id", "")).lower() == cand_node), None)
                        target_nid = matched or cand_node
                        suggested_action = {
                            "action": "revoke_node",
                            "target_node": target_nid,
                            "label": f"Approve & Revoke {target_nid}",
                        }
                        if not reply or "cannot" in reply.lower() or "don't have" in reply.lower():
                            reply = (
                                f"Ready to revoke node '{target_nid}' (removes its token from /etc/sentinel-healer/hive_tokens/ "
                                f"and evicts it from the Host Hive). Tap '{suggested_action['label']}' below to confirm."
                            )
                    resp_obj: Dict[str, Any] = {"ok": True, "provider": provider, "reply": reply}
                    if suggested_action is not None:
                        resp_obj["suggested_action"] = suggested_action
                    self._send_json(HTTPStatus.OK, resp_obj)
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

        class _ReusableHTTPServer(ThreadingHTTPServer):
            allow_reuse_address = True

        self._httpd = _ReusableHTTPServer((self.bind_host, self.port), _Handler)
        self._thread = threading.Thread(target=self._httpd.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        self._thread.start()
        addr = self._httpd.server_address
        return str(addr[0]), int(addr[1])

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None


def _post_hive_json(url: str, payload: Dict[str, Any], timeout: int = 10) -> Dict[str, Any]:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload, allow_nan=False).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"), parse_constant=_reject_non_finite_json)


def poll_c2_directives(host_url: str, poll_payload: Dict[str, Any], timeout: int = 10) -> Dict[str, Any]:
    """Posts an HMAC-signed `C2PollRequest` to `/hive/v1/c2/poll`."""
    return _post_hive_json(f"{host_url.rstrip('/')}/hive/v1/c2/poll", poll_payload, timeout=timeout)


def send_c2_ack(host_url: str, ack_payload: Dict[str, Any], timeout: int = 10) -> Dict[str, Any]:
    """Posts an HMAC-signed `C2AckEnvelope` to `/hive/v1/c2/ack`."""
    return _post_hive_json(f"{host_url.rstrip('/')}/hive/v1/c2/ack", ack_payload, timeout=timeout)


def send_quorum_check(host_url: str, quorum_payload: Dict[str, Any], timeout: int = 5) -> Dict[str, Any]:
    """Posts an HMAC-signed `QuorumCheckRequest` to `/hive/v1/c2/quorum_check`."""
    return _post_hive_json(f"{host_url.rstrip('/')}/hive/v1/c2/quorum_check", quorum_payload, timeout=timeout)


def _extract_host_ip_from_url(host_url: str) -> Optional[str]:
    try:
        parsed = urllib.parse.urlparse(host_url)
        host = parsed.hostname
        if not host:
            return None
        try:
            return validate_host_ip(host)
        except ValueError:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            for info in infos:
                addr = info[4][0]
                try:
                    return validate_host_ip(addr)
                except ValueError:
                    continue
    except Exception:
        return None
    return None


def pair_with_hive_host(
    host_url: str,
    pair_code: str,
    node_id: str,
    token_path: str,
    timeout: int = 10,
    host_pubkey_path: Optional[str] = None,
) -> str:
    """
    Redeems a single-use pairing code with the Fritnet Host and atomically
    stores the resulting `0600` HMAC token at `token_path` (rejecting symlinks),
    plus optionally pins the Host's Ed25519 C2 public key at `host_pubkey_path`.
    """
    if os.path.islink(token_path):
        raise ValueError(f"Refusing symlink token path: {token_path}")
    nid = sanitize_node_id(node_id)
    base = host_url.rstrip("/")
    resp = _post_hive_json(
        f"{base}/hive/v1/pair",
        {"pair_code": pair_code.strip(), "node_id": nid},
        timeout=timeout,
    )
    token = resp.get("token")
    if not resp.get("ok") or not isinstance(token, str) or len(token) < 32:
        raise ValueError(resp.get("error", "Pairing failed"))

    parent = os.path.dirname(os.path.abspath(token_path))
    if parent:
        os.makedirs(parent, mode=0o700, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(token_path, flags, 0o600)
    try:
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(token.strip() + "\n")
            f.flush()
    except Exception:
        raise

    pub_pem = resp.get("host_pubkey_pem")
    if (
        host_pubkey_path
        and isinstance(pub_pem, str)
        and "BEGIN PUBLIC KEY" in pub_pem
        and not os.path.islink(host_pubkey_path)
    ):
        pub_parent = os.path.dirname(os.path.abspath(host_pubkey_path))
        try:
            if pub_parent:
                os.makedirs(pub_parent, mode=0o750, exist_ok=True)
            pub_tmp = f"{host_pubkey_path}.tmp.{os.getpid()}"
            pfd = os.open(pub_tmp, flags, 0o644)
            try:
                try:
                    os.fchmod(pfd, 0o644)
                except OSError:
                    pass
                with os.fdopen(pfd, "w", encoding="utf-8") as pf:
                    pf.write(pub_pem.strip() + "\n")
                    pf.flush()
                os.replace(pub_tmp, host_pubkey_path)
            except Exception:
                try:
                    os.unlink(pub_tmp)
                except OSError:
                    pass
        except OSError:
            pass

    return token.strip()


def run_client_sync_cycle(
    client: FritnetClientAI,
    host_url: str,
    raw_events: Optional[List[Dict[str, Any]]] = None,
    timeout: int = 30,
    escalate_to_host: bool = True,
    outbox: Any = None,
) -> Dict[str, Any]:
    """
    Executes one full Tier-1 <-> Tier-2 sync cycle over HTTP:
    1. Prepares signed `client_telemetry_digest` (Ollama or deterministic fallback/only)
    2. Queues in SQLite `OutboxStore` (if provided) and flushes due digests with backoff
    3. If `client.c2_dispatcher` is configured, polls `/hive/v1/c2/poll` (or ticks dead-man's
       switch on failure), verifies `C2HeartbeatAck`, executes signed directives, posts ACKs,
       and flushes `outbox.pending_breach_alerts()` via `/hive/v1/c2/ack`
    4. Proxies any high/critical escalated anomalies to Host `/hive/v1/cloud_escalate`
    5. Polls `/hive/v1/tasks/poll`, executes any delegated tasks, and posts `/hive/v1/tasks/result`
    """
    base = host_url.rstrip("/")
    eff_outbox = outbox if outbox is not None else getattr(client, "outbox_store", None)
    host_ip = _extract_host_ip_from_url(base)
    digest = client.prepare_connection_handshake(raw_events=raw_events)
    handshake_resp: Dict[str, Any] = {"ok": False}

    if eff_outbox is not None:
        eff_outbox.enqueue(digest)
        for item in eff_outbox.pending(limit=10):
            did = item["digest_id"]
            try:
                resp = _post_hive_json(f"{base}/hive/v1/handshake", item["digest"], timeout=timeout)
                if resp.get("ok"):
                    eff_outbox.mark_sent(did)
                    handshake_resp = resp
                else:
                    eff_outbox.mark_failed(did)
            except Exception:
                eff_outbox.mark_failed(did)
                # Abort remaining queued digests this cycle on transport/timeout errors
                # to prevent sequential outbox storms piling up on the Host.
                break
    elif client.c2_dispatcher is not None:
        try:
            handshake_resp = _post_hive_json(f"{base}/hive/v1/handshake", digest, timeout=timeout)
        except Exception:
            handshake_resp = {"ok": False}
    else:
        handshake_resp = _post_hive_json(f"{base}/hive/v1/handshake", digest, timeout=timeout)

    if handshake_resp.get("ok") and client.state_machine is not None and host_ip is not None:
        with client.state_machine._lock:
            if client.state_machine._hive_host_ip != host_ip:
                client.state_machine._hive_host_ip = host_ip
                client.state_machine._persist_state(allow_symlink_skip=True)

    bcast = handshake_resp.get("host_rule_broadcast")
    bcast_applied = False
    if isinstance(bcast, dict):
        bcast_applied, _ = client.apply_host_rule_broadcast(bcast)

    advisory = handshake_resp.get("host_ai_advisory")
    advisory_verified = False
    verified_advisory: Optional[Dict[str, Any]] = None
    if isinstance(advisory, dict):
        advisory_verified, _ = client.apply_host_ai_advisory(
            advisory,
            expected_digest_id=digest.get("digest_id"),
        )
        if advisory_verified:
            verified_advisory = advisory

    c2_poll_ok: Optional[bool] = None
    c2_directives_processed = 0
    forensic_alerts_flushed = 0
    if client.c2_dispatcher is not None:
        try:
            poll_req = client.build_c2_poll_payload()
            poll_resp = poll_c2_directives(base, poll_req, timeout=timeout)
            c2_res = client.handle_c2_poll_response(
                poll_resp,
                expected_nonce=poll_req["nonce"],
                host_ip=host_ip,
            )
            c2_poll_ok = bool(c2_res.get("ok"))
            c2_directives_processed = len(c2_res.get("results", []))
            for ack_env in c2_res.get("acks", []):
                try:
                    send_c2_ack(base, ack_env, timeout=timeout)
                except Exception:
                    pass
        except Exception:
            c2_poll_ok = False
            if client.state_machine is not None:
                client.state_machine.tick_heartbeat(poll_failed=True)

        if eff_outbox is not None and hasattr(eff_outbox, "pending_breach_alerts"):
            alerts = eff_outbox.pending_breach_alerts(limit=20)
            if alerts:
                try:
                    flush_ack = client.build_c2_ack_payload(
                        status="alert_flush",
                        detail=f"Flushing {len(alerts)} forensic breach alert(s)",
                        forensic_alerts=alerts,
                    )
                    ack_resp = send_c2_ack(base, flush_ack, timeout=timeout)
                    if isinstance(ack_resp, dict) and ack_resp.get("ok") is True:
                        ev_ids = [str(a["event_id"]) for a in alerts if a.get("event_id")]
                        forensic_alerts_flushed = eff_outbox.mark_forensic_delivered(ev_ids)
                except Exception:
                    pass

    escalations_sent = 0
    if escalate_to_host:
        for ev in digest.get("filtered_events", [])[:3]:
            if ev.get("severity") in ("high", "critical"):
                try:
                    client.request_host_cloud_escalation(
                        base,
                        anomaly_summary=f"{ev.get('type')}: {ev.get('path') or ev.get('remote_ip') or 'anomaly'}",
                        context_payload=ev,
                        severity=str(ev.get("severity", "high")),
                    )
                    escalations_sent += 1
                except Exception:
                    pass

    tasks_done = 0
    try:
        poll_req = sign_hive_payload(
            {"node_id": client.node_id, "epoch": round(time.time(), 3)},
            client.token,
        )
        poll_resp = _post_hive_json(f"{base}/hive/v1/tasks/poll", poll_req, timeout=timeout)
        for task in poll_resp.get("tasks", []):
            try:
                result_env = client.execute_delegated_task(task)
            except Exception as task_exc:
                import sys
                print(f"[fritnet-client-ai] task {task.get('task_id')} failed: {task_exc}", file=sys.stderr, flush=True)
                result_env = build_hive_task_delegation(
                    task_id=str(task.get("task_id") or ""),
                    task_type=str(task.get("task_type") or "endpoint_check"),
                    payload=dict(task.get("payload") or {}),
                    assigned_to=client.node_id,
                    status="failed",
                    result={"error": str(task_exc)},
                    token=client.token or None,
                )
            _post_hive_json(f"{base}/hive/v1/tasks/result", result_env, timeout=timeout)
            tasks_done += 1
    except Exception as exc:
        import sys
        print(f"[fritnet-client-ai] task poll/exec error: {exc}", file=sys.stderr, flush=True)

    return {
        "ok": bool(handshake_resp.get("ok")),
        "attestation_score": digest.get("attestation_score"),
        "inference_mode": digest.get("inference_mode"),
        "hardware_tier": digest.get("hardware_tier"),
        "active_model": digest.get("active_model"),
        "outbox_queued": eff_outbox.stats()["queued"] if eff_outbox is not None else 0,
        "broadcast_applied": bcast_applied,
        "advisory_verified": advisory_verified,
        "host_ai_advisory": verified_advisory,
        "escalations_sent": escalations_sent,
        "tasks_processed": tasks_done,
        "posture": client.current_posture(),
        "c2_poll_ok": c2_poll_ok,
        "c2_directives_processed": c2_directives_processed,
        "forensic_alerts_flushed": forensic_alerts_flushed,
    }
