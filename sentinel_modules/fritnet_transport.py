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
import urllib.request
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple

from .fritnet_client_ai import FritnetClientAI
from .fritnet_host_hive import FritnetHostHive
from .hive_protocol import (
    HIVE_SCHEMA_VERSION,
    build_hive_task_delegation,
    sanitize_node_id,
    sign_hive_payload,
    verify_hive_payload,
)

DEFAULT_HIVE_PORT = 8790
MAX_HIVE_BODY_BYTES = 512 * 1024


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
    return subnets or ["192.168.1.0/24"]


def build_ufw_hive_commands(port: int = DEFAULT_HIVE_PORT, subnets: Optional[List[str]] = None) -> List[List[str]]:
    """Builds LAN/VPN-scoped UFW allow commands for the authenticated Hive transport port."""
    cmds: List[List[str]] = []
    seen = set()
    for cidr in (subnets or detect_local_lan_subnets()) + ["100.64.0.0/10", "10.88.0.0/24"]:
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
            data = json.loads(resp.read(8192).decode("utf-8"))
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

    # Check Tailscale peers if installed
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
    for cidr in detect_local_lan_subnets():
        try:
            net = ipaddress.ip_network(cidr, strict=False)
            if net.prefixlen >= 24:
                for ip in net.hosts():
                    s = str(ip)
                    if s not in probe_hosts:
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

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _send_json(self, status: int, body: Dict[str, Any]) -> None:
                raw = json.dumps(body, separators=(",", ":"), default=str).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(raw)

            def _read_json(self) -> Optional[Dict[str, Any]]:
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    return None
                if length <= 0 or length > MAX_HIVE_BODY_BYTES:
                    return None
                raw = self.rfile.read(length)
                try:
                    data = json.loads(raw.decode("utf-8"))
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
                    self._send_json(HTTPStatus.OK, {"ok": True, "node_id": nid, "token": tok, "message": msg})
                    return

                if self.path == "/hive/v1/handshake":
                    ok, msg, broadcast = hive.ingest_client_digest(body)
                    if not ok:
                        status = HTTPStatus.UNAUTHORIZED if "signature" in msg.lower() or "unregistered" in msg.lower() else HTTPStatus.BAD_REQUEST
                        self._send_json(status, {"ok": False, "error": msg})
                        return
                    nid = sanitize_node_id(body["node_id"])
                    signed_bcast = None
                    if broadcast:
                        signed_bcast = hive.sign_broadcast_for_node(broadcast, nid)
                    elif hive.rule_broadcasts:
                        latest = hive.rule_broadcasts[-1]
                        signed_bcast = hive.sign_broadcast_for_node(latest, nid)
                    hive.export_hud_snapshot()
                    node_info = hive.nodes.get(nid, {})
                    print(
                        f"[fritnet-host-hive] [HANDSHAKE] node={nid} score={node_info.get('attestation_score')} "
                        f"mode={node_info.get('inference_mode')} escalated={node_info.get('escalated_count', 0)} "
                        f"filtered={node_info.get('noise_filtered_count', 0)}",
                        flush=True,
                    )
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            "message": msg,
                            "rule_version": hive.rule_version,
                            "host_rule_broadcast": signed_bcast,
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
                    tok = hive._get_node_token(nid)
                    if not tok or not verify_hive_payload(body, tok):
                        self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized"})
                        return
                    hive.dispatch_pending_tasks()
                    assigned = [
                        t for t in hive.tasks.values()
                        if t.get("status") == "dispatched" and t.get("assigned_to") == nid
                    ]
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
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def pair_with_hive_host(
    host_url: str,
    pair_code: str,
    node_id: str,
    token_path: str,
    timeout: int = 10,
) -> str:
    """
    Redeems a single-use pairing code with the Fritnet Host and atomically
    stores the resulting `0600` HMAC token at `token_path` (rejecting symlinks).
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
    return token.strip()


def run_client_sync_cycle(
    client: FritnetClientAI,
    host_url: str,
    raw_events: Optional[List[Dict[str, Any]]] = None,
    timeout: int = 10,
    escalate_to_host: bool = True,
    outbox: Any = None,
) -> Dict[str, Any]:
    """
    Executes one full Tier-1 <-> Tier-2 sync cycle over HTTP:
    1. Prepares signed `client_telemetry_digest` (Ollama or deterministic fallback/only)
    2. Queues in SQLite `OutboxStore` (if provided) and flushes due digests with backoff
    3. Proxies any high/critical escalated anomalies to Host `/hive/v1/cloud_escalate`
    4. Polls `/hive/v1/tasks/poll`, executes any delegated tasks, and posts `/hive/v1/tasks/result`
    """
    base = host_url.rstrip("/")
    digest = client.prepare_connection_handshake(raw_events=raw_events)
    handshake_resp: Dict[str, Any] = {"ok": False}

    if outbox is not None:
        outbox.enqueue(digest)
        for item in outbox.pending(limit=10):
            did = item["digest_id"]
            try:
                resp = _post_hive_json(f"{base}/hive/v1/handshake", item["digest"], timeout=timeout)
                if resp.get("ok"):
                    outbox.mark_sent(did)
                    handshake_resp = resp
                else:
                    outbox.mark_failed(did)
            except Exception:
                outbox.mark_failed(did)
    else:
        handshake_resp = _post_hive_json(f"{base}/hive/v1/handshake", digest, timeout=timeout)

    bcast = handshake_resp.get("host_rule_broadcast")
    bcast_applied = False
    if isinstance(bcast, dict):
        bcast_applied, _ = client.apply_host_rule_broadcast(bcast)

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
        "outbox_queued": outbox.stats()["queued"] if outbox is not None else 0,
        "broadcast_applied": bcast_applied,
        "escalations_sent": escalations_sent,
        "tasks_processed": tasks_done,
    }
