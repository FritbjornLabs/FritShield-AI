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
import hashlib
import ipaddress
import json
import os
import re
import secrets
import socket
import ssl
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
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
from .safe_http import safe_urlopen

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
    if subnets:
        return subnets
    env_subnet = (os.environ.get("FRITSHIELD_LAN_SUBNET") or "").strip()
    return [env_subnet] if env_subnet else []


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
        with safe_urlopen(req, timeout=timeout) as resp:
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
        *,
        gateway: Any = None,
        tls_port: Optional[int] = None,
        ssl_context: Any = None,
        git_mirror_dir: Optional[str] = None,
        staged_node_deb_path: Optional[str] = None,
    ) -> None:
        self.hive = hive
        self.bind_host = bind_host
        self.port = int(port)
        self.gateway = gateway
        self.tls_port = tls_port
        self.ssl_context = ssl_context
        self.git_mirror_dir = Path(git_mirror_dir) if git_mirror_dir else None
        self.staged_node_deb_path = Path(staged_node_deb_path) if staged_node_deb_path else None
        self._deb_meta_cache: Dict[str, Any] = {}
        self.tls_address: Optional[Tuple[str, int]] = None
        self._httpd: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self._httpd_tls: Optional[ThreadingHTTPServer] = None
        self._thread_tls: Optional[threading.Thread] = None
        self.require_tls_for_remote_pair: bool = True
        self.pair_rate_limit: int = 10
        self.pair_rate_window_sec: float = 60.0
        self.hmac_fail_rate_limit: int = 20
        self.hmac_fail_window_sec: float = 60.0
        self._rate_lock = threading.Lock()
        self._pair_attempts_by_ip: Dict[str, List[float]] = {}
        self._hmac_fails_by_ip: Dict[str, List[float]] = {}

    def _check_pair_rate_limit(self, peer_ip: str) -> bool:
        now = time.time()
        with self._rate_lock:
            hist = [t for t in self._pair_attempts_by_ip.get(peer_ip, []) if now - t <= self.pair_rate_window_sec]
            if len(hist) >= max(1, int(self.pair_rate_limit)):
                self._pair_attempts_by_ip[peer_ip] = hist
                return False
            hist.append(now)
            self._pair_attempts_by_ip[peer_ip] = hist
            return True

    def _is_hmac_rate_limited(self, peer_ip: str) -> bool:
        now = time.time()
        with self._rate_lock:
            hist = [t for t in self._hmac_fails_by_ip.get(peer_ip, []) if now - t <= self.hmac_fail_window_sec]
            self._hmac_fails_by_ip[peer_ip] = hist
            return len(hist) >= max(1, int(self.hmac_fail_rate_limit))

    def _record_hmac_failure(self, peer_ip: str) -> int:
        now = time.time()
        with self._rate_lock:
            hist = [t for t in self._hmac_fails_by_ip.get(peer_ip, []) if now - t <= self.hmac_fail_window_sec]
            hist.append(now)
            self._hmac_fails_by_ip[peer_ip] = hist
            return len(hist)

    def start(self) -> Tuple[str, int]:
        hive = self.hive
        gateway = self.gateway
        server_self = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def setup(self) -> None:
                self.request.settimeout(30.0)
                super().setup()

            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_OPTIONS(self) -> None:
                # Same-origin MobileMan PWA: no CORS is granted to any foreign origin.
                self.send_response(HTTPStatus.NO_CONTENT)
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

            def _find_staged_node_deb(self) -> Optional[Path]:
                candidates: List[Path] = []
                if server_self.staged_node_deb_path is not None:
                    candidates.append(server_self.staged_node_deb_path)
                candidates.extend([
                    Path("/opt/sentinel-healer/packages/fritshield-unity-node_latest_amd64.deb"),
                    Path(__file__).resolve().parent.parent / "dist" / "apt" / "fritshield-unity-node_latest_amd64.deb",
                ])
                dist_dir = Path(__file__).resolve().parent.parent / "dist"
                if dist_dir.is_dir():
                    candidates.extend(sorted(dist_dir.glob("fritshield-unity-node_*_amd64.deb"), reverse=True))
                for cand in candidates:
                    if cand.is_file() and not cand.is_symlink():
                        return cand
                return None

            def _find_lan_git_mirror(self) -> Optional[Path]:
                candidates: List[Path] = []
                if server_self.git_mirror_dir is not None:
                    candidates.append(server_self.git_mirror_dir)
                candidates.extend([
                    Path("/opt/sentinel-healer/git-mirror/sentinel-stack.git"),
                    Path.home() / "git-mirrors" / "sentinel-stack.git",
                ])
                for cand in candidates:
                    if cand.is_dir() and not cand.is_symlink() and (cand / "HEAD").is_file() and (cand / "objects").is_dir():
                        return cand
                return None

            def _resolve_deb_metadata(self, deb_file: Path) -> Tuple[str, str, int]:
                st = deb_file.stat()
                cache_key = f"{deb_file}:{st.st_mtime_ns}:{st.st_size}"
                cached = server_self._deb_meta_cache.get(cache_key)
                if cached is not None:
                    return cached
                data = deb_file.read_bytes()
                sha = hashlib.sha256(data).hexdigest()
                ver = ""
                try:
                    res = subprocess.run(
                        ["dpkg-deb", "-f", str(deb_file), "Version"],
                        capture_output=True,
                        text=True,
                        timeout=5,
                    )
                    if res.returncode == 0:
                        ver = (res.stdout or "").strip()
                except Exception:
                    ver = ""
                if not ver:
                    parts = deb_file.name.split("_")
                    ver = parts[1] if len(parts) >= 3 and parts[1] != "latest" else "0.4.2"
                meta = (ver, sha, len(data))
                server_self._deb_meta_cache.clear()
                server_self._deb_meta_cache[cache_key] = meta
                return meta

            def _resolve_host_git_commits(self) -> Tuple[str, str]:
                full_sha = ""
                short_sha = ""
                mirror = self._find_lan_git_mirror()
                if mirror is not None:
                    try:
                        r_full = subprocess.run(["git", "--git-dir", str(mirror), "rev-parse", "HEAD"], capture_output=True, text=True, timeout=3)
                        if r_full.returncode == 0:
                            full_sha = (r_full.stdout or "").strip()
                            short_sha = full_sha[:7]
                    except Exception:
                        pass
                if not full_sha:
                    for p in (Path("/opt/sentinel-healer/GIT_COMMIT_FULL"), Path("/opt/sentinel-healer/VERSION")):
                        if p.is_file() and not p.is_symlink():
                            val = p.read_text(encoding="utf-8").strip()
                            if len(val) == 40:
                                full_sha = val
                            elif val and not short_sha:
                                short_sha = val
                if not short_sha and full_sha:
                    short_sha = full_sha[:7]
                return full_sha or short_sha, short_sha or full_sha[:7]

            def _find_apt_keyring(self) -> Optional[Path]:
                for cand in (
                    Path("/etc/apt/keyrings/fritshield-archive-keyring.gpg"),
                    Path("/etc/fritshield/fritshield-archive-keyring.gpg"),
                    Path(__file__).resolve().parent.parent / "dist" / "apt" / "fritshield-archive-keyring.gpg",
                ):
                    if cand.is_file() and not cand.is_symlink():
                        return cand
                return None

            def _is_tls_request(self) -> bool:
                return isinstance(getattr(self, "connection", None), ssl.SSLSocket)

            def _is_loopback_peer(self) -> bool:
                ip_str = str(self.client_address[0]) if getattr(self, "client_address", None) else ""
                try:
                    return ipaddress.ip_address(ip_str).is_loopback
                except ValueError:
                    return False

            def _resolve_host_origin(self) -> str:
                scheme = "https" if self._is_tls_request() else "http"
                srv_addr = self.server.server_address
                if srv_addr and srv_addr[0] not in ("0.0.0.0", "::", ""):
                    return f"{scheme}://{srv_addr[0]}:{srv_addr[1]}"
                host_hdr = (self.headers.get("Host") or "").strip()
                if re.fullmatch(r"[A-Za-z0-9._:-]{1,253}", host_hdr):
                    return f"{scheme}://{host_hdr}"
                return f"{scheme}://{srv_addr[0]}:{srv_addr[1]}"

            def _resolve_workstation_bootstrap_origin(self) -> str:
                """Prefer the Host's HTTPS TLS port when TLS gateway is active so bootstrap downloads use TLS."""
                origin = self._resolve_host_origin()
                if origin.startswith("https://"):
                    return origin
                if server_self.tls_port is not None and server_self.ssl_context is not None:
                    parsed = urllib.parse.urlsplit(origin)
                    host_only = parsed.hostname or "127.0.0.1"
                    if ":" in host_only and not host_only.startswith("["):
                        host_only = f"[{host_only}]"
                    return f"https://{host_only}:{int(server_self.tls_port)}"
                return origin

            def _resolve_workstation_ca_pem(self) -> Tuple[Optional[bytes], str]:
                """Returns `(ca_pem_bytes, sha256_hex)` for the Host's local TLS CA if enabled."""
                if gateway is not None and getattr(gateway, "tls", None) is not None:
                    try:
                        pem = gateway.tls.ca_pem()
                        if pem:
                            return pem, hashlib.sha256(pem).hexdigest()
                    except Exception:
                        pass
                return None, ""

            def _resolve_plain_origin(self) -> str:
                """Returns the Host's HTTP :8790 origin (used strictly for initial CA download with out-of-band SHA-256 verification)."""
                srv_addr = self.server.server_address
                host_hdr = (self.headers.get("Host") or "").strip()
                host_only = ""
                if host_hdr:
                    parsed = urllib.parse.urlsplit(f"http://{host_hdr}")
                    host_only = parsed.hostname or ""
                if not host_only and srv_addr and srv_addr[0] not in ("0.0.0.0", "::", ""):
                    host_only = str(srv_addr[0])
                if not host_only:
                    host_only = "127.0.0.1"
                if ":" in host_only and not host_only.startswith("["):
                    host_only = f"[{host_only}]"
                return f"http://{host_only}:{int(server_self.port)}"

            def _render_workstation_install_script(self) -> str:
                origin = self._resolve_workstation_bootstrap_origin()
                pub_info = hive.get_c2_pubkey_info() if hasattr(hive, "get_c2_pubkey_info") else {}
                pub_b64 = str(pub_info.get("host_pubkey_b64") or "")
                deb_file = self._find_staged_node_deb()
                has_local_deb = deb_file is not None
                kr_file = self._find_apt_keyring()
                kr_sha256 = hashlib.sha256(kr_file.read_bytes()).hexdigest() if kr_file is not None else ""
                is_https_origin = origin.startswith("https://")
                return f"""#!/usr/bin/env bash
# FritShield Host-Served LAN Workstation Node Bootstrap (Verified, Zero Git Clone)
set -euo pipefail
if [ "$(id -u)" -ne 0 ]; then
    echo "Run as root after verifying signature/TLS: sudo bash install.sh [--pair CODE] [--model TAG | --no-ai]" >&2
    exit 1
fi
echo "================================================================================"
echo "  FritShield LAN Workstation Bootstrap -> Host {origin}"
echo "  Third-Party AI Notice: Ollama/Qwen/Gemma/Gemini models are 3rd-party software"
echo "  provided strictly 'AS IS' under upstream licenses. Override via --model/--no-ai."
echo "================================================================================"
CURL_TLS_ARGS=()
if [ -n "${{FRITSHIELD_HOST_CA:-}}" ] && [ -f "${{FRITSHIELD_HOST_CA}}" ]; then
    CURL_TLS_ARGS+=(--cacert "${{FRITSHIELD_HOST_CA}}")
elif [ -f "/etc/fritshield/host-ca.pem" ]; then
    CURL_TLS_ARGS+=(--cacert "/etc/fritshield/host-ca.pem")
elif [ "{1 if is_https_origin else 0}" = "1" ]; then
    echo "[ERROR] Missing pinned Host CA at /etc/fritshield/host-ca.pem (or set FRITSHIELD_HOST_CA)." >&2
    echo "        Download /workstation/host-ca.pem, verify its SHA-256 fingerprint out-of-band, and save it to /etc/fritshield/host-ca.pem." >&2
    exit 1
fi
TMP_DEB="$(mktemp /tmp/fritshield-unity-node.XXXXXX.deb)"
TMP_MANIFEST="$(mktemp /tmp/fritshield-manifest.XXXXXX.json)"
trap 'rm -f "$TMP_DEB" "$TMP_MANIFEST"' EXIT
if [ "{1 if has_local_deb else 0}" = "1" ]; then
    curl -fsSL "${{CURL_TLS_ARGS[@]}}" "{origin}/workstation/version" -o "$TMP_MANIFEST"
    curl -fsSL "${{CURL_TLS_ARGS[@]}}" "{origin}/workstation/fritshield-unity-node.deb" -o "$TMP_DEB"
    echo "[1/2] Verifying fritshield-unity-node.deb against signed Host manifest..."
    python3 - "$TMP_MANIFEST" "$TMP_DEB" "{pub_b64}" <<'PYVERIFY'
import base64, hashlib, json, sys
manifest = json.loads(open(sys.argv[1], "r", encoding="utf-8").read())
pub_b64 = sys.argv[3].strip()
sig_b64 = str(manifest.get("ed25519_signature") or "").strip()
if not pub_b64:
    raise SystemExit("FAIL-CLOSED: Host Ed25519 public key missing from bootstrap script; refusing unverified LAN .deb.")
if not sig_b64:
    raise SystemExit("FAIL-CLOSED: Host manifest missing required ed25519_signature.")
try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
except ImportError as exc:
    raise SystemExit("FAIL-CLOSED: python3-cryptography is required to verify Host Ed25519 manifest signature.") from exc
signed_fields = {{
    "package": str(manifest.get("package") or ""),
    "version": str(manifest.get("version") or ""),
    "sha256": str(manifest.get("sha256") or ""),
    "size_bytes": int(manifest.get("size_bytes") or 0),
    "git_commit": str(manifest.get("git_commit") or ""),
    "git_short_commit": str(manifest.get("git_short_commit") or ""),
}}
canonical = b"FRITSHIELD_LAN_UPDATE_V1\\x00" + json.dumps(signed_fields, sort_keys=True, separators=(",", ":")).encode("utf-8")
pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(pub_b64))
pub.verify(base64.b64decode(sig_b64), canonical)
expected_sha = signed_fields["sha256"].strip().lower()
if not expected_sha or len(expected_sha) != 64:
    raise SystemExit("FAIL-CLOSED: Signed manifest missing valid sha256.")
actual_sha = hashlib.sha256(open(sys.argv[2], "rb").read()).hexdigest().lower()
if actual_sha != expected_sha:
    raise SystemExit(f"FAIL-CLOSED: DEB SHA-256 mismatch: expected={{expected_sha}} got={{actual_sha}}")
print(f"Verified Ed25519 signature and DEB SHA-256={{actual_sha}}")
PYVERIFY
    DEBIAN_FRONTEND=noninteractive apt-get update -qq || true
    DEBIAN_FRONTEND=noninteractive apt-get install -y "$TMP_DEB"
else
    echo "[1/2] Installing fritshield-unity-node from https://fritbjornlabs.com/apt..."
    KEYRING_PATH="/etc/apt/keyrings/fritshield-archive-keyring.gpg"
    EXPECTED_KEYRING_SHA256="${{FRITSHIELD_KEYRING_SHA256:-{kr_sha256}}}"
    install -d -m 0755 /etc/apt/keyrings /etc/apt/sources.list.d
    if [ ! -s "$KEYRING_PATH" ]; then
        TMP_KR="$(mktemp /tmp/fritshield-keyring.XXXXXX.gpg)"
        if ! curl -fsSL "${{CURL_TLS_ARGS[@]}}" "{origin}/workstation/fritshield-archive-keyring.gpg" -o "$TMP_KR" 2>/dev/null \\
           && ! curl -fsSL "https://fritbjornlabs.com/apt/fritshield-archive-keyring.gpg" -o "$TMP_KR"; then
            rm -f "$TMP_KR"
            echo "[ERROR] Missing APT archive keyring $KEYRING_PATH." >&2
            exit 1
        fi
        if [ -n "$EXPECTED_KEYRING_SHA256" ]; then
            GOT_KR_SHA="$(sha256sum "$TMP_KR" | awk '{{print $1}}')"
            if [ "$GOT_KR_SHA" != "$EXPECTED_KEYRING_SHA256" ]; then
                rm -f "$TMP_KR"
                echo "[ERROR] APT keyring SHA-256 mismatch (expected $EXPECTED_KEYRING_SHA256, got $GOT_KR_SHA)." >&2
                exit 1
            fi
        fi
        mv "$TMP_KR" "$KEYRING_PATH"
        chmod 0644 "$KEYRING_PATH"
    fi
    echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/fritshield-archive-keyring.gpg] https://fritbjornlabs.com/apt stable main" > /etc/apt/sources.list.d/fritshield.list
    chmod 644 /etc/apt/sources.list.d/fritshield.list
    DEBIAN_FRONTEND=noninteractive apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y fritshield-unity-node
fi
SETUP_ARGS=(--host "{origin}")
if [ -n "{pub_b64}" ]; then
    SETUP_ARGS+=(--host-pubkey-b64 "{pub_b64}")
fi
echo "[2/2] Configuring lightweight Workstation AI & Host pairing..."
exec /usr/bin/fritshield-workstation-setup "${{SETUP_ARGS[@]}}" "$@"
"""

            def do_GET(self) -> None:
                if gateway is not None and gateway.handle(self, "GET"):
                    return
                req_path = self.path.split("?", 1)[0]
                if req_path == "/hive/v1/discover":
                    deb_file = self._find_staged_node_deb()
                    origin = self._resolve_host_origin()
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "service": "fritnet-host-hive",
                            "schema_version": HIVE_SCHEMA_VERSION,
                            "hostname": hive.hostname,
                            "rule_version": hive.rule_version,
                            "workstation_bootstrap_url": f"{origin}/workstation",
                            "lan_update_manifest_url": f"{origin}/workstation/version",
                            "lan_git_repo_url": f"{origin}/repos/sentinel-stack.git",
                            "node_deb_available": deb_file is not None,
                        },
                    )
                    return
                if req_path == "/workstation/version":
                    origin = self._resolve_host_origin()
                    deb_file = self._find_staged_node_deb()
                    mirror_dir = self._find_lan_git_mirror()
                    full_sha, short_sha = self._resolve_host_git_commits()
                    pub_info = hive.get_c2_pubkey_info() if hasattr(hive, "get_c2_pubkey_info") else {}
                    ver, sha, sz = ("", "", 0)
                    if deb_file is not None:
                        ver, sha, sz = self._resolve_deb_metadata(deb_file)
                    manifest: Dict[str, Any] = {
                        "ok": True,
                        "host": hive.hostname,
                        "package": "fritshield-unity-node",
                        "version": ver,
                        "sha256": sha,
                        "size_bytes": sz,
                        "git_commit": full_sha,
                        "git_short_commit": short_sha,
                        "node_deb_available": deb_file is not None,
                        "deb_url": f"{origin}/workstation/fritshield-unity-node.deb" if deb_file is not None else None,
                        "git_mirror_available": mirror_dir is not None,
                        "git_repo_url": f"{origin}/repos/sentinel-stack.git" if mirror_dir is not None else None,
                        "host_pubkey_fingerprint": pub_info.get("host_pubkey_fingerprint"),
                    }
                    c2_signer = (
                        hive._get_c2_signer()
                        if hasattr(hive, "_get_c2_signer")
                        else (getattr(hive, "c2_signer", None) or getattr(hive, "_c2_signer", None))
                    )
                    if c2_signer is not None and hasattr(c2_signer, "sign_lan_update_manifest"):
                        manifest = c2_signer.sign_lan_update_manifest(manifest)
                    self._send_json(HTTPStatus.OK, manifest)
                    return
                if req_path.startswith("/repos/sentinel-stack.git/"):
                    qs = urllib.parse.urlsplit(self.path).query
                    if "git-receive-pack" in qs:
                        self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "pull_only_mirror"})
                        return
                    mirror_dir = self._find_lan_git_mirror()
                    if mirror_dir is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "git_mirror_not_staged"})
                        return
                    rel_sub = req_path[len("/repos/sentinel-stack.git/"):].lstrip("/")
                    if not rel_sub or ".." in rel_sub.split("/"):
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "invalid_path"})
                        return
                    base_real = mirror_dir.resolve()
                    cand_path = mirror_dir / rel_sub
                    if cand_path.is_symlink():
                        self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "symlink_rejected"})
                        return
                    full_real = cand_path.resolve()
                    if not str(full_real).startswith(str(base_real) + os.sep) or not full_real.is_file():
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "not_found"})
                        return
                    data = full_real.read_bytes()
                    ctype = "text/plain; charset=utf-8" if rel_sub in ("HEAD", "info/refs", "packed-refs", "objects/info/packs") or rel_sub.startswith("refs/") else "application/octet-stream"
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", ctype)
                    self.send_header("Content-Length", str(len(data)))
                    self.send_header("Cache-Control", "no-cache")
                    self.end_headers()
                    self.wfile.write(data)
                    self.close_connection = True
                    return
                if req_path in ("/workstation", "/workstation/"):
                    origin = self._resolve_workstation_bootstrap_origin()
                    plain_origin = self._resolve_plain_origin()
                    pub_info = hive.get_c2_pubkey_info() if hasattr(hive, "get_c2_pubkey_info") else {}
                    fp = str(pub_info.get("host_pubkey_fingerprint") or "uninitialized")
                    pub_b64 = str(pub_info.get("host_pubkey_b64") or "")
                    ca_pem, ca_sha256 = self._resolve_workstation_ca_pem()
                    deb_avail = self._find_staged_node_deb() is not None
                    ca_flag = "--cacert /etc/fritshield/host-ca.pem " if origin.startswith("https://") else ""
                    ca_step = (
                        f"# 1. Fetch Host CA and verify its SHA-256 matches the Host HUD out-of-band ({ca_sha256}):\n"
                        f"sudo install -d -m 0755 /etc/fritshield\n"
                        f"curl -fsSL {plain_origin}/workstation/host-ca.pem -o /tmp/host-ca.pem\n"
                        f"echo \"{ca_sha256}  /tmp/host-ca.pem\" | sha256sum -c -\n"
                        f"sudo install -m 0644 /tmp/host-ca.pem /etc/fritshield/host-ca.pem\n"
                        if ca_pem is not None
                        else f"# 1. Verify Host C2 key fingerprint ({fp}) out-of-band:\n"
                    )
                    verify_cmd = (
                        "python3 -c 'import base64,json; from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey; "
                        f"s=json.load(open(\"/tmp/fritshield-install.sh.sig\")); "
                        f"Ed25519PublicKey.from_public_bytes(base64.b64decode(\"{pub_b64}\")).verify("
                        "base64.b64decode(s[\"signature_b64\"]), b\"FRITSHIELD_BOOTSTRAP_SCRIPT_V1\\x00\"+open(\"/tmp/fritshield-install.sh\",\"rb\").read()); print(\"SIG OK\")'"
                        if pub_b64
                        else "# Host Ed25519 C2 key not yet initialized on Host"
                    )
                    html_doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>FritShield Workstation LAN Bootstrap</title>
<style>body{{font-family:system-ui,sans-serif;background:#09101a;color:#e2e8f0;max-width:840px;margin:2rem auto;padding:0 1.25rem;line-height:1.55}}
code,pre{{font-family:monospace;background:#0f1b2d;border:1px solid #1e293b;border-radius:8px}}
pre{{padding:1rem;overflow-x:auto}}code{{padding:0.15rem 0.35rem}}
.box{{background:#0d1726;border:1px solid #1e3a5f;border-radius:10px;padding:1rem 1.25rem;margin:1rem 0}}
.warn{{border-color:#b45309;background:#1c1508}}</style></head>
<body>
<h1>FritShield Workstation Node &mdash; Zero-Clone LAN Deployment</h1>
<p>Host Hive: <code>{origin}</code> (<code>{hive.hostname}</code>) &bull; Ed25519 C2 Key Fingerprint: <code>{fp}</code> &bull; TLS CA SHA-256: <code>{ca_sha256[:16] if ca_sha256 else 'tls-disabled'}</code> &bull; Local Node <code>.deb</code> Cached: <code>{'yes' if deb_avail else 'fallback to fritbjornlabs.com/apt'}</code></p>
<div class="box">
  <h3>Verified Workstation Install &amp; Pairing (Pin Host CA + Verify Ed25519 Signature Before Executing)</h3>
  <pre>{ca_step}# 2. Download installer &amp; detached Ed25519 signature over TLS:
curl -fsSL {ca_flag}{origin}/workstation/install.sh -o /tmp/fritshield-install.sh
curl -fsSL {ca_flag}{origin}/workstation/install.sh.sig -o /tmp/fritshield-install.sh.sig
# 3. Verify Ed25519 signature against Host C2 key ({fp}) before running as root:
{verify_cmd}
# 4. Run verified installer:
sudo bash /tmp/fritshield-install.sh --pair FRIT-XXXX-XXXX-XXXX</pre>
  <p>Choose your own AI model or run zero-AI mode anytime:</p>
  <pre># Auto-tiered defaults: qwen2.5:0.5b (~400 MB) on 4-6 GB laptops | qwen2.5:1.5b (~1 GB) on CPU PCs | gemma4-fast on GPU/16 GB+
sudo bash /tmp/fritshield-install.sh --pair FRIT-XXXX-XXXX-XXXX --model qwen2.5:1.5b
sudo bash /tmp/fritshield-install.sh --pair FRIT-XXXX-XXXX-XXXX --no-ai</pre>
</div>
<div class="box warn">
  <strong>Third-Party AI &ldquo;AS IS&rdquo; &amp; User Choice Disclosure:</strong>
  Ollama, Qwen, Gemma, Gemini, and any user-selected AI models are independent third-party software provided strictly
  <strong>&ldquo;AS IS&rdquo;</strong> under their respective upstream licenses without warranty or affiliation. You have unrestricted freedom
  to choose any model (<code>--model &lt;tag&gt;</code>) or disable local AI (<code>--no-ai</code>).
</div>
</body></html>"""
                    raw = html_doc.encode("utf-8")
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(raw)))
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.end_headers()
                    self.wfile.write(raw)
                    self.close_connection = True
                    return
                if req_path in ("/workstation/host-ca.pem", "/workstation/ca.pem"):
                    ca_pem, ca_sha256 = self._resolve_workstation_ca_pem()
                    if ca_pem is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "host_ca_unavailable"})
                        return
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "application/x-pem-file")
                    self.send_header("Content-Length", str(len(ca_pem)))
                    self.send_header("X-CA-SHA256", ca_sha256)
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.end_headers()
                    self.wfile.write(ca_pem)
                    self.close_connection = True
                    return
                if req_path == "/workstation/host_pubkey.ed25519":
                    pub_info = hive.get_c2_pubkey_info() if hasattr(hive, "get_c2_pubkey_info") else {}
                    pem_str = str(pub_info.get("host_pubkey_pem") or "")
                    if not pem_str:
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "host_pubkey_unavailable"})
                        return
                    raw_pub = pem_str.encode("utf-8")
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "application/x-pem-file")
                    self.send_header("Content-Length", str(len(raw_pub)))
                    self.send_header("X-Pubkey-Fingerprint", str(pub_info.get("host_pubkey_fingerprint") or ""))
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.end_headers()
                    self.wfile.write(raw_pub)
                    self.close_connection = True
                    return
                if req_path == "/workstation/install.sh":
                    script = self._render_workstation_install_script()
                    raw = script.encode("utf-8")
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "text/x-shellscript; charset=utf-8")
                    self.send_header("Content-Length", str(len(raw)))
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.end_headers()
                    self.wfile.write(raw)
                    self.close_connection = True
                    return
                if req_path == "/workstation/install.sh.sig":
                    script_bytes = self._render_workstation_install_script().encode("utf-8")
                    c2_signer = (
                        hive._get_c2_signer()
                        if hasattr(hive, "_get_c2_signer")
                        else (getattr(hive, "c2_signer", None) or getattr(hive, "_c2_signer", None))
                    )
                    if c2_signer is None or not hasattr(c2_signer, "sign_bootstrap_script"):
                        self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"ok": False, "error": "c2_signer_unavailable"})
                        return
                    signed_meta = c2_signer.sign_bootstrap_script(script_bytes)
                    pub_info = hive.get_c2_pubkey_info() if hasattr(hive, "get_c2_pubkey_info") else {}
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            **signed_meta,
                            "host_pubkey_fingerprint": pub_info.get("host_pubkey_fingerprint"),
                            "host_pubkey_b64": pub_info.get("host_pubkey_b64"),
                        },
                    )
                    return
                if req_path == "/workstation/fritshield-archive-keyring.gpg":
                    kr_file = self._find_apt_keyring()
                    if kr_file is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "apt_keyring_not_staged"})
                        return
                    data = kr_file.read_bytes()
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "application/pgp-keys")
                    self.send_header("Content-Length", str(len(data)))
                    self.send_header("Cache-Control", "no-cache")
                    self.end_headers()
                    self.wfile.write(data)
                    self.close_connection = True
                    return
                if req_path == "/workstation/fritshield-unity-node.deb":
                    deb_file = self._find_staged_node_deb()
                    if deb_file is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "node_deb_not_staged"})
                        return
                    data = deb_file.read_bytes()
                    sha = hashlib.sha256(data).hexdigest()
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "application/vnd.debian.binary-package")
                    self.send_header("Content-Disposition", 'attachment; filename="fritshield-unity-node_latest_amd64.deb"')
                    self.send_header("Content-Length", str(len(data)))
                    self.send_header("X-Content-SHA256", sha)
                    self.send_header("Cache-Control", "no-cache")
                    self.end_headers()
                    self.wfile.write(data)
                    self.close_connection = True
                    return
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

            def do_POST(self) -> None:
                if gateway is not None and gateway.handle(self, "POST"):
                    return
                body = self._read_json()
                if body is None:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_json"})
                    return

                if self.path == "/hive/v1/pair":
                    peer_ip = str(self.client_address[0]) if getattr(self, "client_address", None) else "unknown"
                    if not server_self._check_pair_rate_limit(peer_ip):
                        if hasattr(hive, "_record_ledger"):
                            hive._record_ledger(
                                "hive_rate_limit",
                                "high",
                                "PAIR_RATE_LIMITED",
                                f"Rate-limited /hive/v1/pair from {peer_ip}",
                                {"peer_ip": peer_ip},
                            )
                        self._send_json(HTTPStatus.TOO_MANY_REQUESTS, {"ok": False, "error": "pair_rate_limited"})
                        return
                    if server_self.require_tls_for_remote_pair and not self._is_tls_request() and not self._is_loopback_peer():
                        if hasattr(hive, "_record_ledger"):
                            hive._record_ledger(
                                "hive_security_violation",
                                "high",
                                "PLAINTEXT_PAIR_REJECTED",
                                f"Rejected plaintext HTTP /hive/v1/pair from non-loopback peer {peer_ip}",
                                {"peer_ip": peer_ip},
                            )
                        self._send_json(
                            HTTPStatus.FORBIDDEN,
                            {"ok": False, "error": "tls_required_for_pairing"},
                        )
                        return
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

                peer_ip = str(self.client_address[0]) if getattr(self, "client_address", None) else "unknown"
                if server_self._is_hmac_rate_limited(peer_ip):
                    self._send_json(HTTPStatus.TOO_MANY_REQUESTS, {"ok": False, "error": "hmac_auth_rate_limited"})
                    return

                if self.path == "/hive/v1/handshake":
                    if _has_non_finite_float(body):
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "non_finite_float"})
                        return
                    ok, msg, broadcast = hive.ingest_client_digest(body, peer_ip=peer_ip)
                    if not ok:
                        is_unauth = "signature" in msg.lower() or "unregistered" in msg.lower()
                        if is_unauth:
                            fails = server_self._record_hmac_failure(peer_ip)
                            if fails >= server_self.hmac_fail_rate_limit and hasattr(hive, "_record_ledger"):
                                hive._record_ledger(
                                    "hive_rate_limit",
                                    "high",
                                    "HMAC_AUTH_RATE_LIMITED",
                                    f"Rate-limited repeated HMAC failures from {peer_ip}",
                                    {"peer_ip": peer_ip, "failures": fails},
                                )
                        status = HTTPStatus.UNAUTHORIZED if is_unauth else HTTPStatus.BAD_REQUEST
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
                        server_self._record_hmac_failure(peer_ip)
                        self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized"})
                        return
                    replay_ok, replay_msg = hive._verify_hive_replay_and_skew("tasks_poll", nid, body)
                    if not replay_ok:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": replay_msg})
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
                        is_unauth = "signature" in msg.lower()
                        if is_unauth:
                            server_self._record_hmac_failure(peer_ip)
                        status = HTTPStatus.UNAUTHORIZED if is_unauth else HTTPStatus.BAD_REQUEST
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
                        is_unauth = "unauthorized" in msg.lower()
                        if is_unauth:
                            server_self._record_hmac_failure(peer_ip)
                        status = (
                            HTTPStatus.TOO_MANY_REQUESTS
                            if "quota_exceeded" in msg.lower()
                            else (HTTPStatus.UNAUTHORIZED if is_unauth else HTTPStatus.BAD_REQUEST)
                        )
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

                if self.path == "/hive/v1/sniper/comm":
                    if _has_non_finite_float(body):
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "non_finite_float"})
                        return
                    ok, status_msg, receipt = hive.handle_sniper_comm(body)
                    if not ok or receipt is None:
                        is_unauth = "signature" in status_msg.lower() or "unregistered" in status_msg.lower()
                        if is_unauth:
                            server_self._record_hmac_failure(peer_ip)
                        http_st = HTTPStatus.UNAUTHORIZED if is_unauth else HTTPStatus.BAD_REQUEST
                        self._send_json(http_st, {"ok": False, "error": status_msg})
                        return
                    hive.export_hud_snapshot()
                    s_nid = _sanitize_log_token(body.get("node_id") or "unknown", 64)
                    s_intent = _sanitize_log_token(body.get("intent") or "comm", 32)
                    s_sev = _sanitize_log_token(body.get("severity") or "low", 24)
                    s_st = _sanitize_log_token(receipt.get("status") or status_msg, 32)
                    s_bc = _sanitize_log_token(receipt.get("bashcraft_tool_id") or "none", 32)
                    print(
                        f"[fritnet-host-hive] [SNIPER_COMM] node={s_nid} intent={s_intent} "
                        f"severity={s_sev} receipt_status={s_st} bashcraft={s_bc}",
                        flush=True,
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, "status": status_msg, "receipt": receipt})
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

                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

        class _ReusableHTTPServer(ThreadingHTTPServer):
            allow_reuse_address = True

        class _TLSHTTPServer(_ReusableHTTPServer):
            fs_is_tls = True

            def get_request(self):  # type: ignore[override]
                sock, addr = super().get_request()
                sock.settimeout(30.0)
                return sock, addr

            def finish_request(self, request, client_address):  # type: ignore[override]
                # TLS handshake happens in the worker thread, so a slow client cannot block accept().
                try:
                    tls_sock = ctx.wrap_socket(request, server_side=True)
                except (OSError, ValueError):
                    try:
                        request.close()
                    except OSError:
                        pass
                    return
                super().finish_request(tls_sock, client_address)

        ctx = self.ssl_context
        self._httpd = _ReusableHTTPServer((self.bind_host, self.port), _Handler)
        self._httpd.fs_is_tls = False  # type: ignore[attr-defined]
        self._thread = threading.Thread(target=self._httpd.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        self._thread.start()
        if ctx is not None and self.tls_port is not None:
            self._httpd_tls = _TLSHTTPServer((self.bind_host, int(self.tls_port)), _Handler)
            self._thread_tls = threading.Thread(target=self._httpd_tls.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
            self._thread_tls.start()
            taddr = self._httpd_tls.server_address
            self.tls_address = (str(taddr[0]), int(taddr[1]))
        addr = self._httpd.server_address
        return str(addr[0]), int(addr[1])

    def stop(self) -> None:
        for attr in ("_httpd", "_httpd_tls"):
            srv = getattr(self, attr)
            if srv is not None:
                srv.shutdown()
                srv.server_close()
                setattr(self, attr, None)


def _post_hive_json(url: str, payload: Dict[str, Any], timeout: int = 10) -> Dict[str, Any]:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload, allow_nan=False).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with safe_urlopen(req, timeout=timeout) as resp:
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
    proactive_sniper_comm: Optional[bool] = None,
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
    client.next_follow_up_sec = None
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
            except urllib.error.HTTPError as http_exc:
                if http_exc.code == 400:
                    # Drop permanently rejected stale/replayed outbox item so fresh handshakes proceed
                    eff_outbox.mark_sent(did)
                    continue
                eff_outbox.mark_failed(did)
                break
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

    # Proactive Self-Aware Sniper AI Dialogue (Benign ignored; slightly-raised/help/permission sent BEFORE C2 & task polls
    # so self-approved Host BashCraft or C2 responses execute in this very same sync cycle!)
    sniper_comm_sent = False
    sniper_receipt_verified = False
    verified_sniper_receipt: Optional[Dict[str, Any]] = None
    eff_sniper_comm = bool(escalate_to_host) if proactive_sniper_comm is None else bool(proactive_sniper_comm)
    if eff_sniper_comm and handshake_resp.get("ok") and client.token:
        try:
            sniper_req = client.synthesize_proactive_sniper_comm(digest)
            if isinstance(sniper_req, dict):
                sniper_comm_sent = True
                comm_resp = _post_hive_json(f"{base}/hive/v1/sniper/comm", sniper_req, timeout=timeout)
                raw_rcpt = comm_resp.get("receipt") if isinstance(comm_resp, dict) else None
                if isinstance(raw_rcpt, dict):
                    sniper_receipt_verified, _ = client.apply_sniper_comm_receipt(
                        raw_rcpt,
                        expected_request_id=sniper_req.get("request_id"),
                    )
                    if sniper_receipt_verified:
                        verified_sniper_receipt = raw_rcpt
        except Exception:
            pass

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

    chat_turns_answered = 0
    if client.token:
        try:
            since_seq = int(getattr(client, "_chat_last_seq", 0) or 0)
            inbox_req = sign_hive_payload(
                {
                    "node_id": client.node_id,
                    "timestamp": round(time.time(), 3),
                    "nonce": secrets.token_hex(16),
                    "since": since_seq,
                },
                client.token,
            )
            inbox_resp = _post_hive_json(f"{base}/hive/v1/chat/node_inbox", inbox_req, timeout=timeout)
            if isinstance(inbox_resp, dict) and inbox_resp.get("ok"):
                try:
                    client._chat_last_seq = max(since_seq, int(inbox_resp.get("seq") or 0))
                except (TypeError, ValueError):
                    pass
                for turn in inbox_resp.get("turns") or []:
                    if not isinstance(turn, dict):
                        continue
                    room = str(turn.get("room") or "fleet")
                    trigger = turn.get("trigger") if isinstance(turn.get("trigger"), dict) else {}
                    in_reply_to = str(trigger.get("id") or "") or None
                    reply_text = client.answer_fleet_chat_turn(turn, digest=digest)
                    if not reply_text:
                        continue
                    post_req = sign_hive_payload(
                        {
                            "node_id": client.node_id,
                            "timestamp": round(time.time(), 3),
                            "nonce": secrets.token_hex(16),
                            "room": room,
                            "text": reply_text,
                            "in_reply_to": in_reply_to,
                        },
                        client.token,
                    )
                    post_resp = _post_hive_json(f"{base}/hive/v1/chat/node_post", post_req, timeout=timeout)
                    if isinstance(post_resp, dict) and post_resp.get("ok"):
                        chat_turns_answered += 1
        except Exception:
            # Never fail the client telemetry/C2 sync cycle if optional chat endpoints are absent or unreachable.
            pass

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
        "sniper_comm_sent": sniper_comm_sent,
        "sniper_receipt_verified": sniper_receipt_verified,
        "sniper_receipt": verified_sniper_receipt,
        "follow_up_in_sec": client.next_follow_up_sec,
        "triage_band": (client.self_awareness_state or {}).get("triage_band", "benign"),
        "escalations_sent": escalations_sent,
        "tasks_processed": tasks_done,
        "chat_turns_answered": chat_turns_answered,
        "posture": client.current_posture(),
        "c2_poll_ok": c2_poll_ok,
        "c2_directives_processed": c2_directives_processed,
        "forensic_alerts_flushed": forensic_alerts_flushed,
    }
