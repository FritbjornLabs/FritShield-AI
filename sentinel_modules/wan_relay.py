"""
FritShield Single-Tenant WAN Relay & Host Outbound Long-Poll Connector
(MobileMan WAN Reporting Pilot — Stage 1B).

Architecture:
- `WanRelayServer`: Runs on a single-tenant VPS behind publicly trusted TLS
  (e.g. Caddy/Nginx + Let's Encrypt). It is NOT an authentication authority
  for phones—it strictly forwards signed phone WAN requests to the Host's
  outbound long-poll queue and returns the Host's Ed25519-signed responses.
- `HostWanRelayClient`: Runs on the home Host, connecting strictly OUTBOUND
  over TLS to the relay (zero home router port-forwarding), dispatching each
  relayed request through `HostWanReadOnlyAdapter` (`zone="wan"`).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import signal
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from sentinel_modules.wan_adapter import (
    ALLOWED_WAN_ROUTES,
    HostWanReadOnlyAdapter,
    PushAlertCoalescer,
    validate_push_endpoint_url,
)
from .safe_http import safe_urlopen

MAX_RELAY_BODY_BYTES = 65536


class WanRelayServer:
    """
    Single-tenant reverse HTTP long-poll relay for MobileMan read-only WAN reporting.
    """

    def __init__(
        self,
        *,
        host_relay_secret: str,
        bind_host: str = "127.0.0.1",
        port: int = 8890,
        request_timeout_sec: float = 15.0,
        rate_limit_per_min: int = 60,
        push_sender: Optional[Any] = None,
        push_coalescer: Optional[PushAlertCoalescer] = None,
        cors_allowed_origin: str = "",
    ) -> None:
        if not host_relay_secret or len(host_relay_secret) < 16:
            raise ValueError("host_relay_secret must be at least 16 characters")
        self.host_relay_secret = str(host_relay_secret)
        self.bind_host = bind_host
        self.port = int(port)
        self.request_timeout_sec = float(request_timeout_sec)
        self.rate_limit_per_min = max(1, int(rate_limit_per_min))
        self.push_sender = push_sender
        self.push_coalescer = push_coalescer or PushAlertCoalescer(min_interval_sec=60.0, max_per_hour=12)
        self.cors_allowed_origin = str(cors_allowed_origin or "").strip()

        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._pending_queue: List[Dict[str, Any]] = []
        self._waiters: Dict[str, Dict[str, Any]] = {}
        self._rate_by_ip: Dict[str, List[float]] = {}
        self.push_subscriptions: Dict[str, Dict[str, Any]] = {}
        self._httpd: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    def _check_rate_limit(self, key: str) -> bool:
        now = time.time()
        with self._lock:
            if len(self._rate_by_ip) > 4096:
                self._rate_by_ip = {
                    k: [t for t in v if now - t < 60.0]
                    for k, v in self._rate_by_ip.items()
                }
                self._rate_by_ip = {k: v for k, v in self._rate_by_ip.items() if v}
            hist = [t for t in self._rate_by_ip.get(key, []) if now - t < 60.0]
            if len(hist) >= self.rate_limit_per_min:
                self._rate_by_ip[key] = hist
                return False
            hist.append(now)
            self._rate_by_ip[key] = hist
            return True

    def start(self) -> Tuple[str, int]:
        relay = self

        class _RelayHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def _send_cors_headers(self, route: str) -> None:
                if relay.cors_allowed_origin and route.startswith("/wan/v1/"):
                    self.send_header("Access-Control-Allow-Origin", relay.cors_allowed_origin)
                    self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
                    self.send_header(
                        "Access-Control-Allow-Headers",
                        "Content-Type, X-FS-Device-Id, X-FS-Nonce, X-FS-Timestamp, X-FS-Signature",
                    )
                    self.send_header("Vary", "Origin")

            def _send_json(self, status: int, obj: Dict[str, Any], *, route: str = "") -> None:
                raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                self._send_cors_headers(route or self.path.split("?", 1)[0])
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(raw)
                self.close_connection = True

            def do_OPTIONS(self) -> None:
                route = self.path.split("?", 1)[0]
                if route.startswith("/wan/v1/") and relay.cors_allowed_origin:
                    self.send_response(HTTPStatus.NO_CONTENT)
                    self._send_cors_headers(route)
                    self.send_header("Content-Length", "0")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.close_connection = True
                    return
                self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "cors_not_allowed"}, route=route)

            def _read_json(self) -> Optional[Dict[str, Any]]:
                try:
                    length = int(self.headers.get("Content-Length") or "0")
                except ValueError:
                    return None
                if length == 0:
                    return {}
                if length < 0 or length > MAX_RELAY_BODY_BYTES:
                    return None
                try:
                    obj = json.loads(self.rfile.read(length).decode("utf-8"))
                    return obj if isinstance(obj, dict) else None
                except Exception:
                    return None

            def _check_host_secret(self) -> bool:
                supplied = (self.headers.get("X-Host-Relay-Secret") or "").strip()
                return bool(supplied) and hmac.compare_digest(supplied, relay.host_relay_secret)

            def _forward_phone_request(self, method: str) -> None:
                device_id = (self.headers.get("X-FS-Device-Id") or "").strip()
                peer_ip = str(self.client_address[0]) if self.client_address else "unknown"
                rate_key = f"dev:{device_id}" if device_id else f"ip:{peer_ip}"
                if not relay._check_rate_limit(rate_key):
                    self._send_json(HTTPStatus.TOO_MANY_REQUESTS, {"ok": False, "error": "relay_rate_limited"})
                    return
                route = self.path.split("?", 1)[0]
                if (method, route) not in ALLOWED_WAN_ROUTES:
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "zone": "wan", "error": "wan_read_only_zone"})
                    return
                raw_ts = (self.headers.get("X-FS-Timestamp") or "").strip()
                try:
                    parsed_ts = float(raw_ts) if raw_ts else 0.0
                except ValueError:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "invalid_timestamp"})
                    return
                body = self._read_json() if method == "POST" else {}
                if body is None:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "invalid_json"})
                    return

                req_id = f"wreq-{uuid.uuid4()}"
                ev = threading.Event()
                item = {
                    "req_id": req_id,
                    "method": method,
                    "route": route,
                    "device_id": device_id,
                    "nonce": (self.headers.get("X-FS-Nonce") or "").strip(),
                    "timestamp": parsed_ts,
                    "signature": (self.headers.get("X-FS-Signature") or "").strip(),
                    "body": body,
                }
                with relay._cond:
                    relay._waiters[req_id] = {"event": ev, "status": 503, "response": {"ok": False, "error": "host_offline"}}
                    relay._pending_queue.append(item)
                    relay._cond.notify_all()

                if not ev.wait(timeout=relay.request_timeout_sec):
                    with relay._cond:
                        relay._waiters.pop(req_id, None)
                        relay._pending_queue = [x for x in relay._pending_queue if x["req_id"] != req_id]
                    self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"ok": False, "error": "host_offline"})
                    return

                with relay._cond:
                    result = relay._waiters.pop(req_id, None) or {"status": 503, "response": {"ok": False, "error": "host_offline"}}
                # If Host authenticated and approved /wan/v1/push/register, store SSRF-validated subscription on relay
                if (method, route) == ("POST", "/wan/v1/push/register") and int(result["status"]) == 200:
                    ep = str((body or {}).get("endpoint") or "").strip()
                    ok_ep, _ = validate_push_endpoint_url(ep)
                    if ok_ep and item["device_id"]:
                        with relay._lock:
                            relay.push_subscriptions[item["device_id"]] = {
                                "device_id": item["device_id"],
                                "endpoint": ep,
                                "keys": body.get("keys") if isinstance(body.get("keys"), dict) else {},
                                "registered_at": round(time.time(), 3),
                            }
                self._send_json(int(result["status"]), result["response"])

            def do_GET(self) -> None:
                route = self.path.split("?", 1)[0]
                if route == "/relay/health":
                    self._send_json(HTTPStatus.OK, {"ok": True, "service": "fritshield-wan-relay"})
                    return
                self._forward_phone_request("GET")

            def do_POST(self) -> None:
                route = self.path.split("?", 1)[0]
                if route.startswith("/relay/v1/host/"):
                    peer_ip = str(self.client_address[0]) if self.client_address else "unknown"
                    if not relay._check_rate_limit(f"host:{peer_ip}"):
                        self._send_json(HTTPStatus.TOO_MANY_REQUESTS, {"ok": False, "error": "relay_rate_limited"})
                        return
                    if not self._check_host_secret():
                        self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "unauthorized_host"})
                        return
                    body = self._read_json()
                    if body is None:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "invalid_json"})
                        return
                    if route == "/relay/v1/host/poll":
                        wait_sec = max(0.0, min(25.0, float(body.get("wait_sec") or 10.0)))
                        deadline = time.time() + wait_sec
                        with relay._cond:
                            while not relay._pending_queue:
                                rem = deadline - time.time()
                                if rem <= 0:
                                    break
                                relay._cond.wait(timeout=rem)
                            batch = list(relay._pending_queue[:8])
                            relay._pending_queue = relay._pending_queue[len(batch):]
                        self._send_json(HTTPStatus.OK, {"ok": True, "requests": batch})
                        return
                    if route == "/relay/v1/host/respond":
                        req_id = str(body.get("req_id") or "")
                        status_code = int(body.get("status") or 500)
                        resp_obj = body.get("response") if isinstance(body.get("response"), dict) else {}
                        with relay._cond:
                            waiter = relay._waiters.get(req_id)
                            if waiter is not None:
                                waiter["status"] = status_code
                                waiter["response"] = resp_obj
                                waiter["event"].set()
                        self._send_json(HTTPStatus.OK, {"ok": True})
                        return
                    if route == "/relay/v1/host/revoke_push":
                        did = str(body.get("device_id") or "").strip()
                        with relay._lock:
                            removed = relay.push_subscriptions.pop(did, None) is not None
                        self._send_json(HTTPStatus.OK, {"ok": True, "removed": removed})
                        return
                    if route == "/relay/v1/host/push_wakeup":
                        host_id = str(body.get("host_id") or "host").strip()[:64]
                        did = str(body.get("device_id") or "").strip()
                        sev = str(body.get("severity") or "high").strip().lower()
                        with relay._lock:
                            sub = dict(relay.push_subscriptions.get(did) or {})
                        if not sub or not sub.get("endpoint"):
                            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "no_push_subscription"})
                            return
                        ok_ep, err_ep = validate_push_endpoint_url(str(sub["endpoint"]))
                        if not ok_ep:
                            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": err_ep})
                            return
                        ok_send, reason, wakeup_payload = relay.push_coalescer.prepare_wakeup_push(
                            host_id=host_id, device_id=did, severity=sev
                        )
                        if not ok_send or wakeup_payload is None:
                            self._send_json(HTTPStatus.TOO_MANY_REQUESTS, {"ok": False, "error": reason})
                            return
                        if relay.push_sender is None:
                            self._send_json(HTTPStatus.OK, {"ok": True, "dispatched": False, "reason": "no_push_sender_configured", "payload": wakeup_payload})
                            return
                        push_status = int(relay.push_sender(sub, wakeup_payload))
                        if push_status in (404, 410):
                            with relay._lock:
                                relay.push_subscriptions.pop(did, None)
                            self._send_json(HTTPStatus.GONE, {"ok": False, "error": "subscription_expired_cleaned", "push_status": push_status})
                            return
                        self._send_json(HTTPStatus.OK, {"ok": 200 <= push_status < 300, "dispatched": True, "push_status": push_status})
                        return
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "not_found"})
                    return
                self._forward_phone_request("POST")

        self._httpd = ThreadingHTTPServer((self.bind_host, self.port), _RelayHandler)
        self._thread = threading.Thread(target=self._httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self._thread.start()
        addr = self._httpd.server_address
        return str(addr[0]), int(addr[1])

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None


class HostWanRelayClient:
    """
    Outbound-only Host connector that long-polls the single-tenant VPS relay
    and dispatches relayed phone requests into `HostWanReadOnlyAdapter`.
    """

    def __init__(
        self,
        *,
        relay_base_url: str,
        host_relay_secret: str,
        adapter: HostWanReadOnlyAdapter,
        poll_wait_sec: float = 10.0,
    ) -> None:
        self.relay_base_url = relay_base_url.rstrip("/")
        self.host_relay_secret = str(host_relay_secret)
        self.adapter = adapter
        self.poll_wait_sec = float(poll_wait_sec)
        self._stop_ev = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def _post_relay(self, path: str, payload: Dict[str, Any], timeout: float) -> Dict[str, Any]:
        req = urllib.request.Request(
            f"{self.relay_base_url}{path}",
            data=json.dumps(payload, separators=(",", ":")).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "X-Host-Relay-Secret": self.host_relay_secret,
            },
            method="POST",
        )
        with safe_urlopen(req, timeout=timeout) as resp:
            raw = resp.read(MAX_RELAY_BODY_BYTES + 1)
            if len(raw) > MAX_RELAY_BODY_BYTES:
                raise ValueError("relay response exceeded MAX_RELAY_BODY_BYTES")
            return json.loads(raw.decode("utf-8"))

    def poll_once(self) -> int:
        res = self._post_relay(
            "/relay/v1/host/poll",
            {"wait_sec": self.poll_wait_sec},
            timeout=self.poll_wait_sec + 5.0,
        )
        reqs = res.get("requests") if isinstance(res, dict) else []
        handled = 0
        for item in reqs or []:
            req_id = str(item.get("req_id") or "")
            code, signed_resp = self.adapter.handle_relayed_request(
                method=str(item.get("method") or "GET"),
                route=str(item.get("route") or ""),
                device_id=str(item.get("device_id") or ""),
                nonce=str(item.get("nonce") or ""),
                timestamp=float(item.get("timestamp") or 0.0),
                signature=str(item.get("signature") or ""),
                body=item.get("body") if isinstance(item.get("body"), dict) else None,
            )
            self._post_relay(
                "/relay/v1/host/respond",
                {"req_id": req_id, "status": code, "response": signed_resp},
                timeout=5.0,
            )
            handled += 1
        return handled

    def start(self) -> None:
        self._stop_ev.clear()

        def _loop() -> None:
            while not self._stop_ev.is_set():
                try:
                    self.poll_once()
                except Exception:
                    self._stop_ev.wait(0.5)

        self._thread = threading.Thread(target=_loop, daemon=True, name="host-wan-relay-client")
        self._thread.start()

    def stop(self) -> None:
        self._stop_ev.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None


def _load_or_create_wan_host_key(key_path: Path):
    """Loads or creates a 0600 Ed25519 private key for Host WAN response signing."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    if key_path.exists():
        raw = key_path.read_bytes()
        return serialization.load_pem_private_key(raw, password=None)
    priv = Ed25519PrivateKey.generate()
    pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    key_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(pem)
    return priv


def start_host_wan_relay_if_configured(hive: Any) -> Optional[HostWanRelayClient]:
    """
    Opt-in Host outbound WAN relay connector.
    Dormant unless both `FRITSHIELD_WAN_RELAY_URL` (https://...) and
    `FRITSHIELD_WAN_HOST_SECRET` (>=16 chars) are set in the environment.
    """
    relay_url = os.environ.get("FRITSHIELD_WAN_RELAY_URL", "").strip()
    host_secret = os.environ.get("FRITSHIELD_WAN_HOST_SECRET", "").strip()
    if not relay_url or not host_secret:
        return None
    if not relay_url.startswith("https://"):
        print("[fritnet-host-hive] WARNING: FRITSHIELD_WAN_RELAY_URL must use https://; WAN relay disabled.", file=sys.stderr, flush=True)
        return None
    if len(host_secret) < 16:
        print("[fritnet-host-hive] WARNING: FRITSHIELD_WAN_HOST_SECRET must be >=16 chars; WAN relay disabled.", file=sys.stderr, flush=True)
        return None

    key_path = Path(os.environ.get("FRITSHIELD_WAN_HOST_KEY_PATH", "/var/lib/sentinel-healer/wan_host_ed25519.key"))
    priv_key = _load_or_create_wan_host_key(key_path)

    devices_path = Path(os.environ.get("FRITSHIELD_WAN_DEVICES_JSON", "/var/lib/sentinel-healer/wan_devices.json"))

    def _device_key_lookup(device_id: str) -> Optional[str]:
        if not devices_path.exists():
            return None
        try:
            data = json.loads(devices_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                val = data.get(device_id)
                return str(val) if isinstance(val, str) and val else None
        except Exception:
            return None
        return None

    def _snapshot_provider() -> Dict[str, Any]:
        try:
            if hasattr(hive, "build_hud_snapshot"):
                return hive.build_hud_snapshot()
        except Exception:
            pass
        return {"posture": {"host_posture": "NORMAL"}, "nodes": {}, "rule_version": 0, "events": []}

    def _events_provider() -> List[Dict[str, Any]]:
        try:
            snap = _snapshot_provider()
            ev = snap.get("events", [])
            return list(ev) if isinstance(ev, list) else []
        except Exception:
            return []

    from cryptography.hazmat.primitives import serialization
    pub_raw = priv_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    host_pubkey_b64 = base64.b64encode(pub_raw).decode("ascii")
    host_fingerprint = hashlib.sha256(pub_raw).hexdigest()

    adapter = HostWanReadOnlyAdapter(
        host_privkey=priv_key,
        host_fingerprint=host_fingerprint,
        snapshot_provider=_snapshot_provider,
        events_provider=_events_provider,
        device_key_lookup=_device_key_lookup,
    )
    client = HostWanRelayClient(
        relay_base_url=relay_url,
        host_relay_secret=host_secret,
        adapter=adapter,
    )
    client.start()
    print(
        f"[fritnet-host-hive] WAN Read-Only Relay client active (outbound HTTPS -> {relay_url} | "
        f"host_fp={adapter.host_fingerprint[:16]} | host_pubkey_b64={host_pubkey_b64})",
        flush=True,
    )
    return client


def main() -> int:
    """CLI entrypoint for running `WanRelayServer` on a single-tenant VPS."""
    host_secret = os.environ.get("WAN_RELAY_HOST_SECRET", "").strip()
    if len(host_secret) < 16:
        print("ERROR: WAN_RELAY_HOST_SECRET must be set (>= 16 chars).", file=sys.stderr)
        return 2
    bind_host = os.environ.get("WAN_RELAY_BIND", "127.0.0.1").strip() or "127.0.0.1"
    port = int(os.environ.get("WAN_RELAY_PORT", "8890"))
    rate_limit = int(os.environ.get("WAN_RELAY_RATE_LIMIT", "60"))
    cors_origin = os.environ.get("WAN_RELAY_CORS_ORIGIN", "").strip()

    srv = WanRelayServer(
        host_relay_secret=host_secret,
        bind_host=bind_host,
        port=port,
        rate_limit_per_min=rate_limit,
        cors_allowed_origin=cors_origin,
    )
    addr, bound_port = srv.start()
    print(
        f"[fritshield-wan-relay] Listening on {addr}:{bound_port} "
        f"(rate_limit={rate_limit}/min, cors={'set' if cors_origin else 'same-origin-only'})",
        flush=True,
    )

    stop_ev = threading.Event()

    def _sig(*_a: Any) -> None:
        stop_ev.set()

    signal.signal(signal.SIGINT, _sig)
    signal.signal(signal.SIGTERM, _sig)
    try:
        while not stop_ev.is_set():
            stop_ev.wait(1.0)
    finally:
        srv.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
