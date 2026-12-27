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

import hmac
import json
import secrets
import threading
import time
import urllib.error
import urllib.request
import uuid
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple

from sentinel_modules.wan_adapter import (
    ALLOWED_WAN_ROUTES,
    HostWanReadOnlyAdapter,
    PushAlertCoalescer,
    validate_push_endpoint_url,
)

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

        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._pending_queue: List[Dict[str, Any]] = []
        self._waiters: Dict[str, Dict[str, Any]] = {}
        self._rate_by_ip: Dict[str, List[float]] = {}
        self.push_subscriptions: Dict[str, Dict[str, Any]] = {}
        self._httpd: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    def _check_rate_limit(self, ip: str) -> bool:
        now = time.time()
        with self._lock:
            hist = [t for t in self._rate_by_ip.get(ip, []) if now - t < 60.0]
            if len(hist) >= self.rate_limit_per_min:
                self._rate_by_ip[ip] = hist
                return False
            hist.append(now)
            self._rate_by_ip[ip] = hist
            return True

    def start(self) -> Tuple[str, int]:
        relay = self

        class _RelayHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def _send_json(self, status: int, obj: Dict[str, Any]) -> None:
                raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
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
                peer_ip = str(self.client_address[0]) if self.client_address else "unknown"
                if not relay._check_rate_limit(peer_ip):
                    self._send_json(HTTPStatus.TOO_MANY_REQUESTS, {"ok": False, "error": "relay_rate_limited"})
                    return
                route = self.path.split("?", 1)[0]
                if (method, route) not in ALLOWED_WAN_ROUTES:
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "zone": "wan", "error": "wan_read_only_zone"})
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
                    "device_id": (self.headers.get("X-FS-Device-Id") or "").strip(),
                    "nonce": (self.headers.get("X-FS-Nonce") or "").strip(),
                    "timestamp": float(self.headers.get("X-FS-Timestamp") or "0") if (self.headers.get("X-FS-Timestamp") or "").strip() else 0.0,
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
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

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
