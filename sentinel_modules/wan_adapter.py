"""
FritShield Host WAN Read-Only Adapter, Ed25519 Response Signing & Web Push Guards
(MobileMan WAN Reporting Pilot — Stage 1A).

Enforces strict Host-side security boundaries for relayed WAN traffic:
- Explicit `zone="wan"` read-only route table ONLY (`/wan/v1/status`,
  `/wan/v1/nodes`, `/wan/v1/events`, `/wan/v1/push/register`). All mutating
  routes are rejected with `403 wan_read_only_zone` on the Host itself.
- Strict field allowlist serializers (never a deny-list): strips hostnames,
  IP addresses, file paths, command lines, and task details before data leaves
  the Host.
- Per-device signed request verification (device_id, timestamp skew, replay
  nonce, signature); rejects unregistered or revoked devices. The relay is
  never an authentication authority.
- Ed25519 Host response signing (`FRITSHIELD_WAN_RESP_V1\x00`) bound to the
  client's `request_nonce` so a compromised relay cannot forge or replay
  stale "all green" responses.
- Web Push SSRF validator (strict HTTPS + allowlisted push-service hosts, no
  private IPs, no userinfo) and per-device alert coalescing/rate limiting with
  lock-screen-safe generic wake-up payloads.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import re
import threading
import time
import urllib.parse
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from sentinel_modules.policy_service import is_safe_mode_active
from sentinel_modules.security_utils import redact_secrets

WAN_SCHEMA_VERSION = "1.0"
WAN_REQ_DOMAIN = b"FRITSHIELD_WAN_REQ_V1\x00"
WAN_RESP_DOMAIN = b"FRITSHIELD_WAN_RESP_V1\x00"

ALLOWED_WAN_ROUTES = frozenset({
    ("GET", "/wan/v1/status"),
    ("GET", "/wan/v1/nodes"),
    ("GET", "/wan/v1/events"),
    ("POST", "/wan/v1/push/register"),
})

ALLOWED_PUSH_EXACT_HOSTS = frozenset({
    "fcm.googleapis.com",
    "android.googleapis.com",
    "updates.push.services.mozilla.com",
    "web.push.apple.com",
})
ALLOWED_PUSH_SUFFIXES = (
    ".push.apple.com",
    ".notify.windows.com",
    ".push.services.mozilla.com",
)

_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_IP_SCRUB_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_PATH_SCRUB_RE = re.compile(r"/(?:home|Users|etc|var|opt|tmp|usr|root|proc|sys)/[^\s,;\"']+")


def _scrub_wan_text(text: str, max_len: int = 120) -> str:
    """Removes secrets, IPv4 addresses, and filesystem paths from WAN-exposed titles."""
    cleaned = redact_secrets(str(text or ""))
    cleaned = _IP_SCRUB_RE.sub("[IP]", cleaned)
    cleaned = _PATH_SCRUB_RE.sub("[PATH]", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned[:max_len]


def serialize_wan_status(snapshot: Dict[str, Any], *, safe_mode: Optional[bool] = None) -> Dict[str, Any]:
    """Strict allowlist serializer for `/wan/v1/status`."""
    posture_obj = snapshot.get("posture") if isinstance(snapshot.get("posture"), dict) else {}
    nodes = snapshot.get("nodes") if isinstance(snapshot.get("nodes"), dict) else {}
    online_count = sum(1 for n in nodes.values() if isinstance(n, dict) and bool(n.get("online", True)))
    sm = bool(safe_mode) if safe_mode is not None else is_safe_mode_active()
    return {
        "schema_version": WAN_SCHEMA_VERSION,
        "zone": "wan",
        "host_posture": str(posture_obj.get("host_posture") or "NORMAL")[:24],
        "safe_mode": sm,
        "nodes_total": len(nodes),
        "nodes_online": online_count,
        "rule_version": int(snapshot.get("rule_version") or 0),
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


def serialize_wan_nodes(snapshot: Dict[str, Any]) -> Dict[str, Any]:
    """Strict allowlist serializer for `/wan/v1/nodes` (no IPs, hostnames, paths, or commands)."""
    nodes = snapshot.get("nodes") if isinstance(snapshot.get("nodes"), dict) else {}
    items: List[Dict[str, Any]] = []
    for nid, info in sorted(nodes.items()):
        if not isinstance(info, dict):
            continue
        sec = info.get("security_telemetry") if isinstance(info.get("security_telemetry"), dict) else {}
        adv = info.get("host_ai_advisory") if isinstance(info.get("host_ai_advisory"), dict) else {}
        items.append({
            "node_id": str(nid)[:64],
            "online": bool(info.get("online", True)),
            "posture": str(sec.get("posture_state") or "NORMAL")[:24],
            "attestation_score": float(info.get("attestation_score") or 0.0),
            "verdict": str(adv.get("verdict") or "benign")[:24],
            "escalated_count": int(info.get("escalated_count") or 0),
        })
    return {
        "schema_version": WAN_SCHEMA_VERSION,
        "zone": "wan",
        "nodes": items,
    }


def serialize_wan_events(events: Iterable[Dict[str, Any]], *, limit: int = 30) -> Dict[str, Any]:
    """Strict allowlist serializer for `/wan/v1/events` (titles scrubbed of IPs/paths/secrets)."""
    out: List[Dict[str, Any]] = []
    for ev in list(events)[-max(1, min(100, int(limit))):]:
        if not isinstance(ev, dict):
            continue
        out.append({
            "event_id": str(ev.get("event_id") or ev.get("id") or "")[:64],
            "timestamp": str(ev.get("timestamp") or "")[:32],
            "severity": str(ev.get("severity") or "info")[:16].lower(),
            "category": str(ev.get("event_type") or ev.get("category") or "alert")[:48],
            "title": _scrub_wan_text(ev.get("title") or ev.get("code") or ev.get("description") or "Security event"),
        })
    return {
        "schema_version": WAN_SCHEMA_VERSION,
        "zone": "wan",
        "events": out,
    }


def _normalize_canonical_json_value(val: Any) -> Any:
    """Normalizes Python values to match JS JSON.stringify canonical output (e.g. 100.0 -> 100)."""
    if isinstance(val, float) and not isinstance(val, bool) and val.is_integer():
        return int(val)
    if isinstance(val, dict):
        return {k: _normalize_canonical_json_value(v) for k, v in val.items()}
    if isinstance(val, list):
        return [_normalize_canonical_json_value(v) for v in val]
    return val


def _canonical_wan_response(envelope: Dict[str, Any]) -> bytes:
    body = {k: v for k, v in envelope.items() if k != "host_signature_b64"}
    norm = _normalize_canonical_json_value(body)
    return WAN_RESP_DOMAIN + json.dumps(
        norm, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def sign_wan_response(
    *,
    route: str,
    device_id: str,
    request_nonce: str,
    data: Dict[str, Any],
    host_privkey: Ed25519PrivateKey,
    host_fingerprint: str,
) -> Dict[str, Any]:
    """Signs a read-only WAN response with the Host's Ed25519 identity key, bound to `request_nonce`."""
    env: Dict[str, Any] = {
        "schema_version": WAN_SCHEMA_VERSION,
        "zone": "wan",
        "route": route,
        "device_id": device_id,
        "request_nonce": request_nonce,
        "host_fingerprint": host_fingerprint,
        "issued_at": round(time.time(), 3),
        "data": data,
    }
    sig = host_privkey.sign(_canonical_wan_response(env))
    env["host_signature_b64"] = base64.b64encode(sig).decode("ascii")
    return env


def verify_wan_response(
    envelope: Dict[str, Any],
    *,
    host_pubkey: Ed25519PublicKey,
    expected_request_nonce: str,
    expected_device_id: str,
    max_age_sec: float = 120.0,
) -> Tuple[bool, str]:
    """Client-side verification of an Ed25519-signed Host WAN response."""
    if not isinstance(envelope, dict):
        return False, "invalid_response_envelope"
    if envelope.get("zone") != "wan":
        return False, "invalid_zone"
    if envelope.get("device_id") != expected_device_id:
        return False, "device_id_mismatch"
    if not hmac.compare_digest(str(envelope.get("request_nonce") or ""), str(expected_request_nonce or "")):
        return False, "request_nonce_mismatch"
    issued_at = envelope.get("issued_at")
    if not isinstance(issued_at, (int, float)) or isinstance(issued_at, bool):
        return False, "missing_issued_at"
    if abs(time.time() - float(issued_at)) > max_age_sec:
        return False, "response_stale_or_skewed"
    sig_b64 = str(envelope.get("host_signature_b64") or "").strip()
    if not sig_b64:
        return False, "missing_host_signature"
    try:
        host_pubkey.verify(base64.b64decode(sig_b64, validate=True), _canonical_wan_response(envelope))
    except (ValueError, InvalidSignature):
        return False, "invalid_host_ed25519_signature"  # gitleaks:allow
    return True, "verified"


def sign_wan_device_request(
    *,
    method: str,
    route: str,
    device_id: str,
    nonce: str,
    timestamp: float,
    body_dict: Optional[Dict[str, Any]],
    device_hmac_key: str,
) -> str:
    """Computes per-device HMAC-SHA256 request signature for WAN relay requests."""
    body_json = json.dumps(
        _normalize_canonical_json_value(body_dict or {}),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    body_sha = hashlib.sha256(body_json.encode("utf-8")).hexdigest()
    msg = (
        WAN_REQ_DOMAIN
        + f"{method.upper()}|{route}|{device_id}|{nonce}|{round(float(timestamp), 3)}|{body_sha}".encode("utf-8")
    )
    return hmac.new(device_hmac_key.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def validate_push_endpoint_url(url: str) -> Tuple[bool, str]:
    """
    Prevents relay SSRF when registering Web Push endpoints:
    - Requires `https://` scheme
    - Rejects embedded userinfo (`user:pass@`)
    - Rejects literal IP addresses (including private/loopback/link-local)
    - Requires hostname to match allowlisted legitimate browser push services
    """
    raw = str(url or "").strip()
    if not raw or len(raw) > 2048:
        return False, "invalid_push_url_length"
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme.lower() != "https":
        return False, "push_url_must_be_https"
    if parsed.username or parsed.password:
        return False, "push_url_userinfo_forbidden"
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False, "missing_push_host"
    try:
        ipaddress.ip_address(host)
        return False, "push_url_ip_literal_forbidden"
    except ValueError:
        pass
    allowed = (host in ALLOWED_PUSH_EXACT_HOSTS) or any(host.endswith(suf) for suf in ALLOWED_PUSH_SUFFIXES)
    if not allowed:
        return False, f"push_host_not_allowlisted:{host}"
    if not parsed.path or parsed.path == "/":
        return False, "push_url_missing_subscription_path"
    return True, "ok"


class PushAlertCoalescer:
    """
    Deduplicates and rate-limits Web Push wake-up alerts per `(host_id, device_id)`
    and emits only lock-screen-safe generic wake-up payloads.
    """

    def __init__(self, *, min_interval_sec: float = 60.0, max_per_hour: int = 12) -> None:
        self.min_interval_sec = float(min_interval_sec)
        self.max_per_hour = max(1, int(max_per_hour))
        self._lock = threading.Lock()
        self._sent_times: Dict[Tuple[str, str], List[float]] = {}

    def prepare_wakeup_push(
        self,
        *,
        host_id: str,
        device_id: str,
        severity: str = "high",
        now_epoch: Optional[float] = None,
    ) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
        now = float(now_epoch if now_epoch is not None else time.time())
        key = (str(host_id), str(device_id))
        sev = str(severity or "high").strip().lower()
        if sev not in ("low", "medium", "high", "critical"):
            sev = "high"

        with self._lock:
            hist = [t for t in self._sent_times.get(key, []) if now - t < 3600.0]
            if hist and (now - hist[-1]) < self.min_interval_sec:
                self._sent_times[key] = hist
                return False, "coalesced_min_interval", None
            if len(hist) >= self.max_per_hour:
                self._sent_times[key] = hist
                return False, "rate_limited_hourly_cap", None
            hist.append(now)
            self._sent_times[key] = hist

        # Strictly generic lock-screen-safe wake-up payload (no hostnames, IPs, or commands)
        payload = {
            "title": "FritShield Alert",
            "body": f"New {sev} security update available. Open MobileMan WAN tab to view signed report.",
            "severity": sev,
            "action": "open_wan_tab",
        }
        return True, "send_push", payload


class HostWanReadOnlyAdapter:
    """
    Host-side `zone="wan"` dispatcher for relayed MobileMan read-only requests.
    Enforces route allowlist, device auth, replay protection, strict field
    allowlisting, and Ed25519 Host response signing.
    """

    def __init__(
        self,
        *,
        host_privkey: Ed25519PrivateKey,
        host_fingerprint: str,
        snapshot_provider: Callable[[], Dict[str, Any]],
        events_provider: Callable[[], Iterable[Dict[str, Any]]],
        device_key_lookup: Callable[[str], Optional[str]],
        safe_mode_provider: Optional[Callable[[], bool]] = None,
        max_skew_sec: float = 60.0,
    ) -> None:
        self.host_privkey = host_privkey
        self.host_fingerprint = str(host_fingerprint).strip()
        self.snapshot_provider = snapshot_provider
        self.events_provider = events_provider
        self.device_key_lookup = device_key_lookup
        self.safe_mode_provider = safe_mode_provider
        self.max_skew_sec = float(max_skew_sec)
        self._lock = threading.Lock()
        self._seen_nonces: Dict[str, float] = {}
        self.push_subscriptions: Dict[str, Dict[str, Any]] = {}

    def revoke_device_push(self, device_id: str) -> bool:
        with self._lock:
            return self.push_subscriptions.pop(device_id, None) is not None

    def handle_relayed_request(
        self,
        *,
        method: str,
        route: str,
        device_id: str,
        nonce: str,
        timestamp: float,
        signature: str,
        body: Optional[Dict[str, Any]] = None,
    ) -> Tuple[int, Dict[str, Any]]:
        m_up = str(method or "").strip().upper()
        r_clean = str(route or "").strip().split("?", 1)[0]

        # 1. Host-enforced `zone="wan"` read-only route allowlist
        if (m_up, r_clean) not in ALLOWED_WAN_ROUTES:
            return 403, {"ok": False, "zone": "wan", "error": "wan_read_only_zone"}

        # 2. Authenticate registered paired device (relay cannot auth)
        dev_id = str(device_id or "").strip()
        if not _SAFE_TOKEN_RE.fullmatch(dev_id):
            return 400, {"ok": False, "error": "invalid_device_id"}
        dev_key = self.device_key_lookup(dev_id)
        if not dev_key:
            return 401, {"ok": False, "error": "unregistered_or_revoked_device"}

        now = time.time()
        if not isinstance(timestamp, (int, float)) or isinstance(timestamp, bool) or abs(now - float(timestamp)) > self.max_skew_sec:
            return 400, {"ok": False, "error": "timestamp_skew_exceeded"}

        nonce_clean = str(nonce or "").strip()
        if len(nonce_clean) < 16:
            return 400, {"ok": False, "error": "invalid_nonce"}

        expected_sig = sign_wan_device_request(
            method=m_up,
            route=r_clean,
            device_id=dev_id,
            nonce=nonce_clean,
            timestamp=float(timestamp),
            body_dict=body,
            device_hmac_key=dev_key,
        )
        if not hmac.compare_digest(str(signature or "").strip().lower(), expected_sig.lower()):
            return 401, {"ok": False, "error": "invalid_device_signature"}

        scoped_nonce = f"wan:{dev_id}:{nonce_clean}"
        with self._lock:
            if len(self._seen_nonces) > 4096:
                self._seen_nonces = {k: exp for k, exp in self._seen_nonces.items() if exp > now}
            if self._seen_nonces.get(scoped_nonce, 0.0) > now:
                return 400, {"ok": False, "error": "replay_detected"}
            self._seen_nonces[scoped_nonce] = now + max(self.max_skew_sec * 2, 300.0)

        # 3. Dispatch strictly allowlisted read-only handler
        if (m_up, r_clean) == ("GET", "/wan/v1/status"):
            sm = self.safe_mode_provider() if self.safe_mode_provider is not None else is_safe_mode_active()
            data = serialize_wan_status(self.snapshot_provider(), safe_mode=sm)
        elif (m_up, r_clean) == ("GET", "/wan/v1/nodes"):
            data = serialize_wan_nodes(self.snapshot_provider())
        elif (m_up, r_clean) == ("GET", "/wan/v1/events"):
            data = serialize_wan_events(self.events_provider())
        elif (m_up, r_clean) == ("POST", "/wan/v1/push/register"):
            endpoint = str((body or {}).get("endpoint") or "").strip()
            ok_ep, err_ep = validate_push_endpoint_url(endpoint)
            if not ok_ep:
                return 400, {"ok": False, "error": err_ep}
            with self._lock:
                self.push_subscriptions[dev_id] = {
                    "device_id": dev_id,
                    "endpoint": endpoint,
                    "registered_at": round(now, 3),
                }
            data = {"registered": True, "device_id": dev_id}
        else:
            return 403, {"ok": False, "error": "wan_read_only_zone"}

        # 4. Sign Host response with Ed25519 bound to client's `request_nonce`
        signed = sign_wan_response(
            route=r_clean,
            device_id=dev_id,
            request_nonce=nonce_clean,
            data=data,
            host_privkey=self.host_privkey,
            host_fingerprint=self.host_fingerprint,
        )
        return 200, signed
