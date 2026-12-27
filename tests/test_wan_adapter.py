"""
Unit tests for MobileMan WAN Reporting Pilot Stage 1A:
- Host-enforced `zone="wan"` read-only route allowlist
- Strict field allowlist serialization (zero IPs, hostnames, paths, commands)
- Per-device request auth, skew, and replay rejection
- Ed25519 Host response signing bound to `request_nonce`
- Web Push SSRF URL validation and alert coalescing/rate limiting
"""
from __future__ import annotations

import secrets
import time
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sentinel_modules.wan_adapter import (
    HostWanReadOnlyAdapter,
    PushAlertCoalescer,
    sign_wan_device_request,
    validate_push_endpoint_url,
    verify_wan_response,
)


class TestHostWanReadOnlyAdapter(unittest.TestCase):
    def setUp(self) -> None:
        self.priv = Ed25519PrivateKey.generate()
        self.pub = self.priv.public_key()
        self.device_keys = {"phone-01": "paired-device-hmac-secret-32chars"}
        self.snapshot = {
            "rule_version": 7,
            "posture": {"host_posture": "NORMAL"},
            "nodes": {
                "workstation-01": {
                    "online": True,
                    "peer_ip": "192.0.2.50",
                    "hostname": "internal-ws-hostname",
                    "attestation_score": 98.5,
                    "escalated_count": 0,
                    "security_telemetry": {"posture_state": "NORMAL", "cmd_line": "secret-cmd"},
                    "host_ai_advisory": {"verdict": "benign"},
                }
            },
        }
        self.events = [
            {
                "event_id": "ev-1",
                "timestamp": "2026-12-27T12:00:00Z",
                "severity": "high",
                "event_type": "edr_alert",
                "description": "Alert from 192.0.2.99 touching /etc/shadow",
            }
        ]
        self.adapter = HostWanReadOnlyAdapter(
            host_privkey=self.priv,
            host_fingerprint="host-ed25519-fp",
            snapshot_provider=lambda: self.snapshot,
            events_provider=lambda: self.events,
            device_key_lookup=lambda did: self.device_keys.get(did),
            safe_mode_provider=lambda: False,
        )

    def _call(self, method: str, route: str, *, device_id: str = "phone-01", body=None, nonce=None):
        n = nonce or secrets.token_hex(16)
        ts = time.time()
        key = self.device_keys.get(device_id, "wrong-key")
        sig = sign_wan_device_request(
            method=method, route=route, device_id=device_id, nonce=n, timestamp=ts, body_dict=body, device_hmac_key=key
        )
        code, resp = self.adapter.handle_relayed_request(
            method=method, route=route, device_id=device_id, nonce=n, timestamp=ts, signature=sig, body=body
        )
        return code, resp, n

    def test_mutating_routes_and_unregistered_devices_blocked(self) -> None:
        # Mutating route rejected on Host regardless of relay
        code, resp, _ = self._call("POST", "/api/v1/command", body={"action": "lockdown"})
        self.assertEqual(code, 403)
        self.assertEqual(resp["error"], "wan_read_only_zone")

        # Unregistered device rejected
        code_u, resp_u, _ = self._call("GET", "/wan/v1/status", device_id="rogue-phone")
        self.assertEqual(code_u, 401)
        self.assertEqual(resp_u["error"], "unregistered_or_revoked_device")

    def test_signed_responses_strict_allowlist_and_replay_rejection(self) -> None:
        # /wan/v1/nodes strips peer_ip, hostname, cmd_line
        code, resp, nonce = self._call("GET", "/wan/v1/nodes")
        self.assertEqual(code, 200)
        ok, msg = verify_wan_response(
            resp, host_pubkey=self.pub, expected_request_nonce=nonce, expected_device_id="phone-01"
        )
        self.assertTrue(ok, msg)
        node = resp["data"]["nodes"][0]
        self.assertEqual(node["node_id"], "workstation-01")
        self.assertNotIn("peer_ip", node)
        self.assertNotIn("hostname", node)
        self.assertNotIn("cmd_line", node)

        # Relay tampering with response data breaks Ed25519 signature
        tampered = dict(resp)
        tampered["data"] = {"nodes": []}
        ok_t, _ = verify_wan_response(
            tampered, host_pubkey=self.pub, expected_request_nonce=nonce, expected_device_id="phone-01"
        )
        self.assertFalse(ok_t)

        # Replay of old response against a different request_nonce fails
        ok_rn, err_rn = verify_wan_response(
            resp, host_pubkey=self.pub, expected_request_nonce="different-nonce-1234", expected_device_id="phone-01"
        )
        self.assertFalse(ok_rn)
        self.assertEqual(err_rn, "request_nonce_mismatch")

        # /wan/v1/events scrubs IPs and paths from titles
        code_e, resp_e, nonce_e = self._call("GET", "/wan/v1/events")
        self.assertEqual(code_e, 200)
        self.assertTrue(verify_wan_response(resp_e, host_pubkey=self.pub, expected_request_nonce=nonce_e, expected_device_id="phone-01")[0])
        title = resp_e["data"]["events"][0]["title"]
        self.assertNotIn("192.0.2.99", title)
        self.assertNotIn("/etc/shadow", title)

        # Replaying the exact same device request nonce fails closed
        code_dup, resp_dup, _ = self._call("GET", "/wan/v1/status", nonce=nonce)
        self.assertEqual(code_dup, 400)
        self.assertEqual(resp_dup["error"], "replay_detected")

    def test_web_push_ssrf_validation_and_alert_coalescing(self) -> None:
        # Valid FCM endpoint accepted
        ok_fcm, _ = validate_push_endpoint_url("https://fcm.googleapis.com/fcm/send/abc123")
        self.assertTrue(ok_fcm)
        # HTTP, internal IP, userinfo, and unallowlisted hosts blocked (SSRF defense)
        self.assertFalse(validate_push_endpoint_url("http://fcm.googleapis.com/fcm/send/abc")[0])
        self.assertFalse(validate_push_endpoint_url("https://127.0.0.1/hook")[0])
        self.assertFalse(validate_push_endpoint_url("https://evil.example.com/push")[0])
        self.assertFalse(validate_push_endpoint_url("https://user:pass@fcm.googleapis.com/fcm/send/a")[0])

        # Register via authenticated WAN route
        code_p, _, _ = self._call(
            "POST", "/wan/v1/push/register", body={"endpoint": "https://fcm.googleapis.com/fcm/send/tok1"}
        )
        self.assertEqual(code_p, 200)
        self.assertIn("phone-01", self.adapter.push_subscriptions)
        self.assertTrue(self.adapter.revoke_device_push("phone-01"))
        self.assertNotIn("phone-01", self.adapter.push_subscriptions)

        # Coalescer rate-limits rapid alerts and emits generic lock-screen-safe payload
        coal = PushAlertCoalescer(min_interval_sec=60.0, max_per_hour=2)
        ok1, _, p1 = coal.prepare_wakeup_push(host_id="host-1", device_id="phone-01", severity="critical", now_epoch=1000.0)
        self.assertTrue(ok1)
        assert p1 is not None
        self.assertEqual(p1["title"], "FritShield Alert")
        self.assertNotIn("host-1", p1["body"])
        ok2, err2, _ = coal.prepare_wakeup_push(host_id="host-1", device_id="phone-01", severity="critical", now_epoch=1010.0)
        self.assertFalse(ok2)
        self.assertEqual(err2, "coalesced_min_interval")


if __name__ == "__main__":
    unittest.main()
