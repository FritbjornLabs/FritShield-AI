"""
End-to-end integration tests for MobileMan WAN Reporting Pilot Stage 1B:
- Single-tenant VPS Relay (`WanRelayServer`) + Host outbound connector (`HostWanRelayClient`)
- Phone sends signed GET /wan/v1/status & /wan/v1/nodes through relay -> receives Ed25519-signed Host response
- Mutating routes blocked at relay + Host (`403 wan_read_only_zone`)
- Host offline returns `503 host_offline`
"""
from __future__ import annotations

import json
import secrets
import time
import unittest
import urllib.error
import urllib.request

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sentinel_modules.wan_adapter import (
    HostWanReadOnlyAdapter,
    sign_wan_device_request,
    verify_wan_response,
)
from sentinel_modules.wan_relay import HostWanRelayClient, WanRelayServer


class TestWanRelayEndToEnd(unittest.TestCase):
    def setUp(self) -> None:
        self.priv = Ed25519PrivateKey.generate()
        self.pub = self.priv.public_key()
        self.device_key = "device-hmac-secret-key-32bytes!!"
        self.relay_secret = "host-relay-shared-secret-32bytes"
        self.adapter = HostWanReadOnlyAdapter(
            host_privkey=self.priv,
            host_fingerprint="host-fp-relay-test",
            snapshot_provider=lambda: {
                "rule_version": 9,
                "posture": {"host_posture": "NORMAL"},
                "nodes": {
                    "node-01": {
                        "online": True,
                        "peer_ip": "192.0.2.15",
                        "attestation_score": 100.0,
                        "security_telemetry": {"posture_state": "NORMAL"},
                        "host_ai_advisory": {"verdict": "benign"},
                    }
                },
            },
            events_provider=lambda: [],
            device_key_lookup=lambda did: self.device_key if did == "phone-01" else None,
            safe_mode_provider=lambda: False,
        )
        self.relay = WanRelayServer(
            host_relay_secret=self.relay_secret,
            bind_host="127.0.0.1",
            port=0,
            request_timeout_sec=3.0,
        )
        host, port = self.relay.start()
        self.relay_url = f"http://{host}:{port}"

    def tearDown(self) -> None:
        self.relay.stop()

    def _phone_get(self, route: str):
        nonce = secrets.token_hex(16)
        ts = time.time()
        sig = sign_wan_device_request(
            method="GET",
            route=route,
            device_id="phone-01",
            nonce=nonce,
            timestamp=ts,
            body_dict={},
            device_hmac_key=self.device_key,
        )
        req = urllib.request.Request(
            f"{self.relay_url}{route}",
            headers={
                "X-FS-Device-Id": "phone-01",
                "X-FS-Nonce": nonce,
                "X-FS-Timestamp": str(round(ts, 3)),
                "X-FS-Signature": sig,
            },
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8")), nonce

    def test_end_to_end_outbound_host_relay_and_ed25519_verification(self) -> None:
        client = HostWanRelayClient(
            relay_base_url=self.relay_url,
            host_relay_secret=self.relay_secret,
            adapter=self.adapter,
            poll_wait_sec=0.5,
        )
        client.start()
        try:
            code, body, nonce = self._phone_get("/wan/v1/status")
            self.assertEqual(code, 200)
            ok, msg = verify_wan_response(
                body, host_pubkey=self.pub, expected_request_nonce=nonce, expected_device_id="phone-01"
            )
            self.assertTrue(ok, msg)
            self.assertEqual(body["data"]["host_posture"], "NORMAL")
            self.assertEqual(body["data"]["nodes_online"], 1)

            # Mutating route blocked with 403
            req_mut = urllib.request.Request(
                f"{self.relay_url}/api/v1/command",
                data=b'{"action":"lockdown"}',
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req_mut, timeout=5)
            self.assertEqual(ctx.exception.code, 403)
        finally:
            client.stop()

    def test_host_offline_returns_503_and_wrong_host_secret_rejected(self) -> None:
        # Wrong host secret -> 401
        req_bad = urllib.request.Request(
            f"{self.relay_url}/relay/v1/host/poll",
            data=b'{"wait_sec":0.1}',
            headers={"Content-Type": "application/json", "X-Host-Relay-Secret": "wrong-secret"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx_bad:
            urllib.request.urlopen(req_bad, timeout=5)
        self.assertEqual(ctx_bad.exception.code, 401)

        # No Host connected -> phone receives 503 host_offline
        self.relay.request_timeout_sec = 0.4
        with self.assertRaises(urllib.error.HTTPError) as ctx_off:
            self._phone_get("/wan/v1/status")
        self.assertEqual(ctx_off.exception.code, 503)

    def test_web_push_registration_wakeup_coalescing_410_cleanup_and_revocation(self) -> None:
        sent_pushes = []
        next_status = [201]
        self.relay.push_sender = lambda sub, payload: (sent_pushes.append((sub, payload)) or next_status[0])

        client = HostWanRelayClient(
            relay_base_url=self.relay_url,
            host_relay_secret=self.relay_secret,
            adapter=self.adapter,
            poll_wait_sec=0.5,
        )
        client.start()
        try:
            # 1. Phone registers valid FCM push subscription through signed WAN route
            body = {"endpoint": "https://fcm.googleapis.com/fcm/send/sub-1", "keys": {"p256dh": "k1", "auth": "a1"}}
            nonce = secrets.token_hex(16)
            ts = time.time()
            sig = sign_wan_device_request(
                method="POST",
                route="/wan/v1/push/register",
                device_id="phone-01",
                nonce=nonce,
                timestamp=ts,
                body_dict=body,
                device_hmac_key=self.device_key,
            )
            req = urllib.request.Request(
                f"{self.relay_url}/wan/v1/push/register",
                data=json.dumps(body).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "X-FS-Device-Id": "phone-01",
                    "X-FS-Nonce": nonce,
                    "X-FS-Timestamp": str(round(ts, 3)),
                    "X-FS-Signature": sig,
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
            self.assertIn("phone-01", self.relay.push_subscriptions)

            # 2. Host sends wake-up push -> delivered with generic lock-screen-safe payload
            req_w = urllib.request.Request(
                f"{self.relay_url}/relay/v1/host/push_wakeup",
                data=json.dumps({"host_id": "host-01", "device_id": "phone-01", "severity": "critical"}).encode("utf-8"),
                headers={"Content-Type": "application/json", "X-Host-Relay-Secret": self.relay_secret},
                method="POST",
            )
            with urllib.request.urlopen(req_w, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
            self.assertEqual(len(sent_pushes), 1)
            self.assertEqual(sent_pushes[0][1]["title"], "FritShield Alert")

            # 3. Immediate second wake-up is coalesced (429)
            with self.assertRaises(urllib.error.HTTPError) as ctx_coal:
                urllib.request.urlopen(req_w, timeout=5)
            self.assertEqual(ctx_coal.exception.code, 429)

            # 4. 410 Gone cleans up stale subscription automatically
            self.relay.push_coalescer.min_interval_sec = 0.0
            next_status[0] = 410
            with self.assertRaises(urllib.error.HTTPError) as ctx_410:
                urllib.request.urlopen(req_w, timeout=5)
            self.assertEqual(ctx_410.exception.code, 410)
            self.assertNotIn("phone-01", self.relay.push_subscriptions)
        finally:
            client.stop()

    def test_cors_preflight_allowed_only_on_wan_routes(self):
        cors_relay = WanRelayServer(
            host_relay_secret=self.relay_secret,
            bind_host="127.0.0.1",
            port=0,
            cors_allowed_origin="https://relay.example.com",
        )
        h, p = cors_relay.start()
        try:
            req_ok = urllib.request.Request(f"http://{h}:{p}/wan/v1/status", method="OPTIONS")
            with urllib.request.urlopen(req_ok, timeout=5) as resp:
                self.assertEqual(resp.status, 204)
                self.assertEqual(resp.headers.get("Access-Control-Allow-Origin"), "https://relay.example.com")

            req_host = urllib.request.Request(f"http://{h}:{p}/relay/v1/host/poll", method="OPTIONS")
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req_host, timeout=5)
            self.assertEqual(ctx.exception.code, 403)
        finally:
            cors_relay.stop()

    def test_host_wan_relay_opt_in_and_deploy_kit_assets(self):
        import os
        from pathlib import Path
        from unittest import mock
        from sentinel_modules.wan_relay import start_host_wan_relay_if_configured

        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(start_host_wan_relay_if_configured(object()))

        with mock.patch.dict(
            os.environ,
            {
                "FRITSHIELD_WAN_RELAY_URL": "http://insecure.example.com",
                "FRITSHIELD_WAN_HOST_SECRET": "a" * 24,
            },
            clear=True,
        ):
            self.assertIsNone(start_host_wan_relay_if_configured(object()))

        repo = Path(__file__).resolve().parent.parent
        unit_text = (repo / "deploy" / "wan-relay" / "fritshield-wan-relay.service").read_text(encoding="utf-8")
        for directive in ("NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=yes", "CapabilityBoundingSet="):
            self.assertIn(directive, unit_text)

        html = (repo / "mobileman" / "index.html").read_text(encoding="utf-8")
        self.assertIn('id="panel-wan"', html)
        self.assertIn('id="banner-offlan"', html)
        self.assertIn("connect-src 'self' https:", html)
        self.assertTrue((repo / "mobileman" / "wan.js").is_file())


if __name__ == "__main__":
    unittest.main()
