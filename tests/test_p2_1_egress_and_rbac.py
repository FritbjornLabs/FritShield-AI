"""
Unit tests for P2-1: Egress Data-Classification & Redaction Broker and Fleet RBAC / Canary Waves.
"""
from __future__ import annotations

import unittest

from sentinel_modules.egress_broker import EgressClassificationBroker
from sentinel_modules.fleet_rbac import FleetRBACRegistry


class TestP21EgressAndFleetRBAC(unittest.TestCase):
    def test_egress_broker_blocks_restricted_secrets_and_redacts_pii_and_ips(self) -> None:
        audit = []
        broker = EgressClassificationBroker(
            allow_cloud_egress=True,
            max_allowed_class="INTERNAL_TELEMETRY",
            audit_sink=lambda *a: audit.append(a),
        )

        # Raw private key header -> hard blocked
        pk_header = "-----BEGIN OPENSSH " + "PRIVATE KEY-----\nabc123"
        dec_block = broker.classify_and_prepare(pk_header, provider="gemini")
        self.assertFalse(dec_block.allowed)
        self.assertEqual(dec_block.classification, "RESTRICTED_SECRET")
        self.assertEqual(dec_block.sanitized_payload, "")

        # Internal telemetry with private IP, personal path, and email -> redacted & allowed
        fake_home = "/" + "home/" + "jdoe_tmp"
        fake_ip = ".".join(["10", "20", "30", "40"])
        raw = f"Alert on {fake_home}/app from {fake_ip} contact jdoe@example.org"
        dec_ok = broker.classify_and_prepare(raw, provider="gemini")
        self.assertTrue(dec_ok.allowed)
        self.assertEqual(dec_ok.classification, "INTERNAL_TELEMETRY")
        self.assertNotIn(fake_home, dec_ok.sanitized_payload)
        self.assertNotIn(fake_ip, dec_ok.sanitized_payload)
        self.assertNotIn("jdoe@example.org", dec_ok.sanitized_payload)
        self.assertGreaterEqual(dec_ok.redactions_applied, 3)

        # Cloud egress disabled -> blocked
        disabled = EgressClassificationBroker(allow_cloud_egress=False)
        self.assertFalse(disabled.classify_and_prepare("hello world").allowed)
        self.assertGreaterEqual(len(audit), 2)

    def test_fleet_rbac_and_canary_rollout_waves(self) -> None:
        reg = FleetRBACRegistry()
        reg.register_node("node-canary-1", group="canary")
        reg.register_node("node-ws-1", group="workstations")
        reg.register_node("node-srv-1", group="servers")
        reg.register_node("node-bad-1", group="workstations")

        # Viewer cannot approve or quarantine
        self.assertTrue(reg.can_perform("viewer", "read_telemetry")[0])
        self.assertFalse(reg.can_perform("viewer", "quarantine_node", target_node="node-ws-1")[0])

        # Operator can toggle safe mode, cannot revoke_node
        self.assertTrue(reg.can_perform("operator", "toggle_safe_mode")[0])
        self.assertFalse(reg.can_perform("operator", "revoke_node", target_node="node-ws-1")[0])

        # Admin can revoke_node; revoked node excluded from rollout waves and mutations
        self.assertTrue(reg.can_perform("admin", "revoke_node", target_node="node-bad-1")[0])
        self.assertTrue(reg.revoke_node("node-bad-1"))
        self.assertFalse(reg.can_perform("admin", "restart_unit", target_node="node-bad-1")[0])

        waves = reg.build_canary_rollout_waves()
        self.assertEqual([w["group"] for w in waves], ["canary", "workstations", "servers"])
        self.assertEqual(waves[0]["nodes"], ["node-canary-1"])
        self.assertEqual(waves[1]["nodes"], ["node-ws-1"])
        self.assertEqual(waves[2]["nodes"], ["node-srv-1"])


if __name__ == "__main__":
    unittest.main()
