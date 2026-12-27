"""
Unit tests for P2-2: Plugin Capability Manifests & Per-Node Ed25519 Device Identity.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sentinel_modules.node_identity import (
    NodeIdentityRegistry,
    build_key_rotation_pop,
    export_pubkey_b64,
    sign_node_envelope,
)
from sentinel_modules.plugin_manifest import (
    PluginCapabilityEnforcer,
    PluginCapabilityManifest,
)


class TestP22PluginsAndNodeIdentity(unittest.TestCase):
    def test_plugin_capability_manifest_enforces_least_privilege(self) -> None:
        enforcer = PluginCapabilityEnforcer()

        # Detector attempting to declare mutating capability -> rejected
        bad_det = PluginCapabilityManifest(
            plugin_id="bad-detector",
            version="1.0.0",
            kind="detector",
            capabilities=frozenset({"read_telemetry", "invoke_exec_broker"}),
        )
        ok_bad, err_bad = enforcer.register(bad_det)
        self.assertFalse(ok_bad)
        self.assertIn("detector_cannot_declare_mutating_capabilities", err_bad)

        # Valid detector restricted to /var/log/sentinel-healer
        with tempfile.TemporaryDirectory() as td:
            log_dir = str(Path(td).resolve())
            good_det = PluginCapabilityManifest(
                plugin_id="log-watcher",
                version="1.0.0",
                kind="detector",
                capabilities=frozenset({"read_logs", "emit_evidence"}),
                allowed_paths=(log_dir,),
            )
            self.assertTrue(enforcer.register(good_det)[0])
            self.assertTrue(enforcer.authorize_call("log-watcher", "read_logs", target_path=f"{log_dir}/a.log")[0])
            self.assertFalse(enforcer.authorize_call("log-watcher", "read_logs", target_path="/etc/shadow")[0])
            self.assertFalse(enforcer.authorize_call("log-watcher", "quarantine_file")[0])

    def test_node_ed25519_identity_enrollment_replay_rotation_and_revocation(self) -> None:
        reg = NodeIdentityRegistry(host_fingerprint="host-fp-01")
        priv1 = Ed25519PrivateKey.generate()
        pub1_b64 = export_pubkey_b64(priv1.public_key())
        rec = reg.enroll_node("workstation-01", pub1_b64)
        self.assertEqual(rec.key_version, 1)

        # Signed envelope succeeds once, replay fails closed
        env1 = sign_node_envelope("workstation-01", {"posture": "NORMAL"}, priv1)
        self.assertTrue(reg.verify_envelope(env1)[0])
        ok_rep, err_rep = reg.verify_envelope(env1)
        self.assertFalse(ok_rep)
        self.assertEqual(err_rep, "replay_detected")

        # Key rotation with valid PoP succeeds; old key no longer accepted
        priv2 = Ed25519PrivateKey.generate()
        new_pub_b64, pop_sig = build_key_rotation_pop("workstation-01", priv2)
        ok_rot, _ = reg.rotate_node_key("workstation-01", new_pubkey_b64=new_pub_b64, pop_signature_b64=pop_sig)
        self.assertTrue(ok_rot)

        env_old = sign_node_envelope("workstation-01", {"posture": "NORMAL"}, priv1)
        self.assertFalse(reg.verify_envelope(env_old)[0])
        env_new = sign_node_envelope("workstation-01", {"posture": "NORMAL"}, priv2)
        self.assertTrue(reg.verify_envelope(env_new)[0])

        # Revocation blocks future envelopes immediately
        self.assertTrue(reg.revoke_node("workstation-01"))
        env_after = sign_node_envelope("workstation-01", {"posture": "NORMAL"}, priv2)
        ok_rev, err_rev = reg.verify_envelope(env_after)
        self.assertFalse(ok_rev)
        self.assertEqual(err_rev, "node_revoked")


if __name__ == "__main__":
    unittest.main()
