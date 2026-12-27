"""
Unit & Unix-socket integration tests for P0-2: Small Privileged Execution Broker.
"""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from sentinel_modules.exec_broker import (
    BrokerIntent,
    ExecBrokerServer,
    PrivilegedExecutionBroker,
    send_broker_intent,
)
from sentinel_modules.policy_service import (
    ActionProposal,
    PolicyApprovalService,
    enable_safe_mode,
)


class TestPrivilegedExecutionBroker(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.root = Path(self._td.name)
        self.db_path = str(self.root / "policy.db")
        self.lock_path = str(self.root / "safe_mode.lock")
        self.sock_path = str(self.root / "broker.sock")
        self.recorded_argv = []
        self.audit = []

        self.policy = PolicyApprovalService(
            self.db_path,
            profile="recommend_only",
            signing_key="broker-test-signing-key-32bytes!",
            safe_mode_lock_path=self.lock_path,
        )
        self.broker = PrivilegedExecutionBroker(
            self.policy,
            dry_run=False,
            runner=lambda argv, _t: (self.recorded_argv.append(argv) or 0, "ok", ""),
            vault_root=str(self.root / "vault"),
            quarantine_dir=str(self.root / "quarantine"),
            quarantine_allowed_roots=(str(self.root / "untrusted") + "/",),
            systemd_unit_dir=str(self.root / "systemd"),
            sysctl_dropin_path=str(self.root / "99-sysctl.conf"),
            audit_sink=lambda *a: self.audit.append(a),
        )

    def tearDown(self) -> None:
        self._td.cleanup()

    def _approve_proposal(self, action: str, resource: str, risk: str = "medium") -> tuple[str, str]:
        prop = ActionProposal(
            proposer="ai:sniper",
            proposer_kind="ai",
            action=action,
            resource=resource,
            risk_level=risk,
            mutating=True,
            provenance="host_observed",
        )
        staged = self.policy.evaluate(prop)
        self.assertEqual(staged.status, "pending_approval")
        ok, _, approved = self.policy.approve(staged.approval_id, approver="alice", approver_kind="human")
        self.assertTrue(ok)
        assert approved is not None
        return approved.decision_id, approved.nonce

    def test_rejects_unallowlisted_ops_units_and_missing_policy_decision(self) -> None:
        # Unallowlisted operation
        res1 = self.broker.execute(BrokerIntent("shell_exec", "host", "dec-fake", "nonce-fake"))
        self.assertFalse(res1.ok)
        self.assertEqual(res1.status, "rejected")

        # Unallowlisted systemd unit
        res2 = self.broker.execute(BrokerIntent("restart_unit", "evil.service", "dec-fake", "nonce-fake"))
        self.assertFalse(res2.ok)
        self.assertIn("unit_not_allowlisted", res2.detail)

        # Valid unit but forged decision_id
        res3 = self.broker.execute(BrokerIntent("restart_unit", "ollama.service", "dec-forged", "nonce-forged"))
        self.assertFalse(res3.ok)
        self.assertEqual(res3.status, "denied")
        self.assertIn("unknown_decision_id", res3.detail)
        self.assertEqual(self.recorded_argv, [])

    def test_unix_socket_peercred_auth_and_single_use_replay_block(self) -> None:
        dec_id, nonce = self._approve_proposal("restart_unit", "ollama.service", risk="low")

        srv = ExecBrokerServer(self.broker, self.sock_path, allowed_uids={os.geteuid()})
        srv.start()
        try:
            intent = BrokerIntent("restart_unit", "ollama.service", dec_id, nonce)
            resp1 = send_broker_intent(intent, self.sock_path)
            self.assertTrue(resp1["ok"], resp1)
            self.assertEqual(resp1["status"], "executed")
            self.assertEqual(resp1["peer_uid"], os.geteuid())
            self.assertEqual(self.recorded_argv[-1], ["/usr/bin/systemctl", "restart", "ollama.service"])

            # Replaying the exact same decision_id + nonce over the socket fails closed
            resp2 = send_broker_intent(intent, self.sock_path)
            self.assertFalse(resp2["ok"])
            self.assertEqual(resp2["status"], "denied")
            self.assertIn("decision_not_approved:consumed", resp2["detail"])
        finally:
            srv.stop()

        # Unauthorized UID rejected by SO_PEERCRED
        srv_denied = ExecBrokerServer(self.broker, self.sock_path, allowed_uids={999999})
        srv_denied.start()
        try:
            resp_forbid = send_broker_intent(BrokerIntent("restart_unit", "ollama.service", "d", "n"), self.sock_path)
            self.assertFalse(resp_forbid["ok"])
            self.assertEqual(resp_forbid["status"], "forbidden")
            self.assertIn("unauthorized_peer_uid", resp_forbid["detail"])
        finally:
            srv_denied.stop()

    def test_safe_mode_blocks_broker_even_with_approved_decision(self) -> None:
        dec_id, nonce = self._approve_proposal("apply_ufw_rule", "192.0.2.50/32", risk="high")
        enable_safe_mode("incident halt", actor="alice", lock_path=self.lock_path)

        res = self.broker.execute(
            BrokerIntent("apply_ufw_rule", "192.0.2.50/32", dec_id, nonce, params={"action": "deny", "direction": "in"})
        )
        self.assertFalse(res.ok)
        self.assertEqual(res.status, "denied")
        self.assertIn("SAFE_MODE_ACTIVE", res.detail)

    def test_quarantine_file_sysctl_and_unit_write(self) -> None:
        # 1. Quarantine file under allowed untrusted root
        untrusted = self.root / "untrusted"
        untrusted.mkdir()
        mal = untrusted / "dropper.bin"
        mal.write_bytes(b"ELF-fake-dropper")
        dec_q, nonce_q = self._approve_proposal("quarantine_file", str(mal), risk="high")
        res_q = self.broker.execute(BrokerIntent("quarantine_file", str(mal), dec_q, nonce_q))
        self.assertTrue(res_q.ok, res_q.detail)
        self.assertFalse(mal.exists())

        # 2. Write allowlisted sysctl
        dec_s, nonce_s = self._approve_proposal("write_sysctl", "kernel.kptr_restrict", risk="high")
        res_s = self.broker.execute(
            BrokerIntent("write_sysctl", "kernel.kptr_restrict", dec_s, nonce_s, params={"value": "2"})
        )
        self.assertTrue(res_s.ok, res_s.detail)
        self.assertIn("kernel.kptr_restrict = 2", (self.root / "99-sysctl.conf").read_text(encoding="utf-8"))

        # 3. Write allowlisted systemd drop-in
        dec_u, nonce_u = self._approve_proposal("write_unit_file", "ollama.service.d/99-test.conf", risk="high")
        res_u = self.broker.execute(
            BrokerIntent(
                "write_unit_file",
                "ollama.service.d/99-test.conf",
                dec_u,
                nonce_u,
                params={"content": "[Service]\nNoNewPrivileges=yes\n"},
            )
        )
        self.assertTrue(res_u.ok, res_u.detail)
        self.assertTrue((self.root / "systemd" / "ollama.service.d" / "99-test.conf").is_file())


if __name__ == "__main__":
    unittest.main()
