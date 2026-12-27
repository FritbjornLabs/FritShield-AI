"""
Unit tests for P0-1: Unified Policy & Approval Service + Global Safe Mode Kill Switch.
"""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from sentinel_modules.policy_service import (
    ActionProposal,
    PolicyApprovalService,
    disable_safe_mode,
    enable_safe_mode,
    is_safe_mode_active,
)


class TestPolicyApprovalService(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.root = Path(self._td.name)
        self.db_path = str(self.root / "policy.db")
        self.lock_path = str(self.root / "safe_mode.lock")
        self.audit_events = []
        self.svc = PolicyApprovalService(
            self.db_path,
            profile="recommend_only",
            signing_key="test-policy-signing-key-32bytes!!",
            safe_mode_lock_path=self.lock_path,
            audit_sink=lambda *args: self.audit_events.append(args),
        )

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_deny_by_default_and_read_only_allowed(self) -> None:
        # Unknown action denied
        bad = ActionProposal(
            proposer="ai:sniper",
            proposer_kind="ai",
            action="run_arbitrary_shell",
            resource="node-01",
            risk_level="low",
        )
        dec_bad = self.svc.evaluate(bad)
        self.assertEqual(dec_bad.status, "denied")
        self.assertIn("action_not_allowlisted", dec_bad.reason)

        # Read-only allowlisted action approved even under monitor_only
        self.svc.set_profile("monitor_only")
        ro = ActionProposal(
            proposer="ai:sniper",
            proposer_kind="ai",
            action="service_status",
            resource="ollama.service",
            risk_level="low",
            mutating=False,
        )
        dec_ro = self.svc.evaluate(ro)
        self.assertEqual(dec_ro.status, "approved")
        self.assertTrue(self.svc.verify_decision_signature(dec_ro))

        # Mutating action denied under monitor_only
        mut = ActionProposal(
            proposer="ai:sniper",
            proposer_kind="ai",
            action="restart_unit",
            resource="ollama.service",
            risk_level="low",
            mutating=True,
        )
        dec_mut = self.svc.evaluate(mut)
        self.assertEqual(dec_mut.status, "denied")

    def test_proposer_cannot_self_approve_and_single_use_consumption(self) -> None:
        prop = ActionProposal(
            proposer="ai:sniper",
            proposer_kind="ai",
            action="quarantine_node",
            resource="workstation-01",
            risk_level="critical",
            mutating=True,
            provenance="untrusted_node_telemetry",
            summary="Suspicious memfd process reported",
            command_preview="QUARANTINE_NODE workstation-01",
            diff_preview="posture: NORMAL -> CONTAINMENT",
            rollback_plan="ENFORCE_POSTURE NORMAL workstation-01",
            ttl_sec=300,
        )
        # Even under full_autonomous, critical/untrusted action MUST stage for operator approval
        self.svc.set_profile("full_autonomous")
        staged = self.svc.evaluate(prop)
        self.assertEqual(staged.status, "pending_approval")
        self.assertIsNotNone(staged.approval_id)
        self.assertEqual(len(self.svc.list_pending()), 1)

        # AI / non-human cannot approve
        ok_ai, reason_ai, _ = self.svc.approve(staged.approval_id, approver="ai:sniper", approver_kind="ai")
        self.assertFalse(ok_ai)
        self.assertEqual(reason_ai, "non_human_approver_forbidden")

        # Same identity cannot self-approve even if claiming human
        ok_self, reason_self, _ = self.svc.approve(staged.approval_id, approver="ai:sniper", approver_kind="human")
        self.assertFalse(ok_self)
        self.assertEqual(reason_self, "proposer_cannot_self_approve")

        # Distinct human operator approves
        ok_app, _, approved_dec = self.svc.approve(staged.approval_id, approver="alice", approver_kind="human")
        self.assertTrue(ok_app)
        self.assertIsNotNone(approved_dec)
        assert approved_dec is not None
        self.assertEqual(approved_dec.status, "approved")
        self.assertTrue(self.svc.verify_decision_signature(approved_dec))

        # Wrong nonce rejected
        ok_bad_nonce, err_bn, _ = self.svc.consume_decision(
            approved_dec.decision_id,
            nonce="wrong-nonce",
            expected_action="quarantine_node",
            expected_resource="workstation-01",
        )
        self.assertFalse(ok_bad_nonce)
        self.assertEqual(err_bn, "nonce_mismatch")

        # Valid consumption succeeds once
        ok_c1, _, consumed = self.svc.consume_decision(
            approved_dec.decision_id,
            nonce=approved_dec.nonce,
            expected_action="quarantine_node",
            expected_resource="workstation-01",
        )
        self.assertTrue(ok_c1)
        self.assertIsNotNone(consumed)

        # Replay consumption fails closed
        ok_c2, err_c2, _ = self.svc.consume_decision(
            approved_dec.decision_id,
            nonce=approved_dec.nonce,
            expected_action="quarantine_node",
            expected_resource="workstation-01",
        )
        self.assertFalse(ok_c2)
        self.assertIn("decision_not_approved:consumed", err_c2)

    def test_global_safe_mode_kill_switch_and_symlink_fail_closed(self) -> None:
        self.svc.set_profile("auto_heal_low")
        self.assertFalse(is_safe_mode_active(self.lock_path))

        enable_safe_mode("emergency halt", actor="alice", lock_path=self.lock_path)
        self.assertTrue(is_safe_mode_active(self.lock_path))

        # Mutating low-risk action is immediately denied while Safe Mode is active
        mut = ActionProposal(
            proposer="system:edr",
            proposer_kind="system",
            action="restart_unit",
            resource="auditd.service",
            risk_level="low",
            mutating=True,
            provenance="host_observed",
        )
        dec = self.svc.evaluate(mut)
        self.assertEqual(dec.status, "denied")
        self.assertIn("SAFE_MODE_ACTIVE", dec.reason)

        # Read-only monitoring still allowed during Safe Mode
        ro = ActionProposal(
            proposer="system:edr",
            proposer_kind="system",
            action="observe_telemetry",
            resource="host",
            risk_level="low",
            mutating=False,
            provenance="host_observed",
        )
        self.assertEqual(self.svc.evaluate(ro).status, "approved")

        # Disable Safe Mode -> low-risk auto-heal resumes
        self.assertTrue(disable_safe_mode(self.lock_path))
        self.assertFalse(is_safe_mode_active(self.lock_path))
        self.assertEqual(self.svc.evaluate(mut).status, "approved")

        # Symlink lock path fails closed as Safe Mode ACTIVE
        sym_target = self.root / "target.txt"
        sym_target.write_text("x", encoding="utf-8")
        os.symlink(str(sym_target), self.lock_path)
        self.assertTrue(is_safe_mode_active(self.lock_path))
        os.unlink(self.lock_path)

    def test_revoke_blocks_consumption(self) -> None:
        prop = ActionProposal(
            proposer="ai:sniper",
            proposer_kind="ai",
            action="apply_ufw_rule",
            resource="192.0.2.50/32",
            risk_level="high",
            mutating=True,
            provenance="host_observed",
        )
        staged = self.svc.evaluate(prop)
        self.assertEqual(staged.status, "pending_approval")
        ok_rev, _ = self.svc.revoke(staged.approval_id, actor="alice")
        self.assertTrue(ok_rev)
        ok_app, err_app, _ = self.svc.approve(staged.approval_id, approver="alice", approver_kind="human")
        self.assertFalse(ok_app)
        self.assertIn("invalid_status:revoked", err_app)


if __name__ == "__main__":
    unittest.main()
