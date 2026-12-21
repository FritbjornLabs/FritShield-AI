import unittest

from fritshield_unity.delegation import DelegationManager


class TestDelegationManager(unittest.TestCase):
    def test_host_online_does_not_delegate(self) -> None:
        mgr = DelegationManager(failover_threshold_sec=90.0)
        mgr.record_host_heartbeat(ts=1000.0)
        mgr.register_node("node-alpha", priority=10, online=True)

        self.assertFalse(mgr.is_host_down(now=1050.0))
        self.assertIsNone(mgr.select_delegate_node(now=1050.0))

        res = mgr.dispatch_delegated_c2("node-alpha", "reapply_tier", now=1050.0)
        self.assertTrue(res["ok"])
        self.assertEqual(res["authority"], "host")

    def test_host_down_delegates_to_highest_priority_online_node(self) -> None:
        mgr = DelegationManager(failover_threshold_sec=90.0)
        mgr.record_host_heartbeat(ts=1000.0)
        mgr.register_node("node-offline", priority=1, online=False)
        mgr.register_node("node-beta", priority=20, online=True)
        mgr.register_node("node-alpha", priority=10, online=True)

        self.assertTrue(mgr.is_host_down(now=1100.0))
        self.assertEqual(mgr.select_delegate_node(now=1100.0), "node-alpha")

        agg = mgr.aggregate_fleet_telemetry(
            [{"node_id": "node-alpha", "online": True}, {"node_id": "node-beta", "online": True}],
            now=1100.0,
        )
        self.assertEqual(agg["host_status"], "DOWN_DELEGATED")
        self.assertEqual(agg["delegated_by"], "node-alpha")

        # Low-risk C2 action succeeds without MobileMan confirmation
        low = mgr.dispatch_delegated_c2("node-beta", "clam_scan", now=1100.0)
        self.assertTrue(low["ok"])
        self.assertEqual(low["authority"], "delegated_node")
        self.assertEqual(low["delegated_by"], "node-alpha")

    def test_elevated_action_requires_mobileman_confirmation(self) -> None:
        mgr = DelegationManager(failover_threshold_sec=90.0)
        mgr.record_host_heartbeat(ts=1000.0)
        mgr.register_node("node-alpha", priority=10, online=True)

        res = mgr.dispatch_delegated_c2("node-alpha", "CONTAINMENT", now=1100.0)
        self.assertFalse(res["ok"])
        self.assertTrue(res["requires_mobile_confirmation"])
        approval_id = res["approval_id"]

        status = mgr.get_delegation_status(now=1100.0)
        self.assertEqual(status["host_status"], "DOWN_DELEGATED")
        self.assertEqual(len(status["pending_approvals"]), 1)

        # Confirm from MobileMan operator
        confirmed = mgr.confirm_mobile_approval(
            approval_id, mobile_operator_id="mobile-op-1", approved=True, now=1105.0
        )
        self.assertTrue(confirmed["ok"])
        self.assertEqual(confirmed["authority"], "delegated_node")
        self.assertEqual(confirmed["mobile_operator_id"], "mobile-op-1")
        self.assertEqual(len(mgr.get_delegation_status(now=1105.0)["pending_approvals"]), 0)


if __name__ == "__main__":
    unittest.main()
