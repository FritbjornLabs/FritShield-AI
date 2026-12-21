import json
import os
import tempfile
import unittest
from pathlib import Path

from fritshield_unity.hud_server import UnityRuntime
from fritshield_unity.skillset import SkillSecurityError
from sentinel_modules.fritnet_host_hive import FritnetHostHive
from sentinel_modules.hive_protocol import build_client_telemetry_digest


class TestBashCraftRemoteAdminIntegration(unittest.TestCase):
    def test_unity_host_remote_terminal_approval_and_sandbox_flow(self) -> None:
        rt = UnityRuntime(role="host", sandbox_mode=True)

        # 1. Host catalog includes bashcraft_remote_terminal
        skill_ids = {s["id"] for s in rt.executor.list_skills()}
        self.assertIn("bashcraft_remote_terminal", skill_ids)

        # 2. Unity CLI `bashcraft remote` stages an approval card (never auto-executes)
        res = rt.cli_engine.execute(
            "bashcraft remote aaron-HP-Laptop-14-fq0xxx aaron --host 192.168.1.77 --ttl 15 --reason AI_failed"
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res.get("intent"), "approval_required")
        apr = res["approval"]
        self.assertEqual(apr["skill_id"], "bashcraft_remote_terminal")
        self.assertEqual(apr["params"]["node_id"], "aaron-HP-Laptop-14-fq0xxx")
        self.assertEqual(apr["params"]["host_target"], "192.168.1.77")
        self.assertEqual(apr["params"]["ssh_user"], "aaron")

        # 3. Approving in sandbox returns simulated approved lease (no real SSH)
        decided = rt.executor.decide_approval(apr["approval_id"], approve=True)
        self.assertTrue(decided["ok"])
        self.assertEqual(decided["mode"], "sandbox_simulated")
        payload = json.loads(decided["output"])
        self.assertEqual(payload["skill"], "bashcraft_remote_terminal")
        self.assertEqual(payload["target"], "aaron@192.168.1.77:22")

    def test_unity_rejects_public_ip_and_node_role_cannot_invoke(self) -> None:
        rt_host = UnityRuntime(role="host", sandbox_mode=True)
        with self.assertRaises(SkillSecurityError):
            rt_host.executor.request_skill(
                "bashcraft_remote_terminal",
                {"node_id": "laptop-01", "host_target": "8.8.8.8"},
            )

        with self.assertRaises(SkillSecurityError):
            rt_host.executor.request_skill(
                "bashcraft_remote_terminal",
                {"node_id": "laptop-01", "host_target": "192.168.1.50", "remote_cmd": "git push origin main"},
            )

        # Workstation/node role must NOT have access to Host-only remote admin terminal
        rt_node = UnityRuntime(role="node", sandbox_mode=True)
        node_skills = {s["id"] for s in rt_node.executor.list_skills()}
        self.assertNotIn("bashcraft_remote_terminal", node_skills)
        with self.assertRaises(SkillSecurityError):
            rt_node.executor.request_skill(
                "bashcraft_remote_terminal",
                {"node_id": "laptop-01", "host_target": "192.168.1.50"},
            )

    def test_ai_router_maps_remote_terminal_request_to_approval_skill(self) -> None:
        rt = UnityRuntime(role="host", sandbox_mode=True)
        res = rt.ai_router.handle_request("open remote terminal to aaron-HP-Laptop-14-fq0xxx")
        self.assertTrue(res["ok"])
        self.assertEqual(res["intent"], "approval_required")
        self.assertEqual(res["approval"]["skill_id"], "bashcraft_remote_terminal")
        self.assertEqual(res["approval"]["params"]["node_id"], "aaron-HP-Laptop-14-fq0xxx")

    def test_host_hive_records_peer_ip_in_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            token_dir = Path(td) / "tokens"
            token_dir.mkdir()
            tok = "test-node-token-1234567890abcdef"
            tok_file = token_dir / "laptop-01.token"
            tok_file.write_text(tok, encoding="utf-8")
            os.chmod(tok_file, 0o600)

            hive = FritnetHostHive(
                token_dir=str(token_dir),
                snapshot_path=str(Path(td) / "snap.json"),
            )
            digest = build_client_telemetry_digest(
                node_id="laptop-01",
                hostname="laptop-01",
                attestation_score=100.0,
                inference_mode="deterministic_only",
                hardware_tier=0,
                active_model=None,
                filtered_events=[],
                outbox_queued=0,
                noise_filtered_count=0,
                resource_metrics={},
                interfaces=[],
                active_sockets_summary={},
                dns_integrity={},
                service_health={},
                token=tok,
            )
            ok, msg, _ = hive.ingest_client_digest(digest, peer_ip="192.168.1.88")
            self.assertTrue(ok, msg)
            snap = hive.build_hud_snapshot()
            nodes = snap["connected_nodes"]
            self.assertEqual(len(nodes), 1)
            self.assertEqual(nodes[0]["peer_ip"], "192.168.1.88")


if __name__ == "__main__":
    unittest.main()
