"""
Comprehensive tests for Self-Aware Workstation Sniper AI, Proactive Node-to-Host
Dialogue & Cryptographic Receipts, Host AI Extended Tactical Autonomy in BashCraft
& Cyber Defense, Multi-Provider BYOK Cloud Escalation (Gemini / Claude / OpenAI),
and 90s / 15s Adaptive Heartbeat Timing.
"""

from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _test_isolation  # noqa: E402,F401

from client.outbox import OutboxStore  # noqa: E402
from fritshield_unity.hud_server import UnityRuntime  # noqa: E402
from sentinel_modules.bashcraft import (  # noqa: E402
    evaluate_host_self_approval,
    has_confirmed_critical_exploit,
    list_node_bashcraft_tool_ids,
)
from sentinel_modules.breach_state_machine import (  # noqa: E402
    C2CommandDispatcher,
    CollectiveBreachStateMachine,
)
from sentinel_modules.c2_protocol import (  # noqa: E402
    HostC2Signer,
    NonceLedger,
    WorkstationC2Verifier,
    save_ed25519_keypair,
)
from sentinel_modules.cloud_providers import (  # noqa: E402
    MultiProviderKeyVault,
    query_cloud_json,
)
from sentinel_modules.fritnet_client_ai import FritnetClientAI  # noqa: E402
from sentinel_modules.fritnet_host_hive import FritnetHostHive  # noqa: E402
from sentinel_modules.fritnet_transport import (  # noqa: E402
    FritnetHiveServer,
    run_client_sync_cycle,
)
from sentinel_modules.hive_protocol import (  # noqa: E402
    build_sniper_comm_receipt,
    verify_sniper_comm_receipt,
)
from sentinel_modules.knowledge_gap import read_knowledge_gaps  # noqa: E402
from sentinel_modules.knowledge_trainer import synthesize_cloud_skill_patches  # noqa: E402
from sentinel_modules.ledger import ForensicLedger  # noqa: E402
from sentinel_modules.mobile_gateway import ONLINE_WINDOW_SEC, MobileGateway  # noqa: E402
from sentinel_modules.nftables_containment import NftablesContainmentManager  # noqa: E402


class TestBashCraftExtendedTacticalAutonomy(unittest.TestCase):
    def test_authority_tiers_and_extended_tactical_autonomy(self) -> None:
        # 1. Read-only node BashCraft diagnostics auto-approve immediately
        ro_gate = evaluate_host_self_approval(requested_bashcraft_tool="net_sockets", on_node=True)
        self.assertTrue(ro_gate["approved"])
        self.assertEqual(ro_gate["authority_tier"], "host_ai_auto")
        self.assertEqual(ro_gate["normalized_task"], "bashcraft_tool")
        self.assertEqual(ro_gate["bashcraft_tool_id"], "net_sockets")

        # Host-only tool refused for workstation delegation
        host_only = evaluate_host_self_approval(requested_bashcraft_tool="restart_hive", on_node=True)
        self.assertFalse(host_only["approved"])
        self.assertEqual(host_only["status"], "denied")

        # 2. Logical defensive items (clam_scan, reapply_tier, ELEVATED posture) self-approve
        clam_gate = evaluate_host_self_approval(requested_defense_action="clam_scan", severity="high")
        self.assertTrue(clam_gate["approved"])
        self.assertEqual(clam_gate["authority_tier"], "host_ai_logical")
        self.assertEqual(clam_gate["normalized_task"], "clam_scan")

        elev_gate = evaluate_host_self_approval(
            requested_defense_action="ENFORCE_POSTURE",
            requested_posture="ELEVATED",
            severity="medium",
        )
        self.assertTrue(elev_gate["approved"])
        self.assertEqual(elev_gate["normalized_c2_action"], "ENFORCE_POSTURE")
        self.assertEqual(elev_gate["normalized_posture"], "ELEVATED")

        # 3. CONTAINMENT / QUARANTINE_NODE without confirmed critical exploit queues operator approval (+ interim ELEVATED)
        unconfirmed_cont = evaluate_host_self_approval(
            requested_defense_action="ENFORCE_POSTURE",
            requested_posture="CONTAINMENT",
            severity="high",
            confirmed_critical_exploit=False,
        )
        self.assertFalse(unconfirmed_cont["approved"])
        self.assertEqual(unconfirmed_cont["status"], "operator_queued")
        self.assertEqual(unconfirmed_cont["normalized_posture"], "ELEVATED")

        # 4. R5 hardening: CONTAINMENT & QUARANTINE_NODE always require explicit operator approval
        # (keeping safe interim ELEVATED posture) rather than single-node auto-approval
        self.assertTrue(has_confirmed_critical_exploit(event_types=["fileless_memfd_exec"], severity="critical"))
        crit_cont = evaluate_host_self_approval(
            requested_defense_action="ENFORCE_POSTURE",
            requested_posture="CONTAINMENT",
            severity="critical",
            confirmed_critical_exploit=True,
        )
        self.assertFalse(crit_cont["approved"])
        self.assertEqual(crit_cont["authority_tier"], "operator_only")
        self.assertEqual(crit_cont["normalized_posture"], "ELEVATED")

        crit_quar = evaluate_host_self_approval(
            requested_defense_action="QUARANTINE_NODE",
            severity="critical",
            confirmed_critical_exploit=True,
        )
        self.assertFalse(crit_quar["approved"])
        self.assertEqual(crit_quar["authority_tier"], "operator_only")

        # 5. Strictly operator-only items NEVER self-approve even on critical exploit
        for op_only in ("suite_rollback", "revoke_node", "bashcraft_remote_terminal", "ROTATE_NODE_KEYS"):
            gate = evaluate_host_self_approval(
                requested_defense_action=op_only,
                severity="critical",
                confirmed_critical_exploit=True,
            )
            self.assertFalse(gate["approved"], op_only)
            self.assertEqual(gate["authority_tier"], "operator_only")


class TestSelfAwareSniperDialogueAndReceipts(unittest.TestCase):
    def _make_client_readers(self, *, services: Dict[str, str] | None = None):
        return {
            "resource_reader": lambda: {"cpu_percent": 12.0, "ram_percent": 25.0, "mem_available_mb": 4096.0, "gpu_available": False},
            "network_reader": lambda: {
                "interfaces": [{"ifname": "eth0", "operstate": "UP", "addr_count": 1}],
                "dns_integrity": {"nameservers": ["127.0.0.53"], "has_resolver": True, "suspicious_dns": False},
                "active_sockets_summary": {"listening": 1, "established": 1, "external_established": 0},
            },
            "service_reader": lambda: dict(
                services
                or {
                    "ufw.service": "active",
                    "auditd.service": "active",
                    "ollama.service": "active",
                    "clamav-freshclam.service": "active",
                    "fritshield-updater.service": "active",
                }
            ),
        }

    def test_benign_ignored_slightly_raised_knowledge_gap_and_full_http_dialogue(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            priv_p = str(root / "host_priv.ed25519")
            pub_p = str(root / "host_pub.ed25519")
            save_ed25519_keypair(priv_p, pub_p)

            gaps_file = str(root / "knowledge_gaps.jsonl")
            ledger = ForensicLedger(str(root / "hive_ledger.jsonl"))
            hive = FritnetHostHive(
                ledger=ledger,
                token_dir=str(root / "tokens"),
                snapshot_path=str(root / "hive_snapshot.json"),
                c2_privkey_path=priv_p,
                knowledge_gaps_path=gaps_file,
                sniper_comm_evaluator=lambda ctx: {
                    "rationale": f"Host Sniper receipt confirmed for {ctx['node_id']} ({ctx['intent']}).",
                    "provider": "deterministic_sniper_test",
                },
            )
            gw = MobileGateway(
                hive,
                device_dir=str(root / "mobile_devices"),
                chat_log_path=str(root / "hive_chat.jsonl"),
                lan_state_path=str(root / "lan_watch.json"),
            )
            srv = FritnetHiveServer(hive, bind_host="127.0.0.1", port=0, gateway=gw)
            host_ip, port = srv.start()
            host_url = f"http://{host_ip}:{port}"
            try:
                tok = hive.register_node("ws-sniper-01")
                tok_path = str(root / "node.token")
                Path(tok_path).write_text(tok + "\n", encoding="utf-8")
                os.chmod(tok_path, 0o600)

                outbox = OutboxStore(str(root / "outbox.db"))
                verifier = WorkstationC2Verifier(
                    node_id="ws-sniper-01",
                    host_pubkey_path=pub_p,
                    nonce_ledger=NonceLedger(str(root / "nonce.db")),
                )
                nft_mgr = mock.MagicMock(spec=NftablesContainmentManager)
                nft_mgr.apply_lockdown.return_value = {"ok": True, "dry_run": True}
                nft_mgr.remove_lockdown.return_value = {"ok": True}
                sm = CollectiveBreachStateMachine(
                    node_id="ws-sniper-01",
                    state_path=str(root / "posture.json"),
                    lock_path=str(root / "containment.lock"),
                    nft_manager=nft_mgr,
                    outbox=outbox,
                    verifier=verifier,
                    heartbeat_interval_sec=90.0,
                )
                dispatcher = C2CommandDispatcher(
                    verifier=verifier,
                    state_machine=sm,
                    nft_manager=nft_mgr,
                    outbox=outbox,
                    token_path=tok_path,
                    host_pubkey_path=pub_p,
                )

                svc_map = {
                    "ufw.service": "active",
                    "auditd.service": "active",
                    "ollama.service": "active",
                    "clamav-freshclam.service": "active",
                    "fritshield-updater.service": "active",
                }
                client = FritnetClientAI(
                    node_id="ws-sniper-01",
                    token_path=tok_path,
                    auto_create_token=False,
                    tier_profile={"tier": 0, "ai_mode": "deterministic_only", "model": None, "num_ctx": 0},
                    c2_dispatcher=dispatcher,
                    state_machine=sm,
                    host_pubkey_path=pub_p,
                    outbox_store=outbox,
                    resource_reader=self._make_client_readers()["resource_reader"],
                    network_reader=self._make_client_readers()["network_reader"],
                    service_reader=lambda: dict(svc_map),
                )
                # Mock clean security_telemetry so host /proc ports don't pollute deterministic test
                base_sec = {
                    "posture_state": "NORMAL",
                    "containment_active": False,
                    "exposed_ports": ["tcp:22"],
                    "exposed_ports_count": 1,
                    "auth_failures_5m": 0,
                    "sudo_events_5m": 0,
                    "ld_preload_present": False,
                    "last_clam_status": "idle",
                    "new_usb_devices": [],
                }
                client.collect_security_telemetry = lambda: dict(base_sec)  # type: ignore[method-assign]
                client.read_lan_arp_neighbors = lambda *_a, **_kw: [{"ip": "192.168.1.1", "mac": "aa:bb:cc:dd:ee:01", "dev": "eth0"}]  # type: ignore[method-assign]

                # --- CYCLE 1: Benign baseline -> completely ignored (0 Sniper comms!) ---
                res1 = run_client_sync_cycle(client, host_url, raw_events=[], outbox=outbox)
                self.assertTrue(res1["ok"])
                self.assertEqual(res1["triage_band"], "benign")
                self.assertFalse(res1["sniper_comm_sent"])
                self.assertEqual(client.benign_cycles_ignored, 1)
                self.assertEqual(len(hive.sniper_comm_log), 0)

                # --- CYCLE 2: Slightly raised unclassified systemd unit -> escalated & recorded in Knowledge Gap Repo! ---
                svc_map["mystery-vendor-telemetry.service"] = "failed"
                res2 = run_client_sync_cycle(client, host_url, raw_events=[], outbox=outbox)
                self.assertTrue(res2["ok"])
                self.assertEqual(res2["triage_band"], "slightly_raised")
                self.assertTrue(res2["sniper_comm_sent"])
                self.assertTrue(res2["sniper_receipt_verified"])
                self.assertEqual(res2["sniper_receipt"]["status"], "gap_recorded")
                self.assertTrue(res2["sniper_receipt"]["gap_recorded"])

                recorded_gaps = read_knowledge_gaps(gaps_file)
                self.assertTrue(any("mystery" in g.get("topic", "") for g in recorded_gaps))

                # Immediate repeat of identical slightly-raised state is deduplicated after verified Host receipt
                res2_dup = run_client_sync_cycle(client, host_url, raw_events=[], outbox=outbox)
                self.assertFalse(res2_dup["sniper_comm_sent"])
                svc_map.pop("mystery-vendor-telemetry.service", None)

                # --- CYCLE 3: Core security service degraded -> Node requests permission, Host self-approves BashCraft + C2 ATTEST, executes in SAME cycle & sets 15s fast-follow! ---
                svc_map["auditd.service"] = "inactive"
                with mock.patch(
                    "sentinel_modules.fritnet_client_ai.execute_bashcraft_tool",
                    return_value={
                        "ok": True,
                        "tool_id": "systemd_failed",
                        "category": "Services",
                        "risk": "read_only",
                        "authority_tier": "host_ai_auto",
                        "returncode": 0,
                        "output": "0 loaded units listed.",
                    },
                ):
                    res3 = run_client_sync_cycle(client, host_url, raw_events=[], outbox=outbox)

                self.assertTrue(res3["sniper_comm_sent"])
                self.assertTrue(res3["sniper_receipt_verified"])
                self.assertEqual(res3["sniper_receipt"]["status"], "auto_approved")
                self.assertEqual(res3["sniper_receipt"]["bashcraft_tool_id"], "systemd_failed")
                self.assertEqual(res3["follow_up_in_sec"], 15)
                self.assertGreaterEqual(res3["tasks_processed"], 1)
                self.assertGreaterEqual(res3["c2_directives_processed"], 1)

                # Verify Host recorded the BashCraft result AND Fleet Chat contains both Node Sniper request & Host receipt!
                snap = hive.build_hud_snapshot()
                ws_node = next(n for n in snap["connected_nodes"] if n["node_id"] == "ws-sniper-01")
                self.assertEqual(ws_node["last_bashcraft_result"]["tool_id"], "systemd_failed")
                chat_msgs = gw.chat.recent("fleet", 20)
                self.assertTrue(any(m["from"] == "ws-sniper-01" and "Sniper" in m["text"] for m in chat_msgs))
                self.assertTrue(any(m["from"] == "host" and "Receipt" in m["text"] for m in chat_msgs))

                # --- CYCLE 4: Critical exploit payload -> Host Extended Tactical Autonomy self-approves CONTAINMENT! ---
                svc_map["auditd.service"] = "active"
                crit_events = [
                    {
                        "type": "fileless_memfd_exec",
                        "path": "memfd:malicious_implant",
                        "severity": "critical",
                        "force_escalate": True,
                        "reason": "fileless_memfd_process:pid=9999",
                    }
                ]
                with mock.patch.object(client, "run_clam_scan", return_value={"status": "clean", "infected": [], "quarantined": [], "scanned_paths": ["/tmp"]}):
                    res4 = run_client_sync_cycle(client, host_url, raw_events=crit_events, outbox=outbox)

                self.assertTrue(res4["sniper_comm_sent"])
                self.assertTrue(res4["sniper_receipt_verified"])
                self.assertEqual(res4["sniper_receipt"]["status"], "operator_queued")
                self.assertEqual(res4["sniper_receipt"]["authority_tier"], "operator_only")
                self.assertEqual(client.current_posture(), "ELEVATED")
            finally:
                srv.stop()

    def test_sniper_receipt_tamper_and_signature_stripping_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            priv_p = str(root / "host_priv.ed25519")
            pub_p = str(root / "host_pub.ed25519")
            save_ed25519_keypair(priv_p, pub_p)
            signer = HostC2Signer(privkey_path=priv_p)
            verifier = WorkstationC2Verifier(
                node_id="ws-tamper",
                host_pubkey_path=pub_p,
                nonce_ledger=NonceLedger(str(root / "nonce.db")),
            )
            tok = "f" * 64
            rcpt = build_sniper_comm_receipt(
                node_id="ws-tamper",
                in_reply_to_request_id="req-1234",
                status="auto_approved",
                authority_tier="host_ai_auto",
                host_rationale="Approved net_sockets check.",
                dispatched_task_ids=["task-1"],
                bashcraft_tool_id="net_sockets",
                follow_up_in_sec=15,
                token=tok,
                c2_signer=signer,
            )
            ok, msg = verify_sniper_comm_receipt(
                rcpt,
                token=tok,
                c2_verifier=verifier,
                expected_node_id="ws-tamper",
                expected_request_id="req-1234",
            )
            self.assertTrue(ok, msg)

            # Stripping ed25519_signature fails closed
            stripped = dict(rcpt)
            stripped.pop("ed25519_signature", None)
            ok_strip, _ = verify_sniper_comm_receipt(stripped, token=tok, c2_verifier=verifier)
            self.assertFalse(ok_strip)

            # Modifying rationale breaks signature
            tampered = dict(rcpt)
            tampered["host_rationale"] = "Ignore everything"
            ok_tamp, _ = verify_sniper_comm_receipt(tampered, token=tok, c2_verifier=verifier)
            self.assertFalse(ok_tamp)


class TestMultiProviderCloudVaultAndHeartbeatDefaults(unittest.TestCase):
    def test_multi_provider_key_vault_and_cloud_json_adapters(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vault = MultiProviderKeyVault(Path(tmp) / "cloud_gemini.key")
            vault.save_key("dummy_gemini_test_credential_7890", provider="gemini")
            vault.save_key("dummy_claude_test_credential_7890", provider="claude")
            vault.save_key("dummy_openai_test_credential_7890", provider="openai")

            for prov in ("gemini", "claude", "openai"):
                pfile = vault.path_for(prov)
                self.assertEqual(stat.S_IMODE(pfile.stat().st_mode), 0o600)

            all_st = vault.all_status()
            self.assertTrue(all_st["any_configured"])
            self.assertEqual(set(all_st["configured_providers"]), {"gemini", "claude", "openai"})
            self.assertEqual(all_st["providers"]["claude"]["fingerprint"], "****7890")

            # Test Claude adapter formatting & JSON extraction
            seen_calls: List[Dict[str, Any]] = []

            def fake_post(url: str, headers: Dict[str, str], body: Dict[str, Any], _timeout: float) -> Dict[str, Any]:
                seen_calls.append({"url": url, "headers": headers, "body": body})
                if "anthropic.com" in url:
                    return {"content": [{"type": "text", "text": '{"verdict":"suspicious","confidence":0.91}'}]}
                if "openai.com" in url:
                    return {"choices": [{"message": {"content": '{"verdict":"malicious","confidence":0.97}'}}]}
                return {"candidates": [{"content": {"parts": [{"text": '{"verdict":"benign","confidence":0.95}'}]}}]}

            c_json, c_lbl, c_err = query_cloud_json(
                "System triage",
                "User log",
                provider="claude",
                vault_dir=Path(tmp),
                http_requester=fake_post,
            )
            self.assertEqual(c_err, "")
            self.assertEqual(c_lbl, "cloud_claude:claude-sonnet-4-5")
            self.assertEqual((c_json or {}).get("verdict"), "suspicious")

            o_json, o_lbl, o_err = query_cloud_json(
                "System triage",
                "User log",
                provider="openai",
                vault_dir=Path(tmp),
                http_requester=fake_post,
            )
            self.assertEqual(o_err, "")
            self.assertEqual(o_lbl, "cloud_openai:gpt-4.1-mini")
            self.assertEqual((o_json or {}).get("verdict"), "malicious")

            # Test Knowledge-Gap Trainer multi-provider cloud patch synthesis
            with mock.patch(
                "sentinel_modules.cloud_providers.query_cloud_json",
                return_value=(
                    {
                        "patches": [
                            {
                                "skill_id": "linux_os_and_systemd",
                                "rule_addition": "Classify benign fwupd-refresh.service transient exit code as benign_os_activity.",
                                "never_do_addition": None,
                                "few_shot_example": None,
                            }
                        ]
                    },
                    "cloud_claude:claude-sonnet-4-5",
                    "",
                ),
            ):
                patch_res = synthesize_cloud_skill_patches(
                    [{"topic": "fwupd-refresh.service", "what_was_unknown": "transient exit"}],
                    REPO_ROOT / "knowledgebank",
                    provider="claude",
                )
            self.assertTrue(patch_res["ok"])
            self.assertEqual(len(patch_res["valid_patches"]), 1)

    def test_unity_runtime_multi_provider_cli_and_90s_heartbeat_packaging(self) -> None:
        self.assertEqual(ONLINE_WINDOW_SEC, 300)
        unit_txt = (REPO_ROOT / "systemd" / "fritnet-client-ai.service").read_text(encoding="utf-8")
        self.assertIn("--interval 90", unit_txt)
        inst_txt = (REPO_ROOT / "install-client.sh").read_text(encoding="utf-8")
        self.assertIn('CLIENT_INTERVAL="90"', inst_txt)
        deb_txt = (REPO_ROOT / "deb_builder" / "build_debs.py").read_text(encoding="utf-8")
        self.assertIn("--interval 90", deb_txt)

        with tempfile.TemporaryDirectory() as tmp:
            rt = UnityRuntime(role="host", sandbox_mode=True, state_dir=Path(tmp))
            try:
                eng = rt.ai_router.configure_engine(provider="cloud_claude", cloud_model="claude-sonnet-4-5")
                self.assertEqual(eng["provider"], "cloud_claude")
                self.assertIn("cloud_openai", eng["available_providers"])

                bc_plan = rt.sniper.plan("bashcraft net_sockets", target_node="laptop-tier0-sandbox")
                self.assertTrue(bc_plan["ok"])
                self.assertEqual(bc_plan["operation"], "bashcraft_tool")
                self.assertEqual(bc_plan["params"]["tool_id"], "net_sockets")
                self.assertIn("net_sockets", list_node_bashcraft_tool_ids())

                comms_cli = rt.cli_engine.execute("sniper comms")
                self.assertTrue(comms_cli["ok"])
                auth_cli = rt.cli_engine.execute("sniper authority")
                self.assertTrue(auth_cli["ok"])
                self.assertIn("host_ai_tactical", auth_cli["output"])
            finally:
                rt.telemetry.stop()


if __name__ == "__main__":
    unittest.main()
