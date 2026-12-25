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

    def test_warroom_includes_bashcraft_popup_tunnel_and_ai_suggested_next_steps(self) -> None:
        from fritshield_unity.genui_engine import DEFAULT_GENUI_PRESETS, synthesize_genui_blueprint
        from fritshield_unity.node_advisor import build_node_suggestions, infer_node_ssh_user

        with tempfile.TemporaryDirectory() as empty_td:
            self.assertEqual(
                infer_node_ssh_user("aaron-HP-Laptop-14-fq0xxx", state_file_path=Path(empty_td) / "none.json"),
                "aaron",
            )
            self.assertNotEqual(
                infer_node_ssh_user("fritshield-node-test", state_file_path=Path(empty_td) / "none.json"),
                "fritshield",
            )

        rt = UnityRuntime(role="host", sandbox_mode=True)
        fleet_snap = {
            "nodes": [
                {
                    "node_id": "aaron-HP-Laptop-14-fq0xxx",
                    "peer_ip": "192.168.12.115",
                    "online": True,
                    "hardware_tier": 0,
                    "posture": "NORMAL",
                    "attestation_score": 100.0,
                    "security_telemetry": {"last_clam_status": "error", "exposed_ports_count": 2},
                    "service_health": {"ufw.service": "active", "auditd.service": "active"},
                }
            ]
        }

        # Advisor detects real ClamAV error and suggests BashCraft pop-up tunnel
        sug = build_node_suggestions(
            "aaron-HP-Laptop-14-fq0xxx",
            fleet_snapshot=fleet_snap,
            remote_sessions=[],
            role="host",
        )
        self.assertTrue(sug["ok"])
        self.assertEqual(sug["risk_level"], "medium")
        self.assertEqual(sug["suggested_ssh_user"], "aaron")
        self.assertTrue(any(a.get("skill_id") == "bashcraft_remote_terminal" for a in sug["suggested_actions"]))
        self.assertTrue(any("ClamAV" in st["title"] for st in sug["steps"]))

        # Synthesized Node War Room embeds immediate BashCraft Pop-Up Tunnel button,
        # AI-Suggested Next Steps stepper, interactive tunnel launch form, and active leases table
        bp = synthesize_genui_blueprint(
            "build a containment war room for aaron-HP-Laptop-14-fq0xxx",
            role="host",
            fleet_snapshot=fleet_snap,
            skills=rt.executor.list_skills(),
            remote_sessions=[],
        )
        bp_json = json.dumps(bp)
        self.assertIn("bashcraft_remote_terminal", bp_json)
        self.assertIn("suggest_node_next_steps", bp_json)
        self.assertIn("AI-Suggested Next Steps", bp_json)
        self.assertIn("remote_sessions", bp_json)
        self.assertIn("192.168.12.115", bp_json)

        # BashCraft Ops preset is registered and validates cleanly
        self.assertIn("bashcraft_ops", DEFAULT_GENUI_PRESETS)
        bc_bp = synthesize_genui_blueprint(
            "open bashcraft remote tunnel cockpit",
            role="host",
            fleet_snapshot=fleet_snap,
            skills=rt.executor.list_skills(),
        )
        self.assertIn("BashCraft", bc_bp["name"])

        # Node role War Room must NOT expose Host-only bashcraft_remote_terminal
        rt_node = UnityRuntime(role="node", sandbox_mode=True)
        node_bp = synthesize_genui_blueprint(
            "build a containment war room for aaron-HP-Laptop-14-fq0xxx",
            role="node",
            fleet_snapshot=fleet_snap,
            skills=rt_node.executor.list_skills(),
        )
        self.assertNotIn("bashcraft_remote_terminal", json.dumps(node_bp))

    def test_cli_tunnel_suggest_and_ai_router_contextual_next_steps(self) -> None:
        rt = UnityRuntime(role="host", sandbox_mode=True)

        # `bashcraft tunnel <node>` stages pop-up CMD tunnel approval
        res = rt.cli_engine.execute("bashcraft tunnel laptop-tier0-sandbox --ttl 10")
        self.assertTrue(res["ok"])
        self.assertEqual(res.get("intent"), "approval_required")
        self.assertEqual(res["approval"]["skill_id"], "bashcraft_remote_terminal")
        self.assertIn("--popup-tunnel-window", res["approval"]["command_preview"])

        # Approving in sandbox reports popup_tunnel_window mode
        decided = rt.executor.decide_approval(res["approval"]["approval_id"], approve=True)
        self.assertTrue(decided["ok"])
        payload = json.loads(decided["output"])
        self.assertEqual(payload["mode"], "popup_tunnel_window")

        # `bashcraft suggest <node>` returns clickable next-step actions
        sug_cli = rt.cli_engine.execute("bashcraft suggest laptop-tier0-sandbox")
        self.assertTrue(sug_cli["ok"])
        self.assertTrue(sug_cli.get("suggested_actions"))
        self.assertTrue(any(a.get("skill_id") == "bashcraft_remote_terminal" for a in sug_cli["suggested_actions"]))

        # AI router recognizes natural language tunnel and next-steps intents
        res_tunnel = rt.ai_router.handle_request("tunnel into laptop-tier0-sandbox")
        self.assertTrue(res_tunnel["ok"])
        self.assertEqual(res_tunnel["intent"], "approval_required")
        self.assertEqual(res_tunnel["approval"]["skill_id"], "bashcraft_remote_terminal")

        res_steps = rt.ai_router.handle_request("suggest next steps for laptop-tier0-sandbox")
        self.assertTrue(res_steps["ok"])
        self.assertEqual(res_steps["intent"], "skill_executed")
        self.assertTrue(res_steps.get("suggested_actions"))

        # CLI tab completion includes bashcraft subcommands and paired nodes
        comp_sub = rt.cli_engine.complete("bashcraft ")
        vals = {s["value"] for s in comp_sub["suggestions"]}
        self.assertTrue({"tunnel", "remote", "suggest", "sessions", "revoke"}.issubset(vals))

        comp_node = rt.cli_engine.complete("bashcraft tunnel ")
        node_vals = {s["value"] for s in comp_node["suggestions"]}
        self.assertIn("laptop-tier0-sandbox", node_vals)

    def test_unity_one_way_host_to_node_file_transfer_and_reverse_blocking(self) -> None:
        from fritshield_unity.genui_engine import DEFAULT_GENUI_PRESETS, synthesize_genui_blueprint

        rt = UnityRuntime(role="host", sandbox_mode=True)
        skill_ids = {s["id"] for s in rt.executor.list_skills()}
        self.assertIn("bashcraft_send_file", skill_ids)

        with tempfile.TemporaryDirectory() as td:
            sample = Path(td) / "agent_update.deb"
            sample.write_bytes(b"test-deb-payload")

            # 1. Unity CLI `bashcraft send` stages approval card (Host -> Node only, supports --resume)
            res = rt.cli_engine.execute(f"bashcraft send laptop-tier0-sandbox {sample} /tmp/agent_update.deb --resume")
            self.assertTrue(res["ok"])
            self.assertEqual(res.get("intent"), "approval_required")
            apr = res["approval"]
            self.assertEqual(apr["skill_id"], "bashcraft_send_file")
            self.assertEqual(apr["params"]["local_path"], str(sample.resolve()))
            self.assertEqual(apr["params"]["remote_dest"], "/tmp/agent_update.deb")
            self.assertTrue(apr["params"]["resume"])
            self.assertIn("--resume", apr["command_preview"])

            decided = rt.executor.decide_approval(apr["approval_id"], approve=True)
            self.assertTrue(decided["ok"])
            payload = json.loads(decided["output"])
            self.assertEqual(payload["direction"], "host_to_node")
            self.assertTrue(payload["reuses_existing_ssh_tunnel"])
            self.assertTrue(payload["resumable"])
            self.assertIsNone(payload["timeout_sec"])

            # 2. Unity CLI blocks Node -> Host reverse commands
            for rev in ("bashcraft get laptop-tier0-sandbox /etc/passwd", "bashcraft pull laptop-tier0-sandbox /tmp/x", "bashcraft download laptop-tier0-sandbox /tmp/x"):
                blk = rt.cli_engine.execute(rev)
                self.assertFalse(blk["ok"])
                self.assertIn("BLOCKED", blk["reply"])

            # 3. AI router blocks Node -> Host download requests and stages Host -> Node sends
            ai_rev = rt.ai_router.handle_request("download /etc/passwd from laptop-tier0-sandbox")
            self.assertEqual(ai_rev["intent"], "chat")
            low_rev = ai_rev["reply"].lower()
            self.assertTrue(
                any(
                    phrase in low_rev
                    for phrase in ("host -> node", "host-to-node", "from the host to", "forbidden", "one-way")
                ),
                ai_rev["reply"],
            )

            ai_send = rt.ai_router.handle_request(f"send {sample} to laptop-tier0-sandbox at /tmp/")
            self.assertTrue(ai_send["ok"])
            self.assertEqual(ai_send["intent"], "approval_required")
            self.assertEqual(ai_send["approval"]["skill_id"], "bashcraft_send_file")

            # 4. Tab completion includes `send` and target nodes after `bashcraft send `
            comp_sub = rt.cli_engine.complete("bashcraft ")
            self.assertIn("send", {s["value"] for s in comp_sub["suggestions"]})
            comp_send_node = rt.cli_engine.complete("bashcraft send ")
            self.assertIn("laptop-tier0-sandbox", {s["value"] for s in comp_send_node["suggestions"]})

            # 5. Workstation/node role must NOT expose bashcraft_send_file in catalog or War Room
            rt_node = UnityRuntime(role="node", sandbox_mode=True)
            self.assertNotIn("bashcraft_send_file", {s["id"] for s in rt_node.executor.list_skills()})
            with self.assertRaises(SkillSecurityError):
                rt_node.executor.request_skill(
                    "bashcraft_send_file",
                    {"node_id": "laptop-tier0-sandbox", "local_path": str(sample), "remote_dest": "/tmp/"},
                )
            self.assertIn("bashcraft_send_file", json.dumps(DEFAULT_GENUI_PRESETS["bashcraft_ops"]))
            node_bp = synthesize_genui_blueprint(
                "build a containment war room for laptop-tier0-sandbox",
                role="node",
                fleet_snapshot=rt_node.hive_bus.get_fleet_snapshot(),
                skills=rt_node.executor.list_skills(),
            )
            self.assertNotIn("bashcraft_send_file", json.dumps(node_bp))

    def test_infer_node_ssh_user_prefers_telemetry_and_ignores_failed_history(self) -> None:
        from fritshield_unity.node_advisor import infer_node_ssh_user

        with tempfile.TemporaryDirectory() as td:
            sf = Path(td) / "sessions.json"
            sf.write_text(
                json.dumps(
                    {
                        "rem-ok": {
                            "node_id": "aaron-HP-Laptop-14-fq0xxx",
                            "ssh_user": "aaron",
                            "status": "closed",
                            "created_at": 100.0,
                            "commands_run": [{"command": "uname -a", "returncode": 0}],
                        },
                        "rem-bad": {
                            "node_id": "aaron-HP-Laptop-14-fq0xxx",
                            "ssh_user": "someone",
                            "status": "closed",
                            "created_at": 200.0,
                            "commands_run": [{"command": "ai", "returncode": 255}],
                        },
                        "rem-empty-closed": {
                            "node_id": "fritshield-node-test",
                            "ssh_user": "someone",
                            "status": "closed",
                            "created_at": 300.0,
                            "commands_run": [],
                        },
                    }
                ),
                encoding="utf-8",
            )
            # Ignores rc=255 'someone' session and retains verified 'aaron'
            self.assertEqual(
                infer_node_ssh_user(
                    "aaron-HP-Laptop-14-fq0xxx",
                    state_file_path=sf,
                    hive_snapshot_path=Path(td) / "none.json",
                ),
                "aaron",
            )
            # Telemetry-reported ssh_user ('ubuntu') wins for generic hostname node
            self.assertEqual(
                infer_node_ssh_user(
                    "fritshield-node-test",
                    state_file_path=sf,
                    hive_snapshot_path=Path(td) / "none.json",
                    node_info={"security_telemetry": {"ssh_user": "ubuntu"}},
                ),
                "ubuntu",
            )

    def test_genui_target_node_operational_routing_and_service_wide_restart_guard(self) -> None:
        import http.client
        import threading
        from fritshield_unity.hud_server import create_unity_server
        from fritshield_unity.skillset import ALLOWED_RESTART_SERVICES_HOST, ALLOWED_RESTART_SERVICES_NODE

        with tempfile.TemporaryDirectory() as td:
            rt_host = UnityRuntime(role="host", state_dir=Path(td) / "host_state", sandbox_mode=True)
            rt_node = UnityRuntime(role="node", state_dir=Path(td) / "node_state", sandbox_mode=True)

            # 1. Pure UI synthesis prompt still generates a GenUI v2 blueprint
            ui_res = rt_host.ai_router.compose_genui(
                "build a service manager with restart form",
                target_node="local",
            )
            self.assertTrue(ui_res["ok"])
            self.assertEqual(ui_res["intent"], "genui")
            self.assertIn("blueprint", ui_res)

            # 2. Local service-wide restarts never produce 'all.service' and expand to role allowlists
            for phrase in ("restart all services", "restart all fritshield services", "unmask all services"):
                h_res = rt_host.ai_router.compose_genui(phrase, target_node="local")
                self.assertTrue(h_res["ok"], phrase)
                self.assertEqual(h_res["intent"], "approval_required", phrase)
                self.assertEqual(h_res["approval"]["skill_id"], "restart_sentinel_service")
                self.assertNotIn("all.service", h_res["approval"]["command_preview"])
                self.assertEqual(tuple(h_res["approval"]["params"]["services"]), ALLOWED_RESTART_SERVICES_HOST)

                n_res = rt_node.ai_router.compose_genui(phrase, target_node="local")
                self.assertTrue(n_res["ok"], phrase)
                self.assertEqual(n_res["intent"], "approval_required", phrase)
                self.assertNotIn("all.service", n_res["approval"]["command_preview"])
                self.assertEqual(tuple(n_res["approval"]["params"]["services"]), ALLOWED_RESTART_SERVICES_NODE)

            # CLI `service restart all` also never yields all.service
            cli_all = rt_node.cli_engine.execute("service restart all")
            self.assertEqual(cli_all["intent"], "approval_required")
            self.assertNotIn("all.service", cli_all["approval"]["command_preview"])
            self.assertEqual(tuple(cli_all["approval"]["params"]["services"]), ALLOWED_RESTART_SERVICES_NODE)

            # "status of all services" routes to read-only service_status
            st_all = rt_host.ai_router.handle_request("status of all services")
            self.assertTrue(st_all["ok"])
            self.assertEqual(st_all["intent"], "skill_executed")
            self.assertEqual(st_all["execution"]["skill_id"], "service_status")

            # 3. Operational prompt with target_node does NOT synthesize UI; routes through governed remote path
            rem_restart = rt_host.ai_router.compose_genui(
                "restart all services",
                target_node="laptop-tier0-sandbox",
            )
            self.assertNotEqual(rem_restart["intent"], "genui")
            self.assertEqual(rem_restart["intent"], "approval_required")
            self.assertEqual(rem_restart["target_node"], "laptop-tier0-sandbox")
            self.assertNotIn("all.service", rem_restart["approval"]["command_preview"])
            for unit in ALLOWED_RESTART_SERVICES_NODE:
                self.assertIn(unit, rem_restart["approval"]["command_preview"])

            # Non-allowlisted remote service restart is blocked
            rem_bad_svc = rt_host.cli_engine.execute_remote("laptop-tier0-sandbox", "restart apache2.service")
            self.assertFalse(rem_bad_svc["ok"])
            self.assertEqual(rem_bad_svc["intent"], "blocked")

            # Remote service/status query routes through node local AI Fleet Chat handoff (not UI synthesis)
            rem_status = rt_host.ai_router.compose_genui(
                "check services",
                target_node="workstation-tier2-sandbox",
            )
            self.assertTrue(rem_status["ok"])
            self.assertEqual(rem_status["intent"], "remote_chat")
            self.assertEqual(rem_status["target_node"], "workstation-tier2-sandbox")

            # Inline target prompt ("send <node> a command to ...") also routes through governed remote path
            inline_res = rt_host.ai_router.compose_genui(
                "send laptop-tier0-sandbox a command to restart ollama",
                target_node="local",
            )
            self.assertEqual(inline_res["intent"], "approval_required")
            self.assertEqual(inline_res["target_node"], "laptop-tier0-sandbox")
            self.assertIn("ollama.service", inline_res["approval"]["command_preview"])

            # 4. HTTP /api/v1/genui/compose accepts & forwards target_node and static UI has #genui-target-node
            static_dir = Path(__file__).resolve().parent.parent / "fritshield_unity" / "static"
            html_txt = (static_dir / "index.html").read_text(encoding="utf-8")
            js_txt = (static_dir / "app.js").read_text(encoding="utf-8")
            self.assertIn('id="genui-target-node"', html_txt)
            self.assertIn('"genui-target-node"', js_txt)

            srv, _ = create_unity_server(host="127.0.0.1", port=0, runtime=rt_host)
            port = srv.server_address[1]
            th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            th.start()
            try:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                body = json.dumps({
                    "prompt": "restart all services",
                    "mode": "generate",
                    "target_node": "laptop-tier0-sandbox",
                }).encode("utf-8")
                conn.request(
                    "POST",
                    "/api/v1/genui/compose",
                    body=body,
                    headers={
                        "Host": f"127.0.0.1:{port}",
                        "Content-Type": "application/json",
                        "X-Unity-Token": rt_host.token,
                    },
                )
                resp = conn.getresponse()
                rdata = json.loads(resp.read().decode("utf-8"))
                conn.close()
                self.assertEqual(resp.status, 200, rdata)
                self.assertEqual(rdata["intent"], "approval_required")
                self.assertEqual(rdata["target_node"], "laptop-tier0-sandbox")
                self.assertNotIn("all.service", rdata["approval"]["command_preview"])
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
