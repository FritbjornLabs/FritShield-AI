"""Tests for the consolidated FritShield Unity HUD, full-stack .deb builder, and monorepo updater."""

from __future__ import annotations

import http.client
import json
import os
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

from deb_builder.build_debs import build_all
from fritshield_unity.hud_server import (
    UnityRuntime,
    create_legacy_redirect_server,
    create_unity_server,
)
from updater.suite_updater import ensure_unity_coinstall_upgrade


class TestUnityMonorepo(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_fullstack_self_contained_host_and_node_deb_packages(self) -> None:
        dist = self.root / "dist"
        host_deb, node_deb = build_all(dist, version="0.4.0")
        self.assertTrue(host_deb.is_file())
        self.assertTrue(node_deb.is_file())

        host_info = subprocess.run(["dpkg-deb", "--info", str(host_deb)], check=True, capture_output=True, text=True).stdout
        node_info = subprocess.run(["dpkg-deb", "--info", str(node_deb)], check=True, capture_output=True, text=True).stdout
        self.assertIn("Package: fritshield-unity-host", host_info)
        self.assertIn("clamav-daemon", host_info)
        self.assertIn("usbguard", host_info)
        self.assertIn("Package: fritshield-unity-node", node_info)
        self.assertIn("auditd", node_info)
        self.assertNotIn("clamav-daemon", node_info)
        self.assertNotIn("usbguard", node_info)

        host_contents = subprocess.run(["dpkg-deb", "--contents", str(host_deb)], check=True, capture_output=True, text=True).stdout
        node_contents = subprocess.run(["dpkg-deb", "--contents", str(node_deb)], check=True, capture_output=True, text=True).stdout

        # Host .deb bundles full backend + Unity HUD
        for expected in (
            "/usr/local/bin/sentinel-healer",
            "/opt/sentinel-healer/fritnet_hive.py",
            "/opt/sentinel-healer/sentinel_modules/",
            "/opt/sentinel-healer/knowledgebank/",
            "/opt/sentinel-healer/updater/suite_updater.py",
            "/usr/lib/systemd/system/sentinel-healer.service",
            "/usr/lib/systemd/system/fritnet-host-hive.service",
            "/usr/lib/systemd/system/fritshield-updater.service",
            "/usr/lib/fritshield-unity/fritshield_unity/hud_server.py",
            "/usr/lib/fritshield-unity/fritshield_unity/cli_engine.py",
            "/usr/lib/fritshield-unity/fritshield_unity/genui_engine.py",
            "/usr/lib/fritshield-unity/fritshield_unity/telemetry.py",
            "/usr/bin/fritshield-unity-hud",
            "fritshield-unity-host.desktop",
        ):
            self.assertIn(expected, host_contents)

        # Node .deb bundles lightweight workstation agent + Unity Node HUD, ZERO Host-only daemons
        for expected in (
            "/opt/sentinel-healer/fritnet_hive.py",
            "/opt/sentinel-healer/client/",
            "/opt/sentinel-healer/updater/suite_updater.py",
            "/usr/local/libexec/fritshield-nft-lockdown",
            "/usr/local/libexec/fritshield-key-promote",
            "/etc/sudoers.d/fritshield-c2",
            "/usr/lib/systemd/system/fritnet-client-ai.service",
            "/usr/lib/systemd/system/fritshield-updater.service",
            "/usr/lib/fritshield-unity/fritshield_unity/hud_server.py",
            "fritshield-unity-node.desktop",
        ):
            self.assertIn(expected, node_contents)

        for host_only in (
            "/usr/local/bin/sentinel-healer",
            "sentinel-healer.service",
            "fritnet-host-hive.service",
            "/opt/sentinel-healer/knowledgebank/",
        ):
            self.assertNotIn(host_only, node_contents)

        # Pull-only & no-secrets gate across BOTH .debs
        for contents in (host_contents, node_contents):
            for forbidden in ("release.sh", "sync-status.sh", "mirror_sftp.py", ".env", "id_ed25519", ".key"):
                self.assertNotIn(forbidden, contents)

    def test_monorepo_unity_cli_genui_telemetry_and_installer(self) -> None:
        rt = UnityRuntime(role="host", state_dir=self.root / "unity_state", sandbox_mode=True)
        snap = rt.telemetry.sample_once(include_slow=True)
        self.assertIn("failed_units", snap)
        self.assertIsInstance(snap["failed_units"], list)
        ollama_ts_before = rt.telemetry._ollama_cache_ts
        rt.telemetry.sample_once(include_slow=False)
        self.assertEqual(rt.telemetry._ollama_cache_ts, ollama_ts_before)

        vit = rt.cli_engine.execute("vitals")
        self.assertTrue(vit["ok"])
        self.assertIn("LIVE TELEMETRY", vit["output"])

        mon = rt.cli_engine.execute("ui build live system monitor with CPU sparklines")
        self.assertTrue(mon["ok"])
        self.assertEqual(mon["intent"], "genui")

        # HTTP check
        srv, _ = create_unity_server(host="127.0.0.1", port=0, runtime=rt)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/api/v1/telemetry", headers={"Host": f"127.0.0.1:{port}"})
            resp = conn.getresponse()
            data = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(resp.status, 200)
            self.assertTrue(data["ok"])
            conn.close()
        finally:
            srv.shutdown()
            srv.server_close()

        # Monorepo-first updater does NOT clone an external repo when sentinel-stack has fritshield_unity/
        repo_root = Path(__file__).resolve().parent.parent
        fake_home = self.root / "mono_home"
        fake_home.mkdir()
        updated_repos, err = ensure_unity_coinstall_upgrade(
            [{"name": "sentinel-stack", "local_path": str(repo_root), "remote_name": "origin", "branch": "main", "service_units": ["sentinel-healer.service"]}],
            manifest_path="",
            home_dir=str(fake_home),
            unity_remote_urls=("file:///nonexistent_must_not_be_cloned",),
        )
        self.assertIsNone(err)
        self.assertEqual(len(updated_repos), 1)
        self.assertIn("fritshield-unity-hud.service", updated_repos[0]["service_units"])
        self.assertTrue(updated_repos[0].get("_force_reconcile_unity"))

        # Isolated-HOME test of scripts/install-unity-hud.sh (including Desktop shortcut + legacy replacement)
        fake_desktop = fake_home / "Desktop"
        fake_desktop.mkdir()
        legacy_shortcut = fake_desktop / "sentinel-console.desktop"
        legacy_shortcut.write_text("[Desktop Entry]\nName=Old HUD\n", encoding="utf-8")

        env = dict(os.environ)
        env["HOME"] = str(fake_home)
        env["UNITY_DESKTOP_DIR"] = str(fake_desktop)
        env["XDG_RUNTIME_DIR"] = str(self.root / "no_runtime_dir")
        proc = subprocess.run(
            ["bash", str(repo_root / "scripts" / "install-unity-hud.sh"), "--role", "node"],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue((fake_home / ".local/bin/fritshield-unity-hud").is_file())
        self.assertTrue((fake_home / ".local/bin/fritshield-unity-ui").is_file())
        self.assertTrue((fake_desktop / "fritshield-unity.desktop").is_file())
        self.assertFalse(legacy_shortcut.exists())
        self.assertTrue((fake_home / ".local/share/icons/hicolor/512x512/apps/fritshield-unity.png").is_file())
        unit_text = (fake_home / ".config/systemd/user/fritshield-unity-hud.service").read_text(encoding="utf-8")
        self.assertIn("--role node", unit_text)
        self.assertIn("--host 127.0.0.1 --port 8797 --live", unit_text)

    def test_unity_skillset_c2_actions_advice_yes_and_script_paths(self) -> None:
        from sentinel_modules.c2_protocol import ACTION_PARAM_MODELS, ALLOWED_C2_ACTIONS
        from sentinel_modules.fritnet_client_ai import FritnetClientAI

        rt = UnityRuntime(role="host", state_dir=self.root / "unity_skills", sandbox_mode=True)
        ex = rt.executor

        # 1. All 4 C2 skills emit schema-valid uppercase actions + params
        c2_cases = [
            ("c2_set_posture", {"node_id": "*", "posture": "NORMAL"}, "ENFORCE_POSTURE"),
            ("c2_attest_node", {"node_id": "*"}, "ATTEST_INTEGRITY"),
            ("c2_rotate_keys", {"node_id": "laptop-1"}, "ROTATE_NODE_KEYS"),
            ("c2_purge_context", {"node_id": "*"}, "PURGE_LOCAL_CONTEXT"),
        ]
        for skill_id, params, expected_action in c2_cases:
            spec = ex.get_skill(skill_id)
            argv, _, _ = ex.build_argv(spec, params)
            self.assertIn("--action", argv)
            action = argv[argv.index("--action") + 1]
            self.assertEqual(action, expected_action)
            self.assertIn(action, ALLOWED_C2_ACTIONS)
            self.assertIn("--params", argv)
            raw_params = json.loads(argv[argv.index("--params") + 1])
            validated = ACTION_PARAM_MODELS[action].model_validate(raw_params)
            self.assertIsNotNone(validated)

        # 2. escalate_advice & apply_advice default to 1-based index and include --yes
        for skill_id, subcmd in (("escalate_advice", "escalate"), ("apply_advice", "apply-advice")):
            spec = ex.get_skill(skill_id)
            argv, clean, _ = ex.build_argv(spec, {})
            self.assertEqual(clean["index"], 1)
            self.assertEqual(argv, ["pkexec", "/usr/local/bin/sentinel-healer", subcmd, "1", "--yes"])

        # 3. Operator script skills resolve cleanly and never leak maintainer push scripts
        for skill_id in ("post_install_doctor_fix", "run_gemma_drills", "escalate_gaps_cloud", "rebuild_gemma_models"):
            spec = ex.get_skill(skill_id)
            argv, _, _ = ex.build_argv(spec, {})
            script_arg = next((a for a in argv if a.endswith((".sh", ".py"))), "")
            self.assertTrue(script_arg, f"No script path in argv for {skill_id}: {argv}")
            self.assertTrue(Path(script_arg).is_file(), f"Resolved script missing for {skill_id}: {script_arg}")

        ws_argv, _, _ = ex.build_argv(ex.get_skill("webshield_baseline"), {})
        self.assertEqual(ws_argv[-1], "--baseline")
        self.assertTrue(ws_argv[1].endswith("sentinel_agent.py"))

        # 4. ClamAV nonfatal /dev/shm IPC lines sanitize cleanly when status is clean
        clam_res = FritnetClientAI.run_clam_scan(
            ["/tmp"],
            runner=lambda _cmd: (2, "/dev/shm/qb-1/qb-request-usbguard-header: Not a regular file ERROR\n", ""),
        )
        self.assertEqual(clam_res["status"], "clean")
        self.assertNotIn("ERROR", clam_res["detail"])
        self.assertIn("skipped 1", clam_res["detail"])

    def test_telemetry_idle_backoff_pending_advice_and_post_install_unity_check(self) -> None:
        from fritshield_unity.telemetry import UnityTelemetryCollector

        # 1. Telemetry collector starts idle and switches to active on client poll
        col = UnityTelemetryCollector(
            role="host",
            sandbox_mode=True,
            sample_interval_sec=2.5,
            idle_after_sec=15.0,
            idle_interval_sec=60.0,
        )
        self.assertTrue(col.is_idle())
        self.assertEqual(col.get_snapshot(mark_active=False)["sampling_mode"], "idle")

        # Client poll marks collector active and triggers wake event
        _ = col.get_snapshot(mark_active=True)
        self.assertFalse(col.is_idle())
        self.assertTrue(col._wake.is_set())
        snap_active = col.sample_once(include_slow=False)
        self.assertEqual(snap_active["sampling_mode"], "active")

        # After idle_after_sec without polls, collector returns to idle backoff
        col._last_client_poll_ts -= 20.0
        self.assertTrue(col.is_idle())
        self.assertEqual(col.sample_once(include_slow=False)["sampling_mode"], "idle")

        # 2. app.js gates escalate/apply buttons on pending advice and avoids hardcoded {"index":1}
        repo_root = Path(__file__).resolve().parent.parent
        app_js = (repo_root / "fritshield_unity" / "static" / "app.js").read_text(encoding="utf-8")
        self.assertIn("function getFirstPendingAdviceIndex", app_js)
        self.assertNotIn('data-params=\'{"index":1}\'', app_js)
        self.assertIn("All listed advice items are already resolved", app_js)

        # 3. post-install-check.sh syntax is valid and recognizes fritshield-unity-hud.service + PKEXEC_UID
        pic_path = repo_root / "scripts" / "post-install-check.sh"
        pic_text = pic_path.read_text(encoding="utf-8")
        self.assertIn("fritshield-unity-hud.service", pic_text)
        self.assertIn("PKEXEC_UID", pic_text)
        self.assertIn("reinstall_unity_hud", pic_text)
        chk = subprocess.run(["bash", "-n", str(pic_path)], capture_output=True, text=True, timeout=10)
        self.assertEqual(chk.returncode, 0, chk.stderr)

        # 4. Pairing key issuance includes dynamic Host IP, port, and endpoint URL
        from fritshield_unity.hive_bus import HubAndSpokeHiveBus
        bus = HubAndSpokeHiveBus(sandbox_mode=True)
        pair_rec = bus.issue_sandbox_pair_code(ttl_sec=600)
        self.assertIn("host_ip", pair_rec)
        self.assertEqual(pair_rec["host_port"], 8790)
        self.assertTrue(pair_rec["hive_url"].startswith("http://"))
        self.assertIn(":8790", pair_rec["hive_url"])

        hive_cli = (repo_root / "fritnet_hive.py").read_text(encoding="utf-8")
        self.assertIn("Host Hive Endpoint: http://{lan_ip}:{hive_port}", hive_cli)
        self.assertIn("revoke-node", hive_cli)

        # 5. revoke_hive_node skill, CLI command, and AI intent
        rt_rev = UnityRuntime(role="host", state_dir=self.root / "unity_rev", sandbox_mode=True)
        rev_spec = rt_rev.executor.get_skill("revoke_hive_node")
        rev_argv, rev_clean, _ = rt_rev.executor.build_argv(rev_spec, {"node_id": "laptop-02"})
        self.assertEqual(rev_clean["node_id"], "laptop-02")
        self.assertEqual(rev_argv[-3:], ["revoke-node", "--node", "laptop-02"])
        rev_cli = rt_rev.cli_engine.execute("fleet revoke laptop-02")
        self.assertTrue(rev_cli["ok"])
        self.assertEqual(rev_cli["intent"], "approval_required")

    def test_drag_and_drop_transfer_box_and_legacy_hud_redirect(self) -> None:
        from urllib.parse import quote
        from fritshield_unity.genui_engine import (
            DEFAULT_GENUI_PRESETS,
            refine_blueprint_conversationally,
            synthesize_genui_blueprint,
        )

        rt_host = UnityRuntime(role="host", state_dir=self.root / "unity_drop_host", sandbox_mode=True)
        rt_node = UnityRuntime(role="node", state_dir=self.root / "unity_drop_node", sandbox_mode=True)

        # 1. GenUI file_drop primitive renders on Host and is stripped on Node
        host_allowed = {s["id"] for s in rt_host.executor.list_skills()}
        node_allowed = {s["id"] for s in rt_node.executor.list_skills()}
        refined_host = refine_blueprint_conversationally(
            DEFAULT_GENUI_PRESETS["command_center"],
            "add a drag and drop file transfer box",
            role="host",
            allowed_skill_ids=host_allowed,
        )
        self.assertIsNotNone(refined_host)
        self.assertIn('"kind": "file_drop"', json.dumps(refined_host))

        gen_drop = synthesize_genui_blueprint(
            "open drag and drop file transfer",
            role="host",
            fleet_snapshot=rt_host.hive_bus.get_fleet_snapshot(),
            skills=rt_host.executor.list_skills(),
        )
        self.assertIn('"kind": "file_drop"', json.dumps(gen_drop))

        refined_node = refine_blueprint_conversationally(
            DEFAULT_GENUI_PRESETS["minimal_tier0"],
            "add a drag and drop file transfer box",
            role="node",
            allowed_skill_ids=node_allowed,
        )
        self.assertIsNone(refined_node)

        # 2. HTTP drag-and-drop resolve-drop (zero-copy file://) & streaming stage endpoints + Pull-Only gates
        sample_file = self.root / "report notes.txt"
        sample_file.write_text("hello workstation\n", encoding="utf-8")
        forbidden_file = self.root / "release.sh"
        forbidden_file.write_text("#!/bin/sh\n", encoding="utf-8")

        srv, _ = create_unity_server(host="127.0.0.1", port=0, runtime=rt_host)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()

        node_srv, _ = create_unity_server(host="127.0.0.1", port=0, runtime=rt_node)
        node_port = node_srv.server_address[1]
        nt = threading.Thread(target=node_srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        nt.start()

        unity_target = f"http://127.0.0.1:{port}/"
        redir_srv = create_legacy_redirect_server(host="127.0.0.1", port=0, target_url=unity_target)
        redir_port = redir_srv.server_address[1]
        rt_thread = threading.Thread(target=redir_srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        rt_thread.start()

        try:
            # 2a. Zero-copy file:// URI resolution
            file_uri = f"file://{quote(str(sample_file))}"
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request(
                "POST",
                "/api/v1/transfer/resolve-drop",
                body=json.dumps({"uris": [file_uri]}),
                headers={
                    "Host": f"127.0.0.1:{port}",
                    "Content-Type": "application/json",
                    "X-Unity-Token": rt_host.token,
                },
            )
            resp = conn.getresponse()
            res_data = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(resp.status, 200)
            self.assertTrue(res_data["ok"])
            self.assertEqual(res_data["mode"], "direct_local_path")
            self.assertEqual(res_data["local_path"], str(sample_file.resolve()))
            conn.close()

            # 2b. Pull-Only security boundary blocks protected release/key files on drop
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request(
                "POST",
                "/api/v1/transfer/resolve-drop",
                body=json.dumps({"paths": [str(forbidden_file)]}),
                headers={
                    "Host": f"127.0.0.1:{port}",
                    "Content-Type": "application/json",
                    "X-Unity-Token": rt_host.token,
                },
            )
            resp = conn.getresponse()
            blk_data = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(resp.status, 400)
            self.assertFalse(blk_data["ok"])
            conn.close()

            # 2c. Browser binary stream staging (single file & blocked traversal/release.sh)
            payload_bytes = b"streamed-archive-bytes-12345"
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request(
                "POST",
                "/api/v1/transfer/stage",
                body=payload_bytes,
                headers={
                    "Host": f"127.0.0.1:{port}",
                    "Content-Type": "application/octet-stream",
                    "Content-Length": str(len(payload_bytes)),
                    "X-Unity-Token": rt_host.token,
                    "X-Drop-Batch": "a1b2c3d4e5f60718",
                    "X-Drop-Filename": quote("driver pack.tar.gz"),
                },
            )
            resp = conn.getresponse()
            st_data = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(resp.status, 200, st_data)
            self.assertTrue(st_data["ok"])
            staged_path = Path(st_data["local_path"])
            self.assertEqual(staged_path.name, "driver pack.tar.gz")
            self.assertEqual(staged_path.read_bytes(), payload_bytes)
            conn.close()

            # Staged file feeds cleanly into bashcraft_send_file 1-click Approval Card
            apr_res = rt_host.executor.request_skill(
                "bashcraft_send_file",
                {"node_id": "laptop-tier0-sandbox", "local_path": str(staged_path)},
            )
            self.assertEqual(apr_res["status"], "approval_required")

            # Node package strictly rejects drag-and-drop transfer staging
            conn = http.client.HTTPConnection("127.0.0.1", node_port, timeout=5)
            conn.request(
                "POST",
                "/api/v1/transfer/stage",
                body=b"nope",
                headers={
                    "Host": f"127.0.0.1:{node_port}",
                    "Content-Type": "application/octet-stream",
                    "Content-Length": "4",
                    "X-Unity-Token": rt_node.token,
                    "X-Drop-Filename": "test.txt",
                },
            )
            resp = conn.getresponse()
            _ = resp.read()
            self.assertEqual(resp.status, 400)
            conn.close()

            # 3. Fallback legacy redirect server (:8787 -> Unity HUD :8797)
            rconn = http.client.HTTPConnection("127.0.0.1", redir_port, timeout=5)
            rconn.request("GET", "/", headers={"Host": f"127.0.0.1:{redir_port}"})
            rresp = rconn.getresponse()
            rbody = rresp.read().decode("utf-8")
            self.assertEqual(rresp.status, 302)
            self.assertEqual(rresp.getheader("Location"), unity_target)
            self.assertIn(unity_target, rbody)
            rconn.close()

            # Invalid Host header is rejected on redirect listener
            bad_conn = http.client.HTTPConnection("127.0.0.1", redir_port, timeout=5)
            bad_conn.request("GET", "/", headers={"Host": "evil.example.com"})
            bad_resp = bad_conn.getresponse()
            _ = bad_resp.read()
            self.assertEqual(bad_resp.status, 403)
            bad_conn.close()
        finally:
            redir_srv.shutdown()
            redir_srv.server_close()
            node_srv.shutdown()
            node_srv.server_close()
            srv.shutdown()
            srv.server_close()

        # 4. install-unity-hud.sh redirects legacy ~/.local/share/applications/sentinel-console.desktop
        repo_root = Path(__file__).resolve().parent.parent
        fake_home = self.root / "redir_home"
        fake_apps = fake_home / ".local" / "share" / "applications"
        fake_apps.mkdir(parents=True)
        legacy_app_menu = fake_apps / "sentinel-console.desktop"
        legacy_app_menu.write_text("[Desktop Entry]\nName=Sentinel Console\nExec=/old/launch-console.sh\n", encoding="utf-8")
        env = dict(os.environ)
        env["HOME"] = str(fake_home)
        env["XDG_DATA_HOME"] = str(fake_home / ".local" / "share")
        env["UNITY_DESKTOP_DIR"] = str(fake_home / "Desktop")
        env["XDG_RUNTIME_DIR"] = str(self.root / "no_rt")
        proc = subprocess.run(
            ["bash", str(repo_root / "scripts" / "install-unity-hud.sh"), "--role", "host"],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        upgraded_entry = legacy_app_menu.read_text(encoding="utf-8")
        self.assertIn("fritshield-unity-ui", upgraded_entry)
        self.assertIn("NoDisplay=true", upgraded_entry)


if __name__ == "__main__":
    unittest.main()
