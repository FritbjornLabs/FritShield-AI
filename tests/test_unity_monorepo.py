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
from updater.suite_updater import (
    ensure_unity_coinstall_upgrade,
    is_unity_opted_out,
    run_update_cycle,
)


class TestUnityMonorepo(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_fullstack_self_contained_host_and_node_deb_packages(self) -> None:
        dist = self.root / "dist"
        host_deb, node_deb, unity_deb = build_all(dist, version="0.4.0")
        self.assertTrue(host_deb.is_file())
        self.assertTrue(node_deb.is_file())
        self.assertTrue(unity_deb.is_file())

        host_info = subprocess.run(["dpkg-deb", "--info", str(host_deb)], check=True, capture_output=True, text=True).stdout
        node_info = subprocess.run(["dpkg-deb", "--info", str(node_deb)], check=True, capture_output=True, text=True).stdout
        unity_info = subprocess.run(["dpkg-deb", "--info", str(unity_deb)], check=True, capture_output=True, text=True).stdout
        self.assertIn("Package: fritshield-unity-host", host_info)
        self.assertIn("clamav-daemon", host_info)
        self.assertIn("usbguard", host_info)
        self.assertIn("Package: fritshield-unity-node", node_info)
        self.assertIn("auditd", node_info)
        self.assertNotIn("clamav-daemon", node_info)
        self.assertNotIn("usbguard", node_info)
        self.assertIn("Package: fritshield-unity\n", unity_info)

        host_contents = subprocess.run(["dpkg-deb", "--contents", str(host_deb)], check=True, capture_output=True, text=True).stdout
        node_contents = subprocess.run(["dpkg-deb", "--contents", str(node_deb)], check=True, capture_output=True, text=True).stdout
        unity_contents = subprocess.run(["dpkg-deb", "--contents", str(unity_deb)], check=True, capture_output=True, text=True).stdout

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
            "/usr/bin/fritshield-workstation-setup",
            "/etc/audit/rules.d/99-fritshield-client.rules",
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
            self.assertNotIn(host_only, unity_contents)

        # Standalone fritshield-unity .deb tracks /opt/sentinel-healer/fritshield_unity, icons, desktop entry, launchers & unit
        for expected in (
            "/opt/sentinel-healer/fritshield_unity/hud_server.py",
            "/opt/sentinel-healer/scripts/install-unity-hud.sh",
            "/opt/sentinel-healer/scripts/uninstall-unity-hud.sh",
            "/usr/share/doc/fritshield-unity/UNITY_HUD_USERS_GUIDE.md",
            "/usr/bin/fritshield-unity-hud",
            "/usr/bin/fritshield-unity-ui",
            "/usr/share/applications/fritshield-unity.desktop",
            "/usr/share/icons/hicolor/scalable/apps/fritshield-unity.svg",
            "/usr/share/icons/hicolor/512x512/apps/fritshield-unity.png",
            "/usr/lib/systemd/user/fritshield-unity-hud.service",
        ):
            self.assertIn(expected, unity_contents)
        self.assertIn("/usr/share/doc/fritshield-unity-host/UNITY_HUD_USERS_GUIDE.md", host_contents)
        self.assertIn("/usr/share/doc/fritshield-unity-node/UNITY_HUD_USERS_GUIDE.md", node_contents)

        # Verify maintainer scripts (postinst, prerm, postrm) in fritshield-unity .deb
        ctrl_dir = self.root / "unity_ctrl"
        subprocess.run(["dpkg-deb", "--control", str(unity_deb), str(ctrl_dir)], check=True, capture_output=True, text=True)
        for mscript in ("postinst", "prerm", "postrm"):
            mp = ctrl_dir / mscript
            self.assertTrue(mp.is_file(), f"Missing maintainer script {mscript}")
            chk = subprocess.run(["sh", "-n", str(mp)], capture_output=True, text=True, timeout=10)
            self.assertEqual(chk.returncode, 0, chk.stderr)
        prerm_txt = (ctrl_dir / "prerm").read_text(encoding="utf-8")
        postrm_txt = (ctrl_dir / "postrm").read_text(encoding="utf-8")
        postinst_txt = (ctrl_dir / "postinst").read_text(encoding="utf-8")
        self.assertIn("fritshield-unity-hud.service", prerm_txt)
        self.assertIn("__pycache__", prerm_txt)
        self.assertIn("/etc/fritshield-unity/disabled", postrm_txt)
        self.assertIn("purge)", postrm_txt)
        self.assertIn("rm -f /etc/fritshield-unity/disabled", postinst_txt)

        # Pull-only & no-secrets gate across ALL .debs
        for contents in (host_contents, node_contents, unity_contents):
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
            conn.request("GET", "/api/v1/telemetry", headers={"Host": f"127.0.0.1:{port}", "X-Unity-Token": rt.token})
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

    def test_unity_uninstall_dry_run_purge_optout_source_guard_and_reinstall(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        install_script = repo_root / "scripts" / "install-unity-hud.sh"
        uninstall_script = repo_root / "scripts" / "uninstall-unity-hud.sh"
        self.assertTrue(uninstall_script.is_file())

        fake_home = self.root / "lifecycle_home"
        fake_desktop = fake_home / "Desktop"
        fake_apps = fake_home / ".local" / "share" / "applications"
        fake_opt = self.root / "fake_opt_sentinel"
        fake_etc_unity = self.root / "fake_etc_unity"
        fake_fritnet = self.root / "fake_etc_fritnet"
        fake_desktop.mkdir(parents=True)
        fake_apps.mkdir(parents=True)
        fake_opt.mkdir(parents=True)
        fake_etc_unity.mkdir(parents=True)
        fake_fritnet.mkdir(parents=True)

        # Seed a local git source checkout with uncommitted changes (must warn & NEVER be deleted!)
        src_checkout = fake_home / "fritshield-unity"
        src_checkout.mkdir(parents=True)
        subprocess.run(["git", "init", "-b", "main", str(src_checkout)], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(src_checkout), "config", "user.email", "fritbjorn@fritbjornlabs.com"], check=True)
        subprocess.run(["git", "-C", str(src_checkout), "config", "user.name", "Test"], check=True)
        (src_checkout / "README.md").write_text("tracked\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(src_checkout), "add", "README.md"], check=True)
        subprocess.run(["git", "-C", str(src_checkout), "commit", "-m", "init"], check=True, capture_output=True)
        dirty_work = src_checkout / "uncommitted_feature.py"
        dirty_work.write_text("# work in progress\n", encoding="utf-8")

        # Seed /opt/sentinel-healer/fritshield_unity, updater.conf, update_repos.json, and legacy console launcher
        (fake_opt / "fritshield_unity").mkdir(parents=True)
        (fake_opt / "fritshield_unity" / "hud_server.py").write_text("# installed copy\n", encoding="utf-8")
        console_launch = fake_home / "sentinel-console" / "scripts" / "launch-console.sh"
        console_launch.parent.mkdir(parents=True)
        console_launch.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        console_launch.chmod(0o755)
        (fake_apps / "sentinel-console.desktop").write_text("[Desktop Entry]\nName=Sentinel Console\n", encoding="utf-8")

        optout_file = fake_etc_unity / "disabled"
        updater_conf = fake_fritnet / "updater.conf"
        repos_manifest = fake_fritnet / "update_repos.json"
        updater_conf.write_text(json.dumps({"auto_update": True, "poll_interval_sec": 900}), encoding="utf-8")
        repos_manifest.write_text(
            json.dumps([
                {
                    "name": "sentinel-stack",
                    "local_path": str(repo_root),
                    "remote_name": "origin",
                    "branch": "main",
                    "service_units": ["sentinel-healer.service", "fritshield-unity-hud.service"],
                }
            ]),
            encoding="utf-8",
        )

        env = dict(os.environ)
        env["HOME"] = str(fake_home)
        env["XDG_DATA_HOME"] = str(fake_home / ".local" / "share")
        env["UNITY_DESKTOP_DIR"] = str(fake_desktop)
        env["XDG_RUNTIME_DIR"] = str(self.root / "no_bus")
        env["UNITY_OPT_BASE_DIR"] = str(fake_opt)
        env["UNITY_OPTOUT_FILE"] = str(optout_file)
        env["UNITY_UPDATER_CONF"] = str(updater_conf)
        env["UNITY_REPOS_MANIFEST"] = str(repos_manifest)

        # 1. Install Unity HUD first
        inst_res = subprocess.run(["bash", str(install_script), "--role", "host"], env=env, capture_output=True, text=True, timeout=15)
        self.assertEqual(inst_res.returncode, 0, inst_res.stderr)

        # Seed state dirs, registered Unity plugin hook, dangling OpenCode carrier symlink, & BashCraft carrier/MobileMan routes
        (fake_home / ".local" / "state" / "fritshield-unity" / "webapp-profile").mkdir(parents=True)
        (fake_home / ".local" / "state" / "fritshield-unity-sandbox").mkdir(parents=True)
        (fake_home / ".local" / "state" / "fritshield-unity-sandbox" / "unity_audit.jsonl").write_text("{}\n", encoding="utf-8")
        (fake_home / ".config" / "fritshield-unity" / "plugins").mkdir(parents=True)
        (fake_home / ".config" / "fritshield-unity" / "plugins" / "bashcraft_carrier.json").write_text("{}\n", encoding="utf-8")
        (fake_home / ".config" / "opencode" / "tools").mkdir(parents=True)
        (fake_home / ".config" / "opencode" / "tools" / "agent_hands.ts").write_text("// keep\n", encoding="utf-8")
        dangling_sym = fake_home / ".config" / "opencode" / "tools" / "carrier_bridge"
        dangling_sym.symlink_to(fake_opt / "fritshield_unity" / "hud_server.py")
        bc_dir = fake_home / ".config" / "bashcraft"
        bc_dir.mkdir(parents=True)
        bc_carrier_cfg = bc_dir / "carrier.json"
        bc_carrier_cfg.write_text(
            json.dumps({
                "preferred_carrier": "antigravity",
                "fallback_carrier": "opencode",
                "unity_endpoint": "http://127.0.0.1:8797/api/v1",
                "mobileman_routes": {
                    "unity_hud": "http://127.0.0.1:8797/",
                    "hive_direct": "https://127.0.0.1:8791/",
                },
            }),
            encoding="utf-8",
        )

        # 2. --dry-run previews everything, warns on dirty source checkout, and mutates NOTHING
        dry_res = subprocess.run(["bash", str(uninstall_script), "--dry-run"], env=env, capture_output=True, text=True, timeout=15)
        self.assertEqual(dry_res.returncode, 0, dry_res.stderr)
        self.assertIn("DRY-RUN", dry_res.stdout)
        self.assertIn("Uncommitted changes detected in source checkout", dry_res.stdout)
        self.assertTrue((fake_home / ".local" / "bin" / "fritshield-unity-hud").is_file())
        self.assertTrue((fake_opt / "fritshield_unity" / "hud_server.py").is_file())
        self.assertTrue(dangling_sym.is_symlink())
        self.assertFalse(optout_file.exists())

        # 3. Standard uninstall removes runtime, hooks, icons, unit, /opt copy, writes opt-out, preserves state & source
        un_res = subprocess.run(["bash", str(uninstall_script)], env=env, capture_output=True, text=True, timeout=15)
        self.assertEqual(un_res.returncode, 0, un_res.stdout + "\n" + un_res.stderr)
        self.assertIn("[PASS]", un_res.stdout)
        self.assertFalse((fake_opt / "fritshield_unity").exists())
        self.assertFalse((fake_home / ".local" / "bin" / "fritshield-unity-hud").exists())
        self.assertFalse((fake_home / ".local" / "bin" / "fritshield-unity-ui").exists())
        self.assertFalse((fake_desktop / "fritshield-unity.desktop").exists())
        self.assertFalse((fake_apps / "fritshield-unity.desktop").exists())
        self.assertFalse((fake_home / ".config" / "systemd" / "user" / "fritshield-unity-hud.service").exists())
        self.assertFalse((fake_home / ".local" / "share" / "icons" / "hicolor" / "512x512" / "apps" / "fritshield-unity.png").exists())
        self.assertFalse((fake_home / ".config" / "fritshield-unity" / "plugins").exists())
        self.assertFalse(dangling_sym.exists() or dangling_sym.is_symlink())
        # Non-Unity OpenCode tool & Antigravity/OpenCode carrier preferences remain intact
        self.assertTrue((fake_home / ".config" / "opencode" / "tools" / "agent_hands.ts").is_file())
        cleaned_bc = json.loads(bc_carrier_cfg.read_text(encoding="utf-8"))
        self.assertEqual(cleaned_bc["preferred_carrier"], "antigravity")
        self.assertEqual(cleaned_bc["fallback_carrier"], "opencode")
        self.assertNotIn("unity_endpoint", cleaned_bc)
        self.assertNotIn("unity_hud", cleaned_bc["mobileman_routes"])
        self.assertIn("hive_direct", cleaned_bc["mobileman_routes"])
        # Legacy sentinel-console.desktop restored away from fritshield-unity-ui redirect
        restored_console = (fake_apps / "sentinel-console.desktop").read_text(encoding="utf-8")
        self.assertNotIn("fritshield-unity-ui", restored_console)
        self.assertIn("launch-console.sh", restored_console)
        # User state/config preserved without --purge, and dirty source checkout completely untouched
        self.assertTrue((fake_home / ".config" / "fritshield-unity" / "role.conf").is_file())
        self.assertTrue((fake_home / ".local" / "state" / "fritshield-unity-sandbox" / "unity_audit.jsonl").is_file())
        self.assertTrue(dirty_work.is_file())
        self.assertTrue(optout_file.is_file())

        # 4. fritshield-updater respects the opt-out flag and does NOT reinstall or restart Unity
        opted, reason = is_unity_opted_out(optout_flag_path=str(optout_file))
        self.assertTrue(opted)
        self.assertIn(str(optout_file), reason)
        co_repos, co_err = ensure_unity_coinstall_upgrade(
            [{"name": "sentinel-stack", "local_path": str(repo_root), "service_units": ["sentinel-healer.service", "fritshield-unity-hud.service"]}],
            manifest_path="",
            home_dir=str(fake_home),
            optout_flag_path=str(optout_file),
        )
        self.assertIsNone(co_err)
        self.assertNotIn("fritshield-unity-hud.service", co_repos[0]["service_units"])
        self.assertFalse(co_repos[0].get("_force_reconcile_unity"))

        status_json = self.root / "optout_updater_status.json"
        empty_manifest = self.root / "empty_manifest.json"
        empty_manifest.write_text(json.dumps([{"name": "fritshield-unity", "local_path": str(src_checkout), "service_units": ["fritshield-unity-hud.service"]}]), encoding="utf-8")
        cycle_summary = run_update_cycle(
            manifest_path=str(empty_manifest),
            conf_path=str(updater_conf),
            status_path=str(status_json),
            reconciler=lambda _r: None,
            service_restarter=lambda _u: None,
            ensure_unity_upgrade=True,
            unity_home_dir=str(fake_home),
            unity_optout_path=str(optout_file),
        )
        self.assertTrue(cycle_summary["unity_opted_out"])
        self.assertEqual(cycle_summary["repos"], [])

        # 5. --purge removes ~/.config/fritshield-unity and ~/.local/state/fritshield-unity* while preserving source checkout
        purge_res = subprocess.run(["bash", str(uninstall_script), "--purge"], env=env, capture_output=True, text=True, timeout=15)
        self.assertEqual(purge_res.returncode, 0, purge_res.stderr)
        self.assertFalse((fake_home / ".config" / "fritshield-unity").exists())
        self.assertFalse((fake_home / ".local" / "state" / "fritshield-unity").exists())
        self.assertFalse((fake_home / ".local" / "state" / "fritshield-unity-sandbox").exists())
        self.assertTrue(dirty_work.is_file())

        # 6. Explicit re-install via install-unity-hud.sh clears opt-out flag & restores /opt/sentinel-healer/fritshield_unity
        reinst_res = subprocess.run(["bash", str(install_script), "--role", "host"], env=env, capture_output=True, text=True, timeout=15)
        self.assertEqual(reinst_res.returncode, 0, reinst_res.stderr)
        self.assertFalse(optout_file.exists())
        self.assertTrue((fake_opt / "fritshield_unity" / "hud_server.py").is_file())
        self.assertTrue((fake_home / ".local" / "bin" / "fritshield-unity-hud").is_file())
        opted_after, _ = is_unity_opted_out(
            json.loads(updater_conf.read_text(encoding="utf-8")),
            optout_flag_path=str(optout_file),
        )
        self.assertFalse(opted_after)

    def test_static_apt_repo_lan_workstation_bootstrap_and_user_ai_choice(self) -> None:
        from deb_builder.build_apt_repo import build_static_apt_repo
        from sentinel_modules.fritnet_host_hive import FritnetHostHive
        from sentinel_modules.fritnet_transport import FritnetHiveServer
        from sentinel_modules.ledger import ForensicLedger

        # 1. Build static APT repo (Packages, Packages.gz, Release, install-workstation.sh, latest .debs)
        apt_dir = self.root / "apt_repo"
        built = build_static_apt_repo(apt_dir, version="0.4.0", apt_base_url="https://fritbjornlabs.com/apt")
        self.assertTrue(built["packages"].is_file())
        self.assertTrue(built["packages_gz"].is_file())
        self.assertTrue(built["release"].is_file())
        self.assertTrue(built["install_script"].is_file())
        self.assertTrue((apt_dir / "fritshield-unity-node_latest_amd64.deb").is_file())
        self.assertTrue((apt_dir / "fritshield-unity_latest_amd64.deb").is_file())

        pkg_index_txt = built["packages"].read_text(encoding="utf-8")
        self.assertIn("Package: fritshield-unity-node", pkg_index_txt)
        self.assertIn("Package: fritshield-unity\n", pkg_index_txt)
        self.assertIn("Filename: pool/main/f/fritshield-unity-node_0.4.0_amd64.deb", pkg_index_txt)

        rel_txt = built["release"].read_text(encoding="utf-8")
        self.assertIn("Suite: stable", rel_txt)
        self.assertIn("SHA256:", rel_txt)

        inst_txt = built["install_script"].read_text(encoding="utf-8")
        self.assertIn("AS IS", inst_txt)
        self.assertIn("fritshield-unity-node", inst_txt)
        self.assertIn("signed-by=/etc/apt/keyrings/fritshield-archive-keyring.gpg", inst_txt)
        self.assertNotIn("trusted=yes", inst_txt)
        self.assertNotIn("git clone", inst_txt)
        chk = subprocess.run(["bash", "-n", str(built["install_script"])], capture_output=True, text=True, timeout=10)
        self.assertEqual(chk.returncode, 0, chk.stderr)

        # 2. Host Hive LAN /workstation & /workstation/install.sh bootstrap routes
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from sentinel_modules.c2_protocol import HostC2Signer

        hive = FritnetHostHive(
            ledger=ForensicLedger(str(self.root / "lan_boot_ledger.jsonl")),
            token_dir=str(self.root / "lan_tokens"),
            snapshot_path=str(self.root / "lan_snap.json"),
            c2_signer=HostC2Signer(Ed25519PrivateKey.generate()),
        )
        hive_srv = FritnetHiveServer(hive, bind_host="127.0.0.1", port=0)
        h_addr, h_port = hive_srv.start()
        try:
            conn = http.client.HTTPConnection(h_addr, h_port, timeout=5)
            conn.request("GET", "/workstation", headers={"Host": f"{h_addr}:{h_port}"})
            r1 = conn.getresponse()
            html_body = r1.read().decode("utf-8")
            self.assertEqual(r1.status, 200)
            self.assertIn("Zero-Clone LAN Deployment", html_body)
            self.assertIn("AS IS", html_body)
            conn.close()

            conn = http.client.HTTPConnection(h_addr, h_port, timeout=5)
            conn.request("GET", "/workstation/install.sh", headers={"Host": f"{h_addr}:{h_port}"})
            r2 = conn.getresponse()
            sh_body = r2.read().decode("utf-8")
            self.assertEqual(r2.status, 200)
            self.assertIn("fritshield-workstation-setup", sh_body)
            self.assertIn("--host-pubkey-b64", sh_body)
            self.assertIn("signed-by=/etc/apt/keyrings/fritshield-archive-keyring.gpg", sh_body)
            self.assertNotIn("trusted=yes", sh_body)
            conn.close()
        finally:
            hive_srv.stop()

        # 3. Unity Node AI defaults to lightweight workstation model, supports custom 3rd-party choice + persistence + AS-IS disclosure
        ai_state_dir = self.root / "unity_ai_choice"
        rt_node = UnityRuntime(role="node", state_dir=ai_state_dir, sandbox_mode=True)
        st = rt_node.ai_router.engine_status()
        self.assertIn("AS IS", st["third_party_ai_notice"])
        self.assertIn(st["ollama_model"], ("fritshield-sniper-node", "fritshield-sniper", "qwen2.5:1.5b", "qwen2.5:0.5b", "gemma4-fast", "gemma4-smart"))

        rt_node.ai_router.configure_engine(provider="local_ollama", ollama_model="llama3.2:1b")
        rt_reloaded = UnityRuntime(role="node", state_dir=ai_state_dir, sandbox_mode=True)
        self.assertEqual(rt_reloaded.ai_router.provider, "local_ollama")
        self.assertEqual(rt_reloaded.ai_router.ollama_model, "llama3.2:1b")

        u_srv, _ = create_unity_server(host="127.0.0.1", port=0, runtime=rt_reloaded)
        u_port = u_srv.server_address[1]
        ut = threading.Thread(target=u_srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        ut.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", u_port, timeout=5)
            conn.request("GET", "/api/v1/ai/models", headers={"Host": f"127.0.0.1:{u_port}", "X-Unity-Token": rt_reloaded.token})
            resp = conn.getresponse()
            mdata = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(resp.status, 200)
            self.assertTrue(mdata["ok"])
            self.assertEqual(mdata["active_ollama_model"], "llama3.2:1b")
            self.assertIn("AS IS", mdata["third_party_ai_notice"])
            rec_ids = [m["id"] for m in mdata["recommended_models"]]
            self.assertIn("qwen2.5:0.5b", rec_ids)
            self.assertIn("qwen2.5:1.5b", rec_ids)
            conn.close()

            # 4. Verify Server header matches package __version__ and /api/health alias works
            from fritshield_unity import __version__ as unity_ver

            conn = http.client.HTTPConnection("127.0.0.1", u_port, timeout=5)
            conn.request("GET", "/api/health", headers={"Host": f"127.0.0.1:{u_port}"})
            hresp = conn.getresponse()
            hdata = json.loads(hresp.read().decode("utf-8"))
            self.assertEqual(hresp.status, 200)
            self.assertTrue(hdata["ok"])
            self.assertEqual(hdata["version"], unity_ver)
            self.assertIn(f"FritShieldUnityHUD/{unity_ver}", hresp.getheader("Server") or "")
            conn.close()
        finally:
            u_srv.shutdown()
            u_srv.server_close()

    def test_node_deb_remote_tty_readiness_and_postinst_ordering(self) -> None:
        from deb_builder.build_debs import PKG_VERSION, build_deb

        out_dir = self.root / "deb_tty_test"
        node_deb = build_deb("node", out_dir, version=PKG_VERSION)
        ctrl = subprocess.run(
            ["dpkg-deb", "-f", str(node_deb)],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        self.assertIn("openssh-server", ctrl)

        contents = subprocess.run(
            ["dpkg-deb", "-c", str(node_deb)],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        self.assertIn("etc/ssh/sshd_config.d/60-fritshield-remote-tty.conf", contents)

        extract_dir = self.root / "deb_tty_extract"
        subprocess.run(["dpkg-deb", "-R", str(node_deb), str(extract_dir)], check=True, capture_output=True)
        sshd_dropin = (extract_dir / "etc" / "ssh" / "sshd_config.d" / "60-fritshield-remote-tty.conf").read_text(encoding="utf-8")
        self.assertIn("PermitTTY yes", sshd_dropin)
        self.assertIn("PubkeyAuthentication yes", sshd_dropin)

        postinst = (extract_dir / "DEBIAN" / "postinst").read_text(encoding="utf-8")
        # unmask and daemon-reload must precede enabling newly installed system units
        self.assertIn("systemctl unmask fritnet-client-ai.service fritshield-updater.service", postinst)
        self.assertLess(
            postinst.index("systemctl unmask fritnet-client-ai.service fritshield-updater.service"),
            postinst.index("systemctl daemon-reload"),
        )
        self.assertLess(
            postinst.index("systemctl daemon-reload"),
            postinst.index("systemctl enable --now fritnet-client-ai.service"),
        )
        ws_setup = (extract_dir / "usr" / "bin" / "fritshield-workstation-setup").read_text(encoding="utf-8")
        self.assertIn("systemctl unmask fritnet-client-ai.service fritshield-updater.service", ws_setup)
        self.assertIn("systemctl enable --now ssh.service", postinst)
        self.assertIn("sentinel-console-app", postinst)
        self.assertIn("try-restart fritshield-unity-hud.service", postinst)
        chk = subprocess.run(["sh", "-n", str(extract_dir / "DEBIAN" / "postinst")], capture_output=True, text=True)
        self.assertEqual(chk.returncode, 0, chk.stderr)

        # Verify Unity Node HUD restart_sentinel_service and resume_monitoring unmask before starting/restarting
        rt_node = UnityRuntime(role="node", state_dir=self.root / "unity_unmask_node", sandbox_mode=True)
        rst_argv, rst_clean, _ = rt_node.executor.build_argv(
            rt_node.executor.get_skill("restart_sentinel_service"),
            {"service": "fritnet-client-ai.service"},
        )
        self.assertEqual(rst_clean["service"], "fritnet-client-ai.service")
        self.assertEqual(rst_argv[0], "pkexec")
        self.assertIn("/usr/bin/systemctl unmask", rst_argv[3])
        self.assertEqual(rst_argv[-1], "fritnet-client-ai.service")

        res_argv, _, _ = rt_node.executor.build_argv(rt_node.executor.get_skill("resume_monitoring"), {})
        self.assertEqual(res_argv[0], "pkexec")
        self.assertIn("/usr/bin/systemctl unmask", res_argv[3])
        self.assertIn("fritnet-client-ai.service", res_argv)
        self.assertIn("fritshield-updater.service", res_argv)

        # Natural language unmask intent routes to restart_sentinel_service
        routed = rt_node.ai_router._deterministic_plan("unmask fritnet-client-ai.service")
        self.assertEqual(routed.get("skill_id"), "restart_sentinel_service")
        self.assertEqual(routed.get("params", {}).get("service"), "fritnet-client-ai.service")

    def test_unity_hud_users_guide_modal_cli_guide_and_bug_regressions(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        guide_md = repo_root / "docs" / "UNITY_HUD_USERS_GUIDE.md"
        self.assertTrue(guide_md.is_file())
        guide_text = guide_md.read_text(encoding="utf-8")
        # End-user guide must cover symbols/acronyms/GenUI and respect pull-only & no-VPN boundaries
        for expected in ("GenUI v2", "Acronym & Glossary", "Symbols & Glyphs", "PKEXEC", "LKG", "BYOK"):
            self.assertIn(expected, guide_text)
        for forbidden in ("release.sh", "sync-status.sh", "mirror_sftp.py", "sync-all-repos.py", "tailscale", "wireguard"):
            self.assertNotIn(forbidden, guide_text.lower())

        # Frontend HTML/JS regressions: no undefined TOKEN, no duplicate btn-clear-cloud-key ID,
        # cloud_claude/cloud_openai topbar label, auth-banner 401 guard, and ? Guide modal present
        index_html = (repo_root / "fritshield_unity" / "static" / "index.html").read_text(encoding="utf-8")
        app_js = (repo_root / "fritshield_unity" / "static" / "app.js").read_text(encoding="utf-8")
        self.assertIn('id="btn-open-guide"', index_html)
        self.assertIn('id="guide-modal"', index_html)
        self.assertIn('id="auth-banner"', index_html)
        self.assertIn('id="btn-modal-clear-cloud-key"', index_html)
        self.assertNotIn('id="btn-clear-cloud-key"', index_html)
        self.assertNotIn('"X-Unity-Token": TOKEN', app_js)
        self.assertIn("btn-modal-clear-cloud-key", app_js)
        self.assertIn('prov.startsWith("cloud_")', app_js)
        self.assertIn("nextState._httpStatus === 401", app_js)

        # CLI `guide`, updated GenUI/AI knowledge, and ai engine / fleet revoke completions
        rt = UnityRuntime(role="host", state_dir=self.root / "unity_guide", sandbox_mode=True)
        g_res = rt.cli_engine.execute("guide")
        self.assertTrue(g_res["ok"])
        self.assertIn("TOPBAR SYMBOLS", g_res["output"])
        self.assertIn("LKG=Last-Known-Good", g_res["output"])

        ai_comp = rt.cli_engine.complete("ai engine cloud_")
        ai_vals = {s["value"] for s in ai_comp["suggestions"]}
        self.assertTrue({"cloud_gemini", "cloud_claude", "cloud_openai"}.issubset(ai_vals))

        rev_comp = rt.cli_engine.complete("fleet revoke ")
        rev_vals = {s["value"] for s in rev_comp["suggestions"]}
        self.assertIn("laptop-tier0-sandbox", rev_vals)
        self.assertNotIn("*", rev_vals)

        # Sandbox generate_mobile_pair_code produces clean pair code in URL (not dict repr) & generic ssh_user
        apr_req = rt.executor.request_skill("generate_mobile_pair_code", {"role": "mobile_operator"})
        self.assertEqual(apr_req["status"], "approval_required")
        dec = rt.executor.decide_approval(apr_req["approval"]["approval_id"], approve=True)
        self.assertTrue(dec["ok"])
        parsed_out = json.loads(dec["output"])
        self.assertRegex(parsed_out["pair_url"], r"#pair=FRIT-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}&")
        self.assertNotIn("{'pair_code'", parsed_out["pair_url"])
        self.assertIn("ssh_user=alice", parsed_out["pair_url"])

    def test_ai_guide_training_sticky_coach_and_genui_manifestation(self) -> None:
        from fritshield_unity.guide_engine import (
            get_guide_section,
            is_user_guide_help_request,
            load_user_guide_index,
            lookup_guide_term,
            recommend_section_for_state,
        )

        repo_root = Path(__file__).resolve().parent.parent

        # 1. Guide index parsing & term lookup directly from UNITY_HUD_USERS_GUIDE.md
        idx = load_user_guide_index()
        self.assertEqual(len(idx["sections"]), 10)
        self.assertGreaterEqual(len(idx["terms"]), 40)
        self.assertEqual(lookup_guide_term("what does LKG mean?")["term"], "LKG")
        self.assertEqual(lookup_guide_term("explain PKEXEC")["term"], "PKEXEC")
        self.assertEqual(lookup_guide_term("what does the gear icon mean?")["term"], "⚙")

        # Must not hijack Linux IT commands
        self.assertTrue(is_user_guide_help_request("what does LKG mean?"))
        self.assertTrue(is_user_guide_help_request("I'm lost, help me"))
        self.assertFalse(is_user_guide_help_request("how do I check what is eating space in /var/log"))
        self.assertFalse(is_user_guide_help_request("restart auditd.service"))

        # Role isolation: Host-only presets/CLI never leak into Node guide actions
        node_fleet_sec = get_guide_section("fleet_ops", role="node")
        self.assertIsNotNone(node_fleet_sec)
        for act in node_fleet_sec["try_actions"]:
            self.assertNotIn(act.get("preset"), ("bashcraft_ops", "mobileman_reach", "fleet_updates_rollback", "sniper_ops"))

        # 2. AI Router proactive help, slash /guide, guardrail coaching & non-hijack
        rt = UnityRuntime(role="host", state_dir=self.root / "unity_guide_coach", sandbox_mode=True)
        try:
            res_lkg = rt.ai_router.handle_request("what does LKG mean?", current_blueprint=rt.active_blueprint)
            self.assertTrue(res_lkg["ok"])
            self.assertEqual(res_lkg["intent"], "guide_help")
            self.assertIn("Last-Known-Good", res_lkg["reply"])
            act_types = {(a.get("type"), a.get("mode")) for a in (res_lkg.get("suggested_actions") or [])}
            self.assertIn(("guide", "drawer"), act_types)
            self.assertIn(("guide", "pin"), act_types)

            res_pin = rt.ai_router.handle_request("how do I use GenUI? pin the guide in my workspace", current_blueprint=rt.active_blueprint)
            self.assertTrue(res_pin["ok"])
            self.assertIn("blueprint", res_pin)
            self.assertEqual(res_pin["blueprint"]["widgets"][0]["type"], "composed")
            self.assertTrue(res_pin["blueprint"]["widgets"][0]["title"].startswith("Interactive User Guide:"))

            res_slash = rt.ai_router.handle_request("/guide symbols")
            self.assertTrue(res_slash["ok"])
            self.assertEqual(res_slash["intent"], "guide_help")

            # Guardrail block proactively offers Guardrails User Guide
            res_blk = rt.ai_router.handle_request("git push origin main")
            self.assertFalse(res_blk["ok"])
            self.assertEqual(res_blk["intent"], "blocked")
            self.assertTrue(any(a.get("type") == "guide" and a.get("section") == "guardrails_faq" for a in (res_blk.get("suggested_actions") or [])))

            # Linux IT command is NOT hijacked by guide help
            res_it = rt.ai_router.handle_request("how do I check what is eating space in /var/log")
            self.assertNotEqual(res_it["intent"], "guide_help")

            # 3. CLI `guide <sec>`, `guide pin <sec>`, `ask`, and autocomplete
            cli_pin = rt.cli_engine.execute("guide pin symbols")
            self.assertTrue(cli_pin["ok"])
            self.assertEqual(cli_pin["intent"], "genui")
            self.assertTrue(rt.active_blueprint["widgets"][0]["title"].startswith("Interactive User Guide:"))
            self.assertIn("Symbols", rt.active_blueprint["widgets"][0]["title"])

            cli_ask = rt.cli_engine.execute("ask what does BRIDGE mean?")
            self.assertTrue(cli_ask["ok"])
            self.assertIn("snapshot.json", cli_ask["reply"])
            self.assertTrue(any(a.get("type") == "guide" for a in (cli_ask.get("suggested_actions") or [])))

            comp_pin = rt.cli_engine.complete("guide pin ")
            self.assertIn("genui", {s["value"] for s in comp_pin["suggestions"]})

            # 4. Contextual recommendation adapts to state (approvals, presets, comms)
            st_base = rt.get_state()
            self.assertIn("guide_context", st_base)
            rec_comms = recommend_section_for_state(st_base, page="comms")
            self.assertIn("Fleet Chat", rec_comms["hint"])
            rec_apr = recommend_section_for_state({**st_base, "approvals": [{"approval_id": "apr-1"}]})
            self.assertEqual(rec_apr["section_id"], "guardrails_faq")
            self.assertEqual(rec_apr["tone"], "gold")

            # 5. Loopback HTTP endpoints (/api/v1/guide/sections, /section, /search, /manifest) enforce auth
            srv, _ = create_unity_server(host="127.0.0.1", port=0, runtime=rt)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            t.start()
            try:
                hdr_auth = {"Host": f"127.0.0.1:{port}", "X-Unity-Token": rt.token}

                # Unauthenticated rejected with 401
                c0 = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                c0.request("GET", "/api/v1/guide/sections", headers={"Host": f"127.0.0.1:{port}"})
                r0 = c0.getresponse()
                r0.read()
                self.assertEqual(r0.status, 401)
                c0.close()

                # Authenticated sections + search + manifest
                c1 = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                c1.request("GET", "/api/v1/guide/sections", headers=hdr_auth)
                r1 = c1.getresponse()
                d1 = json.loads(r1.read().decode("utf-8"))
                self.assertEqual(r1.status, 200)
                self.assertTrue(d1["ok"])
                self.assertEqual(len(d1["sections"]), 10)
                c1.close()

                c2 = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                c2.request("GET", "/api/v1/guide/search?q=LKG", headers=hdr_auth)
                r2 = c2.getresponse()
                d2 = json.loads(r2.read().decode("utf-8"))
                self.assertEqual(r2.status, 200)
                self.assertEqual(d2["term_match"]["term"], "LKG")
                c2.close()

                c3 = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                c3.request(
                    "POST",
                    "/api/v1/guide/manifest",
                    body=json.dumps({"section_id": "ai_sniper", "mode": "pin"}),
                    headers={**hdr_auth, "Content-Type": "application/json"},
                )
                r3 = c3.getresponse()
                d3 = json.loads(r3.read().decode("utf-8"))
                self.assertEqual(r3.status, 200)
                self.assertTrue(d3["ok"])
                self.assertEqual(d3["section_id"], "ai_sniper")
                self.assertTrue(d3["blueprint"]["widgets"][0]["title"].startswith("Interactive User Guide:"))
                # Re-pinning replaces the guide panel cleanly without duplicating it
                guide_panels = [w for w in d3["blueprint"]["widgets"] if str(w.get("title", "")).startswith("Interactive User Guide:")]
                self.assertEqual(len(guide_panels), 1)
                c3.close()
            finally:
                srv.shutdown()
                srv.server_close()

            # 6. Sticky Coach UI elements present in static assets & Knowledgebank/Modelfiles updated
            html = (repo_root / "fritshield_unity" / "static" / "index.html").read_text(encoding="utf-8")
            js = (repo_root / "fritshield_unity" / "static" / "app.js").read_text(encoding="utf-8")
            css = (repo_root / "fritshield_unity" / "static" / "styles.css").read_text(encoding="utf-8")
            for dom_id in ("sticky-guide-dock", "btn-sticky-guide-coach", "btn-sticky-guide-pin", "guide-coach-drawer", "coach-ask-form"):
                self.assertIn(dom_id, html)
            self.assertIn('act.type === "guide"', js)
            self.assertIn("/api/v1/guide/manifest", js)
            self.assertIn(".sticky-guide-dock", css)

            sniper_mf = (repo_root / "ollama" / "Modelfile.fritshield-sniper").read_text(encoding="utf-8")
            gemma_mf = (repo_root / "ollama" / "Modelfile.gemma4-fast").read_text(encoding="utf-8")
            self.assertIn("UNITY_HUD_USERS_GUIDE.md", sniper_mf)
            self.assertIn("UNITY_HUD_USERS_GUIDE.md", gemma_mf)
        finally:
            rt.telemetry.stop()


if __name__ == "__main__":
    unittest.main()
