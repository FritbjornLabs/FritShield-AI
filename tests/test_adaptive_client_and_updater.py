"""Tests for 64-bit hardware profiler, SQLite outbox, auto-downgrade, and suite auto-updater."""

import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from client.hardware_profiler import (
    detect_hardware_profile,
    downgrade_tier,
    should_auto_downgrade,
    validate_64bit_architecture,
    write_ollama_systemd_dropin,
    write_tier_config,
)
from client.outbox import OutboxStore
from sentinel_modules.fritnet_client_ai import FritnetClientAI
from sentinel_modules.fritnet_host_hive import FritnetHostHive
from sentinel_modules.fritnet_transport import FritnetHiveServer, run_client_sync_cycle
from sentinel_modules.ledger import ForensicLedger
from updater.suite_updater import run_update_cycle


class TestAdaptiveClientAndUpdater(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)
        self._git_env_patch = mock.patch.dict(
            os.environ,
            {
                "GIT_AUTHOR_NAME": "FritShield Test",
                "GIT_AUTHOR_EMAIL": "fritbjorn@fritbjornlabs.com",
                "GIT_COMMITTER_NAME": "FritShield Test",
                "GIT_COMMITTER_EMAIL": "fritbjorn@fritbjornlabs.com",
            },
        )
        self._git_env_patch.start()

    def tearDown(self) -> None:
        self._git_env_patch.stop()
        self.tmpdir.cleanup()

    def test_64bit_arch_gate_and_tier_matrix(self) -> None:
        self.assertEqual(validate_64bit_architecture("x86_64"), "x86_64")
        self.assertEqual(validate_64bit_architecture("aarch64"), "arm64")
        with self.assertRaises(RuntimeError):
            validate_64bit_architecture("i686")

        # Ultra-low-resource (<3.5 GB RAM or 1 core) defaults to Tier 0 (deterministic_only + Host-delegated AI)
        t0_low = detect_hardware_profile(arch="x86_64", cpu_cores=2, ram_gb=3.0, vram_gb=0.0)
        self.assertEqual(t0_low["tier"], 0)
        self.assertEqual(t0_low["ai_mode"], "deterministic_only")
        self.assertIsNone(t0_low["model"])
        self.assertIn("AS IS", t0_low["third_party_ai_notice"])

        # 4-6 GB RAM laptops auto-select lightweight Tier 1 (fritshield-sniper-node ~400 MB)
        t1_low = detect_hardware_profile(arch="x86_64", cpu_cores=2, ram_gb=4.0, vram_gb=0.0)
        self.assertEqual(t1_low["tier"], 1)
        self.assertEqual(t1_low["model"], "fritshield-sniper-node")
        self.assertEqual(t1_low["num_threads"], 1)
        self.assertEqual(t1_low["num_ctx"], 2048)

        # 2-core >=6 GB RAM laptops auto-select Tier 1 (fritshield-sniper ~1 GB)
        t1_hi = detect_hardware_profile(arch="x86_64", cpu_cores=2, ram_gb=8.0, vram_gb=0.0)
        self.assertEqual(t1_hi["tier"], 1)
        self.assertEqual(t1_hi["model"], "fritshield-sniper")

        # Tier 2: Standard CPU-only workstation (4-core 8 GB, 0 VRAM) -> fritshield-sniper (~1 GB), num_ctx=4096
        t2 = detect_hardware_profile(arch="x86_64", cpu_cores=4, ram_gb=8.0, vram_gb=0.0)
        self.assertEqual(t2["tier"], 2)
        self.assertEqual(t2["model"], "fritshield-sniper")
        self.assertEqual(t2["num_threads"], 2)
        self.assertEqual(t2["num_ctx"], 4096)

        # Tier 3: 16 GB+ RAM or 4 GB GPU -> fritshield-sniper; >=8 GB GPU VRAM -> gemma4-smart
        t3_16g = detect_hardware_profile(arch="x86_64", cpu_cores=4, ram_gb=16.0, vram_gb=0.0)
        self.assertEqual(t3_16g["tier"], 3)
        self.assertEqual(t3_16g["model"], "fritshield-sniper")

        t3 = detect_hardware_profile(arch="x86_64", cpu_cores=4, ram_gb=8.0, vram_gb=8.0)
        self.assertEqual(t3["tier"], 3)
        self.assertEqual(t3["model"], "gemma4-smart")

        # User choice overrides: custom third-party model tag or 'none' (No-AI deterministic mode)
        t_custom = detect_hardware_profile(arch="x86_64", cpu_cores=4, ram_gb=8.0, vram_gb=0.0, model_override="llama3.2:1b")
        self.assertEqual(t_custom["model"], "llama3.2:1b")
        self.assertTrue(t_custom["user_overridden"])

        t_no_ai = detect_hardware_profile(arch="x86_64", cpu_cores=8, ram_gb=32.0, vram_gb=8.0, model_override="none")
        self.assertEqual(t_no_ai["tier"], 0)
        self.assertEqual(t_no_ai["ai_mode"], "deterministic_only")
        self.assertIsNone(t_no_ai["model"])

        cfg_path = str(self.root / "client_tier.json")
        dropin_path = str(self.root / "fritnet-limits.conf")
        write_tier_config(t1_low, config_path=cfg_path)
        self.assertEqual(stat.S_IMODE(os.stat(cfg_path).st_mode), 0o640)
        write_ollama_systemd_dropin(t1_low, dropin_path=dropin_path)
        dropin_txt = Path(dropin_path).read_text(encoding="utf-8")
        self.assertIn("OLLAMA_NUM_THREADS=1", dropin_txt)
        self.assertIn("MemoryMax=1536M", dropin_txt)

        # Downgrade 1 -> 0 (deterministic_only)
        self.assertTrue(should_auto_downgrade(2, available_ram_mb=1024.0))
        self.assertTrue(should_auto_downgrade(0, available_ram_mb=256.0))
        down = downgrade_tier(config_path=cfg_path)
        self.assertEqual(down["tier"], 0)
        self.assertEqual(down["ai_mode"], "deterministic_only")

    def test_runtime_auto_downgrade_and_sqlite_outbox_flush(self) -> None:
        tok_dir = str(self.root / "tokens")
        snap_path = str(self.root / "hive_snapshot.json")
        ledger = ForensicLedger(str(self.root / "ledger.jsonl"))
        hive = FritnetHostHive(
            ledger=ledger,
            token_dir=tok_dir,
            snapshot_path=snap_path,
            knowledge_gaps_path=str(self.root / "gaps_downgrade.jsonl"),
        )
        tok = hive.register_node("ws-2core")

        t1 = detect_hardware_profile(arch="x86_64", cpu_cores=2, ram_gb=4.0, vram_gb=0.0, tier_override=1)

        def _timeout_ollama(*_a):
            raise socket.timeout("timed out")

        runtime_tier_path = str(self.root / "runtime_tier.json")
        client = FritnetClientAI(
            node_id="ws-2core",
            token=tok,
            tier_profile=t1,
            runtime_tier_path=runtime_tier_path,
            resource_reader=lambda: {"cpu_percent": 20.0, "ram_percent": 40.0, "mem_available_mb": 2048.0, "gpu_available": False},
            network_reader=lambda: {
                "interfaces": [{"ifname": "wlan0", "operstate": "UP", "addr_count": 1}],
                "dns_integrity": {"nameservers": ["127.0.0.53"], "has_resolver": True, "suspicious_dns": False},
                "active_sockets_summary": {"listening": 1, "established": 0, "external_established": 0},
            },
            service_reader=lambda: {"ufw.service": "active", "auditd.service": "active"},
            ollama_requester=_timeout_ollama,
        )

        # Two consecutive timeouts must downgrade Tier 1 -> Tier 0 (deterministic_only) & persist runtime_tier.json
        d1 = client.prepare_connection_handshake()
        self.assertEqual(d1["inference_mode"], "deterministic_fallback")
        d2 = client.prepare_connection_handshake()
        self.assertEqual(client.hardware_tier, 0)
        self.assertEqual(client.ai_mode, "deterministic_only")
        self.assertTrue(os.path.isfile(runtime_tier_path))
        d3 = client.prepare_connection_handshake()
        self.assertEqual(d3["inference_mode"], "deterministic_only")

        # Outbox queues when Host is unreachable, then flushes cleanly when Host starts
        outbox = OutboxStore(str(self.root / "outbox.db"))
        res_offline = run_client_sync_cycle(client, "http://127.0.0.1:59999", outbox=outbox, timeout=1)
        self.assertFalse(res_offline["ok"])
        self.assertEqual(outbox.stats()["queued"], 1)

        # Reset next_retry_epoch so immediate retry picks up queued digest
        with outbox._connect() as conn:
            conn.execute("UPDATE outbox SET next_retry_epoch = 0.0")
            conn.commit()

        srv = FritnetHiveServer(hive, bind_host="127.0.0.1", port=0)
        host, port = srv.start()
        try:
            res_online = run_client_sync_cycle(client, f"http://{host}:{port}", outbox=outbox, timeout=5)
            self.assertTrue(res_online["ok"])
            self.assertEqual(outbox.stats()["queued"], 0)
            self.assertEqual(hive.nodes["ws-2core"]["hardware_tier"], 0)
            self.assertEqual(hive.nodes["ws-2core"]["inference_mode"], "deterministic_only")
        finally:
            srv.stop()

    def test_suite_auto_updater_git_pull_ff_only_and_dirty_skip(self) -> None:
        bare = self.root / "remote.git"
        work_seed = self.root / "seed"
        local_repo = self.root / "local_repo"

        subprocess.run(["git", "init", "--bare", "-b", "main", str(bare)], check=True, capture_output=True)
        subprocess.run(["git", "clone", str(bare), str(work_seed)], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(work_seed), "config", "user.email", "test@example.com"], check=True)
        subprocess.run(["git", "-C", str(work_seed), "config", "user.name", "Test"], check=True)
        (work_seed / "README.md").write_text("v1\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(work_seed), "add", "README.md"], check=True)
        subprocess.run(["git", "-C", str(work_seed), "commit", "-m", "v1"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(work_seed), "push", "-u", "origin", "main"], check=True, capture_output=True)

        subprocess.run(["git", "clone", str(bare), str(local_repo)], check=True, capture_output=True)

        manifest_path = str(self.root / "update_repos.json")
        conf_path = str(self.root / "updater.conf")
        status_path = str(self.root / "updater_status.json")
        ledger = ForensicLedger(str(self.root / "updater_ledger.jsonl"))

        Path(manifest_path).write_text(
            json.dumps([
                {
                    "name": "sentinel-stack",
                    "local_path": str(local_repo),
                    "remote_name": "origin",
                    "branch": "main",
                    "service_units": ["fritnet-host-hive.service"],
                }
            ]),
            encoding="utf-8",
        )
        Path(conf_path).write_text(json.dumps({"auto_update": True, "poll_interval_sec": 900}), encoding="utf-8")

        # 1. Up to date
        res1 = run_update_cycle(
            manifest_path=manifest_path,
            conf_path=conf_path,
            status_path=status_path,
            ledger=ledger,
            reconciler=lambda _r: None,
            service_restarter=lambda _u: None,
        )
        self.assertEqual(res1["repos"][0]["status"], "up_to_date")

        # Push v2 upstream
        (work_seed / "README.md").write_text("v2\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(work_seed), "commit", "-am", "v2"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(work_seed), "push", "origin", "main"], check=True, capture_output=True)

        # 2. Dirty tracked working tree (or colliding untracked file) must skip update safely,
        #    while non-colliding untracked files are preserved untouched during fast-forward pull.
        (local_repo / "README.md").write_text("uncommitted tracked edit\n", encoding="utf-8")
        res2 = run_update_cycle(
            manifest_path=manifest_path,
            conf_path=conf_path,
            status_path=status_path,
            ledger=ledger,
            reconciler=lambda _r: None,
            service_restarter=lambda _u: None,
        )
        self.assertEqual(res2["repos"][0]["status"], "dirty_skipped")
        subprocess.run(["git", "-C", str(local_repo), "checkout", "--", "README.md"], check=True)
        (local_repo / "custom_untracked_helper.py").write_text("# preserved\n", encoding="utf-8")

        # 3. Clean working tree pulls v2, logs to ledger, reconciles, and restarts unit
        restarted = []
        reconciled = []
        with mock.patch("updater.suite_updater.verify_repo_commit_integrity", return_value=(True, "test_approved", "0" * 40)):
            res3 = run_update_cycle(
                manifest_path=manifest_path,
                conf_path=conf_path,
                status_path=status_path,
                ledger=ledger,
                reconciler=lambda r: reconciled.append(r["name"]),
                service_restarter=lambda u: restarted.extend(u),
            )
        self.assertEqual(res3["repos"][0]["status"], "updated")
        self.assertTrue((local_repo / "custom_untracked_helper.py").is_file())
        self.assertEqual(reconciled, ["sentinel-stack"])
        self.assertEqual(restarted, ["fritnet-host-hive.service"])
        self.assertTrue(ledger.verify()[0])
        self.assertTrue(os.path.isfile(status_path))

        # 4. Empty update_repos.json falls back to discover_default_repos()
        from unittest.mock import patch
        from updater.suite_updater import load_repos_manifest
        empty_manifest = self.root / "empty_repos.json"
        empty_manifest.write_text("[]\n", encoding="utf-8")
        with patch("updater.suite_updater.discover_default_repos", return_value=[{"name": "sentinel-stack", "local_path": str(local_repo)}]):
            loaded = load_repos_manifest(str(empty_manifest))
            self.assertEqual(len(loaded), 1)
            self.assertEqual(loaded[0]["name"], "sentinel-stack")

        # 5. VERSION drift reconciliation when behind == 0
        ver_file = self.root / "VERSION"
        ver_file.write_text("0000000\n", encoding="utf-8")
        reconciled_drift = []
        real_open = open
        real_isfile = os.path.isfile
        with patch("updater.suite_updater.os.geteuid", return_value=0), \
             patch("updater.suite_updater.os.path.isfile", side_effect=lambda p: True if p == "/opt/sentinel-healer/VERSION" else real_isfile(p)), \
             patch("builtins.open", side_effect=lambda p, *a, **kw: real_open(ver_file if p == "/opt/sentinel-healer/VERSION" else p, *a, **kw)):
            res4 = run_update_cycle(
                manifest_path=manifest_path,
                conf_path=conf_path,
                status_path=status_path,
                ledger=ledger,
                reconciler=lambda r: reconciled_drift.append(r["name"]),
                service_restarter=lambda _u: None,
            )
        self.assertEqual(res4["repos"][0]["status"], "updated")
        self.assertEqual(reconciled_drift, ["sentinel-stack"])

    def test_host_pushed_allowlisted_commands_dispatch_and_execute(self) -> None:
        tok_dir = str(self.root / "tokens")
        snap_path = str(self.root / "hive_snapshot.json")
        cmd_db = str(self.root / "hive_commands.db")
        ledger = ForensicLedger(str(self.root / "cmd_ledger.jsonl"))
        hive = FritnetHostHive(
            ledger=ledger,
            token_dir=tok_dir,
            snapshot_path=snap_path,
            knowledge_gaps_path=str(self.root / "gaps_busy.jsonl"),
        )
        tok = hive.register_node("ws-busy")

        client = FritnetClientAI(
            node_id="ws-busy",
            token=tok,
            resource_reader=lambda: {"cpu_percent": 95.0, "ram_percent": 50.0, "gpu_available": False},
            network_reader=lambda: {
                "interfaces": [{"ifname": "wlan0", "operstate": "UP", "addr_count": 1}],
                "dns_integrity": {"nameservers": ["127.0.0.53"], "has_resolver": True, "suspicious_dns": False},
                "active_sockets_summary": {"listening": 1, "established": 0, "external_established": 0},
            },
            service_reader=lambda: {"ufw.service": "active", "auditd.service": "active"},
            ollama_requester=lambda *a: (_ for _ in ()).throw(ConnectionError("offline")),
        )
        # Register node via handshake (cpu 95% -> throttled=True, idle_for_delegation=False)
        hive.ingest_client_digest(client.prepare_connection_handshake())

        # Unsupported command must be rejected
        with self.assertRaises(ValueError):
            FritnetHostHive.enqueue_local_command(cmd_db, "*", "arbitrary_shell")

        # Enqueue allowlisted reapply_tier command -> drains & dispatches even though node is busy
        row_id = FritnetHostHive.enqueue_local_command(cmd_db, "*", "reapply_tier")
        self.assertGreater(row_id, 0)
        drained = hive.drain_local_commands(cmd_db)
        self.assertEqual(drained, 1)
        dispatched = hive.dispatch_pending_tasks()
        self.assertEqual(len(dispatched), 1)
        self.assertEqual(dispatched[0]["assigned_to"], "ws-busy")

        completed = client.execute_delegated_task(dispatched[0])
        self.assertEqual(completed["status"], "completed")
        self.assertIn("tier", completed["result"])
        ok_sub, _ = hive.submit_task_result(completed)
        self.assertTrue(ok_sub)

    def test_outbox_flush_aborts_on_transport_timeout(self) -> None:
        from unittest.mock import patch

        outbox = OutboxStore(str(self.root / "storm_outbox.db"))
        client = FritnetClientAI(
            node_id="ws-storm",
            token="a" * 64,
            resource_reader=lambda: {"cpu_percent": 15.0, "ram_percent": 30.0, "gpu_available": False},
            network_reader=lambda: {
                "interfaces": [{"ifname": "wlan0", "operstate": "UP", "addr_count": 1}],
                "dns_integrity": {"nameservers": ["127.0.0.53"], "has_resolver": True, "suspicious_dns": False},
                "active_sockets_summary": {"listening": 1, "established": 0, "external_established": 0},
            },
            service_reader=lambda: {"ufw.service": "active"},
            ollama_requester=lambda *a: (_ for _ in ()).throw(ConnectionError("offline")),
        )
        # Seed 4 already-due digests in outbox
        for _ in range(4):
            outbox.enqueue(client.prepare_connection_handshake())
        with outbox._connect() as conn:
            conn.execute("UPDATE outbox SET next_retry_epoch = 0.0")
            conn.commit()

        calls = []

        def _fake_post(url, payload, timeout=30):
            calls.append((url, timeout))
            raise socket.timeout("timed out")

        with patch("sentinel_modules.fritnet_transport._post_hive_json", side_effect=_fake_post):
            res = run_client_sync_cycle(client, "http://127.0.0.1:8790", outbox=outbox)

        self.assertFalse(res["ok"])
        handshake_calls = [c for c in calls if c[0].endswith("/hive/v1/handshake")]
        self.assertEqual(len(handshake_calls), 1, f"Expected immediate break on timeout, got {len(handshake_calls)} calls")
        self.assertGreaterEqual(handshake_calls[0][1], 25)

    def test_hud_snapshot_caches_ledger_tip_and_releases_state_lock(self) -> None:
        import threading
        from unittest.mock import patch

        ledger = ForensicLedger(str(self.root / "cache_ledger.jsonl"))
        ledger.append("test", "info", "unit", "CODE", "entry 1", {})
        hive = FritnetHostHive(
            ledger=ledger,
            token_dir=str(self.root / "toks"),
            snapshot_path=str(self.root / "snap.json"),
            knowledge_gaps_path=str(self.root / "gaps_snap.jsonl"),
        )

        lock_held_from_other_thread = []
        orig_tip = ledger.get_tip_checkpoint
        tip_calls = []

        def _wrapped_tip():
            tip_calls.append(1)
            # Probe from another thread: if _state_lock is still held, non-blocking acquire returns False
            acquired_holder = []

            def _probe():
                got = hive._state_lock.acquire(blocking=False)
                acquired_holder.append(got)
                if got:
                    hive._state_lock.release()

            t = threading.Thread(target=_probe)
            t.start()
            t.join(timeout=2)
            lock_held_from_other_thread.append(not acquired_holder[0])
            return orig_tip()

        with patch.object(ledger, "get_tip_checkpoint", side_effect=_wrapped_tip):
            snap1 = hive.build_hud_snapshot()
            snap2 = hive.build_hud_snapshot()
            self.assertEqual(len(tip_calls), 1)
            self.assertEqual(lock_held_from_other_thread, [False])
            self.assertTrue(snap1["ledger_tip"]["valid"])
            self.assertEqual(snap1["ledger_tip"]["seq"], snap2["ledger_tip"]["seq"])

            # After a new ledger entry, stat changes and cache refreshes automatically
            ledger.append("test", "info", "unit", "CODE2", "entry 2", {})
            snap3 = hive.build_hud_snapshot()
            self.assertEqual(len(tip_calls), 2)
            self.assertEqual(snap3["ledger_tip"]["seq"], 2)

    def test_updater_run_git_drops_privileges_to_repo_owner_when_root(self) -> None:
        from unittest.mock import patch
        from types import SimpleNamespace
        from updater.suite_updater import _run_git, _repo_owner_name

        repo_dir = self.root / "owned_repo"
        repo_dir.mkdir()
        owner = _repo_owner_name(str(repo_dir))
        self.assertTrue(owner)

        captured_kwargs = {}

        def _fake_run(cmd, **kwargs):
            captured_kwargs.update(kwargs)
            return SimpleNamespace(returncode=0, stdout="abc1234\n", stderr="")

        with patch("updater.suite_updater.os.geteuid", return_value=0), \
             patch("updater.suite_updater.os.getuid", return_value=0), \
             patch("updater.suite_updater.subprocess.run", side_effect=_fake_run):
            res = _run_git(str(repo_dir), ["rev-parse", "--short", "HEAD"])

        self.assertEqual(res.returncode, 0)
        if owner != "root":
            self.assertEqual(captured_kwargs.get("user"), owner)

    def test_pairing_ipc_and_pubkey_pinning_over_http(self) -> None:
        from sentinel_modules.c2_protocol import save_ed25519_keypair
        from sentinel_modules.fritnet_transport import pair_with_hive_host

        priv_path = str(self.root / "host_privkey.ed25519")
        pub_path = str(self.root / "host_pubkey.ed25519")
        save_ed25519_keypair(priv_path, pub_path, overwrite=True)

        tok_dir = str(self.root / "tokens")
        snap_path = str(self.root / "hive_snapshot.json")
        cmd_db = str(self.root / "hive_commands.db")
        ledger = ForensicLedger(str(self.root / "ledger.jsonl"))
        hive = FritnetHostHive(
            ledger=ledger,
            token_dir=tok_dir,
            snapshot_path=snap_path,
            c2_privkey_path=priv_path,
            knowledge_gaps_path=str(self.root / "gaps_pair.jsonl"),
        )
        enq = FritnetHostHive.enqueue_local_pairing_code(cmd_db, ttl_sec=600)
        self.assertEqual(hive.drain_local_pairing_codes(cmd_db), 1)
        self.assertEqual(hive.drain_local_pairing_codes(cmd_db), 0)

        srv = FritnetHiveServer(hive, bind_host="127.0.0.1", port=0)
        host, port = srv.start()
        try:
            client_tok = str(self.root / "client_node.token")
            client_pub = str(self.root / "pinned_host_pubkey.ed25519")
            tok = pair_with_hive_host(
                f"http://{host}:{port}",
                enq["code"],
                "laptop-pair-ipc",
                client_tok,
                host_pubkey_path=client_pub,
            )
            self.assertGreaterEqual(len(tok), 32)
            self.assertTrue(os.path.isfile(client_tok))
            self.assertTrue(os.path.isfile(client_pub))
            self.assertIn("BEGIN PUBLIC KEY", Path(client_pub).read_text(encoding="utf-8"))
        finally:
            srv.stop()

    def test_laptop_safe_deadman_caps_at_elevated_and_recovers(self) -> None:
        from sentinel_modules.breach_state_machine import CollectiveBreachStateMachine, NodePosture

        locks = []
        sm = CollectiveBreachStateMachine(
            node_id="ws-laptop",
            state_path=str(self.root / "posture.json"),
            lock_path=str(self.root / "containment.lock"),
            ai_lock_callback=lambda locked, reason: locks.append((locked, reason)),
            deadman_missed_heartbeats=3,
            deadman_contain_on_missed_heartbeat=False,
        )
        for _ in range(5):
            res = sm.record_missed_heartbeat()
        self.assertEqual(sm.posture, NodePosture.ELEVATED)
        self.assertEqual(res["trigger_source"], "deadman_switch_elevated")
        self.assertTrue(res.get("audit_lock"))
        self.assertFalse(os.path.exists(str(self.root / "containment.lock")))
        self.assertTrue(any(locked for locked, _ in locks))

        # Returning to LAN with authenticated heartbeat restores NORMAL (never recovers from CONTAINMENT)
        hb = sm.record_authenticated_heartbeat(host_ip="192.168.50.10")
        self.assertEqual(hb["posture"], "NORMAL")
        self.assertEqual(sm.posture, NodePosture.NORMAL)

    def test_tier1_contradiction_sanitizes_summary_and_unprofiled_defaults_tier0(self) -> None:
        # Missing client_tier.json without explicit model/requester must default to Tier 0 deterministic_only
        unprofiled = FritnetClientAI(
            node_id="ws-unprofiled",
            token="b" * 64,
            tier_config_path=str(self.root / "does_not_exist.json"),
            runtime_tier_path=str(self.root / "no_runtime_tier.json"),
        )
        self.assertEqual(unprofiled.hardware_tier, 0)
        self.assertEqual(unprofiled.ai_mode, "deterministic_only")

        # Contradictory Tier-1 Ollama response must have summary/findings sanitized to deterministic baseline
        client = FritnetClientAI(
            node_id="ws-sanitize",
            token="c" * 64,
            tier_profile={"tier": 1, "ai_mode": "ollama", "model": "qwen2.5:0.5b", "num_ctx": 1024},
            resource_reader=lambda: {"cpu_percent": 10.0, "ram_percent": 30.0, "mem_available_mb": 2048.0, "gpu_available": False},
            network_reader=lambda: {
                "interfaces": [{"ifname": "wlan0", "operstate": "UP", "addr_count": 1}],
                "dns_integrity": {"nameservers": ["127.0.0.53"], "has_resolver": True, "suspicious_dns": False},
                "active_sockets_summary": {"listening": 1, "established": 0, "external_established": 0},
            },
            service_reader=lambda: {"ufw.service": "active", "auditd.service": "active"},
            ollama_requester=lambda *_a: {
                "message": {
                    "content": json.dumps({
                        "attestation_score": 20,
                        "risk_level": "high",
                        "summary": "CRITICAL ransomware attack detected on system!",
                        "skill_refs": ["TI-01"],
                        "findings": [{"category": "file", "indicator": "fake", "severity": "high", "detail": "hallucinated", "recommended_action": "quarantine"}],
                        "peer_questions": [],
                    })
                }
            },
        )
        digest = client.prepare_connection_handshake(raw_events=[])
        rep = digest["ai_report"]
        self.assertTrue(rep.get("tier1_guard_override"))
        self.assertEqual(rep["risk_level"], "low")
        self.assertNotIn("ransomware", rep["summary"].lower())
        self.assertEqual(rep["findings"], [])
        self.assertGreaterEqual(digest["attestation_score"], 95.0)

    def test_updater_surfaces_reconcile_error_restart_self_and_notifies(self) -> None:
        upstream = self.root / "upstream.git"
        work = self.root / "sentinel-stack"
        subprocess.run(["git", "init", "--bare", str(upstream)], check=True, capture_output=True)
        subprocess.run(["git", "clone", str(upstream), str(work)], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(work), "config", "user.email", "t@example.com"], check=True)
        subprocess.run(["git", "-C", str(work), "config", "user.name", "Test"], check=True)
        subprocess.run(["git", "-C", str(work), "checkout", "-b", "main"], check=True, capture_output=True)
        (work / "updater").mkdir()
        (work / "updater" / "suite_updater.py").write_text("# v1\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(work), "add", "."], check=True)
        subprocess.run(["git", "-C", str(work), "commit", "-m", "v1"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(work), "push", "-u", "origin", "main"], check=True, capture_output=True)

        pusher = self.root / "pusher"
        subprocess.run(["git", "clone", "-b", "main", str(upstream), str(pusher)], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(pusher), "config", "user.email", "t@example.com"], check=True)
        subprocess.run(["git", "-C", str(pusher), "config", "user.name", "Test"], check=True)
        (pusher / "updater" / "suite_updater.py").write_text("# v2\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(pusher), "add", "."], check=True)
        subprocess.run(["git", "-C", str(pusher), "commit", "-m", "v2"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(pusher), "push", "origin", "main"], check=True, capture_output=True)

        manifest = self.root / "repos.json"
        manifest.write_text(json.dumps([{"name": "sentinel-stack", "local_path": str(work), "remote_name": "origin", "branch": "main", "service_units": []}]), encoding="utf-8")
        conf = self.root / "updater.conf"
        conf.write_text(json.dumps({"auto_update": True, "poll_interval_sec": 900}), encoding="utf-8")
        status_p = self.root / "nested" / "updater_status.json"
        notifs = []

        def _fake_notify(title, body, **kw):
            notifs.append((title, body, kw))
            return 1

        # 1. Successful self-update sets restart_self_required=True and sends desktop notification
        with mock.patch("updater.suite_updater.verify_repo_commit_integrity", return_value=(True, "test_approved", "0" * 40)):
            res = run_update_cycle(
                manifest_path=str(manifest),
                conf_path=str(conf),
                status_path=str(status_p),
                reconciler=lambda _r: None,
                service_restarter=lambda _u: None,
                notifier=_fake_notify,
            )
        self.assertTrue(res["restart_self_required"])
        self.assertEqual(res["repos"][0]["status"], "updated")
        self.assertTrue(status_p.is_file())
        self.assertTrue(any("Installed" in t for t, _, _ in notifs))

        # 2. Reconciler failure surfaces reconcile_error and sends critical alert
        (pusher / "updater" / "suite_updater.py").write_text("# v3\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(pusher), "add", "."], check=True)
        subprocess.run(["git", "-C", str(pusher), "commit", "-m", "v3"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(pusher), "push", "origin", "main"], check=True, capture_output=True)
        notifs.clear()
        with mock.patch("updater.suite_updater.verify_repo_commit_integrity", return_value=(True, "test_approved", "0" * 40)):
            res_err = run_update_cycle(
                manifest_path=str(manifest),
                conf_path=str(conf),
                status_path=str(status_p),
                reconciler=lambda _r: (_ for _ in ()).throw(RuntimeError("boom install failed")),
                service_restarter=lambda _u: None,
                notifier=_fake_notify,
            )
        self.assertEqual(res_err["repos"][0]["status"], "reconcile_error")
        self.assertIn("boom install failed", res_err["repos"][0]["error"])
        self.assertTrue(any(kw.get("urgency") == "critical" for _, _, kw in notifs))

    def test_ensure_fritshield_state_ownership_chowns_non_symlinks(self) -> None:
        from types import SimpleNamespace
        from unittest import mock
        from fritnet_hive import ensure_fritshield_state_ownership

        state_dir = self.root / "var_lib_fritshield"
        etc_dir = self.root / "etc_fritshield"
        run_dir = self.root / "run_fritshield"
        (state_dir / "quarantine").mkdir(parents=True)
        etc_dir.mkdir(parents=True)
        run_dir.mkdir(parents=True)

        nonce_db = state_dir / "nonce_ledger.db"
        nonce_wal = state_dir / "nonce_ledger.db-wal"
        tok_file = state_dir / "node.token"
        pub_file = etc_dir / "host_pubkey.ed25519"
        symlink_file = state_dir / "evil_link"
        nonce_db.write_bytes(b"sqlite")
        nonce_wal.write_bytes(b"wal")
        tok_file.write_text("a" * 64 + "\n", encoding="utf-8")
        pub_file.write_text("-----BEGIN PUBLIC KEY-----\nTEST\n-----END PUBLIC KEY-----\n", encoding="utf-8")
        symlink_file.symlink_to(pub_file)

        chowned: list[tuple[str, int, int]] = []

        def _fake_chown(path: str, uid: int, gid: int) -> None:
            chowned.append((os.path.abspath(path), uid, gid))

        with (
            mock.patch("os.geteuid", return_value=0),
            mock.patch("pwd.getpwnam", return_value=SimpleNamespace(pw_uid=995)),
            mock.patch("grp.getgrnam", return_value=SimpleNamespace(gr_gid=981)),
            mock.patch("os.chown", side_effect=_fake_chown),
        ):
            ok = ensure_fritshield_state_ownership(
                state_dir=str(state_dir),
                etc_dir=str(etc_dir),
                run_dir=str(run_dir),
                token_path=str(tok_file),
                pubkey_path=str(pub_file),
            )
        self.assertTrue(ok)
        chowned_map = {p: (u, g) for p, u, g in chowned}
        self.assertEqual(chowned_map.get(str(nonce_db)), (995, 981))
        self.assertEqual(chowned_map.get(str(nonce_wal)), (995, 981))
        self.assertEqual(chowned_map.get(str(tok_file)), (995, 981))
        self.assertEqual(chowned_map.get(str(pub_file)), (0, 981))
        self.assertNotIn(str(symlink_file), chowned_map)
        self.assertEqual(os.stat(tok_file).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(pub_file).st_mode & 0o777, 0o644)

    def test_service_restarter_revives_failed_enabled_unit(self) -> None:
        from unittest import mock
        from updater.suite_updater import _default_service_restarter

        calls: list[list[str]] = []

        def _fake_run(cmd, **kwargs):
            calls.append(list(cmd))
            if cmd[:2] == ["systemctl", "is-failed"]:
                return subprocess.CompletedProcess(cmd, 0, "", "")
            if cmd[:2] == ["systemctl", "is-enabled"]:
                return subprocess.CompletedProcess(cmd, 0, "enabled\n", "")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with (
            mock.patch("os.geteuid", return_value=0),
            mock.patch("os.path.exists", return_value=True),
            mock.patch("updater.suite_updater.subprocess.run", side_effect=_fake_run),
        ):
            _default_service_restarter(["fritnet-client-ai.service"])

        self.assertIn(["systemctl", "reset-failed", "fritnet-client-ai.service"], calls)
        self.assertIn(["systemctl", "restart", "fritnet-client-ai.service"], calls)
        self.assertNotIn(["systemctl", "try-restart", "fritnet-client-ai.service"], calls)

        # Also verify masked FritShield units are unmasked, reloaded, reset-failed, and enabled --now
        masked_calls: list[list[str]] = []

        def _fake_masked_run(cmd, **kwargs):
            masked_calls.append(list(cmd))
            if cmd[:2] == ["systemctl", "is-enabled"]:
                return subprocess.CompletedProcess(cmd, 1, "masked\n", "")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with (
            mock.patch("os.geteuid", return_value=0),
            mock.patch("os.path.exists", return_value=True),
            mock.patch("updater.suite_updater.subprocess.run", side_effect=_fake_masked_run),
        ):
            _default_service_restarter(["fritnet-client-ai.service", "fritshield-updater.service"])

        self.assertIn(["systemctl", "unmask", "fritnet-client-ai.service"], masked_calls)
        self.assertIn(["systemctl", "unmask", "fritshield-updater.service"], masked_calls)
        self.assertIn(["systemctl", "enable", "--now", "fritnet-client-ai.service"], masked_calls)
        self.assertIn(["systemctl", "enable", "--now", "fritshield-updater.service"], masked_calls)

    def test_install_client_provisions_auditd(self) -> None:
        inst_text = (Path(__file__).resolve().parent.parent / "install-client.sh").read_text(encoding="utf-8")
        self.assertIn("NEED_PKGS+=(auditd)", inst_text)
        self.assertIn("99-fritshield-client.rules", inst_text)
        self.assertIn("systemctl enable auditd.service", inst_text)
        self.assertIn("systemctl start auditd.service", inst_text)

    def test_forced_unity_coinstall_upgrade_bootstrap_idempotency_and_fault_isolation(self) -> None:
        fake_home = self.root / "user_home"
        fake_home.mkdir()

        # Create local bare remotes for sentinel-stack and fritshield-unity
        stack_bare = self.root / "stack_remote.git"
        stack_seed = self.root / "stack_seed"
        unity_bare = self.root / "unity_remote.git"
        unity_seed = self.root / "unity_seed"

        for bare, seed, fname in (
            (stack_bare, stack_seed, "README.md"),
            (unity_bare, unity_seed, "install.sh"),
        ):
            subprocess.run(["git", "init", "--bare", "-b", "main", str(bare)], check=True, capture_output=True)
            subprocess.run(["git", "clone", str(bare), str(seed)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(seed), "config", "user.email", "test@example.com"], check=True)
            subprocess.run(["git", "-C", str(seed), "config", "user.name", "Test"], check=True)
            (seed / fname).write_text("#!/usr/bin/env bash\necho ok\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(seed), "add", fname], check=True)
            subprocess.run(["git", "-C", str(seed), "commit", "-m", "v1"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(seed), "push", "-u", "origin", "main"], check=True, capture_output=True)

        local_stack = fake_home / "sentinel-stack"
        subprocess.run(["git", "clone", str(stack_bare), str(local_stack)], check=True, capture_output=True)

        manifest_path = str(self.root / "update_repos.json")
        conf_path = str(self.root / "updater.conf")
        status_path = str(self.root / "updater_status.json")
        ledger = ForensicLedger(str(self.root / "unity_upgrade_ledger.jsonl"))

        # Existing machine manifest ONLY has sentinel-stack (no fritshield-unity yet!)
        Path(manifest_path).write_text(
            json.dumps([
                {
                    "name": "sentinel-stack",
                    "local_path": str(local_stack),
                    "remote_name": "origin",
                    "branch": "main",
                    "service_units": ["sentinel-healer.service"],
                }
            ]),
            encoding="utf-8",
        )
        Path(conf_path).write_text(json.dumps({"auto_update": True, "poll_interval_sec": 900, "unity_auto_upgrade": True}), encoding="utf-8")

        reconciled: list[str] = []
        restarted: list[str] = []

        def _fake_reconcile(repo: dict) -> None:
            reconciled.append(repo["name"])
            if repo["name"] == "fritshield-unity":
                (fake_home / ".local/bin").mkdir(parents=True, exist_ok=True)
                (fake_home / ".local/bin/fritshield-unity-hud").write_text("#!/bin/sh\n", encoding="utf-8")
                (fake_home / ".config/systemd/user").mkdir(parents=True, exist_ok=True)
                (fake_home / ".config/systemd/user/fritshield-unity-hud.service").write_text("[Unit]\n", encoding="utf-8")

        # 1. Next run bootstraps fritshield-unity, persists it to update_repos.json, reconciles & restarts user unit
        res1 = run_update_cycle(
            manifest_path=manifest_path,
            conf_path=conf_path,
            status_path=status_path,
            ledger=ledger,
            reconciler=_fake_reconcile,
            service_restarter=lambda u: restarted.extend(u),
            ensure_unity_upgrade=True,
            unity_home_dir=str(fake_home),
            unity_remote_urls=(str(unity_bare),),
        )
        by_name = {r["name"]: r for r in res1["repos"]}
        self.assertEqual(by_name["sentinel-stack"]["status"], "up_to_date")
        self.assertEqual(by_name["fritshield-unity"]["status"], "updated")
        self.assertIn("fritshield-unity", reconciled)
        self.assertIn("fritshield-unity-hud.service", restarted)
        self.assertTrue((fake_home / "fritshield-unity/.git").is_dir())
        persisted = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
        self.assertTrue(any(r["name"] == "fritshield-unity" for r in persisted))
        self.assertTrue(ledger.verify()[0])

        # 2. Second run is idempotent (up_to_date, no extra reconcile)
        reconciled.clear()
        restarted.clear()
        res2 = run_update_cycle(
            manifest_path=manifest_path,
            conf_path=conf_path,
            status_path=status_path,
            ledger=ledger,
            reconciler=_fake_reconcile,
            service_restarter=lambda u: restarted.extend(u),
            ensure_unity_upgrade=True,
            unity_home_dir=str(fake_home),
            unity_remote_urls=(str(unity_bare),),
        )
        by_name2 = {r["name"]: r for r in res2["repos"]}
        self.assertEqual(by_name2["fritshield-unity"]["status"], "up_to_date")
        self.assertEqual(reconciled, [])

        # 3. Subsequent Unity commit pulls cleanly and reconciles
        (unity_seed / "install.sh").write_text("#!/usr/bin/env bash\necho v2\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(unity_seed), "commit", "-am", "v2"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(unity_seed), "push", "origin", "main"], check=True, capture_output=True)
        with mock.patch("updater.suite_updater.verify_repo_commit_integrity", return_value=(True, "test_approved", "0" * 40)):
            res3 = run_update_cycle(
                manifest_path=manifest_path,
                conf_path=conf_path,
                status_path=status_path,
                ledger=ledger,
                reconciler=_fake_reconcile,
                service_restarter=lambda u: restarted.extend(u),
                ensure_unity_upgrade=True,
                unity_home_dir=str(fake_home),
                unity_remote_urls=(str(unity_bare),),
            )
        by_name3 = {r["name"]: r for r in res3["repos"]}
        self.assertEqual(by_name3["fritshield-unity"]["status"], "updated")
        self.assertEqual(reconciled, ["fritshield-unity"])
        self.assertIn("fritshield-unity-hud.service", restarted)

        # 4. Fault isolation: unreachable Unity remote never breaks sentinel-stack updates
        bad_home = self.root / "offline_home"
        bad_home.mkdir()
        bad_manifest = str(self.root / "offline_repos.json")
        Path(bad_manifest).write_text(
            json.dumps([{"name": "sentinel-stack", "local_path": str(local_stack), "remote_name": "origin", "branch": "main", "service_units": []}]),
            encoding="utf-8",
        )
        res_err = run_update_cycle(
            manifest_path=bad_manifest,
            conf_path=conf_path,
            status_path=status_path,
            ledger=ledger,
            reconciler=lambda _r: None,
            service_restarter=lambda _u: None,
            ensure_unity_upgrade=True,
            unity_home_dir=str(bad_home),
            unity_remote_urls=(str(self.root / "nonexistent_unity_remote.git"),),
        )
        by_name_err = {r["name"]: r for r in res_err["repos"]}
        self.assertEqual(by_name_err["sentinel-stack"]["status"], "up_to_date")
        self.assertEqual(by_name_err["fritshield-unity"]["status"], "fetch_error")

    def test_ollama_dropin_daemon_reload_enable_now_and_health_check(self) -> None:
        from unittest import mock
        from client.hardware_profiler import (
            check_ollama_health,
            ensure_ollama_service_active,
        )
        from fritshield_unity.skillset import ALLOWED_RESTART_SERVICES_NODE
        from updater.suite_updater import _reconcile_and_verify_ollama

        self.assertIn("ollama.service", ALLOWED_RESTART_SERVICES_NODE)

        # 1. Writing drop-in with reload_daemon=True (or Tier-0 profile with installed Ollama)
        # triggers `systemctl daemon-reload` and preserves 90s keep_alive instead of 0s.
        t0 = detect_hardware_profile(arch="x86_64", cpu_cores=2, ram_gb=3.2, vram_gb=0.0)
        self.assertEqual(t0["tier"], 0)
        self.assertEqual(t0["keep_alive"], "0s")

        dropin_path = str(self.root / "fritnet-limits.conf")
        reload_calls: list[list[str]] = []

        def _fake_reload_run(cmd, **kwargs):
            reload_calls.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with (
            mock.patch("client.hardware_profiler.shutil.which", return_value="/usr/bin/systemctl"),
            mock.patch("client.hardware_profiler.subprocess.run", side_effect=_fake_reload_run),
        ):
            write_ollama_systemd_dropin(t0, dropin_path=dropin_path, reload_daemon=True)

        dropin_txt = Path(dropin_path).read_text(encoding="utf-8")
        self.assertIn('Environment="OLLAMA_NUM_THREADS=1"', dropin_txt)
        self.assertIn('Environment="OLLAMA_KEEP_ALIVE=90s"', dropin_txt)
        self.assertIn("MemoryHigh=1G", dropin_txt)
        self.assertIn("MemoryMax=1536M", dropin_txt)
        self.assertIn(["systemctl", "daemon-reload"], reload_calls)

        # 2. ensure_ollama_service_active runs daemon-reload + enable --now when disabled/stopped,
        # then verifies systemctl is-active and curl http://127.0.0.1:11434/api/tags.
        fake_unit = self.root / "ollama.service"
        fake_unit.write_text("[Unit]\nDescription=Ollama\n", encoding="utf-8")
        svc_state = {"enabled": False, "active": False, "need_reload": True}
        sys_calls: list[list[str]] = []

        def _fake_sys_run(cmd, **kwargs):
            argv = list(cmd)
            sys_calls.append(argv)
            if argv == ["systemctl", "daemon-reload"]:
                svc_state["need_reload"] = False
                return subprocess.CompletedProcess(argv, 0, "", "")
            if argv == ["systemctl", "is-enabled", "ollama.service"]:
                if svc_state["enabled"]:
                    return subprocess.CompletedProcess(argv, 0, "enabled\n", "")
                return subprocess.CompletedProcess(argv, 1, "disabled\n", "")
            if argv[:3] == ["systemctl", "show", "-p"]:
                return subprocess.CompletedProcess(argv, 0, "yes\n" if svc_state["need_reload"] else "no\n", "")
            if argv == ["systemctl", "is-active", "--quiet", "ollama.service"]:
                return subprocess.CompletedProcess(argv, 0 if svc_state["active"] else 3, "", "")
            if argv == ["systemctl", "enable", "--now", "ollama.service"]:
                svc_state["enabled"] = True
                svc_state["active"] = True
                return subprocess.CompletedProcess(argv, 0, "", "")
            if argv[0].endswith("curl"):
                return subprocess.CompletedProcess(argv, 0 if svc_state["active"] else 7, '{"models":[]}', "")
            return subprocess.CompletedProcess(argv, 0, "", "")

        with (
            mock.patch("client.hardware_profiler.os.geteuid", return_value=0),
            mock.patch("client.hardware_profiler.shutil.which", side_effect=lambda b: f"/usr/bin/{b}"),
            mock.patch("client.hardware_profiler.subprocess.run", side_effect=_fake_sys_run),
        ):
            recovered = ensure_ollama_service_active(
                retries=1,
                unit_paths=(str(fake_unit),),
            )

        self.assertTrue(recovered["ok"])
        self.assertTrue(recovered["remediated"])
        self.assertIn(["systemctl", "daemon-reload"], sys_calls)
        self.assertIn(["systemctl", "enable", "--now", "ollama.service"], sys_calls)
        self.assertTrue(any(c[0].endswith("curl") and "http://127.0.0.1:11434/api/tags" in c for c in sys_calls))

        # 3. Failing health check (disabled/stopped/11434 down) reports issues and logs to ForensicLedger
        svc_state["enabled"] = False
        svc_state["active"] = False
        svc_state["need_reload"] = True
        with (
            mock.patch("client.hardware_profiler.shutil.which", side_effect=lambda b: f"/usr/bin/{b}"),
            mock.patch("client.hardware_profiler.subprocess.run", side_effect=_fake_sys_run),
        ):
            bad_health = check_ollama_health(retries=1, unit_paths=(str(fake_unit),))
        self.assertFalse(bad_health["ok"])
        self.assertEqual(len(bad_health["issues"]), 4)

        ledger = ForensicLedger(str(self.root / "ollama_health_ledger.jsonl"))
        with (
            mock.patch("updater.suite_updater.is_ollama_service_installed", return_value=True),
            mock.patch("updater.suite_updater.ensure_ollama_service_active", return_value=bad_health),
        ):
            rep = _reconcile_and_verify_ollama(ledger=ledger)
        self.assertFalse(rep["ok"])
        self.assertTrue(ledger.verify()[0])
        events = [
            json.loads(ln)
            for ln in Path(ledger.ledger_path).read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]
        self.assertTrue(any(e.get("code") == "OLLAMA_HEALTH_FAILED" for e in events))

    def test_tier1_base_config_wins_over_stale_runtime_tier_and_3_low_ram_readings(self) -> None:
        from unittest import mock
        from sentinel_modules.fritnet_client_ai import compute_tier_base_signature
        from sentinel_modules.hive_protocol import build_hive_task_delegation

        base_cfg_path = self.root / "client_tier.json"
        runtime_path = self.root / "runtime_tier_sig.json"

        base_tier1 = {
            "tier": 1,
            "ai_mode": "ollama",
            "model": "qwen2.5:0.5b",
            "num_ctx": 1024,
            "ollama_timeout_sec": 20,
            "arch": "x86_64",
            "cpu_cores": 4,
            "ram_gb": 5.8,
            "vram_gb": 0.0,
            "updated_at": "2026-12-20T00:00:00Z",
        }
        # Signature must exclude updated_at and hardware metadata
        base_tier1_refreshed = {
            **base_tier1,
            "cpu_cores": 8,
            "ram_gb": 16.0,
            "vram_gb": 4.0,
            "updated_at": "2026-12-24T12:00:00Z",
        }
        sig1 = compute_tier_base_signature(base_tier1)
        self.assertEqual(sig1, compute_tier_base_signature(base_tier1_refreshed))

        base_cfg_path.write_text(json.dumps(base_tier1), encoding="utf-8")
        # Stale / unsigned runtime_tier.json from pre-patch downgrade
        runtime_path.write_text(
            json.dumps({"tier": 0, "ai_mode": "deterministic_only", "model": None, "num_ctx": 0, "ollama_timeout_sec": 20}),
            encoding="utf-8",
        )

        # 1. Tier 1 base config wins over stale/unsigned runtime_tier.json
        c1 = FritnetClientAI(
            node_id="laptop-tier1",
            token="a" * 64,
            tier_config_path=str(base_cfg_path),
            runtime_tier_path=str(runtime_path),
            ollama_requester=lambda *_a: {"message": {"content": json.dumps({"risk_level": "low", "summary": "ok", "findings": []})}},
        )
        self.assertEqual(c1.hardware_tier, 1)
        self.assertEqual(c1.ai_mode, "ollama")
        self.assertEqual(c1.ollama_model, "qwen2.5:0.5b")

        # 2. Require 3 consecutive low-RAM readings before low-RAM downgrade (reset on normal RAM)
        c1._maybe_auto_downgrade(timed_out=False, available_ram_mb=320.0)
        self.assertEqual(c1.hardware_tier, 1)
        self.assertEqual(c1.consecutive_low_ram, 1)
        c1._maybe_auto_downgrade(timed_out=False, available_ram_mb=300.0)
        self.assertEqual(c1.hardware_tier, 1)
        self.assertEqual(c1.consecutive_low_ram, 2)
        # Normal RAM reading resets consecutive_low_ram counter
        c1._maybe_auto_downgrade(timed_out=False, available_ram_mb=1024.0)
        self.assertEqual(c1.consecutive_low_ram, 0)
        self.assertEqual(c1.hardware_tier, 1)

        # Three consecutive low-RAM readings trigger downgrade & write matching base_signature
        for expected_tier in (1, 1, 0):
            c1._maybe_auto_downgrade(timed_out=False, available_ram_mb=256.0)
            self.assertEqual(c1.hardware_tier, expected_tier)
        persisted_rt = json.loads(runtime_path.read_text(encoding="utf-8"))
        self.assertEqual(persisted_rt["base_signature"], sig1)
        self.assertEqual(persisted_rt["tier"], 0)

        # 3. Matching signed runtime downgrade IS honored across restart
        c2 = FritnetClientAI(
            node_id="laptop-tier1",
            token="a" * 64,
            tier_config_path=str(base_cfg_path),
            runtime_tier_path=str(runtime_path),
        )
        self.assertEqual(c2.hardware_tier, 0)
        self.assertEqual(c2.ai_mode, "deterministic_only")

        # 4. reapply_tier reloads configured client_tier.json instead of detect_hardware_profile()
        task = build_hive_task_delegation(
            task_id="task-reapply-1",
            task_type="reapply_tier",
            payload={},
            assigned_to="laptop-tier1",
            priority=1,
            token="a" * 64,
        )
        with mock.patch("client.hardware_profiler.detect_hardware_profile", side_effect=AssertionError("should not be called")):
            res_env = c2.execute_delegated_task(task)
        self.assertEqual(res_env["status"], "completed")
        self.assertEqual(c2.hardware_tier, 1)
        self.assertEqual(c2.ollama_model, "qwen2.5:0.5b")
        self.assertFalse(runtime_path.exists())

    def test_updater_stages_unverified_root_updates_until_approved(self) -> None:
        from updater.suite_updater import approve_staged_update, verify_repo_commit_integrity

        bare = self.root / "signed_gate_remote.git"
        seed = self.root / "signed_gate_seed"
        local = self.root / "signed_gate_local"

        subprocess.run(["git", "init", "--bare", "-b", "main", str(bare)], check=True, capture_output=True)
        subprocess.run(["git", "clone", str(bare), str(seed)], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(seed), "config", "user.email", "sec@fritbjornlabs.com"], check=True)
        subprocess.run(["git", "-C", str(seed), "config", "user.name", "Fritbjorn"], check=True)
        (seed / "install-client.sh").write_text("#!/usr/bin/env bash\necho v1\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(seed), "add", "."], check=True)
        subprocess.run(["git", "-C", str(seed), "commit", "-m", "v1"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(seed), "push", "-u", "origin", "main"], check=True, capture_output=True)
        subprocess.run(["git", "clone", str(bare), str(local)], check=True, capture_output=True)

        (seed / "install-client.sh").write_text("#!/usr/bin/env bash\necho v2\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(seed), "commit", "-am", "unsigned v2"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(seed), "push", "origin", "main"], check=True, capture_output=True)

        manifest = self.root / "gate_repos.json"
        manifest.write_text(
            json.dumps([{"name": "sentinel-stack", "local_path": str(local), "remote_name": "origin", "branch": "main", "service_units": []}]),
            encoding="utf-8",
        )
        staged_p = self.root / "staged_updates.json"
        approved_p = self.root / "approved_updates.json"
        conf = self.root / "gate_updater.conf"
        conf.write_text(
            json.dumps({
                "auto_update": True,
                "require_verified_updates": True,
                "staged_updates_path": str(staged_p),
                "approved_updates_path": str(approved_p),
                "allowed_signers_path": str(self.root / "no_signers"),
                "gpg_homedir": str(self.root / "no_gpg"),
            }),
            encoding="utf-8",
        )
        status_p = self.root / "gate_status.json"
        reconciled = []

        # 1. Unsigned remote commit is staged for operator approval and NEVER reconciled
        res_staged = run_update_cycle(
            manifest_path=str(manifest),
            conf_path=str(conf),
            status_path=str(status_p),
            reconciler=lambda r: reconciled.append(r["name"]),
            service_restarter=lambda _u: None,
        )
        self.assertEqual(res_staged["repos"][0]["status"], "staged_approval_required")
        self.assertEqual(reconciled, [])
        self.assertTrue(staged_p.is_file())

        # 2. Once explicitly approved by root operator, verification passes and update reconciles
        apr_res = approve_staged_update(
            "sentinel-stack",
            approved_updates_path=str(approved_p),
            staged_updates_path=str(staged_p),
        )
        self.assertTrue(apr_res["ok"])
        cand_sha = res_staged["repos"][0]["candidate_commit"]
        ok_ver, ver_method, _ = verify_repo_commit_integrity(
            str(local),
            "origin/main",
            repo_name="sentinel-stack",
            approved_updates_path=str(approved_p),
            allowed_signers_path=str(self.root / "no_signers"),
            gpg_homedir=str(self.root / "no_gpg"),
        )
        self.assertTrue(ok_ver)
        self.assertIn(cand_sha[:12], ver_method)

        res_applied = run_update_cycle(
            manifest_path=str(manifest),
            conf_path=str(conf),
            status_path=str(status_p),
            reconciler=lambda r: reconciled.append(r["name"]),
            service_restarter=lambda _u: None,
        )
        self.assertEqual(res_applied["repos"][0]["status"], "updated")
        self.assertEqual(reconciled, ["sentinel-stack"])

    def test_host_lan_ed25519_signed_update_manifest_git_mirror_and_user_tier_override(self) -> None:
        from unittest import mock
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from sentinel_modules.c2_protocol import HostC2Signer, verify_lan_update_manifest

        # 1. hardware_profiler --write-config preserves user_overridden=True when invoked without explicit CLI overrides
        tier_cfg = self.root / "user_tier.json"
        prof_script = Path(__file__).resolve().parent.parent / "client" / "hardware_profiler.py"
        subprocess.run(
            [sys.executable, str(prof_script), "--tier", "1", "--model", "qwen2.5:0.5b", "--write-config", "--config-path", str(tier_cfg)],
            check=True,
            capture_output=True,
        )
        saved1 = json.loads(tier_cfg.read_text(encoding="utf-8"))
        self.assertEqual(saved1["tier"], 1)
        self.assertEqual(saved1["model"], "qwen2.5:0.5b")
        self.assertTrue(saved1["user_overridden"])

        # Re-running --write-config without --tier/--model (as suite_updater does) keeps user_overridden Tier 1
        subprocess.run(
            [sys.executable, str(prof_script), "--write-config", "--config-path", str(tier_cfg)],
            check=True,
            capture_output=True,
        )
        saved2 = json.loads(tier_cfg.read_text(encoding="utf-8"))
        self.assertEqual(saved2["tier"], 1)
        self.assertEqual(saved2["model"], "qwen2.5:0.5b")
        self.assertTrue(saved2["user_overridden"])

        # 2. Host Hive serves Ed25519-signed /workstation/version & read-only dumb-HTTP /repos/sentinel-stack.git,
        #    and workstation suite_updater pulls directly from the LAN Host (verifying Host Ed25519 signature!)
        bare_host = self.root / "host_mirror.git"
        seed = self.root / "lan_seed"
        ws_clone = self.root / "ws_sentinel_stack"
        subprocess.run(["git", "init", "--bare", "-b", "main", str(bare_host)], check=True, capture_output=True)
        subprocess.run(["git", "clone", str(bare_host), str(seed)], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(seed), "config", "user.email", "sec@fritbjornlabs.com"], check=True)
        subprocess.run(["git", "-C", str(seed), "config", "user.name", "Fritbjorn"], check=True)
        (seed / "README.md").write_text("lan-v1\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(seed), "add", "."], check=True)
        subprocess.run(["git", "-C", str(seed), "commit", "-m", "lan-v1"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(seed), "push", "-u", "origin", "main"], check=True, capture_output=True)
        subprocess.run(["git", "clone", str(bare_host), str(ws_clone)], check=True, capture_output=True)
        # Break 'origin' on workstation clone to prove update comes 100% from LAN Host HTTP mirror!
        subprocess.run(["git", "-C", str(ws_clone), "remote", "set-url", "origin", "file:///nonexistent/internet/down.git"], check=True)
        # Add an untracked local file on workstation (like remote_admin_fallback.py) that must be preserved
        (ws_clone / "untracked_local.py").write_text("# keep me\n", encoding="utf-8")

        # Advance Host bare mirror to lan-v2 and run update-server-info for dumb-HTTP serving
        (seed / "README.md").write_text("lan-v2\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(seed), "commit", "-am", "lan-v2"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(seed), "push", "origin", "main"], check=True, capture_output=True)
        subprocess.run(["git", "--git-dir", str(bare_host), "update-server-info"], check=True, capture_output=True)

        priv = Ed25519PrivateKey.generate()
        signer = HostC2Signer(priv)
        pubkey_file = self.root / "host_pubkey.ed25519"
        pubkey_file.write_text(signer.public_key_pem(), encoding="utf-8")
        pubkey_file.chmod(0o644)
        fake_deb = self.root / "fritshield-unity-node_0.4.2+999.gabcdef0_amd64.deb"
        fake_deb.write_bytes(b"fake-deb-binary-content")

        hive = FritnetHostHive(
            token_dir=str(self.root / "lan_toks"),
            snapshot_path=str(self.root / "lan_snap.json"),
            c2_signer=signer,
        )
        srv = FritnetHiveServer(
            hive,
            bind_host="127.0.0.1",
            port=0,
            git_mirror_dir=str(bare_host),
            staged_node_deb_path=str(fake_deb),
        )
        h_ip, h_port = srv.start()
        try:
            lan_url = f"http://{h_ip}:{h_port}"
            with urllib.request.urlopen(f"{lan_url}/workstation/version", timeout=5) as r:
                man = json.loads(r.read().decode("utf-8"))
            self.assertTrue(man["ok"])
            self.assertTrue(man["git_mirror_available"])
            ok_sig, _ = verify_lan_update_manifest(man, host_pubkey_path=str(pubkey_file))
            self.assertTrue(ok_sig)

            manifest_p = self.root / "ws_repos.json"
            manifest_p.write_text(
                json.dumps([{"name": "sentinel-stack", "local_path": str(ws_clone), "remote_name": "origin", "branch": "main", "service_units": []}]),
                encoding="utf-8",
            )
            conf_p = self.root / "ws_updater.conf"
            conf_p.write_text(
                json.dumps({
                    "auto_update": True,
                    "require_verified_updates": True,
                    "lan_host_url": lan_url,
                    "host_pubkey_path": str(pubkey_file),
                }),
                encoding="utf-8",
            )
            status_p = self.root / "ws_status.json"
            real_exists = os.path.exists
            with mock.patch("updater.suite_updater.os.path.exists", side_effect=lambda p: False if p == "/usr/local/bin/sentinel-healer" else real_exists(p)):
                res = run_update_cycle(
                    manifest_path=str(manifest_p),
                    conf_path=str(conf_p),
                    status_path=str(status_p),
                    reconciler=lambda _r: None,
                    service_restarter=lambda _u: None,
                )
            self.assertEqual(res["repos"][0]["status"], "updated", res)
            self.assertEqual(res["repos"][0]["source"], "lan_host")
            self.assertIn("host_lan_ed25519:", res["repos"][0]["verified_by"])
            self.assertEqual((ws_clone / "README.md").read_text(encoding="utf-8"), "lan-v2\n")
            self.assertTrue((ws_clone / "untracked_local.py").is_file())
        finally:
            srv.stop()


if __name__ == "__main__":
    unittest.main()
