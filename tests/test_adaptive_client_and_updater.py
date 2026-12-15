"""Tests for 64-bit hardware profiler, SQLite outbox, auto-downgrade, and suite auto-updater."""

import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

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

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_64bit_arch_gate_and_tier_matrix(self) -> None:
        self.assertEqual(validate_64bit_architecture("x86_64"), "x86_64")
        self.assertEqual(validate_64bit_architecture("aarch64"), "arm64")
        with self.assertRaises(RuntimeError):
            validate_64bit_architecture("i686")

        # Tier 1: 2-core 4GB -> qwen2.5:0.5b, num_threads=1, num_ctx=1024
        t1_low = detect_hardware_profile(arch="x86_64", cpu_cores=2, ram_gb=4.0, vram_gb=0.0)
        self.assertEqual(t1_low["tier"], 1)
        self.assertEqual(t1_low["model"], "qwen2.5:0.5b")
        self.assertEqual(t1_low["num_threads"], 1)
        self.assertEqual(t1_low["num_ctx"], 1024)

        # Tier 1: 2-core 8GB -> qwen2.5:1.5b
        t1_hi = detect_hardware_profile(arch="x86_64", cpu_cores=2, ram_gb=8.0, vram_gb=0.0)
        self.assertEqual(t1_hi["tier"], 1)
        self.assertEqual(t1_hi["model"], "qwen2.5:1.5b")

        # Tier 2: 4-core 8GB -> gemma4-fast, num_ctx=2048
        t2 = detect_hardware_profile(arch="x86_64", cpu_cores=4, ram_gb=8.0, vram_gb=0.0)
        self.assertEqual(t2["tier"], 2)
        self.assertEqual(t2["model"], "gemma4-fast")
        self.assertEqual(t2["num_threads"], 2)
        self.assertEqual(t2["num_ctx"], 2048)

        # Tier 3: GPU >= 6GB -> gemma4-smart
        t3 = detect_hardware_profile(arch="x86_64", cpu_cores=4, ram_gb=8.0, vram_gb=8.0)
        self.assertEqual(t3["tier"], 3)
        self.assertEqual(t3["model"], "gemma4-smart")

        cfg_path = str(self.root / "client_tier.json")
        dropin_path = str(self.root / "fritnet-limits.conf")
        write_tier_config(t1_low, config_path=cfg_path)
        self.assertEqual(stat.S_IMODE(os.stat(cfg_path).st_mode), 0o640)
        write_ollama_systemd_dropin(t1_low, dropin_path=dropin_path)
        self.assertIn("OLLAMA_NUM_THREADS=1", Path(dropin_path).read_text(encoding="utf-8"))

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
        hive = FritnetHostHive(ledger=ledger, token_dir=tok_dir, snapshot_path=snap_path)
        tok = hive.register_node("ws-2core")

        t1 = detect_hardware_profile(arch="x86_64", cpu_cores=2, ram_gb=4.0, vram_gb=0.0)

        def _timeout_ollama(*_a):
            raise socket.timeout("timed out")

        client = FritnetClientAI(
            node_id="ws-2core",
            token=tok,
            tier_profile=t1,
            resource_reader=lambda: {"cpu_percent": 20.0, "ram_percent": 40.0, "gpu_available": False},
            network_reader=lambda: {
                "interfaces": [{"ifname": "wlan0", "operstate": "UP", "addr_count": 1}],
                "dns_integrity": {"nameservers": ["127.0.0.53"], "has_resolver": True, "suspicious_dns": False},
                "active_sockets_summary": {"listening": 1, "established": 0, "external_established": 0},
            },
            service_reader=lambda: {"ufw.service": "active", "auditd.service": "active"},
            ollama_requester=_timeout_ollama,
        )

        # Two consecutive timeouts must downgrade Tier 1 -> Tier 0 (deterministic_only)
        d1 = client.prepare_connection_handshake()
        self.assertEqual(d1["inference_mode"], "deterministic_fallback")
        d2 = client.prepare_connection_handshake()
        self.assertEqual(client.hardware_tier, 0)
        self.assertEqual(client.ai_mode, "deterministic_only")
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

        # 2. Dirty working tree must skip update safely
        (local_repo / "dirty.txt").write_text("uncommitted", encoding="utf-8")
        res2 = run_update_cycle(
            manifest_path=manifest_path,
            conf_path=conf_path,
            status_path=status_path,
            ledger=ledger,
            reconciler=lambda _r: None,
            service_restarter=lambda _u: None,
        )
        self.assertEqual(res2["repos"][0]["status"], "dirty_skipped")
        (local_repo / "dirty.txt").unlink()

        # 3. Clean working tree pulls v2, logs to ledger, reconciles, and restarts unit
        restarted = []
        reconciled = []
        res3 = run_update_cycle(
            manifest_path=manifest_path,
            conf_path=conf_path,
            status_path=status_path,
            ledger=ledger,
            reconciler=lambda r: reconciled.append(r["name"]),
            service_restarter=lambda u: restarted.extend(u),
        )
        self.assertEqual(res3["repos"][0]["status"], "updated")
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
        hive = FritnetHostHive(ledger=ledger, token_dir=tok_dir, snapshot_path=snap_path)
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
        hive = FritnetHostHive(ledger=ledger, token_dir=str(self.root / "toks"), snapshot_path=str(self.root / "snap.json"))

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


if __name__ == "__main__":
    unittest.main()
