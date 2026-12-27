"""End-to-end integration tests for the FritShield / Fritnet Two-Tier Native AI Hive."""

import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sentinel_modules.fritnet_client_ai import FritnetClientAI, calculate_shannon_entropy
from sentinel_modules.fritnet_host_hive import FritnetHostHive
from sentinel_modules.fritnet_transport import (
    FritnetHiveServer,
    build_ufw_hive_commands,
    discover_hive_host,
    pair_with_hive_host,
    run_client_sync_cycle,
)
from sentinel_modules.hive_protocol import (
    ensure_node_token,
    load_node_token,
    validate_client_telemetry_digest,
    validate_hive_task_delegation,
    validate_host_rule_broadcast,
    verify_hive_payload,
)
from sentinel_modules.ledger import ForensicLedger


class TestFritnetTwoTierHive(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.token_dir = os.path.join(self.tmpdir.name, "tokens")
        self.ledger_path = os.path.join(self.tmpdir.name, "forensic_ledger.jsonl")
        self.snapshot_path = os.path.join(self.tmpdir.name, "hive_snapshot.json")
        self.ledger = ForensicLedger(self.ledger_path)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_node_token_0600_and_symlink_rejection(self) -> None:
        tok_path = os.path.join(self.token_dir, "ws01.token")
        tok = ensure_node_token(tok_path)
        self.assertGreaterEqual(len(tok), 64)
        self.assertEqual(stat.S_IMODE(os.stat(tok_path).st_mode), 0o600)
        self.assertEqual(load_node_token(tok_path), tok)

        # Permissive file mode must be rejected
        os.chmod(tok_path, 0o644)
        with self.assertRaises(ValueError):
            load_node_token(tok_path)

        # Symlink must be rejected
        sym_path = os.path.join(self.token_dir, "evil.token")
        os.symlink(tok_path, sym_path)
        with self.assertRaises(ValueError):
            ensure_node_token(sym_path)

    def test_client_non_loopback_ollama_rejected(self) -> None:
        with self.assertRaises(ValueError):
            FritnetClientAI(
                node_id="ws-bad",
                token="a" * 64,
                ollama_url="http://192.168.1.50:11434/api/chat",
            )

    def test_client_pre_connection_ollama_and_deterministic_fallback(self) -> None:
        tok = "b" * 64
        # 1. Healthy workstation with Ollama online
        client_ai = FritnetClientAI(
            node_id="ws-ollama",
            token=tok,
            ollama_url="http://127.0.0.1:11434/api/chat",
            resource_reader=lambda: {"cpu_percent": 15.0, "ram_percent": 30.0, "gpu_available": True},
            network_reader=lambda: {
                "interfaces": [{"ifname": "tailscale0", "operstate": "UP", "addr_count": 2}],
                "dns_integrity": {"nameservers": ["127.0.0.53"], "has_resolver": True, "suspicious_dns": False},
                "active_sockets_summary": {"listening": 3, "established": 2, "external_established": 0},
            },
            service_reader=lambda: {"ufw.service": "active", "auditd.service": "active"},
            ollama_requester=lambda url, payload, timeout: {
                "message": {"content": json.dumps({"attestation_score": 97, "risk_level": "low", "summary": "clean"})}
            },
        )
        digest = client_ai.prepare_connection_handshake(raw_events=[
            {"type": "inotify", "path": "/var/lib/apt/lists/partial/pkg", "severity": "low"},
            {"type": "inotify", "path": "/home/user/.cache/__pycache__/a.pyc", "severity": "low"},
        ])
        ok, msg = validate_client_telemetry_digest(digest)
        self.assertTrue(ok, msg)
        self.assertTrue(verify_hive_payload(digest, tok))
        self.assertEqual(digest["inference_mode"], "ollama")
        self.assertEqual(digest["attestation_score"], 97.0)
        self.assertEqual(digest["noise_filtered_count"], 2)
        self.assertEqual(digest["filtered_events"], [])

        # 2. Throttled workstation -> must skip Ollama and use deterministic fallback without blocking
        called = {"ollama": False}

        def should_not_call(*args):
            called["ollama"] = True
            return {}

        throttled_client = FritnetClientAI(
            node_id="ws-busy",
            token=tok,
            max_cpu_percent=75.0,
            resource_reader=lambda: {"cpu_percent": 92.0, "ram_percent": 40.0, "gpu_available": False},
            network_reader=lambda: {
                "interfaces": [{"ifname": "eth0", "operstate": "UP", "addr_count": 1}],
                "dns_integrity": {"nameservers": [], "has_resolver": False, "suspicious_dns": True},
                "active_sockets_summary": {"listening": 1, "established": 1, "external_established": 1},
            },
            service_reader=lambda: {"ufw.service": "inactive", "auditd.service": "active"},
            ollama_requester=should_not_call,
        )
        fb_digest = throttled_client.prepare_connection_handshake(raw_events=[
            {"type": "inotify", "path": "/tmp/dropper.sh", "signed": False, "entropy": 7.8, "severity": "low"},
        ])
        self.assertFalse(called["ollama"])
        self.assertEqual(fb_digest["inference_mode"], "deterministic_fallback")
        self.assertLess(fb_digest["attestation_score"], 75.0)
        self.assertEqual(len(fb_digest["filtered_events"]), 1)
        self.assertIn("unsigned_temp_script", fb_digest["filtered_events"][0]["reasons"])

    def test_shannon_entropy_calculation(self) -> None:
        self.assertEqual(calculate_shannon_entropy(b""), 0.0)
        self.assertLess(calculate_shannon_entropy(b"A" * 1024), 0.1)
        self.assertGreater(calculate_shannon_entropy(bytes(range(256)) * 4), 7.9)

    def test_end_to_end_multi_client_correlation_rule_propagation_and_task_delegation(self) -> None:
        hive = FritnetHostHive(ledger=self.ledger, token_dir=self.token_dir, snapshot_path=self.snapshot_path)
        tok1 = hive.register_node("node-alpha")
        tok2 = hive.register_node("node-beta")

        client1 = FritnetClientAI(
            node_id="node-alpha",
            token=tok1,
            resource_reader=lambda: {"cpu_percent": 12.0, "ram_percent": 25.0, "gpu_available": True},
            network_reader=lambda: {
                "interfaces": [{"ifname": "wg0", "operstate": "UP", "addr_count": 1}],
                "dns_integrity": {"nameservers": ["127.0.0.53"], "has_resolver": True, "suspicious_dns": False},
                "active_sockets_summary": {"listening": 2, "established": 1, "external_established": 1},
            },
            service_reader=lambda: {"ufw.service": "active", "auditd.service": "active"},
            ollama_requester=lambda *a: (_ for _ in ()).throw(ConnectionError("offline")),
        )
        client2 = FritnetClientAI(
            node_id="node-beta",
            token=tok2,
            resource_reader=lambda: {"cpu_percent": 95.0, "ram_percent": 90.0, "gpu_available": False},
            network_reader=lambda: {
                "interfaces": [{"ifname": "wg0", "operstate": "UP", "addr_count": 1}],
                "dns_integrity": {"nameservers": ["127.0.0.53"], "has_resolver": True, "suspicious_dns": False},
                "active_sockets_summary": {"listening": 2, "established": 1, "external_established": 1},
            },
            service_reader=lambda: {"ufw.service": "active", "auditd.service": "active"},
            ollama_requester=lambda *a: (_ for _ in ()).throw(ConnectionError("offline")),
        )

        shared_hash = "deadbeef" * 8
        c2_ip = "203.0.113.99"

        d1 = client1.prepare_connection_handshake([
            {"type": "file", "path": "/tmp/payload.elf", "sha256": shared_hash, "entropy": 7.6, "severity": "high"},
            {"type": "outbound_socket", "remote_ip": c2_ip, "anomalous": True, "severity": "medium"},
        ])
        ok1, msg1, bcast1 = hive.ingest_client_digest(d1)
        self.assertTrue(ok1, msg1)
        self.assertIsNone(bcast1)

        d2 = client2.prepare_connection_handshake([
            {"type": "file", "path": "/dev/shm/payload.elf", "sha256": shared_hash, "entropy": 7.6, "severity": "high"},
            {"type": "outbound_socket", "remote_ip": c2_ip, "anomalous": True, "severity": "medium"},
        ])
        ok2, msg2, bcast2 = hive.ingest_client_digest(d2)
        self.assertTrue(ok2, msg2)
        self.assertIsNotNone(bcast2)
        valid_b, _ = validate_host_rule_broadcast(bcast2)
        self.assertTrue(valid_b)
        self.assertIn(shared_hash, bcast2["suspicious_hashes"])
        self.assertIn(c2_ip, bcast2["blocked_indicators"])
        self.assertGreaterEqual(len(hive.correlation_alerts), 2)

        # Propagate rule broadcast signed for node-alpha
        signed_for_c1 = hive.sign_broadcast_for_node(bcast2, "node-alpha")
        applied, apply_msg = client1.apply_host_rule_broadcast(signed_for_c1)
        self.assertTrue(applied, apply_msg)
        self.assertIn(shared_hash, client1.suspicious_hashes)

        # Enqueue & dispatch delegation task -> only idle node-alpha should receive it
        task = hive.enqueue_task("hash_lookup", {"hashes": [shared_hash, "0" * 64]})
        dispatched = hive.dispatch_pending_tasks()
        self.assertEqual(len(dispatched), 1)
        self.assertEqual(dispatched[0]["assigned_to"], "node-alpha")
        valid_t, _ = validate_hive_task_delegation(dispatched[0])
        self.assertTrue(valid_t)

        completed = client1.execute_delegated_task(dispatched[0])
        self.assertEqual(completed["status"], "completed")
        self.assertEqual(completed["result"]["matches"], [shared_hash])
        ok_sub, _ = hive.submit_task_result(completed)
        self.assertTrue(ok_sub)

        # Throttled client2 must reject delegated work cleanly
        rejected = client2.execute_delegated_task(
            hive.enqueue_task("hash_lookup", {"hashes": [shared_hash]})
        )
        self.assertEqual(rejected["status"], "rejected")

        # Multi-target scans + HUD snapshot export
        mock_net = MagicMock()
        mock_net.run_cycle.return_value = {"scanned_shares": 2, "anomalies": []}
        hive.run_host_drive_scan(mock_net)
        hive.ingest_website_sentinel_feed({"status": "clean", "checked_files": 42})
        hive.audit_remote_targets(
            [{"name": "wan-node", "host": "198.51.100.10", "port": 443}],
            checker=lambda h, p: (True, "tls_ok"),
        )

        out_path = hive.export_hud_snapshot()
        self.assertTrue(os.path.isfile(out_path))
        with open(out_path, "r", encoding="utf-8") as f:
            snap = json.load(f)
        self.assertEqual(snap["node_count"], 2)
        self.assertEqual(snap["delegation_queue"]["completed"], 1)
        self.assertEqual(snap["website_sentinel"]["status"], "clean")
        self.assertEqual(snap["remote_targets"][0]["detail"], "tls_ok")

        # Forensic ledger must remain cryptographically intact
        ledger_ok, count, ledger_msg = self.ledger.verify()
        self.assertTrue(ledger_ok, ledger_msg)
        self.assertGreaterEqual(count, 3)

    def test_live_http_hive_server_discovery_sync_and_ufw_rules(self) -> None:
        cmds = build_ufw_hive_commands(port=8790, subnets=["192.0.2.0/24"])
        self.assertTrue(any("192.0.2.0/24" in c and "8790" in c for c in cmds))
        self.assertFalse(any("100.64.0.0/10" in c for c in cmds))
        vpn_cmds = build_ufw_hive_commands(port=8790, subnets=["192.0.2.0/24"], include_vpn=True)
        self.assertTrue(any("100.64.0.0/10" in c and "8790" in c for c in vpn_cmds))

        hive = FritnetHostHive(ledger=self.ledger, token_dir=self.token_dir, snapshot_path=self.snapshot_path)
        tok = hive.register_node("laptop-02")
        hive.enqueue_task("hash_lookup", {"hashes": ["abcd" * 16]})
        hive.publish_rule_broadcast(
            suspicious_hashes=["abcd" * 16],
            blocked_indicators=[],
            heuristic_patterns=[],
            reason="initial_seed",
        )

        srv = FritnetHiveServer(hive, bind_host="127.0.0.1", port=0)
        host, port = srv.start()
        try:
            found = discover_hive_host(port=port, candidates=[host], scan_local_subnet=False, timeout=1.0)
            self.assertIsNotNone(found)
            self.assertEqual(found["url"], f"http://{host}:{port}")

            client = FritnetClientAI(
                node_id="laptop-02",
                token=tok,
                resource_reader=lambda: {"cpu_percent": 10.0, "ram_percent": 20.0, "gpu_available": False},
                network_reader=lambda: {
                    "interfaces": [{"ifname": "wlan0", "operstate": "UP", "addr_count": 1}],
                    "dns_integrity": {"nameservers": ["127.0.0.53"], "has_resolver": True, "suspicious_dns": False},
                    "active_sockets_summary": {"listening": 1, "established": 1, "external_established": 0},
                },
                service_reader=lambda: {"ufw.service": "active", "auditd.service": "active"},
                ollama_requester=lambda *a: (_ for _ in ()).throw(ConnectionError("offline")),
            )
            sync_res = run_client_sync_cycle(client, found["url"])
            self.assertTrue(sync_res["ok"])
            self.assertTrue(sync_res["broadcast_applied"])
            self.assertEqual(sync_res["tasks_processed"], 1)
            self.assertIn("abcd" * 16, client.suspicious_hashes)
            self.assertTrue(os.path.isfile(self.snapshot_path))
        finally:
            srv.stop()

    def test_single_use_pairing_and_replay_rejection(self) -> None:
        hive = FritnetHostHive(ledger=self.ledger, token_dir=self.token_dir, snapshot_path=self.snapshot_path)
        code = hive.create_pairing_code(ttl_sec=120)
        srv = FritnetHiveServer(hive, bind_host="127.0.0.1", port=0)
        host, port = srv.start()
        try:
            url = f"http://{host}:{port}"
            client_tok_path = os.path.join(self.tmpdir.name, "laptop_03.token")
            tok = pair_with_hive_host(url, code, "laptop-03", client_tok_path)
            self.assertGreaterEqual(len(tok), 64)
            self.assertEqual(stat.S_IMODE(os.stat(client_tok_path).st_mode), 0o600)

            # Replay of the same single-use code must fail (401)
            with self.assertRaises(Exception):
                pair_with_hive_host(url, code, "laptop-04", os.path.join(self.tmpdir.name, "laptop_04.token"))

            # Paired client can immediately sync without scp
            client = FritnetClientAI(
                node_id="laptop-03",
                token_path=client_tok_path,
                resource_reader=lambda: {"cpu_percent": 10.0, "ram_percent": 20.0, "gpu_available": False},
                network_reader=lambda: {
                    "interfaces": [{"ifname": "wlan0", "operstate": "UP", "addr_count": 1}],
                    "dns_integrity": {"nameservers": ["127.0.0.53"], "has_resolver": True, "suspicious_dns": False},
                    "active_sockets_summary": {"listening": 1, "established": 0, "external_established": 0},
                },
                service_reader=lambda: {"ufw.service": "active", "auditd.service": "active"},
                ollama_requester=lambda *a: (_ for _ in ()).throw(ConnectionError("offline")),
            )
            sync_res = run_client_sync_cycle(client, url)
            self.assertTrue(sync_res["ok"])
        finally:
            srv.stop()

    def test_clam_scan_and_host_cloud_escalation_proxy(self) -> None:
        hive = FritnetHostHive(ledger=self.ledger, token_dir=self.token_dir, snapshot_path=self.snapshot_path)
        tok = hive.register_node("ws-team")

        # 1. Host ClamAV scan (mocked runner)
        clam_res = hive.run_host_clam_scan(["/tmp"], runner=lambda cmd: (1, "/tmp/eicar.txt: Eicar-Signature FOUND\n", ""))
        self.assertEqual(clam_res["status"], "infected")
        self.assertEqual(len(clam_res["infected"]), 1)

        # 2. Client proxies cloud escalation to Host over HTTP
        hive._query_host_ollama_escalation = lambda req_p: {
            "verdict": "suspicious",
            "recommended_action": "quarantine",
            "confidence": 0.92,
            "provider": "host_ollama_gemma4_smart",
        }
        srv = FritnetHiveServer(hive, bind_host="127.0.0.1", port=0)
        host, port = srv.start()
        try:
            url = f"http://{host}:{port}"
            client = FritnetClientAI(
                node_id="ws-team",
                token=tok,
                resource_reader=lambda: {"cpu_percent": 20.0, "ram_percent": 30.0, "gpu_available": False},
                network_reader=lambda: {
                    "interfaces": [{"ifname": "wlan0", "operstate": "UP", "addr_count": 1}],
                    "dns_integrity": {"nameservers": ["127.0.0.53"], "has_resolver": True, "suspicious_dns": False},
                    "active_sockets_summary": {"listening": 1, "established": 0, "external_established": 0},
                },
                service_reader=lambda: {"ufw.service": "active", "auditd.service": "active"},
                ollama_requester=lambda *a: (_ for _ in ()).throw(ConnectionError("offline")),
            )
            esc = client.request_host_cloud_escalation(
                url,
                anomaly_summary="unsigned_temp_script: /tmp/bad.sh",
                context_payload={"path": "/tmp/bad.sh", "severity": "high"},
                severity="high",
            )
            self.assertTrue(esc["ok"])
            self.assertEqual(esc["escalation"]["node_id"], "ws-team")
            self.assertIn("verdict", esc["escalation"]["verdict"])
            snap = hive.build_hud_snapshot()
            self.assertEqual(snap["clam_scan"]["status"], "infected")
            self.assertEqual(len(snap["cloud_escalations"]), 1)
        finally:
            srv.stop()

    def test_clam_fallback_quarantine_redflag_and_idle_orchestration(self) -> None:
        import time

        with tempfile.TemporaryDirectory() as td:
            suspect = os.path.join(td, "dropper.bin")
            with open(suspect, "wb") as f:
                f.write(b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
            qdir = os.path.join(td, "quarantine")
            calls = []

            def fake_runner(cmd):
                calls.append(cmd[0])
                if cmd[0] == "clamdscan":
                    return (2, "", "ERROR: Could not connect to clamd")
                return (1, f"{suspect}: Eicar-Signature FOUND\n", "")

            scan_res = FritnetClientAI.run_clam_scan(
                [suspect],
                runner=fake_runner,
                auto_quarantine=True,
                quarantine_dir=qdir,
            )
            self.assertEqual(calls, ["clamdscan", "clamscan"])
            self.assertEqual(scan_res["status"], "infected")
            self.assertEqual(scan_res["scanner"], "clamscan")
            self.assertEqual(len(scan_res["quarantined"]), 1)
            self.assertFalse(os.path.exists(suspect))
            qpath = scan_res["quarantined"][0]["quarantine_path"]
            self.assertTrue(os.path.exists(qpath))
            self.assertTrue(os.path.exists(f"{qpath}.json"))
            self.assertEqual(os.stat(qpath).st_mode & 0o777, 0)
            os.chmod(qpath, 0o600)

            # Permission-denied partial access (rc=2, infected=[]) should be treated as clean,
            # and clamdscan should not fall back to slow clamscan when clamd actually ran.
            partial_calls = []

            def partial_runner(cmd):
                partial_calls.append(cmd[0])
                return (2, "", "ERROR: Can't open file or directory: Permission denied")

            partial_res = FritnetClientAI.run_clam_scan([td], runner=partial_runner, auto_quarantine=False)
            self.assertEqual(partial_calls, ["clamdscan"])
            self.assertEqual(partial_res["status"], "clean")

            # clamdscan printing non-regular-file IPC skips (e.g. USBGuard libqb /dev/shm) to stdout
            # with empty stderr must NOT fall back to slow clamscan or report error.
            shm_calls = []

            def shm_runner(cmd):
                shm_calls.append(cmd[0])
                return (
                    2,
                    "/dev/shm/qb-2519-2509-14-Xh1D2V/qb-request-usbguard-header: Not a regular file ERROR\n",
                    "",
                )

            shm_res = FritnetClientAI.run_clam_scan([td], runner=shm_runner, auto_quarantine=False)
            self.assertEqual(shm_calls, ["clamdscan"])
            self.assertEqual(shm_res["status"], "clean")
            self.assertEqual(shm_res["scanner"], "clamdscan")

        hive = FritnetHostHive()
        hive.auto_clam_on_redflag = True
        tok_idle = hive.register_node("ws-idle", token="tok-idle-0123456789abcdef")  # gitleaks:allow (synthetic test fixture)
        tok_busy = hive.register_node("ws-busy", token="tok-busy-0123456789abcdef")  # gitleaks:allow (synthetic test fixture)

        idle_client = FritnetClientAI(
            node_id="ws-idle",
            token=tok_idle,
            resource_reader=lambda: {"cpu_percent": 10.0, "ram_percent": 30.0, "mem_available_mb": 1200.0, "gpu_available": False},
            network_reader=lambda: {"interfaces": [], "dns_integrity": {"has_resolver": True, "suspicious_dns": False}, "active_sockets_summary": {}},
            service_reader=lambda: {"ufw.service": "active"},
            ollama_requester=lambda *a: (_ for _ in ()).throw(ConnectionError("offline")),
        )
        busy_client = FritnetClientAI(
            node_id="ws-busy",
            token=tok_busy,
            resource_reader=lambda: {"cpu_percent": 88.0, "ram_percent": 82.0, "mem_available_mb": 250.0, "gpu_available": False},
            network_reader=lambda: {"interfaces": [], "dns_integrity": {"has_resolver": True, "suspicious_dns": False}, "active_sockets_summary": {}},
            service_reader=lambda: {"ufw.service": "active"},
            ollama_requester=lambda *a: (_ for _ in ()).throw(ConnectionError("offline")),
        )

        # Normal digests: only ws-idle should get an idle-scheduled clam_scan
        idle_digest = idle_client.prepare_connection_handshake([])
        self.assertTrue(bool(idle_digest.get("software_version")))
        sec_tel = idle_digest.get("security_telemetry") or {}
        self.assertIn("posture_state", sec_tel)
        self.assertIn("listening_ports", sec_tel)
        self.assertIn("quarantine_count", sec_tel)
        self.assertIn("usb_count", sec_tel)
        ok1, _, _ = hive.ingest_client_digest(idle_digest)
        self.assertEqual(hive.nodes["ws-idle"]["software_version"], idle_digest["software_version"])
        self.assertEqual(hive.nodes["ws-idle"]["security_telemetry"]["posture_state"], "NORMAL")
        ok2, _, _ = hive.ingest_client_digest(busy_client.prepare_connection_handshake([]))
        self.assertTrue(ok1 and ok2)
        scheduled = hive.schedule_idle_clam_scans(now=time.time() + 10.0, interval_sec=3600.0)
        self.assertEqual([t["assigned_to"] for t in scheduled], ["ws-idle"])
        self.assertEqual(scheduled[0]["payload"]["trigger"], "idle_scheduled")

        # Red-flag digest from ws-busy: Host immediately pushes priority-1 targeted clam_scan
        redflag_digest = busy_client.prepare_connection_handshake([
            {"type": "unsigned_script", "path": "/tmp/evil_dropper.sh", "severity": "critical"}
        ])
        ok3, _, _ = hive.ingest_client_digest(redflag_digest)
        self.assertTrue(ok3)
        redflag_tasks = [
            t for t in hive.tasks.values()
            if t.get("assigned_to") == "ws-busy" and t.get("payload", {}).get("trigger") == "red_flag"
        ]
        self.assertEqual(len(redflag_tasks), 1)
        self.assertEqual(redflag_tasks[0]["priority"], 1)
        self.assertEqual(redflag_tasks[0]["payload"]["paths"], ["/tmp"])


if __name__ == "__main__":
    unittest.main()
