"""End-to-end integration tests for Ed25519/X25519 C2 control plane, collective breach quorum, dead-man's switch, and systemd/installer hardening."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
import uuid
from pathlib import Path
from typing import Any, Dict, List, Sequence
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

# Isolation guard: private unwatched temp dir + test-only knowledge-gap ledger.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import _test_isolation  # noqa: E402,F401

from client.outbox import OutboxStore  # noqa: E402
from sentinel_modules.breach_state_machine import (  # noqa: E402
    BreachTrigger,
    C2CommandDispatcher,
    CollectiveBreachStateMachine,
    NodePosture,
)
from sentinel_modules.c2_protocol import (  # noqa: E402
    NonceLedger,
    WorkstationC2Verifier,
    save_ed25519_keypair,
)
from sentinel_modules.fritnet_client_ai import FritnetClientAI  # noqa: E402
from sentinel_modules.fritnet_host_hive import FritnetHostHive  # noqa: E402
from sentinel_modules.fritnet_transport import (  # noqa: E402
    FritnetHiveServer,
    run_client_sync_cycle,
)
from sentinel_modules.hive_protocol import build_hive_task_delegation  # noqa: E402
from sentinel_modules.ledger import ForensicLedger  # noqa: E402
from sentinel_modules.nftables_containment import NftablesContainmentManager  # noqa: E402


class TestC2Integration(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)

        self.privkey_path = str(self.root / "host_privkey.ed25519")
        self.pubkey_path = str(self.root / "host_pubkey.ed25519")
        save_ed25519_keypair(self.privkey_path, self.pubkey_path)

        self.ledger_path = str(self.root / "host_ledger.jsonl")
        self.token_dir = str(self.root / "hive_tokens")
        self.snapshot_path = str(self.root / "hive_snapshot.json")
        self.ledger = ForensicLedger(self.ledger_path)
        self.hive = FritnetHostHive(
            ledger=self.ledger,
            token_dir=self.token_dir,
            snapshot_path=self.snapshot_path,
            c2_privkey_path=self.privkey_path,
            quorum_breach_threshold=2,
            quorum_window_sec=120.0,
        )
        self.server = FritnetHiveServer(self.hive, bind_host="127.0.0.1", port=0)
        host, port = self.server.start()
        self.host_url = f"http://{host}:{port}"

    def tearDown(self) -> None:
        self.server.stop()
        self.tmpdir.cleanup()

    def _build_client(
        self,
        node_id: str,
        *,
        deadman_missed_heartbeats: int = 3,
        attest_dir: Path | None = None,
    ) -> Dict[str, Any]:
        node_dir = self.root / f"client_{node_id}"
        node_dir.mkdir(parents=True, exist_ok=True)
        tok = self.hive.register_node(node_id)
        tok_path = node_dir / "node.token"
        tok_path.write_text(tok + "\n", encoding="utf-8")
        os.chmod(tok_path, 0o600)

        outbox = OutboxStore(str(node_dir / "outbox.db"))
        nft_calls: List[List[str]] = []

        def fake_nft_runner(cmd: Sequence[str]):
            nft_calls.append(list(cmd))
            return (0, "", "")

        nft_mgr = NftablesContainmentManager(
            command_runner=fake_nft_runner,
            euid_provider=lambda: 1000,
        )
        verifier = WorkstationC2Verifier(
            node_id=node_id,
            host_pubkey_path=self.pubkey_path,
            nonce_ledger=NonceLedger(str(node_dir / "nonce_ledger.db")),
        )
        sm = CollectiveBreachStateMachine(
            node_id=node_id,
            state_path=str(node_dir / "posture_state.json"),
            lock_path=str(node_dir / "containment.lock"),
            nft_manager=nft_mgr,
            outbox=outbox,
            verifier=verifier,
            deadman_missed_heartbeats=deadman_missed_heartbeats,
        )
        attest_prefixes = (str(attest_dir) + "/",) if attest_dir else (str(node_dir) + "/",)
        attest_targets = (
            {"binaries": [str(attest_dir / "fritnet_hive.py")], "systemd": [], "keys": []}
            if attest_dir
            else {"binaries": [], "systemd": [], "keys": []}
        )
        dispatcher = C2CommandDispatcher(
            verifier=verifier,
            state_machine=sm,
            nft_manager=nft_mgr,
            outbox=outbox,
            token_path=str(tok_path),
            pending_rotation_path=str(node_dir / "pending_rotation.json"),
            host_pubkey_path=self.pubkey_path,
            attest_allowed_prefixes=attest_prefixes,
            attest_default_targets=attest_targets,
        )
        client = FritnetClientAI(
            node_id=node_id,
            token_path=str(tok_path),
            resource_reader=lambda: {"cpu_percent": 15.0, "ram_percent": 30.0, "gpu_available": False},
            network_reader=lambda: {
                "interfaces": [{"ifname": "eth0", "operstate": "UP", "addr_count": 1}],
                "dns_integrity": {"nameservers": ["127.0.0.53"], "has_resolver": True, "suspicious_dns": False},
                "active_sockets_summary": {"listening": 1, "established": 1, "external_established": 0},
            },
            service_reader=lambda: {"ufw.service": "active", "auditd.service": "active"},
            ollama_requester=lambda _url, _payload, _timeout: {
                "message": {"content": json.dumps({"attestation_score": 98, "risk_level": "low", "summary": "ok"})}
            },
            quarantine_dir=str(node_dir / "quarantine"),
            c2_dispatcher=dispatcher,
            state_machine=sm,
            host_pubkey_path=self.pubkey_path,
            nonce_db_path=str(node_dir / "nonce_ledger.db"),
            posture_state_path=str(node_dir / "posture_state.json"),
            containment_lock_path=str(node_dir / "containment.lock"),
            outbox_store=outbox,
        )
        sm.quorum_checker = lambda **kw: client.perform_quorum_check(
            self.host_url,
            trigger=kw["trigger"],
            evidence_summary=kw.get("evidence"),
            challenge_nonce=kw.get("challenge_nonce"),
            request_id=kw.get("request_id"),
        )
        return {
            "node_dir": node_dir,
            "tok_path": tok_path,
            "outbox": outbox,
            "nft_calls": nft_calls,
            "nft_mgr": nft_mgr,
            "sm": sm,
            "dispatcher": dispatcher,
            "client": client,
        }

    def test_signed_c2_poll_dispatch_ack_and_broadcast_containment(self) -> None:
        attest_dir = self.root / "attest_bin"
        attest_dir.mkdir(mode=0o755)
        (attest_dir / "fritnet_hive.py").write_text("# attested\n", encoding="utf-8")

        c1 = self._build_client("ws-01", attest_dir=attest_dir)
        c2 = self._build_client("ws-02", attest_dir=attest_dir)

        # 1. Targeted ATTEST_INTEGRITY directive -> poll -> dispatch -> ack
        directive = self.hive.issue_c2_directive(
            "ws-01",
            "ATTEST_INTEGRITY",
            {"include_binaries": True, "include_systemd": False, "include_keys": False},
        )
        res1 = run_client_sync_cycle(c1["client"], self.host_url, raw_events=[])
        self.assertTrue(res1["ok"])
        self.assertTrue(res1["c2_poll_ok"])
        self.assertEqual(res1["c2_directives_processed"], 1)
        cmd_id = directive["command_id"]
        self.assertEqual(self.hive.c2_directives[cmd_id]["status"], "applied")
        self.assertIn(
            str(attest_dir / "fritnet_hive.py"),
            self.hive.c2_directives[cmd_id]["acks"]["ws-01"]["attestation"]["hashes"],
        )

        # 2. Host BROADCAST breach fallback -> both clients enter CONTAINMENT & lock AI/tasks
        bcast = self.hive.issue_broadcast_breach_alert("Lateral threat confirmed", host_ip="127.0.0.1")
        self.assertIsNotNone(bcast)

        for ctx in (c1, c2):
            sync_res = run_client_sync_cycle(ctx["client"], self.host_url, raw_events=[])
            self.assertEqual(sync_res["posture"], "CONTAINMENT")
            self.assertEqual(ctx["sm"].posture, NodePosture.CONTAINMENT)
            self.assertTrue((ctx["node_dir"] / "containment.lock").is_file())
            self.assertTrue(ctx["client"].audit_lock)
            self.assertEqual(ctx["client"].ai_mode, "deterministic_only")
            self.assertTrue(any("apply" in cmd for cmd in ctx["nft_calls"]))
            next_sync = run_client_sync_cycle(ctx["client"], self.host_url, raw_events=[])
            self.assertEqual(next_sync["inference_mode"], "deterministic_only")

        # Mutating delegated tasks rejected while CONTAINMENT audit_lock is active; hash_lookup allowed
        for mut_task_type, payload in (
            ("suite_update", {}),
            ("reapply_tier", {}),
            ("clam_scan", {"paths": [str(self.root)], "auto_quarantine": True}),
        ):
            t_env = build_hive_task_delegation(
                task_type=mut_task_type,
                payload=payload,
                assigned_to="ws-01",
                token=c1["client"].token,
            )
            t_res = c1["client"].execute_delegated_task(t_env)
            self.assertEqual(t_res["status"], "rejected")
            self.assertEqual(t_res["result"]["error"], "containment_audit_lock")

        ro_task = build_hive_task_delegation(
            task_type="hash_lookup",
            payload={"hashes": ["abcd" * 16]},
            assigned_to="ws-01",
            token=c1["client"].token,
        )
        ro_res = c1["client"].execute_delegated_task(ro_task)
        self.assertEqual(ro_res["status"], "completed")

    def test_suite_update_skips_readonly_home_and_outbox_alert_flush(self) -> None:
        ctx = self._build_client("ws-ro")
        fake_home = self.root / "ro_home"
        (fake_home / "sentinel-stack" / ".git").mkdir(parents=True)

        # Simulate ProtectHome=read-only where repo dir is not writable
        task = build_hive_task_delegation(
            task_type="suite_update",
            payload={},
            assigned_to="ws-ro",
            token=ctx["client"].token,
        )
        with mock.patch("sentinel_modules.fritnet_client_ai.os.path.expanduser", return_value=str(fake_home)), \
             mock.patch("sentinel_modules.fritnet_client_ai.os.access", return_value=False):
            res = ctx["client"].execute_delegated_task(task)
        self.assertEqual(res["status"], "completed")
        self.assertIn("sentinel-stack", res["result"]["skipped"])
        self.assertEqual(res["result"]["errors"], [])

        # Outbox priority=1 forensic alert retained if Host unreachable, then flushed once Host reachable
        ctx["outbox"].set_containment_mode(True)
        ev = ctx["outbox"].record_forensic_event(
            "containment_breach_signal",
            {"detail": "test alert"},
            severity="critical",
            priority=1,
        )
        self.assertEqual(len(ctx["outbox"].pending_breach_alerts()), 1)

        # Unreachable Host retains pending breach alert
        run_client_sync_cycle(ctx["client"], "http://127.0.0.1:1", raw_events=[])
        pending_ids = [a["event_id"] for a in ctx["outbox"].pending_breach_alerts()]
        self.assertIn(ev["event_id"], pending_ids)
        self.assertEqual(pending_ids[0], ev["event_id"])

        # Reachable Host flushes alert into ForensicLedger and marks delivered
        sync_ok = run_client_sync_cycle(ctx["client"], self.host_url, raw_events=[])
        self.assertGreaterEqual(sync_ok["forensic_alerts_flushed"], 1)
        self.assertEqual(ctx["outbox"].pending_breach_alerts(), [])
        ok_chain, _, _ = ctx["outbox"].verify_forensic_chain()
        self.assertTrue(ok_chain)
        self.assertTrue(any(a.get("event_id") == ev["event_id"] for a in self.hive.c2_forensic_alerts))
        ledger_entries = [
            json.loads(line)
            for line in Path(self.ledger_path).read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertTrue(any(e.get("event_type") == "client_forensic_alert" for e in ledger_entries))

    def test_end_to_end_node_hmac_key_rotation_over_http(self) -> None:
        ctx = self._build_client("ws-rot")
        old_token = ctx["client"].token
        rot_id = str(uuid.uuid4())

        # 1. Host proposes node_hmac rotation -> client seals & ACKs
        self.hive.initiate_c2_key_rotation(
            "ws-rot",
            key_type="node_hmac",
            stage="propose",
            grace_seconds=300,
            rotation_id=rot_id,
        )
        res1 = run_client_sync_cycle(ctx["client"], self.host_url, raw_events=[])
        self.assertTrue(res1["c2_poll_ok"])
        self.assertEqual(res1["c2_directives_processed"], 1)
        self.assertIsNotNone(ctx["client"].pending_token)
        new_token = ctx["client"].pending_token
        self.assertNotEqual(new_token, old_token)

        # 2. Host commits rotation -> client promotes 0600 node.token & syncs with new token
        self.hive.initiate_c2_key_rotation(
            "ws-rot",
            key_type="node_hmac",
            stage="commit",
            grace_seconds=300,
            rotation_id=rot_id,
        )
        res2 = run_client_sync_cycle(ctx["client"], self.host_url, raw_events=[])
        self.assertTrue(res2["c2_poll_ok"])
        self.assertEqual(ctx["client"].token, new_token)
        self.assertEqual(ctx["tok_path"].read_text(encoding="utf-8").strip(), new_token)
        self.assertEqual(stat.S_IMODE(os.stat(ctx["tok_path"]).st_mode), 0o600)

        # 3. Subsequent sync cycle succeeds cleanly using only the newly committed token
        ctx["client"].pending_token = None
        res3 = run_client_sync_cycle(ctx["client"], self.host_url, raw_events=[])
        self.assertTrue(res3["ok"])
        self.assertTrue(res3["c2_poll_ok"])

    def test_quorum_check_single_vs_multi_node_and_unreachable_fail_closed(self) -> None:
        c1 = self._build_client("ws-q1")
        c2 = self._build_client("ws-q2")

        # 1. Single-node INVALID_SIGNATURE_FLOOD -> quorum_healthy -> stays ELEVATED
        r1 = c1["sm"].trigger_local_breach(
            BreachTrigger.INVALID_SIGNATURE_FLOOD,
            evidence={"count": 5},
        )
        self.assertTrue(r1["quorum_passed"])
        self.assertEqual(c1["sm"].posture, NodePosture.ELEVATED)

        # 2. Second node reports INVALID_SIGNATURE_FLOOD within window -> Host confirms collective breach!
        r2 = c2["sm"].trigger_local_breach(
            BreachTrigger.INVALID_SIGNATURE_FLOOD,
            evidence={"count": 5},
        )
        self.assertFalse(r2["quorum_passed"])
        self.assertEqual(c2["sm"].posture, NodePosture.CONTAINMENT)
        self.assertEqual(self.hive.host_posture, "CONTAINMENT")

        # c1 receives collective BROADCAST ENFORCE_POSTURE(CONTAINMENT) on next poll
        sync1 = run_client_sync_cycle(c1["client"], self.host_url, raw_events=[])
        self.assertEqual(sync1["posture"], "CONTAINMENT")
        self.assertEqual(c1["sm"].posture, NodePosture.CONTAINMENT)

        # 3. Unreachable Host on quorum check fails closed into CONTAINMENT
        c3 = self._build_client("ws-q3")
        c3["sm"].quorum_checker = lambda **kw: c3["client"].perform_quorum_check(
            "http://127.0.0.1:1",
            trigger=kw["trigger"],
            evidence_summary=kw.get("evidence"),
            challenge_nonce=kw.get("challenge_nonce"),
            request_id=kw.get("request_id"),
            timeout=1,
        )
        r3 = c3["sm"].trigger_local_breach(BreachTrigger.HASH_DRIFT, evidence={"file": "bad"})
        self.assertFalse(r3["quorum_passed"])
        self.assertEqual(c3["sm"].posture, NodePosture.CONTAINMENT)

    def test_deadman_switch_over_failed_sync_cycles_and_explicit_recovery(self) -> None:
        ctx = self._build_client("ws-dm", deadman_missed_heartbeats=3)
        # Initial healthy cycle records Host IP & heartbeat
        ok_sync = run_client_sync_cycle(ctx["client"], self.host_url, raw_events=[])
        self.assertTrue(ok_sync["c2_poll_ok"])
        self.assertEqual(ctx["sm"].posture, NodePosture.NORMAL)

        # Consecutive failed sync cycles -> ELEVATED on 1st, CONTAINMENT on 3rd (arm_rollback=False)
        dead_url = "http://127.0.0.1:1"
        s1 = run_client_sync_cycle(ctx["client"], dead_url, raw_events=[])
        self.assertFalse(s1["c2_poll_ok"])
        self.assertEqual(ctx["sm"].posture, NodePosture.ELEVATED)

        run_client_sync_cycle(ctx["client"], dead_url, raw_events=[])
        self.assertEqual(ctx["sm"].posture, NodePosture.ELEVATED)

        s3 = run_client_sync_cycle(ctx["client"], dead_url, raw_events=[])
        self.assertEqual(s3["posture"], "CONTAINMENT")
        self.assertEqual(ctx["sm"].trigger_source, "deadman_switch")
        self.assertFalse(ctx["nft_mgr"].rollback_armed)

        # Returning Host heartbeat alone MUST NOT auto-recover out of CONTAINMENT
        ret_sync = run_client_sync_cycle(ctx["client"], self.host_url, raw_events=[])
        self.assertTrue(ret_sync["c2_poll_ok"])
        self.assertEqual(ctx["sm"].posture, NodePosture.CONTAINMENT)

        # Explicit signed ENFORCE_POSTURE(NORMAL) recovers cleanly
        self.hive.issue_c2_directive(
            "ws-dm",
            "ENFORCE_POSTURE",
            {"posture": "NORMAL", "reason": "operator cleared"},
        )
        rec_sync = run_client_sync_cycle(ctx["client"], self.host_url, raw_events=[])
        self.assertEqual(rec_sync["posture"], "NORMAL")
        self.assertEqual(ctx["sm"].posture, NodePosture.NORMAL)
        self.assertFalse(ctx["client"].audit_lock)
        self.assertEqual(ctx["client"].ai_mode, "ollama")
        self.assertFalse((ctx["node_dir"] / "containment.lock").exists())
        self.assertTrue(any("remove" in cmd for cmd in ctx["nft_calls"]))

    def test_cli_init_keys_push_c2_and_systemd_installer_hardening(self) -> None:
        cli_priv = str(self.root / "cli_priv.ed25519")
        cli_pub = str(self.root / "cli_pub.ed25519")
        cmd_db = str(self.root / "hive_commands.db")
        py_bin = sys.executable

        # 1. init-c2-keys
        p_init = subprocess.run(
            [py_bin, str(REPO_ROOT / "fritnet_hive.py"), "init-c2-keys", "--privkey", cli_priv, "--pubkey", cli_pub],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_init.returncode, 0, p_init.stderr)
        self.assertTrue(json.loads(p_init.stdout)["ok"])
        self.assertEqual(stat.S_IMODE(os.stat(cli_priv).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(cli_pub).st_mode), 0o644)

        # 2. push-c2 --dry-run (does not create DB)
        p_dry = subprocess.run(
            [
                py_bin,
                str(REPO_ROOT / "fritnet_hive.py"),
                "push-c2",
                "--node",
                "BROADCAST",
                "--action",
                "ENFORCE_POSTURE",
                "--params",
                '{"posture":"ELEVATED","reason":"drill"}',
                "--c2-privkey",
                cli_priv,
                "--command-db",
                cmd_db,
                "--dry-run",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_dry.returncode, 0, p_dry.stderr)
        dry_json = json.loads(p_dry.stdout)
        self.assertTrue(dry_json["dry_run"])
        self.assertTrue(dry_json["signed"])
        self.assertFalse(os.path.exists(cmd_db))

        # 3. push-c2 writes signed directive to c2_directives table -> drained by FritnetHostHive
        p_push = subprocess.run(
            [
                py_bin,
                str(REPO_ROOT / "fritnet_hive.py"),
                "push-c2",
                "--node",
                "BROADCAST",
                "--action",
                "ENFORCE_POSTURE",
                "--params",
                '{"posture":"ELEVATED","reason":"drill"}',
                "--c2-privkey",
                self.privkey_path,
                "--command-db",
                cmd_db,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_push.returncode, 0, p_push.stderr)
        drained = self.hive.drain_local_c2_directives(cmd_db)
        self.assertEqual(drained, 1)
        self.assertEqual(self.hive.host_posture, "ELEVATED")

        # 4. Systemd unit & installer hardening invariants
        client_unit = (REPO_ROOT / "systemd" / "fritnet-client-ai.service").read_text(encoding="utf-8")
        for needle in (
            "User=fritshield",
            "Group=fritshield",
            "NoNewPrivileges=false",
            "RestrictSUIDSGID=no",
            "ProtectSystem=strict",
            "ProtectHome=read-only",
            "ReadWritePaths=/var/lib/fritshield /run/fritshield",
            "--token-path /var/lib/fritshield/node.token",
            "--host-pubkey /etc/fritshield/host_pubkey.ed25519",
            "--nonce-db /var/lib/fritshield/nonce_ledger.db",
            "--posture-state /var/lib/fritshield/posture_state.json",
        ):
            self.assertIn(needle, client_unit)

        host_unit = (REPO_ROOT / "systemd" / "fritnet-host-hive.service").read_text(encoding="utf-8")
        self.assertIn("/etc/fritshield", host_unit)
        self.assertIn("ProtectSystem=strict", host_unit)

        install_client = (REPO_ROOT / "install-client.sh").read_text(encoding="utf-8")
        for needle in (
            "useradd --system --gid fritshield",
            'TOKEN_FILE="/var/lib/fritshield/node.token"',
            'LEGACY_ETC_TOKEN_FILE="/etc/fritshield/node.token"',
            "python3-cryptography",
            "scripts/fritshield-nft-lockdown",
            "scripts/fritshield-key-promote",
            "config/sudoers.d/fritshield-c2",
            "visudo -cf",
        ):
            self.assertIn(needle, install_client)

        install_host = (REPO_ROOT / "install.sh").read_text(encoding="utf-8")
        self.assertIn("python3-cryptography", install_host)
        self.assertIn("/etc/fritshield", install_host)

    def test_handle_c2_poll_response_sanitizes_malformed_command_id_and_control_chars(self) -> None:
        ctx = self._build_client("ws-malformed")
        client = ctx["client"]
        poll_req = client.build_c2_poll_payload()
        hb_ack = self.hive._get_c2_signer(required=True).sign_heartbeat_ack(
            node_id="ws-malformed",
            nonce=poll_req["nonce"],
            host_posture="NORMAL",
            ttl_seconds=60,
        )
        valid_dir = self.hive.issue_c2_directive(
            "ws-malformed",
            "ENFORCE_POSTURE",
            {"posture": "ELEVATED", "reason": "after_malformed"},
        )
        malformed_dir = {
            "schema_type": "c2_directive",
            "command_id": "X" * 36,
            "action": "ENFORCE_POSTURE",
        }

        orig_dispatch = client.handle_c2_directive

        def fake_dispatch(directive: Any, *, now_epoch=None):
            if isinstance(directive, dict) and directive.get("command_id") == "X" * 36:
                return {
                    "ok": False,
                    "status": "rejected",
                    "error_code": "INVALID_SCHEMA",
                    "detail": "bad\nline\x00ctrl",
                    "command_id": "X" * 36,
                    "action": "ENFORCE_POSTURE",
                }
            return orig_dispatch(directive, now_epoch=now_epoch)

        with mock.patch.object(client, "handle_c2_directive", side_effect=fake_dispatch):
            res = client.handle_c2_poll_response(
                {
                    "ok": True,
                    "heartbeat_ack": hb_ack,
                    "directives": [malformed_dir, valid_dir],
                },
                expected_nonce=poll_req["nonce"],
                host_ip="127.0.0.1",
            )

        self.assertTrue(res["ok"])
        self.assertEqual(len(res["acks"]), 2)
        bad_ack, good_ack = res["acks"]
        self.assertIsNone(bad_ack["command_id"])
        self.assertNotIn("\n", bad_ack["detail"])
        self.assertNotIn("\x00", bad_ack["detail"])
        self.assertEqual(bad_ack["detail"], "bad line ctrl")
        self.assertEqual(good_ack["command_id"], valid_dir["command_id"])
        self.assertEqual(good_ack["status"], "applied")
        self.assertEqual(ctx["sm"].posture, NodePosture.ELEVATED)

    def test_cli_client_startup_fails_closed_on_symlink_host_pubkey(self) -> None:
        import fritnet_hive
        from sentinel_modules.c2_protocol import utc_iso_now

        node_dir = self.root / "cli_sym_client"
        node_dir.mkdir(parents=True)
        tok = self.hive.register_node("ws-clisym")
        tok_path = node_dir / "node.token"
        tok_path.write_text(tok + "\n", encoding="utf-8")
        os.chmod(tok_path, 0o600)

        sym_pub = node_dir / "host_pubkey.ed25519"
        sym_pub.symlink_to(self.pubkey_path)

        posture_path = node_dir / "posture_state.json"
        posture_path.write_text(
            json.dumps(
                {
                    "posture": "CONTAINMENT",
                    "updated_at_utc": utc_iso_now(),
                    "reason": "persisted_containment",
                    "trigger_source": "host_directive",
                    "missed_heartbeats": 0,
                    "hive_host_ip": "127.0.0.1",
                }
            ),
            encoding="utf-8",
        )
        lock_path = node_dir / "containment.lock"
        outbox_db = node_dir / "outbox.db"
        nonce_db = node_dir / "nonce_ledger.db"
        q_dir = node_dir / "quarantine"

        nft_calls: List[List[str]] = []
        fake_nft_mgr = NftablesContainmentManager(
            command_runner=lambda cmd: (nft_calls.append(list(cmd)) or (0, "", "")),
            euid_provider=lambda: 1000,
        )
        captured: Dict[str, Any] = {}

        def fake_sync(client_obj, host_url, raw_events=None, outbox=None, **_kw):
            captured["client"] = client_obj
            captured["outbox"] = outbox
            return {"ok": True, "posture": client_obj.current_posture()}

        argv = [
            "fritnet_hive.py",
            "client",
            "--host",
            self.host_url,
            "--node-id",
            "ws-clisym",
            "--token-path",
            str(tok_path),
            "--outbox-db",
            str(outbox_db),
            "--quarantine-dir",
            str(q_dir),
            "--host-pubkey",
            str(sym_pub),
            "--nonce-db",
            str(nonce_db),
            "--posture-state",
            str(posture_path),
            "--containment-lock",
            str(lock_path),
            "--once",
        ]
        with mock.patch.object(sys, "argv", argv), \
             mock.patch.object(fritnet_hive, "NftablesContainmentManager", return_value=fake_nft_mgr), \
             mock.patch.object(fritnet_hive, "run_client_sync_cycle", side_effect=fake_sync):
            rc = fritnet_hive.main()

        self.assertEqual(rc, 0)
        client_obj = captured["client"]
        self.assertIsNotNone(client_obj.state_machine)
        self.assertIsNone(client_obj.c2_dispatcher)
        self.assertEqual(client_obj.state_machine.posture, NodePosture.CONTAINMENT)
        self.assertTrue(lock_path.is_file())
        self.assertTrue(captured["outbox"].containment_mode)
        self.assertTrue(client_obj.audit_lock)
        self.assertTrue(any("apply" in c for c in nft_calls))


if __name__ == "__main__":
    unittest.main()
