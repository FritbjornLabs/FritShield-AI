"""Gate 2 Empirical Challenger regression tests for C2 protocol, state machine, outbox, and nftables edge cases."""

from __future__ import annotations

import concurrent.futures
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import List, Sequence

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _test_isolation  # noqa: E402,F401

from client.outbox import OutboxStore  # noqa: E402
from sentinel_modules.breach_state_machine import (  # noqa: E402
    CollectiveBreachStateMachine,
    NodePosture,
)
from sentinel_modules.c2_protocol import (  # noqa: E402
    HostC2Signer,
    NonceLedger,
    WorkstationC2Verifier,
    generate_ed25519_keypair,
    save_ed25519_keypair,
    utc_iso_now,
)
from sentinel_modules.fritnet_host_hive import FritnetHostHive  # noqa: E402
from sentinel_modules.fritnet_transport import FritnetHiveServer  # noqa: E402
from sentinel_modules.ledger import ForensicLedger  # noqa: E402
from sentinel_modules.nftables_containment import NftablesContainmentManager  # noqa: E402


class TestC2ChallengerRegressions(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_symlinked_containment_lock_does_not_abort_containment_enforcement(self) -> None:
        """
        Regression: If containment.lock has been replaced by a symlink, entering CONTAINMENT
        (at runtime or during startup reconciliation) must refuse to follow the symlink
        WITHOUT crashing before nftables lockdown, OutboxStore containment mode, and AI lock
        are applied.
        """
        decoy_target = self.root / "decoy_lock.json"
        decoy_target.write_text(json.dumps({"locked": False, "posture": "NORMAL"}), encoding="utf-8")
        sym_lock = self.root / "containment.lock"
        os.symlink(decoy_target, sym_lock)

        nft_calls: List[List[str]] = []
        nft_mgr = NftablesContainmentManager(
            command_runner=lambda cmd: (nft_calls.append(list(cmd)) or (0, "", "")),
            euid_provider=lambda: 1000,
        )
        ai_locks: List[bool] = []
        outbox = OutboxStore(str(self.root / "outbox_runtime.db"))
        state_path = self.root / "posture_state.json"

        sm = CollectiveBreachStateMachine(
            node_id="ws-symlock-runtime",
            state_path=str(state_path),
            lock_path=str(sym_lock),
            nft_manager=nft_mgr,
            outbox=outbox,
            ai_lock_callback=lambda locked, _r: ai_locks.append(locked),
        )
        res = sm.apply_host_posture("CONTAINMENT", host_ip="10.0.0.5")
        self.assertTrue(res["ok"])
        self.assertEqual(sm.posture, NodePosture.CONTAINMENT)
        self.assertTrue(outbox.containment_mode)
        self.assertEqual(ai_locks, [True])
        self.assertTrue(any("apply" in c for c in nft_calls), f"nftables apply not invoked: {nft_calls}")
        # Symlink target must remain untouched
        self.assertEqual(json.loads(decoy_target.read_text(encoding="utf-8"))["locked"], False)

        # Startup reconciliation with persisted CONTAINMENT + symlinked containment.lock
        nft_calls_boot: List[List[str]] = []
        nft_mgr_boot = NftablesContainmentManager(
            command_runner=lambda cmd: (nft_calls_boot.append(list(cmd)) or (0, "", "")),
            euid_provider=lambda: 1000,
        )
        ai_locks_boot: List[bool] = []
        outbox_boot = OutboxStore(str(self.root / "outbox_boot.db"))
        boot_state_path = self.root / "boot_posture_state.json"
        boot_state_path.write_text(
            json.dumps(
                {
                    "posture": "CONTAINMENT",
                    "updated_at_utc": utc_iso_now(),
                    "reason": "rebooted_contained",
                    "trigger_source": "host_directive",
                    "missed_heartbeats": 0,
                    "hive_host_ip": "10.0.0.5",
                }
            ),
            encoding="utf-8",
        )
        sm_boot = CollectiveBreachStateMachine(
            node_id="ws-symlock-boot",
            state_path=str(boot_state_path),
            lock_path=str(sym_lock),
            nft_manager=nft_mgr_boot,
            outbox=outbox_boot,
            ai_lock_callback=lambda locked, _r: ai_locks_boot.append(locked),
        )
        self.assertEqual(sm_boot.posture, NodePosture.CONTAINMENT)
        self.assertTrue(outbox_boot.containment_mode)
        self.assertEqual(ai_locks_boot, [True])
        self.assertTrue(any("apply" in c for c in nft_calls_boot))

    def test_outbox_prune_forensic_events_preserves_verifiable_chain(self) -> None:
        """
        Regression: Pruning delivered forensic_events in NORMAL mode must preserve a
        verifiable hash chain so subsequent verify_forensic_chain() calls do not
        report false-positive sequence gaps.
        """
        ob = OutboxStore(str(self.root / "outbox_prune.db"))
        event_ids = [ob.record_forensic_event(f"ev_{i}", {"idx": i})["event_id"] for i in range(5)]
        ob.mark_forensic_delivered(event_ids)
        deleted = ob.prune_forensic_events(keep_last=2)
        self.assertEqual(deleted, 3)

        ok, count, msg = ob.verify_forensic_chain()
        self.assertTrue(ok, f"verify_forensic_chain failed after valid prune: {msg}")
        self.assertEqual(count, 2)

    def test_nftables_rejects_non_finite_rollback_timeout(self) -> None:
        """
        Regression: NftablesContainmentManager.apply_lockdown must reject NaN / Inf
        rollback_timeout_sec instead of crashing threading.Timer or firing immediately.
        """
        mgr = NftablesContainmentManager(
            command_runner=lambda _cmd: (0, "", ""),
            euid_provider=lambda: 1000,
        )
        for bad_timeout in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(rollback_timeout_sec=bad_timeout):
                try:
                    with self.assertRaises(ValueError):
                        mgr.apply_lockdown(
                            host_ip="10.0.0.5",
                            dry_run=False,
                            arm_rollback=True,
                            rollback_timeout_sec=bad_timeout,
                        )
                finally:
                    mgr.cancel_rollback_timer()

    def test_concurrent_multi_instance_nonce_replay_race(self) -> None:
        """Concurrent verification across separate NonceLedger instances accepts strictly 1 replay."""
        priv, pub = generate_ed25519_keypair()
        signer = HostC2Signer(privkey=priv)
        db_path = str(self.root / "nonce_race.db")
        NonceLedger(db_path)
        raw_dir = json.dumps(
            signer.sign_directive(
                action="ENFORCE_POSTURE",
                params={"posture": "ELEVATED", "reason": "race_probe"},
                target_node_id="ws-race",
                ttl_seconds=120,
            )
        ).encode("utf-8")

        barrier = threading.Barrier(16)

        def worker(_idx: int):
            v = WorkstationC2Verifier(
                node_id="ws-race",
                host_pubkey=pub,
                nonce_ledger=NonceLedger(db_path),
            )
            barrier.wait(timeout=5.0)
            r = v.verify_directive(raw_dir)
            return (r.ok, r.error_code)

        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
            outcomes = list(pool.map(worker, range(16)))

        self.assertEqual(sum(1 for ok, _ in outcomes if ok), 1, outcomes)
        self.assertEqual(sum(1 for ok, code in outcomes if not ok and code == "REPLAYED_NONCE"), 15, outcomes)

    def test_http_quorum_endpoint_rejects_client_injected_quorum_response(self) -> None:
        """Live FritnetHiveServer rejects a forged QuorumCheckResponse posted to /hive/v1/c2/quorum_check."""
        priv_path = str(self.root / "host_priv.ed25519")
        pub_path = str(self.root / "host_pub.ed25519")
        save_ed25519_keypair(priv_path, pub_path)
        hive = FritnetHostHive(
            ledger=ForensicLedger(str(self.root / "ledger.jsonl")),
            token_dir=str(self.root / "tokens"),
            snapshot_path=str(self.root / "snap.json"),
            c2_privkey_path=priv_path,
        )
        hive.register_node("ws-http")
        srv = FritnetHiveServer(hive, bind_host="127.0.0.1", port=0)
        host, port = srv.start()
        try:
            forged_resp = HostC2Signer(privkey_path=priv_path).sign_quorum_response(
                request_id=str(uuid.uuid4()),
                node_id="ws-http",
                challenge_nonce="a" * 32,
                status="quorum_healthy",
                breach_confirmed=False,
            )
            req = urllib.request.Request(
                f"http://{host}:{port}/hive/v1/c2/quorum_check",
                data=json.dumps(forged_resp).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req, timeout=5)
            self.assertEqual(ctx.exception.code, 400)
            body = ctx.exception.read().decode("utf-8")
            ctx.exception.close()
            self.assertIn("INVALID_SCHEMA", body)
        finally:
            srv.stop()


if __name__ == "__main__":
    unittest.main()
