"""Unit tests for CollectiveBreachStateMachine, C2CommandDispatcher, OutboxStore forensic chain, agent_hands containment lock, and fritshield-key-promote."""

from __future__ import annotations

import ast
import hashlib
import importlib
import importlib.machinery
import importlib.util
import json
import os
import sqlite3
import stat
import sys
import tempfile
import unittest
import uuid
from pathlib import Path
from typing import Any, Dict, List, Sequence, Tuple
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

# Isolation guard: private unwatched temp dir + test-only knowledge-gap ledger.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import _test_isolation  # noqa: E402,F401

from client.outbox import GENESIS_HASH, OutboxStore  # noqa: E402
from sentinel_modules.breach_state_machine import (  # noqa: E402
    BreachTrigger,
    C2CommandDispatcher,
    CollectiveBreachStateMachine,
    NodePosture,
)
from sentinel_modules.c2_protocol import (  # noqa: E402
    ALLOWED_C2_ACTIONS,
    HostC2Signer,
    NonceLedger,
    WorkstationC2Verifier,
    export_ed25519_pubkey_pem,
    export_x25519_pubkey_b64,
    generate_ed25519_keypair,
    generate_x25519_keypair,
    load_pinned_host_pubkey,
    save_ed25519_keypair,
    sign_key_rotation_pop,
    unseal_node_hmac_token,
    utc_iso_now,
)
from sentinel_modules.nftables_containment import NftablesContainmentManager  # noqa: E402


def _load_key_promote_module():
    helper_path = str(REPO_ROOT / "scripts" / "fritshield-key-promote")
    loader = importlib.machinery.SourceFileLoader("fritshield_key_promote_mod", helper_path)
    spec = importlib.util.spec_from_loader("fritshield_key_promote_mod", loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class TestOutboxForensicChain(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)
        self.db_path = str(self.root / "outbox.db")
        self.outbox = OutboxStore(self.db_path)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_wal_mode_hash_chain_and_tamper_detection(self) -> None:
        with sqlite3.connect(self.db_path) as conn:
            mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
        self.assertEqual(str(mode).lower(), "wal")

        e1 = self.outbox.record_forensic_event("ev_one", {"k": 1}, severity="high", priority=2)
        e2 = self.outbox.record_forensic_event("ev_two", {"k": 2}, severity="critical", priority=1)
        e3 = self.outbox.record_forensic_event("ev_three", {"k": 3}, severity="medium", priority=3)

        self.assertEqual(e1["prev_hash"], GENESIS_HASH)
        self.assertEqual(e2["prev_hash"], e1["entry_hash"])
        self.assertEqual(e3["prev_hash"], e2["entry_hash"])

        ok, count, msg = self.outbox.verify_forensic_chain()
        self.assertTrue(ok, msg)
        self.assertEqual(count, 3)

        # Pending breach alerts ordered by priority ASC, seq ASC
        alerts = self.outbox.pending_breach_alerts(limit=10)
        self.assertEqual([a["event_id"] for a in alerts], [e2["event_id"], e1["event_id"], e3["event_id"]])

        # Mark e2 delivered -> row preserved, chain still valid
        marked = self.outbox.mark_forensic_delivered([e2["event_id"]])
        self.assertEqual(marked, 1)
        ok_after_mark, count_after_mark, _ = self.outbox.verify_forensic_chain()
        self.assertTrue(ok_after_mark)
        self.assertEqual(count_after_mark, 3)
        remaining = self.outbox.pending_breach_alerts(limit=10)
        self.assertEqual([a["event_id"] for a in remaining], [e1["event_id"], e3["event_id"]])

        # Containment mode blocks prune_forensic_events() and persists across reopen
        self.outbox.set_containment_mode(True)
        reopened = OutboxStore(self.db_path)
        self.assertTrue(reopened.containment_mode)
        with self.assertRaises(RuntimeError):
            reopened.prune_forensic_events(keep_last=1)

        # Tampering detection 1: modify payload_json of seq 2
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("UPDATE forensic_events SET payload_json = '{\"tampered\":true}' WHERE seq = 2")
            conn.commit()
        ok_p, _, msg_p = self.outbox.verify_forensic_chain()
        self.assertFalse(ok_p)
        self.assertIn("Tampering detected", msg_p)

        # Tampering detection 2: modify prev_hash
        db2 = str(self.root / "outbox2.db")
        ob2 = OutboxStore(db2)
        ob2.record_forensic_event("a", {"v": 1})
        ob2.record_forensic_event("b", {"v": 2})
        with sqlite3.connect(db2) as conn:
            conn.execute("UPDATE forensic_events SET prev_hash = ? WHERE seq = 2", ("f" * 64,))
            conn.commit()
        ok_prev, _, msg_prev = ob2.verify_forensic_chain()
        self.assertFalse(ok_prev)
        self.assertIn("prev_hash mismatch", msg_prev)

        # Tampering detection 3: delete middle row (sequence gap)
        db3 = str(self.root / "outbox3.db")
        ob3 = OutboxStore(db3)
        ob3.record_forensic_event("a", {"v": 1})
        ob3.record_forensic_event("b", {"v": 2})
        ob3.record_forensic_event("c", {"v": 3})
        with sqlite3.connect(db3) as conn:
            conn.execute("DELETE FROM forensic_events WHERE seq = 2")
            conn.commit()
        ok_gap, _, msg_gap = ob3.verify_forensic_chain()
        self.assertFalse(ok_gap)
        self.assertIn("Sequence gap", msg_gap)


class TestAgentHandsContainmentLock(unittest.TestCase):
    @staticmethod
    def _import_agent_hands():
        with mock.patch.dict(
            sys.modules,
            {
                "pyautogui": mock.MagicMock(),
                "PIL": mock.MagicMock(),
                "PIL.Image": mock.MagicMock(),
                "PIL.ImageChops": mock.MagicMock(),
                "PIL.ImageGrab": mock.MagicMock(),
                "PIL.ImageStat": mock.MagicMock(),
                "google": mock.MagicMock(),
                "google.genai": mock.MagicMock(),
                "google.genai.types": mock.MagicMock(),
            },
        ):
            if "agent_hands" in sys.modules:
                del sys.modules["agent_hands"]
            return importlib.import_module("agent_hands")

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)
        self.lock_path = self.root / "containment.lock"
        self.audit_path = self.root / "audit.jsonl"

        self.agent_hands = self._import_agent_hands()
        self._orig_audit = self.agent_hands.AUDIT_LOG_PATH
        self._orig_env = os.environ.get("FRITSHIELD_CONTAINMENT_LOCK")
        self.agent_hands.AUDIT_LOG_PATH = str(self.audit_path)
        os.environ["FRITSHIELD_CONTAINMENT_LOCK"] = str(self.lock_path)
        self.agent_hands.telegram_session.reset()

    def tearDown(self) -> None:
        self.agent_hands.telegram_session.reset()
        self.agent_hands.AUDIT_LOG_PATH = self._orig_audit
        if self._orig_env is None:
            os.environ.pop("FRITSHIELD_CONTAINMENT_LOCK", None)
        else:
            os.environ["FRITSHIELD_CONTAINMENT_LOCK"] = self._orig_env
        self.tmpdir.cleanup()

    def _read_audit_entries(self) -> List[Dict[str, Any]]:
        if not self.audit_path.exists():
            return []
        return [
            json.loads(line)
            for line in self.audit_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    def test_is_containment_locked_fail_closed_semantics(self) -> None:
        # Absent -> False
        self.assertFalse(self.agent_hands.is_containment_locked(str(self.lock_path)))

        # Valid active lock -> True
        self.lock_path.write_text(json.dumps({"locked": True, "posture": "CONTAINMENT"}), encoding="utf-8")
        self.assertTrue(self.agent_hands.is_containment_locked(str(self.lock_path)))

        # Explicitly unlocked -> False
        self.lock_path.write_text(json.dumps({"locked": False, "posture": "NORMAL"}), encoding="utf-8")
        self.assertFalse(self.agent_hands.is_containment_locked(str(self.lock_path)))

        # Corrupt JSON -> fail-closed True
        self.lock_path.write_text("{corrupt json", encoding="utf-8")
        self.assertTrue(self.agent_hands.is_containment_locked(str(self.lock_path)))

        # Symlink -> fail-closed True
        unlocked_target = self.root / "unlocked.json"
        unlocked_target.write_text(json.dumps({"locked": False, "posture": "NORMAL"}), encoding="utf-8")
        sym_lock = self.root / "sym.lock"
        sym_lock.symlink_to(unlocked_target)
        self.assertTrue(self.agent_hands.is_containment_locked(str(sym_lock)))

    def test_run_mission_and_telegram_post_suspend_on_containment_lock(self) -> None:
        dummy_img = mock.MagicMock()

        # 1. Active lock at run_mission() entry aborts immediately
        self.lock_path.write_text(json.dumps({"locked": True, "posture": "CONTAINMENT"}), encoding="utf-8")
        with mock.patch.object(self.agent_hands, "grab_roi_pil", return_value=dummy_img) as mock_grab, \
             mock.patch.object(self.agent_hands, "decide_next_step") as mock_decide:
            self.agent_hands.run_mission("test mission", max_steps=2, provider="ollama")
            mock_grab.assert_not_called()
            mock_decide.assert_not_called()
        entries = self._read_audit_entries()
        self.assertTrue(any(e.get("policy_decision") == "containment_suspended" for e in entries))

        # 2. _execute_telegram_post() directly suspends when lock active
        self.audit_path.unlink(missing_ok=True)
        with mock.patch.object(self.agent_hands, "focus_telegram_window") as mock_focus, \
             mock.patch.object(self.agent_hands, "enter_telegram_text") as mock_enter:
            res = self.agent_hands._execute_telegram_post("hello", 100, 100, kind="interval", label="60s")
            self.assertIn("BLOCKED:", res)
            mock_focus.assert_not_called()
            mock_enter.assert_not_called()
        entries = self._read_audit_entries()
        self.assertEqual(entries[-1]["policy_decision"], "containment_suspended")

        # 3. Lock raised after grab_roi_pil() aborts at loop top BEFORE pre-step Telegram guard
        self.lock_path.unlink(missing_ok=True)
        self.audit_path.unlink(missing_ok=True)
        self.agent_hands.telegram_session.configure(
            message="scheduled post",
            input_x=100,
            input_y=200,
            interval=60,
            post_immediately=True,
        )

        def grab_then_lock():
            self.lock_path.write_text(json.dumps({"locked": True, "posture": "CONTAINMENT"}), encoding="utf-8")
            return dummy_img

        with mock.patch.object(self.agent_hands, "grab_roi_pil", side_effect=grab_then_lock), \
             mock.patch.object(self.agent_hands, "pil_to_jpeg_bytes", return_value=b"jpg"), \
             mock.patch.object(self.agent_hands, "_execute_telegram_post") as mock_tg_post, \
             mock.patch.object(self.agent_hands, "decide_next_step") as mock_decide:
            self.agent_hands.run_mission("tg mission", max_steps=2, provider="ollama")
            mock_tg_post.assert_not_called()
            mock_decide.assert_not_called()
        entries = self._read_audit_entries()
        self.assertTrue(
            any(
                e.get("policy_decision") == "containment_suspended"
                and e.get("args", {}).get("phase") == "run_mission_loop_top"
                for e in entries
            )
        )

        # 4. Lock raised during decide_next_step() aborts BEFORE handler execution
        self.agent_hands.telegram_session.reset()
        self.lock_path.unlink(missing_ok=True)
        self.audit_path.unlink(missing_ok=True)
        tool_called = {"clicked": False}

        def decide_then_lock(**kwargs):
            self.lock_path.write_text(json.dumps({"locked": True, "posture": "CONTAINMENT"}), encoding="utf-8")
            return self.agent_hands.StepDecision(
                provider="ollama",
                model="gemma4-fast",
                calls=[self.agent_hands.ActionCall(name="click_screen", args={"x": 10, "y": 10})],
            )

        with mock.patch.object(self.agent_hands, "grab_roi_pil", return_value=dummy_img), \
             mock.patch.object(self.agent_hands, "pil_to_jpeg_bytes", return_value=b"jpg"), \
             mock.patch.object(self.agent_hands, "decide_next_step", side_effect=decide_then_lock), \
             mock.patch.object(self.agent_hands, "click_screen", side_effect=lambda **kw: tool_called.__setitem__("clicked", True) or "ok"):
            self.agent_hands.run_mission("tool mission", max_steps=2, provider="ollama")
        self.assertFalse(tool_called["clicked"])
        entries = self._read_audit_entries()
        self.assertTrue(
            any(
                e.get("policy_decision") == "containment_suspended"
                and e.get("args", {}).get("phase") == "pre_tool_execution"
                for e in entries
            )
        )


class TestBreachStateMachineAndDispatcher(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)
        self.privkey_path = str(self.root / "host_privkey.ed25519")
        self.pubkey_path = str(self.root / "host_pubkey.ed25519")
        self.nonce_db_path = str(self.root / "nonce_ledger.db")
        self.state_path = str(self.root / "posture_state.json")
        self.lock_path = str(self.root / "containment.lock")
        self.outbox_db_path = str(self.root / "outbox.db")
        self.token_path = str(self.root / "node.token")
        self.pending_rot_path = str(self.root / "pending_rotation.json")

        self.privkey, self.pubkey = save_ed25519_keypair(self.privkey_path, self.pubkey_path)
        self.signer = HostC2Signer(privkey=self.privkey)
        self.now = 1797107000.0

        self.nft_calls: List[List[str]] = []
        self.nft_manager = NftablesContainmentManager(
            command_runner=self._fake_nft_runner,
            euid_provider=lambda: 1000,
        )
        self.outbox = OutboxStore(self.outbox_db_path)
        self.nonce_ledger = NonceLedger(self.nonce_db_path)
        self.verifier = WorkstationC2Verifier(
            node_id="ws-01",
            host_pubkey_path=self.pubkey_path,
            nonce_ledger=self.nonce_ledger,
            clock_fn=lambda: self.now,
        )
        self.ai_lock_events: List[Tuple[bool, str]] = []
        self.sm = CollectiveBreachStateMachine(
            node_id="ws-01",
            state_path=self.state_path,
            lock_path=self.lock_path,
            nft_manager=self.nft_manager,
            outbox=self.outbox,
            ai_lock_callback=lambda locked, reason: self.ai_lock_events.append((locked, reason)),
            verifier=self.verifier,
            elevate_on_missed_heartbeat=True,
            heartbeat_interval_sec=30.0,
            deadman_missed_heartbeats=3,
            invalid_sig_threshold=5,
            invalid_sig_window_sec=60.0,
            clock_fn=lambda: self.now,
        )

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def _fake_nft_runner(self, cmd: Sequence[str]):
        self.nft_calls.append(list(cmd))
        return (0, "", "")

    def test_deadman_switch_heartbeat_reset_and_no_auto_recovery(self) -> None:
        self.assertEqual(self.sm.posture, NodePosture.NORMAL)

        # 1st missed heartbeat -> ELEVATED
        r1 = self.sm.record_missed_heartbeat(now=self.now)
        self.assertEqual(r1["posture"], "ELEVATED")
        self.assertEqual(self.sm.missed_heartbeats, 1)

        # Authenticated heartbeat resets missed counter
        self.sm.record_authenticated_heartbeat(host_ip="192.168.50.10", now=self.now + 5)
        self.assertEqual(self.sm.missed_heartbeats, 0)
        self.assertEqual(self.sm.hive_host_ip, "192.168.50.10")

        # 3 missed heartbeats -> CONTAINMENT (arm_rollback=False)
        self.sm.record_missed_heartbeat(now=self.now + 40)
        self.assertEqual(self.sm.posture, NodePosture.ELEVATED)
        self.sm.record_missed_heartbeat(now=self.now + 70)
        self.assertEqual(self.sm.posture, NodePosture.ELEVATED)
        r3 = self.sm.record_missed_heartbeat(now=self.now + 100)
        self.assertEqual(r3["posture"], "CONTAINMENT")
        self.assertEqual(self.sm.trigger_source, "deadman_switch")
        self.assertFalse(r3["firewall"]["rollback_armed"])
        self.assertTrue(Path(self.lock_path).is_file())
        self.assertTrue(self.outbox.containment_mode)
        self.assertTrue(self.ai_lock_events[-1][0])

        # Heartbeat resumption NEVER auto-recovers out of CONTAINMENT
        self.sm.record_authenticated_heartbeat(host_ip="192.168.50.10", now=self.now + 120)
        self.assertEqual(self.sm.posture, NodePosture.CONTAINMENT)

    def test_local_breach_triggers_quorum_pass_and_fail(self) -> None:
        self.sm.record_authenticated_heartbeat(host_ip="192.168.50.10", now=self.now)

        # 1. Healthy signed QuorumCheckResponse keeps node in ELEVATED (no CONTAINMENT)
        def healthy_quorum(request_id: str, trigger: str, challenge_nonce: str, evidence: Dict[str, Any]):
            return self.signer.sign_quorum_response(
                request_id=request_id,
                node_id="ws-01",
                challenge_nonce=challenge_nonce,
                status="quorum_healthy",
                breach_confirmed=False,
                active_breach_nodes=0,
                issued_at_utc=utc_iso_now(self.now),
            )

        # 4 invalid sigs stay below threshold (5)
        for i in range(4):
            res_below = self.sm.record_invalid_signature(now=self.now + i, detail="bad sig", quorum_checker=healthy_quorum)
            self.assertFalse(res_below.get("threshold_reached"))
            self.assertEqual(self.sm.posture, NodePosture.NORMAL)

        # 5th invalid sig triggers INVALID_SIGNATURE_FLOOD -> healthy quorum keeps ELEVATED
        res_flood = self.sm.record_invalid_signature(now=self.now + 5, detail="bad sig 5", quorum_checker=healthy_quorum)
        self.assertTrue(res_flood["quorum_passed"])
        self.assertEqual(self.sm.posture, NodePosture.ELEVATED)

        # 2. Bad challenge_nonce or unreachable Host or breach_confirmed=True enters CONTAINMENT
        def stale_nonce_quorum(request_id: str, trigger: str, challenge_nonce: str, evidence: Dict[str, Any]):
            return self.signer.sign_quorum_response(
                request_id=request_id,
                node_id="ws-01",
                challenge_nonce="wrong_nonce_" + "0" * 32,
                status="quorum_healthy",
                breach_confirmed=False,
                issued_at_utc=utc_iso_now(self.now),
            )

        res_bad_nonce = self.sm.trigger_local_breach(
            BreachTrigger.HASH_DRIFT,
            evidence={"path": "/opt/sentinel-healer/fritnet_hive.py"},
            quorum_checker=stale_nonce_quorum,
            now=self.now + 10,
        )
        self.assertFalse(res_bad_nonce["quorum_passed"])
        self.assertEqual(self.sm.posture, NodePosture.CONTAINMENT)
        self.assertEqual(self.sm.trigger_source, "local_breach_quorum_failed")
        self.assertTrue(any(a["priority"] == 1 for a in self.outbox.pending_breach_alerts()))

        # Also verify LOCAL_PRIVESC_INDICATOR with unreachable quorum enters CONTAINMENT
        sm2 = CollectiveBreachStateMachine(
            node_id="ws-02",
            state_path=str(self.root / "state2.json"),
            lock_path=str(self.root / "lock2.lock"),
            nft_manager=self.nft_manager,
            outbox=OutboxStore(str(self.root / "ob2.db")),
            verifier=self.verifier,
            clock_fn=lambda: self.now,
        )
        res_unreach = sm2.trigger_local_breach(
            BreachTrigger.LOCAL_PRIVESC_INDICATOR,
            evidence={"detail": "sudoers tampered"},
            quorum_checker=lambda **kw: None,
            now=self.now,
        )
        self.assertFalse(res_unreach["quorum_passed"])
        self.assertEqual(sm2.posture, NodePosture.CONTAINMENT)

    def test_startup_reconciliation_and_corrupt_or_symlink_state_fail_closed(self) -> None:
        # Enter CONTAINMENT and persist posture_state.json
        self.sm.apply_host_posture(
            NodePosture.CONTAINMENT,
            reason="Host quarantine",
            host_ip="192.168.50.10",
            now=self.now,
        )
        # Simulate reboot: remove runtime lock_path, clear nft_calls, instantiate new state machine
        Path(self.lock_path).unlink()
        self.nft_calls.clear()
        reboot_ai_locks: List[bool] = []
        reboot_outbox = OutboxStore(self.outbox_db_path)
        reboot_sm = CollectiveBreachStateMachine(
            node_id="ws-01",
            state_path=self.state_path,
            lock_path=self.lock_path,
            nft_manager=self.nft_manager,
            outbox=reboot_outbox,
            ai_lock_callback=lambda locked, _r: reboot_ai_locks.append(locked),
            clock_fn=lambda: self.now + 500,
        )
        self.assertEqual(reboot_sm.posture, NodePosture.CONTAINMENT)
        self.assertTrue(Path(self.lock_path).is_file())
        self.assertTrue(reboot_outbox.containment_mode)
        self.assertEqual(reboot_ai_locks, [True])
        self.assertTrue(any("apply" in c for c in self.nft_calls))

        # Corrupt posture_state.json -> fail-closed CONTAINMENT
        corrupt_state = self.root / "corrupt_state.json"
        corrupt_state.write_text("{not valid json", encoding="utf-8")
        corrupt_lock = self.root / "corrupt.lock"
        sm_corrupt = CollectiveBreachStateMachine(
            node_id="ws-corrupt",
            state_path=str(corrupt_state),
            lock_path=str(corrupt_lock),
            nft_manager=self.nft_manager,
            clock_fn=lambda: self.now,
        )
        self.assertEqual(sm_corrupt.posture, NodePosture.CONTAINMENT)
        self.assertEqual(sm_corrupt.trigger_source, "corrupt_posture_state")
        self.assertTrue(corrupt_lock.is_file())

        # Symlinked posture_state.json -> fail-closed CONTAINMENT
        good_target = self.root / "good_target.json"
        good_target.write_text(
            json.dumps({"posture": "NORMAL", "updated_at_utc": utc_iso_now(self.now)}),
            encoding="utf-8",
        )
        sym_state = self.root / "sym_state.json"
        sym_state.symlink_to(good_target)
        sym_lock = self.root / "sym.lock"
        sm_sym = CollectiveBreachStateMachine(
            node_id="ws-sym",
            state_path=str(sym_state),
            lock_path=str(sym_lock),
            nft_manager=self.nft_manager,
            clock_fn=lambda: self.now,
        )
        self.assertEqual(sm_sym.posture, NodePosture.CONTAINMENT)
        self.assertEqual(sm_sym.trigger_source, "corrupt_posture_state")
        self.assertTrue(sym_lock.is_file())

    def test_dispatcher_allowlist_zero_shell_posture_attest_purge_and_rotations(self) -> None:
        # Static AST verification: breach_state_machine.py uses zero shell=True, os.system, eval, exec
        src = (REPO_ROOT / "sentinel_modules" / "breach_state_machine.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    self.assertNotIn(node.func.id, {"eval", "exec"})
                if isinstance(node.func, ast.Attribute) and node.func.attr in {"system", "popen"}:
                    self.fail(f"Forbidden shell call {node.func.attr}")
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant):
                        self.assertFalse(kw.value.value)

        # Prepare safe attestable fixture tree
        attest_dir = self.root / "attest_root"
        attest_dir.mkdir(mode=0o755)
        bin_file = attest_dir / "fritnet_hive.py"
        bin_file.write_text("print('ok')\n", encoding="utf-8")
        extra_ok = attest_dir / "extra.py"
        extra_ok.write_text("# extra\n", encoding="utf-8")
        sym_file = attest_dir / "bad_link.py"
        sym_file.symlink_to(bin_file)

        # Initial node.token
        Path(self.token_path).write_text("1" * 64 + "\n", encoding="utf-8")
        os.chmod(self.token_path, 0o600)

        token_updates: List[Tuple[str, Any, float]] = []
        purged_calls: List[List[str]] = []
        key_promote_mod = _load_key_promote_module()

        dispatcher = C2CommandDispatcher(
            verifier=self.verifier,
            state_machine=self.sm,
            nft_manager=self.nft_manager,
            outbox=self.outbox,
            token_path=self.token_path,
            pending_rotation_path=self.pending_rot_path,
            host_pubkey_path=self.pubkey_path,
            token_update_callback=lambda a, p, g: token_updates.append((a, p, g)),
            context_purge_callback=lambda targets: purged_calls.append(list(targets)) or {t: "cleared" for t in targets},
            key_promoter=lambda rot_id, pub_p, pend_p: (
                bool(key_promote_mod.promote_host_key(rot_id, pubkey_path=pub_p, pending_path=pend_p, now_epoch=self.now, chown_fritshield=False).get("ok")),
                "promoted",
            ),
            attest_allowed_prefixes=(str(attest_dir) + "/",),
            attest_default_targets={"binaries": [str(bin_file)], "systemd": [], "keys": []},
            clock_fn=lambda: self.now,
        )
        self.assertEqual(tuple(dispatcher._handlers.keys()), ALLOWED_C2_ACTIONS)

        # 1. Unknown action rejected
        bad_cmd = self.signer.sign_directive(
            action="ENFORCE_POSTURE",
            params={"posture": "NORMAL"},
            target_node_id="ws-01",
            issued_at_utc=utc_iso_now(self.now),
        )
        bad_cmd["action"] = "RUN_SHELL"
        self.assertEqual(dispatcher.dispatch_directive(bad_cmd)["error_code"], "INVALID_SCHEMA")

        # 2. QUARANTINE_NODE -> CONTAINMENT, then ENFORCE_POSTURE(NORMAL) -> NORMAL
        q_env = self.signer.sign_directive(
            action="QUARANTINE_NODE",
            params={"reason": "quarantine", "host_ip": "192.168.50.10", "arm_rollback": True},
            target_node_id="ws-01",
            issued_at_utc=utc_iso_now(self.now),
        )
        q_res = dispatcher.dispatch_directive(q_env)
        self.assertTrue(q_res["ok"])
        self.assertEqual(self.sm.posture, NodePosture.CONTAINMENT)
        self.assertTrue(Path(self.lock_path).is_file())

        norm_env = self.signer.sign_directive(
            action="ENFORCE_POSTURE",
            params={"posture": "NORMAL", "reason": "cleared"},
            target_node_id="ws-01",
            issued_at_utc=utc_iso_now(self.now),
        )
        norm_res = dispatcher.dispatch_directive(norm_env)
        self.assertTrue(norm_res["ok"])
        self.assertEqual(self.sm.posture, NodePosture.NORMAL)
        self.assertFalse(Path(self.lock_path).exists())
        self.assertFalse(self.outbox.containment_mode)

        # 3. ATTEST_INTEGRITY hashes regular files cleanly
        att_env = self.signer.sign_directive(
            action="ATTEST_INTEGRITY",
            params={"include_binaries": True, "include_systemd": False, "include_keys": False},
            target_node_id="ws-01",
            issued_at_utc=utc_iso_now(self.now),
        )
        att_res = dispatcher.dispatch_directive(att_env)
        self.assertTrue(att_res["ok"])
        expected_sha = hashlib.sha256(bin_file.read_bytes()).hexdigest()
        self.assertEqual(att_res["attestation"]["hashes"][str(bin_file)], expected_sha)

        # Symlink target rejected by ATTEST_INTEGRITY
        dispatcher.attest_default_targets = {"binaries": [str(sym_file)], "systemd": [], "keys": []}
        att_bad = self.signer.sign_directive(
            action="ATTEST_INTEGRITY",
            params={"include_binaries": True, "include_systemd": False, "include_keys": False},
            target_node_id="ws-01",
            issued_at_utc=utc_iso_now(self.now),
        )
        att_bad_res = dispatcher.dispatch_directive(att_bad)
        self.assertFalse(att_bad_res["ok"])
        self.assertEqual(att_bad_res["attestation"]["rejected"][str(sym_file)], "symlink_rejected")

        # 4. ROTATE_NODE_KEYS (`node_hmac`): propose -> commit, and abort
        host_x_priv, host_x_pub = generate_x25519_keypair()
        rot_hmac_id = str(uuid.uuid4())
        prop_hmac = self.signer.sign_directive(
            action="ROTATE_NODE_KEYS",
            params={
                "stage": "propose",
                "rotation_id": rot_hmac_id,
                "key_type": "node_hmac",
                "challenge_nonce": "hmac_challenge_0123456789abcdefgh",
                "grace_seconds": 300,
                "host_x25519_pubkey_b64": export_x25519_pubkey_b64(host_x_pub),
            },
            target_node_id="ws-01",
            issued_at_utc=utc_iso_now(self.now),
        )
        prop_hmac_res = dispatcher.dispatch_directive(prop_hmac)
        self.assertTrue(prop_hmac_res["ok"])
        sealed_resp = prop_hmac_res["rotation_response"]
        unsealed_tok = unseal_node_hmac_token(host_x_priv, sealed_resp, "ws-01")

        commit_hmac = self.signer.sign_directive(
            action="ROTATE_NODE_KEYS",
            params={
                "stage": "commit",
                "rotation_id": rot_hmac_id,
                "key_type": "node_hmac",
                "grace_seconds": 300,
                "key_commitment_sha256": sealed_resp["key_commitment_sha256"],
            },
            target_node_id="ws-01",
            issued_at_utc=utc_iso_now(self.now),
        )
        commit_hmac_res = dispatcher.dispatch_directive(commit_hmac)
        self.assertTrue(commit_hmac_res["ok"])
        self.assertEqual(Path(self.token_path).read_text(encoding="utf-8").strip(), unsealed_tok)
        self.assertEqual(stat.S_IMODE(os.stat(self.token_path).st_mode), 0o600)
        self.assertFalse(Path(self.pending_rot_path).exists())
        self.assertEqual(token_updates[-1][0], unsealed_tok)

        # Abort cleans up pending rotation without changing node.token
        rot_abort_id = str(uuid.uuid4())
        prop_abort = self.signer.sign_directive(
            action="ROTATE_NODE_KEYS",
            params={
                "stage": "propose",
                "rotation_id": rot_abort_id,
                "key_type": "node_hmac",
                "challenge_nonce": "abort_challenge_0123456789abcdef",
                "host_x25519_pubkey_b64": export_x25519_pubkey_b64(host_x_pub),
            },
            target_node_id="ws-01",
            issued_at_utc=utc_iso_now(self.now),
        )
        self.assertTrue(dispatcher.dispatch_directive(prop_abort)["ok"])
        abort_env = self.signer.sign_directive(
            action="ROTATE_NODE_KEYS",
            params={"stage": "abort", "rotation_id": rot_abort_id, "key_type": "node_hmac"},
            target_node_id="ws-01",
            issued_at_utc=utc_iso_now(self.now),
        )
        self.assertTrue(dispatcher.dispatch_directive(abort_env)["ok"])
        self.assertEqual(Path(self.token_path).read_text(encoding="utf-8").strip(), unsealed_tok)
        self.assertFalse(Path(self.pending_rot_path).exists())

        # 5. ROTATE_NODE_KEYS (`host_ed25519`): PoP + fritshield-key-promote
        new_priv, new_pub = generate_ed25519_keypair()
        new_pem = export_ed25519_pubkey_pem(new_pub)
        rot_ed_id = str(uuid.uuid4())
        ed_chal = "ed25519_challenge_0123456789abcdef"

        # Bad PoP signature rejected
        bad_pop = sign_key_rotation_pop(self.privkey, challenge_nonce=ed_chal, rotation_id=rot_ed_id, new_host_pubkey=self.pubkey)
        prop_ed_bad = self.signer.sign_directive(
            action="ROTATE_NODE_KEYS",
            params={
                "stage": "propose",
                "rotation_id": rot_ed_id,
                "key_type": "host_ed25519",
                "challenge_nonce": ed_chal,
                "new_host_pubkey_pem": new_pem,
                "new_key_pop_signature": bad_pop,
            },
            target_node_id="ws-01",
            issued_at_utc=utc_iso_now(self.now),
        )
        prop_ed_bad_res = dispatcher.dispatch_directive(prop_ed_bad)
        self.assertFalse(prop_ed_bad_res["ok"])
        self.assertEqual(prop_ed_bad_res["error_code"], "INVALID_POP_SIGNATURE")

        # Valid PoP propose + commit promotes host_pubkey.ed25519
        good_pop = sign_key_rotation_pop(new_priv, challenge_nonce=ed_chal, rotation_id=rot_ed_id, new_host_pubkey=new_pem)
        prop_ed = self.signer.sign_directive(
            action="ROTATE_NODE_KEYS",
            params={
                "stage": "propose",
                "rotation_id": rot_ed_id,
                "key_type": "host_ed25519",
                "challenge_nonce": ed_chal,
                "grace_seconds": 300,
                "new_host_pubkey_pem": new_pem,
                "new_key_pop_signature": good_pop,
            },
            target_node_id="ws-01",
            issued_at_utc=utc_iso_now(self.now),
        )
        self.assertTrue(dispatcher.dispatch_directive(prop_ed)["ok"])

        commit_ed = self.signer.sign_directive(
            action="ROTATE_NODE_KEYS",
            params={
                "stage": "commit",
                "rotation_id": rot_ed_id,
                "key_type": "host_ed25519",
            },
            target_node_id="ws-01",
            issued_at_utc=utc_iso_now(self.now),
        )
        commit_ed_res = dispatcher.dispatch_directive(commit_ed)
        self.assertTrue(commit_ed_res["ok"], commit_ed_res)
        self.assertEqual(export_ed25519_pubkey_pem(load_pinned_host_pubkey(self.pubkey_path)), new_pem)

        # New Host key now verifies directives; old key is rejected
        new_signer = HostC2Signer(privkey=new_priv)
        purge_env = new_signer.sign_directive(
            action="PURGE_LOCAL_CONTEXT",
            params={"targets": ["ollama_sessions", "tmp_triage_cache"], "preserve_forensics": True},
            target_node_id="ws-01",
            issued_at_utc=utc_iso_now(self.now),
        )
        purge_res = dispatcher.dispatch_directive(purge_env)
        self.assertTrue(purge_res["ok"])
        self.assertEqual(purged_calls[-1], ["ollama_sessions", "tmp_triage_cache"])

        # Forensics, nonce ledger, and posture_state remain intact after PURGE_LOCAL_CONTEXT
        self.assertTrue(Path(self.nonce_db_path).is_file())
        self.assertTrue(Path(self.outbox_db_path).is_file())
        self.assertTrue(Path(self.state_path).is_file())
        ok_chain, count_chain, _ = self.outbox.verify_forensic_chain()
        self.assertTrue(ok_chain)
        self.assertGreater(count_chain, 0)

    def test_fritshield_key_promote_sudo_override_rejection(self) -> None:
        mod = _load_key_promote_module()
        rot_id = str(uuid.uuid4())
        with mock.patch.dict(os.environ, {"SUDO_UID": "999", "SUDO_USER": "fritshield"}, clear=False):
            with self.assertRaises(ValueError):
                mod._parse_cli_args([rot_id, "--pubkey-path", "/tmp/evil.pub"])
            with self.assertRaises(ValueError):
                mod._parse_cli_args(["--pending-path", "/tmp/evil.json", rot_id])
            parsed_id, pub_p, pend_p, do_chown = mod._parse_cli_args([rot_id])
            self.assertEqual(parsed_id, rot_id)
            self.assertEqual(pub_p, "/etc/fritshield/host_pubkey.ed25519")
            self.assertEqual(pend_p, "/var/lib/fritshield/pending_rotation.json")
            self.assertTrue(do_chown)

    def test_quorum_fails_closed_without_c2_verifier(self) -> None:
        sm_no_ver = CollectiveBreachStateMachine(
            node_id="ws-nover",
            state_path=str(self.root / "nover_state.json"),
            lock_path=str(self.root / "nover.lock"),
            nft_manager=self.nft_manager,
            outbox=OutboxStore(str(self.root / "nover_outbox.db")),
            verifier=None,
            clock_fn=lambda: self.now,
        )
        # Even if quorum_checker returns a syntactically valid healthy quorum dict,
        # missing verifier must fail closed (`no_c2_verifier_configured`) -> CONTAINMENT.
        fake_healthy = self.signer.sign_quorum_response(
            request_id=str(uuid.uuid4()),
            node_id="ws-nover",
            challenge_nonce="nover_challenge_0123456789abcdef",
            status="quorum_healthy",
            breach_confirmed=False,
            issued_at_utc=utc_iso_now(self.now),
        )
        res = sm_no_ver.trigger_local_breach(
            BreachTrigger.INVALID_SIGNATURE_FLOOD,
            evidence={"count": 5},
            quorum_checker=lambda **kw: {
                **fake_healthy,
                "request_id": kw["request_id"],
                "challenge_nonce": kw["challenge_nonce"],
            },
            now=self.now,
        )
        self.assertFalse(res["quorum_passed"])
        self.assertEqual(res["quorum_reason"], "no_c2_verifier_configured")
        self.assertEqual(sm_no_ver.posture, NodePosture.CONTAINMENT)
        self.assertEqual(sm_no_ver.trigger_source, "local_breach_quorum_failed")

    def test_fritshield_key_promote_rejects_expired_signed_directives_despite_tampered_expires_at(self) -> None:
        mod = _load_key_promote_module()
        new_priv, new_pub = generate_ed25519_keypair()
        new_pem = export_ed25519_pubkey_pem(new_pub)
        orig_pem = export_ed25519_pubkey_pem(self.pubkey)

        # Case 1: Signed propose directive grace window expired, unsigned expires_at_epoch tampered to future
        rot_id_1 = str(uuid.uuid4())
        chal_1 = "expired_propose_chal_0123456789ab"
        pop_1 = sign_key_rotation_pop(new_priv, challenge_nonce=chal_1, rotation_id=rot_id_1, new_host_pubkey=new_pem)
        old_ts = utc_iso_now(self.now - 500.0)
        prop_expired = self.signer.sign_directive(
            action="ROTATE_NODE_KEYS",
            params={
                "stage": "propose",
                "rotation_id": rot_id_1,
                "key_type": "host_ed25519",
                "challenge_nonce": chal_1,
                "grace_seconds": 60,
                "new_host_pubkey_pem": new_pem,
                "new_key_pop_signature": pop_1,
            },
            target_node_id="ws-01",
            ttl_seconds=60,
            issued_at_utc=old_ts,
        )
        commit_fresh = self.signer.sign_directive(
            action="ROTATE_NODE_KEYS",
            params={"stage": "commit", "rotation_id": rot_id_1, "key_type": "host_ed25519"},
            target_node_id="ws-01",
            ttl_seconds=60,
            issued_at_utc=utc_iso_now(self.now),
        )
        pend_1 = self.root / "pend_exp_prop.json"
        pend_1.write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "rotation_id": rot_id_1,
                    "key_type": "host_ed25519",
                    "new_host_pubkey_pem": new_pem,
                    "propose_directive": prop_expired,
                    "commit_directive": commit_fresh,
                    "expires_at_epoch": self.now + 99999.0,
                }
            ),
            encoding="utf-8",
        )
        os.chmod(pend_1, 0o600)
        with self.assertRaises(ValueError) as ctx1:
            mod.promote_host_key(
                rot_id_1,
                pubkey_path=self.pubkey_path,
                pending_path=str(pend_1),
                now_epoch=self.now,
                chown_fritshield=False,
            )
        self.assertIn("expired", str(ctx1.exception).lower())
        self.assertEqual(export_ed25519_pubkey_pem(load_pinned_host_pubkey(self.pubkey_path)), orig_pem)

        # Case 2: Signed commit directive TTL expired, unsigned expires_at_epoch tampered to future
        rot_id_2 = str(uuid.uuid4())
        chal_2 = "expired_commit_chal_0123456789abc"
        pop_2 = sign_key_rotation_pop(new_priv, challenge_nonce=chal_2, rotation_id=rot_id_2, new_host_pubkey=new_pem)
        prop_valid = self.signer.sign_directive(
            action="ROTATE_NODE_KEYS",
            params={
                "stage": "propose",
                "rotation_id": rot_id_2,
                "key_type": "host_ed25519",
                "challenge_nonce": chal_2,
                "grace_seconds": 3600,
                "new_host_pubkey_pem": new_pem,
                "new_key_pop_signature": pop_2,
            },
            target_node_id="ws-01",
            ttl_seconds=3600,
            issued_at_utc=utc_iso_now(self.now - 100.0),
        )
        commit_expired = self.signer.sign_directive(
            action="ROTATE_NODE_KEYS",
            params={"stage": "commit", "rotation_id": rot_id_2, "key_type": "host_ed25519"},
            target_node_id="ws-01",
            ttl_seconds=60,
            issued_at_utc=utc_iso_now(self.now - 90.0),
        )
        pend_2 = self.root / "pend_exp_commit.json"
        pend_2.write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "rotation_id": rot_id_2,
                    "key_type": "host_ed25519",
                    "new_host_pubkey_pem": new_pem,
                    "propose_directive": prop_valid,
                    "commit_directive": commit_expired,
                    "expires_at_epoch": self.now + 99999.0,
                }
            ),
            encoding="utf-8",
        )
        os.chmod(pend_2, 0o600)
        with self.assertRaises(ValueError) as ctx2:
            mod.promote_host_key(
                rot_id_2,
                pubkey_path=self.pubkey_path,
                pending_path=str(pend_2),
                now_epoch=self.now,
                chown_fritshield=False,
            )
        self.assertIn("expired", str(ctx2.exception).lower())
        self.assertEqual(export_ed25519_pubkey_pem(load_pinned_host_pubkey(self.pubkey_path)), orig_pem)


if __name__ == "__main__":
    unittest.main()
