"""Automated verification tests for Host <-> Peer AI collaboration, tier-aware SKILL.md budgeting,
dual Ed25519/HMAC advisory security, cross-peer correlation, and stream logging.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import stat
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any, Dict, List
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _test_isolation  # noqa: E402,F401

from client.outbox import OutboxStore  # noqa: E402
from sentinel_modules.breach_state_machine import (  # noqa: E402
    C2CommandDispatcher,
    CollectiveBreachStateMachine,
)
from sentinel_modules.c2_protocol import (  # noqa: E402
    ALLOWED_C2_ACTIONS,
    HostC2Signer,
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
from sentinel_modules.hive_protocol import (  # noqa: E402
    ALLOWED_TASK_TYPES,
    build_client_telemetry_digest,
    build_hive_task_delegation,
    build_host_ai_advisory,
    normalize_ai_report,
    validate_ai_report,
    validate_client_telemetry_digest,
    validate_host_ai_advisory,
    verify_hive_payload,
    verify_host_ai_advisory,
)
from sentinel_modules.ledger import ForensicLedger  # noqa: E402
from sentinel_modules.nftables_containment import NftablesContainmentManager  # noqa: E402
from sentinel_modules.security_utils import redact_secrets  # noqa: E402
from sentinel_modules.triage_skill import (  # noqa: E402
    TIER1_SKILL_DIGEST_MAX_TOKENS,
    WORKSTATION_SKILL_IDS,
    build_workstation_skill_block,
    clear_knowledgebank_cache,
    estimate_token_count,
    get_knowledgebank_info,
    load_workstation_skills,
)
from updater import suite_updater  # noqa: E402


class TestKnowledgebankWorkstationSkillsAndMirroring(unittest.TestCase):
    def setUp(self) -> None:
        clear_knowledgebank_cache()

    def tearDown(self) -> None:
        clear_knowledgebank_cache()

    def test_tier1_skill_digest_budget_and_coverage(self) -> None:
        block = build_workstation_skill_block(tier=1)
        self.assertTrue(block)
        self.assertLessEqual(estimate_token_count(block), TIER1_SKILL_DIGEST_MAX_TOKENS)
        self.assertLessEqual(len(block), 900)
        for skill_id in WORKSTATION_SKILL_IDS:
            self.assertIn(skill_id, block)

    def test_tier2_and_tier3_full_rules_and_manifest_backcompat(self) -> None:
        t2 = build_workstation_skill_block(tier=2)
        t3 = build_workstation_skill_block(tier=3)
        self.assertGreater(estimate_token_count(t2), TIER1_SKILL_DIGEST_MAX_TOKENS)
        self.assertGreater(estimate_token_count(t3), TIER1_SKILL_DIGEST_MAX_TOKENS)
        self.assertLessEqual(len(t2), 6000)
        self.assertLessEqual(len(t3), 12000)
        for rule_id in ("TT-01", "TI-01", "SH-01", "CC-01"):
            self.assertIn(rule_id, t2)
            self.assertIn(rule_id, t3)

        manifest_path = REPO_ROOT / "knowledgebank" / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(len(manifest["skills"]), 10)
        self.assertIn("unity_hud_user_guide", [s["id"] for s in manifest["skills"]])
        self.assertEqual(
            [item["id"] for item in manifest["workstation_skills"]],
            list(WORKSTATION_SKILL_IDS),
        )
        kb_info = get_knowledgebank_info()
        self.assertTrue(kb_info["available"])
        self.assertEqual(len(kb_info["skills"]), 10)

        # Missing directory falls back cleanly to built-in defaults
        fallback = load_workstation_skills(kb_dir=Path("/nonexistent-kb-dir-sentinel-test"))
        self.assertEqual(set(fallback.keys()), set(WORKSTATION_SKILL_IDS))

    def test_installers_and_suite_updater_sync_knowledgebank_1_to_1(self) -> None:
        install_client_sh = (REPO_ROOT / "install-client.sh").read_text(encoding="utf-8")
        install_sh = (REPO_ROOT / "install.sh").read_text(encoding="utf-8")
        self.assertIn("for dir_name in sentinel_modules client updater knowledgebank ollama; do", install_client_sh)
        self.assertIn("find /opt/sentinel-healer/knowledgebank -type d -exec chmod 755 {} +", install_client_sh)
        self.assertIn("find /opt/sentinel-healer/knowledgebank -type f -exec chmod 644 {} +", install_client_sh)
        self.assertIn('cp -R "${SCRIPT_DIR}/knowledgebank" /opt/sentinel-healer/knowledgebank', install_sh)
        self.assertIn("find /opt/sentinel-healer/knowledgebank -type d -exec chmod 755 {} +", install_sh)
        self.assertIn("find /opt/sentinel-healer/knowledgebank -type f -exec chmod 644 {} +", install_sh)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_repo = root / "sentinel-stack"
            fake_opt = root / "opt_sentinel_healer"
            fake_repo.mkdir(parents=True)
            (fake_repo / "fritnet_hive.py").write_text("#!/usr/bin/env python3\n", encoding="utf-8")
            for pkg in ("sentinel_modules", "client", "updater"):
                (fake_repo / pkg).mkdir()
                (fake_repo / pkg / "__init__.py").write_text("", encoding="utf-8")
            shutil.copytree(REPO_ROOT / "knowledgebank", fake_repo / "knowledgebank")

            fake_opt_str = str(fake_opt)
            fake_etc_sentinel_str = str(root / "etc_sentinel_healer")
            fake_etc_fritnet_str = str(root / "etc_fritnet")

            def _redir(path: Any) -> str:
                s = path if isinstance(path, str) else os.fspath(path)
                for prefix, dest in (
                    ("/opt/sentinel-healer", fake_opt_str),
                    ("/etc/sentinel-healer", fake_etc_sentinel_str),
                    ("/etc/fritnet", fake_etc_fritnet_str),
                ):
                    if s == prefix or s.startswith(prefix + "/"):
                        return dest + s[len(prefix):]
                return s

            orig_join = os.path.join
            orig_isdir = os.path.isdir
            orig_isfile = os.path.isfile
            orig_islink = os.path.islink
            orig_listdir = os.listdir
            orig_copy2 = shutil.copy2
            orig_copytree = shutil.copytree
            orig_rmtree = shutil.rmtree
            orig_chmod = os.chmod
            orig_open = open
            orig_walk = os.walk

            with (
                mock.patch("updater.suite_updater.os.geteuid", return_value=0),
                mock.patch("updater.suite_updater._run_git", return_value=mock.Mock(returncode=0, stdout="deadbee\n")),
                mock.patch("updater.suite_updater.subprocess.run", return_value=mock.Mock(returncode=0, stdout="", stderr="")),
                mock.patch("updater.suite_updater.os.path.join", side_effect=lambda *a: _redir(orig_join(*a))),
                mock.patch("updater.suite_updater.os.path.isdir", side_effect=lambda p: orig_isdir(_redir(p))),
                mock.patch("updater.suite_updater.os.path.isfile", side_effect=lambda p: orig_isfile(_redir(p))),
                mock.patch("updater.suite_updater.os.path.islink", side_effect=lambda p: orig_islink(_redir(p))),
                mock.patch("updater.suite_updater.os.listdir", side_effect=lambda p: orig_listdir(_redir(p))),
                mock.patch("shutil.copy2", side_effect=lambda src, dst, *a, **kw: orig_copy2(_redir(src), _redir(dst), *a, **kw)),
                mock.patch("shutil.copytree", side_effect=lambda src, dst, *a, **kw: orig_copytree(_redir(src), _redir(dst), *a, **kw)),
                mock.patch("shutil.rmtree", side_effect=lambda p, *a, **kw: orig_rmtree(_redir(p), *a, **kw)),
                mock.patch("updater.suite_updater.os.chmod", side_effect=lambda p, m, *a, **kw: orig_chmod(_redir(p), m, *a, **kw)),
                mock.patch("updater.suite_updater.os.walk", side_effect=lambda p, *a, **kw: orig_walk(_redir(p), *a, **kw)),
                mock.patch("builtins.open", side_effect=lambda p, *a, **kw: orig_open(_redir(p), *a, **kw)),
            ):
                fake_opt.mkdir(parents=True, exist_ok=True)
                suite_updater._default_reconciler({
                    "name": "sentinel-stack",
                    "local_path": str(fake_repo),
                    "_changed_files": ["knowledgebank/manifest.json"],
                })

            synced_kb = fake_opt / "knowledgebank"
            self.assertTrue((synced_kb / "manifest.json").is_file())
            self.assertEqual(stat.S_IMODE(synced_kb.stat().st_mode), 0o755)
            for sid in WORKSTATION_SKILL_IDS:
                src_md = fake_repo / "knowledgebank" / "workstation_skills" / sid / "SKILL.md"
                dst_md = synced_kb / "workstation_skills" / sid / "SKILL.md"
                self.assertTrue(dst_md.is_file())
                self.assertEqual(dst_md.read_text(encoding="utf-8"), src_md.read_text(encoding="utf-8"))
                self.assertEqual(stat.S_IMODE(dst_md.parent.stat().st_mode), 0o755)
                self.assertEqual(stat.S_IMODE(dst_md.stat().st_mode), 0o644)


class TestClientAIReportAndHandshake(unittest.TestCase):
    def _base_readers(self):
        return {
            "resource_reader": lambda: {"cpu_percent": 14.0, "ram_percent": 28.0, "gpu_available": False},
            "network_reader": lambda: {
                "interfaces": [{"ifname": "eth0", "operstate": "UP", "addr_count": 1}],
                "dns_integrity": {"nameservers": ["127.0.0.53"], "has_resolver": True, "suspicious_dns": False},
                "active_sockets_summary": {"listening": 2, "established": 1, "external_established": 0},
            },
            "service_reader": lambda: {"ufw.service": "active", "auditd.service": "active"},
        }

    def test_tier1_prompt_budget_sec_telemetry_and_partial_json_backfill(self) -> None:
        captured: List[Dict[str, Any]] = []

        def fake_ollama(_url: str, payload: Dict[str, Any], _timeout: int) -> Dict[str, Any]:
            captured.append(payload)
            # Partial JSON missing skill_refs, findings, peer_questions
            return {
                "message": {
                    "content": json.dumps({
                        "attestation_score": 81,
                        "risk_level": "medium",
                        "summary": "Unsigned script observed in /tmp",
                    })
                }
            }

        client = FritnetClientAI(
            node_id="ws-tier1",
            token="a" * 64,
            tier_profile={
                "tier": 1,
                "ai_mode": "ollama",
                "model": "qwen2.5:0.5b",
                "num_ctx": 1024,
                "ollama_timeout_sec": 30,
            },
            ollama_requester=fake_ollama,
            **self._base_readers(),
        )
        digest = client.prepare_connection_handshake(raw_events=[
            {"type": "file", "path": "/tmp/dropper.sh", "sha256": "deadbeef" * 8, "signed": False, "severity": "high"},
        ])

        self.assertEqual(len(captured), 1)
        req_payload = captured[0]
        self.assertEqual(req_payload["model"], "qwen2.5:0.5b")
        self.assertEqual(req_payload["options"]["num_ctx"], 1024)

        sys_prompt = req_payload["messages"][0]["content"]
        user_prompt = req_payload["messages"][1]["content"]
        skill_part = sys_prompt.split('\nRespond ONLY with JSON:', 1)[0]
        self.assertLessEqual(estimate_token_count(skill_part), TIER1_SKILL_DIGEST_MAX_TOKENS)
        self.assertIn("sec_telemetry", user_prompt)
        self.assertIn("software_version", user_prompt)
        self.assertLessEqual(len(user_prompt), 1400)

        self.assertEqual(digest["inference_mode"], "ollama")
        ok, msg = validate_client_telemetry_digest(digest)
        self.assertTrue(ok, msg)
        self.assertTrue(verify_hive_payload(digest, "a" * 64))

        rep = digest["ai_report"]
        self.assertEqual(rep["risk_level"], "medium")
        self.assertEqual(rep["summary"], "Unsigned script observed in /tmp")
        self.assertTrue(any(ref.startswith(("TT-", "TI-", "CC-")) for ref in rep["skill_refs"]))
        self.assertTrue(any(f["indicator"] == ("deadbeef" * 8) or "/tmp/dropper.sh" in f["indicator"] for f in rep["findings"]))
        self.assertTrue(len(rep["peer_questions"]) >= 1)

    def test_tier2_prompt_uses_full_rules_and_tier0_containment_synthesize_deterministically(self) -> None:
        captured_t2: List[Dict[str, Any]] = []

        client_t2 = FritnetClientAI(
            node_id="ws-tier2",
            token="b" * 64,
            tier_profile={"tier": 2, "ai_mode": "ollama", "model": "gemma4-fast", "num_ctx": 2048},
            ollama_requester=lambda _u, p, _t: captured_t2.append(p) or {
                "message": {"content": json.dumps({"attestation_score": 99, "risk_level": "low", "summary": "healthy"})}
            },
            **self._base_readers(),
        )
        client_t2.prepare_connection_handshake(raw_events=[])
        sys_t2 = captured_t2[0]["messages"][0]["content"]
        for rid in ("TT-01", "TI-01", "SH-01", "CC-01"):
            self.assertIn(rid, sys_t2)

        called = {"ollama": False}
        client_t0 = FritnetClientAI(
            node_id="ws-tier0",
            token="c" * 64,
            tier_profile={"tier": 0, "ai_mode": "deterministic_only", "model": None, "num_ctx": 0},
            ollama_requester=lambda *_a: called.update(ollama=True) or {},
            **self._base_readers(),
        )
        digest_t0 = client_t0.prepare_connection_handshake(raw_events=[
            {"type": "file", "path": "/var/tmp/payload.sh", "signed": False, "severity": "high"},
        ])
        self.assertFalse(called["ollama"])
        self.assertEqual(digest_t0["inference_mode"], "deterministic_only")
        self.assertIn("TI-01", digest_t0["ai_report"]["skill_refs"])
        self.assertIn("CC-04", digest_t0["ai_report"]["skill_refs"])

        # Containment audit lock forces deterministic synthesis even on Tier-2 ollama node
        client_t2.set_audit_lock(True, "CONTAINMENT")
        called["ollama"] = False
        client_t2._ollama_requester = lambda *_a: called.update(ollama=True) or {}
        digest_locked = client_t2.prepare_connection_handshake(raw_events=[])
        self.assertFalse(called["ollama"])
        self.assertEqual(digest_locked["inference_mode"], "deterministic_only")
        ok, msg = validate_client_telemetry_digest(digest_locked)
        self.assertTrue(ok, msg)

    def test_ai_report_extensibility_validation_and_hmac_tamper_detection(self) -> None:
        tok = "d" * 64
        digest = build_client_telemetry_digest(
            node_id="ws-ext",
            hostname="ws-ext",
            attestation_score=88.5,
            inference_mode="ollama",
            interfaces=[{"ifname": "eth0", "operstate": "UP", "addr_count": 1}],
            dns_integrity={"nameservers": ["127.0.0.53"], "has_resolver": True, "suspicious_dns": False},
            active_sockets_summary={"listening": 1, "established": 0, "external_established": 0},
            service_health={"ufw.service": "active"},
            filtered_events=[],
            noise_filtered_count=0,
            resource_metrics={"cpu_percent": 10.0, "ram_percent": 20.0},
            ai_report={
                "risk_level": "medium",
                "summary": "Extensible report check",
                "skill_refs": ["telemetry_triage", "TT-03"],
                "findings": [{
                    "category": "file",
                    "indicator": "/tmp/probe.bin",
                    "severity": "medium",
                    "detail": "High entropy file",
                    "recommended_action": "clam_scan",
                }],
                "peer_questions": ["Seen /tmp/probe.bin elsewhere?"],
                "confidence": 0.92,
                "custom_meta": {"schema_ext": "v2"},
            },
            token=tok,
        )
        ok, msg = validate_client_telemetry_digest(digest)
        self.assertTrue(ok, msg)
        self.assertTrue(verify_hive_payload(digest, tok))
        self.assertEqual(digest["ai_report"]["confidence"], 0.92)
        self.assertEqual(digest["ai_report"]["custom_meta"], {"schema_ext": "v2"})

        tampered = json.loads(json.dumps(digest))
        tampered["ai_report"]["risk_level"] = "critical"
        self.assertFalse(verify_hive_payload(tampered, tok))

        bad_risk = json.loads(json.dumps(digest))
        bad_risk["ai_report"]["risk_level"] = "extreme"
        ok_risk, _ = validate_client_telemetry_digest(bad_risk)
        self.assertFalse(ok_risk)

        bad_finding = json.loads(json.dumps(digest))
        bad_finding["ai_report"]["findings"] = [{"category": "file", "indicator": 123, "severity": "bad"}]
        ok_finding, _ = validate_client_telemetry_digest(bad_finding)
        self.assertFalse(ok_finding)


class TestHostAIAdvisoryCryptoAndAllowlist(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)
        self.privkey_path = str(self.root / "host_privkey.ed25519")
        self.pubkey_path = str(self.root / "host_pubkey.ed25519")
        save_ed25519_keypair(self.privkey_path, self.pubkey_path)
        self.signer = HostC2Signer(privkey_path=self.privkey_path)
        self.verifier = WorkstationC2Verifier(
            node_id="ws-sec",
            host_pubkey_path=self.pubkey_path,
            nonce_ledger=NonceLedger(str(self.root / "nonce.db")),
        )
        self.token = "e" * 64

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_dual_hmac_and_ed25519_signing_and_verification(self) -> None:
        did = str(uuid.uuid4())
        advisory = build_host_ai_advisory(
            node_id="ws-sec",
            digest_id=did,
            provider="host_ollama_gemma4_smart",
            verdict="action_recommended",
            risk_level="high",
            summary="Suspicious script confirmed across peers",
            answers=[{"question": "Seen elsewhere?", "answer": "Yes on ws-other", "confidence": 0.9}],
            skill_refs=["threat_indicators", "TI-02"],
            correlated_peers=["ws-other"],
            recommended_tasks=["clam_scan"],
            recommended_c2_action="ENFORCE_POSTURE",
            recommended_posture="ELEVATED",
            token=self.token,
            c2_signer=self.signer,
        )
        self.assertIn("signature", advisory)
        self.assertIn("ed25519_signature", advisory)

        ok, msg = verify_host_ai_advisory(
            advisory,
            token=self.token,
            c2_verifier=self.verifier,
            expected_node_id="ws-sec",
            expected_digest_id=did,
        )
        self.assertTrue(ok, msg)

    def test_advisory_tamper_stripping_mismatch_and_replay_rejection(self) -> None:
        did = str(uuid.uuid4())
        now_ep = time.time()
        advisory = build_host_ai_advisory(
            node_id="ws-sec",
            digest_id=did,
            provider="host_ollama_gemma4_smart",
            verdict="monitor",
            risk_level="medium",
            summary="Monitor temp file",
            epoch=now_ep,
            token=self.token,
            c2_signer=self.signer,
        )

        # Tampered body
        tampered = dict(advisory)
        tampered["summary"] = "Everything fine"
        ok, _ = verify_host_ai_advisory(tampered, token=self.token, c2_verifier=self.verifier)
        self.assertFalse(ok)

        # Stripped ed25519_signature must fail closed when c2_verifier is configured
        stripped = dict(advisory)
        stripped.pop("ed25519_signature", None)
        ok, _ = verify_host_ai_advisory(stripped, token=self.token, c2_verifier=self.verifier)
        self.assertFalse(ok)

        # Mismatched expected_node_id / expected_digest_id
        ok_nid, _ = verify_host_ai_advisory(
            advisory, token=self.token, c2_verifier=self.verifier, expected_node_id="ws-wrong"
        )
        self.assertFalse(ok_nid)
        ok_did, _ = verify_host_ai_advisory(
            advisory, token=self.token, c2_verifier=self.verifier, expected_digest_id="wrong-digest"
        )
        self.assertFalse(ok_did)

        # Stale / future epoch
        ok_stale, reason_stale = verify_host_ai_advisory(
            advisory, token=self.token, c2_verifier=self.verifier, now_epoch=now_ep + 400.0
        )
        self.assertFalse(ok_stale)
        self.assertEqual(reason_stale, "EXPIRED_TTL")

        ok_future, reason_future = verify_host_ai_advisory(
            advisory, token=self.token, c2_verifier=self.verifier, now_epoch=now_ep - 60.0
        )
        self.assertFalse(ok_future)
        self.assertEqual(reason_future, "CLOCK_SKEW_FUTURE")

    def test_advisory_5_command_c2_allowlist_and_task_allowlist(self) -> None:
        self.assertEqual(len(ALLOWED_C2_ACTIONS), 5)
        for act in ALLOWED_C2_ACTIONS:
            adv = build_host_ai_advisory(
                node_id="ws-sec",
                digest_id="d1",
                provider="host_ollama_gemma4_smart",
                verdict="action_recommended",
                risk_level="high",
                summary=f"Check {act}",
                recommended_c2_action=act,
                token=self.token,
                c2_signer=self.signer,
            )
            ok, msg = validate_host_ai_advisory(adv)
            self.assertTrue(ok, msg)

        for bad_c2 in ("RUN_SHELL", "EXEC_COMMAND", "DISABLE_FIREWALL", "rm -rf /"):
            with self.assertRaises(ValueError):
                build_host_ai_advisory(
                    node_id="ws-sec",
                    digest_id="d1",
                    provider="host_ollama_gemma4_smart",
                    verdict="action_recommended",
                    risk_level="high",
                    summary="bad c2",
                    recommended_c2_action=bad_c2,
                )
            bad_obj = build_host_ai_advisory(
                node_id="ws-sec",
                digest_id="d1",
                provider="host_ollama_gemma4_smart",
                verdict="action_recommended",
                risk_level="high",
                summary="tamper c2",
            )
            bad_obj["recommended_c2_action"] = bad_c2
            ok_v, _ = validate_host_ai_advisory(bad_obj)
            self.assertFalse(ok_v)

        self.assertIn("clam_scan", ALLOWED_TASK_TYPES)
        with self.assertRaises(ValueError):
            build_host_ai_advisory(
                node_id="ws-sec",
                digest_id="d1",
                provider="host_ollama_gemma4_smart",
                verdict="action_recommended",
                risk_level="high",
                summary="bad task",
                recommended_tasks=["arbitrary_shell_exec"],
            )
        bad_task_obj = build_host_ai_advisory(
            node_id="ws-sec",
            digest_id="d1",
            provider="host_ollama_gemma4_smart",
            verdict="monitor",
            risk_level="medium",
            summary="ok",
        )
        bad_task_obj["recommended_tasks"] = ["arbitrary_shell_exec"]
        ok_t, _ = validate_host_ai_advisory(bad_task_obj)
        self.assertFalse(ok_t)

    def test_client_apply_advisory_and_sync_cycle_fail_closed_forensic_alert(self) -> None:
        tok_path = self.root / "node.token"
        tok_path.write_text(self.token + "\n", encoding="utf-8")
        os.chmod(tok_path, 0o600)
        outbox = OutboxStore(str(self.root / "outbox.db"))
        nft_mgr = NftablesContainmentManager(command_runner=lambda _c: (0, "", ""), euid_provider=lambda: 1000)
        sm = CollectiveBreachStateMachine(
            node_id="ws-sec",
            state_path=str(self.root / "posture.json"),
            lock_path=str(self.root / "lock"),
            nft_manager=nft_mgr,
            outbox=outbox,
            verifier=self.verifier,
        )
        dispatcher = C2CommandDispatcher(
            verifier=self.verifier,
            state_machine=sm,
            nft_manager=nft_mgr,
            outbox=outbox,
            token_path=str(tok_path),
            pending_rotation_path=str(self.root / "pending_rot.json"),
            host_pubkey_path=self.pubkey_path,
        )
        client = FritnetClientAI(
            node_id="ws-sec",
            token_path=str(tok_path),
            c2_dispatcher=dispatcher,
            state_machine=sm,
            outbox_store=outbox,
            host_pubkey_path=self.pubkey_path,
            tier_profile={"tier": 0, "ai_mode": "deterministic_only", "model": None, "num_ctx": 0},
            resource_reader=lambda: {"cpu_percent": 10.0, "ram_percent": 20.0, "gpu_available": False},
            network_reader=lambda: {
                "interfaces": [{"ifname": "eth0", "operstate": "UP", "addr_count": 1}],
                "dns_integrity": {"nameservers": ["127.0.0.53"], "has_resolver": True, "suspicious_dns": False},
                "active_sockets_summary": {"listening": 1, "established": 0, "external_established": 0},
            },
            service_reader=lambda: {"ufw.service": "active", "auditd.service": "active"},
        )

        good = build_host_ai_advisory(
            node_id="ws-sec",
            digest_id="dig-1",
            provider="host_ollama_gemma4_smart",
            verdict="benign",
            risk_level="low",
            summary="All clean",
            token=self.token,
            c2_signer=self.signer,
        )
        ok, msg = client.apply_host_ai_advisory(good, expected_digest_id="dig-1")
        self.assertTrue(ok, msg)
        self.assertEqual(client.latest_host_advisory["advisory_id"], good["advisory_id"])

        forged = dict(good)
        forged["summary"] = "Tampered summary"
        ok_bad, _ = client.apply_host_ai_advisory(forged, expected_digest_id="dig-1")
        self.assertFalse(ok_bad)
        self.assertEqual(client.latest_host_advisory["advisory_id"], good["advisory_id"])
        alerts = outbox.pending_breach_alerts(limit=10)
        self.assertTrue(any(a["event_type"] == "INVALID_HOST_AI_ADVISORY" for a in alerts))

        # Verify sync cycle rejects forged advisory returned by a compromised/MITM handshake endpoint
        def _fake_post(url: str, payload: Dict[str, Any], timeout: int = 10) -> Dict[str, Any]:
            if url.endswith("/hive/v1/handshake"):
                forged_resp = build_host_ai_advisory(
                    node_id="ws-sec",
                    digest_id=payload["digest_id"],
                    provider="host_ollama_gemma4_smart",
                    verdict="benign",
                    risk_level="low",
                    summary="Original",
                    token=self.token,
                    c2_signer=self.signer,
                )
                forged_resp["summary"] = "MITM Altered"
                return {"ok": True, "host_ai_advisory": forged_resp}
            if url.endswith("/hive/v1/c2/poll"):
                return {
                    "ok": True,
                    "heartbeat_ack": self.signer.sign_heartbeat_ack(
                        node_id="ws-sec",
                        nonce=payload["nonce"],
                        host_posture="NORMAL",
                    ),
                    "directives": [],
                }
            if url.endswith("/hive/v1/c2/ack"):
                return {"ok": True}
            if url.endswith("/hive/v1/tasks/poll"):
                return {"ok": True, "tasks": []}
            return {"ok": True}

        with mock.patch("sentinel_modules.fritnet_transport._post_hive_json", side_effect=_fake_post):
            sync_res = run_client_sync_cycle(
                client,
                "http://127.0.0.1:18790",
                escalate_to_host=False,
                outbox=outbox,
            )
        self.assertTrue(sync_res["ok"])
        self.assertFalse(sync_res["advisory_verified"])
        self.assertIsNone(sync_res["host_ai_advisory"])


class TestHostPeerAICollaborationAndCorrelation(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)
        self.privkey_path = str(self.root / "host_privkey.ed25519")
        self.pubkey_path = str(self.root / "host_pubkey.ed25519")
        save_ed25519_keypair(self.privkey_path, self.pubkey_path)
        self.ledger = ForensicLedger(str(self.root / "ledger.jsonl"))
        self.token_dir = str(self.root / "tokens")
        self.snapshot_path = str(self.root / "hive_snapshot.json")

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def _make_client(self, hive: FritnetHostHive, node_id: str) -> tuple[FritnetClientAI, str]:
        tok = hive.register_node(node_id)
        node_dir = self.root / f"client_{node_id}"
        node_dir.mkdir(parents=True, exist_ok=True)
        tok_path = node_dir / "node.token"
        tok_path.write_text(tok + "\n", encoding="utf-8")
        os.chmod(tok_path, 0o600)

        outbox = OutboxStore(str(node_dir / "outbox.db"))
        nft_mgr = NftablesContainmentManager(command_runner=lambda _c: (0, "", ""), euid_provider=lambda: 1000)
        verifier = WorkstationC2Verifier(
            node_id=node_id,
            host_pubkey_path=self.pubkey_path,
            nonce_ledger=NonceLedger(str(node_dir / "nonce.db")),
        )
        sm = CollectiveBreachStateMachine(
            node_id=node_id,
            state_path=str(node_dir / "posture.json"),
            lock_path=str(node_dir / "lock"),
            nft_manager=nft_mgr,
            outbox=outbox,
            verifier=verifier,
        )
        dispatcher = C2CommandDispatcher(
            verifier=verifier,
            state_machine=sm,
            nft_manager=nft_mgr,
            outbox=outbox,
            token_path=str(tok_path),
            pending_rotation_path=str(node_dir / "pending_rot.json"),
            host_pubkey_path=self.pubkey_path,
        )
        client = FritnetClientAI(
            node_id=node_id,
            token_path=str(tok_path),
            c2_dispatcher=dispatcher,
            state_machine=sm,
            outbox_store=outbox,
            host_pubkey_path=self.pubkey_path,
            tier_profile={"tier": 0, "ai_mode": "deterministic_only", "model": None, "num_ctx": 0},
            resource_reader=lambda: {"cpu_percent": 15.0, "ram_percent": 25.0, "gpu_available": False},
            network_reader=lambda: {
                "interfaces": [{"ifname": "eth0", "operstate": "UP", "addr_count": 1}],
                "dns_integrity": {"nameservers": ["127.0.0.53"], "has_resolver": True, "suspicious_dns": False},
                "active_sockets_summary": {"listening": 1, "established": 0, "external_established": 0},
            },
            service_reader=lambda: {"ufw.service": "active", "auditd.service": "active"},
        )
        return client, tok

    def test_host_ai_evaluator_cross_peer_correlation_c2_and_clam_dispatch(self) -> None:
        eval_calls: List[Dict[str, Any]] = []

        def fake_host_ai(ctx: Dict[str, Any]) -> Dict[str, Any]:
            eval_calls.append(ctx)
            nid = ctx["node_id"]
            if nid == "ws-beta":
                return {
                    "verdict": "action_recommended",
                    "risk_level": "high",
                    "summary": "Shared dropper detected across ws-alpha and ws-beta",
                    "answers": [
                        {
                            "question": ctx["peer_questions"][0] if ctx["peer_questions"] else "Seen?",
                            "answer": "Confirmed on ws-alpha as well",
                            "confidence": 0.95,
                        }
                    ],
                    "skill_refs": ["threat_indicators", "TI-02", "CC-04"],
                    "recommended_tasks": ["clam_scan", "unknown_bad_task"],
                    "recommended_c2_action": "ENFORCE_POSTURE",
                    "recommended_posture": "ELEVATED",
                }
            return {
                "verdict": "monitor",
                "risk_level": "medium",
                "summary": "Initial sighting on ws-alpha",
                "skill_refs": ["TI-02"],
                "recommended_tasks": [],
                "recommended_c2_action": "DISALLOWED_SHELL_EXEC",
            }

        hive = FritnetHostHive(
            ledger=self.ledger,
            token_dir=self.token_dir,
            snapshot_path=self.snapshot_path,
            c2_privkey_path=self.privkey_path,
            ai_evaluator=fake_host_ai,
        )
        server = FritnetHiveServer(hive, bind_host="127.0.0.1", port=0)
        host, port = server.start()
        host_url = f"http://{host}:{port}"

        try:
            alpha, _ = self._make_client(hive, "ws-alpha")
            beta, _ = self._make_client(hive, "ws-beta")

            shared_event = {
                "type": "file",
                "path": "/tmp/shared_dropper.sh",
                "signed": False,
                "severity": "high",
            }

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                res_a = run_client_sync_cycle(alpha, host_url, raw_events=[shared_event], escalate_to_host=False)
                res_b = run_client_sync_cycle(beta, host_url, raw_events=[shared_event], escalate_to_host=False)

            self.assertTrue(res_a["ok"])
            self.assertTrue(res_a["advisory_verified"])
            self.assertIsNone(res_a["host_ai_advisory"]["recommended_c2_action"])

            self.assertTrue(res_b["ok"])
            self.assertTrue(res_b["advisory_verified"])
            adv_b = res_b["host_ai_advisory"]
            self.assertEqual(adv_b["verdict"], "action_recommended")
            self.assertIn("ws-alpha", adv_b["correlated_peers"])
            self.assertEqual(adv_b["recommended_tasks"], ["clam_scan"])
            self.assertEqual(adv_b["recommended_c2_action"], "ENFORCE_POSTURE")
            self.assertEqual(adv_b["recommended_posture"], "ELEVATED")

            # Verify Host AI evaluator received mirrored tier=3 skill rules, peer_questions, and peer_context
            self.assertEqual(len(eval_calls), 2)
            beta_ctx = eval_calls[1]
            self.assertIn("TI-01", beta_ctx["skill_block"])
            self.assertIn("CC-01", beta_ctx["skill_block"])
            self.assertTrue(len(beta_ctx["peer_questions"]) >= 1)
            self.assertIn("ws-alpha", beta_ctx["peer_context"]["peers"])
            self.assertIn("/tmp/shared_dropper.sh", beta_ctx["peer_context"]["shared_indicators"])

            # Cross-peer AI indicator correlation alert emitted
            self.assertTrue(
                any(a["alert_type"] == "cross_node_ai_indicator_correlation" for a in hive.correlation_alerts)
            )

            # Allowlisted clam_scan task and ENFORCE_POSTURE C2 directive were issued for ws-beta
            self.assertTrue(
                any(t.get("task_type") == "clam_scan" and t.get("assigned_to") == "ws-beta" for t in hive.tasks.values())
            )
            self.assertTrue(
                any(
                    d["directive"].get("action") == "ENFORCE_POSTURE"
                    and d["directive"].get("target_node_id") == "ws-beta"
                    for d in hive.c2_directives.values()
                )
            )

            # Stream logs and HUD snapshot populated
            out_txt = buf.getvalue()
            self.assertIn("[fritnet-host-hive] [AI_REPORT] node=ws-alpha", out_txt)
            self.assertIn("[fritnet-host-hive] [AI_REPORT] node=ws-beta", out_txt)

            snap = hive.build_hud_snapshot()
            self.assertGreaterEqual(len(snap["ai_advisories"]), 2)
            nodes_by_id = {n["node_id"]: n for n in snap["connected_nodes"]}
            self.assertIsNotNone(nodes_by_id["ws-beta"]["ai_report"])
            self.assertIsNotNone(nodes_by_id["ws-beta"]["host_ai_advisory"])
        finally:
            server.stop()

    def test_auto_clam_on_redflag_ordering_and_targeted_rejection_fix(self) -> None:
        hive = FritnetHostHive(
            ledger=self.ledger,
            token_dir=self.token_dir,
            snapshot_path=self.snapshot_path,
            c2_privkey_path=self.privkey_path,
            ai_evaluator=lambda _ctx: {
                "verdict": "action_recommended",
                "risk_level": "high",
                "summary": "Recommend clam_scan",
                "recommended_tasks": ["clam_scan"],
            },
        )
        hive.auto_clam_on_redflag = True
        tok = hive.register_node("ws-rf")
        digest = build_client_telemetry_digest(
            node_id="ws-rf",
            hostname="ws-rf",
            attestation_score=70.0,
            inference_mode="deterministic_only",
            interfaces=[{"ifname": "eth0", "operstate": "UP", "addr_count": 1}],
            dns_integrity={"nameservers": ["127.0.0.53"], "has_resolver": True, "suspicious_dns": False},
            active_sockets_summary={"listening": 1, "established": 0, "external_established": 0},
            service_health={"ufw.service": "active"},
            filtered_events=[{"type": "unsigned_script", "path": "/tmp/evil.sh", "severity": "high"}],
            noise_filtered_count=0,
            resource_metrics={"cpu_percent": 10.0, "ram_percent": 20.0, "idle_for_delegation": True},
            ai_report={
                "risk_level": "high",
                "summary": "Unsigned script in /tmp",
                "skill_refs": ["TI-02"],
                "findings": [{
                    "category": "file",
                    "indicator": "/tmp/evil.sh",
                    "severity": "high",
                    "detail": "unsigned script",
                    "recommended_action": "clam_scan",
                }],
                "peer_questions": [],
            },
            token=tok,
        )
        ok, msg, _ = hive.ingest_client_digest(digest)
        self.assertTrue(ok, msg)

        clam_tasks = [t for t in hive.tasks.values() if t.get("task_type") == "clam_scan"]
        self.assertEqual(len(clam_tasks), 1)
        self.assertEqual(clam_tasks[0]["payload"]["trigger"], "red_flag")

        # Targeted clam_scan rejection under containment_audit_lock must remain terminal & assigned_to ws-rf
        tid = clam_tasks[0]["task_id"]
        rej_env = build_hive_task_delegation(
            task_id=tid,
            task_type="clam_scan",
            payload=clam_tasks[0]["payload"],
            assigned_to="ws-rf",
            status="rejected",
            result={"error": "containment_audit_lock"},
            token=tok,
        )
        ok_sub, _ = hive.submit_task_result(rej_env)
        self.assertTrue(ok_sub)
        self.assertEqual(hive.tasks[tid]["status"], "rejected")
        self.assertEqual(hive.tasks[tid]["assigned_to"], "ws-rf")

    def test_stream_logs_clam_result_and_hud_snapshot(self) -> None:
        hive = FritnetHostHive(
            ledger=self.ledger,
            token_dir=self.token_dir,
            snapshot_path=self.snapshot_path,
            c2_privkey_path=self.privkey_path,
        )
        server = FritnetHiveServer(hive, bind_host="127.0.0.1", port=0)
        host, port = server.start()
        host_url = f"http://{host}:{port}"

        try:
            tok = hive.register_node("ws-clam")
            digest = build_client_telemetry_digest(
                node_id="ws-clam",
                hostname="ws-clam",
                attestation_score=95.0,
                inference_mode="deterministic_only",
                interfaces=[],
                dns_integrity={"has_resolver": True},
                active_sockets_summary={},
                service_health={},
                filtered_events=[],
                noise_filtered_count=0,
                resource_metrics={"cpu_percent": 10.0, "ram_percent": 20.0},
                ai_report={"risk_level": "low", "summary": "Healthy", "skill_refs": ["TT-01"], "findings": [], "peer_questions": []},
                token=tok,
            )
            hive.ingest_client_digest(digest)
            task = hive.enqueue_task("clam_scan", {"paths": ["/tmp"]}, assigned_to="ws-clam")
            hive.dispatch_pending_tasks()

            res_env = build_hive_task_delegation(
                task_id=task["task_id"],
                task_type="clam_scan",
                payload={"paths": ["/tmp"]},
                assigned_to="ws-clam",
                status="completed",
                result={
                    "status": "infected",
                    "scanner": "clamscan",
                    "scanned_paths": ["/tmp"],
                    "infected": ["/tmp/eicar.com: Eicar-Test-Signature FOUND"],
                    "quarantined": [{"path": "/tmp/eicar.com", "quarantined": True}],
                },
                token=tok,
            )

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                req = urllib.request.Request(
                    f"{host_url}/hive/v1/tasks/result",
                    data=json.dumps(res_env).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5) as resp:
                    self.assertEqual(resp.status, 200)

            out_txt = buf.getvalue()
            self.assertIn(
                "[fritnet-host-hive] [CLAM_RESULT] node=ws-clam status=infected scanner=clamscan infected=1 quarantined=1 paths=/tmp",
                out_txt,
            )
            snap = hive.build_hud_snapshot()
            self.assertEqual(len(snap["peer_clam_results"]), 1)
            self.assertEqual(snap["peer_clam_results"][0]["status"], "infected")
            self.assertEqual(snap["connected_nodes"][0]["last_clam_result"]["status"], "infected")
        finally:
            server.stop()

    def test_host_loopback_gemma4_smart_urllib_mock(self) -> None:
        hive = FritnetHostHive(
            ledger=self.ledger,
            token_dir=self.token_dir,
            snapshot_path=self.snapshot_path,
            c2_privkey_path=self.privkey_path,
            host_ai_timeout_sec=4.0,
        )
        tok = hive.register_node("ws-ollama-host")
        seen_reqs: List[Dict[str, Any]] = []
        lock_state_during_call: List[bool] = []

        class _FakeResp:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self) -> bytes:
                return json.dumps({
                    "message": {
                        "content": json.dumps({
                            "verdict": "suspicious",
                            "risk_level": "high",
                            "summary": "Gemma4-smart confirmed memfd execution indicator",
                            "answers": [{"question": "Observed elsewhere?", "answer": "Monitor closely", "confidence": 0.88}],
                            "skill_refs": ["TI-02"],
                            "recommended_tasks": ["clam_scan"],
                            "recommended_c2_action": None,
                            "recommended_posture": None,
                        })
                    }
                }).encode("utf-8")

        def _fake_urlopen(req: urllib.request.Request, timeout: float = 0.0):
            lock_state_during_call.append(bool(hive._state_lock._is_owned()))
            seen_reqs.append({
                "url": req.full_url,
                "timeout": timeout,
                "body": json.loads(req.data.decode("utf-8")),
            })
            return _FakeResp()

        digest = build_client_telemetry_digest(
            node_id="ws-ollama-host",
            hostname="ws-ollama-host",
            attestation_score=65.0,
            inference_mode="ollama",
            interfaces=[],
            dns_integrity={"has_resolver": True},
            active_sockets_summary={},
            service_health={},
            filtered_events=[{"type": "file", "path": "/tmp/memfd_drop", "severity": "high"}],
            noise_filtered_count=0,
            resource_metrics={"cpu_percent": 15.0, "ram_percent": 30.0},
            ai_report={
                "risk_level": "high",
                "summary": "Possible memfd execution",
                "skill_refs": ["TI-02"],
                "findings": [{
                    "category": "file",
                    "indicator": "/tmp/memfd_drop",
                    "severity": "high",
                    "detail": "suspicious binary",
                    "recommended_action": "clam_scan",
                }],
                "peer_questions": ["Observed elsewhere?"],
            },
            token=tok,
        )

        with mock.patch("urllib.request.OpenerDirector.open", side_effect=_fake_urlopen):
            ok, msg, _ = hive.ingest_client_digest(digest)

        self.assertTrue(ok, msg)
        self.assertEqual(len(seen_reqs), 1)
        self.assertEqual(seen_reqs[0]["url"], "http://127.0.0.1:11434/api/chat")
        self.assertEqual(seen_reqs[0]["body"]["model"], "gemma4-smart")
        self.assertLessEqual(seen_reqs[0]["timeout"], 6.0)
        self.assertEqual(lock_state_during_call, [False])
        adv = hive.last_advisories_by_node["ws-ollama-host"]
        self.assertEqual(adv["provider"], "host_ollama_gemma4_smart")
        self.assertEqual(adv["verdict"], "suspicious")


class TestGate2SecurityRegressions(unittest.TestCase):
    def test_deterministic_ai_report_rule_id_alignment_and_tt03_scale(self) -> None:
        tt_md = (REPO_ROOT / "knowledgebank" / "workstation_skills" / "telemetry_triage" / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("0–100", tt_md)
        self.assertNotIn("0.0–1.0", tt_md)
        self.assertNotIn("0.0-1.0", tt_md)

        client = FritnetClientAI(
            node_id="ws-rules",
            token="f" * 64,
            tier_profile={"tier": 0, "ai_mode": "deterministic_only", "model": None, "num_ctx": 0},
            resource_reader=lambda: {"cpu_percent": 10.0, "ram_percent": 20.0, "gpu_available": False},
            network_reader=lambda: {
                "interfaces": [{"ifname": "eth0", "operstate": "UP", "addr_count": 1}],
                "dns_integrity": {"nameservers": ["127.0.0.53"], "has_resolver": True, "suspicious_dns": False},
                "active_sockets_summary": {"listening": 1, "established": 1, "external_established": 1},
            },
            service_reader=lambda: {"ufw.service": "active", "auditd.service": "active"},
        )
        client._last_clam_status = "infected"
        with mock.patch.object(
            client,
            "collect_security_telemetry",
            return_value={
                "posture_state": "NORMAL",
                "containment_active": False,
                "exposed_ports_count": 0,
                "auth_failures_5m": 7,
                "new_usb_devices": [],
                "last_clam_status": "infected",
            },
        ):
            digest = client.prepare_connection_handshake(raw_events=[
                {"type": "file", "path": "/var/tmp/payload.sh", "signed": False, "severity": "high"},
                {"type": "outbound_socket", "remote_ip": "203.0.113.55", "anomalous": True, "severity": "high"},
            ])

        refs = digest["ai_report"]["skill_refs"]
        self.assertIn("TI-01", refs)
        self.assertIn("TI-04", refs)
        self.assertIn("TI-05", refs)
        self.assertIn("CC-01", refs)
        self.assertIn("CC-04", refs)

    def test_nan_and_infinity_smuggling_rejected_fail_closed(self) -> None:
        tok = "g" * 64
        valid_digest = build_client_telemetry_digest(
            node_id="ws-nan",
            hostname="ws-nan",
            attestation_score=92.0,
            inference_mode="deterministic_only",
            interfaces=[],
            dns_integrity={"has_resolver": True},
            active_sockets_summary={},
            service_health={},
            filtered_events=[],
            noise_filtered_count=0,
            resource_metrics={"cpu_percent": 10.0, "ram_percent": 20.0},
            ai_report={"risk_level": "low", "summary": "ok", "skill_refs": ["TT-01"], "findings": [], "peer_questions": []},
            token=tok,
        )
        valid_adv = build_host_ai_advisory(
            node_id="ws-nan",
            digest_id=valid_digest["digest_id"],
            provider="host_deterministic_fallback",
            verdict="benign",
            risk_level="low",
            summary="ok",
            token=tok,
        )

        for bad_val in (float("nan"), float("inf"), float("-inf")):
            bad_report = {
                "risk_level": "low",
                "summary": "bad float",
                "skill_refs": ["TT-01"],
                "findings": [],
                "peer_questions": [],
                "confidence": bad_val,
            }
            ok_rep, _ = validate_ai_report(bad_report)
            self.assertFalse(ok_rep)

            bad_digest = json.loads(json.dumps(valid_digest))
            bad_digest["ai_report"]["confidence"] = bad_val
            ok_dig, _ = validate_client_telemetry_digest(bad_digest)
            self.assertFalse(ok_dig)
            self.assertFalse(verify_hive_payload(bad_digest, tok))

            bad_digest_score = json.loads(json.dumps(valid_digest))
            bad_digest_score["attestation_score"] = bad_val
            ok_dig_score, _ = validate_client_telemetry_digest(bad_digest_score)
            self.assertFalse(ok_dig_score)
            self.assertFalse(verify_hive_payload(bad_digest_score, tok))

            bad_adv = json.loads(json.dumps(valid_adv))
            bad_adv["answers"] = [{"question": "q?", "answer": "a", "confidence": bad_val}]
            ok_adv, _ = validate_host_ai_advisory(bad_adv)
            self.assertFalse(ok_adv)
            ok_ver, _ = verify_host_ai_advisory(bad_adv, token=tok, require_ed25519=False)
            self.assertFalse(ok_ver)
            self.assertFalse(verify_hive_payload(bad_adv, tok))

        # HTTP /hive/v1/handshake must reject literal NaN / Infinity with 400 Bad Request
        with tempfile.TemporaryDirectory() as td:
            hive = FritnetHostHive(
                ledger=ForensicLedger(os.path.join(td, "ledger.jsonl")),
                token_dir=os.path.join(td, "tokens"),
                snapshot_path=os.path.join(td, "snap.json"),
            )
            hive.register_node("ws-nan", token=tok)
            srv = FritnetHiveServer(hive, bind_host="127.0.0.1", port=0)
            host, port = srv.start()
            try:
                for raw_const in ("NaN", "Infinity"):
                    smuggled = json.dumps(valid_digest).replace("92.0", raw_const)
                    req = urllib.request.Request(
                        f"http://{host}:{port}/hive/v1/handshake",
                        data=smuggled.encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with self.assertRaises(urllib.error.HTTPError) as ctx:
                        urllib.request.urlopen(req, timeout=5)
                    self.assertEqual(ctx.exception.code, 400)
                    ctx.exception.close()
            finally:
                srv.stop()

    def test_standalone_openai_keys_redacted_in_reports_advisories_and_logs(self) -> None:
        sk_proj = "sk-" + "proj-" + "TestProjectSecretKeyValue1234567890"
        sk_std = "sk-" + "StandardSecretKeyValue1234567890abcd"
        raw_text = f"Leaked keys {sk_proj} and {sk_std} in telemetry"
        cleaned = redact_secrets(raw_text)
        self.assertNotIn(sk_proj, cleaned)
        self.assertNotIn(sk_std, cleaned)
        self.assertEqual(cleaned.count("[REDACTED]"), 2)

        tok = "h" * 64
        rep = normalize_ai_report({
            "risk_level": "medium",
            "summary": f"Observed {sk_proj}",
            "skill_refs": ["TI-01"],
            "findings": [{
                "category": "file",
                "indicator": "/tmp/env.txt",
                "severity": "medium",
                "detail": f"Contains {sk_std}",
                "recommended_action": "review",
            }],
            "peer_questions": [f"Seen {sk_proj}?"],
        })
        rep_serialized = json.dumps(rep)
        self.assertNotIn(sk_proj, rep_serialized)
        self.assertNotIn(sk_std, rep_serialized)
        self.assertIn("[REDACTED]", rep_serialized)

        adv = build_host_ai_advisory(
            node_id="ws-redact",
            digest_id="dig-redact",
            provider="host_deterministic_fallback",
            verdict="monitor",
            risk_level="medium",
            summary=f"Summary with {sk_proj}",
            answers=[{"question": f"Check {sk_std}", "answer": f"Found {sk_std}", "confidence": 0.8}],
            token=tok,
        )
        adv_serialized = json.dumps(adv)
        self.assertNotIn(sk_proj, adv_serialized)
        self.assertNotIn(sk_std, adv_serialized)
        self.assertIn("[REDACTED]", adv_serialized)

        with tempfile.TemporaryDirectory() as td:
            hive = FritnetHostHive(
                ledger=ForensicLedger(os.path.join(td, "ledger.jsonl")),
                token_dir=os.path.join(td, "tokens"),
                snapshot_path=os.path.join(td, "snap.json"),
                ai_evaluator=lambda _ctx: {
                    "verdict": "monitor",
                    "risk_level": "medium",
                    "summary": f"Evaluator echo {sk_proj} {sk_std}",
                },
            )
            hive.register_node("ws-redact", token=tok)
            digest = build_client_telemetry_digest(
                node_id="ws-redact",
                hostname="ws-redact",
                attestation_score=85.0,
                inference_mode="deterministic_only",
                interfaces=[],
                dns_integrity={"has_resolver": True},
                active_sockets_summary={},
                service_health={},
                filtered_events=[],
                noise_filtered_count=0,
                resource_metrics={"cpu_percent": 10.0, "ram_percent": 20.0},
                ai_report=rep,
                token=tok,
            )
            srv = FritnetHiveServer(hive, bind_host="127.0.0.1", port=0)
            host, port = srv.start()
            try:
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    req = urllib.request.Request(
                        f"http://{host}:{port}/hive/v1/handshake",
                        data=json.dumps(digest).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with urllib.request.urlopen(req, timeout=5) as resp:
                        self.assertEqual(resp.status, 200)
                        body = json.loads(resp.read().decode("utf-8"))
                out_log = buf.getvalue()
                self.assertIn("[fritnet-host-hive] [AI_REPORT]", out_log)
                self.assertNotIn(sk_proj, out_log)
                self.assertNotIn(sk_std, out_log)
                self.assertNotIn(sk_proj, json.dumps(body))
                self.assertNotIn(sk_std, json.dumps(body))
            finally:
                srv.stop()


if __name__ == "__main__":
    unittest.main()
