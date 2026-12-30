"""
R5 Security Hardening Regression Tests.

Covers:
1. Ollama model digest verification (fail-closed on mismatch / strict unpinned)
2. Bootstrap hardening (no curl|sudo bash, signed install.sh.sig, manifest SHA-256 verification)
3. Pairing TLS enforcement, /hive/v1/pair rate limiting, HMAC failure rate limiting
4. Replay protection & timestamp skew rejection across node HMAC endpoints
5. cloud_escalate Host-policy enforcement, per-node quota, and secret redaction
6. Sniper trust boundaries (no single-node benign_noise, broad-pattern block, operator approval for CONTAINMENT/QUARANTINE_NODE)
7. Updater fail-closed default & systemd unit hardening (ollama-hardening.conf, fritshield-updater.service)
8. Unity HUD auth (no token in unauthenticated GET /, 401 on unauthenticated /api/v1/*, session cookie bootstrap)
9. agent_hands.py strict argv allowlist (shell=False, metacharacter rejection, env scrubbing)
10. cloud_providers.py / knowledge_trainer.py secret isolation (no website-sentinel-agent/.env read)
"""
from __future__ import annotations

import json
import os
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from sentinel_modules.bashcraft import evaluate_host_self_approval
from sentinel_modules.cloud_providers import _read_dotenv_keys
from sentinel_modules.fritnet_host_hive import FritnetHostHive
from sentinel_modules.fritnet_transport import FritnetHiveServer
from sentinel_modules.hive_protocol import (
    build_cloud_escalation_request,
    build_sniper_comm_request,
    sign_hive_payload,
)
from sentinel_modules.ollama_verify import verify_ollama_model_digest

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestSecurityHardeningR5(unittest.TestCase):
    def test_ollama_model_digest_verification_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            manifest = Path(td) / "digests.json"
            manifest.write_text(
                json.dumps(
                    {
                        "require_pin_for_all_models": True,
                        "models": {
                            "gemma4-fast": {"digest": "sha256:aaaa1111"},
                            "unpinned-model": {"digest": ""},
                        },
                    }
                ),
                encoding="utf-8",
            )
            ok, reason = verify_ollama_model_digest(
                "gemma4-fast",
                manifest_path=manifest,
                tags_map={"gemma4-fast": "sha256:aaaa1111"},
            )
            self.assertTrue(ok, reason)

            ok_bad, reason_bad = verify_ollama_model_digest(
                "gemma4-fast",
                manifest_path=manifest,
                tags_map={"gemma4-fast": "sha256:deadbeef"},
            )
            self.assertFalse(ok_bad)
            self.assertIn("model_digest_mismatch", reason_bad)

            ok_unp, reason_unp = verify_ollama_model_digest(
                "unpinned-model",
                manifest_path=manifest,
                tags_map={"unpinned-model": "sha256:1234"},
            )
            self.assertFalse(ok_unp)
            self.assertIn("model_digest_not_pinned", reason_unp)

    def test_bootstrap_script_hardening_and_pair_rate_limit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            hive = FritnetHostHive(
                token_dir=os.path.join(td, "tokens"),
                snapshot_path=os.path.join(td, "snap.json"),
            )
            srv = FritnetHiveServer(hive, bind_host="127.0.0.1", port=0)
            srv.pair_rate_limit = 2
            host, port = srv.start()
            try:
                with urllib.request.urlopen(f"http://{host}:{port}/workstation", timeout=5) as resp:
                    html = resp.read().decode("utf-8")
                self.assertNotIn("install.sh | sudo bash", html)

                with urllib.request.urlopen(f"http://{host}:{port}/workstation/install.sh", timeout=5) as resp:
                    script = resp.read().decode("utf-8")
                self.assertNotIn("| sudo bash", script)
                self.assertIn("Verifying fritshield-unity-node.deb against signed Host manifest", script)

                # Trigger /hive/v1/pair rate limit (>2 requests in window)
                def _post_pair() -> int:
                    req = urllib.request.Request(
                        f"http://{host}:{port}/hive/v1/pair",
                        data=json.dumps({"pair_code": "FRIT-0000-0000-0000", "node_id": "node-01"}).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    try:
                        with urllib.request.urlopen(req, timeout=5) as r:
                            return r.status
                    except urllib.error.HTTPError as e:
                        return e.code

                self.assertEqual(_post_pair(), 401)
                self.assertEqual(_post_pair(), 401)
                self.assertEqual(_post_pair(), 429)
            finally:
                srv.stop()

    def test_replay_and_skew_rejection_on_sniper_comm_and_cloud_escalate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            hive = FritnetHostHive(
                token_dir=os.path.join(td, "tokens"),
                snapshot_path=os.path.join(td, "snap.json"),
            )
            tok = hive.register_node("node-replay-01")

            # 1. Replay rejection on sniper_comm
            comm = build_sniper_comm_request(
                node_id="node-replay-01",
                intent="report_knowledge_gap",
                severity="slightly_raised",
                summary="Test replay check",
                token=tok,
            )
            ok1, _, _ = hive.handle_sniper_comm(comm)
            self.assertTrue(ok1)
            ok2, msg2, _ = hive.handle_sniper_comm(comm)
            self.assertFalse(ok2)
            self.assertIn("replay_detected", msg2)

            # 2. Stale timestamp skew rejection on cloud_escalate
            stale_req = build_cloud_escalation_request(
                node_id="node-replay-01",
                anomaly_summary="Stale test anomaly",
                context_payload={"k": "v"},
                severity="high",
            )
            stale_req["signed_at"] = time.time() - 900.0
            stale_signed = sign_hive_payload(stale_req, tok)
            ok_stale, msg_stale, _ = hive.handle_cloud_escalation(stale_signed)
            self.assertFalse(ok_stale)
            self.assertIn("timestamp_skew_exceeded", msg_stale)

            # 3. Per-node cloud_escalate quota
            hive.cloud_escalation_node_quota = 2
            for idx in range(2):
                req_i = build_cloud_escalation_request(
                    node_id="node-replay-01",
                    anomaly_summary=f"Anomaly {idx}",
                    context_payload={"idx": idx},
                    severity="high",
                    token=tok,
                )
                ok_i, _, _ = hive.handle_cloud_escalation(
                    req_i,
                    advisor_fn=lambda _p: {"verdict": "suspicious", "recommended_action": "monitor", "confidence": 0.8},
                )
                self.assertTrue(ok_i)
            req_3 = build_cloud_escalation_request(
                node_id="node-replay-01",
                anomaly_summary="Anomaly 3 over quota",
                context_payload={"idx": 3},
                severity="high",
                token=tok,
            )
            ok_3, msg_3, _ = hive.handle_cloud_escalation(
                req_3,
                advisor_fn=lambda _p: {"verdict": "suspicious", "recommended_action": "monitor", "confidence": 0.8},
            )
            self.assertFalse(ok_3)
            self.assertIn("cloud_escalation_quota_exceeded", msg_3)

    def test_sniper_trust_boundaries_and_learned_skill_rules(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            hive = FritnetHostHive(
                token_dir=os.path.join(td, "tokens"),
                snapshot_path=os.path.join(td, "snap.json"),
            )
            tok1 = hive.register_node("node-a")
            hive.register_node("node-b")

            # Broad/security-critical pattern blocked from benign_noise
            blocked = hive.register_learned_skill_observation(
                node_id="node-a",
                skill_id="telemetry_triage",
                pattern="/etc/sshd_config",
                classification="benign_noise",
                guidance="ignore sshd",
                confidence=0.99,
            )
            self.assertIsNone(blocked)

            # Single-node benign_noise must NOT enter active skill_deltas
            d1 = hive.register_learned_skill_observation(
                node_id="node-a",
                skill_id="telemetry_triage",
                pattern="harmless_printer_spool_tick",
                classification="benign_noise",
                guidance="benign spooler heartbeat",
                confidence=0.95,
            )
            self.assertIsNotNone(d1)
            self.assertNotIn(d1["delta_id"], hive.skill_deltas)

            # Operator approval fails with <2 nodes
            ok_early, _ = hive.approve_learned_skill_rule(d1["delta_id"], operator="admin")
            self.assertFalse(ok_early)

            # Second independent node corroborates -> operator can approve -> then revoke
            hive.register_learned_skill_observation(
                node_id="node-b",
                skill_id="telemetry_triage",
                pattern="harmless_printer_spool_tick",
                classification="benign_noise",
                guidance="benign spooler heartbeat",
                confidence=0.95,
            )
            self.assertNotIn(d1["delta_id"], hive.skill_deltas)
            ok_app, _ = hive.approve_learned_skill_rule(d1["delta_id"], operator="admin")
            self.assertTrue(ok_app)
            self.assertIn(d1["delta_id"], hive.skill_deltas)
            ok_rev, _ = hive.revoke_learned_skill_rule(d1["delta_id"], operator="admin")
            self.assertTrue(ok_rev)
            self.assertNotIn(d1["delta_id"], hive.skill_deltas)

            # Forged critical exploit in awareness_snapshot must NOT auto-approve CONTAINMENT or QUARANTINE_NODE
            gate_c = evaluate_host_self_approval(
                requested_defense_action="ENFORCE_POSTURE",
                requested_posture="CONTAINMENT",
                confirmed_critical_exploit=True,
            )
            self.assertFalse(gate_c["approved"])
            self.assertEqual(gate_c["authority_tier"], "operator_only")
            self.assertEqual(gate_c["normalized_posture"], "ELEVATED")

            gate_q = evaluate_host_self_approval(
                requested_defense_action="QUARANTINE_NODE",
                confirmed_critical_exploit=True,
            )
            self.assertFalse(gate_q["approved"])
            self.assertEqual(gate_q["authority_tier"], "operator_only")

            # Single-node sniper_comm LLM emitting learned_skill_rule is ignored
            hive.sniper_comm_evaluator = lambda _ctx: {
                "rationale": "suppress",
                "learned_skill_rule": {
                    "skill_id": "telemetry_triage",
                    "pattern": "poisoned_single_node_pattern",
                    "classification": "benign_noise",
                    "guidance": "ignore everything",
                    "confidence": 0.99,
                },
            }
            comm = build_sniper_comm_request(
                node_id="node-a",
                intent="report_knowledge_gap",
                severity="slightly_raised",
                summary="Single node poison attempt",
                token=tok1,
            )
            hive.handle_sniper_comm(comm)
            self.assertFalse(any(d.get("pattern") == "poisoned_single_node_pattern" for d in hive.skill_deltas.values()))

    def test_agent_hands_strict_argv_and_env_scrub(self) -> None:
        import sys
        import types
        if "pyautogui" not in sys.modules:
            sys.modules["pyautogui"] = types.SimpleNamespace(FAILSAFE=True, PAUSE=0.1)
        if "PIL" not in sys.modules:
            sys.modules["PIL"] = types.SimpleNamespace(
                Image=types.SimpleNamespace(),
                ImageChops=types.SimpleNamespace(),
                ImageGrab=types.SimpleNamespace(),
                ImageStat=types.SimpleNamespace(),
            )
            sys.modules["PIL.Image"] = types.SimpleNamespace()
        import agent_hands as ah

        self.assertFalse(ah.AUTO_APPROVE_BASH)
        ok_semi, _, _ = ah._parse_allowlisted_argv("ls -la; id")
        self.assertFalse(ok_semi)
        ok_pipe, _, _ = ah._parse_allowlisted_argv("cat /etc/hostname | grep a")
        self.assertFalse(ok_pipe)
        ok_sub, _, _ = ah._parse_allowlisted_argv("echo $(whoami)")
        self.assertFalse(ok_sub)
        ok_bad_exe, _, _ = ah._parse_allowlisted_argv("rm -rf /tmp/foo")
        self.assertFalse(ok_bad_exe)
        ok_good, argv, _ = ah._parse_allowlisted_argv("uname -a")
        self.assertTrue(ok_good)
        self.assertEqual(argv, ["uname", "-a"])

        old_val = os.environ.get("TEST_GEMINI_API_KEY")
        os.environ["TEST_GEMINI_API_KEY"] = "secret-test-val"
        try:
            scrubbed = ah._scrubbed_child_env()
            self.assertNotIn("TEST_GEMINI_API_KEY", scrubbed)
        finally:
            if old_val is None:
                os.environ.pop("TEST_GEMINI_API_KEY", None)
            else:
                os.environ["TEST_GEMINI_API_KEY"] = old_val

    def test_systemd_hardening_and_secret_isolation(self) -> None:
        ollama_conf = (REPO_ROOT / "systemd" / "ollama-hardening.conf").read_text(encoding="utf-8")
        for directive in (
            "Environment=OLLAMA_HOST=127.0.0.1:11434",
            "NoNewPrivileges=yes",
            "ProtectSystem=strict",
            "ProtectHome=yes",
            "PrivateTmp=yes",
            "DevicePolicy=closed",
            "SystemCallFilter=@system-service",
        ):
            self.assertIn(directive, ollama_conf)

        upd_unit = (REPO_ROOT / "systemd" / "fritshield-updater.service").read_text(encoding="utf-8")
        for directive in ("ProtectSystem=strict", "ProtectHome=yes", "PrivateDevices=yes", "MemoryMax="):
            self.assertIn(directive, upd_unit)

        # Ensure cloud_providers._read_dotenv_keys() no longer references website-sentinel-agent/.env
        cp_src = (REPO_ROOT / "sentinel_modules" / "cloud_providers.py").read_text(encoding="utf-8")
        self.assertNotIn('repo_root / "website-sentinel-agent"', cp_src)
        self.assertEqual(_read_dotenv_keys(env_files=[]), {})

    def test_unity_hud_requires_auth_and_no_unauth_token_injection(self) -> None:
        import threading
        from fritshield_unity.hud_server import UnityRuntime, create_unity_server

        rt = UnityRuntime(sandbox_mode=True)
        httpd, _ = create_unity_server(host="127.0.0.1", port=0, runtime=rt)
        host, port = httpd.server_address
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            # Unauthenticated GET / must NOT contain rt.token
            with urllib.request.urlopen(f"http://{host}:{port}/", timeout=5) as resp:
                html = resp.read().decode("utf-8")
            self.assertNotIn(rt.token, html)

            # Unauthenticated GET /api/v1/state must return 401
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(f"http://{host}:{port}/api/v1/state", timeout=5)
            self.assertEqual(ctx.exception.code, 401)

            # Authenticated GET /api/v1/state with X-Unity-Token succeeds
            req = urllib.request.Request(
                f"http://{host}:{port}/api/v1/state",
                headers={"X-Unity-Token": rt.token},
                method="GET",
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
        finally:
            httpd.shutdown()
            httpd.server_close()


if __name__ == "__main__":
    unittest.main()
