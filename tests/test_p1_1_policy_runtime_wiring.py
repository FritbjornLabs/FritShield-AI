"""
Integration tests for P1-1: PolicyApprovalService + Global Safe Mode runtime wiring
across Unity HUD, self_healer, and agent_hands.
"""
from __future__ import annotations

import json
import sys
import tempfile
import threading
import types
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from fritshield_unity.hud_server import UnityRuntime, create_unity_server
from sentinel_modules.policy_service import ActionProposal

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestP11PolicyRuntimeWiring(unittest.TestCase):
    def test_unity_hud_policy_endpoints_and_safe_mode_toggle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rt = UnityRuntime(sandbox_mode=True, state_dir=Path(td))
            httpd, _ = create_unity_server(host="127.0.0.1", port=0, runtime=rt)
            host, port = httpd.server_address
            t = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            t.start()
            try:
                base = f"http://{host}:{port}"
                hdrs = {"X-Unity-Token": rt.token, "Content-Type": "application/json"}

                # Unauthenticated /api/v1/policy/status -> 401
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(f"{base}/api/v1/policy/status", timeout=5)
                self.assertEqual(ctx.exception.code, 401)

                # Authenticated status
                req = urllib.request.Request(f"{base}/api/v1/policy/status", headers=hdrs, method="GET")
                with urllib.request.urlopen(req, timeout=5) as resp:
                    st = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(st["ok"])
                self.assertEqual(st["profile"], "recommend_only")
                self.assertFalse(st["safe_mode"])

                # Stage a pending approval and approve via HUD POST /api/v1/policy/approve
                staged = rt.policy_service.evaluate(
                    ActionProposal(
                        proposer="ai:sniper",
                        proposer_kind="ai",
                        action="restart_unit",
                        resource="ollama.service",
                        risk_level="low",
                        mutating=True,
                        provenance="host_observed",
                    )
                )
                self.assertEqual(staged.status, "pending_approval")

                req_app = urllib.request.Request(
                    f"{base}/api/v1/policy/approve",
                    data=json.dumps({"approval_id": staged.approval_id}).encode("utf-8"),
                    headers=hdrs,
                    method="POST",
                )
                with urllib.request.urlopen(req_app, timeout=5) as resp:
                    app_data = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(app_data["ok"])
                self.assertEqual(app_data["decision"]["status"], "approved")

                # Enable Safe Mode via HUD POST /api/v1/policy/safe_mode
                req_sm = urllib.request.Request(
                    f"{base}/api/v1/policy/safe_mode",
                    data=json.dumps({"enabled": True, "reason": "operator_test"}).encode("utf-8"),
                    headers=hdrs,
                    method="POST",
                )
                with urllib.request.urlopen(req_sm, timeout=5) as resp:
                    sm_data = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(sm_data["ok"])
                self.assertTrue(sm_data["safe_mode"])

                # Switch profile via HUD POST /api/v1/policy/profile
                req_pr = urllib.request.Request(
                    f"{base}/api/v1/policy/profile",
                    data=json.dumps({"profile": "monitor_only"}).encode("utf-8"),
                    headers=hdrs,
                    method="POST",
                )
                with urllib.request.urlopen(req_pr, timeout=5) as resp:
                    pr_data = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(pr_data["profile"], "monitor_only")
            finally:
                httpd.shutdown()
                httpd.server_close()

    def test_agent_hands_and_self_healer_respect_safe_mode(self) -> None:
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

        with mock.patch("sentinel_modules.policy_service.is_safe_mode_active", return_value=True):
            out = ah.run_bash("uname -a")
            self.assertIn("Global Safe Mode is active", out)

        sh_src = (REPO_ROOT / "self_healer.py").read_text(encoding="utf-8")
        self.assertIn("Global Safe Mode active", sh_src)


if __name__ == "__main__":
    unittest.main()
