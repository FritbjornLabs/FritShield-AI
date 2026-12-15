"""Tests for scripts/post-install-check.sh (syntax, help, safety, and check coverage)."""

import os
import stat
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "scripts" / "post-install-check.sh"


class TestPostInstallCheckScript(unittest.TestCase):
    def test_script_exists_executable_and_valid_bash(self) -> None:
        self.assertTrue(SCRIPT_PATH.is_file(), f"Missing {SCRIPT_PATH}")
        mode = stat.S_IMODE(os.stat(SCRIPT_PATH).st_mode)
        self.assertTrue(mode & 0o100, "post-install-check.sh must be executable")
        res = subprocess.run(["bash", "-n", str(SCRIPT_PATH)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_help_flag_and_pkexec_guardrails(self) -> None:
        res = subprocess.run([str(SCRIPT_PATH), "--help"], capture_output=True, text=True, timeout=10)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("--fix", res.stdout)
        text = SCRIPT_PATH.read_text(encoding="utf-8")
        # Must cover every known post-install bug class and dispatch root fixes via pkexec (not sudo)
        for token in (
            "NoNewPrivs",
            "disable_ipv6",
            "fritnet-host-hive.service",
            "website-sentinel.timer",
            "usbguard.service",
            "via-port",
            "tailscale.list",
            "nouveau",
            "NOWPASSWD",
            "pkexec /bin/bash",
            "--init-baseline",
        ):
            self.assertIn(token, text, f"Missing coverage for {token}")
        import re
        self.assertIsNone(re.search(r"(?<!vi)\bsudo\s", text))

    def test_invalid_flag_returns_exit_2(self) -> None:
        res = subprocess.run([str(SCRIPT_PATH), "--invalid-flag"], capture_output=True, text=True, timeout=10)
        self.assertEqual(res.returncode, 2)


if __name__ == "__main__":
    unittest.main()
