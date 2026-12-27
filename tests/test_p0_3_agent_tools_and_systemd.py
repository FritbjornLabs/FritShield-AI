"""
Unit tests for P0-3: Capability-scoped agent_hands tools, argument-level allowlists,
and tightened systemd unit hardening directives.
"""
from __future__ import annotations

import sys
import types
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def _import_agent_hands():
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
    return ah


class TestP03AgentToolsAndSystemd(unittest.TestCase):
    def test_argument_level_restrictions_block_dangerous_invocations(self) -> None:
        ah = _import_agent_hands()

        # python3 -c is no longer allowed at all
        self.assertFalse(ah._parse_allowlisted_argv('python3 -c "print(1)"')[0])
        # find -exec / -delete blocked
        self.assertFalse(ah._parse_allowlisted_argv("find /tmp -exec rm {} +")[0])
        self.assertFalse(ah._parse_allowlisted_argv("find /tmp -delete")[0])
        self.assertTrue(ah._parse_allowlisted_argv("find /tmp -maxdepth 1")[0])
        # git mutating subcommands blocked; read-only allowed
        self.assertFalse(ah._parse_allowlisted_argv("git push origin main")[0])
        self.assertFalse(ah._parse_allowlisted_argv("git reset --hard")[0])
        self.assertTrue(ah._parse_allowlisted_argv("git status -sb")[0])
        # systemctl mutating subcommands blocked; read-only allowed
        self.assertFalse(ah._parse_allowlisted_argv("systemctl stop ufw.service")[0])
        self.assertFalse(ah._parse_allowlisted_argv("systemctl disable auditd.service")[0])
        self.assertTrue(ah._parse_allowlisted_argv("systemctl is-active ollama.service")[0])
        # ufw mutations blocked; status allowed
        self.assertFalse(ah._parse_allowlisted_argv("ufw disable")[0])
        self.assertTrue(ah._parse_allowlisted_argv("ufw status")[0])

    def test_capability_scoped_tools_registered_and_contained(self) -> None:
        ah = _import_agent_hands()
        for name in ("read_safe_file", "service_status", "git_status", "git_diff"):
            self.assertIn(name, ah.tools_map)

        # Outside allowed root -> blocked
        self.assertTrue(ah.read_safe_file("/etc/shadow").startswith("BLOCKED:"))
        # Secret .env file -> blocked
        self.assertTrue(ah.read_safe_file(str(REPO_ROOT / "website-sentinel-agent" / ".env")).startswith("BLOCKED:"))
        # Unallowlisted unit -> blocked
        self.assertTrue(ah.service_status("random-unknown.service").startswith("BLOCKED:"))

    def test_systemd_hardening_directives_present(self) -> None:
        ollama_conf = (REPO_ROOT / "systemd" / "ollama-hardening.conf").read_text(encoding="utf-8")
        for d in (
            "CapabilityBoundingSet=",
            "ProtectProc=invisible",
            "ProcSubset=pid",
            "LockPersonality=yes",
            "RestrictRealtime=yes",
            "RestrictSUIDSGID=yes",
        ):
            self.assertIn(d, ollama_conf)

        upd_unit = (REPO_ROOT / "systemd" / "fritshield-updater.service").read_text(encoding="utf-8")
        for d in ("CapabilityBoundingSet=", "ProtectProc=invisible", "ProcSubset=pid", "LockPersonality=yes"):
            self.assertIn(d, upd_unit)

        hive_unit = (REPO_ROOT / "systemd" / "fritnet-host-hive.service").read_text(encoding="utf-8")
        for d in ("CapabilityBoundingSet=", "ProtectProc=invisible", "ProcSubset=pid", "MemoryDenyWriteExecute=yes"):
            self.assertIn(d, hive_unit)


if __name__ == "__main__":
    unittest.main()
