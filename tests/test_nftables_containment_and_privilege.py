"""Unit tests for nftables containment manager, root lockdown helper, and sudoers privilege separation."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import os
import subprocess
import sys
import time
import unittest
from pathlib import Path
from typing import List, Sequence, Tuple
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

# Isolation guard: private unwatched temp dir + test-only knowledge-gap ledger.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import _test_isolation  # noqa: E402,F401

from sentinel_modules.nftables_containment import (  # noqa: E402
    FRITSHIELD_NFT_HELPER,
    LATERAL_IPV4_CIDRS,
    LATERAL_IPV6_CIDRS,
    NftablesContainmentManager,
    encode_underlay_csv,
    is_overlay_vpn_ip,
    parse_underlay_csv,
    render_lockdown_ruleset,
    resolve_hive_host_ip,
)


def _load_lockdown_helper_module():
    helper_path = str(REPO_ROOT / "scripts" / "fritshield-nft-lockdown")
    loader = importlib.machinery.SourceFileLoader("fritshield_nft_lockdown_mod", helper_path)
    spec = importlib.util.spec_from_loader("fritshield_nft_lockdown_mod", loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class TestNftablesContainmentAndPrivilege(unittest.TestCase):
    def test_ruleset_scoping_lateral_drop_and_port_dedup(self) -> None:
        ruleset = render_lockdown_ruleset(
            host_ip="192.168.10.5",
            ssh_port=22,
            hive_port=8790,
        )
        self.assertIn("table inet fritshield_lockdown", ruleset)
        self.assertIn("flush table inet fritshield_lockdown", ruleset)
        self.assertNotIn("flush ruleset", ruleset)
        self.assertNotIn("table inet filter", ruleset)
        self.assertIn("type filter hook input priority -10; policy drop;", ruleset)
        self.assertIn("type filter hook output priority -10; policy drop;", ruleset)
        self.assertIn('iifname "lo" accept', ruleset)
        self.assertIn('oifname "lo" accept', ruleset)
        self.assertIn(
            "ip saddr 192.168.10.5 tcp sport { 22, 8790 } ct state established,related accept",
            ruleset,
        )
        self.assertIn(
            "ip daddr 192.168.10.5 tcp dport { 22, 8790 } ct state new,established,related accept",
            ruleset,
        )
        # Ensure established,related is never unscoped
        for line in ruleset.splitlines():
            if "ct state established,related" in line:
                self.assertIn("192.168.10.5", line)

        for cidr in LATERAL_IPV4_CIDRS:
            self.assertIn(cidr, ruleset)
        for cidr in LATERAL_IPV6_CIDRS:
            self.assertIn(cidr, ruleset)
        self.assertIn("counter drop", ruleset)

        # Deduplicated port when ssh_port == hive_port
        dedup = render_lockdown_ruleset(host_ip="192.168.10.5", ssh_port=2222, hive_port=2222)
        self.assertIn("tcp dport 2222 ct state new,established,related accept", dedup)
        self.assertNotIn("{ 2222, 2222 }", dedup)

    def test_hostless_fail_closed_ipv6_ndp_and_vpn_underlay(self) -> None:
        # Hostless fail-closed mode when host_ip=None and no SSH_CONNECTION
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(resolve_hive_host_ip(None))
            hostless = render_lockdown_ruleset(host_ip=None)
        self.assertIn('iifname "lo" accept', hostless)
        self.assertIn('oifname "lo" accept', hostless)
        self.assertIn("policy drop;", hostless)
        self.assertNotIn("tcp dport", hostless)
        self.assertNotIn("ct state", hostless)

        # SSH_CONNECTION resolution fallback
        self.assertEqual(
            resolve_hive_host_ip(None, ssh_connection_env="10.20.30.40 54321 10.20.30.2 22"),
            "10.20.30.40",
        )
        self.assertIsNone(resolve_hive_host_ip(None, ssh_connection_env="not-an-ip 1 2 3"))

        # IPv6 host emits NDP rules before lateral drops
        v6 = render_lockdown_ruleset(host_ip="fd00:10::5", ssh_port=22, hive_port=8790)
        self.assertIn(
            "icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept",
            v6,
        )
        self.assertIn("ip6 saddr fd00:10::5 tcp sport { 22, 8790 }", v6)
        self.assertLess(v6.index("icmpv6 type"), v6.index("fc00::/7"))

        # Overlay VPN IP detection and underlay allowance
        self.assertTrue(is_overlay_vpn_ip("100.64.10.2"))
        self.assertTrue(is_overlay_vpn_ip("10.88.0.1"))
        self.assertFalse(is_overlay_vpn_ip("192.168.1.10"))

        vpn_with_peers = render_lockdown_ruleset(
            host_ip="100.64.10.2",
            vpn_underlay_udp_ports=[41641, 51820],
            vpn_underlay_peers=["198.51.100.20"],
        )
        self.assertIn(
            "ip daddr 198.51.100.20 udp dport { 41641, 51820 } ct state new,established,related accept",
            vpn_with_peers,
        )

        vpn_established_only = render_lockdown_ruleset(
            host_ip="100.64.10.2",
            vpn_underlay_udp_ports=[41641],
        )
        self.assertIn("udp sport 41641 ct state established,related accept", vpn_established_only)
        self.assertIn("udp dport 41641 ct state established,related accept", vpn_established_only)

        # Invalid host IPs & underlay combinations rejected
        for bad_ip in ("0.0.0.0", "::", "224.0.0.1", "10.0.0.1/24", "fe80::1%eth0", "10.0.0.1 "):
            with self.assertRaises(ValueError):
                render_lockdown_ruleset(host_ip=bad_ip)
        with self.assertRaises(ValueError):
            encode_underlay_csv(vpn_underlay_udp_ports=None, vpn_underlay_peers=["198.51.100.20"])
        self.assertEqual(parse_underlay_csv("51820,41641,198.51.100.20"), ((41641, 51820), ("198.51.100.20",)))

    def test_dry_run_syntax_precheck_atomic_apply_and_idempotent_remove(self) -> None:
        calls: List[List[str]] = []
        observed_file_modes: List[Tuple[int, int]] = []

        def fake_root_runner(cmd: Sequence[str]):
            cmd_list = list(cmd)
            calls.append(cmd_list)
            if "-f" in cmd_list:
                fpath = cmd_list[cmd_list.index("-f") + 1]
                st_file = os.stat(fpath)
                st_dir = os.stat(os.path.dirname(fpath))
                observed_file_modes.append((st_dir.st_mode & 0o777, st_file.st_mode & 0o777))
            return (0, "", "")

        # Root mode with missing helper exercises direct nft -c -> nft -f flow
        mgr = NftablesContainmentManager(
            helper_path="/nonexistent/fritshield-nft-lockdown",
            command_runner=fake_root_runner,
            euid_provider=lambda: 0,
        )

        # 1. --dry-run runs nft -c ONLY, never nft -f
        dry = mgr.apply_lockdown(host_ip="192.168.10.5", dry_run=True, verify_syntax=True)
        self.assertTrue(dry["ok"])
        self.assertTrue(dry["dry_run"])
        self.assertFalse(dry["applied"])
        self.assertTrue(dry["syntax_checked"])
        self.assertTrue(dry["syntax_ok"])
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][:3], ["/usr/sbin/nft", "-c", "-f"])
        self.assertEqual(observed_file_modes[0], (0o700, 0o600))

        # 2. Failed nft -c aborts before nft -f
        calls.clear()
        mgr_bad_syntax = NftablesContainmentManager(
            helper_path="/nonexistent/fritshield-nft-lockdown",
            command_runner=lambda cmd: (1, "", "syntax error"),
            euid_provider=lambda: 0,
        )
        bad_dry = mgr_bad_syntax.apply_lockdown(host_ip="192.168.10.5", dry_run=True, verify_syntax=True)
        self.assertFalse(bad_dry["ok"])
        self.assertFalse(bad_dry["applied"])
        self.assertFalse(bad_dry["syntax_ok"])

        # 3. Live apply runs nft -c then nft -f
        res = mgr.apply_lockdown(host_ip="192.168.10.5", dry_run=False, verify_syntax=True)
        self.assertTrue(res["ok"])
        self.assertTrue(res["applied"])
        self.assertEqual([c[1] for c in calls], ["-c", "-f"])

        # 4. Unprivileged mode uses sudo -n /usr/local/libexec/fritshield-nft-lockdown
        unpriv_calls: List[List[str]] = []

        def fake_unpriv_runner(cmd: Sequence[str]):
            unpriv_calls.append(list(cmd))
            if "remove" in cmd:
                return (0, "table inet fritshield_lockdown already absent\n", "")
            if "status" in cmd:
                return (1, "", "Error: No such file or directory")
            return (0, "", "")

        unpriv_mgr = NftablesContainmentManager(
            command_runner=fake_unpriv_runner,
            euid_provider=lambda: 1000,
        )
        u_apply = unpriv_mgr.apply_lockdown(host_ip="192.168.10.5", dry_run=False, verify_syntax=True)
        self.assertTrue(u_apply["ok"])
        self.assertEqual(
            unpriv_calls[0],
            ["/usr/bin/sudo", "-n", FRITSHIELD_NFT_HELPER, "check", "192.168.10.5", "22", "8790"],
        )
        self.assertEqual(
            unpriv_calls[1],
            ["/usr/bin/sudo", "-n", FRITSHIELD_NFT_HELPER, "apply", "192.168.10.5", "22", "8790"],
        )

        # Idempotent remove when already absent + status inspection
        rm = unpriv_mgr.remove_lockdown()
        self.assertTrue(rm["ok"])
        self.assertTrue(rm["already_absent"])
        self.assertFalse(rm["removed"])

        st = unpriv_mgr.status()
        self.assertTrue(st["ok"])
        self.assertFalse(st["active"])

    def test_online_rollback_separation_and_probe_failure(self) -> None:
        calls: List[List[str]] = []

        def fake_runner(cmd: Sequence[str]):
            calls.append(list(cmd))
            return (0, "", "")

        mgr = NftablesContainmentManager(
            command_runner=fake_runner,
            euid_provider=lambda: 1000,
        )

        # Offline containment: arm_rollback=False never arms rollback
        off = mgr.apply_lockdown(host_ip=None, arm_rollback=False, resolve_from_ssh_env=False)
        self.assertTrue(off["ok"])
        self.assertTrue(off["hostless"])
        self.assertFalse(off["rollback_armed"])
        self.assertFalse(mgr.rollback_armed)

        # Online quarantine with confirm_lockdown disarms timer before timeout
        calls.clear()
        on_ok = mgr.apply_lockdown(
            host_ip="192.168.10.5",
            arm_rollback=True,
            rollback_timeout_sec=0.25,
            post_apply_probe=lambda: True,
        )
        self.assertTrue(on_ok["ok"])
        self.assertTrue(on_ok["rollback_armed"])
        self.assertTrue(mgr.confirm_lockdown())
        self.assertTrue(mgr.confirmed)
        time.sleep(0.32)
        self.assertFalse(mgr.rollback_triggered)
        self.assertFalse(any("remove" in c for c in calls))

        # Online quarantine where post_apply_probe fails triggers immediate rollback
        calls.clear()
        on_fail = mgr.apply_lockdown(
            host_ip="192.168.10.5",
            arm_rollback=True,
            rollback_timeout_sec=5.0,
            post_apply_probe=lambda: False,
        )
        self.assertFalse(on_fail["ok"])
        self.assertFalse(on_fail["applied"])
        self.assertTrue(on_fail["rolled_back"])
        self.assertEqual(on_fail["rollback_reason"], "post_apply_probe_failed")
        self.assertTrue(any("remove" in c for c in calls))

        # Online quarantine without confirm_lockdown triggers timer rollback
        calls.clear()
        on_timeout = mgr.apply_lockdown(
            host_ip="192.168.10.5",
            arm_rollback=True,
            rollback_timeout_sec=0.05,
        )
        self.assertTrue(on_timeout["ok"])
        deadline = time.monotonic() + 1.0
        while not mgr.rollback_triggered and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertTrue(mgr.rollback_triggered)
        self.assertTrue(any("remove" in c for c in calls))

    def test_conditional_live_nft_check_only_when_root(self) -> None:
        if os.geteuid() != 0:
            self.skipTest("Live nft -c requires CAP_NET_ADMIN / root on this host")
        mgr = NftablesContainmentManager(helper_path="/nonexistent/fritshield-nft-lockdown")
        res = mgr.apply_lockdown(host_ip="192.168.10.5", dry_run=True, verify_syntax=True)
        self.assertTrue(res["ok"], res.get("stderr"))
        self.assertTrue(res["syntax_ok"])

    def test_fritshield_nft_lockdown_helper_cli_validation(self) -> None:
        helper_mod = _load_lockdown_helper_module()
        nft_calls: List[List[str]] = []

        def fake_run_nft(args: Sequence[str]):
            nft_calls.append(list(args))
            if args[:2] == ["list", "table"]:
                return subprocess.CompletedProcess(args=[helper_mod.NFT_BIN, *args], returncode=1, stdout="", stderr="No such file or directory")
            return subprocess.CompletedProcess(args=[helper_mod.NFT_BIN, *args], returncode=0, stdout="", stderr="")

        with mock.patch.object(helper_mod, "_run_nft", side_effect=fake_run_nft):
            self.assertEqual(helper_mod.main(["check", "NONE", "22", "8790"]), 0)
            self.assertEqual(len(nft_calls), 1)
            self.assertEqual(nft_calls[0][0], "-c")

            nft_calls.clear()
            self.assertEqual(
                helper_mod.main(["apply", "100.64.10.2", "22", "8790", "51820,198.51.100.20"]),
                0,
            )
            self.assertEqual([c[0] for c in nft_calls], ["-c", "-f"])

            nft_calls.clear()
            self.assertEqual(helper_mod.main(["remove"]), 0)
            self.assertEqual(nft_calls[0][:2], ["list", "table"])

            # Invalid invocations rejected with exit code 2 without calling nft
            nft_calls.clear()
            bad_invocations = [
                [],
                ["flush"],
                ["apply"],
                ["apply", "192.168.1.1;id", "22", "8790"],
                ["apply", "0.0.0.0", "22", "8790"],
                ["apply", "192.168.1.1", "0", "8790"],
                ["apply", "192.168.1.1", "22", "65536"],
                ["apply", "192.168.1.1", "22", "abc"],
                ["apply", "192.168.1.1", "22", "8790", "198.51.100.20"],
                ["apply", "192.168.1.1", "22", "8790", "51820;rm"],
                ["remove", "extra"],
                ["status", "extra"],
            ]
            for argv in bad_invocations:
                self.assertEqual(helper_mod.main(argv), 2, f"Expected exit 2 for {argv!r}")
            self.assertEqual(nft_calls, [])

        # Real subprocess invocation with invalid arguments must fail cleanly with exit 2
        proc = subprocess.run(
            ["/usr/bin/python3", str(REPO_ROOT / "scripts" / "fritshield-nft-lockdown"), "apply", "192.168.1.1;id", "22", "8790"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 2)

    def test_sudoers_rules_exact_and_visudo_syntax(self) -> None:
        sudoers_path = REPO_ROOT / "config" / "sudoers.d" / "fritshield-c2"
        self.assertTrue(sudoers_path.is_file())
        lines = [
            line.strip()
            for line in sudoers_path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        expected = [
            "fritshield ALL=(root) NOPASSWD: /usr/local/libexec/fritshield-nft-lockdown apply *",
            "fritshield ALL=(root) NOPASSWD: /usr/local/libexec/fritshield-nft-lockdown check *",
            "fritshield ALL=(root) NOPASSWD: /usr/local/libexec/fritshield-nft-lockdown remove",
            "fritshield ALL=(root) NOPASSWD: /usr/local/libexec/fritshield-nft-lockdown status",
            "fritshield ALL=(root) NOPASSWD: /usr/local/libexec/fritshield-key-promote *",
            "fritshield ALL=(root) NOPASSWD: /usr/bin/systemctl restart --no-block fritnet-client-ai.service",
            "fritshield ALL=(root) NOPASSWD: /usr/bin/systemctl is-active fritnet-client-ai.service",
        ]
        self.assertEqual(lines, expected)

        joined = "\n".join(lines)
        self.assertNotIn("/usr/sbin/nft", joined)
        self.assertNotIn("fritshield-updater.service", joined)
        self.assertNotIn("systemctl *", joined)
        self.assertNotIn("NOPASSWD: ALL", joined)

        if os.path.isfile("/usr/sbin/visudo") and os.access("/usr/sbin/visudo", os.X_OK):
            proc = subprocess.run(
                ["/usr/sbin/visudo", "-cf", str(sudoers_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("parsed OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
