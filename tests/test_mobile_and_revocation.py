"""Regression tests for Host Hive node revocation (cached-token eviction) and mobile auth."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sentinel_modules.fritnet_host_hive import FritnetHostHive
from sentinel_modules.fritnet_transport import FritnetHiveServer


def _get(url: str, headers: dict) -> tuple:
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8") or "{}")


class TestHiveNodeRevocation(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.token_dir = os.path.join(self.tmp.name, "tokens")
        self.snapshot_path = os.path.join(self.tmp.name, "snap.json")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _hive(self) -> FritnetHostHive:
        return FritnetHostHive(token_dir=self.token_dir, snapshot_path=self.snapshot_path)

    def test_revoke_node_removes_token_file_and_memory(self) -> None:
        hive = self._hive()
        hive.register_node("laptop-02")
        self.assertTrue(hive._get_candidate_node_tokens("laptop-02"))
        res = hive.revoke_node("laptop-02")
        self.assertTrue(res["ok"])
        self.assertEqual(len(res["removed_files"]), 1)
        self.assertFalse(os.path.exists(os.path.join(self.token_dir, "laptop-02.token")))
        self.assertEqual(hive._get_candidate_node_tokens("laptop-02"), [])
        snap = hive.build_hud_snapshot()
        self.assertNotIn("laptop-02", [n["node_id"] for n in snap["registered_nodes"]])

    def test_external_cli_revocation_invalidates_daemon_cached_token(self) -> None:
        daemon = self._hive()
        tok = daemon.register_node("phone-01")
        self.assertIn(tok, daemon._get_candidate_node_tokens("phone-01"))
        # Separate process (pkexec fritnet_hive.py revoke-node) revokes via its own instance.
        cli = self._hive()
        self.assertTrue(cli.revoke_node("phone-01")["ok"])
        # Daemon must stop honouring the cached token immediately (no restart needed).
        self.assertEqual(daemon._get_candidate_node_tokens("phone-01"), [])

    def test_explicit_in_memory_token_not_evicted(self) -> None:
        hive = self._hive()
        hive.register_node("static-node", token="s" * 64)
        self.assertEqual(hive._get_candidate_node_tokens("static-node"), ["s" * 64])

    def test_snapshot_ignores_legacy_migrated_marker(self) -> None:
        hive = self._hive()
        hive.register_node("laptop-01")
        Path(self.token_dir, ".legacy_migrated").write_text("", encoding="utf-8")
        snap = hive.build_hud_snapshot()
        self.assertEqual([n["node_id"] for n in snap["registered_nodes"]], ["laptop-01"])

    def test_install_legacy_migration_is_one_time_and_does_not_resurrect_revoked_nodes(self) -> None:
        install_text = (REPO_ROOT / "install.sh").read_text(encoding="utf-8")
        start_marker = "# One-time legacy Hive token migration"
        end_marker = "# End one-time legacy Hive token migration"
        self.assertIn(start_marker, install_text)
        self.assertIn(end_marker, install_text)
        block = install_text.split(start_marker, 1)[1].split("\n", 1)[1].split(end_marker, 1)[0]

        def _run_migration(target_home: Path, active_dir: Path) -> None:
            script = "set -euo pipefail\n" + block.replace(
                "/etc/sentinel-healer/hive_tokens", str(active_dir)
            )
            env = dict(os.environ, TARGET_HOME=str(target_home))
            res = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"Migration snippet failed: {res.stderr}")

        # Scenario 1: Fresh migration copies legacy regular tokens (skips symlinks),
        # creates .legacy_migrated, and never resurrects revoked tokens on re-run.
        home1 = Path(self.tmp.name) / "home1"
        legacy1 = home1 / ".config" / "fritshield-net" / "hive_tokens"
        legacy1.mkdir(parents=True)
        (legacy1 / "laptop-01.token").write_text("a" * 64 + "\n", encoding="utf-8")
        (legacy1 / "laptop-02.token").write_text("b" * 64 + "\n", encoding="utf-8")
        secret_file = Path(self.tmp.name) / "outside.secret"
        secret_file.write_text("nope\n", encoding="utf-8")
        os.symlink(secret_file, legacy1 / "evil-link.token")

        active1 = Path(self.tmp.name) / "active1"
        active1.mkdir()

        _run_migration(home1, active1)
        self.assertTrue((active1 / "laptop-01.token").is_file())
        self.assertTrue((active1 / "laptop-02.token").is_file())
        self.assertFalse((active1 / "evil-link.token").exists())
        self.assertTrue((active1 / ".legacy_migrated").is_file())

        # Revoke laptop-02 and re-run install.sh migration: must stay gone!
        (active1 / "laptop-02.token").unlink()
        _run_migration(home1, active1)
        self.assertFalse((active1 / "laptop-02.token").exists())
        self.assertTrue((active1 / "laptop-01.token").is_file())

        # Scenario 2: Existing install with active tokens already present (no marker yet)
        # must NOT resurrect previously revoked legacy tokens when upgrading install.sh.
        home2 = Path(self.tmp.name) / "home2"
        legacy2 = home2 / ".config" / "fritshield-net" / "hive_tokens"
        legacy2.mkdir(parents=True)
        (legacy2 / "laptop-01.token").write_text("a" * 64 + "\n", encoding="utf-8")
        (legacy2 / "laptop-02.token").write_text("b" * 64 + "\n", encoding="utf-8")

        active2 = Path(self.tmp.name) / "active2"
        active2.mkdir()
        (active2 / "laptop-01.token").write_text("c" * 64 + "\n", encoding="utf-8")

        _run_migration(home2, active2)
        self.assertTrue((active2 / ".legacy_migrated").is_file())
        self.assertFalse((active2 / "laptop-02.token").exists())
        self.assertEqual((active2 / "laptop-01.token").read_text(encoding="utf-8").strip(), "c" * 64)


if __name__ == "__main__":
    unittest.main()
