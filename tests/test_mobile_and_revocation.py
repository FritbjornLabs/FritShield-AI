"""Regression tests for Host Hive node revocation (cached-token eviction) and mobile auth."""

import json
import os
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

    def test_revoked_mobile_token_rejected_over_http(self) -> None:
        daemon = self._hive()
        tok = daemon.register_node("mobileman-a1")
        srv = FritnetHiveServer(daemon, bind_host="127.0.0.1", port=0)
        host, port = srv.start()
        try:
            url = f"http://{host}:{port}/hive/v1/mobile/status"
            hdrs = {"X-Fritnet-Node": "mobileman-a1", "X-Fritnet-Token": tok}
            code, body = _get(url, hdrs)
            self.assertEqual(code, 200, body)
            self._hive().revoke_node("mobileman-a1")
            code, body = _get(url, hdrs)
            self.assertEqual(code, 401, body)
        finally:
            srv.stop()


if __name__ == "__main__":
    unittest.main()
