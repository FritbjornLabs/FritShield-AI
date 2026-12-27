"""Unit tests for MobileMan WAN Reach Manager, GenUI preset, and Unity HUD API routes."""
from __future__ import annotations

import json
import os
import stat
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from fritshield_unity.genui_engine import DEFAULT_GENUI_PRESETS, synthesize_genui_blueprint
from fritshield_unity.hud_server import UnityRuntime, create_unity_server
from sentinel_modules.wan_manager import MobileManWanManager


class TestMobileManWanManagerAndHUD(unittest.TestCase):
    def test_manager_config_register_list_revoke_and_permissions(self):
        with tempfile.TemporaryDirectory() as td:
            mgr = MobileManWanManager(state_dir=Path(td))

            # Rejects insecure HTTP relay URL
            with self.assertRaises(ValueError):
                mgr.update_config(relay_url="http://relay.example.com")

            # Rejects enabling WAN reach without an HTTPS relay URL
            with self.assertRaises(ValueError):
                mgr.update_config(reach_mode="lan_and_wan_readonly")

            cfg = mgr.update_config(
                relay_url="https://relay.example.com/",
                vapid_public_key="BEl62iUYgUivxIkv69yViEuiBIa-Ib9-SkvMeAtA3LFg",
                reach_mode="lan_and_wan_readonly",
                enabled=True,
            )
            self.assertEqual(cfg["relay_url"], "https://relay.example.com")
            self.assertEqual(cfg["reach_mode"], "lan_and_wan_readonly")

            reg = mgr.register_device(
                device_id="phone-01",
                label="Primary Phone",
                include_key_in_qr=True,
                app_base_url="https://192.0.2.10:8791",
            )
            self.assertTrue(reg["ok"])
            self.assertTrue(len(reg["device_hmac_key"]) >= 32)
            self.assertIn("wan_relay=https%3A%2F%2Frelay.example.com", reg["provision_url"])
            self.assertIn("wan_key=", reg["provision_url"])
            self.assertIn("<svg", reg["qr_svg"])

            # Verify 0600 permissions on private key and devices file
            self.assertEqual(stat.S_IMODE(os.stat(mgr.key_path).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.stat(mgr.devices_path).st_mode), 0o600)

            # list_devices and get_state NEVER expose device_hmac_key
            st = mgr.get_state()
            self.assertEqual(len(st["devices"]), 1)
            self.assertEqual(st["devices"][0]["device_id"], "phone-01")
            self.assertNotIn("device_hmac_key", st["devices"][0])
            self.assertNotIn(reg["device_hmac_key"], json.dumps(st))

            # Revoke removes device cleanly
            rev = mgr.revoke_device("phone-01")
            self.assertTrue(rev["revoked"])
            self.assertEqual(mgr.list_devices(), [])

    def test_genui_mobileman_reach_preset_and_prompt_routing(self):
        self.assertIn("mobileman_reach", DEFAULT_GENUI_PRESETS)
        bp = synthesize_genui_blueprint(
            "register phone for mobileman wan reach",
            role="host",
            fleet_snapshot={},
            skills=[],
        )
        widget_types = [w["type"] for w in bp["widgets"]]
        self.assertIn("mobileman_reach", widget_types)

    def test_hud_server_mobileman_wan_endpoints_auth_and_role_boundary(self):
        with tempfile.TemporaryDirectory() as td:
            rt = UnityRuntime(role="host", sandbox_mode=True, state_dir=Path(td))
            httpd, _ = create_unity_server(host="127.0.0.1", port=0, runtime=rt)
            host, port = httpd.server_address
            t = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            t.start()
            base = f"http://{host}:{port}"
            token = rt.token
            try:
                # Unauthenticated GET is rejected with 401
                with self.assertRaises(urllib.error.HTTPError) as ctx_unauth:
                    urllib.request.urlopen(f"{base}/api/v1/mobileman/wan", timeout=5)
                self.assertEqual(ctx_unauth.exception.code, 401)

                headers = {
                    "X-Unity-Token": token,
                    "Content-Type": "application/json",
                }
                # Update config
                req_cfg = urllib.request.Request(
                    f"{base}/api/v1/mobileman/wan/config",
                    data=json.dumps({
                        "relay_url": "https://relay.example.com",
                        "reach_mode": "lan_and_wan_readonly",
                        "enabled": True,
                    }).encode("utf-8"),
                    headers=headers,
                    method="POST",
                )
                with urllib.request.urlopen(req_cfg, timeout=5) as resp:
                    self.assertEqual(resp.status, 200)

                # Register device
                req_reg = urllib.request.Request(
                    f"{base}/api/v1/mobileman/wan/devices/register",
                    data=json.dumps({"device_id": "phone-hud-01", "label": "HUD Phone", "include_key_in_qr": False}).encode("utf-8"),
                    headers=headers,
                    method="POST",
                )
                with urllib.request.urlopen(req_reg, timeout=5) as resp:
                    reg_data = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(reg_data["ok"])
                self.assertNotIn("wan_key=", reg_data["provision_url"])

                # Switch sandbox role to node -> Host-only WAN endpoint must return 403
                rt.set_role("node")
                req_node = urllib.request.Request(f"{base}/api/v1/mobileman/wan", headers={"X-Unity-Token": token})
                with self.assertRaises(urllib.error.HTTPError) as ctx_node:
                    urllib.request.urlopen(req_node, timeout=5)
                self.assertEqual(ctx_node.exception.code, 403)
            finally:
                httpd.shutdown()
                httpd.server_close()


if __name__ == "__main__":
    unittest.main()
