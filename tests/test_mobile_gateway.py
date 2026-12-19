"""End-to-end tests for the hardened MobileMan gateway (TLS, device signatures, roles, chat mesh)."""

import base64
import hashlib
import http.client
import json
import os
import secrets
import ssl
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from sentinel_modules.fritnet_host_hive import FritnetHostHive
from sentinel_modules.fritnet_transport import FritnetHiveServer
from sentinel_modules.hive_chat import MAX_HOPS, HiveChatRelay
from sentinel_modules.hive_protocol import sign_hive_payload
from sentinel_modules.mobile_gateway import LanWatch, MobileGateway
from sentinel_modules.mobile_tls import LocalTLSAuthority


class _Device:
    def __init__(self, device_id: str, alg: str = "Ed25519") -> None:
        self.device_id = device_id
        self.alg = alg
        if alg == "Ed25519":
            self.key = ed25519.Ed25519PrivateKey.generate()
            raw = self.key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        else:
            self.key = ec.generate_private_key(ec.SECP256R1())
            raw = self.key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        self.pubkey = base64.b64encode(raw).decode()

    def sign(self, msg: bytes) -> str:
        if self.alg == "Ed25519":
            return base64.b64encode(self.key.sign(msg)).decode()
        der = self.key.sign(msg, ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der)
        return base64.b64encode(r.to_bytes(32, "big") + s.to_bytes(32, "big")).decode()

    def headers(self, method: str, path: str, body: bytes, ts: int = None, nonce: str = None) -> dict:
        ts = ts if ts is not None else int(time.time() * 1000)
        nonce = nonce or secrets.token_hex(16)
        canon = f"FSv1\n{method}\n{path}\n{ts}\n{nonce}\n{hashlib.sha256(body).hexdigest()}".encode()
        return {"X-FS-Device": self.device_id, "X-FS-Ts": str(ts), "X-FS-Nonce": nonce, "X-FS-Sig": self.sign(canon),
                "Content-Type": "application/json"}


class TestMobileGateway(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        d = self.tmp.name
        self.token_dir = os.path.join(d, "hive_tokens")
        self.hive = FritnetHostHive(token_dir=self.token_dir, snapshot_path=os.path.join(d, "snap.json"))
        self.static = os.path.join(d, "app")
        os.makedirs(self.static)
        with open(os.path.join(self.static, "index.html"), "w") as fh:
            fh.write("<html>mobileman</html>")
        with open(os.path.join(self.static, "version.json"), "w") as fh:
            json.dump({"app_version": "9.9.9"}, fh)
        with open(os.path.join(d, "secret.txt"), "w") as fh:
            fh.write("nope")
        self.tls = LocalTLSAuthority(os.path.join(d, "tls"), hostname="testhost")
        self.asked = []

        def fake_ask(prompt, *, role_desc, ctx=None, history=None, emit=None, **_kw):
            self.asked.append(prompt)
            if emit:
                emit({"type": "tool", "name": "system_overview", "summary": "ok"})
                emit({"type": "delta", "text": "All good."})
            return {"ok": True, "provider": "fake", "reply": f"answer to: {prompt}"}

        self.gw = MobileGateway(
            self.hive, static_dir=self.static, tls_authority=self.tls, tls_port=0,
            chat_log_path=os.path.join(d, "chat.jsonl"), lan_state_path=os.path.join(d, "lan.json"),
            local_token_path=os.path.join(d, "run", "hud_chat.token"), ask_fn=fake_ask,
        )
        self.srv = FritnetHiveServer(self.hive, bind_host="127.0.0.1", port=0, gateway=self.gw,
                                     tls_port=0, ssl_context=self.tls.server_ssl_context())
        self.host, self.port = self.srv.start()
        self.tls_port = self.srv.tls_address[1]
        self.gw.tls_port = self.tls_port
        self.cctx = ssl.create_default_context(cafile=self.tls.ca_crt_path)

    def tearDown(self) -> None:
        self.srv.stop()
        self.tmp.cleanup()

    # ------------------------------------------------------------ helpers
    def _req(self, method, path, body=None, headers=None, tls=True):
        raw = json.dumps(body).encode() if isinstance(body, dict) else (body or b"")
        if tls:
            conn = http.client.HTTPSConnection("localhost", self.tls_port, context=self.cctx, timeout=10)
        else:
            conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request(method, path, body=raw if method == "POST" else None, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        try:
            return resp.status, json.loads(data.decode() or "{}"), resp
        except ValueError:
            return resp.status, data, resp

    def _signed(self, dev, method, path, body=None, **kw):
        raw = json.dumps(body).encode() if body is not None else b""
        return self._req(method, path, raw if method == "POST" else None, dev.headers(method, path, raw, **kw))

    def _pair(self, device_id="phone-1", role="mobile_operator", alg="Ed25519"):
        dev = _Device(device_id, alg)
        code = self.hive.create_pairing_code(ttl_sec=120, role=role)
        st, body, _ = self._req("POST", "/hive/v1/mobile/pair",
                                {"pair_code": code, "device_id": device_id, "pubkey": dev.pubkey, "alg": alg,
                                 "label": "Pixel", "platform": "android"})
        self.assertEqual(st, 200, body)
        self.assertEqual(body["role"], role)
        return dev

    # -------------------------------------------------------------- tests
    def test_tls_cert_and_static_app(self):
        st, data, resp = self._req("GET", "/app/")
        self.assertEqual(st, 200)
        self.assertIn(b"mobileman", data)
        self.assertIn("default-src 'self'", resp.getheader("Content-Security-Policy"))
        st, _, _ = self._req("GET", "/app/../secret.txt")
        self.assertEqual(st, 404)
        st, body, _ = self._req("GET", "/hive/v1/mobile/version")
        self.assertEqual(body["app_version"], "9.9.9")

    def test_plain_http_refuses_mobile_and_serves_bootstrap(self):
        st, body, _ = self._req("GET", "/hive/v1/mobile/status", tls=False)
        self.assertEqual(st, 403)
        self.assertEqual(body["error"], "tls_required")
        st, page, _ = self._req("GET", "/mobileman", tls=False)
        self.assertEqual(st, 200)
        self.assertIn(self.tls.ca_fingerprint().encode(), page)
        st, der, resp = self._req("GET", "/mobileman/ca.crt", tls=False)
        self.assertEqual(resp.getheader("Content-Type"), "application/x-x509-ca-cert")
        self.assertEqual(der, self.tls.ca_der())

    def test_pair_and_signed_requests_both_algorithms(self):
        for alg, did in (("Ed25519", "phone-ed"), ("ECDSA-P256", "phone-p256")):
            dev = self._pair(did, alg=alg)
            st, body, _ = self._signed(dev, "GET", "/hive/v1/mobile/status")
            self.assertEqual(st, 200, body)
            self.assertEqual(body["caller"]["device_id"], did)
            kinds = {n["node_id"]: n.get("kind") for n in body["registered_nodes"]}
            self.assertEqual(kinds[did], "mobile")

    def test_node_code_cannot_pair_mobile_and_vice_versa(self):
        dev = _Device("phone-x")
        node_code = self.hive.create_pairing_code(ttl_sec=120, role="node")
        st, body, _ = self._req("POST", "/hive/v1/mobile/pair",
                                {"pair_code": node_code, "device_id": "phone-x", "pubkey": dev.pubkey, "alg": "Ed25519"})
        self.assertEqual(st, 401)
        mob_code = self.hive.create_pairing_code(ttl_sec=120, role="mobile_operator")
        ok, _msg, tok = self.hive.redeem_pairing_code(mob_code, "laptop-9")
        self.assertFalse(ok)
        self.assertIsNone(tok)

    def test_bad_signature_replay_and_stale_rejected(self):
        dev = self._pair()
        other = _Device("phone-1")  # same id, different key
        st, body, _ = self._signed(other, "GET", "/hive/v1/mobile/status")
        self.assertEqual((st, body["error"]), (401, "bad_signature"))
        hdrs = dev.headers("GET", "/hive/v1/mobile/status", b"")
        self.assertEqual(self._req("GET", "/hive/v1/mobile/status", headers=hdrs)[0], 200)
        st, body, _ = self._req("GET", "/hive/v1/mobile/status", headers=hdrs)
        self.assertEqual((st, body["error"]), (401, "replay"))
        st, body, _ = self._signed(dev, "GET", "/hive/v1/mobile/status", ts=int(time.time() * 1000) - 600_000)
        self.assertEqual((st, body["error"]), (401, "stale_timestamp"))
        # Legacy workstation-style header token is not accepted.
        st, _b, _ = self._req("GET", "/hive/v1/mobile/status", headers={"X-Fritnet-Node": "phone-1", "X-Fritnet-Token": "x" * 64})
        self.assertEqual(st, 401)

    def test_viewer_cannot_command(self):
        dev = self._pair("viewer-1", role="mobile_viewer")
        st, body, _ = self._signed(dev, "POST", "/hive/v1/mobile/command", {"action": "endpoint_check", "target_node": "*"})
        self.assertEqual((st, body["error"]), (403, "forbidden_role"))

    def test_destructive_revoke_requires_confirmation_and_is_immediate(self):
        op = self._pair("op-1")
        victim = self._pair("phone-2")
        body = {"action": "revoke_node", "target_node": "phone-2"}
        st, r1, _ = self._signed(op, "POST", "/hive/v1/mobile/command", body)
        self.assertEqual(st, 202)
        self.assertTrue(r1["confirm_required"])
        self.assertEqual(self._signed(victim, "GET", "/hive/v1/mobile/status")[0], 200)
        st, r2, _ = self._signed(op, "POST", "/hive/v1/mobile/command", {**body, "confirm_id": r1["confirm_id"]})
        self.assertEqual(st, 200, r2)
        st, r3, _ = self._signed(victim, "GET", "/hive/v1/mobile/status")
        self.assertEqual((st, r3["error"]), (401, "revoked"))
        # self-revoke refused
        st, r4, _ = self._signed(op, "POST", "/hive/v1/mobile/command", {"action": "revoke_node", "target_node": "op-1"})
        self.assertEqual(st, 400)

    def test_cli_revoke_node_also_revokes_phone(self):
        dev = self._pair("phone-cli")
        cli = FritnetHostHive(token_dir=self.token_dir, snapshot_path=os.path.join(self.tmp.name, "s2.json"))
        res = cli.revoke_node("phone-cli")
        self.assertTrue(any(f.endswith("phone-cli.json") for f in res["removed_files"]))
        self.assertEqual(self._signed(dev, "GET", "/hive/v1/mobile/status")[1]["error"], "revoked")

    def test_command_queues_tasks_for_online_nodes(self):
        self.hive.nodes["laptop-1"] = {"node_id": "laptop-1", "inference_mode": "deterministic_only"}
        op = self._pair()
        st, body, _ = self._signed(op, "POST", "/hive/v1/mobile/command", {"action": "endpoint_check", "target_node": "*"})
        self.assertEqual(st, 200, body)
        self.assertEqual(body["result"]["queued"], 1)
        self.assertTrue(any(t.get("assigned_to") == "laptop-1" for t in self.hive.tasks.values()))
        st, body, _ = self._signed(op, "POST", "/hive/v1/mobile/command", {"action": "clam_scan", "target_node": "ghost"})
        self.assertEqual(st, 400)

    def test_ask_streams_ndjson(self):
        dev = self._pair()
        raw = json.dumps({"prompt": "how is disk space?"}).encode()
        conn = http.client.HTTPSConnection("localhost", self.tls_port, context=self.cctx, timeout=10)
        conn.request("POST", "/hive/v1/mobile/ask", body=raw, headers=dev.headers("POST", "/hive/v1/mobile/ask", raw))
        resp = conn.getresponse()
        self.assertEqual(resp.getheader("Content-Type"), "application/x-ndjson")
        lines = [json.loads(ln) for ln in resp.read().decode().splitlines() if ln.strip()]
        conn.close()
        self.assertEqual([ln["type"] for ln in lines], ["tool", "delta", "done"])

    def test_heartbeat_sensors_and_events(self):
        dev = self._pair()
        st, _b, _ = self._signed(dev, "POST", "/hive/v1/mobile/heartbeat",
                                 {"sensors": {"battery_level": 0.5, "charging": True, "connection_type": "wifi", "rtt_ms": 30}})
        self.assertEqual(st, 200)
        st, body, _ = self._signed(dev, "GET", "/hive/v1/mobile/devices")
        self.assertEqual(body["devices"][0]["sensors"]["battery_level"], 0.5)
        st, ev, _ = self._signed(dev, "GET", "/hive/v1/mobile/events?since=0&wait=0")
        self.assertTrue(any(e["kind"] == "device_paired" for e in ev["events"]))

    def test_chat_host_ai_answers_and_node_turn(self):
        dev = self._pair()
        st, body, _ = self._signed(dev, "POST", "/hive/v1/chat/post", {"room": "fleet", "text": "status please"})
        self.assertEqual(st, 200, body)
        deadline = time.time() + 5
        msgs = []
        while time.time() < deadline:
            _st, pb, _ = self._signed(dev, "GET", "/hive/v1/chat/poll?room=fleet&since=0&wait=1")
            msgs = pb["messages"]
            if any(m["from"] == "host" for m in msgs):
                break
        self.assertTrue(any(m["from"] == "host" and m["from_type"] == "ai" for m in msgs))

        # Node AI gets the floor when mentioned, answers through HMAC-signed node_post.
        tok = self.hive.register_node("laptop-7")
        self.hive.nodes["laptop-7"] = {"node_id": "laptop-7", "inference_mode": "ollama"}
        self._signed(dev, "POST", "/hive/v1/chat/post", {"room": "fleet", "text": "@laptop-7 what is your disk?"})

        def node_call(path, extra):
            payload = sign_hive_payload({"node_id": "laptop-7", "ts": time.time(), "nonce": secrets.token_hex(16), **extra}, tok)
            return self._req("POST", path, payload, {"Content-Type": "application/json"}, tls=False)

        st, inbox, _ = node_call("/hive/v1/chat/node_inbox", {})
        self.assertEqual(st, 200, inbox)
        self.assertEqual(len(inbox["turns"]), 1)
        self.assertIn("disk", inbox["turns"][0]["trigger"]["text"])
        st, posted, _ = node_call("/hive/v1/chat/node_post", {"room": "fleet", "text": "Disk 30% used."})
        self.assertEqual(st, 200, posted)
        self.assertEqual(posted["message"]["auth"], "node-hmac")
        st, inbox2, _ = node_call("/hive/v1/chat/node_inbox", {})
        self.assertEqual(inbox2["turns"], [])
        # bad HMAC
        bad = {"node_id": "laptop-7", "ts": time.time(), "nonce": secrets.token_hex(16), "signature": "0" * 64}
        self.assertEqual(self._req("POST", "/hive/v1/chat/node_inbox", bad, {"Content-Type": "application/json"}, tls=False)[0], 401)
        self.assertTrue(HiveChatRelay.verify_chain(os.path.join(self.tmp.name, "chat.jsonl"))["ok"])

    def test_local_hud_chat_token(self):
        st, _b, _ = self._req("POST", "/hive/v1/chat/local/post", {"text": "hi"}, {"Content-Type": "application/json"}, tls=False)
        self.assertEqual(st, 401)
        hdr = {"Content-Type": "application/json", "X-FS-Local-Token": self.gw.local_token, "X-FS-Local-User": "someone"}
        st, body, _ = self._req("POST", "/hive/v1/chat/local/post", {"text": "@host hello"}, hdr, tls=False)
        self.assertEqual(st, 200, body)
        self.assertEqual(body["message"]["from"], "someone@hud")
        self.assertEqual(oct(os.stat(os.path.join(self.tmp.name, "run", "hud_chat.token")).st_mode & 0o777), "0o640")

    def test_node_proxy_chat_for_deterministic_laptop(self):
        dev = self._pair(device_id="phone-det-tester")
        self.hive.nodes["laptop-mute"] = {"node_id": "laptop-mute", "inference_mode": "deterministic_only"}
        self._signed(dev, "POST", "/hive/v1/chat/post", {"room": "fleet", "text": "@laptop-mute what is your status?"})
        # Drive tick / service
        self.gw.tick()
        deadline = time.time() + 5
        msgs = []
        while time.time() < deadline:
            _st, pb, _ = self._signed(dev, "GET", "/hive/v1/chat/poll?room=fleet&since=0&wait=1")
            msgs = pb["messages"]
            if any(m["from"] == "laptop-mute" and "via Host AI" in m.get("text", "") for m in msgs):
                break
            time.sleep(0.05)
        self.assertTrue(any(m["from"] == "laptop-mute" and "via Host AI" in m.get("text", "") for m in msgs))

    def test_chat_operator_approval_workflow(self):
        dev = self._pair(device_id="phone-app-tester")
        self.hive.nodes["laptop-target"] = {"node_id": "laptop-target", "inference_mode": "deterministic_only"}
        # Request a destructive action via AI action handler to generate a confirmation
        res = self.gw._handle_ai_request_action("lockdown", "laptop-target", "Anomalous traffic spike")
        self.assertEqual(res["status"], "approval_required")
        cid = res["confirm_id"]

        # Operator denies first test confirm
        deny_res = self.gw._check_chat_approval("admin", f"deny {cid}", "fleet")
        self.assertIn("DENIED", deny_res)

        # Generate a new confirm and approve it via chat post
        res2 = self.gw._handle_ai_request_action("suite_update", "laptop-target", "Pull latest security patch")
        cid2 = res2["confirm_id"]

        st, post_res, _ = self._signed(dev, "POST", "/hive/v1/chat/post", {"room": "fleet", "text": f"approve {cid2}"})
        self.assertEqual(st, 200)
        self.assertTrue(post_res["approval_executed"])

    def test_mobile_pairing_with_ssh_prefill_and_auth_keys(self):
        code = self.hive.create_pairing_code(ttl_sec=300, role="mobile_operator")
        test_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFP65U7FtkYiAeFkPs3CfYx0OlTdAk6Un/WjZ1gyncya test@phone"
        dev = _Device("phone-ssh", "Ed25519")
        st, res, _ = self._req("POST", "/hive/v1/mobile/pair", {
            "pair_code": code,
            "device_id": "phone-ssh",
            "pubkey": dev.pubkey,
            "alg": "Ed25519",
            "label": "SSH Phone",
            "ssh_pubkey": test_key,
        })
        self.assertEqual(st, 200)
        self.assertEqual(res["device_id"], "phone-ssh")
        self.assertIn(res["ssh_authorized"], ("installed", "already_authorized"))

    def test_qr_code_rendering_terminal_and_svg(self):
        from sentinel_modules.qr_code import render_terminal_qr, render_svg_qr
        url = "https://192.168.1.100:8791/app/#pair=FRIT-1234-5678&ssh_user=someone&ssh_host=192.168.1.100&ssh_port=22"
        term = render_terminal_qr(url)
        self.assertIn("█", term)
        svg = render_svg_qr(url)
        self.assertTrue(svg.startswith("<svg"))
        self.assertTrue(svg.endswith("</svg>"))


class TestChatFloorAndLanWatch(unittest.TestCase):
    def test_ai_hop_limit_prevents_loops(self):
        relay = HiveChatRelay(ai_nodes_provider=lambda: ["a", "b"])
        relay.set_host_ai_handler(lambda trig, hist: None)
        relay._maybe_dispatch_host = lambda room: None  # drive turns manually
        relay.post(room="fleet", sender="me", sender_type="human", text="@a start", auth="t")
        self.assertEqual(relay.floor()["holder"], "a")
        speaker, other = "a", "b"
        for _ in range(MAX_HOPS + 3):
            if relay.floor()["holder"] != speaker:
                break
            relay.post(room="fleet", sender=speaker, sender_type="ai", text=f"@{other} your turn", auth="t")
            speaker, other = other, speaker
        self.assertIsNone(relay.floor()["holder"])
        self.assertLessEqual(max(m["hop"] for m in relay.recent()), MAX_HOPS)

    def test_human_preempts_and_all_mention(self):
        relay = HiveChatRelay(ai_nodes_provider=lambda: ["n1", "n2"])
        relay._maybe_dispatch_host = lambda room: None
        relay.post(room="fleet", sender="me", sender_type="human", text="@all report", auth="t")
        fl = relay.floor()
        self.assertEqual(fl["holder"], "host")
        self.assertEqual(fl["queue"], ["n1", "n2"])
        relay.post(room="fleet", sender="me", sender_type="human", text="@n2 only you", auth="t")
        self.assertEqual(relay.floor()["holder"], "n2")

    def test_lan_watch_detects_new_devices_after_baseline(self):
        with tempfile.TemporaryDirectory() as d:
            arp = os.path.join(d, "arp")
            hdr = "IP address       HW type     Flags       HW address            Mask     Device\n"
            with open(arp, "w") as fh:
                fh.write(hdr + "192.168.1.1 0x1 0x2 aa:bb:cc:00:00:01 * eth0\n")
            lw = LanWatch(os.path.join(d, "lan.json"))
            self.assertEqual(lw.scan(arp), [])
            with open(arp, "a") as fh:
                fh.write("192.168.1.50 0x1 0x2 aa:bb:cc:00:00:99 * eth0\n")
            new = lw.scan(arp)
            self.assertEqual([n["mac"] for n in new], ["aa:bb:cc:00:00:99"])


if __name__ == "__main__":
    unittest.main()
