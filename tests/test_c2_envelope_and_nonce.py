"""Unit tests for FritShield C2 authenticated envelopes, Ed25519/X25519 crypto, and SQLite nonce ledger."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
import sys
import tempfile
import unittest
import uuid
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

# Isolation guard: private unwatched temp dir + test-only knowledge-gap ledger.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import _test_isolation  # noqa: E402,F401

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey  # noqa: E402

from sentinel_modules.c2_protocol import (  # noqa: E402
    CANONICAL_DOMAIN_C2,
    CANONICAL_DOMAIN_C2_ACK,
    CANONICAL_DOMAIN_C2_POLL,
    CANONICAL_DOMAIN_HEARTBEAT,
    CANONICAL_DOMAIN_QUORUM_REQ,
    CANONICAL_DOMAIN_QUORUM_RESP,
    C2DirectiveEnvelope,
    HostC2Signer,
    MAX_C2_BODY_BYTES,
    NonceLedger,
    RotateNodeKeysParams,
    WorkstationC2Verifier,
    build_c2_ack_envelope,
    build_c2_poll_request,
    build_quorum_check_request,
    canonical_json_bytes,
    export_ed25519_pubkey_pem,
    export_ed25519_pubkey_raw_b64,
    export_x25519_pubkey_b64,
    generate_ed25519_keypair,
    generate_x25519_keypair,
    load_host_privkey,
    load_pinned_host_pubkey,
    parse_ed25519_public_key,
    parse_json_payload_bounded,
    save_ed25519_keypair,
    seal_node_hmac_token,
    sign_key_rotation_pop,
    unseal_node_hmac_token,
    utc_iso_now,
    verify_c2_ack_envelope,
    verify_c2_poll_request,
    verify_key_rotation_pop,
    verify_quorum_check_request,
)


class TestC2EnvelopeAndNonce(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)
        self.privkey_path = str(self.root / "host_privkey.ed25519")
        self.pubkey_path = str(self.root / "host_pubkey.ed25519")
        self.nonce_db_path = str(self.root / "nonce_ledger.db")

        self.privkey, self.pubkey = save_ed25519_keypair(
            self.privkey_path,
            self.pubkey_path,
        )
        self.signer = HostC2Signer(privkey=self.privkey)
        self.ledger = NonceLedger(self.nonce_db_path)
        self.now = 1797106500.0
        self.verifier = WorkstationC2Verifier(
            node_id="ws-laptop-01",
            host_pubkey_path=self.pubkey_path,
            nonce_ledger=self.ledger,
            clock_fn=lambda: self.now,
        )

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def _issue_ts(self, offset_sec: float = 0.0) -> str:
        return utc_iso_now(self.now + offset_sec)

    def test_valid_ed25519_envelopes_across_all_five_actions(self) -> None:
        new_priv, new_pub = generate_ed25519_keypair()
        rot_id = str(uuid.uuid4())
        challenge = "pop_challenge_nonce_0123456789abcdef"
        new_pub_pem = export_ed25519_pubkey_pem(new_pub)
        pop_sig = sign_key_rotation_pop(
            new_priv,
            challenge_nonce=challenge,
            rotation_id=rot_id,
            new_host_pubkey=new_pub_pem,
        )

        cases = [
            (
                "ENFORCE_POSTURE",
                {
                    "posture": "CONTAINMENT",
                    "reason": "Lateral scan detected",
                    "host_ip": "192.168.50.10",
                    "ssh_port": 22,
                    "hive_port": 8790,
                    "dry_run": False,
                    "arm_rollback": True,
                },
                "ws-laptop-01",
            ),
            (
                "QUARANTINE_NODE",
                {
                    "reason": "Compromise containment",
                    "host_ip": "10.88.0.1",
                    "ssh_port": 2222,
                    "hive_port": 8790,
                    "dry_run": False,
                    "arm_rollback": True,
                },
                "BROADCAST",
            ),
            (
                "ATTEST_INTEGRITY",
                {
                    "include_binaries": True,
                    "include_systemd": True,
                    "include_keys": True,
                    "extra_paths": ["/opt/sentinel-healer/fritnet_hive.py"],
                },
                "ws-laptop-01",
            ),
            (
                "ROTATE_NODE_KEYS",
                {
                    "stage": "propose",
                    "rotation_id": rot_id,
                    "key_type": "host_ed25519",
                    "challenge_nonce": challenge,
                    "grace_seconds": 300,
                    "new_host_pubkey_pem": new_pub_pem,
                    "new_key_pop_signature": pop_sig,
                },
                "ws-laptop-01",
            ),
            (
                "PURGE_LOCAL_CONTEXT",
                {
                    "targets": ["ollama_sessions", "agent_hands_cache"],
                    "preserve_forensics": True,
                },
                "BROADCAST",
            ),
        ]

        for idx, (action, params, target) in enumerate(cases, start=1):
            signed = self.signer.sign_directive(
                action=action,
                params=params,
                target_node_id=target,
                ttl_seconds=120,
                issued_at_utc=self._issue_ts(),
            )
            res = self.verifier.verify_directive(json.dumps(signed).encode("utf-8"))
            self.assertTrue(res.ok, f"{action} failed: {res.error_code} {res.reason}")
            self.assertEqual(res.error_code, "OK")
            self.assertFalse(res.is_auth_failure)
            self.assertIsInstance(res.envelope, C2DirectiveEnvelope)
            self.assertEqual(res.envelope.action, action)
            self.assertTrue(self.ledger.contains(signed["nonce"]))
            self.assertEqual(self.ledger.count(), idx)

    def test_forged_signature_and_tampered_fields_fail_without_recording_nonce(self) -> None:
        # 1. Signed with an untrusted/forged Ed25519 private key
        rogue_priv, _ = generate_ed25519_keypair()
        rogue_signer = HostC2Signer(privkey=rogue_priv)
        forged = rogue_signer.sign_directive(
            action="ENFORCE_POSTURE",
            params={"posture": "NORMAL"},
            target_node_id="ws-laptop-01",
            issued_at_utc=self._issue_ts(),
        )
        res_forged = self.verifier.verify_directive(forged)
        self.assertFalse(res_forged.ok)
        self.assertEqual(res_forged.error_code, "INVALID_SIGNATURE")
        self.assertTrue(res_forged.is_auth_failure)
        self.assertFalse(self.ledger.contains(forged["nonce"]))
        self.assertEqual(self.ledger.count(), 0)

        # 2. Tampering any canonical field invalidates the authentic signature
        authentic = self.signer.sign_directive(
            action="ENFORCE_POSTURE",
            params={"posture": "ELEVATED", "reason": "probe"},
            target_node_id="ws-laptop-01",
            ttl_seconds=60,
            issued_at_utc=self._issue_ts(),
        )
        tamper_mutations = [
            lambda d: d["params"].__setitem__("posture", "NORMAL"),
            lambda d: d.__setitem__("target_node_id", "BROADCAST"),
            lambda d: d.__setitem__("ttl_seconds", 3600),
            lambda d: d.__setitem__("command_id", str(uuid.uuid4())),
            lambda d: d.__setitem__("nonce", "z" * 48),
        ]
        for mutate in tamper_mutations:
            tampered = json.loads(json.dumps(authentic))
            mutate(tampered)
            res = self.verifier.verify_directive(tampered)
            self.assertFalse(res.ok)
            self.assertEqual(res.error_code, "INVALID_SIGNATURE")
            self.assertTrue(res.is_auth_failure)
            self.assertFalse(self.ledger.contains(tampered["nonce"]))

        self.assertEqual(self.ledger.count(), 0)

    def test_domain_separation_blocks_cross_type_signature_reuse(self) -> None:
        # A signature produced for heartbeat ack cannot validate if repurposed elsewhere,
        # and canonical_json_bytes is deterministic regardless of dict insertion order.
        d1 = {"b": 2, "a": 1, "signature": "ignored"}
        d2 = {"a": 1, "b": 2, "signature": "different"}
        self.assertEqual(canonical_json_bytes(d1), canonical_json_bytes(d2))

        with self.assertRaises(ValueError):
            parse_json_payload_bounded('{"x": NaN}')
        with self.assertRaises(ValueError):
            parse_json_payload_bounded('{"x": Infinity}')

        hb = self.signer.sign_heartbeat_ack(
            node_id="ws-laptop-01",
            nonce="heartbeat_nonce_0123456789abcdef",
            host_posture="NORMAL",
            issued_at_utc=self._issue_ts(),
        )
        # Mutate schema_type while reusing signature -> schema mismatch or invalid sig
        hb_bad = dict(hb)
        hb_bad["schema_type"] = "c2_directive"
        res = self.verifier.verify_directive(hb_bad)
        self.assertFalse(res.ok)

        # Verify domain constants are distinct NUL-terminated tags
        tags = {
            CANONICAL_DOMAIN_C2,
            CANONICAL_DOMAIN_HEARTBEAT,
            CANONICAL_DOMAIN_QUORUM_RESP,
            CANONICAL_DOMAIN_C2_POLL,
            CANONICAL_DOMAIN_C2_ACK,
            CANONICAL_DOMAIN_QUORUM_REQ,
        }
        self.assertEqual(len(tags), 6)
        self.assertTrue(all(t.endswith(b"\x00") for t in tags))

    def test_pinned_pubkey_and_privkey_security_checks(self) -> None:
        # Permissions created by save_ed25519_keypair
        self.assertEqual(stat.S_IMODE(os.stat(self.privkey_path).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(self.pubkey_path).st_mode), 0o644)

        # Cannot overwrite without overwrite=True
        with self.assertRaises(FileExistsError):
            save_ed25519_keypair(self.privkey_path, self.pubkey_path)

        # Symlink pubkey rejected
        sym_pub = str(self.root / "sym_pub.ed25519")
        os.symlink(self.pubkey_path, sym_pub)
        with self.assertRaises(ValueError):
            load_pinned_host_pubkey(sym_pub)

        # Group-writable and world-writable pubkey rejected
        writable_pub = str(self.root / "writable_pub.ed25519")
        Path(writable_pub).write_text(export_ed25519_pubkey_pem(self.pubkey), encoding="ascii")
        os.chmod(writable_pub, 0o664)
        with self.assertRaises(ValueError):
            load_pinned_host_pubkey(writable_pub)

        os.chmod(writable_pub, 0o646)
        with self.assertRaises(ValueError):
            load_pinned_host_pubkey(writable_pub)

        # Verifier fails closed when pinned pubkey is tampered to writable
        signed = self.signer.sign_directive(
            action="ENFORCE_POSTURE",
            params={"posture": "NORMAL"},
            target_node_id="ws-laptop-01",
            issued_at_utc=self._issue_ts(),
        )
        bad_verifier = WorkstationC2Verifier(
            node_id="ws-laptop-01",
            host_pubkey_path=writable_pub,
            nonce_ledger=self.ledger,
            clock_fn=lambda: self.now,
        )
        res = bad_verifier.verify_directive(signed)
        self.assertFalse(res.ok)
        self.assertEqual(res.error_code, "INVALID_SIGNATURE")
        self.assertTrue(res.is_auth_failure)

        # Group-readable privkey rejected
        perm_priv = str(self.root / "perm_priv.ed25519")
        Path(perm_priv).write_bytes(Path(self.privkey_path).read_bytes())
        os.chmod(perm_priv, 0o640)
        with self.assertRaises(ValueError):
            load_host_privkey(perm_priv)

        # Raw base64 / hex pubkeys accepted; X25519/wrong length rejected
        raw_b64 = export_ed25519_pubkey_raw_b64(self.pubkey)
        self.assertEqual(export_ed25519_pubkey_raw_b64(parse_ed25519_public_key(raw_b64)), raw_b64)
        raw_hex = base64.b64decode(raw_b64).hex()
        self.assertEqual(export_ed25519_pubkey_raw_b64(parse_ed25519_public_key(raw_hex)), raw_b64)
        with self.assertRaises(ValueError):
            parse_ed25519_public_key(base64.b64encode(b"short").decode("ascii"))

        # Env var override works
        old_env = os.environ.get("FRITSHIELD_HOST_PUBKEY_PATH")
        try:
            os.environ["FRITSHIELD_HOST_PUBKEY_PATH"] = self.pubkey_path
            loaded = load_pinned_host_pubkey()
            self.assertEqual(export_ed25519_pubkey_raw_b64(loaded), raw_b64)
        finally:
            if old_env is None:
                os.environ.pop("FRITSHIELD_HOST_PUBKEY_PATH", None)
            else:
                os.environ["FRITSHIELD_HOST_PUBKEY_PATH"] = old_env

    def test_nonce_replay_ttl_expiry_future_skew_and_target_mismatch(self) -> None:
        # 1. Valid envelope passes once, replay is rejected
        env = self.signer.sign_directive(
            action="ENFORCE_POSTURE",
            params={"posture": "ELEVATED"},
            target_node_id="ws-laptop-01",
            ttl_seconds=60,
            issued_at_utc=self._issue_ts(),
        )
        first = self.verifier.verify_directive(env)
        self.assertTrue(first.ok)
        replay = self.verifier.verify_directive(env)
        self.assertFalse(replay.ok)
        self.assertEqual(replay.error_code, "REPLAYED_NONCE")
        self.assertFalse(replay.is_auth_failure)

        # 2. Expired TTL rejected without recording nonce
        expired = self.signer.sign_directive(
            action="ENFORCE_POSTURE",
            params={"posture": "NORMAL"},
            target_node_id="ws-laptop-01",
            ttl_seconds=30,
            issued_at_utc=self._issue_ts(-31.0),
        )
        res_exp = self.verifier.verify_directive(expired)
        self.assertFalse(res_exp.ok)
        self.assertEqual(res_exp.error_code, "EXPIRED_TTL")
        self.assertFalse(self.ledger.contains(expired["nonce"]))

        # 3. Future clock skew > 30s rejected, <= 30s accepted
        future_bad = self.signer.sign_directive(
            action="ENFORCE_POSTURE",
            params={"posture": "NORMAL"},
            target_node_id="ws-laptop-01",
            ttl_seconds=60,
            issued_at_utc=self._issue_ts(31.0),
        )
        res_fut = self.verifier.verify_directive(future_bad)
        self.assertFalse(res_fut.ok)
        self.assertEqual(res_fut.error_code, "CLOCK_SKEW_FUTURE")
        self.assertFalse(self.ledger.contains(future_bad["nonce"]))

        future_ok = self.signer.sign_directive(
            action="ENFORCE_POSTURE",
            params={"posture": "NORMAL"},
            target_node_id="ws-laptop-01",
            ttl_seconds=60,
            issued_at_utc=self._issue_ts(29.0),
        )
        self.assertTrue(self.verifier.verify_directive(future_ok).ok)

        # 4. Target mismatch rejected without recording nonce
        other = self.signer.sign_directive(
            action="ENFORCE_POSTURE",
            params={"posture": "NORMAL"},
            target_node_id="ws-other-02",
            ttl_seconds=60,
            issued_at_utc=self._issue_ts(),
        )
        res_target = self.verifier.verify_directive(other)
        self.assertFalse(res_target.ok)
        self.assertEqual(res_target.error_code, "TARGET_MISMATCH")
        self.assertFalse(self.ledger.contains(other["nonce"]))

        # 5. Symlink nonce ledger path rejected
        sym_db = str(self.root / "sym_nonce.db")
        os.symlink(self.nonce_db_path, sym_db)
        with self.assertRaises(ValueError):
            NonceLedger(sym_db)

        # 6. Expired entries (> now - 60s) pruned on subsequent check_and_record
        self.ledger.check_and_record(
            nonce="old_expired_nonce_0123456789abcdef",
            command_id=str(uuid.uuid4()),
            issued_at_epoch=self.now - 500.0,
            expires_at_epoch=self.now - 120.0,
            action="ENFORCE_POSTURE",
            now_epoch=self.now - 200.0,
        )
        self.assertTrue(self.ledger.contains("old_expired_nonce_0123456789abcdef"))
        self.ledger.check_and_record(
            nonce="fresh_nonce_0123456789abcdefghij",
            command_id=str(uuid.uuid4()),
            issued_at_epoch=self.now,
            expires_at_epoch=self.now + 60.0,
            action="ENFORCE_POSTURE",
            now_epoch=self.now,
        )
        self.assertFalse(self.ledger.contains("old_expired_nonce_0123456789abcdef"))

    def test_strict_schema_rejects_unknown_commands_extra_fields_oversized_and_bool_as_int(self) -> None:
        base = self.signer.sign_directive(
            action="ENFORCE_POSTURE",
            params={"posture": "NORMAL", "ssh_port": 22},
            target_node_id="ws-laptop-01",
            issued_at_utc=self._issue_ts(),
        )

        # Oversized body (> 65536 bytes)
        oversized = dict(base)
        oversized["params"] = {"posture": "NORMAL", "reason": "A" * (MAX_C2_BODY_BYTES + 10)}
        res_big = self.verifier.verify_directive(json.dumps(oversized))
        self.assertFalse(res_big.ok)
        self.assertEqual(res_big.error_code, "INVALID_SCHEMA")

        # Unknown action
        unknown_act = dict(base)
        unknown_act["action"] = "RUN_BASH"
        res_unk = self.verifier.verify_directive(unknown_act)
        self.assertFalse(res_unk.ok)
        self.assertEqual(res_unk.error_code, "INVALID_SCHEMA")

        # Extra top-level field
        extra_top = dict(base)
        extra_top["shell_cmd"] = "id"
        self.assertEqual(self.verifier.verify_directive(extra_top).error_code, "INVALID_SCHEMA")

        # Extra param field
        extra_param = json.loads(json.dumps(base))
        extra_param["params"]["unexpected"] = 1
        self.assertEqual(self.verifier.verify_directive(extra_param).error_code, "INVALID_SCHEMA")

        # Boolean passed for strict int fields
        bool_ttl = dict(base)
        bool_ttl["ttl_seconds"] = True
        self.assertEqual(self.verifier.verify_directive(bool_ttl).error_code, "INVALID_SCHEMA")

        bool_port = json.loads(json.dumps(base))
        bool_port["params"]["ssh_port"] = True
        self.assertEqual(self.verifier.verify_directive(bool_port).error_code, "INVALID_SCHEMA")

        # PURGE_LOCAL_CONTEXT cannot disable preserve_forensics
        purge_bad = json.loads(json.dumps(base))
        purge_bad["action"] = "PURGE_LOCAL_CONTEXT"
        purge_bad["params"] = {"targets": ["ollama_sessions"], "preserve_forensics": False}
        self.assertEqual(self.verifier.verify_directive(purge_bad).error_code, "INVALID_SCHEMA")

        # QUARANTINE_NODE requires valid host_ip (rejects missing/CIDR/zone ID)
        for bad_ip_params in [
            {"reason": "missing host_ip"},
            {"host_ip": "10.0.0.1/24"},
            {"host_ip": "fe80::1%eth0"},
        ]:
            q_bad = json.loads(json.dumps(base))
            q_bad["action"] = "QUARANTINE_NODE"
            q_bad["params"] = bad_ip_params
            self.assertEqual(self.verifier.verify_directive(q_bad).error_code, "INVALID_SCHEMA")

        # ATTEST_INTEGRITY extra_paths rejects traversal, non-approved prefixes, and symlinks
        sym_extra = self.root / "evil_attest_link"
        sym_extra.symlink_to("/etc/passwd")
        for bad_path in [
            "relative/path.py",
            "/opt/sentinel-healer/../etc/passwd",
            "/etc/passwd",
            "/tmp/dropper.py",
            str(sym_extra),
        ]:
            a_bad = json.loads(json.dumps(base))
            a_bad["action"] = "ATTEST_INTEGRITY"
            a_bad["params"] = {"extra_paths": [bad_path]}
            self.assertEqual(self.verifier.verify_directive(a_bad).error_code, "INVALID_SCHEMA")

    def test_x25519_sealing_and_key_rotation_pop_helpers(self) -> None:
        host_x_priv, host_x_pub = generate_x25519_keypair()
        host_x_pub_b64 = export_x25519_pubkey_b64(host_x_pub)
        rot_id = str(uuid.uuid4())
        new_token = "9f" * 32

        sealed = seal_node_hmac_token(
            new_token=new_token,
            host_x25519_pubkey_b64=host_x_pub_b64,
            rotation_id=rot_id,
            node_id="ws-laptop-01",
        )
        self.assertEqual(
            sealed["key_commitment_sha256"],
            hashlib.sha256(new_token.encode("utf-8")).hexdigest(),
        )
        unsealed = unseal_node_hmac_token(host_x_priv, sealed, "ws-laptop-01")
        self.assertEqual(unsealed, new_token)

        # Wrong node_id (AAD mismatch) or wrong private key must fail
        with self.assertRaises(Exception):
            unseal_node_hmac_token(host_x_priv, sealed, "ws-other-02")
        wrong_x_priv = X25519PrivateKey.generate()
        with self.assertRaises(Exception):
            unseal_node_hmac_token(wrong_x_priv, sealed, "ws-laptop-01")

        # Tampered commitment fails
        tampered_sealed = dict(sealed)
        tampered_sealed["key_commitment_sha256"] = "0" * 64
        with self.assertRaises(Exception):
            unseal_node_hmac_token(host_x_priv, tampered_sealed, "ws-laptop-01")

        # PoP verification
        new_ed_priv, new_ed_pub = generate_ed25519_keypair()
        other_ed_priv, _ = generate_ed25519_keypair()
        challenge = "challenge_nonce_0123456789abcdef"
        pop_sig = sign_key_rotation_pop(
            new_ed_priv,
            challenge_nonce=challenge,
            rotation_id=rot_id,
        )
        self.assertTrue(
            verify_key_rotation_pop(
                new_ed_pub,
                pop_sig,
                challenge_nonce=challenge,
                rotation_id=rot_id,
            )
        )
        self.assertFalse(
            verify_key_rotation_pop(
                other_ed_priv.public_key(),
                pop_sig,
                challenge_nonce=challenge,
                rotation_id=rot_id,
            )
        )
        self.assertFalse(
            verify_key_rotation_pop(
                new_ed_pub,
                pop_sig,
                challenge_nonce="wrong_challenge_0123456789abcdef",
                rotation_id=rot_id,
            )
        )

        # RotateNodeKeysParams stage validation
        with self.assertRaises(ValueError):
            RotateNodeKeysParams(stage="propose", rotation_id=rot_id, key_type="node_hmac")
        with self.assertRaises(ValueError):
            RotateNodeKeysParams(
                stage="propose",
                rotation_id=rot_id,
                key_type="node_hmac",
                challenge_nonce=challenge,
            )
        with self.assertRaises(ValueError):
            RotateNodeKeysParams(stage="commit", rotation_id=rot_id, key_type="node_hmac")

    def test_heartbeat_quorum_and_hmac_control_envelopes(self) -> None:
        poll_nonce = "poll_nonce_0123456789abcdefghijkl"
        hb = self.signer.sign_heartbeat_ack(
            node_id="ws-laptop-01",
            nonce=poll_nonce,
            host_posture="NORMAL",
            ttl_seconds=60,
            issued_at_utc=self._issue_ts(),
        )
        hb_ok = self.verifier.verify_heartbeat_ack(hb, expected_nonce=poll_nonce)
        self.assertTrue(hb_ok.ok)

        hb_wrong_nonce = self.verifier.verify_heartbeat_ack(hb, expected_nonce="x" * 32)
        self.assertFalse(hb_wrong_nonce.ok)
        self.assertEqual(hb_wrong_nonce.error_code, "NONCE_MISMATCH")

        req_id = str(uuid.uuid4())
        q_nonce = "quorum_nonce_0123456789abcdefghij"
        q_resp = self.signer.sign_quorum_response(
            request_id=req_id,
            node_id="ws-laptop-01",
            challenge_nonce=q_nonce,
            status="quorum_healthy",
            breach_confirmed=False,
            active_breach_nodes=0,
            ttl_seconds=30,
            issued_at_utc=self._issue_ts(),
        )
        q_ok = self.verifier.verify_quorum_response(
            q_resp,
            expected_request_id=req_id,
            expected_challenge_nonce=q_nonce,
        )
        self.assertTrue(q_ok.ok)

        q_replay = self.verifier.verify_quorum_response(
            q_resp,
            expected_request_id=req_id,
            expected_challenge_nonce="other_challenge_0123456789abcdef",
        )
        self.assertFalse(q_replay.ok)
        self.assertEqual(q_replay.error_code, "NONCE_MISMATCH")

        # Client -> Host HMAC envelopes & dual-token grace
        active_tok = "a" * 64
        pending_tok = "b" * 64
        poll_req = build_c2_poll_request(
            node_id="ws-laptop-01",
            posture="NORMAL",
            token=pending_tok,
            nonce=poll_nonce,
            issued_at_utc=self._issue_ts(),
        )
        ok, err, _ = verify_c2_poll_request(poll_req, [active_tok, pending_tok], now_epoch=self.now)
        self.assertTrue(ok, err)

        tampered_poll = dict(poll_req)
        tampered_poll["posture"] = "CONTAINMENT"
        ok_t, err_t, _ = verify_c2_poll_request(tampered_poll, [active_tok, pending_tok], now_epoch=self.now)
        self.assertFalse(ok_t)
        self.assertEqual(err_t, "INVALID_SIGNATURE")

        ack_env = build_c2_ack_envelope(
            node_id="ws-laptop-01",
            status="applied",
            posture="CONTAINMENT",
            token=active_tok,
            command_id=str(uuid.uuid4()),
            action="ENFORCE_POSTURE",
            detail="lockdown applied",
            issued_at_utc=self._issue_ts(),
        )
        ok_ack, err_ack, _ = verify_c2_ack_envelope(ack_env, active_tok, now_epoch=self.now)
        self.assertTrue(ok_ack, err_ack)

        q_req = build_quorum_check_request(
            node_id="ws-laptop-01",
            trigger="INVALID_SIGNATURE_FLOOD",
            challenge_nonce=q_nonce,
            evidence_summary={"invalid_sig_count": 5},
            token=active_tok,
            request_id=req_id,
            issued_at_utc=self._issue_ts(),
        )
        ok_q, err_q, _ = verify_quorum_check_request(q_req, active_tok, now_epoch=self.now)
        self.assertTrue(ok_q, err_q)


if __name__ == "__main__":
    unittest.main()
