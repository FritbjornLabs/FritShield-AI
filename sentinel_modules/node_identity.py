"""
FritShield Per-Node Ed25519 Device Identity, Enrollment, Rotation & Revocation (P2-2).

Moves node authentication from shared bearer/HMAC tokens toward asymmetric
per-node Ed25519 keypairs bound to the Host fingerprint, with:
- Domain-separated canonical request signing (`FRITSHIELD_NODE_ID_V1\x00`),
- Timestamp skew & replay-nonce enforcement,
- Proof-of-Possession (PoP) key rotation, and
- Immediate fail-closed revocation.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

NODE_ID_DOMAIN = b"FRITSHIELD_NODE_ID_V1\x00"
NODE_POP_DOMAIN = b"FRITSHIELD_NODE_KEY_POP_V1\x00"


def export_pubkey_b64(pubkey: Ed25519PublicKey) -> str:
    raw = pubkey.public_bytes(Encoding.Raw, PublicFormat.Raw)
    return base64.b64encode(raw).decode("ascii")


def load_pubkey_b64(pubkey_b64: str) -> Ed25519PublicKey:
    raw = base64.b64decode(str(pubkey_b64 or "").strip(), validate=True)
    return Ed25519PublicKey.from_public_bytes(raw)


def pubkey_fingerprint(pubkey_b64: str) -> str:
    raw = base64.b64decode(str(pubkey_b64 or "").strip(), validate=True)
    return hashlib.sha256(raw).hexdigest()[:24]


def _canonical_envelope(env: Dict[str, Any]) -> bytes:
    body = {k: v for k, v in env.items() if k != "signature_b64"}
    return NODE_ID_DOMAIN + json.dumps(body, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def sign_node_envelope(
    node_id: str,
    payload: Dict[str, Any],
    privkey: Ed25519PrivateKey,
) -> Dict[str, Any]:
    """Signs a workstation -> Host payload using the node's Ed25519 private key."""
    env: Dict[str, Any] = {
        "node_id": str(node_id).strip(),
        "nonce": secrets.token_hex(16),
        "signed_at": round(time.time(), 3),
        "payload": dict(payload),
    }
    sig = privkey.sign(_canonical_envelope(env))
    env["signature_b64"] = base64.b64encode(sig).decode("ascii")
    return env


def build_key_rotation_pop(node_id: str, new_privkey: Ed25519PrivateKey) -> Tuple[str, str]:
    """Returns `(new_pubkey_b64, pop_signature_b64)` proving possession of `new_privkey`."""
    new_pub_b64 = export_pubkey_b64(new_privkey.public_key())
    msg = NODE_POP_DOMAIN + f"{node_id}:{new_pub_b64}".encode("utf-8")
    pop_sig = base64.b64encode(new_privkey.sign(msg)).decode("ascii")
    return new_pub_b64, pop_sig


@dataclass
class NodeIdentityRecord:
    node_id: str
    pubkey_b64: str
    fingerprint: str
    host_fingerprint: str
    key_version: int = 1
    revoked: bool = False
    enrolled_at: float = 0.0


class NodeIdentityRegistry:
    """Host-side registry of per-node Ed25519 public keys with PoP rotation, revocation, and replay defense."""

    def __init__(self, *, host_fingerprint: str, max_skew_sec: float = 120.0) -> None:
        self.host_fingerprint = str(host_fingerprint).strip()
        self.max_skew_sec = float(max_skew_sec)
        self._lock = threading.Lock()
        self._records: Dict[str, NodeIdentityRecord] = {}
        self._seen_nonces: Dict[str, float] = {}

    def enroll_node(self, node_id: str, pubkey_b64: str) -> NodeIdentityRecord:
        # Validate key bytes
        load_pubkey_b64(pubkey_b64)
        rec = NodeIdentityRecord(
            node_id=node_id,
            pubkey_b64=pubkey_b64,
            fingerprint=pubkey_fingerprint(pubkey_b64),
            host_fingerprint=self.host_fingerprint,
            key_version=1,
            revoked=False,
            enrolled_at=time.time(),
        )
        with self._lock:
            self._records[node_id] = rec
        return rec

    def rotate_node_key(
        self,
        node_id: str,
        *,
        new_pubkey_b64: str,
        pop_signature_b64: str,
    ) -> Tuple[bool, str]:
        with self._lock:
            rec = self._records.get(node_id)
            if rec is None:
                return False, "unknown_node"
            if rec.revoked:
                return False, "node_revoked"
        try:
            new_pub = load_pubkey_b64(new_pubkey_b64)
            msg = NODE_POP_DOMAIN + f"{node_id}:{new_pubkey_b64}".encode("utf-8")
            new_pub.verify(base64.b64decode(pop_signature_b64, validate=True), msg)
        except (ValueError, InvalidSignature):
            return False, "invalid_pop_signature"

        with self._lock:
            rec.pubkey_b64 = new_pubkey_b64
            rec.fingerprint = pubkey_fingerprint(new_pubkey_b64)
            rec.key_version += 1
        return True, f"rotated_to_v{rec.key_version}"

    def revoke_node(self, node_id: str) -> bool:
        with self._lock:
            rec = self._records.get(node_id)
            if rec is None:
                return False
            rec.revoked = True
            return True

    def verify_envelope(self, envelope: Dict[str, Any]) -> Tuple[bool, str]:
        if not isinstance(envelope, dict):
            return False, "invalid_envelope"
        nid = str(envelope.get("node_id") or "").strip()
        with self._lock:
            rec = self._records.get(nid)
        if rec is None:
            return False, "unregistered_node"
        if rec.revoked:
            return False, "node_revoked"

        sig_b64 = str(envelope.get("signature_b64") or "").strip()
        if not sig_b64:
            return False, "missing_signature"
        try:
            pub = load_pubkey_b64(rec.pubkey_b64)
            pub.verify(base64.b64decode(sig_b64, validate=True), _canonical_envelope(envelope))
        except (ValueError, InvalidSignature):
            return False, "invalid_ed25519_signature"  # gitleaks:allow

        now = time.time()
        signed_at = envelope.get("signed_at")
        if not isinstance(signed_at, (int, float)) or isinstance(signed_at, bool):
            return False, "missing_signed_at"
        if abs(now - float(signed_at)) > self.max_skew_sec:
            return False, "timestamp_skew_exceeded"

        nonce = str(envelope.get("nonce") or "").strip()
        if len(nonce) < 16:
            return False, "invalid_nonce"
        scoped = f"{nid}:{nonce}"
        with self._lock:
            if len(self._seen_nonces) > 4096:
                self._seen_nonces = {k: exp for k, exp in self._seen_nonces.items() if exp > now}
            if self._seen_nonces.get(scoped, 0.0) > now:
                return False, "replay_detected"
            self._seen_nonces[scoped] = now + max(self.max_skew_sec * 2, 600.0)
        return True, "verified"
