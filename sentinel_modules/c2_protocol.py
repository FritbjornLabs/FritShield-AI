"""
FritShield / Fritnet Authenticated C2 Protocol, Ed25519/X25519 Cryptography,
Strict Pydantic v2 Schemas, and SQLite Replay-Resistant Nonce Ledger.

Trust boundary:
- Host -> Workstation directives (`c2_directive`), heartbeat acks (`c2_heartbeat_ack`),
  and quorum responses (`c2_quorum_response`) are signed with the Hive Host's Ed25519
  private key and verified on each workstation against a read-only pinned host public key.
- Workstation -> Host messages (`c2_poll_request`, `c2_ack`, `c2_quorum_request`) are
  authenticated with per-node HMAC-SHA256 tokens (supporting active + pending dual-token
  grace during `ROTATE_NODE_KEYS`).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import ipaddress
import json
import math
import os
import re
import secrets
import sqlite3
import stat
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Annotated, Any, Callable, Dict, Iterable, List, Literal, Optional, Tuple, Type, Union

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, field_validator, model_validator


C2_SCHEMA_VERSION = "1.0"
MAX_C2_BODY_BYTES = 65536
DEFAULT_HOST_PUBKEY_PATH = "/etc/fritshield/host_pubkey.ed25519"
DEFAULT_HOST_PRIVKEY_PATH = "/etc/fritshield/host_privkey.ed25519"
DEFAULT_NONCE_DB_PATH = "/var/lib/fritshield/nonce_ledger.db"
DEFAULT_MAX_CLOCK_SKEW_SEC = 30.0

ALLOWED_C2_ACTIONS: Tuple[str, ...] = (
    "ENFORCE_POSTURE",
    "QUARANTINE_NODE",
    "ATTEST_INTEGRITY",
    "ROTATE_NODE_KEYS",
    "PURGE_LOCAL_CONTEXT",
)

ATTEST_ALLOWED_PREFIXES: Tuple[str, ...] = (
    "/opt/sentinel-healer/",
    "/usr/local/bin/",
    "/etc/systemd/system/",
    "/etc/fritshield/",
)

CANONICAL_DOMAIN_C2 = b"FRITSHIELD_C2_V1\x00"
CANONICAL_DOMAIN_HEARTBEAT = b"FRITSHIELD_HEARTBEAT_V1\x00"
CANONICAL_DOMAIN_QUORUM_RESP = b"FRITSHIELD_QUORUM_V1\x00"
CANONICAL_DOMAIN_ROTATE_POP = b"FRITSHIELD_KEY_ROTATE_POP_V1\x00"
CANONICAL_DOMAIN_C2_POLL = b"FRITSHIELD_C2_POLL_V1\x00"
CANONICAL_DOMAIN_C2_ACK = b"FRITSHIELD_C2_ACK_V1\x00"
CANONICAL_DOMAIN_QUORUM_REQ = b"FRITSHIELD_QUORUM_REQ_V1\x00"
CANONICAL_DOMAIN_AI_ADVISORY = b"FRITSHIELD_AI_ADVISORY_V1\x00"
CANONICAL_DOMAIN_SNIPER_RECEIPT = b"FRITSHIELD_SNIPER_RECEIPT_V1\x00"
CANONICAL_DOMAIN_LAN_UPDATE = b"FRITSHIELD_LAN_UPDATE_V1\x00"
CANONICAL_DOMAIN_BOOTSTRAP_SCRIPT = b"FRITSHIELD_BOOTSTRAP_SCRIPT_V1\x00"
CANONICAL_DOMAIN_NODE_ROLLBACK = b"FRITSHIELD_NODE_ROLLBACK_V1\x00"
HKDF_NODE_HMAC_INFO = b"FRITSHIELD_NODE_HMAC_ROTATE_V1"

_NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{32,128}$")
_NODE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_UTC_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$")
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def _reject_non_strict_int(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("Expected strict integer (bool/float/str not allowed)")
    return value


def _reject_non_strict_float(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("Expected strict number (bool/str not allowed)")
    fval = float(value)
    if not math.isfinite(fval):
        raise ValueError("Non-finite float not allowed")
    return fval


def _reject_non_bool(value: Any) -> bool:
    if not isinstance(value, bool):
        raise ValueError("Expected strict boolean")
    return value


def _reject_non_str(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError("Expected string")
    return value


StrictInt = Annotated[int, BeforeValidator(_reject_non_strict_int)]
StrictFloat = Annotated[float, BeforeValidator(_reject_non_strict_float)]
StrictBool = Annotated[bool, BeforeValidator(_reject_non_bool)]
StrictStr = Annotated[str, BeforeValidator(_reject_non_str)]


def _reject_non_finite_json(val: str) -> Any:
    raise ValueError(f"Non-finite JSON constant not allowed: {val}")


def utc_iso_now(epoch: Optional[float] = None) -> str:
    """Formats an epoch timestamp as canonical UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`)."""
    ts = time.time() if epoch is None else float(epoch)
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc_timestamp(ts: str) -> datetime:
    """Strictly parses `YYYY-MM-DDTHH:MM:SS(.ffffff)?Z` into a UTC timezone-aware datetime."""
    if not isinstance(ts, str) or not _UTC_ISO_RE.fullmatch(ts):
        raise ValueError(f"Invalid UTC ISO-8601 timestamp: {ts!r}")
    dt = datetime.fromisoformat(ts[:-1] + "+00:00")
    if dt.tzinfo is None:
        raise ValueError("Timestamp missing UTC timezone")
    return dt.astimezone(timezone.utc)


def _validate_uuid_str(value: str) -> str:
    if not isinstance(value, str) or len(value) != 36:
        raise ValueError("Invalid UUID string format")
    parsed = uuid.UUID(value)
    if str(parsed) != value.lower():
        raise ValueError("UUID must be canonical hyphenated string")
    return value


def _validate_nonce_str(value: str) -> str:
    if not isinstance(value, str) or not _NONCE_RE.fullmatch(value):
        raise ValueError("Nonce must match ^[A-Za-z0-9_-]{32,128}$")
    return value


def _validate_node_id_str(value: str) -> str:
    if not isinstance(value, str) or value == "BROADCAST" or not _NODE_ID_RE.fullmatch(value):
        raise ValueError(f"Invalid node_id: {value!r}")
    return value


def _validate_target_node_id_str(value: str) -> str:
    if value == "BROADCAST":
        return value
    return _validate_node_id_str(value)


def _validate_printable_str(value: str, max_len: int) -> str:
    if not isinstance(value, str):
        raise ValueError("Expected string")
    if len(value) > max_len:
        raise ValueError(f"String exceeds maximum length {max_len}")
    if any(ord(ch) < 32 or ord(ch) == 127 or not ch.isprintable() for ch in value):
        raise ValueError("String contains non-printable or control characters")
    return value


def _validate_ip_str(value: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip() or "%" in value:
        raise ValueError(f"Invalid IP address: {value!r}")
    ipaddress.ip_address(value)
    return value


def _validate_ed25519_sig_b64(value: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError("Missing Ed25519 signature")
    try:
        raw = base64.b64decode(value.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise ValueError(f"Invalid base64 signature: {exc}") from exc
    if len(raw) != 64:
        raise ValueError(f"Ed25519 signature must decode to 64 bytes (got {len(raw)})")
    return value


def _validate_hmac_hex(value: str) -> str:
    if not isinstance(value, str) or not _HEX64_RE.fullmatch(value):
        raise ValueError("HMAC signature must be 64 hexadecimal characters")
    return value


def canonical_json_bytes(
    payload: Dict[str, Any],
    *,
    exclude_signature: bool = True,
    exclude_keys: Tuple[str, ...] = ("signature",),
) -> bytes:
    """Produces deterministic UTF-8 canonical JSON bytes with sorted keys and no NaN/Inf."""
    if not isinstance(payload, dict):
        raise ValueError("Payload must be a JSON object")
    excluded = set(exclude_keys) if exclude_signature else set()
    data = {k: v for k, v in payload.items() if k not in excluded} if excluded else dict(payload)
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def build_signing_input(
    domain_tag: bytes,
    payload: Dict[str, Any],
    *,
    exclude_keys: Tuple[str, ...] = ("signature",),
) -> bytes:
    """Prepends a domain separation tag to canonical JSON payload bytes."""
    if not isinstance(domain_tag, (bytes, bytearray)) or not domain_tag.endswith(b"\x00"):
        raise ValueError("Domain tag must be NUL-terminated bytes")
    return bytes(domain_tag) + canonical_json_bytes(
        payload,
        exclude_signature=True,
        exclude_keys=exclude_keys,
    )


def parse_json_payload_bounded(
    raw_payload: Union[bytes, str, Dict[str, Any]],
    *,
    max_bytes: int = MAX_C2_BODY_BYTES,
) -> Dict[str, Any]:
    """Parses a bounded JSON object payload (max 65536 bytes by default) without NaN/Infinity."""
    if isinstance(raw_payload, dict):
        encoded = json.dumps(raw_payload, allow_nan=False, ensure_ascii=False).encode("utf-8")
        if len(encoded) > max_bytes:
            raise ValueError(f"Payload exceeds maximum body size ({len(encoded)} > {max_bytes})")
        return raw_payload
    if isinstance(raw_payload, bytes):
        if len(raw_payload) > max_bytes:
            raise ValueError(f"Payload exceeds maximum body size ({len(raw_payload)} > {max_bytes})")
        text = raw_payload.decode("utf-8")
    elif isinstance(raw_payload, str):
        raw_bytes = raw_payload.encode("utf-8")
        if len(raw_bytes) > max_bytes:
            raise ValueError(f"Payload exceeds maximum body size ({len(raw_bytes)} > {max_bytes})")
        text = raw_payload
    else:
        raise ValueError("Payload must be bytes, JSON string, or dict")

    parsed = json.loads(text, parse_constant=_reject_non_finite_json)
    if not isinstance(parsed, dict):
        raise ValueError("Top-level C2 payload must be a JSON object")
    return parsed


# ---------------------------------------------------------------------------
# Key Management, X25519 Sealing & PoP Helpers
# ---------------------------------------------------------------------------

def generate_ed25519_keypair() -> Tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    """Generates a fresh Ed25519 host signing keypair."""
    priv = Ed25519PrivateKey.generate()
    return priv, priv.public_key()


def export_ed25519_pubkey_pem(pubkey: Ed25519PublicKey) -> str:
    """Exports an Ed25519 public key in SubjectPublicKeyInfo PEM format."""
    return pubkey.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


def export_ed25519_privkey_pem(privkey: Ed25519PrivateKey) -> bytes:
    """Exports an Ed25519 private key in unencrypted PKCS8 PEM format."""
    return privkey.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def export_ed25519_pubkey_raw_b64(pubkey: Ed25519PublicKey) -> str:
    """Exports the raw 32-byte Ed25519 public key encoded as standard base64."""
    raw = pubkey.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.b64encode(raw).decode("ascii")


def parse_ed25519_public_key(raw: Union[str, bytes]) -> Ed25519PublicKey:
    """
    Parses an Ed25519 public key from PEM, raw 32 bytes, 64-char hex, or 32-byte base64.
    Rejects non-Ed25519 keys and invalid lengths.
    """
    if isinstance(raw, bytes):
        if len(raw) == 32:
            return Ed25519PublicKey.from_public_bytes(raw)
        raw_str = raw.decode("utf-8").strip()
    elif isinstance(raw, str):
        raw_str = raw.strip()
    else:
        raise ValueError("Public key must be str or bytes")

    if not raw_str:
        raise ValueError("Empty public key")

    if "-----BEGIN PUBLIC KEY-----" in raw_str:
        key = serialization.load_pem_public_key(raw_str.encode("ascii"))
        if not isinstance(key, Ed25519PublicKey):
            raise ValueError(f"Expected Ed25519PublicKey, got {type(key).__name__}")
        return key

    if _HEX64_RE.fullmatch(raw_str):
        return Ed25519PublicKey.from_public_bytes(bytes.fromhex(raw_str))

    try:
        decoded = base64.b64decode(raw_str.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise ValueError(f"Invalid Ed25519 public key encoding: {exc}") from exc
    if len(decoded) != 32:
        raise ValueError(f"Raw Ed25519 public key must be 32 bytes (got {len(decoded)})")
    return Ed25519PublicKey.from_public_bytes(decoded)


def parse_ed25519_private_key(raw: Union[str, bytes]) -> Ed25519PrivateKey:
    """Parses an Ed25519 private key from PKCS8 PEM, raw 32 bytes, 64-char hex, or base64."""
    if isinstance(raw, bytes):
        if len(raw) == 32:
            return Ed25519PrivateKey.from_private_bytes(raw)
        raw_str = raw.decode("utf-8").strip()
    elif isinstance(raw, str):
        raw_str = raw.strip()
    else:
        raise ValueError("Private key must be str or bytes")

    if not raw_str:
        raise ValueError("Empty private key")

    if ("-----BEGIN " + "PRIVATE KEY-----") in raw_str:
        key = serialization.load_pem_private_key(raw_str.encode("ascii"), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError(f"Expected Ed25519PrivateKey, got {type(key).__name__}")
        return key

    if _HEX64_RE.fullmatch(raw_str):
        return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(raw_str))

    try:
        decoded = base64.b64decode(raw_str.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise ValueError(f"Invalid Ed25519 private key encoding: {exc}") from exc
    if len(decoded) != 32:
        raise ValueError(f"Raw Ed25519 private key must be 32 bytes (got {len(decoded)})")
    return Ed25519PrivateKey.from_private_bytes(decoded)


def _atomic_write_bytes(path: str, content: bytes, mode: int) -> None:
    if os.path.islink(path):
        raise ValueError(f"Refusing symlink target path: {path}")
    abs_path = os.path.abspath(path)
    parent = os.path.dirname(abs_path)
    if parent:
        os.makedirs(parent, mode=0o755, exist_ok=True)
    import tempfile

    fd, tmp_path = tempfile.mkstemp(prefix=".fritshield_key_", dir=parent)
    fd_owned = True
    try:
        try:
            os.fchmod(fd, mode)
            f = os.fdopen(fd, "wb")
            fd_owned = False
            with f:
                f.write(content)
                f.flush()
                try:
                    os.fsync(f.fileno())
                except OSError:
                    pass
        finally:
            if fd_owned:
                try:
                    os.close(fd)
                except OSError:
                    pass
        os.replace(tmp_path, abs_path)
        try:
            os.chmod(abs_path, mode)
        except OSError:
            pass
    except Exception:
        try:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
        except OSError:
            pass
        raise


def save_ed25519_keypair(
    privkey_path: str = DEFAULT_HOST_PRIVKEY_PATH,
    pubkey_path: str = DEFAULT_HOST_PUBKEY_PATH,
    *,
    privkey: Optional[Ed25519PrivateKey] = None,
    overwrite: bool = False,
) -> Tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    """
    Saves an Ed25519 host keypair atomically (`0600` private, `0644` public),
    rejecting symlinks and existing files unless `overwrite=True`.
    """
    if os.path.islink(privkey_path) or os.path.islink(pubkey_path):
        raise ValueError("Refusing to write keypair through symlink path")
    if not overwrite:
        if os.path.lexists(privkey_path):
            raise FileExistsError(f"Host private key already exists: {privkey_path}")
        if os.path.lexists(pubkey_path):
            raise FileExistsError(f"Host public key already exists: {pubkey_path}")

    priv = privkey or Ed25519PrivateKey.generate()
    pub = priv.public_key()
    _atomic_write_bytes(privkey_path, export_ed25519_privkey_pem(priv), 0o600)
    _atomic_write_bytes(pubkey_path, export_ed25519_pubkey_pem(pub).encode("ascii"), 0o644)
    return priv, pub


def resolve_host_pubkey_path(host_pubkey_path: Optional[str] = None) -> str:
    """Resolves pinned host public key path via argument, `FRITSHIELD_HOST_PUBKEY_PATH`, or default."""
    return host_pubkey_path or os.environ.get("FRITSHIELD_HOST_PUBKEY_PATH") or DEFAULT_HOST_PUBKEY_PATH


def load_pinned_host_pubkey(pubkey_path: Optional[str] = None) -> Ed25519PublicKey:
    """
    Loads the pinned Host Ed25519 public key safely:
    1. Rejects symlinks (`os.path.islink` and `O_RDONLY | O_NOFOLLOW`).
    2. Verifies regular file (`stat.S_ISREG`).
    3. Rejects group/world writable permissions (`st_mode & 0o022 != 0`).
    4. Parses PEM or raw 32-byte base64/hex Ed25519 public key.
    """
    resolved = resolve_host_pubkey_path(pubkey_path)
    if os.path.islink(resolved):
        raise ValueError(f"Refusing symlink host public key path: {resolved}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(resolved, flags)
    fd_owned = True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Host public key path is not a regular file: {resolved}")
        if st.st_mode & 0o022 != 0:
            raise ValueError(
                f"Pinned host public key must not be group/world writable: {oct(stat.S_IMODE(st.st_mode))}"
            )
        if st.st_size <= 0 or st.st_size > 4096:
            raise ValueError(f"Invalid host public key size: {st.st_size}")
        f = os.fdopen(fd, "rb")
        fd_owned = False
        with f:
            raw = f.read(4096)
    finally:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass
    return parse_ed25519_public_key(raw)


def load_host_privkey(privkey_path: Optional[str] = None) -> Ed25519PrivateKey:
    """
    Loads the Host Ed25519 private key safely:
    rejects symlinks (`O_NOFOLLOW`), non-regular files, and any group/world permissions (`0o077`).
    """
    resolved = privkey_path or os.environ.get("FRITSHIELD_HOST_PRIVKEY_PATH") or DEFAULT_HOST_PRIVKEY_PATH
    if os.path.islink(resolved):
        raise ValueError(f"Refusing symlink host private key path: {resolved}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(resolved, flags)
    fd_owned = True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Host private key path is not a regular file: {resolved}")
        if st.st_mode & 0o077 != 0:
            raise ValueError(
                f"Host private key permissions too permissive (expected 0600): {oct(stat.S_IMODE(st.st_mode))}"
            )
        if st.st_size <= 0 or st.st_size > 4096:
            raise ValueError(f"Invalid host private key size: {st.st_size}")
        f = os.fdopen(fd, "rb")
        fd_owned = False
        with f:
            raw = f.read(4096)
    finally:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass
    return parse_ed25519_private_key(raw)


def generate_x25519_keypair() -> Tuple[X25519PrivateKey, X25519PublicKey]:
    """Generates an ephemeral X25519 keypair for `ROTATE_NODE_KEYS` (`node_hmac`)."""
    priv = X25519PrivateKey.generate()
    return priv, priv.public_key()


def export_x25519_pubkey_b64(pubkey: X25519PublicKey) -> str:
    raw = pubkey.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.b64encode(raw).decode("ascii")


def load_x25519_public_key_b64(b64_str: str) -> X25519PublicKey:
    if not isinstance(b64_str, str) or not b64_str:
        raise ValueError("Missing X25519 public key")
    try:
        raw = base64.b64decode(b64_str.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise ValueError(f"Invalid base64 X25519 public key: {exc}") from exc
    if len(raw) != 32:
        raise ValueError(f"X25519 public key must be 32 bytes (got {len(raw)})")
    return X25519PublicKey.from_public_bytes(raw)


def seal_node_hmac_token(
    new_token: str,
    host_x25519_pubkey_b64: str,
    rotation_id: str,
    node_id: str,
) -> Dict[str, str]:
    """
    Seals a newly generated workstation `node_hmac` token under an ephemeral X25519 ECDH
    shared secret + HKDF-SHA256 + AES-256-GCM so plaintext secrets never appear in C2 directives.
    """
    if not isinstance(new_token, str) or len(new_token) < 32:
        raise ValueError("new_token must be at least 32 characters")
    _validate_uuid_str(rotation_id)
    _validate_node_id_str(node_id)

    host_pub = load_x25519_public_key_b64(host_x25519_pubkey_b64)
    client_priv, client_pub = generate_x25519_keypair()
    shared_secret = client_priv.exchange(host_pub)
    aes_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=rotation_id.encode("utf-8"),
        info=HKDF_NODE_HMAC_INFO,
    ).derive(shared_secret)

    commitment = hashlib.sha256(new_token.encode("utf-8")).hexdigest()
    nonce = secrets.token_bytes(12)
    aad = f"{rotation_id}|{node_id}|{commitment}".encode("utf-8")
    ciphertext = AESGCM(aes_key).encrypt(nonce, new_token.encode("utf-8"), aad)

    return {
        "rotation_id": rotation_id,
        "key_commitment_sha256": commitment,
        "client_x25519_pubkey_b64": export_x25519_pubkey_b64(client_pub),
        "sealed_new_token_b64": base64.b64encode(ciphertext).decode("ascii"),
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
    }


def unseal_node_hmac_token(
    host_x25519_privkey: X25519PrivateKey,
    sealed_payload: Dict[str, str],
    node_id: str,
) -> str:
    """Decrypts and verifies the SHA-256 commitment of a sealed workstation `node_hmac` token."""
    if not isinstance(sealed_payload, dict):
        raise ValueError("sealed_payload must be a dictionary")
    _validate_node_id_str(node_id)

    rotation_id = _validate_uuid_str(str(sealed_payload.get("rotation_id", "")))
    commitment = str(sealed_payload.get("key_commitment_sha256", "")).lower()
    if not _HEX64_RE.fullmatch(commitment):
        raise ValueError("Invalid key_commitment_sha256")
    client_pub = load_x25519_public_key_b64(str(sealed_payload.get("client_x25519_pubkey_b64", "")))
    try:
        ciphertext = base64.b64decode(str(sealed_payload.get("sealed_new_token_b64", "")).encode("ascii"), validate=True)
        nonce = base64.b64decode(str(sealed_payload.get("nonce_b64", "")).encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise ValueError(f"Invalid sealed token base64 encoding: {exc}") from exc
    if len(nonce) != 12:
        raise ValueError("AES-GCM nonce must be 12 bytes")

    shared_secret = host_x25519_privkey.exchange(client_pub)
    aes_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=rotation_id.encode("utf-8"),
        info=HKDF_NODE_HMAC_INFO,
    ).derive(shared_secret)

    aad = f"{rotation_id}|{node_id}|{commitment}".encode("utf-8")
    plaintext = AESGCM(aes_key).decrypt(nonce, ciphertext, aad)
    token = plaintext.decode("utf-8")
    actual_commitment = hashlib.sha256(token.encode("utf-8")).hexdigest()
    if not hmac.compare_digest(actual_commitment, commitment):
        raise ValueError("Unsealed token does not match key_commitment_sha256")
    return token


def build_key_rotation_pop_payload(
    *,
    challenge_nonce: str,
    new_host_pubkey: Union[str, bytes, Ed25519PublicKey],
    rotation_id: str,
) -> bytes:
    """Builds the canonical domain-separated Proof-of-Possession signing input for `host_ed25519` rotation."""
    _validate_nonce_str(challenge_nonce)
    _validate_uuid_str(rotation_id)
    pub = new_host_pubkey if isinstance(new_host_pubkey, Ed25519PublicKey) else parse_ed25519_public_key(new_host_pubkey)
    body = canonical_json_bytes(
        {
            "challenge_nonce": challenge_nonce,
            "new_host_pubkey": export_ed25519_pubkey_raw_b64(pub),
            "rotation_id": rotation_id,
        },
        exclude_signature=False,
    )
    return CANONICAL_DOMAIN_ROTATE_POP + body


def sign_key_rotation_pop(
    new_privkey: Ed25519PrivateKey,
    *,
    challenge_nonce: str,
    rotation_id: str,
    new_host_pubkey: Optional[Union[str, bytes, Ed25519PublicKey]] = None,
) -> str:
    """Signs a `host_ed25519` rotation Proof-of-Possession challenge with the NEW private key."""
    pub = new_host_pubkey if new_host_pubkey is not None else new_privkey.public_key()
    msg = build_key_rotation_pop_payload(
        challenge_nonce=challenge_nonce,
        new_host_pubkey=pub,
        rotation_id=rotation_id,
    )
    return base64.b64encode(new_privkey.sign(msg)).decode("ascii")


def verify_key_rotation_pop(
    new_host_pubkey: Union[str, bytes, Ed25519PublicKey],
    pop_signature_b64: str,
    *,
    challenge_nonce: str,
    rotation_id: str,
) -> bool:
    """Verifies a `host_ed25519` rotation Proof-of-Possession signature against the proposed new public key."""
    try:
        pub = (
            new_host_pubkey
            if isinstance(new_host_pubkey, Ed25519PublicKey)
            else parse_ed25519_public_key(new_host_pubkey)
        )
        sig_bytes = base64.b64decode(pop_signature_b64.encode("ascii"), validate=True)
        if len(sig_bytes) != 64:
            return False
        msg = build_key_rotation_pop_payload(
            challenge_nonce=challenge_nonce,
            new_host_pubkey=pub,
            rotation_id=rotation_id,
        )
        pub.verify(sig_bytes, msg)
        return True
    except (InvalidSignature, ValueError, TypeError, binascii.Error, UnicodeEncodeError):
        return False


# ---------------------------------------------------------------------------
# Strict Pydantic v2 Schemas
# ---------------------------------------------------------------------------

class _StrictC2Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


class EnforcePostureParams(_StrictC2Model):
    posture: Literal["NORMAL", "ELEVATED", "CONTAINMENT"]
    reason: StrictStr = ""
    host_ip: Optional[StrictStr] = None
    ssh_port: StrictInt = Field(default=22, ge=1, le=65535)
    hive_port: StrictInt = Field(default=8790, ge=1, le=65535)
    dry_run: StrictBool = False
    arm_rollback: StrictBool = False

    @field_validator("reason")
    @classmethod
    def _check_reason(cls, v: str) -> str:
        return _validate_printable_str(v, 256)

    @field_validator("host_ip")
    @classmethod
    def _check_host_ip(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        return _validate_ip_str(v)


class QuarantineNodeParams(_StrictC2Model):
    reason: StrictStr = ""
    host_ip: StrictStr
    ssh_port: StrictInt = Field(default=22, ge=1, le=65535)
    hive_port: StrictInt = Field(default=8790, ge=1, le=65535)
    dry_run: StrictBool = False
    arm_rollback: StrictBool = True

    @field_validator("reason")
    @classmethod
    def _check_reason(cls, v: str) -> str:
        return _validate_printable_str(v, 256)

    @field_validator("host_ip")
    @classmethod
    def _check_host_ip(cls, v: str) -> str:
        return _validate_ip_str(v)


class AttestIntegrityParams(_StrictC2Model):
    include_binaries: StrictBool = True
    include_systemd: StrictBool = True
    include_keys: StrictBool = True
    extra_paths: List[StrictStr] = Field(default_factory=list)

    @field_validator("extra_paths")
    @classmethod
    def _check_extra_paths(cls, paths: List[str]) -> List[str]:
        if len(paths) > 16:
            raise ValueError("extra_paths cannot exceed 16 entries")
        validated: List[str] = []
        for p in paths:
            if not p or "\x00" in p or not p.startswith("/"):
                raise ValueError(f"extra_paths entry must be an absolute path: {p!r}")
            if ".." in p.split("/"):
                raise ValueError(f"Path traversal ('..') forbidden in extra_paths: {p!r}")
            if os.path.islink(p):
                raise ValueError(f"Symlink forbidden in extra_paths: {p!r}")
            real = os.path.realpath(p)
            if not any(real.startswith(prefix) for prefix in ATTEST_ALLOWED_PREFIXES):
                raise ValueError(
                    f"extra_paths entry {p!r} (resolved {real!r}) outside approved prefixes"
                )
            validated.append(p)
        return validated


class RotateNodeKeysParams(_StrictC2Model):
    stage: Literal["propose", "commit", "abort"]
    rotation_id: StrictStr
    key_type: Literal["node_hmac", "host_ed25519"] = "node_hmac"
    challenge_nonce: Optional[StrictStr] = None
    grace_seconds: StrictInt = Field(default=300, ge=0, le=3600)
    new_host_pubkey_pem: Optional[StrictStr] = None
    new_key_pop_signature: Optional[StrictStr] = None
    host_x25519_pubkey_b64: Optional[StrictStr] = None
    key_commitment_sha256: Optional[StrictStr] = None

    @field_validator("rotation_id")
    @classmethod
    def _check_rotation_id(cls, v: str) -> str:
        return _validate_uuid_str(v)

    @field_validator("challenge_nonce")
    @classmethod
    def _check_challenge_nonce(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        return _validate_nonce_str(v)

    @field_validator("new_host_pubkey_pem")
    @classmethod
    def _check_new_host_pubkey_pem(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        if len(v) > 1024:
            raise ValueError("new_host_pubkey_pem exceeds 1024 characters")
        parse_ed25519_public_key(v)
        return v

    @field_validator("new_key_pop_signature")
    @classmethod
    def _check_new_key_pop_signature(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        return _validate_ed25519_sig_b64(v)

    @field_validator("host_x25519_pubkey_b64")
    @classmethod
    def _check_host_x25519_pubkey_b64(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        load_x25519_public_key_b64(v)
        return v

    @field_validator("key_commitment_sha256")
    @classmethod
    def _check_key_commitment_sha256(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        if not _HEX64_RE.fullmatch(v):
            raise ValueError("key_commitment_sha256 must be 64 hex characters")
        return v

    @model_validator(mode="after")
    def _check_stage_requirements(self) -> "RotateNodeKeysParams":
        if self.stage == "propose":
            if not self.challenge_nonce:
                raise ValueError("challenge_nonce is required for ROTATE_NODE_KEYS stage='propose'")
            if self.key_type == "node_hmac" and not self.host_x25519_pubkey_b64:
                raise ValueError("host_x25519_pubkey_b64 is required for node_hmac propose")
            if self.key_type == "host_ed25519":
                if not self.new_host_pubkey_pem:
                    raise ValueError("new_host_pubkey_pem is required for host_ed25519 propose")
                if not self.new_key_pop_signature:
                    raise ValueError("new_key_pop_signature is required for host_ed25519 propose")
        elif self.stage == "commit":
            if self.key_type == "node_hmac" and not self.key_commitment_sha256:
                raise ValueError("key_commitment_sha256 is required for node_hmac commit")
        return self


class PurgeLocalContextParams(_StrictC2Model):
    targets: List[Literal["ollama_sessions", "agent_hands_cache", "tmp_triage_cache"]]
    preserve_forensics: Literal[True] = True

    @field_validator("targets")
    @classmethod
    def _check_targets(cls, v: List[str]) -> List[str]:
        if not v or len(v) > 3:
            raise ValueError("targets must contain 1 to 3 entries")
        return v


ACTION_PARAM_MODELS: Dict[str, Type[_StrictC2Model]] = {
    "ENFORCE_POSTURE": EnforcePostureParams,
    "QUARANTINE_NODE": QuarantineNodeParams,
    "ATTEST_INTEGRITY": AttestIntegrityParams,
    "ROTATE_NODE_KEYS": RotateNodeKeysParams,
    "PURGE_LOCAL_CONTEXT": PurgeLocalContextParams,
}


class C2DirectiveEnvelope(_StrictC2Model):
    schema_type: Literal["c2_directive"]
    schema_version: Literal["1.0"]
    command_id: StrictStr
    nonce: StrictStr
    issued_at_utc: StrictStr
    ttl_seconds: StrictInt = Field(ge=1, le=3600)
    target_node_id: StrictStr
    action: Literal[
        "ENFORCE_POSTURE",
        "QUARANTINE_NODE",
        "ATTEST_INTEGRITY",
        "ROTATE_NODE_KEYS",
        "PURGE_LOCAL_CONTEXT",
    ]
    params: Union[
        EnforcePostureParams,
        QuarantineNodeParams,
        AttestIntegrityParams,
        RotateNodeKeysParams,
        PurgeLocalContextParams,
    ]
    signature: StrictStr

    @field_validator("command_id")
    @classmethod
    def _check_command_id(cls, v: str) -> str:
        return _validate_uuid_str(v)

    @field_validator("nonce")
    @classmethod
    def _check_nonce(cls, v: str) -> str:
        return _validate_nonce_str(v)

    @field_validator("issued_at_utc")
    @classmethod
    def _check_issued_at_utc(cls, v: str) -> str:
        parse_utc_timestamp(v)
        return v

    @field_validator("target_node_id")
    @classmethod
    def _check_target_node_id(cls, v: str) -> str:
        return _validate_target_node_id_str(v)

    @field_validator("signature")
    @classmethod
    def _check_signature(cls, v: str) -> str:
        return _validate_ed25519_sig_b64(v)

    @model_validator(mode="before")
    @classmethod
    def _validate_action_specific_params(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        action = data.get("action")
        if action in ACTION_PARAM_MODELS and "params" in data:
            param_cls = ACTION_PARAM_MODELS[action]
            raw_params = data["params"]
            if isinstance(raw_params, BaseModel) and not isinstance(raw_params, param_cls):
                raise ValueError(f"params type mismatch for action {action!r}")
            validated_params = (
                raw_params
                if isinstance(raw_params, param_cls)
                else param_cls.model_validate(raw_params)
            )
            copied = dict(data)
            copied["params"] = validated_params
            return copied
        return data

    @model_validator(mode="after")
    def _ensure_matching_param_model(self) -> "C2DirectiveEnvelope":
        expected = ACTION_PARAM_MODELS[self.action]
        if not isinstance(self.params, expected):
            raise ValueError(f"params must match {expected.__name__} for action {self.action!r}")
        return self


class C2PollRequest(_StrictC2Model):
    schema_type: Literal["c2_poll_request"]
    schema_version: Literal["1.0"]
    node_id: StrictStr
    nonce: StrictStr
    issued_at_utc: StrictStr
    posture: Literal["NORMAL", "ELEVATED", "CONTAINMENT"]
    signature: StrictStr

    @field_validator("node_id")
    @classmethod
    def _check_node_id(cls, v: str) -> str:
        return _validate_node_id_str(v)

    @field_validator("nonce")
    @classmethod
    def _check_nonce(cls, v: str) -> str:
        return _validate_nonce_str(v)

    @field_validator("issued_at_utc")
    @classmethod
    def _check_issued_at_utc(cls, v: str) -> str:
        parse_utc_timestamp(v)
        return v

    @field_validator("signature")
    @classmethod
    def _check_signature(cls, v: str) -> str:
        return _validate_hmac_hex(v)


class C2HeartbeatAck(_StrictC2Model):
    schema_type: Literal["c2_heartbeat_ack"]
    schema_version: Literal["1.0"]
    node_id: StrictStr
    nonce: StrictStr
    issued_at_utc: StrictStr
    ttl_seconds: StrictInt = Field(default=60, ge=1, le=300)
    host_posture: Literal["NORMAL", "ELEVATED", "CONTAINMENT"]
    signature: StrictStr

    @field_validator("node_id")
    @classmethod
    def _check_node_id(cls, v: str) -> str:
        return _validate_node_id_str(v)

    @field_validator("nonce")
    @classmethod
    def _check_nonce(cls, v: str) -> str:
        return _validate_nonce_str(v)

    @field_validator("issued_at_utc")
    @classmethod
    def _check_issued_at_utc(cls, v: str) -> str:
        parse_utc_timestamp(v)
        return v

    @field_validator("signature")
    @classmethod
    def _check_signature(cls, v: str) -> str:
        return _validate_ed25519_sig_b64(v)


class C2PollResponse(_StrictC2Model):
    ok: StrictBool
    heartbeat_ack: C2HeartbeatAck
    directives: List[C2DirectiveEnvelope] = Field(default_factory=list)


class C2AckEnvelope(_StrictC2Model):
    schema_type: Literal["c2_ack"]
    schema_version: Literal["1.0"]
    ack_id: StrictStr
    command_id: Optional[StrictStr] = None
    node_id: StrictStr
    action: Optional[
        Literal[
            "ENFORCE_POSTURE",
            "QUARANTINE_NODE",
            "ATTEST_INTEGRITY",
            "ROTATE_NODE_KEYS",
            "PURGE_LOCAL_CONTEXT",
        ]
    ] = None
    status: Literal["applied", "rejected", "failed", "alert_flush"]
    issued_at_utc: StrictStr
    posture: Literal["NORMAL", "ELEVATED", "CONTAINMENT"]
    detail: StrictStr = ""
    attestation: Optional[Dict[str, Any]] = None
    rotation_response: Optional[Dict[str, Any]] = None
    forensic_alerts: List[Dict[str, Any]] = Field(default_factory=list)
    signature: StrictStr

    @field_validator("ack_id")
    @classmethod
    def _check_ack_id(cls, v: str) -> str:
        return _validate_uuid_str(v)

    @field_validator("command_id")
    @classmethod
    def _check_command_id(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        return _validate_uuid_str(v)

    @field_validator("node_id")
    @classmethod
    def _check_node_id(cls, v: str) -> str:
        return _validate_node_id_str(v)

    @field_validator("issued_at_utc")
    @classmethod
    def _check_issued_at_utc(cls, v: str) -> str:
        parse_utc_timestamp(v)
        return v

    @field_validator("detail")
    @classmethod
    def _check_detail(cls, v: str) -> str:
        return _validate_printable_str(v, 512)

    @field_validator("forensic_alerts")
    @classmethod
    def _check_forensic_alerts(cls, v: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        if len(v) > 50:
            raise ValueError("forensic_alerts cannot exceed 50 records per ACK")
        return v

    @field_validator("signature")
    @classmethod
    def _check_signature(cls, v: str) -> str:
        return _validate_hmac_hex(v)


class QuorumCheckRequest(_StrictC2Model):
    schema_type: Literal["c2_quorum_request"]
    schema_version: Literal["1.0"]
    request_id: StrictStr
    node_id: StrictStr
    trigger: Literal["INVALID_SIGNATURE_FLOOD", "HASH_DRIFT", "LOCAL_PRIVESC_INDICATOR"]
    challenge_nonce: StrictStr
    issued_at_utc: StrictStr
    evidence_summary: Dict[str, Any] = Field(default_factory=dict)
    signature: StrictStr

    @field_validator("request_id")
    @classmethod
    def _check_request_id(cls, v: str) -> str:
        return _validate_uuid_str(v)

    @field_validator("node_id")
    @classmethod
    def _check_node_id(cls, v: str) -> str:
        return _validate_node_id_str(v)

    @field_validator("challenge_nonce")
    @classmethod
    def _check_challenge_nonce(cls, v: str) -> str:
        return _validate_nonce_str(v)

    @field_validator("issued_at_utc")
    @classmethod
    def _check_issued_at_utc(cls, v: str) -> str:
        parse_utc_timestamp(v)
        return v

    @field_validator("evidence_summary")
    @classmethod
    def _check_evidence_summary(cls, v: Dict[str, Any]) -> Dict[str, Any]:
        encoded = json.dumps(v, allow_nan=False, ensure_ascii=False).encode("utf-8")
        if len(encoded) > 2048:
            raise ValueError(f"evidence_summary exceeds 2048 bytes ({len(encoded)})")
        return v

    @field_validator("signature")
    @classmethod
    def _check_signature(cls, v: str) -> str:
        return _validate_hmac_hex(v)


class QuorumCheckResponse(_StrictC2Model):
    schema_type: Literal["c2_quorum_response"]
    schema_version: Literal["1.0"]
    request_id: StrictStr
    node_id: StrictStr
    challenge_nonce: StrictStr
    issued_at_utc: StrictStr
    ttl_seconds: StrictInt = Field(default=30, ge=1, le=300)
    status: Literal["quorum_healthy", "breach_confirmed", "containment"]
    breach_confirmed: StrictBool
    active_breach_nodes: StrictInt = Field(ge=0)
    signature: StrictStr

    @field_validator("request_id")
    @classmethod
    def _check_request_id(cls, v: str) -> str:
        return _validate_uuid_str(v)

    @field_validator("node_id")
    @classmethod
    def _check_node_id(cls, v: str) -> str:
        return _validate_node_id_str(v)

    @field_validator("challenge_nonce")
    @classmethod
    def _check_challenge_nonce(cls, v: str) -> str:
        return _validate_nonce_str(v)

    @field_validator("issued_at_utc")
    @classmethod
    def _check_issued_at_utc(cls, v: str) -> str:
        parse_utc_timestamp(v)
        return v

    @field_validator("signature")
    @classmethod
    def _check_signature(cls, v: str) -> str:
        return _validate_ed25519_sig_b64(v)


# ---------------------------------------------------------------------------
# Host Ed25519 Signer & Client HMAC Helpers
# ---------------------------------------------------------------------------

_PLACEHOLDER_ED25519_SIG = base64.b64encode(b"\x00" * 64).decode("ascii")
_PLACEHOLDER_HMAC_HEX = "0" * 64


class HostC2Signer:
    """Signs Host -> Workstation C2 directives, heartbeat acks, and quorum responses with Ed25519."""

    def __init__(
        self,
        privkey: Optional[Ed25519PrivateKey] = None,
        *,
        privkey_path: Optional[str] = None,
    ) -> None:
        self._privkey = privkey if privkey is not None else load_host_privkey(privkey_path)

    @property
    def public_key(self) -> Ed25519PublicKey:
        return self._privkey.public_key()

    def public_key_pem(self) -> str:
        return export_ed25519_pubkey_pem(self.public_key)

    def public_key_b64(self) -> str:
        return export_ed25519_pubkey_raw_b64(self.public_key)

    def _sign_model_dict(
        self,
        model_cls: Type[_StrictC2Model],
        domain_tag: bytes,
        unsigned_fields: Dict[str, Any],
    ) -> Dict[str, Any]:
        candidate = dict(unsigned_fields)
        candidate["signature"] = _PLACEHOLDER_ED25519_SIG
        validated = model_cls.model_validate(candidate)
        canonical_dict = validated.model_dump()
        signing_input = build_signing_input(domain_tag, canonical_dict)
        sig_b64 = base64.b64encode(self._privkey.sign(signing_input)).decode("ascii")
        canonical_dict["signature"] = sig_b64
        # Re-check final size limit
        parse_json_payload_bounded(canonical_dict)
        return canonical_dict

    def sign_directive_dict(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Validates and Ed25519-signs an unsigned `c2_directive` dictionary."""
        return self._sign_model_dict(C2DirectiveEnvelope, CANONICAL_DOMAIN_C2, payload)

    def sign_lan_update_manifest(self, manifest: Dict[str, Any]) -> Dict[str, Any]:
        """Signs a Host-served LAN workstation update manifest with the Host Ed25519 C2 key."""
        signed_fields = {
            "package": str(manifest.get("package") or ""),
            "version": str(manifest.get("version") or ""),
            "sha256": str(manifest.get("sha256") or ""),
            "size_bytes": int(manifest.get("size_bytes") or 0),
            "git_commit": str(manifest.get("git_commit") or ""),
            "git_short_commit": str(manifest.get("git_short_commit") or ""),
        }
        canon = CANONICAL_DOMAIN_LAN_UPDATE + json.dumps(
            signed_fields, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        sig_b64 = base64.b64encode(self._privkey.sign(canon)).decode("ascii")
        out = dict(manifest)
        out.update(signed_fields)
        out["ed25519_signature"] = sig_b64
        return out

    def sign_bootstrap_script(self, script_bytes: bytes) -> Dict[str, Any]:
        """Signs the Host-served `/workstation/install.sh` bytes with domain-separated Ed25519."""
        raw = bytes(script_bytes)
        sig_raw = self._privkey.sign(CANONICAL_DOMAIN_BOOTSTRAP_SCRIPT + raw)
        return {
            "domain": "FRITSHIELD_BOOTSTRAP_SCRIPT_V1",
            "script_sha256": hashlib.sha256(raw).hexdigest(),
            "signature_b64": base64.b64encode(sig_raw).decode("ascii"),
        }

    def sign_node_rollback_authorization(
        self,
        *,
        target_node_id: str = "BROADCAST",
        reason: str = "operator_rollback",
        ttl_seconds: int = 180,
        command_id: Optional[str] = None,
        nonce: Optional[str] = None,
        issued_at_utc: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Builds and Ed25519-signs a domain-separated Host rollback authorization for a workstation."""
        norm_target = _validate_target_node_id_str(target_node_id)
        signed_fields: Dict[str, Any] = {
            "schema_type": "node_rollback_authorization",
            "schema_version": C2_SCHEMA_VERSION,
            "command_id": _validate_uuid_str(command_id or str(uuid.uuid4())),
            "nonce": _validate_nonce_str(nonce or secrets.token_hex(24)),
            "issued_at_utc": issued_at_utc or utc_iso_now(),
            "ttl_seconds": max(10, min(600, int(ttl_seconds))),
            "target_node_id": norm_target,
            "reason": str(reason or "operator_rollback")[:180],
        }
        parse_utc_timestamp(signed_fields["issued_at_utc"])
        canon = CANONICAL_DOMAIN_NODE_ROLLBACK + json.dumps(
            signed_fields, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        sig_b64 = base64.b64encode(self._privkey.sign(canon)).decode("ascii")
        out = dict(signed_fields)
        out["ed25519_signature"] = sig_b64
        return out

    def sign_directive(
        self,
        *,
        action: str,
        params: Union[Dict[str, Any], BaseModel],
        target_node_id: str = "BROADCAST",
        ttl_seconds: int = 60,
        command_id: Optional[str] = None,
        nonce: Optional[str] = None,
        issued_at_utc: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Builds, validates, and Ed25519-signs a `C2DirectiveEnvelope` dictionary."""
        param_dict = params.model_dump() if isinstance(params, BaseModel) else dict(params)
        payload: Dict[str, Any] = {
            "schema_type": "c2_directive",
            "schema_version": C2_SCHEMA_VERSION,
            "command_id": command_id or str(uuid.uuid4()),
            "nonce": nonce or secrets.token_hex(24),
            "issued_at_utc": issued_at_utc or utc_iso_now(),
            "ttl_seconds": ttl_seconds,
            "target_node_id": target_node_id,
            "action": action,
            "params": param_dict,
        }
        return self.sign_directive_dict(payload)

    def sign_heartbeat_ack(
        self,
        *,
        node_id: str,
        nonce: str,
        host_posture: str = "NORMAL",
        ttl_seconds: int = 60,
        issued_at_utc: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Builds, validates, and Ed25519-signs a `C2HeartbeatAck` dictionary."""
        payload: Dict[str, Any] = {
            "schema_type": "c2_heartbeat_ack",
            "schema_version": C2_SCHEMA_VERSION,
            "node_id": node_id,
            "nonce": nonce,
            "issued_at_utc": issued_at_utc or utc_iso_now(),
            "ttl_seconds": ttl_seconds,
            "host_posture": host_posture,
        }
        return self._sign_model_dict(C2HeartbeatAck, CANONICAL_DOMAIN_HEARTBEAT, payload)

    def sign_quorum_response(
        self,
        *,
        request_id: str,
        node_id: str,
        challenge_nonce: str,
        status: str,
        breach_confirmed: bool,
        active_breach_nodes: int = 0,
        ttl_seconds: int = 30,
        issued_at_utc: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Builds, validates, and Ed25519-signs a `QuorumCheckResponse` dictionary."""
        payload: Dict[str, Any] = {
            "schema_type": "c2_quorum_response",
            "schema_version": C2_SCHEMA_VERSION,
            "request_id": request_id,
            "node_id": node_id,
            "challenge_nonce": challenge_nonce,
            "issued_at_utc": issued_at_utc or utc_iso_now(),
            "ttl_seconds": ttl_seconds,
            "status": status,
            "breach_confirmed": breach_confirmed,
            "active_breach_nodes": active_breach_nodes,
        }
        return self._sign_model_dict(QuorumCheckResponse, CANONICAL_DOMAIN_QUORUM_RESP, payload)

    def sign_ai_advisory(self, advisory_payload: Dict[str, Any]) -> Dict[str, Any]:
        """Ed25519-signs a `host_ai_advisory` payload excluding HMAC/Ed25519 signature fields."""
        if not isinstance(advisory_payload, dict):
            raise ValueError("advisory_payload must be a dictionary")
        if advisory_payload.get("schema_type") != "host_ai_advisory":
            raise ValueError("advisory_payload schema_type must be 'host_ai_advisory'")
        candidate = dict(advisory_payload)
        parse_json_payload_bounded(candidate)
        signing_input = build_signing_input(
            CANONICAL_DOMAIN_AI_ADVISORY,
            candidate,
            exclude_keys=("signature", "ed25519_signature"),
        )
        sig_b64 = base64.b64encode(self._privkey.sign(signing_input)).decode("ascii")
        candidate["ed25519_signature"] = sig_b64
        parse_json_payload_bounded(candidate)
        return candidate

    def sign_sniper_receipt(self, receipt_payload: Dict[str, Any]) -> Dict[str, Any]:
        """Ed25519-signs a `sniper_comm_receipt` payload excluding HMAC/Ed25519 signature fields."""
        if not isinstance(receipt_payload, dict):
            raise ValueError("receipt_payload must be a dictionary")
        if receipt_payload.get("schema_type") != "sniper_comm_receipt":
            raise ValueError("receipt_payload schema_type must be 'sniper_comm_receipt'")
        candidate = dict(receipt_payload)
        parse_json_payload_bounded(candidate)
        signing_input = build_signing_input(
            CANONICAL_DOMAIN_SNIPER_RECEIPT,
            candidate,
            exclude_keys=("signature", "ed25519_signature"),
        )
        sig_b64 = base64.b64encode(self._privkey.sign(signing_input)).decode("ascii")
        candidate["ed25519_signature"] = sig_b64
        parse_json_payload_bounded(candidate)
        return candidate


def verify_lan_update_manifest(
    manifest: Dict[str, Any],
    host_pubkey_path: str = DEFAULT_HOST_PUBKEY_PATH,
) -> Tuple[bool, str]:
    """Verifies a Host-served LAN update manifest against the workstation's pinned Host Ed25519 public key."""
    if not isinstance(manifest, dict):
        return False, "invalid_manifest_object"
    sig_b64 = str(manifest.get("ed25519_signature") or "").strip()
    if not sig_b64:
        return False, "missing_ed25519_signature"
    if not host_pubkey_path or os.path.islink(host_pubkey_path) or not os.path.isfile(host_pubkey_path):
        return False, f"missing_pinned_host_pubkey:{host_pubkey_path}"
    try:
        pub = load_pinned_host_pubkey(host_pubkey_path)
        signed_fields = {
            "package": str(manifest.get("package") or ""),
            "version": str(manifest.get("version") or ""),
            "sha256": str(manifest.get("sha256") or ""),
            "size_bytes": int(manifest.get("size_bytes") or 0),
            "git_commit": str(manifest.get("git_commit") or ""),
            "git_short_commit": str(manifest.get("git_short_commit") or ""),
        }
        canon = CANONICAL_DOMAIN_LAN_UPDATE + json.dumps(
            signed_fields, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        pub.verify(base64.b64decode(sig_b64), canon)
        return True, f"host_ed25519_verified:{signed_fields['version'] or signed_fields['git_short_commit']}"
    except (InvalidSignature, ValueError, TypeError, OSError) as exc:
        return False, f"bad_ed25519_signature:{type(exc).__name__}"


def verify_node_rollback_authorization(
    envelope: Dict[str, Any],
    *,
    local_node_id: str,
    host_pubkey_path: str = DEFAULT_HOST_PUBKEY_PATH,
    nonce_ledger: Optional["NonceLedger"] = None,
    max_skew_sec: float = 120.0,
) -> Tuple[bool, str]:
    """
    Verifies a Host Ed25519-signed `node_rollback_authorization` envelope on a workstation,
    enforcing target binding, TTL freshness, and single-use replay rejection.
    """
    if not isinstance(envelope, dict) or envelope.get("schema_type") != "node_rollback_authorization":
        return False, "invalid_rollback_envelope"
    sig_b64 = str(envelope.get("ed25519_signature") or "").strip()
    if not sig_b64:
        return False, "missing_ed25519_signature"
    if not host_pubkey_path or os.path.islink(host_pubkey_path) or not os.path.isfile(host_pubkey_path):
        return False, f"missing_pinned_host_pubkey:{host_pubkey_path}"
    try:
        cmd_id = _validate_uuid_str(str(envelope.get("command_id") or ""))
        nonce_val = _validate_nonce_str(str(envelope.get("nonce") or ""))
        issued_str = str(envelope.get("issued_at_utc") or "")
        issued_dt = parse_utc_timestamp(issued_str)
        ttl_sec = int(envelope.get("ttl_seconds") or 0)
        if ttl_sec < 5 or ttl_sec > 900:
            return False, "invalid_ttl_seconds"
        target_nid = _validate_target_node_id_str(str(envelope.get("target_node_id") or ""))
        if target_nid != "BROADCAST" and target_nid != local_node_id:
            return False, f"target_mismatch:{target_nid}!={local_node_id}"
        now_ts = time.time()
        issued_ts = issued_dt.timestamp()
        if issued_ts > now_ts + float(max_skew_sec):
            return False, "future_timestamp_skew"
        if now_ts > issued_ts + float(ttl_sec) + float(max_skew_sec):
            return False, "expired_rollback_authorization"

        signed_fields = {
            "schema_type": "node_rollback_authorization",
            "schema_version": str(envelope.get("schema_version") or C2_SCHEMA_VERSION),
            "command_id": cmd_id,
            "nonce": nonce_val,
            "issued_at_utc": issued_str,
            "ttl_seconds": ttl_sec,
            "target_node_id": target_nid,
            "reason": str(envelope.get("reason") or ""),
        }
        pub = load_pinned_host_pubkey(host_pubkey_path)
        canon = CANONICAL_DOMAIN_NODE_ROLLBACK + json.dumps(
            signed_fields, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        pub.verify(base64.b64decode(sig_b64), canon)

        if nonce_ledger is not None:
            exp_epoch = issued_ts + float(ttl_sec) + float(max_skew_sec) + 60.0
            ok_nonce, nonce_msg = nonce_ledger.check_and_record(
                nonce=nonce_val,
                command_id=cmd_id,
                issued_at_epoch=issued_ts,
                expires_at_epoch=exp_epoch,
                action="ROLLBACK_NODE",
                now_epoch=now_ts,
            )
            if not ok_nonce:
                return False, f"replay_detected:{nonce_msg}"
        return True, cmd_id
    except Exception as exc:
        return False, f"rollback_auth_rejected:{exc}"


def sign_c2_hmac_payload(domain_tag: bytes, payload: Dict[str, Any], token: str) -> Dict[str, Any]:
    """Signs a workstation -> host C2 payload using domain-separated HMAC-SHA256."""
    if not isinstance(token, str) or len(token) < 16:
        raise ValueError("HMAC signing token must be at least 16 characters")
    signing_input = build_signing_input(domain_tag, payload)
    digest = hmac.new(token.encode("utf-8"), signing_input, hashlib.sha256).hexdigest()
    signed = dict(payload)
    signed["signature"] = digest
    return signed


def verify_c2_hmac_payload(
    domain_tag: bytes,
    payload: Dict[str, Any],
    tokens: Union[str, Iterable[Optional[str]]],
) -> bool:
    """
    Verifies a domain-separated HMAC-SHA256 signature against one or more candidate tokens
    (e.g. `active_token` + `pending_token` during `node_hmac` rotation grace) in constant time.
    """
    if not isinstance(payload, dict):
        return False
    sig = payload.get("signature")
    if not isinstance(sig, str) or not _HEX64_RE.fullmatch(sig):
        return False

    candidate_tokens = [tokens] if isinstance(tokens, str) else list(tokens)
    signing_input = build_signing_input(domain_tag, payload)
    sig_lower = sig.lower()
    matched = False
    for tok in candidate_tokens:
        if not isinstance(tok, str) or len(tok) < 16:
            continue
        expected = hmac.new(tok.encode("utf-8"), signing_input, hashlib.sha256).hexdigest()
        if hmac.compare_digest(sig_lower, expected.lower()):
            matched = True
    return matched


def build_c2_poll_request(
    *,
    node_id: str,
    posture: str,
    token: str,
    nonce: Optional[str] = None,
    issued_at_utc: Optional[str] = None,
) -> Dict[str, Any]:
    """Builds, validates, and HMAC-signs a `C2PollRequest` payload."""
    candidate = {
        "schema_type": "c2_poll_request",
        "schema_version": C2_SCHEMA_VERSION,
        "node_id": node_id,
        "nonce": nonce or secrets.token_hex(24),
        "issued_at_utc": issued_at_utc or utc_iso_now(),
        "posture": posture,
        "signature": _PLACEHOLDER_HMAC_HEX,
    }
    validated = C2PollRequest.model_validate(candidate).model_dump()
    return sign_c2_hmac_payload(CANONICAL_DOMAIN_C2_POLL, validated, token)


def build_c2_ack_envelope(
    *,
    node_id: str,
    status: str,
    posture: str,
    token: str,
    command_id: Optional[str] = None,
    action: Optional[str] = None,
    detail: str = "",
    attestation: Optional[Dict[str, Any]] = None,
    rotation_response: Optional[Dict[str, Any]] = None,
    forensic_alerts: Optional[List[Dict[str, Any]]] = None,
    ack_id: Optional[str] = None,
    issued_at_utc: Optional[str] = None,
) -> Dict[str, Any]:
    """Builds, validates, and HMAC-signs a `C2AckEnvelope` payload."""
    candidate = {
        "schema_type": "c2_ack",
        "schema_version": C2_SCHEMA_VERSION,
        "ack_id": ack_id or str(uuid.uuid4()),
        "command_id": command_id,
        "node_id": node_id,
        "action": action,
        "status": status,
        "issued_at_utc": issued_at_utc or utc_iso_now(),
        "posture": posture,
        "detail": detail,
        "attestation": attestation,
        "rotation_response": rotation_response,
        "forensic_alerts": list(forensic_alerts or []),
        "signature": _PLACEHOLDER_HMAC_HEX,
    }
    validated = C2AckEnvelope.model_validate(candidate).model_dump()
    signed = sign_c2_hmac_payload(CANONICAL_DOMAIN_C2_ACK, validated, token)
    parse_json_payload_bounded(signed)
    return signed


def build_quorum_check_request(
    *,
    node_id: str,
    trigger: str,
    challenge_nonce: Optional[str] = None,
    evidence_summary: Optional[Dict[str, Any]] = None,
    token: str,
    request_id: Optional[str] = None,
    issued_at_utc: Optional[str] = None,
) -> Dict[str, Any]:
    """Builds, validates, and HMAC-signs a `QuorumCheckRequest` payload."""
    candidate = {
        "schema_type": "c2_quorum_request",
        "schema_version": C2_SCHEMA_VERSION,
        "request_id": request_id or str(uuid.uuid4()),
        "node_id": node_id,
        "trigger": trigger,
        "challenge_nonce": challenge_nonce or secrets.token_hex(24),
        "issued_at_utc": issued_at_utc or utc_iso_now(),
        "evidence_summary": dict(evidence_summary or {}),
        "signature": _PLACEHOLDER_HMAC_HEX,
    }
    validated = QuorumCheckRequest.model_validate(candidate).model_dump()
    return sign_c2_hmac_payload(CANONICAL_DOMAIN_QUORUM_REQ, validated, token)


def _verify_hmac_envelope(
    raw_payload: Union[bytes, str, Dict[str, Any]],
    model_cls: Type[_StrictC2Model],
    domain_tag: bytes,
    tokens: Union[str, Iterable[Optional[str]]],
    *,
    max_age_sec: Optional[float],
    max_clock_skew_sec: float,
    now_epoch: Optional[float],
) -> Tuple[bool, str, Optional[Any]]:
    try:
        data = parse_json_payload_bounded(raw_payload)
        model = model_cls.model_validate(data)
    except Exception as exc:
        return False, f"INVALID_SCHEMA: {exc}", None

    if not verify_c2_hmac_payload(domain_tag, data, tokens):
        return False, "INVALID_SIGNATURE", None

    now = time.time() if now_epoch is None else float(now_epoch)
    issued_epoch = parse_utc_timestamp(getattr(model, "issued_at_utc")).timestamp()
    if issued_epoch > now + max_clock_skew_sec:
        return False, "CLOCK_SKEW_FUTURE", None
    if max_age_sec is not None and (now - issued_epoch) > max_age_sec:
        return False, "EXPIRED_TTL", None
    return True, "ok", model


def verify_c2_poll_request(
    raw_payload: Union[bytes, str, Dict[str, Any]],
    tokens: Union[str, Iterable[Optional[str]]],
    *,
    max_clock_skew_sec: float = DEFAULT_MAX_CLOCK_SKEW_SEC,
    now_epoch: Optional[float] = None,
) -> Tuple[bool, str, Optional[C2PollRequest]]:
    """Validates schema, HMAC signature, and clock skew/freshness (<= 30s) of `C2PollRequest`."""
    return _verify_hmac_envelope(
        raw_payload,
        C2PollRequest,
        CANONICAL_DOMAIN_C2_POLL,
        tokens,
        max_age_sec=max_clock_skew_sec,
        max_clock_skew_sec=max_clock_skew_sec,
        now_epoch=now_epoch,
    )


def verify_c2_ack_envelope(
    raw_payload: Union[bytes, str, Dict[str, Any]],
    tokens: Union[str, Iterable[Optional[str]]],
    *,
    max_age_sec: float = 60.0,
    max_clock_skew_sec: float = DEFAULT_MAX_CLOCK_SKEW_SEC,
    now_epoch: Optional[float] = None,
) -> Tuple[bool, str, Optional[C2AckEnvelope]]:
    """Validates schema, HMAC signature, and freshness (<= 60s) of `C2AckEnvelope`."""
    return _verify_hmac_envelope(
        raw_payload,
        C2AckEnvelope,
        CANONICAL_DOMAIN_C2_ACK,
        tokens,
        max_age_sec=max_age_sec,
        max_clock_skew_sec=max_clock_skew_sec,
        now_epoch=now_epoch,
    )


def verify_quorum_check_request(
    raw_payload: Union[bytes, str, Dict[str, Any]],
    tokens: Union[str, Iterable[Optional[str]]],
    *,
    max_age_sec: float = 60.0,
    max_clock_skew_sec: float = DEFAULT_MAX_CLOCK_SKEW_SEC,
    now_epoch: Optional[float] = None,
) -> Tuple[bool, str, Optional[QuorumCheckRequest]]:
    """Validates schema, HMAC signature, and skew/age (<= 30s skew, <= 60s age) of `QuorumCheckRequest`."""
    return _verify_hmac_envelope(
        raw_payload,
        QuorumCheckRequest,
        CANONICAL_DOMAIN_QUORUM_REQ,
        tokens,
        max_age_sec=max_age_sec,
        max_clock_skew_sec=max_clock_skew_sec,
        now_epoch=now_epoch,
    )


# ---------------------------------------------------------------------------
# SQLite Replay-Resistant Nonce Ledger
# ---------------------------------------------------------------------------

class NonceLedger:
    """
    Atomic SQLite WAL nonce ledger (`seen_nonces`) preventing replay of verified C2 directives.
    """

    def __init__(self, db_path: str = DEFAULT_NONCE_DB_PATH) -> None:
        if os.path.islink(db_path):
            raise ValueError(f"Refusing symlink nonce ledger path: {db_path}")
        self.db_path = os.path.abspath(db_path)
        parent = os.path.dirname(self.db_path)
        if parent:
            os.makedirs(parent, mode=0o700, exist_ok=True)
        self._lock = threading.RLock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=5.0, isolation_level=None)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=FULL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _init_schema(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS seen_nonces (
                        nonce TEXT PRIMARY KEY,
                        command_id TEXT NOT NULL,
                        issued_at_epoch REAL NOT NULL,
                        expires_at_epoch REAL NOT NULL,
                        seen_at_epoch REAL NOT NULL,
                        action TEXT NOT NULL
                    );
                    """
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_seen_nonces_expires ON seen_nonces(expires_at_epoch);"
                )
                try:
                    os.chmod(self.db_path, 0o600)
                except OSError:
                    pass
            finally:
                conn.close()

    def check_and_record(
        self,
        *,
        nonce: str,
        command_id: str,
        issued_at_epoch: float,
        expires_at_epoch: float,
        action: str,
        now_epoch: Optional[float] = None,
    ) -> Tuple[bool, str]:
        """
        Atomically prunes expired nonces (`expires_at_epoch < now - 60.0`) and inserts `nonce`
        inside `BEGIN IMMEDIATE`. Returns `(False, "REPLAYED_NONCE")` on duplicate nonce.
        """
        now = time.time() if now_epoch is None else float(now_epoch)
        prune_cutoff = now - 60.0
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                conn.execute(
                    "DELETE FROM seen_nonces WHERE expires_at_epoch < ?;",
                    (prune_cutoff,),
                )
                conn.execute(
                    """
                    INSERT INTO seen_nonces (
                        nonce, command_id, issued_at_epoch, expires_at_epoch, seen_at_epoch, action
                    ) VALUES (?, ?, ?, ?, ?, ?);
                    """,
                    (nonce, command_id, float(issued_at_epoch), float(expires_at_epoch), now, action),
                )
                conn.execute("COMMIT;")
                return True, "ok"
            except sqlite3.IntegrityError:
                try:
                    conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
                return False, "REPLAYED_NONCE"
            except Exception:
                try:
                    conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
                raise
            finally:
                conn.close()

    def contains(self, nonce: str) -> bool:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT 1 FROM seen_nonces WHERE nonce = ? LIMIT 1;", (nonce,)).fetchone()
                return row is not None
            finally:
                conn.close()

    def count(self) -> int:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT COUNT(*) FROM seen_nonces;").fetchone()
                return int(row[0]) if row else 0
            finally:
                conn.close()


# ---------------------------------------------------------------------------
# Workstation Fail-Closed Verifier
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class VerificationResult:
    ok: bool
    error_code: str
    reason: str
    envelope: Optional[Any] = None
    is_auth_failure: bool = False


class WorkstationC2Verifier:
    """
    Fail-closed workstation verifier for Host -> Workstation Ed25519-signed payloads.

    Verification order for `C2DirectiveEnvelope`:
      1. Body size (<= 65536 bytes) & strict Pydantic schema -> `INVALID_SCHEMA`
      2. Ed25519 signature against pinned host pubkey (no nonce insert!) -> `INVALID_SIGNATURE`
      3. Target match (`BROADCAST` or `local_node_id`) -> `TARGET_MISMATCH`
      4. Clock skew & TTL freshness -> `CLOCK_SKEW_FUTURE` / `EXPIRED_TTL`
      5. Atomic `NonceLedger` check/record -> `REPLAYED_NONCE`
    """

    def __init__(
        self,
        *,
        node_id: str,
        host_pubkey_path: Optional[str] = None,
        host_pubkey: Optional[Ed25519PublicKey] = None,
        nonce_ledger: Optional[NonceLedger] = None,
        nonce_db_path: str = DEFAULT_NONCE_DB_PATH,
        max_clock_skew_sec: float = DEFAULT_MAX_CLOCK_SKEW_SEC,
        clock_fn: Optional[Callable[[], float]] = None,
    ) -> None:
        self.node_id = _validate_node_id_str(node_id)
        self.host_pubkey_path = resolve_host_pubkey_path(host_pubkey_path)
        self._injected_pubkey = host_pubkey
        self.nonce_ledger = nonce_ledger if nonce_ledger is not None else NonceLedger(nonce_db_path)
        self.max_clock_skew_sec = float(max_clock_skew_sec)
        self._clock_fn = clock_fn if clock_fn is not None else time.time

    def _get_pinned_pubkey(self) -> Ed25519PublicKey:
        if self._injected_pubkey is not None:
            return self._injected_pubkey
        return load_pinned_host_pubkey(self.host_pubkey_path)

    def _verify_ed25519_sig(
        self,
        domain_tag: bytes,
        data: Dict[str, Any],
        signature_b64: str,
        *,
        exclude_keys: Tuple[str, ...] = ("signature",),
    ) -> Tuple[bool, str]:
        try:
            pubkey = self._get_pinned_pubkey()
            sig_bytes = base64.b64decode(signature_b64.encode("ascii"), validate=True)
            if len(sig_bytes) != 64:
                return False, "Invalid signature length"
            signing_input = build_signing_input(domain_tag, data, exclude_keys=exclude_keys)
            pubkey.verify(sig_bytes, signing_input)
            return True, "ok"
        except (InvalidSignature, ValueError, OSError, binascii.Error, UnicodeEncodeError) as exc:
            return False, f"Ed25519 signature verification failed: {exc}"

    def verify_ai_advisory_signature(
        self,
        advisory_payload: Union[bytes, str, Dict[str, Any]],
    ) -> VerificationResult:
        """Verifies `ed25519_signature` on a `host_ai_advisory` against the pinned host public key."""
        try:
            data = parse_json_payload_bounded(advisory_payload, max_bytes=MAX_C2_BODY_BYTES)
        except Exception as exc:
            return VerificationResult(
                ok=False,
                error_code="INVALID_SCHEMA",
                reason=f"AI advisory size/JSON validation failed: {exc}",
                is_auth_failure=False,
            )
        if data.get("schema_type") != "host_ai_advisory":
            return VerificationResult(
                ok=False,
                error_code="INVALID_SCHEMA",
                reason="Invalid schema_type for host_ai_advisory",
                is_auth_failure=False,
            )
        sig_b64 = data.get("ed25519_signature")
        if not isinstance(sig_b64, str) or not sig_b64:
            return VerificationResult(
                ok=False,
                error_code="INVALID_SIGNATURE",
                reason="Missing ed25519_signature on host_ai_advisory",
                is_auth_failure=True,
            )
        sig_ok, sig_reason = self._verify_ed25519_sig(
            CANONICAL_DOMAIN_AI_ADVISORY,
            data,
            sig_b64,
            exclude_keys=("signature", "ed25519_signature"),
        )
        if not sig_ok:
            return VerificationResult(
                ok=False,
                error_code="INVALID_SIGNATURE",
                reason=sig_reason,
                is_auth_failure=True,
            )
        return VerificationResult(
            ok=True,
            error_code="OK",
            reason="ok",
            envelope=data,
            is_auth_failure=False,
        )

    def verify_sniper_receipt_signature(
        self,
        receipt_payload: Union[bytes, str, Dict[str, Any]],
    ) -> VerificationResult:
        """Verifies `ed25519_signature` on a `sniper_comm_receipt` against the pinned host public key."""
        try:
            data = parse_json_payload_bounded(receipt_payload, max_bytes=MAX_C2_BODY_BYTES)
        except Exception as exc:
            return VerificationResult(
                ok=False,
                error_code="INVALID_SCHEMA",
                reason=f"Sniper receipt size/JSON validation failed: {exc}",
                is_auth_failure=False,
            )
        if data.get("schema_type") != "sniper_comm_receipt":
            return VerificationResult(
                ok=False,
                error_code="INVALID_SCHEMA",
                reason="Invalid schema_type for sniper_comm_receipt",
                is_auth_failure=False,
            )
        sig_b64 = data.get("ed25519_signature")
        if not isinstance(sig_b64, str) or not sig_b64:
            return VerificationResult(
                ok=False,
                error_code="INVALID_SIGNATURE",
                reason="Missing ed25519_signature on sniper_comm_receipt",
                is_auth_failure=True,
            )
        sig_ok, sig_reason = self._verify_ed25519_sig(
            CANONICAL_DOMAIN_SNIPER_RECEIPT,
            data,
            sig_b64,
            exclude_keys=("signature", "ed25519_signature"),
        )
        if not sig_ok:
            return VerificationResult(
                ok=False,
                error_code="INVALID_SIGNATURE",
                reason=sig_reason,
                is_auth_failure=True,
            )
        return VerificationResult(
            ok=True,
            error_code="OK",
            reason="ok",
            envelope=data,
            is_auth_failure=False,
        )

    def verify_directive(
        self,
        raw_payload: Union[bytes, str, Dict[str, Any]],
        *,
        now_epoch: Optional[float] = None,
    ) -> VerificationResult:
        # 1. Size & strict schema validation
        try:
            data = parse_json_payload_bounded(raw_payload, max_bytes=MAX_C2_BODY_BYTES)
            envelope = C2DirectiveEnvelope.model_validate(data)
        except Exception as exc:
            return VerificationResult(
                ok=False,
                error_code="INVALID_SCHEMA",
                reason=f"Schema/size validation failed: {exc}",
                is_auth_failure=False,
            )

        # 2. Ed25519 signature verification (MUST NOT insert nonce on failure)
        sig_ok, sig_reason = self._verify_ed25519_sig(CANONICAL_DOMAIN_C2, data, envelope.signature)
        if not sig_ok:
            return VerificationResult(
                ok=False,
                error_code="INVALID_SIGNATURE",
                reason=sig_reason,
                is_auth_failure=True,
            )

        # 3. Target check
        if envelope.target_node_id not in ("BROADCAST", self.node_id):
            return VerificationResult(
                ok=False,
                error_code="TARGET_MISMATCH",
                reason=f"Directive target {envelope.target_node_id!r} does not match node {self.node_id!r}",
                is_auth_failure=False,
            )

        # 4. Freshness & TTL check
        now = float(now_epoch) if now_epoch is not None else float(self._clock_fn())
        issued_epoch = parse_utc_timestamp(envelope.issued_at_utc).timestamp()
        if issued_epoch > now + self.max_clock_skew_sec:
            return VerificationResult(
                ok=False,
                error_code="CLOCK_SKEW_FUTURE",
                reason=f"Directive issued_at_utc {envelope.issued_at_utc} exceeds clock skew tolerance",
                is_auth_failure=False,
            )
        expires_epoch = issued_epoch + float(envelope.ttl_seconds)
        if now > expires_epoch:
            return VerificationResult(
                ok=False,
                error_code="EXPIRED_TTL",
                reason=f"Directive expired at {expires_epoch:.3f} (now={now:.3f})",
                is_auth_failure=False,
            )

        # 5. Atomic NonceLedger replay check
        nonce_ok, nonce_err = self.nonce_ledger.check_and_record(
            nonce=envelope.nonce,
            command_id=envelope.command_id,
            issued_at_epoch=issued_epoch,
            expires_at_epoch=expires_epoch,
            action=envelope.action,
            now_epoch=now,
        )
        if not nonce_ok:
            return VerificationResult(
                ok=False,
                error_code=nonce_err,
                reason=f"Directive nonce rejected ({nonce_err})",
                is_auth_failure=False,
            )

        return VerificationResult(
            ok=True,
            error_code="OK",
            reason="ok",
            envelope=envelope,
            is_auth_failure=False,
        )

    def verify_heartbeat_ack(
        self,
        raw_payload: Union[bytes, str, Dict[str, Any]],
        *,
        expected_nonce: Optional[str] = None,
        now_epoch: Optional[float] = None,
    ) -> VerificationResult:
        """Verifies a Host -> Workstation `C2HeartbeatAck` envelope."""
        try:
            data = parse_json_payload_bounded(raw_payload, max_bytes=MAX_C2_BODY_BYTES)
            ack = C2HeartbeatAck.model_validate(data)
        except Exception as exc:
            return VerificationResult(
                ok=False,
                error_code="INVALID_SCHEMA",
                reason=f"Heartbeat ack schema/size validation failed: {exc}",
                is_auth_failure=False,
            )

        sig_ok, sig_reason = self._verify_ed25519_sig(CANONICAL_DOMAIN_HEARTBEAT, data, ack.signature)
        if not sig_ok:
            return VerificationResult(
                ok=False,
                error_code="INVALID_SIGNATURE",
                reason=sig_reason,
                is_auth_failure=True,
            )

        if ack.node_id != self.node_id:
            return VerificationResult(
                ok=False,
                error_code="TARGET_MISMATCH",
                reason=f"Heartbeat ack node_id {ack.node_id!r} != {self.node_id!r}",
                is_auth_failure=False,
            )

        if expected_nonce is not None and ack.nonce != expected_nonce:
            return VerificationResult(
                ok=False,
                error_code="NONCE_MISMATCH",
                reason="Heartbeat ack nonce does not match poll nonce",
                is_auth_failure=False,
            )

        now = float(now_epoch) if now_epoch is not None else float(self._clock_fn())
        issued_epoch = parse_utc_timestamp(ack.issued_at_utc).timestamp()
        if issued_epoch > now + self.max_clock_skew_sec:
            return VerificationResult(
                ok=False,
                error_code="CLOCK_SKEW_FUTURE",
                reason=f"Heartbeat ack issued_at_utc {ack.issued_at_utc} exceeds clock skew tolerance",
                is_auth_failure=False,
            )
        if now > issued_epoch + float(ack.ttl_seconds):
            return VerificationResult(
                ok=False,
                error_code="EXPIRED_TTL",
                reason="Heartbeat ack TTL expired",
                is_auth_failure=False,
            )

        return VerificationResult(ok=True, error_code="OK", reason="ok", envelope=ack, is_auth_failure=False)

    def verify_quorum_response(
        self,
        raw_payload: Union[bytes, str, Dict[str, Any]],
        *,
        expected_request_id: str,
        expected_challenge_nonce: str,
        now_epoch: Optional[float] = None,
    ) -> VerificationResult:
        """Verifies a Host -> Workstation `QuorumCheckResponse` envelope."""
        try:
            data = parse_json_payload_bounded(raw_payload, max_bytes=MAX_C2_BODY_BYTES)
            resp = QuorumCheckResponse.model_validate(data)
        except Exception as exc:
            return VerificationResult(
                ok=False,
                error_code="INVALID_SCHEMA",
                reason=f"Quorum response schema/size validation failed: {exc}",
                is_auth_failure=False,
            )

        sig_ok, sig_reason = self._verify_ed25519_sig(CANONICAL_DOMAIN_QUORUM_RESP, data, resp.signature)
        if not sig_ok:
            return VerificationResult(
                ok=False,
                error_code="INVALID_SIGNATURE",
                reason=sig_reason,
                is_auth_failure=True,
            )

        if resp.node_id != self.node_id:
            return VerificationResult(
                ok=False,
                error_code="TARGET_MISMATCH",
                reason=f"Quorum response node_id {resp.node_id!r} != {self.node_id!r}",
                is_auth_failure=False,
            )

        if resp.request_id != expected_request_id:
            return VerificationResult(
                ok=False,
                error_code="TARGET_MISMATCH",
                reason="Quorum response request_id mismatch",
                is_auth_failure=False,
            )

        if resp.challenge_nonce != expected_challenge_nonce:
            return VerificationResult(
                ok=False,
                error_code="NONCE_MISMATCH",
                reason="Quorum response challenge_nonce mismatch",
                is_auth_failure=False,
            )

        now = float(now_epoch) if now_epoch is not None else float(self._clock_fn())
        issued_epoch = parse_utc_timestamp(resp.issued_at_utc).timestamp()
        if issued_epoch > now + self.max_clock_skew_sec:
            return VerificationResult(
                ok=False,
                error_code="CLOCK_SKEW_FUTURE",
                reason=f"Quorum response issued_at_utc {resp.issued_at_utc} exceeds clock skew tolerance",
                is_auth_failure=False,
            )
        if now > issued_epoch + float(resp.ttl_seconds):
            return VerificationResult(
                ok=False,
                error_code="EXPIRED_TTL",
                reason="Quorum response TTL expired",
                is_auth_failure=False,
            )

        return VerificationResult(ok=True, error_code="OK", reason="ok", envelope=resp, is_auth_failure=False)


__all__ = [
    "ACTION_PARAM_MODELS",
    "ALLOWED_C2_ACTIONS",
    "ATTEST_ALLOWED_PREFIXES",
    "AttestIntegrityParams",
    "C2AckEnvelope",
    "C2DirectiveEnvelope",
    "C2HeartbeatAck",
    "C2PollRequest",
    "C2PollResponse",
    "C2_SCHEMA_VERSION",
    "CANONICAL_DOMAIN_AI_ADVISORY",
    "CANONICAL_DOMAIN_C2",
    "CANONICAL_DOMAIN_C2_ACK",
    "CANONICAL_DOMAIN_C2_POLL",
    "CANONICAL_DOMAIN_HEARTBEAT",
    "CANONICAL_DOMAIN_QUORUM_REQ",
    "CANONICAL_DOMAIN_QUORUM_RESP",
    "CANONICAL_DOMAIN_ROTATE_POP",
    "DEFAULT_HOST_PRIVKEY_PATH",
    "DEFAULT_HOST_PUBKEY_PATH",
    "DEFAULT_MAX_CLOCK_SKEW_SEC",
    "DEFAULT_NONCE_DB_PATH",
    "EnforcePostureParams",
    "HKDF_NODE_HMAC_INFO",
    "HostC2Signer",
    "MAX_C2_BODY_BYTES",
    "NonceLedger",
    "PurgeLocalContextParams",
    "QuarantineNodeParams",
    "QuorumCheckRequest",
    "QuorumCheckResponse",
    "RotateNodeKeysParams",
    "VerificationResult",
    "WorkstationC2Verifier",
    "build_c2_ack_envelope",
    "build_c2_poll_request",
    "build_key_rotation_pop_payload",
    "build_quorum_check_request",
    "build_signing_input",
    "canonical_json_bytes",
    "export_ed25519_privkey_pem",
    "export_ed25519_pubkey_pem",
    "export_ed25519_pubkey_raw_b64",
    "export_x25519_pubkey_b64",
    "generate_ed25519_keypair",
    "generate_x25519_keypair",
    "load_host_privkey",
    "load_pinned_host_pubkey",
    "load_x25519_public_key_b64",
    "parse_ed25519_private_key",
    "parse_ed25519_public_key",
    "parse_json_payload_bounded",
    "parse_utc_timestamp",
    "resolve_host_pubkey_path",
    "save_ed25519_keypair",
    "seal_node_hmac_token",
    "sign_c2_hmac_payload",
    "sign_key_rotation_pop",
    "unseal_node_hmac_token",
    "utc_iso_now",
    "verify_c2_ack_envelope",
    "verify_c2_hmac_payload",
    "verify_c2_poll_request",
    "verify_key_rotation_pop",
    "verify_quorum_check_request",
]
