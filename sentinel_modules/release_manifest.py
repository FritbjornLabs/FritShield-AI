"""
FritShield Signed Release Artifact & Model Manifest Verification (P0-4).

Provides Ed25519-signed release manifests covering both:
1. Release artifacts (packages, installers, Modelfiles, manifests) verified by
   SHA-256 with symlink rejection (`O_NOFOLLOW`) before root execution/install.
2. Pinned Ollama model digests verified fail-closed via `verify_ollama_model_digest()`.

Domain tag: `FRITSHIELD_RELEASE_MANIFEST_V1\x00`
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from sentinel_modules.ollama_verify import verify_ollama_model_digest

RELEASE_MANIFEST_DOMAIN = b"FRITSHIELD_RELEASE_MANIFEST_V1\x00"
RELEASE_MANIFEST_SCHEMA_VERSION = "1.0"


def _canonical_manifest_bytes(manifest_body: Dict[str, Any]) -> bytes:
    cleaned = {k: v for k, v in manifest_body.items() if k != "signature_b64"}
    return RELEASE_MANIFEST_DOMAIN + json.dumps(
        cleaned, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")


def sha256_file_nofollow(path: Path) -> str:
    """Computes SHA-256 of a regular file without following symlinks."""
    if path.is_symlink():
        raise ValueError(f"Refusing symlink artifact: {path}")
    fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW)
    h = hashlib.sha256()
    try:
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            h.update(chunk)
    finally:
        os.close(fd)
    return h.hexdigest()


def build_and_sign_release_manifest(
    *,
    release_version: str,
    git_commit: str,
    artifact_root: Path,
    artifact_relpaths: List[str],
    privkey: Ed25519PrivateKey,
    pinned_models: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """
    Hashes every file in `artifact_relpaths` (relative to `artifact_root`,
    rejecting path traversal and symlinks), attaches optional pinned Ollama
    model digests, and signs the manifest with `privkey`.
    """
    root_real = artifact_root.resolve()
    artifacts: Dict[str, Dict[str, Any]] = {}
    for rel in sorted(set(artifact_relpaths)):
        norm_rel = rel.strip().lstrip("/")
        if not norm_rel or ".." in Path(norm_rel).parts:
            raise ValueError(f"Invalid artifact relative path: {rel!r}")
        full = artifact_root / norm_rel
        if full.is_symlink():
            raise ValueError(f"Refusing symlink artifact: {full}")
        full_real = full.resolve()
        if not str(full_real).startswith(str(root_real) + os.sep):
            raise ValueError(f"Artifact escapes root: {rel!r}")
        digest = sha256_file_nofollow(full)
        artifacts[norm_rel] = {
            "sha256": digest,
            "size_bytes": full.stat().st_size,
        }

    manifest: Dict[str, Any] = {
        "schema_version": RELEASE_MANIFEST_SCHEMA_VERSION,
        "release_version": str(release_version).strip(),
        "git_commit": str(git_commit).strip().lower(),
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "artifacts": artifacts,
        "pinned_models": dict(pinned_models or {}),
    }
    sig = privkey.sign(_canonical_manifest_bytes(manifest))
    manifest["signature_b64"] = base64.b64encode(sig).decode("ascii")
    return manifest


def verify_release_manifest(
    manifest: Dict[str, Any],
    *,
    pubkey: Ed25519PublicKey,
    artifact_root: Path,
    verify_models: bool = False,
    tags_map: Optional[Dict[str, str]] = None,
) -> Tuple[bool, str]:
    """
    Fail-closed verification of a signed release manifest:
    1. Verifies Ed25519 signature over canonical manifest body.
    2. Verifies every listed artifact exists, is not a symlink, stays within
       `artifact_root`, and matches its signed SHA-256 digest.
    3. Optionally verifies every pinned Ollama model digest against `/api/tags`.
    """
    if not isinstance(manifest, dict):
        return False, "manifest_not_dict"
    if manifest.get("schema_version") != RELEASE_MANIFEST_SCHEMA_VERSION:
        return False, f"unsupported_schema_version:{manifest.get('schema_version')}"

    sig_b64 = str(manifest.get("signature_b64") or "").strip()
    if not sig_b64:
        return False, "missing_signature"
    try:
        sig_raw = base64.b64decode(sig_b64, validate=True)
        pubkey.verify(sig_raw, _canonical_manifest_bytes(manifest))
    except (ValueError, InvalidSignature):
        return False, "invalid_ed25519_signature"

    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, dict) or not artifacts:
        return False, "manifest_missing_artifacts"

    root_real = artifact_root.resolve()
    for rel, meta in artifacts.items():
        if not isinstance(rel, str) or not rel or ".." in Path(rel).parts or rel.startswith("/"):
            return False, f"invalid_artifact_path:{rel}"
        if not isinstance(meta, dict):
            return False, f"invalid_artifact_meta:{rel}"
        expected_sha = str(meta.get("sha256") or "").strip().lower()
        if len(expected_sha) != 64:
            return False, f"invalid_expected_sha256:{rel}"
        full = artifact_root / rel
        if full.is_symlink():
            return False, f"symlink_artifact_rejected:{rel}"
        if not full.is_file():
            return False, f"missing_artifact:{rel}"
        full_real = full.resolve()
        if not str(full_real).startswith(str(root_real) + os.sep):
            return False, f"artifact_escapes_root:{rel}"
        try:
            actual_sha = sha256_file_nofollow(full).lower()
        except Exception as exc:
            return False, f"artifact_read_error:{rel}:{exc}"
        if actual_sha != expected_sha:
            return False, f"artifact_sha256_mismatch:{rel}"

    if verify_models:
        pinned = manifest.get("pinned_models")
        if isinstance(pinned, dict) and pinned:
            import tempfile

            with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
                tmp_manifest_path = Path(tf.name)
                json.dump(
                    {
                        "require_pin_for_all_models": True,
                        "models": {k: {"digest": v} for k, v in pinned.items()},
                    },
                    tf,
                )
            try:
                for model_name in pinned:
                    ok_m, reason_m = verify_ollama_model_digest(
                        model_name,
                        manifest_path=tmp_manifest_path,
                        tags_map=tags_map,
                        strict_require_pin=True,
                    )
                    if not ok_m:
                        return False, f"model_verification_failed:{reason_m}"
            finally:
                tmp_manifest_path.unlink(missing_ok=True)

    return True, "release_manifest_verified"
