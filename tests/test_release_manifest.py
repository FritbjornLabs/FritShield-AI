"""
Unit tests for P0-4: Signed Release Artifact & Pinned Model Manifest Verification.
"""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sentinel_modules.release_manifest import (
    build_and_sign_release_manifest,
    verify_release_manifest,
)


class TestSignedReleaseManifest(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.root = Path(self._td.name)
        (self.root / "pkg").mkdir()
        self.deb = self.root / "pkg" / "fritshield-node.deb"
        self.deb.write_bytes(b"fake-deb-binary-payload-v1")
        self.modelfile = self.root / "Modelfile.fast"
        self.modelfile.write_text("FROM gemma4:e2b\nSYSTEM strict\n", encoding="utf-8")
        self.priv = Ed25519PrivateKey.generate()
        self.pub = self.priv.public_key()

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_valid_signed_manifest_and_model_digests_pass(self) -> None:
        manifest = build_and_sign_release_manifest(
            release_version="0.4.5",
            git_commit="a" * 40,
            artifact_root=self.root,
            artifact_relpaths=["pkg/fritshield-node.deb", "Modelfile.fast"],
            privkey=self.priv,
            pinned_models={"gemma4-fast": "sha256:11112222"},
        )
        ok, reason = verify_release_manifest(
            manifest,
            pubkey=self.pub,
            artifact_root=self.root,
            verify_models=True,
            tags_map={"gemma4-fast": "sha256:11112222"},
        )
        self.assertTrue(ok, reason)

    def test_tampered_artifact_wrong_key_symlink_and_model_mismatch_fail_closed(self) -> None:
        manifest = build_and_sign_release_manifest(
            release_version="0.4.5",
            git_commit="b" * 40,
            artifact_root=self.root,
            artifact_relpaths=["pkg/fritshield-node.deb"],
            privkey=self.priv,
            pinned_models={"gemma4-fast": "sha256:aaaa1111"},
        )

        # Wrong public key -> fails
        wrong_pub = Ed25519PrivateKey.generate().public_key()
        ok_key, reason_key = verify_release_manifest(manifest, pubkey=wrong_pub, artifact_root=self.root)
        self.assertFalse(ok_key)
        self.assertEqual(reason_key, "invalid_ed25519_signature")  # gitleaks:allow

        # Model digest mismatch -> fails
        ok_mod, reason_mod = verify_release_manifest(
            manifest,
            pubkey=self.pub,
            artifact_root=self.root,
            verify_models=True,
            tags_map={"gemma4-fast": "sha256:deadbeef"},
        )
        self.assertFalse(ok_mod)
        self.assertIn("model_digest_mismatch", reason_mod)

        # Tampered artifact bytes -> fails
        self.deb.write_bytes(b"TAMPERED-PAYLOAD")
        ok_tamper, reason_tamper = verify_release_manifest(manifest, pubkey=self.pub, artifact_root=self.root)
        self.assertFalse(ok_tamper)
        self.assertIn("artifact_sha256_mismatch", reason_tamper)

        # Symlink artifact -> fails
        other = self.root / "other.bin"
        other.write_bytes(b"fake-deb-binary-payload-v1")
        self.deb.unlink()
        os.symlink(str(other), str(self.deb))
        ok_sym, reason_sym = verify_release_manifest(manifest, pubkey=self.pub, artifact_root=self.root)
        self.assertFalse(ok_sym)
        self.assertIn("symlink_artifact_rejected", reason_sym)


if __name__ == "__main__":
    unittest.main()
