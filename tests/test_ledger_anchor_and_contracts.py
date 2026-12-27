"""
Unit & failure-injection tests for P1-2: Signed Forensic Ledger Checkpoint Anchoring
and Typed Evidence -> Finding Contracts.
"""
from __future__ import annotations

import hashlib
import json
import tempfile
import time
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sentinel_modules.ledger_anchor import (
    EvidenceEvent,
    SecurityFinding,
    create_ledger_checkpoint,
    verify_ledger_against_anchor,
)


def _append_ledger_entry(path: Path, event_type: str, prev_hash: str) -> str:
    body = {"event_type": event_type, "prev_hash": prev_hash, "ts": time.time()}
    entry_hash = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    body["entry_hash"] = entry_hash
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(body) + "\n")
    return entry_hash


class TestLedgerAnchorAndContracts(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.root = Path(self._td.name)
        self.ledger = self.root / "forensic_ledger.jsonl"
        self.priv = Ed25519PrivateKey.generate()
        self.pub = self.priv.public_key()

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_anchor_verification_continuation_and_root_rewrite_detection(self) -> None:
        h1 = _append_ledger_entry(self.ledger, "boot", "0" * 64)
        h2 = _append_ledger_entry(self.ledger, "handshake", h1)

        anchor = create_ledger_checkpoint(self.ledger, host_id="host-01", privkey=self.priv)
        ok1, msg1 = verify_ledger_against_anchor(self.ledger, anchor, pubkey=self.pub)
        self.assertTrue(ok1, msg1)

        # Appending new legitimate entries preserves anchor validity
        _append_ledger_entry(self.ledger, "policy_approved", h2)
        ok2, msg2 = verify_ledger_against_anchor(self.ledger, anchor, pubkey=self.pub)
        self.assertTrue(ok2, msg2)

        # Wrong public key fails closed
        wrong_pub = Ed25519PrivateKey.generate().public_key()
        ok_wk, msg_wk = verify_ledger_against_anchor(self.ledger, anchor, pubkey=wrong_pub)
        self.assertFalse(ok_wk)
        self.assertEqual(msg_wk, "invalid_anchor_signature")  # gitleaks:allow

        # Simulated root attacker rewrites entire ledger with a freshly chained fake history
        self.ledger.unlink()
        fh1 = _append_ledger_entry(self.ledger, "boot", "0" * 64)
        fh2 = _append_ledger_entry(self.ledger, "benign_fake", fh1)
        _append_ledger_entry(self.ledger, "benign_fake_2", fh2)
        ok_rw, msg_rw = verify_ledger_against_anchor(self.ledger, anchor, pubkey=self.pub)
        self.assertFalse(ok_rw)
        self.assertIn("mismatch", msg_rw)

    def test_typed_evidence_and_finding_contracts(self) -> None:
        ev = EvidenceEvent(
            event_id="ev-001",
            correlation_id="corr-001",
            source_node="workstation-01",
            provenance="untrusted_node_telemetry",
            category="process",
            severity="high",
            summary="Suspicious process observed",
            observed_at=time.time(),
        )
        self.assertTrue(ev.validate()[0])

        bad_ev = EvidenceEvent(
            event_id="ev-002",
            correlation_id="corr-001",
            source_node="workstation-01",
            provenance="unknown_source",
            category="process",
            severity="high",
            summary="Bad provenance",
            observed_at=time.time(),
        )
        self.assertFalse(bad_ev.validate()[0])

        finding = SecurityFinding(
            finding_id="fnd-001",
            correlation_id="corr-001",
            evidence_ids=("ev-001",),
            severity="high",
            confidence=0.9,
            title="Corroborated suspicious process",
            recommended_action="clam_scan",
        )
        self.assertTrue(finding.validate()[0])

        bad_finding = SecurityFinding(
            finding_id="fnd-002",
            correlation_id="corr-001",
            evidence_ids=("ev-001",),
            severity="high",
            confidence=float("nan"),
            title="Non-finite confidence",
        )
        self.assertFalse(bad_finding.validate()[0])


if __name__ == "__main__":
    unittest.main()
