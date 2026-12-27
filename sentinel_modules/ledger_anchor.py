"""
FritShield Signed Forensic Ledger Checkpoint Anchoring & Typed Evidence Contracts (P1-2).

1. Off-box Ledger Anchoring:
   Periodically signs a domain-separated Ed25519 checkpoint (`FRITSHIELD_LEDGER_ANCHOR_V1`)
   over `(entry_count, first_hash, tip_hash)` of a hash-chained JSONL forensic ledger.
   When verified against an off-box copy of the anchor, even root-level rewriting or
   truncation of the local ledger is detected fail-closed.

2. Typed Trust-Zone Contracts:
   Separates untrusted `EvidenceEvent` from Host-derived `SecurityFinding`, carrying
   `schema_version`, `correlation_id`, and `provenance` across Host -> Node -> HUD.
"""
from __future__ import annotations

import base64
import hashlib
import json
import math
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from sentinel_modules.security_utils import redact_secrets, redact_secrets_in_obj

LEDGER_ANCHOR_DOMAIN = b"FRITSHIELD_LEDGER_ANCHOR_V1\x00"
CONTRACT_SCHEMA_VERSION = "1.0"
VALID_SEVERITIES = frozenset({"info", "low", "medium", "high", "critical"})
VALID_PROVENANCE = frozenset({
    "host_observed",
    "corroborated_multi_node",
    "untrusted_node_telemetry",
    "llm_proposal",
    "operator_direct",
})


def _canonical_anchor_bytes(anchor: Dict[str, Any]) -> bytes:
    body = {k: v for k, v in anchor.items() if k != "signature_b64"}
    return LEDGER_ANCHOR_DOMAIN + json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _compute_entry_hash(entry: Dict[str, Any]) -> str:
    """Computes deterministic SHA-256 over a ledger entry (excluding `entry_hash` / `hash`)."""
    cleaned = {k: v for k, v in entry.items() if k not in ("entry_hash", "hash")}
    raw = json.dumps(cleaned, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def load_and_verify_ledger_chain(ledger_path: Path) -> Tuple[bool, str, List[Dict[str, Any]]]:
    """
    Loads a JSONL hash-chained ledger without following symlinks and verifies
    `prev_hash` linkage across all entries.
    """
    if ledger_path.is_symlink():
        return False, "symlink_ledger_rejected", []
    if not ledger_path.is_file():
        return False, "ledger_missing", []
    entries: List[Dict[str, Any]] = []
    prev_expected: Optional[str] = None
    for idx, raw_line in enumerate(ledger_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except Exception:
            return False, f"corrupt_json_line:{idx}", []
        if not isinstance(obj, dict):
            return False, f"non_object_line:{idx}", []
        stored_hash = str(obj.get("entry_hash") or obj.get("hash") or "").strip().lower()
        if not stored_hash:
            stored_hash = _compute_entry_hash(obj)
        stored_prev = obj.get("prev_hash")
        if prev_expected is not None and stored_prev is not None and str(stored_prev).lower() != prev_expected:
            return False, f"broken_hash_chain_at_line:{idx}", []
        entries.append({"index": idx, "hash": stored_hash, "prev_hash": stored_prev, "entry": obj})
        prev_expected = stored_hash
    if not entries:
        return False, "ledger_empty", []
    return True, "ok", entries


def create_ledger_checkpoint(
    ledger_path: Path,
    *,
    host_id: str,
    privkey: Ed25519PrivateKey,
) -> Dict[str, Any]:
    """Creates an Ed25519-signed checkpoint anchor over the current forensic ledger tip."""
    ok, err, entries = load_and_verify_ledger_chain(ledger_path)
    if not ok:
        raise ValueError(f"Cannot anchor invalid ledger: {err}")
    anchor: Dict[str, Any] = {
        "schema_version": CONTRACT_SCHEMA_VERSION,
        "checkpoint_id": f"chk-{uuid.uuid4()}",
        "host_id": str(host_id).strip()[:64],
        "entry_count": len(entries),
        "first_hash": entries[0]["hash"],
        "tip_hash": entries[-1]["hash"],
        "anchored_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    sig = privkey.sign(_canonical_anchor_bytes(anchor))
    anchor["signature_b64"] = base64.b64encode(sig).decode("ascii")
    return anchor


def verify_ledger_against_anchor(
    ledger_path: Path,
    anchor: Dict[str, Any],
    *,
    pubkey: Ed25519PublicKey,
) -> Tuple[bool, str]:
    """
    Verifies an off-box signed checkpoint against the live ledger:
    1. Verifies Ed25519 signature of `anchor`.
    2. Verifies the live ledger chain is intact.
    3. Proves the live ledger has `>= anchor['entry_count']` entries and that
       entry `#1` matches `first_hash` and entry `#entry_count` matches `tip_hash`
       (catching root-level history rewrites or truncation).
    """
    if not isinstance(anchor, dict):
        return False, "anchor_not_dict"
    sig_b64 = str(anchor.get("signature_b64") or "").strip()
    if not sig_b64:
        return False, "missing_anchor_signature"
    try:
        pubkey.verify(base64.b64decode(sig_b64, validate=True), _canonical_anchor_bytes(anchor))
    except (ValueError, InvalidSignature):
        return False, "invalid_anchor_signature"

    ok, err, entries = load_and_verify_ledger_chain(ledger_path)
    if not ok:
        return False, f"ledger_chain_invalid:{err}"

    expected_count = int(anchor.get("entry_count") or 0)
    if expected_count <= 0 or len(entries) < expected_count:
        return False, f"ledger_truncated:expected_at_least_{expected_count}_got_{len(entries)}"
    if entries[0]["hash"] != str(anchor.get("first_hash") or "").lower():
        return False, "ledger_first_hash_mismatch"
    if entries[expected_count - 1]["hash"] != str(anchor.get("tip_hash") or "").lower():
        return False, "ledger_anchor_tip_mismatch"
    return True, "anchor_verified"


@dataclass(frozen=True)
class EvidenceEvent:
    """Typed, versioned evidence contract emitted by unprivileged collectors."""
    event_id: str
    correlation_id: str
    source_node: str
    provenance: str
    category: str
    severity: str
    summary: str
    observed_at: float
    attributes: Dict[str, Any] = field(default_factory=dict)
    schema_version: str = CONTRACT_SCHEMA_VERSION

    def validate(self) -> Tuple[bool, str]:
        if not self.event_id or not self.correlation_id:
            return False, "missing_ids"
        if not self.source_node or len(self.source_node) > 128:
            return False, "invalid_source_node"
        if self.provenance not in VALID_PROVENANCE:
            return False, f"invalid_provenance:{self.provenance}"
        if self.severity not in VALID_SEVERITIES:
            return False, f"invalid_severity:{self.severity}"
        if not self.summary or len(self.summary) > 512:
            return False, "invalid_summary"
        if not math.isfinite(float(self.observed_at)):
            return False, "non_finite_timestamp"
        return True, "ok"

    def to_redacted_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["summary"] = redact_secrets(d["summary"])
        d["attributes"] = redact_secrets_in_obj(d["attributes"])
        return d


@dataclass(frozen=True)
class SecurityFinding:
    """Host-derived finding referencing one or more `EvidenceEvent` IDs."""
    finding_id: str
    correlation_id: str
    evidence_ids: Tuple[str, ...]
    severity: str
    confidence: float
    title: str
    recommended_action: Optional[str] = None
    schema_version: str = CONTRACT_SCHEMA_VERSION

    def validate(self) -> Tuple[bool, str]:
        if not self.finding_id or not self.correlation_id or not self.evidence_ids:
            return False, "missing_finding_or_evidence_ids"
        if self.severity not in VALID_SEVERITIES:
            return False, f"invalid_severity:{self.severity}"
        if isinstance(self.confidence, bool) or not math.isfinite(float(self.confidence)) or not (0.0 <= float(self.confidence) <= 1.0):
            return False, "invalid_confidence"
        if not self.title or len(self.title) > 256:
            return False, "invalid_title"
        return True, "ok"
