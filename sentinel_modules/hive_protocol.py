"""
FritShield / Fritnet Two-Tier Native AI Hive Protocol & Versioned Schemas.

Defines versioned JSON schemas and HMAC-SHA256 per-node authentication (`0600` token model)
for all client-host exchanges:
- `client_telemetry_digest`: Compact, signed workstation posture & anomaly digest
- `host_rule_broadcast`: Signed detection rule & indicator broadcast from Host Hive
- `hive_task_delegation`: Bidirectional non-sensitive analysis task delegation envelope
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import re
import secrets
import stat
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

from .c2_protocol import ALLOWED_C2_ACTIONS
from .security_utils import (
    FORBIDDEN_SHELL_TOKENS,
    redact_secrets,
    redact_secrets_in_obj,
    scan_and_sanitize_prompt_injection,
)
from .triage_skill import WORKSTATION_SKILL_IDS

HIVE_SCHEMA_VERSION = "1.0"
DEFAULT_NODE_TOKEN_DIR = "/etc/sentinel-healer/hive_tokens"
MAX_DIGEST_EVENTS = 200
MAX_AI_FINDINGS = 20
MAX_PEER_QUESTIONS = 8
MAX_SKILL_REFS = 32
MAX_GAP_REPORT_ITEMS = 8
MAX_HOST_SKILL_DELTAS = 32
ALLOWED_INFERENCE_MODES = frozenset({"ollama", "deterministic_fallback", "deterministic_only"})
ALLOWED_RISK_LEVELS = frozenset({"low", "medium", "high", "critical"})
ALLOWED_ADVISORY_VERDICTS = frozenset({"benign", "monitor", "suspicious", "malicious", "action_recommended"})
ALLOWED_POSTURE_RECOMMENDATIONS = frozenset({"NORMAL", "ELEVATED", "CONTAINMENT"})
ALLOWED_TASK_TYPES = frozenset(
    {
        "hash_lookup",
        "endpoint_check",
        "log_chunk_summary",
        "clam_scan",
        "suite_update",
        "suite_rollback",
        "reapply_tier",
        "sniper_probe",
        "bashcraft_tool",
    }
)
ALLOWED_TASK_STATUSES = frozenset({"queued", "dispatched", "completed", "failed", "rejected"})
ALLOWED_GAP_TYPES = frozenset(
    {
        "unclassified_unit",
        "unclassified_audit_event",
        "low_confidence_ollama",
        "model_contradiction",
        "slightly_raised_anomaly",
        "network_neighborhood_drift",
    }
)
ALLOWED_GAP_SUGGESTED_CLASSIFICATIONS = frozenset({"benign_noise", "monitor", "suspicious"})
ALLOWED_SKILL_DELTA_CLASSIFICATIONS = frozenset({"benign_noise", "monitor", "suspicious"})
ALLOWED_SNIPER_COMM_INTENTS = frozenset(
    {
        "escalate_observation",
        "report_knowledge_gap",
        "request_help",
        "request_permission",
        "execution_report",
    }
)
ALLOWED_SNIPER_SEVERITY_BANDS = frozenset({"benign", "slightly_raised", "medium", "high", "critical"})
ALLOWED_SNIPER_RECEIPT_STATUSES = frozenset(
    {
        "acknowledged",
        "ignored_benign",
        "gap_recorded",
        "ai_escalated",
        "auto_approved",
        "operator_queued",
        "denied",
    }
)

_DELTA_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
_UNTRUSTED_FENCE_RE = re.compile(r"</?\s*UNTRUSTED_", re.IGNORECASE)


def _utc_iso(epoch: Optional[float] = None) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch if epoch is not None else time.time()))


def _has_non_finite_float(obj: Any) -> bool:
    """Recursively detects NaN/Infinity float values inside a JSON-like structure."""
    if isinstance(obj, float):
        return not math.isfinite(obj)
    if isinstance(obj, dict):
        return any(_has_non_finite_float(k) or _has_non_finite_float(v) for k, v in obj.items())
    if isinstance(obj, (list, tuple)):
        return any(_has_non_finite_float(item) for item in obj)
    return False


def _canonical_json(payload: Dict[str, Any]) -> bytes:
    """Deterministic canonical JSON serialization for HMAC signing/verification."""
    if _has_non_finite_float(payload):
        raise ValueError("Non-finite float (NaN/Infinity) not allowed in canonical Hive payload")
    if payload.get("schema_type") in ("host_ai_advisory", "sniper_comm_receipt"):
        unsigned = {k: v for k, v in payload.items() if k not in ("signature", "ed25519_signature")}
        return json.dumps(
            unsigned,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    unsigned = {k: v for k, v in payload.items() if k != "signature"}
    return json.dumps(
        unsigned,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
        default=str,
    ).encode("utf-8")


def sanitize_node_id(node_id: str) -> str:
    """Restricts node_id to safe filename characters."""
    cleaned = "".join(ch for ch in str(node_id or "").strip() if ch.isalnum() or ch in ("-", "_", "."))
    cleaned = cleaned.strip(".")
    if not cleaned:
        raise ValueError("node_id must contain at least one alphanumeric character")
    return cleaned[:64]


def ensure_node_token(token_path: str) -> str:
    """
    Loads a per-node hex token from `token_path` (`0600`, non-symlink) or creates one atomically.
    """
    if os.path.islink(token_path):
        raise ValueError(f"Refusing symlink node token path: {token_path}")
    if os.path.exists(token_path):
        return load_node_token(token_path)

    parent = os.path.dirname(os.path.abspath(token_path))
    if parent:
        os.makedirs(parent, mode=0o700, exist_ok=True)
    token = secrets.token_hex(32)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(token_path, flags, 0o600)
    except FileExistsError:
        return load_node_token(token_path)
    try:
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(token + "\n")
            f.flush()
            try:
                os.fsync(f.fileno())
            except OSError:
                pass
    except Exception:
        try:
            os.unlink(token_path)
        except OSError:
            pass
        raise
    return token


def load_node_token(token_path: str) -> str:
    """Loads a per-node token from a regular `0600` file, rejecting symlinks and group/world access."""
    if os.path.islink(token_path):
        raise ValueError(f"Refusing symlink node token path: {token_path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(token_path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Node token path is not a regular file: {token_path}")
        if st.st_mode & 0o077:
            raise ValueError(f"Node token permissions too permissive (expected 0600): {oct(stat.S_IMODE(st.st_mode))}")
        with os.fdopen(fd, "r", encoding="utf-8") as f:
            token = f.read(4096).strip()
    except Exception:
        raise
    if len(token) < 32:
        raise ValueError("Node token is missing or shorter than 32 characters")
    return token


def sign_hive_payload(payload: Dict[str, Any], token: str) -> Dict[str, Any]:
    """Returns a copy of `payload` signed with HMAC-SHA256 using `token`.

    Automatically injects a cryptographic `nonce` and `signed_at` timestamp (if not
    already present) before computing the HMAC so every signed message supports
    server-side timestamp-skew and replay-nonce verification.
    """
    if not token or len(token) < 16:
        raise ValueError("Signing token must be at least 16 characters")
    redacted = redact_secrets_in_obj(payload)
    if not isinstance(redacted, dict):
        raise ValueError("Hive payload must be a JSON object")
    if "nonce" not in redacted:
        redacted["nonce"] = secrets.token_hex(16)
    if "signed_at" not in redacted:
        redacted["signed_at"] = round(time.time(), 3)
    digest = hmac.new(token.encode("utf-8"), _canonical_json(redacted), hashlib.sha256).hexdigest()
    signed = dict(redacted)
    signed["signature"] = digest
    return signed


def verify_hive_payload(payload: Dict[str, Any], token: str) -> bool:
    """Verifies the HMAC-SHA256 signature of a hive payload in constant time."""
    if not isinstance(payload, dict) or not token:
        return False
    sig = payload.get("signature")
    if not isinstance(sig, str) or len(sig) != 64:
        return False
    try:
        canonical = _canonical_json(payload)
    except (ValueError, TypeError):
        return False
    expected = hmac.new(token.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig.lower(), expected.lower())


def normalize_ai_report(report: Any) -> Dict[str, Any]:
    """Normalizes an extensible `ai_report` dictionary and redacts secrets."""
    if not isinstance(report, dict):
        report = {}
    raw_risk = str(report.get("risk_level", "low")).strip().lower()
    risk_level = raw_risk if raw_risk in ALLOWED_RISK_LEVELS else "low"
    summary = str(report.get("summary", "") or "").strip()[:512]

    raw_refs = report.get("skill_refs")
    skill_refs: List[str] = []
    seen_refs: set[str] = set()
    if isinstance(raw_refs, list):
        for item in raw_refs:
            s = str(item or "").strip()[:64]
            if s and s not in seen_refs:
                seen_refs.add(s)
                skill_refs.append(s)
                if len(skill_refs) >= MAX_SKILL_REFS:
                    break

    raw_findings = report.get("findings")
    findings: List[Dict[str, Any]] = []
    if isinstance(raw_findings, list):
        for item in raw_findings:
            if not isinstance(item, dict):
                continue
            sev = str(item.get("severity", risk_level)).strip().lower()
            if sev not in ALLOWED_RISK_LEVELS:
                sev = "low"
            findings.append({
                "category": str(item.get("category", "posture") or "posture").strip()[:32],
                "indicator": str(item.get("indicator", "") or "").strip()[:256],
                "severity": sev,
                "detail": str(item.get("detail", "") or "").strip()[:256],
                "recommended_action": str(item.get("recommended_action", "monitor") or "monitor").strip()[:64],
            })
            if len(findings) >= MAX_AI_FINDINGS:
                break

    raw_questions = report.get("peer_questions")
    peer_questions: List[str] = []
    if isinstance(raw_questions, list):
        for q in raw_questions:
            qs = str(q or "").strip()[:256]
            if qs:
                peer_questions.append(qs)
                if len(peer_questions) >= MAX_PEER_QUESTIONS:
                    break

    normalized: Dict[str, Any] = {}
    core_keys = {"risk_level", "summary", "skill_refs", "findings", "peer_questions", "gap_report"}
    for k, v in report.items():
        if k not in core_keys:
            normalized[k] = v
    normalized["risk_level"] = risk_level
    normalized["summary"] = summary
    normalized["skill_refs"] = skill_refs
    normalized["findings"] = findings
    normalized["peer_questions"] = peer_questions

    if "gap_report" in report and report["gap_report"] is not None:
        raw_gap_report = report["gap_report"]
        if isinstance(raw_gap_report, list):
            norm_gaps: List[Dict[str, Any]] = []
            for item in raw_gap_report:
                if not isinstance(item, dict):
                    continue
                conf_raw = item.get("confidence", 0.5)
                if isinstance(conf_raw, bool):
                    conf = 0.5
                else:
                    try:
                        conf = float(conf_raw)
                        if not math.isfinite(conf):
                            conf = 0.5
                    except (TypeError, ValueError):
                        conf = 0.5
                conf = max(0.0, min(1.0, round(conf, 3)))

                raw_hint = item.get("skill_hint")
                skill_hint = str(raw_hint).strip()[:64] if raw_hint is not None else None

                raw_sc = item.get("suggested_classification")
                suggested_cls = str(raw_sc).strip().lower()[:32] if raw_sc is not None else None

                norm_gaps.append({
                    "gap_type": str(item.get("gap_type", "") or "").strip()[:64],
                    "unit_or_event": str(item.get("unit_or_event", "") or "").strip()[:160],
                    "detail": str(item.get("detail", "") or "").strip()[:256],
                    "confidence": conf,
                    "skill_hint": skill_hint,
                    "suggested_classification": suggested_cls,
                })
                if len(norm_gaps) >= MAX_GAP_REPORT_ITEMS:
                    break
            normalized["gap_report"] = norm_gaps
        else:
            normalized["gap_report"] = raw_gap_report

    redacted = redact_secrets_in_obj(normalized)
    return redacted if isinstance(redacted, dict) else normalized


def validate_ai_report(report: Any) -> Tuple[bool, str]:
    """Validates required core fields of an extensible `ai_report` dictionary."""
    if not isinstance(report, dict):
        return False, "ai_report must be a JSON object"
    if _has_non_finite_float(report):
        return False, "ai_report contains non-finite float (NaN/Infinity)"
    risk = report.get("risk_level")
    if not isinstance(risk, str) or risk not in ALLOWED_RISK_LEVELS:
        return False, f"Invalid ai_report.risk_level: {risk!r}"
    summary = report.get("summary")
    if not isinstance(summary, str) or len(summary) > 512:
        return False, "ai_report.summary must be a string <= 512 chars"
    skill_refs = report.get("skill_refs")
    if (
        not isinstance(skill_refs, list)
        or len(skill_refs) > MAX_SKILL_REFS
        or not all(isinstance(s, str) for s in skill_refs)
    ):
        return False, f"ai_report.skill_refs must be a list of strings (<= {MAX_SKILL_REFS})"
    findings = report.get("findings")
    if not isinstance(findings, list) or len(findings) > MAX_AI_FINDINGS:
        return False, f"ai_report.findings must be a list (<= {MAX_AI_FINDINGS})"
    for idx, f in enumerate(findings):
        if not isinstance(f, dict):
            return False, f"ai_report.findings[{idx}] must be an object"
        for req_str in ("category", "indicator", "detail", "recommended_action"):
            if not isinstance(f.get(req_str), str):
                return False, f"ai_report.findings[{idx}].{req_str} must be a string"
        if f.get("severity") not in ALLOWED_RISK_LEVELS:
            return False, f"ai_report.findings[{idx}].severity invalid: {f.get('severity')!r}"
    peer_questions = report.get("peer_questions")
    if (
        not isinstance(peer_questions, list)
        or len(peer_questions) > MAX_PEER_QUESTIONS
        or not all(isinstance(q, str) for q in peer_questions)
    ):
        return False, f"ai_report.peer_questions must be a list of strings (<= {MAX_PEER_QUESTIONS})"

    if "gap_report" in report and report["gap_report"] is not None:
        gap_report = report["gap_report"]
        if not isinstance(gap_report, list) or len(gap_report) > MAX_GAP_REPORT_ITEMS:
            return False, f"ai_report.gap_report must be a list (<= {MAX_GAP_REPORT_ITEMS})"
        for idx, g in enumerate(gap_report):
            if not isinstance(g, dict):
                return False, f"ai_report.gap_report[{idx}] must be an object"
            gtype = g.get("gap_type")
            if not isinstance(gtype, str) or not gtype or gtype not in ALLOWED_GAP_TYPES:
                return False, f"ai_report.gap_report[{idx}].gap_type invalid: {gtype!r}"
            uoe = g.get("unit_or_event")
            if not isinstance(uoe, str) or len(uoe) > 160:
                return False, f"ai_report.gap_report[{idx}].unit_or_event must be a string <= 160 chars"
            det = g.get("detail")
            if not isinstance(det, str) or len(det) > 256:
                return False, f"ai_report.gap_report[{idx}].detail must be a string <= 256 chars"
            conf = g.get("confidence")
            if (
                isinstance(conf, bool)
                or not isinstance(conf, (int, float))
                or not math.isfinite(float(conf))
                or not (0.0 <= float(conf) <= 1.0)
            ):
                return False, f"ai_report.gap_report[{idx}].confidence must be finite in [0.0, 1.0]"
            if "skill_hint" in g and g["skill_hint"] is not None:
                if not isinstance(g["skill_hint"], str) or len(g["skill_hint"]) > 64:
                    return False, f"ai_report.gap_report[{idx}].skill_hint must be a string <= 64 chars"
            if "suggested_classification" in g and g["suggested_classification"] is not None:
                sc = g["suggested_classification"]
                if not isinstance(sc, str) or sc not in ALLOWED_GAP_SUGGESTED_CLASSIFICATIONS:
                    return False, f"ai_report.gap_report[{idx}].suggested_classification invalid: {sc!r}"

    return True, "ok"


def build_client_telemetry_digest(
    *,
    node_id: str,
    hostname: str,
    attestation_score: float,
    inference_mode: str,
    interfaces: List[Dict[str, Any]],
    dns_integrity: Dict[str, Any],
    active_sockets_summary: Dict[str, Any],
    service_health: Dict[str, Any],
    filtered_events: List[Dict[str, Any]],
    noise_filtered_count: int,
    resource_metrics: Dict[str, Any],
    hardware_tier: Optional[int] = None,
    active_model: Optional[str] = None,
    software_version: Optional[str] = None,
    security_telemetry: Optional[Dict[str, Any]] = None,
    outbox_queued: int = 0,
    ai_report: Optional[Dict[str, Any]] = None,
    token: Optional[str] = None,
) -> Dict[str, Any]:
    """Builds (and optionally signs) a v1.0 `client_telemetry_digest` payload."""
    mode = inference_mode if inference_mode in ALLOWED_INFERENCE_MODES else "deterministic_fallback"
    now = time.time()
    score = max(0.0, min(100.0, round(float(attestation_score), 2)))
    digest: Dict[str, Any] = {
        "schema_type": "client_telemetry_digest",
        "schema_version": HIVE_SCHEMA_VERSION,
        "digest_id": str(uuid.uuid4()),
        "node_id": sanitize_node_id(node_id),
        "hostname": str(hostname),
        "timestamp": _utc_iso(now),
        "epoch": round(now, 3),
        "attestation_score": score,
        "inference_mode": mode,
        "interfaces": list(interfaces)[:64],
        "dns_integrity": dict(dns_integrity),
        "active_sockets_summary": dict(active_sockets_summary),
        "service_health": dict(service_health),
        "filtered_events": list(filtered_events)[:MAX_DIGEST_EVENTS],
        "noise_filtered_count": max(0, int(noise_filtered_count)),
        "resource_metrics": dict(resource_metrics),
        "hardware_tier": int(hardware_tier) if hardware_tier is not None else None,
        "active_model": str(active_model) if active_model else None,
        "software_version": str(software_version)[:64] if software_version else None,
        "security_telemetry": dict(security_telemetry) if isinstance(security_telemetry, dict) else {},
        "outbox_queued": max(0, int(outbox_queued)),
    }
    if ai_report is not None:
        digest["ai_report"] = normalize_ai_report(ai_report)
    digest = redact_secrets_in_obj(digest)
    if token:
        return sign_hive_payload(digest, token)
    return digest


def validate_client_telemetry_digest(payload: Dict[str, Any]) -> Tuple[bool, str]:
    """Validates structural integrity and schema version of `client_telemetry_digest`."""
    if not isinstance(payload, dict):
        return False, "Digest must be a JSON object"
    if _has_non_finite_float(payload):
        return False, "client_telemetry_digest contains non-finite float (NaN/Infinity)"
    if payload.get("schema_type") != "client_telemetry_digest":
        return False, "Invalid schema_type"
    if payload.get("schema_version") != HIVE_SCHEMA_VERSION:
        return False, f"Unsupported schema_version: {payload.get('schema_version')!r}"
    required = (
        "digest_id",
        "node_id",
        "hostname",
        "timestamp",
        "epoch",
        "attestation_score",
        "inference_mode",
        "interfaces",
        "dns_integrity",
        "active_sockets_summary",
        "service_health",
        "filtered_events",
        "noise_filtered_count",
        "resource_metrics",
    )
    for key in required:
        if key not in payload:
            return False, f"Missing required field: {key}"
    if payload.get("inference_mode") not in ALLOWED_INFERENCE_MODES:
        return False, "Invalid inference_mode"
    score = payload.get("attestation_score")
    if isinstance(score, bool) or not isinstance(score, (int, float)) or not (0.0 <= float(score) <= 100.0):
        return False, "attestation_score must be between 0 and 100"
    if not isinstance(payload.get("filtered_events"), list):
        return False, "filtered_events must be a list"
    if "ai_report" in payload and payload["ai_report"] is not None:
        ai_ok, ai_msg = validate_ai_report(payload["ai_report"])
        if not ai_ok:
            return False, ai_msg
    return True, "ok"


def build_host_skill_delta_id(skill_id: str, classification: str, pattern: str) -> str:
    """Returns a deterministic 16-hex identifier for a learned workstation skill delta."""
    canonical = f"{str(skill_id).strip()}|{str(classification).strip()}|{str(pattern).strip().lower()}"
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def validate_host_skill_delta_item(item: Any, idx: int = 0) -> Tuple[bool, str]:
    """Strictly validates a single `host_skill_delta` rule entry."""
    prefix = f"host_skill_delta[{idx}]"
    if not isinstance(item, dict):
        return False, f"{prefix} must be an object"
    if _has_non_finite_float(item):
        return False, f"{prefix} contains non-finite float (NaN/Infinity)"

    delta_id = item.get("delta_id")
    if not isinstance(delta_id, str) or not _DELTA_ID_RE.fullmatch(delta_id):
        return False, f"{prefix}.delta_id must be 1..64 chars matching [a-zA-Z0-9_-]+"

    skill_id = item.get("skill_id")
    if not isinstance(skill_id, str) or skill_id not in WORKSTATION_SKILL_IDS:
        return False, f"{prefix}.skill_id invalid: {skill_id!r}"

    classification = item.get("classification")
    if not isinstance(classification, str) or classification not in ALLOWED_SKILL_DELTA_CLASSIFICATIONS:
        return False, f"{prefix}.classification invalid: {classification!r}"

    pattern = item.get("pattern")
    if not isinstance(pattern, str) or len(pattern) < 3 or len(pattern) > 160:
        return False, f"{prefix}.pattern must be a string of 3..160 chars"
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in pattern):
        return False, f"{prefix}.pattern contains control characters"
    if "---" in pattern:
        return False, f"{prefix}.pattern contains forbidden delimiter"
    if any(tok in pattern for tok in FORBIDDEN_SHELL_TOKENS):
        return False, f"{prefix}.pattern contains forbidden shell/markdown token"
    if sum(1 for ch in pattern if ch.isalnum()) < 2:
        return False, f"{prefix}.pattern must contain at least 2 alphanumeric characters"

    guidance = item.get("guidance")
    if not isinstance(guidance, str) or not guidance.strip() or len(guidance) > 240:
        return False, f"{prefix}.guidance must be a non-empty string <= 240 chars"
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in guidance) or "---" in guidance:
        return False, f"{prefix}.guidance must be single-line without control chars or '---'"
    if _UNTRUSTED_FENCE_RE.search(guidance):
        return False, f"{prefix}.guidance contains disallowed untrusted fence tag"
    _, inj_findings = scan_and_sanitize_prompt_injection(guidance)
    if inj_findings:
        return False, f"{prefix}.guidance failed prompt-injection check: {','.join(inj_findings)}"

    conf = item.get("confidence")
    if (
        isinstance(conf, bool)
        or not isinstance(conf, (int, float))
        or not math.isfinite(float(conf))
        or not (0.0 <= float(conf) <= 1.0)
    ):
        return False, f"{prefix}.confidence must be finite in [0.0, 1.0]"

    if "evidence_nodes" in item and item["evidence_nodes"] is not None:
        ev = item["evidence_nodes"]
        if isinstance(ev, bool) or not isinstance(ev, int) or ev < 0:
            return False, f"{prefix}.evidence_nodes must be a non-negative integer"

    if "rule_id" in item and item["rule_id"] is not None:
        rid = item["rule_id"]
        if not isinstance(rid, str) or not rid.strip() or len(rid) > 32:
            return False, f"{prefix}.rule_id must be a non-empty string <= 32 chars"

    if "promoted" in item and item["promoted"] is not None:
        if not isinstance(item["promoted"], bool):
            return False, f"{prefix}.promoted must be a boolean"

    return True, "ok"


def validate_host_skill_delta_list(deltas: Any) -> Tuple[bool, str]:
    """Strictly validates a `host_skill_delta` list (<= 32 items)."""
    if not isinstance(deltas, list) or len(deltas) > MAX_HOST_SKILL_DELTAS:
        return False, f"host_skill_delta must be a list of <= {MAX_HOST_SKILL_DELTAS} items"
    for idx, item in enumerate(deltas):
        ok, msg = validate_host_skill_delta_item(item, idx=idx)
        if not ok:
            return False, msg
    return True, "ok"


def normalize_host_skill_delta_item(item: Any) -> Optional[Dict[str, Any]]:
    """
    Validates, redacts, and normalizes a candidate `host_skill_delta` dictionary.
    Returns `None` if any safety or schema check fails (fail-closed).
    """
    if not isinstance(item, dict) or _has_non_finite_float(item):
        return None
    skill_id = str(item.get("skill_id") or "").strip()
    classification = str(item.get("classification") or "").strip().lower()
    raw_pattern = item.get("pattern")
    raw_guidance = item.get("guidance")
    if not isinstance(raw_pattern, str) or not isinstance(raw_guidance, str):
        return None

    clean_pattern = redact_secrets(raw_pattern.strip())
    clean_guidance = redact_secrets(raw_guidance.strip())
    raw_did = item.get("delta_id")
    delta_id = (
        str(raw_did).strip()
        if isinstance(raw_did, str) and raw_did.strip()
        else build_host_skill_delta_id(skill_id, classification, clean_pattern)
    )
    conf_raw = item.get("confidence", 0.0)
    if isinstance(conf_raw, bool) or not isinstance(conf_raw, (int, float)) or not math.isfinite(float(conf_raw)):
        return None

    candidate: Dict[str, Any] = {
        "delta_id": delta_id,
        "skill_id": skill_id,
        "rule_id": str(item.get("rule_id") or "FL-01").strip()[:32] or "FL-01",
        "pattern": clean_pattern,
        "classification": classification,
        "guidance": clean_guidance,
        "confidence": round(float(conf_raw), 3),
        "evidence_nodes": (
            int(item["evidence_nodes"])
            if "evidence_nodes" in item and isinstance(item["evidence_nodes"], int) and not isinstance(item["evidence_nodes"], bool)
            else 1
        ),
        "promoted": bool(item.get("promoted", False)),
    }
    ok, _ = validate_host_skill_delta_item(candidate, idx=0)
    if not ok:
        return None
    return candidate


def build_host_rule_broadcast(
    *,
    rule_version: int,
    suspicious_hashes: List[str],
    blocked_indicators: List[str],
    heuristic_patterns: List[str],
    reason: str,
    target_nodes: Optional[List[str]] = None,
    host_skill_delta: Optional[List[Dict[str, Any]]] = None,
    token: Optional[str] = None,
) -> Dict[str, Any]:
    """Builds (and optionally signs) a v1.0 `host_rule_broadcast` payload."""
    now = time.time()
    broadcast: Dict[str, Any] = {
        "schema_type": "host_rule_broadcast",
        "schema_version": HIVE_SCHEMA_VERSION,
        "broadcast_id": str(uuid.uuid4()),
        "timestamp": _utc_iso(now),
        "epoch": round(now, 3),
        "rule_version": max(1, int(rule_version)),
        "suspicious_hashes": sorted({str(h).lower().strip() for h in suspicious_hashes if h}),
        "blocked_indicators": sorted({str(i).strip() for i in blocked_indicators if i}),
        "heuristic_patterns": sorted({str(p).strip() for p in heuristic_patterns if p}),
        "target_nodes": (
            ["*"]
            if not target_nodes or list(target_nodes) == ["*"]
            else sorted({sanitize_node_id(n) for n in target_nodes})
        ),
        "reason": str(reason).strip(),
    }
    if host_skill_delta is not None:
        if not isinstance(host_skill_delta, list):
            raise ValueError("host_skill_delta must be a list when provided")
        broadcast["host_skill_delta"] = [
            dict(d) if isinstance(d, dict) else d
            for d in host_skill_delta[:MAX_HOST_SKILL_DELTAS]
        ]
    broadcast = redact_secrets_in_obj(broadcast)
    if token:
        return sign_hive_payload(broadcast, token)
    return broadcast


def validate_host_rule_broadcast(payload: Dict[str, Any]) -> Tuple[bool, str]:
    """Validates structural integrity of `host_rule_broadcast`."""
    if not isinstance(payload, dict):
        return False, "Broadcast must be a JSON object"
    if _has_non_finite_float(payload):
        return False, "host_rule_broadcast contains non-finite float (NaN/Infinity)"
    if payload.get("schema_type") != "host_rule_broadcast":
        return False, "Invalid schema_type"
    if payload.get("schema_version") != HIVE_SCHEMA_VERSION:
        return False, f"Unsupported schema_version: {payload.get('schema_version')!r}"
    for key in ("broadcast_id", "timestamp", "epoch", "rule_version", "suspicious_hashes", "blocked_indicators", "heuristic_patterns", "target_nodes", "reason"):
        if key not in payload:
            return False, f"Missing required field: {key}"
    if not isinstance(payload.get("suspicious_hashes"), list) or not isinstance(payload.get("blocked_indicators"), list):
        return False, "Indicators must be lists"
    if "host_skill_delta" in payload and payload["host_skill_delta"] is not None:
        ok_delta, delta_msg = validate_host_skill_delta_list(payload["host_skill_delta"])
        if not ok_delta:
            return False, delta_msg
    return True, "ok"


def build_hive_task_delegation(
    *,
    task_type: str,
    payload: Dict[str, Any],
    assigned_to: str = "",
    priority: int = 5,
    max_runtime_sec: int = 30,
    status: str = "queued",
    result: Optional[Dict[str, Any]] = None,
    task_id: Optional[str] = None,
    token: Optional[str] = None,
) -> Dict[str, Any]:
    """Builds (and optionally signs) a v1.0 `hive_task_delegation` payload."""
    if task_type not in ALLOWED_TASK_TYPES:
        raise ValueError(f"Unsupported hive task_type: {task_type!r}")
    if status not in ALLOWED_TASK_STATUSES:
        raise ValueError(f"Unsupported hive task status: {status!r}")
    now = time.time()
    envelope: Dict[str, Any] = {
        "schema_type": "hive_task_delegation",
        "schema_version": HIVE_SCHEMA_VERSION,
        "task_id": task_id or str(uuid.uuid4()),
        "task_type": task_type,
        "timestamp": _utc_iso(now),
        "epoch": round(now, 3),
        "assigned_to": sanitize_node_id(assigned_to) if assigned_to else "",
        "priority": max(1, min(10, int(priority))),
        "max_runtime_sec": max(5, min(300, int(max_runtime_sec))),
        "status": status,
        "payload": dict(payload or {}),
        "result": dict(result) if isinstance(result, dict) else None,
    }
    envelope = redact_secrets_in_obj(envelope)
    if token:
        return sign_hive_payload(envelope, token)
    return envelope


def validate_hive_task_delegation(payload: Dict[str, Any]) -> Tuple[bool, str]:
    """Validates structural integrity of `hive_task_delegation`."""
    if not isinstance(payload, dict):
        return False, "Task delegation must be a JSON object"
    if payload.get("schema_type") != "hive_task_delegation":
        return False, "Invalid schema_type"
    if payload.get("schema_version") != HIVE_SCHEMA_VERSION:
        return False, f"Unsupported schema_version: {payload.get('schema_version')!r}"
    for key in ("task_id", "task_type", "timestamp", "epoch", "priority", "max_runtime_sec", "status", "payload"):
        if key not in payload:
            return False, f"Missing required field: {key}"
    if payload.get("task_type") not in ALLOWED_TASK_TYPES:
        return False, f"Unsupported task_type: {payload.get('task_type')!r}"
    if payload.get("status") not in ALLOWED_TASK_STATUSES:
        return False, f"Unsupported status: {payload.get('status')!r}"
    return True, "ok"


def build_cloud_escalation_request(
    *,
    node_id: str,
    anomaly_summary: str,
    context_payload: Dict[str, Any],
    severity: str = "high",
    token: Optional[str] = None,
) -> Dict[str, Any]:
    """Builds (and optionally signs) a client-to-host cloud AI escalation proxy request."""
    now = time.time()
    req: Dict[str, Any] = {
        "schema_type": "cloud_escalation_request",
        "schema_version": HIVE_SCHEMA_VERSION,
        "request_id": str(uuid.uuid4()),
        "node_id": sanitize_node_id(node_id),
        "timestamp": _utc_iso(now),
        "epoch": round(now, 3),
        "severity": str(severity).lower(),
        "anomaly_summary": str(anomaly_summary)[:512],
        "context_payload": dict(context_payload or {}),
    }
    req = redact_secrets_in_obj(req)
    if token:
        return sign_hive_payload(req, token)
    return req


def validate_cloud_escalation_request(payload: Dict[str, Any]) -> Tuple[bool, str]:
    """Validates structural integrity of `cloud_escalation_request`."""
    if not isinstance(payload, dict):
        return False, "Request must be a JSON object"
    if payload.get("schema_type") != "cloud_escalation_request":
        return False, "Invalid schema_type"
    if payload.get("schema_version") != HIVE_SCHEMA_VERSION:
        return False, f"Unsupported schema_version: {payload.get('schema_version')!r}"
    for key in ("request_id", "node_id", "timestamp", "epoch", "severity", "anomaly_summary", "context_payload"):
        if key not in payload:
            return False, f"Missing required field: {key}"
    return True, "ok"


def build_host_ai_advisory(
    *,
    node_id: str,
    digest_id: str,
    provider: str,
    verdict: str,
    risk_level: str,
    summary: str,
    answers: Optional[List[Dict[str, Any]]] = None,
    skill_refs: Optional[List[str]] = None,
    correlated_peers: Optional[List[str]] = None,
    recommended_tasks: Optional[List[str]] = None,
    recommended_c2_action: Optional[str] = None,
    recommended_posture: Optional[str] = None,
    advisory_id: Optional[str] = None,
    epoch: Optional[float] = None,
    timestamp: Optional[str] = None,
    token: Optional[str] = None,
    c2_signer: Optional[Any] = None,
) -> Dict[str, Any]:
    """Builds (and optionally HMAC + Ed25519 signs) a v1.0 `host_ai_advisory` payload."""
    norm_verdict = str(verdict or "").strip().lower()
    if norm_verdict not in ALLOWED_ADVISORY_VERDICTS:
        raise ValueError(f"Unsupported host_ai_advisory verdict: {verdict!r}")
    norm_risk = str(risk_level or "").strip().lower()
    if norm_risk not in ALLOWED_RISK_LEVELS:
        raise ValueError(f"Unsupported host_ai_advisory risk_level: {risk_level!r}")

    tasks_clean: List[str] = []
    for t in recommended_tasks or []:
        ts = str(t).strip()
        if ts not in ALLOWED_TASK_TYPES:
            raise ValueError(f"Unsupported recommended_task in host_ai_advisory: {ts!r}")
        if ts not in tasks_clean:
            tasks_clean.append(ts)

    c2_action_clean: Optional[str] = None
    if recommended_c2_action is not None:
        act = str(recommended_c2_action).strip()
        if act not in ALLOWED_C2_ACTIONS:
            raise ValueError(f"Unsupported recommended_c2_action in host_ai_advisory: {act!r}")
        c2_action_clean = act

    posture_clean: Optional[str] = None
    if recommended_posture is not None:
        pos = str(recommended_posture).strip().upper()
        if pos not in ALLOWED_POSTURE_RECOMMENDATIONS:
            raise ValueError(f"Unsupported recommended_posture in host_ai_advisory: {pos!r}")
        posture_clean = pos

    now = float(epoch) if epoch is not None else time.time()
    if not math.isfinite(now):
        raise ValueError("Advisory epoch must be finite")

    answers_clean: List[Dict[str, Any]] = []
    for ans in (answers or [])[:MAX_PEER_QUESTIONS]:
        if not isinstance(ans, dict):
            continue
        conf_raw = ans.get("confidence", 0.5)
        try:
            conf = float(conf_raw)
            if not math.isfinite(conf):
                conf = 0.5
        except (TypeError, ValueError):
            conf = 0.5
        conf = max(0.0, min(1.0, round(conf, 3)))
        answers_clean.append({
            "question": str(ans.get("question", "") or "").strip()[:256],
            "answer": str(ans.get("answer", "") or "").strip()[:512],
            "confidence": conf,
        })

    refs_clean: List[str] = []
    seen_refs: set[str] = set()
    for ref in (skill_refs or []):
        rs = str(ref or "").strip()[:64]
        if rs and rs not in seen_refs:
            seen_refs.add(rs)
            refs_clean.append(rs)
            if len(refs_clean) >= MAX_SKILL_REFS:
                break

    peers_clean: List[str] = []
    for peer in (correlated_peers or []):
        try:
            sp = sanitize_node_id(str(peer))
            if sp not in peers_clean:
                peers_clean.append(sp)
        except ValueError:
            continue

    advisory: Dict[str, Any] = {
        "schema_type": "host_ai_advisory",
        "schema_version": HIVE_SCHEMA_VERSION,
        "advisory_id": str(advisory_id or uuid.uuid4()),
        "digest_id": str(digest_id or "").strip(),
        "node_id": sanitize_node_id(node_id),
        "timestamp": str(timestamp or _utc_iso(now)),
        "epoch": round(now, 3),
        "provider": str(provider or "host_deterministic_fallback").strip()[:64],
        "verdict": norm_verdict,
        "risk_level": norm_risk,
        "summary": str(summary or "").strip()[:512],
        "answers": answers_clean,
        "skill_refs": refs_clean,
        "correlated_peers": peers_clean[:64],
        "recommended_tasks": tasks_clean,
        "recommended_c2_action": c2_action_clean,
        "recommended_posture": posture_clean,
    }
    advisory = redact_secrets_in_obj(advisory)
    if token:
        advisory = sign_hive_payload(advisory, token)
    if c2_signer is not None:
        advisory = c2_signer.sign_ai_advisory(advisory)
    return advisory


def validate_host_ai_advisory(payload: Any) -> Tuple[bool, str]:
    """Validates structural integrity and allowlists of `host_ai_advisory`."""
    if not isinstance(payload, dict):
        return False, "host_ai_advisory must be a JSON object"
    if _has_non_finite_float(payload):
        return False, "host_ai_advisory contains non-finite float (NaN/Infinity)"
    if payload.get("schema_type") != "host_ai_advisory":
        return False, "Invalid schema_type"
    if payload.get("schema_version") != HIVE_SCHEMA_VERSION:
        return False, f"Unsupported schema_version: {payload.get('schema_version')!r}"

    required = (
        "advisory_id",
        "digest_id",
        "node_id",
        "timestamp",
        "epoch",
        "provider",
        "verdict",
        "risk_level",
        "summary",
        "answers",
        "skill_refs",
        "correlated_peers",
        "recommended_tasks",
    )
    for key in required:
        if key not in payload:
            return False, f"Missing required field: {key}"

    if not isinstance(payload.get("advisory_id"), str) or not payload["advisory_id"].strip():
        return False, "Invalid advisory_id"
    if not isinstance(payload.get("digest_id"), str) or not payload["digest_id"].strip():
        return False, "Invalid digest_id"
    try:
        if payload.get("node_id") != sanitize_node_id(str(payload.get("node_id"))):
            return False, "Invalid node_id"
    except ValueError as exc:
        return False, f"Invalid node_id: {exc}"

    ep = payload.get("epoch")
    if isinstance(ep, bool) or not isinstance(ep, (int, float)) or not math.isfinite(float(ep)):
        return False, "Invalid advisory epoch"
    if not isinstance(payload.get("provider"), str) or not payload["provider"].strip():
        return False, "Invalid provider"
    if payload.get("verdict") not in ALLOWED_ADVISORY_VERDICTS:
        return False, f"Invalid verdict: {payload.get('verdict')!r}"
    if payload.get("risk_level") not in ALLOWED_RISK_LEVELS:
        return False, f"Invalid risk_level: {payload.get('risk_level')!r}"
    if not isinstance(payload.get("summary"), str) or len(payload["summary"]) > 512:
        return False, "summary must be a string <= 512 chars"

    answers = payload.get("answers")
    if not isinstance(answers, list):
        return False, "answers must be a list"
    for idx, ans in enumerate(answers):
        if not isinstance(ans, dict):
            return False, f"answers[{idx}] must be an object"
        if not isinstance(ans.get("question"), str) or not isinstance(ans.get("answer"), str):
            return False, f"answers[{idx}] question/answer must be strings"

    skill_refs = payload.get("skill_refs")
    if (
        not isinstance(skill_refs, list)
        or len(skill_refs) > MAX_SKILL_REFS
        or not all(isinstance(s, str) for s in skill_refs)
    ):
        return False, "skill_refs must be a list of strings"

    correlated_peers = payload.get("correlated_peers")
    if not isinstance(correlated_peers, list) or not all(isinstance(p, str) for p in correlated_peers):
        return False, "correlated_peers must be a list of strings"

    rec_tasks = payload.get("recommended_tasks")
    if not isinstance(rec_tasks, list) or not all(isinstance(t, str) and t in ALLOWED_TASK_TYPES for t in rec_tasks):
        return False, "recommended_tasks contains non-allowlisted or invalid task_type"

    rec_c2 = payload.get("recommended_c2_action")
    if rec_c2 is not None and (not isinstance(rec_c2, str) or rec_c2 not in ALLOWED_C2_ACTIONS):
        return False, f"Non-allowlisted recommended_c2_action: {rec_c2!r}"

    rec_posture = payload.get("recommended_posture")
    if rec_posture is not None and (not isinstance(rec_posture, str) or rec_posture not in ALLOWED_POSTURE_RECOMMENDATIONS):
        return False, f"Invalid recommended_posture: {rec_posture!r}"

    return True, "ok"


def verify_host_ai_advisory(
    payload: Any,
    *,
    token: Optional[str] = None,
    candidate_tokens: Optional[List[str]] = None,
    c2_verifier: Optional[Any] = None,
    require_ed25519: Optional[bool] = None,
    expected_node_id: Optional[str] = None,
    expected_digest_id: Optional[str] = None,
    max_age_sec: float = 300.0,
    max_clock_skew_sec: float = 30.0,
    now_epoch: Optional[float] = None,
) -> Tuple[bool, str]:
    """
    Fail-closed verification for `host_ai_advisory`:
    schema, node/digest binding, freshness window, HMAC-SHA256, and Ed25519 anti-stripping.
    """
    ok, msg = validate_host_ai_advisory(payload)
    if not ok:
        return False, msg

    if expected_node_id is not None:
        try:
            exp_nid = sanitize_node_id(expected_node_id)
        except ValueError:
            return False, "Invalid expected_node_id"
        if payload["node_id"] != exp_nid:
            return False, f"Target node_id mismatch: {payload['node_id']!r} != {exp_nid!r}"

    if expected_digest_id is not None and payload["digest_id"] != expected_digest_id:
        return False, f"Digest binding mismatch: {payload['digest_id']!r} != {expected_digest_id!r}"

    now = time.time() if now_epoch is None else float(now_epoch)
    ep = float(payload["epoch"])
    if ep > now + float(max_clock_skew_sec):
        return False, "CLOCK_SKEW_FUTURE"
    if (now - ep) > float(max_age_sec):
        return False, "EXPIRED_TTL"

    tokens: List[str] = []
    if isinstance(token, str) and token:
        tokens.append(token)
    if candidate_tokens:
        for tok in candidate_tokens:
            if isinstance(tok, str) and tok and tok not in tokens:
                tokens.append(tok)
    if tokens:
        if not any(verify_hive_payload(payload, tok) for tok in tokens):
            return False, "INVALID_HMAC_SIGNATURE"

    eff_require_ed25519 = (c2_verifier is not None) if require_ed25519 is None else bool(require_ed25519)
    has_ed25519_sig = bool(payload.get("ed25519_signature"))
    has_c2_rec = payload.get("recommended_c2_action") is not None
    if eff_require_ed25519 or has_ed25519_sig or has_c2_rec:
        if c2_verifier is None:
            return False, "Missing c2_verifier for Ed25519 verification"
        ver_res = c2_verifier.verify_ai_advisory_signature(payload)
        if not getattr(ver_res, "ok", False):
            return False, str(getattr(ver_res, "reason", "INVALID_ED25519_SIGNATURE"))

    return True, "ok"


def build_sniper_comm_request(
    *,
    node_id: str,
    intent: str,
    severity: str,
    summary: str,
    awareness_snapshot: Optional[Dict[str, Any]] = None,
    requested_bashcraft_tool: Optional[str] = None,
    requested_defense_action: Optional[str] = None,
    requested_posture: Optional[str] = None,
    question: Optional[str] = None,
    knowledge_gap: Optional[Dict[str, Any]] = None,
    confidence: float = 0.75,
    request_id: Optional[str] = None,
    epoch: Optional[float] = None,
    token: Optional[str] = None,
) -> Dict[str, Any]:
    """Builds (and optionally HMAC-signs) a proactive Node -> Host `sniper_comm_request` envelope."""
    norm_intent = str(intent or "").strip().lower()
    if norm_intent not in ALLOWED_SNIPER_COMM_INTENTS:
        raise ValueError(f"Unsupported sniper_comm_request intent: {intent!r}")
    norm_sev = str(severity or "slightly_raised").strip().lower()
    if norm_sev not in ALLOWED_SNIPER_SEVERITY_BANDS:
        raise ValueError(f"Unsupported sniper_comm_request severity: {severity!r}")
    now = float(epoch) if epoch is not None else time.time()
    if not math.isfinite(now):
        raise ValueError("sniper_comm_request epoch must be finite")
    conf_val = float(confidence)
    if not math.isfinite(conf_val):
        conf_val = 0.5
    conf_val = max(0.0, min(1.0, round(conf_val, 3)))

    clean_summary, _ = scan_and_sanitize_prompt_injection(str(summary or "").strip()[:512])
    clean_question: Optional[str] = None
    if question is not None and str(question).strip():
        q_san, _ = scan_and_sanitize_prompt_injection(str(question).strip()[:320])
        clean_question = q_san

    payload: Dict[str, Any] = {
        "schema_type": "sniper_comm_request",
        "schema_version": HIVE_SCHEMA_VERSION,
        "request_id": str(request_id or uuid.uuid4()),
        "node_id": sanitize_node_id(node_id),
        "timestamp": _utc_iso(now),
        "epoch": round(now, 3),
        "intent": norm_intent,
        "severity": norm_sev,
        "summary": clean_summary,
        "confidence": conf_val,
        "requested_bashcraft_tool": (
            str(requested_bashcraft_tool).strip()[:64] if requested_bashcraft_tool else None
        ),
        "requested_defense_action": (
            str(requested_defense_action).strip()[:64] if requested_defense_action else None
        ),
        "requested_posture": (
            str(requested_posture).strip().upper()[:24] if requested_posture else None
        ),
        "question": clean_question,
        "awareness_snapshot": dict(awareness_snapshot or {}),
        "knowledge_gap": dict(knowledge_gap) if isinstance(knowledge_gap, dict) else None,
    }
    payload = redact_secrets_in_obj(payload)
    if token:
        return sign_hive_payload(payload, token)
    return payload


def validate_sniper_comm_request(payload: Any) -> Tuple[bool, str]:
    """Validates structural integrity of `sniper_comm_request`."""
    if not isinstance(payload, dict):
        return False, "sniper_comm_request must be a JSON object"
    if _has_non_finite_float(payload):
        return False, "sniper_comm_request contains non-finite float"
    if payload.get("schema_type") != "sniper_comm_request":
        return False, "Invalid schema_type"
    if payload.get("schema_version") != HIVE_SCHEMA_VERSION:
        return False, f"Unsupported schema_version: {payload.get('schema_version')!r}"
    for key in ("request_id", "node_id", "timestamp", "epoch", "intent", "severity", "summary", "confidence"):
        if key not in payload:
            return False, f"Missing required field: {key}"
    if payload.get("intent") not in ALLOWED_SNIPER_COMM_INTENTS:
        return False, f"Invalid intent: {payload.get('intent')!r}"
    if payload.get("severity") not in ALLOWED_SNIPER_SEVERITY_BANDS:
        return False, f"Invalid severity: {payload.get('severity')!r}"
    if not isinstance(payload.get("summary"), str) or len(payload["summary"]) > 512:
        return False, "summary must be a string <= 512 chars"
    conf = payload.get("confidence")
    if isinstance(conf, bool) or not isinstance(conf, (int, float)) or not (0.0 <= float(conf) <= 1.0):
        return False, "confidence must be in [0.0, 1.0]"
    pos = payload.get("requested_posture")
    if pos is not None and pos not in ALLOWED_POSTURE_RECOMMENDATIONS:
        return False, f"Invalid requested_posture: {pos!r}"
    return True, "ok"


def build_sniper_comm_receipt(
    *,
    node_id: str,
    in_reply_to_request_id: str,
    status: str,
    authority_tier: str,
    host_rationale: str,
    provider: str = "host_sniper_coordinator",
    dispatched_task_ids: Optional[List[str]] = None,
    dispatched_c2_ids: Optional[List[str]] = None,
    bashcraft_tool_id: Optional[str] = None,
    approval_id: Optional[str] = None,
    gap_recorded: bool = False,
    follow_up_in_sec: Optional[int] = None,
    receipt_id: Optional[str] = None,
    epoch: Optional[float] = None,
    token: Optional[str] = None,
    c2_signer: Optional[Any] = None,
) -> Dict[str, Any]:
    """Builds (and dual HMAC + Ed25519 signs) a Host -> Node `sniper_comm_receipt` envelope."""
    norm_status = str(status or "acknowledged").strip().lower()
    if norm_status not in ALLOWED_SNIPER_RECEIPT_STATUSES:
        raise ValueError(f"Unsupported sniper_comm_receipt status: {status!r}")
    now = float(epoch) if epoch is not None else time.time()
    if not math.isfinite(now):
        raise ValueError("sniper_comm_receipt epoch must be finite")

    fu_sec: Optional[int] = None
    if follow_up_in_sec is not None:
        fu_sec = max(5, min(300, int(follow_up_in_sec)))

    receipt: Dict[str, Any] = {
        "schema_type": "sniper_comm_receipt",
        "schema_version": HIVE_SCHEMA_VERSION,
        "receipt_id": str(receipt_id or uuid.uuid4()),
        "in_reply_to_request_id": str(in_reply_to_request_id or "").strip()[:64],
        "node_id": sanitize_node_id(node_id),
        "timestamp": _utc_iso(now),
        "epoch": round(now, 3),
        "status": norm_status,
        "authority_tier": str(authority_tier or "host_ai_auto").strip()[:32],
        "provider": str(provider or "host_sniper_coordinator").strip()[:64],
        "host_rationale": str(host_rationale or "").strip()[:512],
        "dispatched_task_ids": [str(x).strip()[:64] for x in (dispatched_task_ids or []) if str(x).strip()][:16],
        "dispatched_c2_ids": [str(x).strip()[:64] for x in (dispatched_c2_ids or []) if str(x).strip()][:16],
        "bashcraft_tool_id": str(bashcraft_tool_id).strip()[:64] if bashcraft_tool_id else None,
        "approval_id": str(approval_id).strip()[:64] if approval_id else None,
        "gap_recorded": bool(gap_recorded),
        "follow_up_in_sec": fu_sec,
    }
    receipt = redact_secrets_in_obj(receipt)
    if token:
        receipt = sign_hive_payload(receipt, token)
    if c2_signer is not None:
        receipt = c2_signer.sign_sniper_receipt(receipt)
    return receipt


def validate_sniper_comm_receipt(payload: Any) -> Tuple[bool, str]:
    """Validates structural integrity of `sniper_comm_receipt`."""
    if not isinstance(payload, dict):
        return False, "sniper_comm_receipt must be a JSON object"
    if _has_non_finite_float(payload):
        return False, "sniper_comm_receipt contains non-finite float"
    if payload.get("schema_type") != "sniper_comm_receipt":
        return False, "Invalid schema_type"
    if payload.get("schema_version") != HIVE_SCHEMA_VERSION:
        return False, f"Unsupported schema_version: {payload.get('schema_version')!r}"
    for key in (
        "receipt_id",
        "in_reply_to_request_id",
        "node_id",
        "timestamp",
        "epoch",
        "status",
        "authority_tier",
        "provider",
        "host_rationale",
        "dispatched_task_ids",
        "dispatched_c2_ids",
    ):
        if key not in payload:
            return False, f"Missing required field: {key}"
    if payload.get("status") not in ALLOWED_SNIPER_RECEIPT_STATUSES:
        return False, f"Invalid receipt status: {payload.get('status')!r}"
    if not isinstance(payload.get("in_reply_to_request_id"), str) or not payload["in_reply_to_request_id"].strip():
        return False, "Invalid in_reply_to_request_id"
    if not isinstance(payload.get("host_rationale"), str) or len(payload["host_rationale"]) > 512:
        return False, "host_rationale must be <= 512 chars"
    return True, "ok"


def verify_sniper_comm_receipt(
    payload: Any,
    *,
    token: Optional[str] = None,
    candidate_tokens: Optional[List[str]] = None,
    c2_verifier: Optional[Any] = None,
    require_ed25519: Optional[bool] = None,
    expected_node_id: Optional[str] = None,
    expected_request_id: Optional[str] = None,
    max_age_sec: float = 300.0,
    max_clock_skew_sec: float = 30.0,
    now_epoch: Optional[float] = None,
) -> Tuple[bool, str]:
    """Fail-closed dual HMAC + Ed25519 verification for `sniper_comm_receipt`."""
    ok, msg = validate_sniper_comm_receipt(payload)
    if not ok:
        return False, msg

    if expected_node_id is not None:
        try:
            exp_nid = sanitize_node_id(expected_node_id)
        except ValueError:
            return False, "Invalid expected_node_id"
        if payload["node_id"] != exp_nid:
            return False, f"Target node_id mismatch: {payload['node_id']!r} != {exp_nid!r}"

    if expected_request_id is not None and payload["in_reply_to_request_id"] != expected_request_id:
        return False, f"Request binding mismatch: {payload['in_reply_to_request_id']!r} != {expected_request_id!r}"

    now = time.time() if now_epoch is None else float(now_epoch)
    ep = float(payload["epoch"])
    if ep > now + float(max_clock_skew_sec):
        return False, "CLOCK_SKEW_FUTURE"
    if (now - ep) > float(max_age_sec):
        return False, "EXPIRED_TTL"

    tokens: List[str] = []
    if isinstance(token, str) and token:
        tokens.append(token)
    if candidate_tokens:
        for tok in candidate_tokens:
            if isinstance(tok, str) and tok and tok not in tokens:
                tokens.append(tok)
    if tokens:
        if not any(verify_hive_payload(payload, tok) for tok in tokens):
            return False, "INVALID_HMAC_SIGNATURE"

    eff_require_ed25519 = (c2_verifier is not None) if require_ed25519 is None else bool(require_ed25519)
    has_ed25519_sig = bool(payload.get("ed25519_signature"))
    has_dispatched = bool(payload.get("dispatched_c2_ids") or payload.get("dispatched_task_ids"))
    if eff_require_ed25519 or has_ed25519_sig or has_dispatched:
        if c2_verifier is None:
            return False, "Missing c2_verifier for Ed25519 receipt verification"
        ver_res = c2_verifier.verify_sniper_receipt_signature(payload)
        if not getattr(ver_res, "ok", False):
            return False, str(getattr(ver_res, "reason", "INVALID_ED25519_SIGNATURE"))

    return True, "ok"
