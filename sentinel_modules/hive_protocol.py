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
import os
import secrets
import stat
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

from .security_utils import redact_secrets_in_obj

HIVE_SCHEMA_VERSION = "1.0"
DEFAULT_NODE_TOKEN_DIR = "/etc/sentinel-healer/hive_tokens"
MAX_DIGEST_EVENTS = 200
ALLOWED_INFERENCE_MODES = frozenset({"ollama", "deterministic_fallback", "deterministic_only"})
ALLOWED_TASK_TYPES = frozenset({"hash_lookup", "endpoint_check", "log_chunk_summary", "clam_scan", "suite_update", "reapply_tier"})
ALLOWED_TASK_STATUSES = frozenset({"queued", "dispatched", "completed", "failed", "rejected"})


def _utc_iso(epoch: Optional[float] = None) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch if epoch is not None else time.time()))


def _canonical_json(payload: Dict[str, Any]) -> bytes:
    """Deterministic canonical JSON serialization for HMAC signing/verification."""
    unsigned = {k: v for k, v in payload.items() if k != "signature"}
    return json.dumps(unsigned, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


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
    """Returns a copy of `payload` signed with HMAC-SHA256 using `token`."""
    if not token or len(token) < 16:
        raise ValueError("Signing token must be at least 16 characters")
    redacted = redact_secrets_in_obj(payload)
    if not isinstance(redacted, dict):
        raise ValueError("Hive payload must be a JSON object")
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
    expected = hmac.new(token.encode("utf-8"), _canonical_json(payload), hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig.lower(), expected.lower())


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
    digest = redact_secrets_in_obj(digest)
    if token:
        return sign_hive_payload(digest, token)
    return digest


def validate_client_telemetry_digest(payload: Dict[str, Any]) -> Tuple[bool, str]:
    """Validates structural integrity and schema version of `client_telemetry_digest`."""
    if not isinstance(payload, dict):
        return False, "Digest must be a JSON object"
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
    return True, "ok"


def build_host_rule_broadcast(
    *,
    rule_version: int,
    suspicious_hashes: List[str],
    blocked_indicators: List[str],
    heuristic_patterns: List[str],
    reason: str,
    target_nodes: Optional[List[str]] = None,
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
    broadcast = redact_secrets_in_obj(broadcast)
    if token:
        return sign_hive_payload(broadcast, token)
    return broadcast


def validate_host_rule_broadcast(payload: Dict[str, Any]) -> Tuple[bool, str]:
    """Validates structural integrity of `host_rule_broadcast`."""
    if not isinstance(payload, dict):
        return False, "Broadcast must be a JSON object"
    if payload.get("schema_type") != "host_rule_broadcast":
        return False, "Invalid schema_type"
    if payload.get("schema_version") != HIVE_SCHEMA_VERSION:
        return False, f"Unsupported schema_version: {payload.get('schema_version')!r}"
    for key in ("broadcast_id", "timestamp", "epoch", "rule_version", "suspicious_hashes", "blocked_indicators", "heuristic_patterns", "target_nodes", "reason"):
        if key not in payload:
            return False, f"Missing required field: {key}"
    if not isinstance(payload.get("suspicious_hashes"), list) or not isinstance(payload.get("blocked_indicators"), list):
        return False, "Indicators must be lists"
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
