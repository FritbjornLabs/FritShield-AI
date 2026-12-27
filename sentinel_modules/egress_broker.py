"""
FritShield Egress Data-Classification & Redaction Broker (P2-1).

Sits between local analysis/telemetry and any external cloud AI provider.
Classifies outbound payloads, redacts secrets/PII/internal paths/private IPs,
enforces fail-closed egress policy, and emits sanitized egress audit metadata
(recording category, destination, byte size, and redaction count — never raw secrets).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

from sentinel_modules.security_utils import redact_secrets

DATA_CLASSES = ("PUBLIC", "INTERNAL_TELEMETRY", "SENSITIVE_PII", "RESTRICTED_SECRET")
CLASS_RANK = {c: i for i, c in enumerate(DATA_CLASSES)}

_RESTRICTED_RE = re.compile(
    r"BEGIN (?:RSA |OPENSSH |EC |DSA )?[P]RIVATE KEY|"
    r"\b(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|sk-proj-[A-Za-z0-9_-]{20,}|sk-ant-[A-Za-z0-9_-]{20,})\b",
    re.IGNORECASE,
)
_HOME_PATH_RE = re.compile(r"/(?:home|Users)/(?!user\b|alice\b|runner\b)[A-Za-z0-9._-]+")
_PRIVATE_IP_RE = re.compile(
    r"\b(?:10\.(?:\d{1,3}\.){2}\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


@dataclass(frozen=True)
class EgressDecision:
    allowed: bool
    classification: str
    sanitized_payload: str
    redactions_applied: int
    reason: str
    provider: str
    egress_bytes: int


class EgressClassificationBroker:
    """Classifies, redacts, and policy-gates all outbound cloud AI payloads."""

    def __init__(
        self,
        *,
        allow_cloud_egress: bool = True,
        max_allowed_class: str = "INTERNAL_TELEMETRY",
        redact_private_ips: bool = True,
        redact_emails: bool = True,
        audit_sink: Optional[Callable[[str, str, str, str, Dict[str, Any]], None]] = None,
    ) -> None:
        if max_allowed_class not in CLASS_RANK:
            raise ValueError(f"Unsupported max_allowed_class: {max_allowed_class!r}")
        self.allow_cloud_egress = bool(allow_cloud_egress)
        self.max_allowed_class = max_allowed_class
        self.redact_private_ips = bool(redact_private_ips)
        self.redact_emails = bool(redact_emails)
        self.audit_sink = audit_sink

    def classify_and_prepare(
        self,
        raw_payload: str,
        *,
        provider: str = "cloud",
        extra_secrets: Optional[List[str]] = None,
    ) -> EgressDecision:
        text = str(raw_payload or "")
        redactions = 0

        # 1. Hard-block raw private keys or provider master tokens
        if _RESTRICTED_RE.search(text):
            dec = EgressDecision(
                allowed=False,
                classification="RESTRICTED_SECRET",
                sanitized_payload="",
                redactions_applied=0,
                reason="restricted_secret_material_blocked",
                provider=provider,
                egress_bytes=0,
            )
            self._emit_audit(dec)
            return dec

        if not self.allow_cloud_egress:
            dec = EgressDecision(
                allowed=False,
                classification="INTERNAL_TELEMETRY",
                sanitized_payload="",
                redactions_applied=0,
                reason="cloud_egress_disabled_by_policy",
                provider=provider,
                egress_bytes=0,
            )
            self._emit_audit(dec)
            return dec

        # 2. Classify initial sensitivity before redaction
        has_pii = bool(_HOME_PATH_RE.search(text) or _EMAIL_RE.search(text))
        has_priv_ip = bool(_PRIVATE_IP_RE.search(text))

        # 3. Apply layered redaction
        sanitized = redact_secrets(text, extra_secrets=extra_secrets or [])
        if sanitized != text:
            redactions += 1

        sanitized, n_home = _HOME_PATH_RE.subn("/home/user", sanitized)
        redactions += n_home

        if self.redact_private_ips:
            sanitized, n_ip = _PRIVATE_IP_RE.subn("192.0.2.0", sanitized)
            redactions += n_ip

        if self.redact_emails:
            sanitized, n_em = _EMAIL_RE.subn("[REDACTED_EMAIL]", sanitized)
            redactions += n_em

        # Post-redaction classification
        if (has_pii and not self.redact_emails) or (has_priv_ip and not self.redact_private_ips):
            post_class = "SENSITIVE_PII"
        elif redactions > 0 or has_pii or has_priv_ip:
            post_class = "INTERNAL_TELEMETRY"
        else:
            post_class = "PUBLIC"

        allowed = CLASS_RANK[post_class] <= CLASS_RANK[self.max_allowed_class]
        reason = "egress_permitted_redacted" if allowed else f"classification_exceeds_policy:{post_class}>{self.max_allowed_class}"
        dec = EgressDecision(
            allowed=allowed,
            classification=post_class,
            sanitized_payload=sanitized if allowed else "",
            redactions_applied=redactions,
            reason=reason,
            provider=provider,
            egress_bytes=len(sanitized.encode("utf-8")) if allowed else 0,
        )
        self._emit_audit(dec)
        return dec

    def _emit_audit(self, dec: EgressDecision) -> None:
        if self.audit_sink is not None:
            try:
                self.audit_sink(
                    "egress_classification",
                    "info" if dec.allowed else "high",
                    "EGRESS_ALLOWED" if dec.allowed else "EGRESS_BLOCKED",
                    f"Cloud egress {'allowed' if dec.allowed else 'blocked'} ({dec.classification}, provider={dec.provider}, bytes={dec.egress_bytes}, redactions={dec.redactions_applied})",
                    {
                        "allowed": dec.allowed,
                        "classification": dec.classification,
                        "provider": dec.provider,
                        "egress_bytes": dec.egress_bytes,
                        "redactions_applied": dec.redactions_applied,
                        "reason": dec.reason,
                    },
                )
            except Exception:
                pass
