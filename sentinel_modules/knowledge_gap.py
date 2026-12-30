"""
Knowledge-Gap Ledger for Local Gemma Models (Sentinel Stack).

Records instances where:
  1. Gemma follows the No-Hallucination Rule and self-reports a missing Linux/Sentinel
     knowledge gap instead of guessing (`source="self_reported_no_hallucination"`).
  2. Sentinel Stack's command or config validators catch a hallucinated command or
     invalid config key (`source="validator_blocked_command"` / `"validator_blocked_config"`).
  3. The Gemma drill harness observes a failed or incomplete triage/Q&A scenario
     (`source="drill_failure"`).

Each entry is appended as a single JSON line so future learning sessions can convert
real recorded gaps directly into new Knowledgebank manuals, skill packs, and drills.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from sentinel_modules.security_utils import redact_secrets, redact_secrets_in_obj

CANONICAL_SYSTEM_GAPS_FILE = Path("/var/lib/sentinel-healer/knowledge_gaps.jsonl")
DEFAULT_USER_GAPS_FILE = Path("~/.local/state/sentinel-healer/knowledge_gaps.jsonl")
MAX_GAP_SKILL_REFS = 32


def _sanitize_source_node(node_id: Optional[str]) -> Optional[str]:
    if node_id is None:
        return None
    raw = redact_secrets(str(node_id).strip())
    cleaned = "".join(ch for ch in raw if ch.isalnum() or ch in ("-", "_", ".")).strip(".")
    return cleaned[:64] if cleaned else None


def resolve_knowledge_gaps_path(explicit_path: Optional[str] = None) -> Path:
    """Resolves the writable JSONL path for recording Gemma knowledge gaps."""
    if explicit_path and str(explicit_path).strip():
        return Path(str(explicit_path).strip()).expanduser()

    env_path = os.environ.get("SENTINEL_KNOWLEDGE_GAPS_FILE", "").strip()
    if env_path:
        return Path(env_path).expanduser()

    if os.geteuid() == 0:
        return CANONICAL_SYSTEM_GAPS_FILE
    return DEFAULT_USER_GAPS_FILE.expanduser()


def record_knowledge_gap(
    *,
    topic: str,
    what_was_unknown: str,
    source: str = "self_reported_no_hallucination",
    model: str = "fritshield-sniper",
    anomaly_code: str = "",
    component: str = "",
    avoided_guess: Optional[str] = None,
    attempted_action: Optional[str] = None,
    recommended_skill_update: Optional[str] = None,
    extra: Optional[Dict[str, Any]] = None,
    gaps_file: Optional[str] = None,
    source_node: Optional[str] = None,
    active_model: Optional[str] = None,
    skill_refs: Optional[List[str]] = None,
    hardware_tier: Optional[int] = None,
) -> Optional[Path]:
    """Appends a structured knowledge-gap record to the JSONL ledger."""
    target = resolve_knowledge_gaps_path(gaps_file)
    if target.is_symlink():
        return None
    entry: Dict[str, Any] = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "source": redact_secrets(str(source).strip())[:100] or "unknown",
        "model": redact_secrets(str(model).strip())[:100] or "unknown",
        "topic": redact_secrets(str(topic).strip())[:200],
        "what_was_unknown": redact_secrets(str(what_was_unknown).strip())[:500],
        "anomaly_code": redact_secrets(str(anomaly_code).strip())[:128],
        "component": redact_secrets(str(component).strip())[:200],
        "avoided_guess": redact_secrets(str(avoided_guess).strip())[:300] if avoided_guess else None,
        "attempted_action": redact_secrets(str(attempted_action).strip())[:300] if attempted_action else None,
        "recommended_skill_update": (
            redact_secrets(str(recommended_skill_update).strip())[:400]
            if recommended_skill_update
            else None
        ),
    }
    clean_source_node = _sanitize_source_node(source_node)
    if clean_source_node is not None:
        entry["source_node"] = clean_source_node
    if active_model is not None:
        entry["active_model"] = redact_secrets(str(active_model).strip())[:100]
    if skill_refs is not None:
        refs_clean: List[str] = []
        seen_refs: set[str] = set()
        for ref in skill_refs:
            r = redact_secrets(str(ref or "").strip())[:64]
            if r and r not in seen_refs:
                seen_refs.add(r)
                refs_clean.append(r)
                if len(refs_clean) >= MAX_GAP_SKILL_REFS:
                    break
        entry["skill_refs"] = refs_clean
    if hardware_tier is not None and isinstance(hardware_tier, int) and not isinstance(hardware_tier, bool):
        entry["hardware_tier"] = int(hardware_tier)
    if extra:
        entry["extra"] = redact_secrets_in_obj(extra)

    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(target), flags, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=True) + "\n")
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass
        return target
    except OSError:
        return None


def read_knowledge_gaps(gaps_file: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
    """Reads recent recorded knowledge-gap entries from the JSONL ledger."""
    target = resolve_knowledge_gaps_path(gaps_file)
    if not target.is_file():
        return []
    entries: List[Dict[str, Any]] = []
    try:
        with open(target, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    entries.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    except OSError:
        return []
    return entries[-limit:] if limit > 0 else entries
