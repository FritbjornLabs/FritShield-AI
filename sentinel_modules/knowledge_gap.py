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

CANONICAL_SYSTEM_GAPS_FILE = Path("/var/lib/sentinel-healer/knowledge_gaps.jsonl")
DEFAULT_USER_GAPS_FILE = Path("~/.local/state/sentinel-healer/knowledge_gaps.jsonl")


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
    model: str = "gemma4-fast",
    anomaly_code: str = "",
    component: str = "",
    avoided_guess: Optional[str] = None,
    attempted_action: Optional[str] = None,
    recommended_skill_update: Optional[str] = None,
    extra: Optional[Dict[str, Any]] = None,
    gaps_file: Optional[str] = None,
) -> Optional[Path]:
    """Appends a structured knowledge-gap record to the JSONL ledger."""
    target = resolve_knowledge_gaps_path(gaps_file)
    entry: Dict[str, Any] = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "source": str(source).strip() or "unknown",
        "model": str(model).strip() or "unknown",
        "topic": str(topic).strip()[:200],
        "what_was_unknown": str(what_was_unknown).strip()[:500],
        "anomaly_code": str(anomaly_code).strip(),
        "component": str(component).strip(),
        "avoided_guess": str(avoided_guess).strip()[:300] if avoided_guess else None,
        "attempted_action": str(attempted_action).strip()[:300] if attempted_action else None,
        "recommended_skill_update": (
            str(recommended_skill_update).strip()[:400] if recommended_skill_update else None
        ),
    }
    if extra:
        entry["extra"] = extra

    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        with open(target, "a", encoding="utf-8") as fh:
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
