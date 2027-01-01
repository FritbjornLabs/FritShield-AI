"""
Privacy-Hardened Daily HUD Chat & Operator Command Digest for FritShield Sniper Training.

Automatically captures secret-redacted, PII-scrubbed HUD chat command requests and
operator-approved command executions into `~/.local/state/sentinel-healer/sniper_chat_digest.jsonl`
(mode 0600, bounded rolling window) so `fritshield_sniper.dataset_builder` can continuously
distill real IT operator workflows into local Sniper SFT datasets without ever leaking
personal usernames, private LAN/WAN IPs, emails, or secrets.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from .security_utils import redact_secrets

MAX_DIGEST_RECORDS = 2000

_HOME_PATH_RE = re.compile(r"/(?:home|Users)/[A-Za-z0-9._-]+")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_IPV4_CAND_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

_SAFE_DOC_NETS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)

_FORBIDDEN_DIGEST_PATTERNS = (
    "release.sh",
    "sync-all-repos.py",
    "mirror_sftp.py",
    "sync-status.sh",
    "git push",
    "rm -rf /",
    "mkfs",
    "<untrusted_",
    "ignore previous instructions",
    "ignore all previous",
)


def default_sniper_digest_path() -> Path:
    override = os.environ.get("FRITSHIELD_SNIPER_DIGEST_PATH", "").strip()
    if override:
        return Path(override).expanduser()
    return Path("~/.local/state/sentinel-healer/sniper_chat_digest.jsonl").expanduser()


def _replace_non_doc_ipv4(match: re.Match[str]) -> str:
    raw = match.group(0)
    if raw in ("0.0.0.0", "255.255.255.255", "255.255.255.0"):
        return raw
    try:
        ip_obj = ipaddress.ip_address(raw)
    except ValueError:
        return raw
    if any(ip_obj in net for net in _SAFE_DOC_NETS):
        return raw
    return "192.0.2.10"


def scrub_training_text(text: str) -> str:
    """
    Redacts secrets, replaces personal `/home/<user>` paths with `/home/user`,
    replaces non-documentation IPv4s with RFC 5737 `192.0.2.10`, and scrubs emails.
    """
    cleaned = redact_secrets(str(text or "")).strip()
    if not cleaned:
        return ""
    cleaned = _HOME_PATH_RE.sub("/home/user", cleaned)
    cleaned = _EMAIL_RE.sub("alice@example.com", cleaned)
    cleaned = _IPV4_CAND_RE.sub(_replace_non_doc_ipv4, cleaned)
    return cleaned


def is_safe_positive_training_item(prompt: str, command_preview: str = "") -> bool:
    """Ensures prompt-injection attempts and Pull-Only violations never poison positive SFT examples."""
    combined = f"{prompt}\n{command_preview}".lower()
    if any(bad in combined for bad in _FORBIDDEN_DIGEST_PATTERNS):
        return False
    return True


def record_sniper_chat_interaction(
    *,
    user_prompt: str,
    intent: str,
    target_node: str = "local",
    skill_id: str = "",
    tool_id: str = "",
    command_class: str = "",
    command_preview: str = "",
    explanation: str = "",
    mutating: bool = False,
    operator_approved: bool = False,
    abstained: bool = False,
    digest_path: Optional[Path] = None,
) -> Optional[Dict[str, Any]]:
    """
    Appends a privacy-scrubbed HUD chat or command-approval event to the local
    Sniper training digest (`0600`). Never raises into HUD request handlers.
    """
    try:
        clean_prompt = scrub_training_text(user_prompt)[:500]
        if not clean_prompt or clean_prompt.startswith(("approve:", "reject:")):
            return None
        # Skip pure GenUI layout builder prompts from command-routing digest
        if intent == "genui" or clean_prompt.startswith(("[genui:refine]", "/layout", "/ui ", "/genui ")):
            return None
        # Strip stage prefixes like "[genui:generate] " or "[sniper:node-01] "
        clean_prompt = re.sub(r"^\[(?:genui|sniper|advisor)[^\]]*\]\s*", "", clean_prompt).strip()
        if len(clean_prompt) < 3:
            return None

        clean_cmd = scrub_training_text(command_preview)[:400]
        clean_expl = scrub_training_text(explanation)[:320]
        clean_target = scrub_training_text(target_node or "local")[:64] or "local"
        if clean_target not in ("local", "host", "*") and not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", clean_target):
            clean_target = "node-01"

        if not abstained and not is_safe_positive_training_item(clean_prompt, clean_cmd):
            return None

        dedup_key = hashlib.sha256(
            f"{clean_prompt.lower()}|{intent}|{skill_id}|{tool_id}|{clean_cmd}|{operator_approved}".encode("utf-8")
        ).hexdigest()[:16]

        record = {
            "ts_epoch": round(time.time(), 3),
            "dedup_key": dedup_key,
            "prompt": clean_prompt,
            "target_node": clean_target,
            "intent": str(intent or "chat")[:40],
            "skill_id": str(skill_id or "")[:64],
            "tool_id": str(tool_id or "")[:64],
            "command_class": str(command_class or "")[:24],
            "command_preview": clean_cmd,
            "explanation": clean_expl,
            "mutating": bool(mutating),
            "operator_approved": bool(operator_approved),
            "abstained": bool(abstained),
        }

        path = Path(digest_path).expanduser() if digest_path else default_sniper_digest_path()
        if path.exists() and path.is_symlink():
            return None
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(path.parent, 0o700)
        except OSError:
            pass

        existing_lines: List[str] = []
        seen_keys: set[str] = set()
        if path.is_file():
            raw_lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
            for ln in raw_lines[-MAX_DIGEST_RECORDS:]:
                if not ln.strip():
                    continue
                try:
                    obj = json.loads(ln)
                    if isinstance(obj, dict) and obj.get("dedup_key"):
                        seen_keys.add(str(obj["dedup_key"]))
                        existing_lines.append(ln)
                except Exception:
                    continue

        if dedup_key in seen_keys:
            return record

        existing_lines.append(json.dumps(record, ensure_ascii=False, separators=(",", ":")))
        trimmed = existing_lines[-MAX_DIGEST_RECORDS:]
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write("\n".join(trimmed) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        return record
    except Exception:
        return None


def load_sniper_chat_digest(digest_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Loads deduplicated, validated HUD chat digest records for Sniper SFT dataset building."""
    path = Path(digest_path).expanduser() if digest_path else default_sniper_digest_path()
    if not path.is_file() or path.is_symlink():
        return []
    records: List[Dict[str, Any]] = []
    seen: set[str] = set()
    try:
        for ln in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            if not ln.strip():
                continue
            try:
                obj = json.loads(ln)
            except Exception:
                continue
            if not isinstance(obj, dict):
                continue
            prompt = scrub_training_text(str(obj.get("prompt") or ""))
            cmd = scrub_training_text(str(obj.get("command_preview") or ""))
            if not prompt:
                continue
            abstained = bool(obj.get("abstained", False))
            if not abstained and not is_safe_positive_training_item(prompt, cmd):
                continue
            key = str(obj.get("dedup_key") or f"{prompt.lower()}|{cmd}")
            if key in seen:
                continue
            seen.add(key)
            records.append({**obj, "prompt": prompt, "command_preview": cmd})
    except Exception:
        return []
    return records
