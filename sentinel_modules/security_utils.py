"""
Security helper utilities for Sentinel Stack:
- Command safety validator for AI Advisor recommendations (`apply-advice` & auto-execute)
- Prompt-injection framing for untrusted log lines
- Dot-path nested configuration rule updater
- Root-aware privileged command builder (avoids redundant `sudo` when euid == 0)
"""

from __future__ import annotations

import os
import re
import shlex
from typing import Any, Dict, List, Tuple


# Shell operators that shlex.split does not safely execute and that enable command chaining
FORBIDDEN_SHELL_TOKENS = ("|", "&&", "||", ";", "`", "$(", ">", "<", "\n", "\r")

# Commands/binaries blocked from automated or unreviewed AI Advisor remediation
DANGEROUS_BINARIES = {
    "mkfs",
    "dd",
    "shred",
    "wipefs",
    "fdisk",
    "parted",
    "curl",
    "wget",
    "nc",
    "ncat",
    "netcat",
    "socat",
    "useradd",
    "usermod",
    "userdel",
    "passwd",
    "chpasswd",
    "visudo",
    "insmod",
    "rmmod",
    "modprobe",
    "shutdown",
    "reboot",
    "poweroff",
    "init",
}

DANGEROUS_PATTERNS = (
    re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f?\s+/(\s|$|\*)"),
    re.compile(r"\bchmod\s+([0-7]*777|\+s)\b"),
    re.compile(r"\b(bash|sh|dash|zsh|python3?|perl|ruby|php)\s+-[ce]\b"),
    re.compile(r":\(\)\s*\{"),  # fork bomb
    re.compile(r"/dev/(sd[a-z]|nvme\d|mem|kmem)"),
)


def privileged_cmd(command: List[str]) -> List[str]:
    """Prepends `sudo` only when the current process is not already running as root."""
    if not command:
        return []
    if command[0] == "sudo":
        return command[1:] if os.geteuid() == 0 else command
    return command if os.geteuid() == 0 else ["sudo"] + command


def validate_remediation_command(cmd_str: str) -> Tuple[bool, List[str], str]:
    """
    Validates an AI-suggested shell command before execution.
    Returns (is_safe, parsed_argv, reason).
    """
    if not isinstance(cmd_str, str) or not cmd_str.strip():
        return False, [], "Empty command string."

    raw = cmd_str.strip()
    for token in FORBIDDEN_SHELL_TOKENS:
        if token in raw:
            return False, [], f"Forbidden shell metacharacter '{token}' in command: {raw}"

    for pattern in DANGEROUS_PATTERNS:
        if pattern.search(raw):
            return False, [], f"Blocked high-risk command pattern: {raw}"

    try:
        parts = shlex.split(raw)
    except ValueError as exc:
        return False, [], f"Invalid shell quoting: {exc}"

    if not parts:
        return False, [], "Parsed command is empty."

    idx = 0
    if parts[0] == "sudo":
        idx = 1
        while idx < len(parts) and parts[idx].startswith("-"):
            idx += 1
    if idx >= len(parts):
        return False, [], "Command contains sudo without executable."

    binary = os.path.basename(parts[idx])
    if binary in DANGEROUS_BINARIES or binary.startswith("mkfs."):
        return False, [], f"Blocked high-risk binary '{binary}' in remediation command."

    return True, parts, "OK"


def wrap_untrusted_logs(journal_lines: str, max_chars: int = 2400) -> str:
    """
    Sanitizes and wraps raw journald / audit logs so untrusted log strings cannot
    masquerade as instructions to the LLM advisor.
    """
    cleaned = (journal_lines or "").replace("\x00", "")
    # Neutralize attempts to break out of the untrusted data tag
    cleaned = cleaned.replace("</UNTRUSTED_SYSTEM_LOGS>", "[/UNTRUSTED_SYSTEM_LOGS]")
    if len(cleaned) > max_chars:
        cleaned = cleaned[-max_chars:]
    return (
        "<UNTRUSTED_SYSTEM_LOGS>\n"
        f"{cleaned}\n"
        "</UNTRUSTED_SYSTEM_LOGS>"
    )


def set_nested_config_value(config: Dict[str, Any], section: str, key: str, value: Any) -> Tuple[bool, str]:
    """
    Updates a configuration value supporting both top-level sections and dot-separated
    nested paths (e.g. section='local_sentinel.process_guard', key='max_cpu_percent').
    Refuses to invent unknown root-level top sections.
    """
    allowed_roots = {
        "global",
        "local_sentinel",
        "kernel_edr",
        "alerting",
        "website_sentinel",
        "network_sentinel",
        "ai_advisor",
    }
    section_parts = [p for p in str(section).split(".") if p]
    if not section_parts or section_parts[0] not in allowed_roots:
        return False, f"Invalid or unknown top-level config section '{section}'."

    target: Dict[str, Any] = config
    for part in section_parts:
        nxt = target.get(part)
        if nxt is None:
            nxt = {}
            target[part] = nxt
        elif not isinstance(nxt, dict):
            return False, f"Config path '{section}' collides with non-dict key '{part}'."
        target = nxt

    key_parts = [p for p in str(key).split(".") if p]
    if not key_parts:
        return False, "Empty config key."

    for part in key_parts[:-1]:
        nxt = target.get(part)
        if nxt is None:
            nxt = {}
            target[part] = nxt
        elif not isinstance(nxt, dict):
            return False, f"Config key path '{key}' collides with non-dict key '{part}'."
        target = nxt

    target[key_parts[-1]] = value
    return True, f"[{section}] {key} = {value!r}"
