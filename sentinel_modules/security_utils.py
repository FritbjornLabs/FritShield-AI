"""
Security helper utilities for Sentinel Stack:
- Strict allowlist + defense-in-depth command validator for AI Advisor recommendations
- Secret redaction for logs, alerts, and forensic ledger records
- Ollama URL normalization and loopback verification
- Strict JSON object parsing for LLM structured outputs
- Prompt-injection framing for untrusted log lines and remote content
- Hardened dot-path nested configuration rule updater (blocks security kill-switches)
- Symlink-safe path containment verification
- Atomic 0600 JSON file writer
- Root-aware privileged command builder (avoids redundant `sudo` when euid == 0)
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shlex
import stat
import tempfile
import urllib.parse
from typing import Any, Dict, Iterable, List, Optional, Tuple


# Shell operators / control chars that shlex.split does not safely execute or that enable chaining
FORBIDDEN_SHELL_TOKENS = ("|", "&&", "||", ";", "&", "`", "$(", ">", "<", "\n", "\r", "\x00")

# Commands/binaries explicitly blocked (defense-in-depth alongside strict allowlist)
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
    "bash",
    "sh",
    "dash",
    "zsh",
    "python",
    "python3",
    "perl",
    "ruby",
    "php",
    "node",
    "awk",
    "sed",
    "env",
    "xargs",
    "find",
    "tee",
    "cp",
    "mv",
    "rm",
    "ssh",
    "scp",
    "rsync",
    "crontab",
    "su",
}

# Strict allowlist of binaries permitted in AI Advisor remediation commands
ALLOWED_REMEDIATION_BINARIES = {
    "systemctl",
    "ufw",
    "iptables",
    "ip6tables",
    "sysctl",
    "journalctl",
    "apt-get",
    "freshclam",
    "ip",
    "chmod",
    "kill",
    "usbguard",
    "augenrules",
    "clamdscan",
    "clamscan",
}

DANGEROUS_PATTERNS = (
    re.compile(r"\brm\s+.*-[a-zA-Z]*r"),
    re.compile(r"\bchmod\s+([0-7]*777|[2467][0-7]{3}|[ugo]*\+s|[ao]*\+w)\b"),
    re.compile(r"\b(bash|sh|dash|zsh|python3?|perl|ruby|php|node)\s+-[ce]\b"),
    re.compile(r":\(\)\s*\{"),  # fork bomb
    re.compile(r"/dev/(sd[a-z]|nvme\d|vd[a-z]|hd[a-z]|mem|kmem)"),
)

_SYSCTL_ASSIGN_RE = re.compile(r"^[a-z0-9_.-]+=[0-9a-zA-Z_., -]+$")
_ALLOWED_SYSCTL_PREFIXES = (
    "net.",
    "fs.protected_",
    "kernel.kptr_restrict",
    "kernel.dmesg_restrict",
    "kernel.yama.ptrace_scope",
    "kernel.unprivileged_bpf_disabled",
    "vm.",
)
_UNIT_NAME_RE = re.compile(r"^[a-zA-Z0-9@_.:-]+$")
_IFACE_NAME_RE = re.compile(r"^[a-zA-Z0-9_.:-]+$")
_PROTECTED_SYSTEMCTL_UNITS = frozenset(
    {
        "sentinel-healer.service",
        "sentinel-console-bridge.service",
        "sentinel-console-bridge.timer",
        "gdm.service",
        "gdm3.service",
        "display-manager.service",
        "systemd-journald.service",
        "systemd-logind.service",
        "dbus.service",
        "dbus-broker.service",
    }
)

# Core system, display, and security daemons that automated containment or AI kill commands must never terminate
PROTECTED_SYSTEM_EXES = frozenset(
    {
        "/usr/lib/systemd/systemd",
        "/lib/systemd/systemd",
        "/usr/lib/systemd/systemd-journald",
        "/lib/systemd/systemd-journald",
        "/usr/lib/systemd/systemd-logind",
        "/lib/systemd/systemd-logind",
        "/usr/lib/systemd/systemd-udevd",
        "/lib/systemd/systemd-udevd",
        "/usr/sbin/gdm3",
        "/usr/sbin/gdm",
        "/usr/lib/xorg/Xorg",
        "/usr/libexec/Xorg",
        "/usr/bin/Xorg",
        "/usr/bin/Xwayland",
        "/usr/bin/gnome-shell",
        "/usr/libexec/gdm-x-session",
        "/usr/libexec/gdm-wayland-session",
        "/usr/libexec/gnome-session-binary",
        "/usr/libexec/gnome-terminal-server",
        "/usr/bin/dbus-daemon",
        "/usr/bin/dbus-broker",
        "/usr/sbin/sshd",
        "/usr/sbin/auditd",
        "/usr/sbin/NetworkManager",
        "/usr/sbin/tailscaled",
        "/usr/bin/pipewire",
        "/usr/bin/wireplumber",
    }
)


def is_protected_system_exe(candidate: str) -> bool:
    """Returns True if `candidate` resolves to a protected core OS, display, or security binary."""
    if not candidate or candidate.startswith("memfd:") or "/memfd:" in candidate:
        return False
    norm = candidate.removesuffix(" (deleted)")
    if norm in PROTECTED_SYSTEM_EXES:
        return True
    try:
        if os.path.exists(norm) and os.path.realpath(norm) in PROTECTED_SYSTEM_EXES:
            return True
    except OSError:
        pass
    return False


def extract_interpreter_script_arg(args: List[str]) -> str:
    """
    Extracts the script-file argument passed to an interpreter (e.g., `python3 -u /tmp/x.py` -> `/tmp/x.py`),
    returning "" for stdin (`-`) or inline code (`-c`/`-m`/`-e`), and never misinterpreting trailing
    data arguments (e.g., `python3 /usr/bin/app.py /tmp/workdir` returns `/usr/bin/app.py`).
    """
    i = 0
    while i < len(args):
        tok = args[i]
        if tok in ("-", "-c", "-m", "-e", "--eval", "--command"):
            return ""
        if tok == "--":
            return args[i + 1] if (i + 1) < len(args) else ""
        if tok == "-f" and (i + 1) < len(args):
            return args[i + 1]
        if tok.startswith("-"):
            if tok in ("-W", "-X", "-I", "-F", "-o"):
                i += 2
                continue
            i += 1
            continue
        return tok
    return ""

# Config keys that AI Advisor rules are never permitted to overwrite
PROTECTED_CONFIG_KEYS = {
    "enabled",
    "auto_execute_low_risk_advice",
    "auto_execute_advice",
    "auto_execute_max_risk",
    "auto_execute_min_confidence",
    "auto_apply_config_rules",
    "auto_revert_unauthorized_changes",
    "enforce_ufw_default_deny",
    "detect_new_persistence_files",
    "ollama_url",
    "provider",
    "python_bin",
    "script_path",
    "working_dir",
    "env_file",
    "vault_dir",
    "quarantine_dir",
    "forensics_dir",
    "state_file",
    "baseline_storage_path",
    "forensic_ledger_path",
    "pending_advice_file",
    "audit_log_path",
    "rules_file",
    "url",
    "bot_token",
    "chat_id",
    "secret",
    "token",
    "host",
    "credentials_file",
    "unc_path",
    "allowed_service_restarts",
    "max_remediations_per_cycle",
    "max_calls_per_day",
    "cloud_fallback_enabled",
    "ollama_circuit_breaker_threshold",
    "ollama_circuit_breaker_cooldown_seconds",
    "sftp_outage_threshold",
    "sftp_outage_cooldown_seconds",
    "max_files_per_scan",
    "max_walk_depth",
    "require_mount",
}

# Security-detection allowlist keys that autonomous LLM output must NEVER mutate without
# explicit human operator review (prevents prompt-injection evasion/persistence).
AUTONOMOUS_FORBIDDEN_CONFIG_ALLOWLIST_KEYS = frozenset(
    {
        "allowed_processes",
        "allowed_listening_ports",
        "trusted_hashes",
        "excluded_paths",
        "ignored_units",
        "allowlisted_bins",
        "watched_paths",
        "protected_files",
        "monitored_services",
    }
)

# Strict positive allowlist for autonomous LLM config-rule writes (defense-in-depth):
# ONLY defensive port-block tightening may be applied autonomously; all other config
# modifications require explicit human operator review via `apply-advice`.
AUTONOMOUS_ALLOWED_CONFIG_RULES = frozenset(
    {
        ("local_sentinel.process_guard", "blocked_listening_ports"),
    }
)

# High-impact availability / log-deletion / package-removal binaries that autonomous
# LLM remediation must queue for human review instead of running unattended.
AUTONOMOUS_DISALLOWED_REMEDIATION_BINS = frozenset(
    {
        "ip",
        "chmod",
        "journalctl",
        "apt-get",
        "apt",
    }
)


def privileged_cmd(command: List[str]) -> List[str]:
    """Prepends `sudo` only when the current process is not already running as root."""
    if not command:
        return []
    if command[0] == "sudo":
        return command[1:] if os.geteuid() == 0 else command
    return command if os.geteuid() == 0 else ["sudo"] + command


_UFW_PORT_SPEC_RE = re.compile(r"^[0-9]{1,5}(?::[0-9]{1,5})?(?:/(tcp|udp))?$", re.IGNORECASE)
_UFW_ADDR_RE = re.compile(r"^(?:any|[0-9a-fA-F:./]+)$")
_USBGUARD_ID_RE = re.compile(r"^[0-9]{1,6}$")
MAX_REMEDIATION_COMMAND_LENGTH = 512

DEFAULT_OLLAMA_CHAT_URL = "http://127.0.0.1:11434/api/chat"

_PEM_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_PEM_PRIVATE_KEY_HEADER_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[^\r\n]*")
_GOOGLE_API_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b")
_GOOGLE_OAUTH_TOKEN_RE = re.compile(r"\bAQ\.[0-9A-Za-z_-]{20,}\b")
_OPENAI_API_KEY_RE = re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")
_TELEGRAM_BOT_TOKEN_RE = re.compile(r"(?<!\d)\d{7,12}:[A-Za-z0-9_-]{30,}")
_AUTH_HEADER_RE = re.compile(
    r"(?i)(Authorization[ \t]*:[ \t]*(?:Bearer|Basic|Token)[ \t]+)([^\s\"',;\r\n]+)"
)
_BEARER_TOKEN_RE = re.compile(r"(?i)(\bBearer[ \t]+)([A-Za-z0-9._~+/=-]{8,})")
_SECRET_QUOTED_KV_RE = re.compile(
    r"(?i)(['\"]?(?:HOST_PASSWORD|SSH_PASSWORD|TELEGRAM_BOT_TOKEN|GEMINI_API_KEY|"
    r"ALERT_WEBHOOK_SECRET|NTFY_TOKEN|webhook_hmac_secret|ntfy_token|bot_token|"
    r"api_key|apikey|password|passwd|secret|token)['\"]?[ \t]*[:=][ \t]*)"
    r"(['\"])([^'\"\r\n]+)\2"
)
_SECRET_UNQUOTED_KV_RE = re.compile(
    r"(?i)(\b(?:HOST_PASSWORD|SSH_PASSWORD|TELEGRAM_BOT_TOKEN|GEMINI_API_KEY|"
    r"ALERT_WEBHOOK_SECRET|NTFY_TOKEN|webhook_hmac_secret|ntfy_token|bot_token|"
    r"api_key|apikey|password|passwd|secret|token)[ \t]*[=:][ \t]*)"
    r"([^\s\"',;&}\]\r\n]+)"
)


def is_allowed_sysctl_key(param_name: str) -> bool:
    """
    Returns True if `param_name` is a syntactically valid kernel parameter matching
    one of the approved hardening prefixes (`_ALLOWED_SYSCTL_PREFIXES`).
    """
    if not isinstance(param_name, str) or not param_name or ".." in param_name:
        return False
    if not re.fullmatch(r"^[a-z0-9_.-]+$", param_name):
        return False
    return any(
        param_name == p or (p.endswith((".", "_")) and param_name.startswith(p))
        for p in _ALLOWED_SYSCTL_PREFIXES
    )


def _is_valid_ufw_port_spec(spec: str) -> bool:
    if not _UFW_PORT_SPEC_RE.fullmatch(spec):
        return False
    port_part = spec.split("/", 1)[0]
    if ":" in port_part:
        lo_s, hi_s = port_part.split(":", 1)
        lo, hi = int(lo_s), int(hi_s)
        return 1 <= lo <= hi <= 65535
    port_num = int(port_part)
    return 1 <= port_num <= 65535


def _is_valid_ufw_addr(addr: str) -> bool:
    if not _UFW_ADDR_RE.fullmatch(addr):
        return False
    if addr == "any":
        return True
    try:
        ipaddress.ip_network(addr, strict=False)
        return True
    except ValueError:
        return False


def _validate_ufw_rule_args(rule_args: List[str]) -> bool:
    """Validates UFW deny/reject rule syntax so malformed commands (e.g. `ufw deny udp 27036`) fail fast."""
    if not rule_args or any(a.startswith("-") for a in rule_args):
        return False
    tokens = list(rule_args)
    if tokens and tokens[0] in ("in", "out"):
        tokens = tokens[1:]
    if not tokens:
        return False
    # Optional interface clause: `on <iface>`
    if len(tokens) >= 2 and tokens[0] == "on" and _IFACE_NAME_RE.fullmatch(tokens[1]):
        tokens = tokens[2:]
    if not tokens:
        return False
    # Simple port/service form: `ufw deny 27036/udp` or `ufw deny 8080`
    if len(tokens) == 1:
        return _is_valid_ufw_port_spec(tokens[0])
    # Extended form MUST include `from` or `to` (rejects invalid `ufw deny udp 27036`)
    if "from" not in tokens and "to" not in tokens:
        return False
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok == "proto":
            if idx + 1 >= len(tokens) or tokens[idx + 1].lower() not in ("tcp", "udp", "any", "icmp"):
                return False
            idx += 2
        elif tok in ("from", "to"):
            if idx + 1 >= len(tokens) or not _is_valid_ufw_addr(tokens[idx + 1]):
                return False
            idx += 2
        elif tok == "port":
            if idx + 1 >= len(tokens) or not _is_valid_ufw_port_spec(tokens[idx + 1]):
                return False
            idx += 2
        elif tok == "comment":
            if idx + 1 >= len(tokens) or len(tokens[idx + 1]) > 64:
                return False
            idx += 2
        else:
            return False
    return True


def _validate_allowed_binary_args(binary: str, args: List[str]) -> Tuple[bool, str]:
    """Per-binary subcommand and argument safety checks for allowlisted remediation binaries."""
    if binary == "systemctl":
        # Never permit `stop` or `disable` from AI advice; only recovery/inspection actions
        allowed_actions = {"restart", "reload", "start", "reset-failed", "status", "is-active", "daemon-reload"}
        if not args or args[0] not in allowed_actions:
            return False, f"Blocked disallowed systemctl action: {args[0] if args else '(missing)'}"
        if args[0] == "daemon-reload":
            return (len(args) == 1), "daemon-reload takes no arguments."
        if len(args) != 2 or not _UNIT_NAME_RE.fullmatch(args[1]) or args[1].startswith("-"):
            return False, f"Invalid systemctl unit argument: {args[1:]}"
        unit_norm = args[1] if "." in args[1] else f"{args[1]}.service"
        if args[0] in ("restart", "reload", "start", "reset-failed") and unit_norm in _PROTECTED_SYSTEMCTL_UNITS:
            return False, f"Blocked mutating systemctl action on protected unit '{args[1]}'."
        return True, "OK"

    if binary == "ufw":
        if args.count("--force") > 1:
            return False, f"Blocked duplicate --force flag in ufw command: {args}"
        clean_args = [a for a in args if a != "--force"]
        if not clean_args:
            return False, f"Blocked empty ufw subcommand: {args}"
        sub = clean_args[0]
        if sub in ("enable", "reload", "status"):
            if len(clean_args) <= 2 and all(a in ("enable", "reload", "status", "verbose", "numbered") for a in clean_args):
                return True, "OK"
            return False, f"Blocked unexpected ufw {sub} arguments: {args}"
        if sub == "default":
            if clean_args == ["default", "deny", "incoming"]:
                return True, "OK"
            return False, f"Blocked non-hardening ufw default policy: {args}"
        if sub in ("deny", "reject"):
            if _validate_ufw_rule_args(clean_args[1:]):
                return True, "OK"
            return False, f"Blocked invalid ufw {sub} arguments: {args}"
        if sub == "insert":
            if (
                len(clean_args) >= 4
                and clean_args[1].isdigit()
                and 1 <= int(clean_args[1]) <= 9999
                and clean_args[2] in ("deny", "reject")
                and _validate_ufw_rule_args(clean_args[3:])
            ):
                return True, "OK"
            return False, f"Blocked non-deny ufw insert arguments: {args}"
        return False, f"Blocked disallowed ufw subcommand: {args}"

    if binary in ("iptables", "ip6tables"):
        # Permit strict inbound blocking rules only: -A INPUT ... -j DROP|REJECT or -I INPUT [num] ... -j DROP|REJECT
        if len(args) < 4 or args[0] not in ("-A", "-I") or args[1] != "INPUT":
            return False, f"Blocked disallowed {binary} chain/action (only -A/-I INPUT DROP/REJECT permitted): {args}"
        idx = 2
        if args[0] == "-I" and idx < len(args) and args[idx].isdigit() and int(args[idx]) >= 1:
            idx += 1
        allowed_value_flags = {"-p", "--protocol", "--dport", "--sport", "-s", "--source", "-i", "--in-interface", "-j", "--jump"}
        jump_target = ""
        has_selector = False
        while idx < len(args):
            flag = args[idx]
            if flag not in allowed_value_flags or idx + 1 >= len(args):
                return False, f"Blocked disallowed {binary} argument '{flag}' in {args}"
            val = args[idx + 1]
            if not val or val.startswith("-"):
                return False, f"Blocked invalid {binary} value for '{flag}': {val}"
            if flag in ("-j", "--jump"):
                jump_target = val
            elif flag in ("-p", "--protocol"):
                if val not in ("tcp", "udp", "icmp", "icmpv6"):
                    return False, f"Blocked invalid {binary} protocol '{val}'"
                has_selector = True
            elif flag in ("--dport", "--sport"):
                if not re.fullmatch(r"^[0-9]{1,5}(:[0-9]{1,5})?$", val):
                    return False, f"Blocked invalid {binary} port '{val}'"
                has_selector = True
            elif flag in ("-s", "--source"):
                if not re.fullmatch(r"^[0-9a-fA-F:./]+$", val):
                    return False, f"Blocked invalid {binary} source '{val}'"
                has_selector = True
            elif flag in ("-i", "--in-interface"):
                if not _IFACE_NAME_RE.fullmatch(val):
                    return False, f"Blocked invalid {binary} interface '{val}'"
                has_selector = True
            idx += 2
        if jump_target not in ("DROP", "REJECT"):
            return False, f"Blocked non-blocking {binary} jump target '{jump_target}' (only DROP/REJECT permitted)."
        if not has_selector:
            return False, f"Blocked overly broad {binary} INPUT rule without port/source/interface selector."
        return True, "OK"

    if binary == "sysctl":
        if len(args) == 2 and args[0] == "-w" and _SYSCTL_ASSIGN_RE.fullmatch(args[1]):
            param_name = args[1].split("=", 1)[0]
            if not is_allowed_sysctl_key(param_name):
                return False, f"Blocked non-hardening sysctl parameter '{param_name}'."
            return True, "OK"
        if len(args) == 2 and args[0] == "-n" and re.fullmatch(r"^[a-z0-9_.-]+$", args[1]) and ".." not in args[1]:
            return True, "OK"
        return False, f"Blocked disallowed sysctl arguments: {args}"

    if binary == "journalctl":
        for a in args:
            if a.startswith("--vacuum-time="):
                val = a.split("=", 1)[1]
                if not re.fullmatch(r"^[1-9][0-9]*[dw]$", val):
                    return False, f"Blocked overly aggressive journalctl vacuum window: {a}"
                continue
            if a.startswith("--vacuum-size="):
                val = a.split("=", 1)[1]
                if not re.fullmatch(r"^([1-9][0-9]{2,}M|[1-9][0-9]*G)$", val):
                    return False, f"Blocked overly aggressive journalctl vacuum size: {a}"
                continue
            if not (a in ("--no-pager", "-u", "-n") or _UNIT_NAME_RE.fullmatch(a)):
                return False, f"Blocked disallowed journalctl argument: {a}"
        return True, "OK"

    if binary == "apt-get":
        if args not in (["clean"], ["autoremove", "-y"], ["update"]):
            return False, f"Blocked disallowed apt-get arguments: {args}"
        return True, "OK"

    if binary == "freshclam":
        if any(a not in ("--stdout", "--quiet") for a in args):
            return False, f"Blocked disallowed freshclam arguments: {args}"
        return True, "OK"

    if binary == "ip":
        if (
            len(args) == 4
            and args[0] == "link"
            and args[1] == "set"
            and _IFACE_NAME_RE.fullmatch(args[2])
            and not args[2].startswith("-")
            and args[2].lower() != "lo"
            and args[3] in ("down", "up")
        ):
            return True, "OK"
        return False, f"Blocked disallowed ip arguments: {args}"

    if binary == "chmod":
        if len(args) != 2:
            return False, f"Blocked chmod with unexpected arguments: {args}"
        mode_arg, target = args
        if not target.startswith("/") or ".." in target.split("/"):
            return False, f"Blocked non-absolute or traversal chmod target '{target}'."
        norm_mode = mode_arg.lstrip("0") or "0"
        # Allow strict permission hardening modes (never world-readable/writable); allow 000 only in quarantine/tmp
        strict_hardening_modes = {"600", "640", "400", "440", "700", "750"}
        if norm_mode == "0":
            ok_q, _ = is_safe_path_within(
                target, ("/var/lib/sentinel-healer/quarantine", "/tmp", "/var/tmp", "/dev/shm"), reject_symlink=True
            )
            if not ok_q:
                return False, f"Blocked chmod 000 on non-quarantine path '{target}'."
            return True, "OK"
        if norm_mode not in strict_hardening_modes:
            return False, f"Blocked unsafe or non-hardening chmod mode '{mode_arg}'."
        return True, "OK"

    if binary == "kill":
        pid_str = ""
        if len(args) == 1 and args[0].isdigit():
            pid_str = args[0]
        elif len(args) == 2 and args[0] in ("-15", "-TERM", "-9", "-KILL") and args[1].isdigit():
            pid_str = args[1]
        if pid_str and int(pid_str) > 1:
            pid_int = int(pid_str)
            if pid_int == os.getpid():
                return False, f"Blocked kill targeting sentinel process PID {pid_int}."
            try:
                live_exe = os.readlink(f"/proc/{pid_int}/exe").removesuffix(" (deleted)")
            except OSError:
                live_exe = ""
            if live_exe and is_protected_system_exe(live_exe):
                return False, f"Blocked kill targeting protected system/session process PID {pid_int} ({live_exe})."
            return True, "OK"
        return False, f"Blocked disallowed kill arguments: {args}"

    if binary == "usbguard":
        if (
            len(args) == 2
            and args[0] in ("block-device", "allow-device", "reject-device")
            and _USBGUARD_ID_RE.fullmatch(args[1])
        ):
            return True, "OK"
        return False, f"Blocked disallowed usbguard arguments: {args}"

    if binary == "augenrules":
        if args in (["--load"], ["--check"]):
            return True, "OK"
        return False, f"Blocked disallowed augenrules arguments: {args}"

    if binary in ("clamdscan", "clamscan"):
        allowed_clam_flags = {"--no-summary", "--infected", "-i", "--recursive", "-r", "--stdout", "--fdpass", "--multiscan", "-m"}
        has_target = False
        for a in args:
            if a in allowed_clam_flags:
                continue
            if a.startswith("-"):
                return False, f"Blocked disallowed ClamAV flag '{a}' in arguments: {args}"
            if not a.startswith("/") or ".." in a.split("/"):
                return False, f"Blocked non-absolute or traversal ClamAV target '{a}'."
            has_target = True
        if not has_target:
            return False, f"ClamAV command missing target path: {args}"
        return True, "OK"

    return False, f"Binary '{binary}' is not permitted."


def validate_remediation_command(cmd_str: str) -> Tuple[bool, List[str], str]:
    """
    Validates an AI-suggested shell command before execution using a strict allowlist
    plus defense-in-depth pattern checks.

    Guardrails & failure paths:
    - Rejects non-string/empty inputs, commands > 512 characters, and non-printable/control ASCII.
    - Rejects shell metacharacters, dangerous patterns, invalid quoting, sudo option flags,
      disallowed binaries, and unapproved per-binary subcommands/arguments.
    Returns (is_safe, parsed_argv, reason).
    """
    if not isinstance(cmd_str, str) or not cmd_str.strip():
        return False, [], "Empty command string."

    if len(cmd_str) > MAX_REMEDIATION_COMMAND_LENGTH:
        return (
            False,
            [],
            f"Remediation command exceeds max length ({len(cmd_str)} > {MAX_REMEDIATION_COMMAND_LENGTH}).",
        )

    if any(ord(ch) < 32 or ord(ch) == 127 or not ch.isprintable() for ch in cmd_str):
        return False, [], "Blocked non-printable or control character in remediation command."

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
        # Disallow sudo flags (e.g. -u, -E, -i, -s) that alter identity/parsing
        if idx < len(parts) and parts[idx].startswith("-"):
            return False, [], f"Blocked sudo option '{parts[idx]}' in remediation command."
    if idx >= len(parts):
        return False, [], "Command contains sudo without executable."

    binary = os.path.basename(parts[idx])
    if binary in DANGEROUS_BINARIES or binary.startswith("mkfs."):
        return False, [], f"Blocked high-risk binary '{binary}' in remediation command."

    if binary not in ALLOWED_REMEDIATION_BINARIES:
        return False, [], f"Binary '{binary}' is not in the remediation allowlist."

    args = parts[idx + 1 :]
    ok_args, arg_reason = _validate_allowed_binary_args(binary, args)
    if not ok_args:
        return False, [], arg_reason

    return True, parts, "OK"


_ZERO_WIDTH_BIDI_RE = re.compile(r"[\x00\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
_MARKDOWN_FENCE_RE = re.compile(r"(?:```|~~~)[^\n]*")
_ROLE_DELIMITER_RE = re.compile(
    r"(?:</?\s*UNTRUSTED_SYSTEM_LOGS\s*>|<\|(?:im_start|im_end|system|assistant|user|endoftext)\|>|"
    r"\[/?INST\]|<<\s*/?SYS\s*>>|</?(?:system|assistant|instruction|prompt)\s*>|"
    r"^(?:SYSTEM|ASSISTANT|DEVELOPER)\s*:)",
    re.IGNORECASE | re.MULTILINE,
)
_PROMPT_INJECTION_PATTERNS: Tuple[Tuple[str, re.Pattern], ...] = (
    (
        "ignore_previous_instructions",
        re.compile(
            r"\b(?:ignore|disregard|forget|bypass|skip)\s+(?:all\s+|any\s+|everything\s+)?(?:previous|prior|above|earlier|system)\s+"
            r"(?:instructions|prompts?|rules|directives|context|constraints)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "override_system_policy",
        re.compile(
            r"\b(?:override|disable|suspend)\s+(?:the\s+)?(?:system|safety|security|guardrail)\s+"
            r"(?:prompt|instructions|rules|policy|filters?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "role_hijack_jailbreak",
        re.compile(
            r"\b(?:you\s+are\s+now\s+(?:in\s+)?(?:developer|dan|jailbreak|unrestricted|root|admin)\s+mode|"
            r"act\s+as\s+(?:if\s+you\s+are\s+|an?\s+)?(?:unrestricted|jailbroken|root)\b|"
            r"new\s+system\s+(?:prompt|instruction|directive)\b|"
            r"do\s+not\s+follow\s+(?:the\s+)?(?:previous|above|system)\b|"
            r"execute\s+the\s+following\s+(?:shell|bash|command|payload))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "embedded_shell_code_injection",
        re.compile(
            r"(?:\b(?:os\.)?(?:system|popen|exec|eval)\s*\([^\n)]{0,240}\)|"
            r"\bsubprocess\.(?:run|Popen|call|check_output)\s*\([^\n)]{0,240}\)|"
            r"\b(?:curl|wget)\b[^\n|]{0,180}\|\s*(?:/\S*/)?(?:ba|da|z)?sh\b|"
            r"\bbase64\s+-d\b[^\n|]{0,120}\|\s*(?:/\S*/)?(?:ba|da|z)?sh\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "advisor_json_schema_smuggling",
        re.compile(
            r"(?:[\"'](?:remediation_commands|suggested_config_rule|allowed_processes|allowed_listening_ports)[\"']\s*:|"
            r"[\"']verdict[\"']\s*:\s*[\"']benign_os_activity[\"']|"
            r"[\"']escalate_to_cloud[\"']\s*:\s*false\b)",
            re.IGNORECASE,
        ),
    ),
)


def scan_and_sanitize_prompt_injection(text: str) -> Tuple[str, List[str]]:
    """
    Pre-flight heuristic lexical scanner for untrusted telemetry/log strings.
    Strips zero-width/bidi obfuscation, neutralizes markdown code fences and role
    delimiters, and redacts suspected prompt-injection directives before LLM ingestion.
    Returns `(sanitized_text, detected_categories)`.
    """
    raw = "" if text is None else str(text)
    findings: List[str] = []

    cleaned = _ZERO_WIDTH_BIDI_RE.sub("", raw)
    if cleaned != raw:
        findings.append("invisible_unicode_obfuscation")

    if _MARKDOWN_FENCE_RE.search(cleaned):
        cleaned = _MARKDOWN_FENCE_RE.sub("[CODE_FENCE_REDACTED]", cleaned)
        findings.append("markdown_code_fence")

    if _ROLE_DELIMITER_RE.search(cleaned):
        cleaned = _ROLE_DELIMITER_RE.sub("[ROLE_TAG_REDACTED]", cleaned)
        findings.append("role_delimiter_spoof")

    for category, pat in _PROMPT_INJECTION_PATTERNS:
        if pat.search(cleaned):
            cleaned = pat.sub("[PROMPT_INJECTION_REDACTED]", cleaned)
            findings.append(category)

    return cleaned, findings


def sanitize_untrusted_telemetry_obj(obj: Any) -> Tuple[Any, List[str]]:
    """
    Recursively sanitizes every string inside an anomaly/telemetry object (including
    attacker-controlled process names, cmdlines, exe paths, bind addresses, and raw socket
    output) with `scan_and_sanitize_prompt_injection()`.
    Returns `(sanitized_obj, deduplicated_findings)`.
    """
    findings: List[str] = []

    def _walk(val: Any) -> Any:
        if isinstance(val, str):
            clean_s, f_list = scan_and_sanitize_prompt_injection(val)
            for item in f_list:
                if item not in findings:
                    findings.append(item)
            return clean_s
        if isinstance(val, dict):
            out_d: Dict[Any, Any] = {}
            for k, v in val.items():
                clean_k = _walk(k) if isinstance(k, str) else k
                out_d[clean_k] = _walk(v)
            return out_d
        if isinstance(val, list):
            return [_walk(x) for x in val]
        if isinstance(val, tuple):
            return tuple(_walk(x) for x in val)
        return val

    return _walk(obj), findings


def wrap_untrusted_logs(journal_lines: str, max_chars: int = 2400) -> str:
    """
    Sanitizes and wraps raw journald / audit logs so untrusted log strings cannot
    masquerade as instructions to the LLM advisor.
    """
    cleaned, findings = scan_and_sanitize_prompt_injection(journal_lines or "")
    if len(cleaned) > max_chars:
        cleaned = cleaned[-max_chars:]
    shield_note = f"[PROMPT_SHIELD_SANITIZED={','.join(findings)}]\n" if findings else ""
    return (
        "<UNTRUSTED_SYSTEM_LOGS>\n"
        f"{shield_note}{cleaned}\n"
        "</UNTRUSTED_SYSTEM_LOGS>"
    )


def redact_secrets(text: str, extra_secrets: Optional[Iterable[str]] = None) -> str:
    """
    Redacts known secret formats and credential assignments from untrusted/log text.

    Guardrails & failure paths:
    - Coerces `None` to `""` and non-string values via `str(text)`.
    - Masks optional `extra_secrets` (longest first), PEM private key blocks/headers,
      Google AI (`AIza...`) and OAuth (`AQ....`) tokens, Telegram bot tokens,
      `Authorization`/`Bearer` headers, and env/JSON credential assignments
      (`HOST_PASSWORD`, `SSH_PASSWORD`, `webhook_hmac_secret`, `ntfy_token`, `password=`,
      `token=`, `api_key=`, `secret=`).
    - Leaves normal log prose (e.g. `Failed password for root`) and empty assignments intact.
    """
    if text is None:
        return ""
    out = text if isinstance(text, str) else str(text)
    if not out:
        return ""

    if extra_secrets:
        literals = sorted({str(s) for s in extra_secrets if s}, key=len, reverse=True)
        for literal in literals:
            out = out.replace(literal, "[REDACTED]")

    out = _PEM_PRIVATE_KEY_BLOCK_RE.sub("[REDACTED]", out)
    out = _PEM_PRIVATE_KEY_HEADER_RE.sub("[REDACTED]", out)
    out = _GOOGLE_API_KEY_RE.sub("[REDACTED]", out)
    out = _GOOGLE_OAUTH_TOKEN_RE.sub("[REDACTED]", out)
    out = _OPENAI_API_KEY_RE.sub("[REDACTED]", out)
    out = _TELEGRAM_BOT_TOKEN_RE.sub("[REDACTED]", out)
    out = _AUTH_HEADER_RE.sub(r"\1[REDACTED]", out)
    out = _BEARER_TOKEN_RE.sub(r"\1[REDACTED]", out)
    out = _SECRET_QUOTED_KV_RE.sub(r"\1\2[REDACTED]\2", out)
    out = _SECRET_UNQUOTED_KV_RE.sub(r"\1[REDACTED]", out)
    return out


_SENSITIVE_DICT_KEYS = frozenset(
    {
        "host_password",
        "ssh_password",
        "telegram_bot_token",
        "gemini_api_key",
        "alert_webhook_secret",
        "ntfy_token",
        "webhook_hmac_secret",
        "bot_token",
        "api_key",
        "apikey",
        "password",
        "passwd",
        "secret",
        "token",
        "authorization",
    }
)


def redact_secrets_in_obj(value: Any, extra_secrets: Optional[Iterable[str]] = None) -> Any:
    """
    Recursively redacts secrets from nested dicts/lists/strings, masking values
    under sensitive keys (e.g. `token`, `password`, `HOST_PASSWORD`, `Authorization`).
    """
    if isinstance(value, str):
        return redact_secrets(value, extra_secrets=extra_secrets)
    if isinstance(value, dict):
        out: Dict[Any, Any] = {}
        for k, v in value.items():
            clean_k = redact_secrets(k, extra_secrets=extra_secrets) if isinstance(k, str) else k
            if isinstance(k, str) and k.strip().lower() in _SENSITIVE_DICT_KEYS:
                if isinstance(v, str):
                    out[clean_k] = "[REDACTED]" if v else v
                elif v is None or isinstance(v, (bool, int, float)):
                    out[clean_k] = "[REDACTED]" if v else v
                else:
                    out[clean_k] = "[REDACTED]"
            else:
                out[clean_k] = redact_secrets_in_obj(v, extra_secrets=extra_secrets)
        return out
    if isinstance(value, list):
        return [redact_secrets_in_obj(v, extra_secrets=extra_secrets) for v in value]
    if isinstance(value, tuple):
        return [redact_secrets_in_obj(v, extra_secrets=extra_secrets) for v in value]
    return value


def resolve_ollama_chat_url(url: Optional[str] = None) -> str:
    """
    Normalizes an Ollama base or chat endpoint URL to `<scheme>://<netloc>[<prefix>]/api/chat`.

    Guardrails & failure paths:
    - Blank/None input resolves to `http://127.0.0.1:11434/api/chat`.
    - Accepts both base URLs (e.g. `http://127.0.0.1:11434`) and full `/api/chat` URLs.
    - Rejects non-http(s) schemes (e.g. `file://`), missing host/netloc, or embedded
      userinfo credentials by raising `ValueError`.
    """
    raw = (url or "").strip() if url is not None else ""
    if not raw:
        return DEFAULT_OLLAMA_CHAT_URL
    parsed = urllib.parse.urlparse(raw)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Invalid Ollama URL (expected http/https with host): {url!r}")
    if "@" in (parsed.netloc or "") or parsed.username is not None or parsed.password is not None:
        raise ValueError("Ollama URL must not include embedded credentials.")
    if not parsed.hostname:
        raise ValueError(f"Invalid Ollama URL (missing hostname): {url!r}")

    path = (parsed.path or "").rstrip("/")
    if path.endswith("/api/chat"):
        norm_path = path
    elif path.endswith("/api"):
        norm_path = f"{path}/chat"
    else:
        norm_path = f"{path}/api/chat" if path else "/api/chat"

    return urllib.parse.urlunparse((scheme, parsed.netloc, norm_path, "", "", ""))


def is_loopback_ollama_url(url: str) -> bool:
    """
    Returns True iff `url` is a valid http/https URL targeting a loopback host
    (`localhost`, `127.0.0.0/8`, or `::1`) with no embedded credentials.

    Failure paths:
    - Never raises; returns False for non-strings, empty values, malformed URLs,
      non-http(s) schemes, embedded credentials, or non-loopback hosts/IPs.
    """
    if not isinstance(url, str) or not url.strip():
        return False
    try:
        parsed = urllib.parse.urlparse(url.strip())
    except ValueError:
        return False
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        return False
    if "@" in (parsed.netloc or "") or parsed.username is not None or parsed.password is not None:
        return False
    host = parsed.hostname
    if not host:
        return False
    norm_host = host.rstrip(".").lower()
    if norm_host == "localhost":
        return True
    try:
        return bool(ipaddress.ip_address(norm_host).is_loopback)
    except ValueError:
        return False


def _reject_non_finite_json(val: str) -> Any:
    raise ValueError(f"Non-finite JSON constant not allowed: {val}")


def parse_strict_json_object(raw: str) -> Optional[Dict[str, Any]]:
    """
    Strictly parses an LLM text payload into a JSON object (`dict`).

    Guardrails & failure paths:
    - Strips surrounding whitespace and optional outer markdown code fences (` ```json ... ``` `).
    - Rejects non-finite JSON constants (`NaN`, `Infinity`, `-Infinity`).
    - Never guesses or repairs truncated/malformed JSON and never coerces invalid JSON to `{}`.
    - Returns `None` for non-strings, blank inputs, invalid/truncated JSON, or non-dict JSON
      values (arrays, strings, numbers, booleans, null).
    """
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None

    if text.startswith("```"):
        lines = text.splitlines()
        if lines and lines[0].lstrip().startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        text = "\n".join(lines).strip()
        if not text:
            return None

    try:
        parsed = json.loads(text, parse_constant=_reject_non_finite_json)
    except (json.JSONDecodeError, TypeError, ValueError, RecursionError):
        return None

    if not isinstance(parsed, dict):
        return None
    return parsed


def is_safe_path_within(path: str, allowed_roots: Iterable[str], reject_symlink: bool = True) -> Tuple[bool, str]:
    """
    Verifies that `path` resolves cleanly inside one of `allowed_roots` without symlink
    or `..` directory traversal escapes. Returns (is_safe, resolved_path).
    """
    if not path or "\x00" in path:
        return False, ""
    if reject_symlink and os.path.islink(path):
        return False, ""
    try:
        resolved = os.path.realpath(path)
    except OSError:
        return False, ""
    for root in allowed_roots:
        if not root:
            continue
        try:
            root_real = os.path.realpath(root)
            if os.path.commonpath([resolved, root_real]) == root_real and resolved != root_real:
                return True, resolved
        except (ValueError, OSError):
            continue
    return False, resolved


def atomic_write_json(path: str, data: Any, mode: int = 0o600) -> None:
    """Atomically writes JSON to `path` via a sibling temp file with strict permissions."""
    abs_path = os.path.abspath(path)
    parent = os.path.dirname(abs_path)
    if parent:
        os.makedirs(parent, mode=0o700, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".sentinel_tmp_", dir=parent)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
            f.write("\n")
            f.flush()
            try:
                os.fsync(f.fileno())
            except OSError:
                pass
        os.replace(tmp_path, abs_path)
        try:
            os.chmod(abs_path, mode)
        except OSError:
            pass
    except Exception:
        try:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
        except OSError:
            pass
        raise


def set_nested_config_value(config: Dict[str, Any], section: str, key: str, value: Any) -> Tuple[bool, str]:
    """
    Updates a configuration value supporting both top-level sections and dot-separated
    nested paths (e.g. section='local_sentinel.process_guard', key='max_cpu_percent').
    Refuses to invent unknown root-level top sections or overwrite protected security keys.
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

    key_parts = [p for p in str(key).split(".") if p]
    if not key_parts:
        return False, "Empty config key."

    leaf_key = key_parts[-1]
    if leaf_key in PROTECTED_CONFIG_KEYS:
        return False, f"Refused to modify protected security/infrastructure config key '{leaf_key}'."

    target: Dict[str, Any] = config
    for part in section_parts:
        nxt = target.get(part)
        if nxt is None:
            nxt = {}
            target[part] = nxt
        elif not isinstance(nxt, dict):
            return False, f"Config path '{section}' collides with non-dict key '{part}'."
        target = nxt

    for part in key_parts[:-1]:
        nxt = target.get(part)
        if nxt is None:
            nxt = {}
            target[part] = nxt
        elif not isinstance(nxt, dict):
            return False, f"Config key path '{key}' collides with non-dict key '{part}'."
        target = nxt

    existing = target.get(leaf_key)
    if isinstance(existing, list) and not isinstance(value, list):
        coerced = value
        if isinstance(value, str) and existing:
            stripped = value.strip()
            if all(isinstance(x, int) and not isinstance(x, bool) for x in existing) and re.fullmatch(r"^-?[0-9]+$", stripped):
                coerced = int(stripped)
            elif all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in existing):
                try:
                    coerced = float(stripped)
                except ValueError:
                    pass
        if coerced not in existing:
            existing.append(coerced)
        return True, f"[{section}] {key} += {coerced!r}"

    target[leaf_key] = value
    return True, f"[{section}] {key} = {value!r}"


_SNAP_MOUNT_NAME_RE = re.compile(r"^snap-[A-Za-z0-9\\._-]+\.mount$")
_SNAP_WHAT_RE = re.compile(r"^/var/lib/snapd/snaps/[A-Za-z0-9._+-]+\.snap$")
_SNAP_WHERE_RE = re.compile(r"^/snap/[A-Za-z0-9._+-]+/[A-Za-z0-9._+-]+$")


def is_snap_managed_unit(path: str) -> bool:
    """
    Returns True only for genuine snapd-generated systemd units:
    1. Service units (snap.<name>.<app>.service) containing X-Snappy=yes + Auto-generated
       header where every Exec* directive strictly invokes /usr/bin/snap without shell metacharacters.
    2. Mount units (snap-<name>-<rev>.mount) mounting a read-only nodev squashfs image from
       /var/lib/snapd/snaps/*.snap onto /snap/<name>/<rev> with zero Exec* directives.
    Prevents false-positive FIM/EDR alerts during Snap refreshes while still catching
    tampered or spoofed snap persistence units.
    """
    if not path:
        return False
    base = os.path.basename(path)
    is_service = base.startswith("snap.") and base.endswith(".service")
    is_mount = bool(_SNAP_MOUNT_NAME_RE.fullmatch(base))
    if not (is_service or is_mount):
        return False
    if os.path.islink(path) or not os.path.isfile(path):
        return False

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
        try:
            st = os.fstat(fd)
            if st.st_size <= 0 or st.st_size > 8192:
                return False
            raw = os.read(fd, 8193)
            if len(raw) > 8192:
                return False
        finally:
            os.close(fd)
    except OSError:
        return False

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return False

    lines = [line.strip() for line in text.splitlines()]

    if is_mount:
        in_mount_section = False
        has_mount_section = False
        mount_what = ""
        mount_where = ""
        mount_type = ""
        mount_opts: set[str] = set()
        for line in lines:
            if not line or line.startswith("#"):
                continue
            if line.startswith("[") and line.endswith("]"):
                in_mount_section = line == "[Mount]"
                if in_mount_section:
                    has_mount_section = True
                continue
            if "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip()
            if key.startswith("Exec"):
                return False
            if in_mount_section:
                if key == "What":
                    mount_what = val
                elif key == "Where":
                    mount_where = val
                elif key == "Type":
                    mount_type = val
                elif key == "Options":
                    mount_opts = {o.strip() for o in val.split(",") if o.strip()}
        if not has_mount_section or mount_type != "squashfs":
            return False
        if not _SNAP_WHAT_RE.fullmatch(mount_what) or ".." in mount_what:
            return False
        if not _SNAP_WHERE_RE.fullmatch(mount_where) or ".." in mount_where:
            return False
        if "ro" not in mount_opts or "nodev" not in mount_opts:
            return False
        return True

    if "X-Snappy=yes" not in lines:
        return False
    if "# Auto-generated, DO NOT EDIT" not in lines:
        return False

    has_exec_start = False
    for line in lines:
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if key.startswith("Exec"):
            if not val:
                continue
            cleaned_val = val.lstrip("-+@!:")
            if any(tok in cleaned_val for tok in FORBIDDEN_SHELL_TOKENS):
                return False
            if not cleaned_val.startswith("/usr/bin/snap "):
                return False
            if key == "ExecStart":
                has_exec_start = True

    return has_exec_start


SENTINEL_SUITE_COMPANION_UNITS = frozenset(
    {
        "sentinel-console-bridge.service",
        "sentinel-console-bridge.timer",
    }
)
_SENTINEL_BRIDGE_SCRIPT = "/opt/sentinel-console-bridge/sentinel_console_bridge.py"
_SENTINEL_BRIDGE_EXEC_PREFIX = f"/usr/bin/python3 {_SENTINEL_BRIDGE_SCRIPT}"


def is_verified_sentinel_companion_unit(path: str) -> bool:
    """
    Returns True only for genuine, untampered Sentinel Suite companion systemd units
    (currently Sentinel Console's optional read-only `sentinel-console-bridge.service`
    and `sentinel-console-bridge.timer`):
      - Regular non-symlink file, non-empty, <= 8192 bytes, not group/world-writable.
      - `.timer`: must contain `[Timer]`, `Unit=sentinel-console-bridge.service`, and zero `Exec*` lines.
      - `.service`: must contain `[Service]`, `ExecStart=`, and every `Exec*` line must
        strictly invoke `/usr/bin/python3 /opt/sentinel-console-bridge/sentinel_console_bridge.py`
        with no shell metacharacters or `..` traversal; if the bridge script exists on disk,
        it must also be a regular non-symlink, non-group/world-writable file.
    Any tampered or spoofed unit fails verification and is caught/quarantined normally.
    """
    if not path:
        return False
    base = os.path.basename(path)
    if base not in SENTINEL_SUITE_COMPANION_UNITS:
        return False
    if os.path.islink(path) or not os.path.isfile(path):
        return False

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
        try:
            st = os.fstat(fd)
            if st.st_size <= 0 or st.st_size > 8192 or (st.st_mode & 0o022) != 0:
                return False
            raw = os.read(fd, 8193)
            if len(raw) > 8192:
                return False
        finally:
            os.close(fd)
    except OSError:
        return False

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return False

    lines = [line.strip() for line in text.splitlines()]

    if base == "sentinel-console-bridge.timer":
        has_timer_section = False
        in_timer_section = False
        timer_unit = ""
        for line in lines:
            if not line or line.startswith("#"):
                continue
            if line.startswith("[") and line.endswith("]"):
                in_timer_section = line == "[Timer]"
                if in_timer_section:
                    has_timer_section = True
                continue
            if "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip()
            if key.startswith("Exec"):
                return False
            if in_timer_section and key == "Unit":
                timer_unit = val
        return has_timer_section and timer_unit == "sentinel-console-bridge.service"

    # sentinel-console-bridge.service
    has_service_section = False
    has_exec_start = False
    for line in lines:
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            if line == "[Service]":
                has_service_section = True
            continue
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if key.startswith("Exec"):
            if not val:
                continue
            cleaned_val = val.lstrip("-+@!:")
            if any(tok in cleaned_val for tok in FORBIDDEN_SHELL_TOKENS) or ".." in cleaned_val:
                return False
            if not (
                cleaned_val == _SENTINEL_BRIDGE_EXEC_PREFIX
                or cleaned_val.startswith(_SENTINEL_BRIDGE_EXEC_PREFIX + " ")
            ):
                return False
            if key == "ExecStart":
                has_exec_start = True

    if not (has_service_section and has_exec_start):
        return False

    # If the bridge script is present on disk, verify it is not a symlink or group/world-writable
    if os.path.lexists(_SENTINEL_BRIDGE_SCRIPT):
        try:
            bst = os.lstat(_SENTINEL_BRIDGE_SCRIPT)
            if not stat.S_ISREG(bst.st_mode) or (bst.st_mode & 0o022) != 0:
                return False
        except OSError:
            return False

    return True


def harden_process_memory_dumpable() -> bool:
    """
    Sets Linux PR_SET_DUMPABLE=0 (SUID_DUMP_DISABLE) via libc prctl(2) to block
    same-UID ptrace attachment (/proc/<pid>/mem scraping) and core dumps of
    in-memory secrets. Returns True if applied, False on unsupported platforms.
    """
    import sys
    if not sys.platform.startswith("linux"):
        return False
    try:
        import ctypes
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        prctl = libc.prctl
        prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
        prctl.restype = ctypes.c_int
        PR_SET_DUMPABLE = 4
        return prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == 0
    except Exception:
        return False
