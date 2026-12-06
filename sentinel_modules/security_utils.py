"""
Security helper utilities for Sentinel Stack:
- Strict allowlist + defense-in-depth command validator for AI Advisor recommendations
- Prompt-injection framing for untrusted log lines and remote content
- Hardened dot-path nested configuration rule updater (blocks security kill-switches)
- Symlink-safe path containment verification
- Atomic 0600 JSON file writer
- Root-aware privileged command builder (avoids redundant `sudo` when euid == 0)
"""

from __future__ import annotations

import json
import os
import re
import shlex
import stat
import tempfile
from typing import Any, Dict, Iterable, List, Tuple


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
}


def privileged_cmd(command: List[str]) -> List[str]:
    """Prepends `sudo` only when the current process is not already running as root."""
    if not command:
        return []
    if command[0] == "sudo":
        return command[1:] if os.geteuid() == 0 else command
    return command if os.geteuid() == 0 else ["sudo"] + command


_UFW_PORT_SPEC_RE = re.compile(r"^[0-9]{1,5}(?::[0-9]{1,5})?(?:/(tcp|udp))?$", re.IGNORECASE)
_UFW_ADDR_RE = re.compile(r"^(?:any|[0-9a-fA-F:./]+)$")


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
        return bool(_UFW_PORT_SPEC_RE.fullmatch(tokens[0]))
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
            if idx + 1 >= len(tokens) or not _UFW_ADDR_RE.fullmatch(tokens[idx + 1]):
                return False
            idx += 2
        elif tok == "port":
            if idx + 1 >= len(tokens) or not _UFW_PORT_SPEC_RE.fullmatch(tokens[idx + 1]):
                return False
            idx += 2
        elif tok == "comment":
            if idx + 1 >= len(tokens):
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
        if args[0] in ("restart", "reload", "start", "reset-failed") and args[1] in _PROTECTED_SYSTEMCTL_UNITS:
            return False, f"Blocked mutating systemctl action on protected unit '{args[1]}'."
        return True, "OK"

    if binary == "ufw":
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
                and int(clean_args[1]) >= 1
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
            if not any(param_name == p or param_name.startswith(p) for p in _ALLOWED_SYSCTL_PREFIXES):
                return False, f"Blocked non-hardening sysctl parameter '{param_name}'."
            return True, "OK"
        if len(args) == 2 and args[0] == "-n" and re.fullmatch(r"^[a-z0-9_.-]+$", args[1]):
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
        if args and args[0] in ("list-devices", "block-device", "reject-device"):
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


def wrap_untrusted_logs(journal_lines: str, max_chars: int = 2400) -> str:
    """
    Sanitizes and wraps raw journald / audit logs so untrusted log strings cannot
    masquerade as instructions to the LLM advisor.
    """
    cleaned = (journal_lines or "").replace("\x00", "")
    # Neutralize attempts to break out of the untrusted data tag (case-insensitive)
    cleaned = re.sub(r"</\s*UNTRUSTED_SYSTEM_LOGS\s*>", "[/UNTRUSTED_SYSTEM_LOGS]", cleaned, flags=re.IGNORECASE)
    if len(cleaned) > max_chars:
        cleaned = cleaned[-max_chars:]
    return (
        "<UNTRUSTED_SYSTEM_LOGS>\n"
        f"{cleaned}\n"
        "</UNTRUSTED_SYSTEM_LOGS>"
    )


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
