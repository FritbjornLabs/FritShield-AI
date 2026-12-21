"""
BashCraft — Governed IT-Carrier & Diagnostic CLI Toolset for Local Ollama & Unity HUD.

Security model:
- Zero-shell execution (`shell=False`) for all built-in BashCraft tools.
- Read-only diagnostic tools (`risk="read_only"`) can be executed directly by local
  Ollama (`gemma4-fast` / `gemma4-smart`) or the operator.
- Privileged / mutating tools (`risk="privileged"`) always require explicit human
  operator approval (via `bashcraft_exec` / `request_action` or Unity Approvals).
- Pull-only boundary: maintainer push/mirror/release tools are strictly forbidden.
"""

from __future__ import annotations

import subprocess
from typing import Any, Dict, List, Optional

BASHCRAFT_TOOLS: Dict[str, Dict[str, Any]] = {
    "df_health": {
        "category": "Storage",
        "risk": "read_only",
        "desc": "Check mounted filesystem disk usage and types (df -hT).",
        "argv": ["df", "-hT"],
    },
    "mem_top": {
        "category": "Compute",
        "risk": "read_only",
        "desc": "Show memory summary (free -h) and top memory-consuming processes.",
        "argv": ["ps", "-eo", "pid,ppid,comm,%mem,%cpu", "--sort=-%mem"],
        "max_lines": 18,
    },
    "net_sockets": {
        "category": "Network",
        "risk": "read_only",
        "desc": "List listening TCP/UDP sockets and owning processes (ss -tulnp).",
        "argv": ["ss", "-tulnp"],
    },
    "net_routes": {
        "category": "Network",
        "risk": "read_only",
        "desc": "Show brief interface addresses (ip -brief addr).",
        "argv": ["ip", "-brief", "addr"],
    },
    "systemd_failed": {
        "category": "Services",
        "risk": "read_only",
        "desc": "List any failed systemd units (systemctl --failed --no-pager).",
        "argv": ["systemctl", "--failed", "--no-pager"],
    },
    "journal_errors": {
        "category": "Logs",
        "risk": "read_only",
        "desc": "Show the 25 most recent error-level journald entries.",
        "argv": ["journalctl", "-p", "err", "-n", "25", "--no-pager"],
    },
    "pkg_updates": {
        "category": "Packages",
        "risk": "read_only",
        "desc": "List upgradable apt packages (apt list --upgradable).",
        "argv": ["apt", "list", "--upgradable"],
        "max_lines": 30,
    },
    "apt_update_cache": {
        "category": "Packages",
        "risk": "privileged",
        "desc": "Refresh apt package index (requires operator approval).",
        "argv": ["apt-get", "update"],
    },
    "journal_vacuum": {
        "category": "Logs",
        "risk": "privileged",
        "desc": "Vacuum journald logs older than 7 days (requires operator approval).",
        "argv": ["journalctl", "--vacuum-time=7d"],
    },
    "sentinel_timers": {
        "category": "Services",
        "risk": "read_only",
        "desc": "List all system systemd timers (systemctl list-timers --all).",
        "argv": ["systemctl", "list-timers", "--all", "--no-pager"],
    },
    "user_timers": {
        "category": "Services",
        "risk": "read_only",
        "desc": "List user-level systemd timers including website-sentinel.timer.",
        "argv": ["systemctl", "--user", "list-timers", "--all", "--no-pager"],
    },
    "hive_journal": {
        "category": "Hive",
        "risk": "read_only",
        "desc": "Show the 25 most recent fritnet-host-hive.service journal entries.",
        "argv": ["journalctl", "-u", "fritnet-host-hive.service", "-n", "25", "--no-pager"],
    },
    "website_sentinel_logs": {
        "category": "WebShield",
        "risk": "read_only",
        "desc": "Show the 15 most recent user website-sentinel.service scan logs.",
        "argv": ["journalctl", "--user", "-u", "website-sentinel.service", "-n", "15", "--no-pager"],
    },
    "ollama_ps": {
        "category": "AI",
        "risk": "read_only",
        "desc": "Show currently loaded local Ollama models and VRAM usage.",
        "argv": ["ollama", "ps"],
    },
    "restart_hive": {
        "category": "Autofix",
        "risk": "privileged",
        "desc": "Restart fritnet-host-hive.service (requires operator approval).",
        "argv": ["systemctl", "restart", "fritnet-host-hive.service"],
    },
    "restart_ollama": {
        "category": "Autofix",
        "risk": "privileged",
        "desc": "Restart ollama.service (requires operator approval).",
        "argv": ["systemctl", "restart", "ollama.service"],
    },
    "restart_website_sentinel": {
        "category": "Autofix",
        "risk": "privileged",
        "desc": "Trigger an immediate user website-sentinel.service scan (requires operator approval).",
        "argv": ["systemctl", "--user", "restart", "website-sentinel.service"],
    },
}


def list_bashcraft_tools() -> List[Dict[str, str]]:
    """Return a clean summary list of all registered BashCraft tools."""
    return [
        {
            "id": tid,
            "category": spec["category"],
            "risk": spec["risk"],
            "desc": spec["desc"],
        }
        for tid, spec in BASHCRAFT_TOOLS.items()
    ]


def bashcraft_tool_schemas() -> List[Dict[str, Any]]:
    """Ollama `/api/chat` `tools` schema for BashCraft."""
    read_only_ids = sorted(k for k, v in BASHCRAFT_TOOLS.items() if v["risk"] == "read_only")
    return [
        {
            "type": "function",
            "function": {
                "name": "bashcraft_list",
                "description": "List all available BashCraft IT diagnostic and maintenance tools.",
                "parameters": {"type": "object", "properties": {}, "required": []},
            },
        },
        {
            "type": "function",
            "function": {
                "name": "bashcraft_run",
                "description": (
                    "Run a governed BashCraft diagnostic tool on the local host. "
                    f"Read-only tools ({', '.join(read_only_ids)}) run immediately. "
                    "Privileged tools require human operator approval."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "tool_id": {
                            "type": "string",
                            "enum": sorted(BASHCRAFT_TOOLS.keys()),
                            "description": "The BashCraft tool ID to execute.",
                        },
                        "reason": {
                            "type": "string",
                            "description": "Brief reason for running this tool.",
                        },
                    },
                    "required": ["tool_id"],
                },
            },
        },
    ]


def execute_bashcraft_tool(
    tool_id: str,
    *,
    reason: str = "",
    allow_privileged: bool = False,
    timeout: int = 10,
) -> Dict[str, Any]:
    """Execute a BashCraft tool safely with `shell=False`."""
    tid = str(tool_id or "").strip()
    spec = BASHCRAFT_TOOLS.get(tid)
    if not spec:
        return {
            "ok": False,
            "tool_id": tid,
            "error": f"Unknown BashCraft tool '{tid}'. Use bashcraft_list to see available tools.",
        }
    if spec["risk"] == "privileged" and not allow_privileged:
        return {
            "ok": False,
            "tool_id": tid,
            "approval_required": True,
            "risk": "privileged",
            "reason": reason or spec["desc"],
            "error": f"BashCraft tool '{tid}' is privileged and requires human operator approval.",
        }
    try:
        proc = subprocess.run(
            spec["argv"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        out = (proc.stdout or "").strip()
        err = (proc.stderr or "").strip()
        combined = out if out else err
        max_lines = spec.get("max_lines")
        if max_lines and combined:
            combined = "\n".join(combined.splitlines()[: int(max_lines)])
        return {
            "ok": proc.returncode == 0,
            "tool_id": tid,
            "category": spec["category"],
            "risk": spec["risk"],
            "returncode": proc.returncode,
            "output": combined[:3500],
        }
    except subprocess.TimeoutExpired:
        return {"ok": False, "tool_id": tid, "error": f"BashCraft tool '{tid}' timed out after {timeout}s."}
    except OSError as exc:
        return {"ok": False, "tool_id": tid, "error": f"Execution failed: {exc}"}
