"""
BashCraft — Governed IT-Carrier, Remote Workstation Diagnostic & Tactical Cyber-Defense Authority.

Security & Authority Model (Extended Tactical Autonomy):
- Zero-shell execution (`shell=False`) for all built-in BashCraft tools.
- 4 explicit authority tiers (`authority_tier`):
  1. `host_ai_auto`     : Read-only diagnostics (`risk="read_only"`). Host AI and local Ollama
                          may self-approve and execute/delegate immediately.
  2. `host_ai_logical`  : Safe, bounded defensive & maintenance items (e.g., `clam_scan` on
                          allowlisted directories, reviving failed defensive daemons,
                          `reapply_tier`, `journal_vacuum` on disk pressure, `apt_update_cache`,
                          `PURGE_LOCAL_CONTEXT`, and `ENFORCE_POSTURE(ELEVATED)`). Host AI has
                          authority to self-approve when a Node Sniper AI requests permission/help
                          or telemetry corroborates need.
  3. `host_ai_tactical` : High-impact active containment (`ENFORCE_POSTURE(CONTAINMENT)` and
                          `QUARANTINE_NODE` with `arm_rollback=True`). Host AI may self-approve
                          ONLY when `confirmed_critical_exploit=True` (corroborated HI-01 core
                          file/config tampering, HI-02 fileless `memfd:`/deleted-binary exec,
                          reverse-shell cradle, `ld.so.preload` rootkit, ClamAV `infected`, or
                          critical multi-node exploit correlation). Otherwise queued for human click.
  4. `operator_only`    : Strictly human-operator approved (`suite_rollback`, `revoke_node`,
                          arbitrary freeform `bashcraft_exec` shell strings, and interactive
                          BashCraft SSH pop-up admin tunnels).
- Pull-only boundary: maintainer push/mirror/release tools are strictly forbidden.
"""

from __future__ import annotations

import subprocess
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

AUTHORITY_TIERS: Tuple[str, ...] = (
    "host_ai_auto",
    "host_ai_logical",
    "host_ai_tactical",
    "operator_only",
)

CRITICAL_EXPLOIT_EVENT_TYPES: Set[str] = {
    "exploit_payload",
    "temp_executable",
    "fileless_memfd_exec",
    "deleted_temp_binary_exec",
    "reverse_shell_process",
    "rootkit_preload",
    "node_integrity_fingerprint_drift",
    "node_exploit_activity_detected",
    "cross_node_shared_hash",
    "clam_infected",
}

OPERATOR_ONLY_ACTIONS: Set[str] = {
    "suite_rollback",
    "node_rollback",
    "ROLLBACK_NODE",
    "revoke_node",
    "revoke_hive_node",
    "bashcraft_remote_terminal",
    "bashcraft_send_file",
    "bashcraft_exec_raw",
    "ROTATE_NODE_KEYS",
}

BASHCRAFT_TOOLS: Dict[str, Dict[str, Any]] = {
    "df_health": {
        "category": "Storage",
        "risk": "read_only",
        "authority_tier": "host_ai_auto",
        "allowed_on_node": True,
        "desc": "Check mounted filesystem disk usage and types (df -hT).",
        "argv": ["df", "-hT"],
    },
    "mem_top": {
        "category": "Compute",
        "risk": "read_only",
        "authority_tier": "host_ai_auto",
        "allowed_on_node": True,
        "desc": "Show top memory/CPU processes (ps -eo pid,ppid,comm,%mem,%cpu).",
        "argv": ["ps", "-eo", "pid,ppid,comm,%mem,%cpu", "--sort=-%mem"],
        "max_lines": 18,
    },
    "net_sockets": {
        "category": "Network",
        "risk": "read_only",
        "authority_tier": "host_ai_auto",
        "allowed_on_node": True,
        "desc": "List listening TCP/UDP sockets and owning processes (ss -tulnp).",
        "argv": ["ss", "-tulnp"],
    },
    "net_routes": {
        "category": "Network",
        "risk": "read_only",
        "authority_tier": "host_ai_auto",
        "allowed_on_node": True,
        "desc": "Show brief interface addresses (ip -brief addr).",
        "argv": ["ip", "-brief", "addr"],
    },
    "systemd_failed": {
        "category": "Services",
        "risk": "read_only",
        "authority_tier": "host_ai_auto",
        "allowed_on_node": True,
        "desc": "List any failed systemd units (systemctl --failed --no-pager).",
        "argv": ["systemctl", "--failed", "--no-pager"],
    },
    "journal_errors": {
        "category": "Logs",
        "risk": "read_only",
        "authority_tier": "host_ai_auto",
        "allowed_on_node": True,
        "desc": "Show the 25 most recent error-level journald entries.",
        "argv": ["journalctl", "-p", "err", "-n", "25", "--no-pager"],
    },
    "auth_summary": {
        "category": "Security",
        "risk": "read_only",
        "authority_tier": "host_ai_auto",
        "allowed_on_node": True,
        "desc": "Show recent authentication, sudo, and notice..emerg security log lines (15m).",
        "argv": ["journalctl", "-p", "notice..emerg", "-n", "30", "--since", "-15m", "--no-pager"],
        "max_lines": 30,
    },
    "usb_inventory": {
        "category": "Hardware",
        "risk": "read_only",
        "authority_tier": "host_ai_auto",
        "allowed_on_node": True,
        "desc": "List attached USB bus and peripheral devices (lsusb).",
        "argv": ["lsusb"],
        "max_lines": 25,
    },
    "temp_exec_audit": {
        "category": "Security",
        "risk": "read_only",
        "authority_tier": "host_ai_auto",
        "allowed_on_node": True,
        "desc": "Audit executable files staged in /tmp, /var/tmp, or /dev/shm (maxdepth 2).",
        "argv": ["find", "/tmp", "/var/tmp", "/dev/shm", "-maxdepth", "2", "-type", "f", "-executable", "-ls"],
        "max_lines": 30,
    },
    "ufw_status": {
        "category": "Security",
        "risk": "read_only",
        "authority_tier": "host_ai_auto",
        "allowed_on_node": True,
        "desc": "Check UFW firewall unit active state (systemctl is-active ufw.service).",
        "argv": ["systemctl", "is-active", "ufw.service"],
    },
    "auditd_health": {
        "category": "Security",
        "risk": "read_only",
        "authority_tier": "host_ai_auto",
        "allowed_on_node": True,
        "desc": "Check kernel auditd service active state (systemctl is-active auditd.service).",
        "argv": ["systemctl", "is-active", "auditd.service"],
    },
    "pkg_updates": {
        "category": "Packages",
        "risk": "read_only",
        "authority_tier": "host_ai_auto",
        "allowed_on_node": True,
        "desc": "List upgradable apt packages (apt list --upgradable).",
        "argv": ["apt", "list", "--upgradable"],
        "max_lines": 30,
    },
    "apt_update_cache": {
        "category": "Packages",
        "risk": "privileged",
        "authority_tier": "host_ai_logical",
        "allowed_on_node": False,
        "desc": "Refresh apt package index (Host AI logical self-approvable or operator approved).",
        "argv": ["apt-get", "update"],
    },
    "journal_vacuum": {
        "category": "Logs",
        "risk": "privileged",
        "authority_tier": "host_ai_logical",
        "allowed_on_node": False,
        "desc": "Vacuum journald logs older than 7 days when disk/log pressure rises.",
        "argv": ["journalctl", "--vacuum-time=7d"],
    },
    "sentinel_timers": {
        "category": "Services",
        "risk": "read_only",
        "authority_tier": "host_ai_auto",
        "allowed_on_node": True,
        "desc": "List all system systemd timers (systemctl list-timers --all).",
        "argv": ["systemctl", "list-timers", "--all", "--no-pager"],
    },
    "user_timers": {
        "category": "Services",
        "risk": "read_only",
        "authority_tier": "host_ai_auto",
        "allowed_on_node": False,
        "desc": "List user-level systemd timers including website-sentinel.timer.",
        "argv": ["systemctl", "--user", "list-timers", "--all", "--no-pager"],
    },
    "hive_journal": {
        "category": "Hive",
        "risk": "read_only",
        "authority_tier": "host_ai_auto",
        "allowed_on_node": False,
        "desc": "Show the 25 most recent fritnet-host-hive.service journal entries.",
        "argv": ["journalctl", "-u", "fritnet-host-hive.service", "-n", "25", "--no-pager"],
    },
    "client_ai_journal": {
        "category": "Hive",
        "risk": "read_only",
        "authority_tier": "host_ai_auto",
        "allowed_on_node": True,
        "desc": "Show the 25 most recent fritnet-client-ai.service journal entries.",
        "argv": ["journalctl", "-u", "fritnet-client-ai.service", "-n", "25", "--no-pager"],
    },
    "website_sentinel_logs": {
        "category": "WebShield",
        "risk": "read_only",
        "authority_tier": "host_ai_auto",
        "allowed_on_node": False,
        "desc": "Show the 15 most recent user website-sentinel.service scan logs.",
        "argv": ["journalctl", "--user", "-u", "website-sentinel.service", "-n", "15", "--no-pager"],
    },
    "ollama_ps": {
        "category": "AI",
        "risk": "read_only",
        "authority_tier": "host_ai_auto",
        "allowed_on_node": True,
        "desc": "Show currently loaded local Ollama models and VRAM usage.",
        "argv": ["ollama", "ps"],
    },
    "restart_client_ai": {
        "category": "Autofix",
        "risk": "privileged",
        "authority_tier": "host_ai_logical",
        "allowed_on_node": True,
        "desc": "Self-heal/restart fritnet-client-ai.service via least-privilege sudoers rule.",
        "argv": ["/usr/bin/sudo", "-n", "/usr/bin/systemctl", "restart", "--no-block", "fritnet-client-ai.service"],
    },
    "restart_hive": {
        "category": "Autofix",
        "risk": "privileged",
        "authority_tier": "host_ai_logical",
        "allowed_on_node": False,
        "desc": "Restart fritnet-host-hive.service (requires privilege).",
        "argv": ["systemctl", "restart", "fritnet-host-hive.service"],
    },
    "restart_ollama": {
        "category": "Autofix",
        "risk": "privileged",
        "authority_tier": "host_ai_logical",
        "allowed_on_node": False,
        "desc": "Restart ollama.service (Host AI logical self-approvable when Ollama stalls).",
        "argv": ["systemctl", "restart", "ollama.service"],
    },
    "restart_website_sentinel": {
        "category": "Autofix",
        "risk": "privileged",
        "authority_tier": "host_ai_logical",
        "allowed_on_node": False,
        "desc": "Trigger an immediate user website-sentinel.service scan.",
        "argv": ["systemctl", "--user", "restart", "website-sentinel.service"],
    },
    # --- Intrusion & Threat Hunting (read_only) ---
    "net_established": {
        "category": "Network",
        "risk": "read_only",
        "authority_tier": "host_ai_auto",
        "allowed_on_node": True,
        "desc": "Show active established TCP connections and owning processes (ss -tunap state established).",
        "argv": ["ss", "-tunap", "state", "established"],
        "max_lines": 35,
    },
    "edr_recent_alerts": {
        "category": "Security",
        "risk": "read_only",
        "authority_tier": "host_ai_auto",
        "allowed_on_node": True,
        "desc": "Show the 25 most recent sentinel-healer / Kernel EDR journal entries.",
        "argv": ["journalctl", "-u", "sentinel-healer.service", "-n", "25", "--no-pager"],
        "max_lines": 25,
    },
    "persistence_audit": {
        "category": "Security",
        "risk": "read_only",
        "authority_tier": "host_ai_auto",
        "allowed_on_node": True,
        "desc": "List /etc/cron.d, /etc/ld.so.preload, and custom /etc/systemd/system unit files.",
        "argv": ["ls", "-la", "/etc/cron.d", "/etc/systemd/system"],
        "max_lines": 40,
    },
    "login_history": {
        "category": "Security",
        "risk": "read_only",
        "authority_tier": "host_ai_auto",
        "allowed_on_node": True,
        "desc": "Show the 15 most recent user logins (last -n 15).",
        "argv": ["last", "-n", "15"],
        "max_lines": 18,
    },
    "proc_suspicious": {
        "category": "Security",
        "risk": "read_only",
        "authority_tier": "host_ai_auto",
        "allowed_on_node": True,
        "desc": "Inspect running processes for deleted or temp-staged binaries in /proc/*/exe.",
        "argv": ["ps", "-eo", "pid,ppid,user,comm,args", "--sort=-pid"],
        "max_lines": 35,
    },
    # --- Local Incident Response & Containment ---
    "ufw_status_verbose": {
        "category": "Security",
        "risk": "read_only",
        "authority_tier": "host_ai_auto",
        "allowed_on_node": True,
        "desc": "Show detailed UFW firewall rules and status (ufw status verbose).",
        "argv": ["ufw", "status", "verbose"],
        "max_lines": 35,
    },
    "nft_containment_status": {
        "category": "Security",
        "risk": "read_only",
        "authority_tier": "host_ai_auto",
        "allowed_on_node": True,
        "desc": "Inspect active nftables ruleset for FritShield containment tables.",
        "argv": ["nft", "list", "ruleset"],
        "max_lines": 40,
    },
    "clam_quick_scan": {
        "category": "Security",
        "risk": "privileged",
        "authority_tier": "host_ai_logical",
        "allowed_on_node": True,
        "desc": "Run ClamAV quick scan on allowlisted temp directories (/tmp, /var/tmp, /dev/shm).",
        "argv": ["clamdscan", "--no-summary", "/tmp", "/var/tmp", "/dev/shm"],
        "max_lines": 30,
    },
    # --- Local System & Hardware Health (read_only) ---
    "oom_and_kernel_err": {
        "category": "Compute",
        "risk": "read_only",
        "authority_tier": "host_ai_auto",
        "allowed_on_node": True,
        "desc": "Show the 25 most recent kernel error/critical/OOM messages (dmesg -T --level=err,crit,alert,emerg).",
        "argv": ["dmesg", "-T", "--level=err,crit,alert,emerg"],
        "max_lines": 25,
    },
    "gpu_vram_status": {
        "category": "AI",
        "risk": "read_only",
        "authority_tier": "host_ai_auto",
        "allowed_on_node": True,
        "desc": "Check NVIDIA GPU utilization, VRAM usage, and temperature.",
        "argv": ["nvidia-smi", "--query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu", "--format=csv,noheader"],
    },
    "dns_resolver_check": {
        "category": "Network",
        "risk": "read_only",
        "authority_tier": "host_ai_auto",
        "allowed_on_node": True,
        "desc": "Check systemd-resolved DNS status and active nameservers (resolvectl status).",
        "argv": ["resolvectl", "status"],
        "max_lines": 30,
    },
    "inode_health": {
        "category": "Storage",
        "risk": "read_only",
        "authority_tier": "host_ai_auto",
        "allowed_on_node": True,
        "desc": "Check filesystem inode usage (df -i) to catch inode exhaustion.",
        "argv": ["df", "-i"],
        "max_lines": 25,
    },
    # --- Network Neighbors & Pull-Only Suite Update / Reset (operator_only for mutations) ---
    "lan_neighbors": {
        "category": "Network",
        "risk": "read_only",
        "authority_tier": "host_ai_auto",
        "allowed_on_node": True,
        "desc": "Show current kernel ARP/NDP LAN neighbor table (ip neigh show).",
        "argv": ["ip", "neigh", "show"],
        "max_lines": 50,
    },
    "updater_status": {
        "category": "Updates",
        "risk": "read_only",
        "authority_tier": "host_ai_auto",
        "allowed_on_node": True,
        "desc": "Read /run/sentinel-healer/updater_status.json for repo sync and LAN host verification state.",
        "argv": ["cat", "/run/sentinel-healer/updater_status.json"],
        "max_lines": 80,
    },
    "updater_journal": {
        "category": "Updates",
        "risk": "read_only",
        "authority_tier": "host_ai_auto",
        "allowed_on_node": True,
        "desc": "Show the 30 most recent fritshield-updater.service journal entries.",
        "argv": ["journalctl", "-u", "fritshield-updater.service", "-n", "30", "--no-pager"],
    },
    "stack_git_status": {
        "category": "Updates",
        "risk": "read_only",
        "authority_tier": "host_ai_auto",
        "allowed_on_node": True,
        "desc": "Show git branch, HEAD, and ahead/behind status of the local sentinel-stack checkout.",
        "argv": [
            "/usr/bin/python3",
            "-c",
            "import subprocess,pathlib; p=next((str(d) for d in [pathlib.Path('/opt/sentinel-healer'),*pathlib.Path('/home').glob('*/sentinel-stack')] if (d/'.git').is_dir()), None); print(subprocess.check_output(['git','-C',p,'status','-sb'],text=True) if p else 'no git checkout found')",
        ],
    },
    "updater_check_now": {
        "category": "Updates",
        "risk": "privileged",
        "authority_tier": "operator_only",
        "allowed_on_node": True,
        "desc": "Run suite_updater.py --check-now via pkexec to pull verified updates and deploy.",
        "argv": ["/usr/bin/pkexec", "/usr/bin/python3", "/opt/sentinel-healer/updater/suite_updater.py", "--check-now"],
    },
    "stack_reset_lan_host": {
        "category": "Updates",
        "risk": "privileged",
        "authority_tier": "operator_only",
        "allowed_on_node": True,
        "desc": "Reset local sentinel-stack checkout to lan-host/main via pkexec (recovers diverged pull-only nodes).",
        "argv": [
            "/usr/bin/pkexec",
            "/usr/bin/python3",
            "-c",
            "import subprocess,pathlib; p=next((str(d) for d in [pathlib.Path('/opt/sentinel-healer'),*pathlib.Path('/home').glob('*/sentinel-stack')] if (d/'.git').is_dir()), None); assert p, 'sentinel-stack repo not found'; subprocess.run(['git','-C',p,'reset','--hard','lan-host/main'], check=True)",
        ],
    },
    "stack_reset_origin": {
        "category": "Updates",
        "risk": "privileged",
        "authority_tier": "operator_only",
        "allowed_on_node": True,
        "desc": "Reset local sentinel-stack checkout to origin/main via pkexec (recovers diverged pull-only nodes).",
        "argv": [
            "/usr/bin/pkexec",
            "/usr/bin/python3",
            "-c",
            "import subprocess,pathlib; p=next((str(d) for d in [pathlib.Path('/opt/sentinel-healer'),*pathlib.Path('/home').glob('*/sentinel-stack')] if (d/'.git').is_dir()), None); assert p, 'sentinel-stack repo not found'; subprocess.run(['git','-C',p,'fetch','origin','main'], check=True); subprocess.run(['git','-C',p,'reset','--hard','origin/main'], check=True)",
        ],
    },
    "stack_install_pkexec": {
        "category": "Updates",
        "risk": "privileged",
        "authority_tier": "operator_only",
        "allowed_on_node": True,
        "desc": "Run /opt/sentinel-healer/install.sh via pkexec to reconcile live services and units.",
        "argv": ["/usr/bin/pkexec", "/opt/sentinel-healer/install.sh"],
    },
    "restart_sentinel_healer": {
        "category": "Autofix",
        "risk": "privileged",
        "authority_tier": "operator_only",
        "allowed_on_node": True,
        "desc": "Restart sentinel-healer.service via pkexec.",
        "argv": ["/usr/bin/pkexec", "/usr/bin/systemctl", "restart", "sentinel-healer.service"],
    },
    "restart_updater": {
        "category": "Autofix",
        "risk": "privileged",
        "authority_tier": "operator_only",
        "allowed_on_node": True,
        "desc": "Restart fritshield-updater.service via pkexec.",
        "argv": ["/usr/bin/pkexec", "/usr/bin/systemctl", "restart", "fritshield-updater.service"],
    },
}


def list_bashcraft_tools(*, node_only: bool = False) -> List[Dict[str, Any]]:
    """Return a summary list of registered BashCraft tools including Host AI authority tier."""
    out: List[Dict[str, Any]] = []
    for tid, spec in BASHCRAFT_TOOLS.items():
        if node_only and not spec.get("allowed_on_node", False):
            continue
        out.append(
            {
                "id": tid,
                "category": spec["category"],
                "risk": spec["risk"],
                "authority_tier": spec.get("authority_tier", "host_ai_auto" if spec["risk"] == "read_only" else "operator_only"),
                "allowed_on_node": bool(spec.get("allowed_on_node", False)),
                "desc": spec["desc"],
            }
        )
    return out


def list_node_bashcraft_tool_ids(*, include_logical: bool = True) -> List[str]:
    """Return allowlisted BashCraft tool IDs safe to delegate to a workstation node."""
    ids: List[str] = []
    for tid, spec in BASHCRAFT_TOOLS.items():
        if not spec.get("allowed_on_node", False):
            continue
        tier = spec.get("authority_tier", "operator_only")
        if tier == "host_ai_auto" or (include_logical and tier == "host_ai_logical"):
            ids.append(tid)
    return sorted(ids)


def has_confirmed_critical_exploit(
    *,
    severity: str = "low",
    event_types: Optional[Iterable[str]] = None,
    ld_preload_present: bool = False,
    clam_infected: bool = False,
    unverified_integrity_drift: bool = False,
    confidence: float = 0.0,
) -> bool:
    """
    Determines whether telemetry contains corroborated high-confidence critical exploitation
    or tampering evidence sufficient for Host AI Extended Tactical Autonomy (`CONTAINMENT` /
    `QUARANTINE_NODE`).
    """
    if ld_preload_present or clam_infected or unverified_integrity_drift:
        return True
    ev_set = {str(e or "").strip().lower() for e in (event_types or []) if e}
    if ev_set & {x.lower() for x in CRITICAL_EXPLOIT_EVENT_TYPES}:
        return True
    if str(severity or "").strip().lower() == "critical" and float(confidence or 0.0) >= 0.85 and bool(ev_set):
        return True
    return False


def evaluate_host_self_approval(
    *,
    requested_bashcraft_tool: Optional[str] = None,
    requested_defense_action: Optional[str] = None,
    requested_posture: Optional[str] = None,
    severity: str = "low",
    confirmed_critical_exploit: bool = False,
    on_node: bool = True,
) -> Dict[str, Any]:
    """
    Evaluates whether the Host AI has authority to self-approve a Node Sniper AI's
    requested BashCraft tool or cyber-defense command under Extended Tactical Autonomy.

    Returns:
      {
        "approved": bool,
        "authority_tier": "host_ai_auto" | "host_ai_logical" | "host_ai_tactical" | "operator_only",
        "status": "auto_approved" | "operator_queued" | "denied",
        "rationale": str,
        "normalized_task": str | None,
        "normalized_c2_action": str | None,
        "normalized_posture": str | None,
        "bashcraft_tool_id": str | None,
      }
    """
    bc_id = str(requested_bashcraft_tool or "").strip()
    def_act = str(requested_defense_action or "").strip()
    pos_req = str(requested_posture or "").strip().upper()
    sev = str(severity or "low").strip().lower()

    # 1. Hard operator-only boundary (rollback, node revocation, raw shell, SSH tunnels)
    if def_act in OPERATOR_ONLY_ACTIONS or bc_id in OPERATOR_ONLY_ACTIONS:
        item = def_act or bc_id
        return {
            "approved": False,
            "authority_tier": "operator_only",
            "status": "operator_queued",
            "rationale": f"'{item}' is strictly human-operator gated under FritShield policy.",
            "normalized_task": None,
            "normalized_c2_action": None,
            "normalized_posture": None,
            "bashcraft_tool_id": None,
        }

    # 2. Evaluate requested BashCraft tool
    if bc_id:
        spec = BASHCRAFT_TOOLS.get(bc_id)
        if spec is None:
            return {
                "approved": False,
                "authority_tier": "operator_only",
                "status": "denied",
                "rationale": f"Unknown or unallowlisted BashCraft tool '{bc_id}'.",
                "normalized_task": None,
                "normalized_c2_action": None,
                "normalized_posture": None,
                "bashcraft_tool_id": None,
            }
        if on_node and not spec.get("allowed_on_node", False):
            return {
                "approved": False,
                "authority_tier": "operator_only",
                "status": "denied",
                "rationale": f"BashCraft tool '{bc_id}' is Host-local only and cannot be delegated to a workstation.",
                "normalized_task": None,
                "normalized_c2_action": None,
                "normalized_posture": None,
                "bashcraft_tool_id": None,
            }
        tier = str(spec.get("authority_tier") or "operator_only")
        if tier in ("host_ai_auto", "host_ai_logical"):
            return {
                "approved": True,
                "authority_tier": tier,
                "status": "auto_approved",
                "rationale": f"Host AI self-approved logical BashCraft tool '{bc_id}' ({spec['category']}).",
                "normalized_task": "bashcraft_tool" if on_node else None,
                "normalized_c2_action": None,
                "normalized_posture": None,
                "bashcraft_tool_id": bc_id,
            }
        return {
            "approved": False,
            "authority_tier": "operator_only",
            "status": "operator_queued",
            "rationale": f"BashCraft tool '{bc_id}' requires human operator approval.",
            "normalized_task": None,
            "normalized_c2_action": None,
            "normalized_posture": None,
            "bashcraft_tool_id": bc_id,
        }

    # 3. Evaluate Cyber-Defense / Hive Task / Ed25519 C2 Action
    low_act = def_act.lower()
    if low_act in ("sniper_probe", "sniper_telemetry_probe", "endpoint_check", "hash_lookup", "log_chunk_summary"):
        task_name = "sniper_probe" if low_act == "sniper_telemetry_probe" else low_act
        return {
            "approved": True,
            "authority_tier": "host_ai_auto",
            "status": "auto_approved",
            "rationale": f"Host AI self-approved read-only diagnostic task '{task_name}'.",
            "normalized_task": task_name,
            "normalized_c2_action": None,
            "normalized_posture": None,
            "bashcraft_tool_id": None,
        }

    if def_act == "ATTEST_INTEGRITY" or low_act in ("attest", "attest_integrity"):
        return {
            "approved": True,
            "authority_tier": "host_ai_auto",
            "status": "auto_approved",
            "rationale": "Host AI self-approved Ed25519 ATTEST_INTEGRITY cryptographic verification.",
            "normalized_task": None,
            "normalized_c2_action": "ATTEST_INTEGRITY",
            "normalized_posture": None,
            "bashcraft_tool_id": None,
        }

    if low_act in ("clam_scan", "reapply_tier"):
        return {
            "approved": True,
            "authority_tier": "host_ai_logical",
            "status": "auto_approved",
            "rationale": f"Host AI self-approved logical defensive task '{low_act}'.",
            "normalized_task": low_act,
            "normalized_c2_action": None,
            "normalized_posture": None,
            "bashcraft_tool_id": None,
        }

    if def_act == "PURGE_LOCAL_CONTEXT" or low_act in ("purge_context", "purge_local_context"):
        return {
            "approved": True,
            "authority_tier": "host_ai_logical",
            "status": "auto_approved",
            "rationale": "Host AI self-approved PURGE_LOCAL_CONTEXT to clear transient LLM caches safely.",
            "normalized_task": None,
            "normalized_c2_action": "PURGE_LOCAL_CONTEXT",
            "normalized_posture": None,
            "bashcraft_tool_id": None,
        }

    if def_act == "ENFORCE_POSTURE" or low_act in ("enforce_posture", "elevate_posture", "posture_elevated", "posture_containment"):
        eff_pos = pos_req
        if not eff_pos:
            if "containment" in low_act:
                eff_pos = "CONTAINMENT"
            else:
                eff_pos = "ELEVATED"
        if eff_pos == "ELEVATED":
            return {
                "approved": True,
                "authority_tier": "host_ai_logical",
                "status": "auto_approved",
                "rationale": "Host AI self-approved ENFORCE_POSTURE(ELEVATED) heightened monitoring.",
                "normalized_task": None,
                "normalized_c2_action": "ENFORCE_POSTURE",
                "normalized_posture": "ELEVATED",
                "bashcraft_tool_id": None,
            }
        if eff_pos == "CONTAINMENT":
            return {
                "approved": False,
                "authority_tier": "operator_only",
                "status": "operator_queued",
                "rationale": "ENFORCE_POSTURE(CONTAINMENT) requires Host-corroborated telemetry and explicit human operator approval (elevating to ELEVATED in interim).",
                "normalized_task": None,
                "normalized_c2_action": "ENFORCE_POSTURE",
                "normalized_posture": "ELEVATED",
                "bashcraft_tool_id": None,
            }
        if eff_pos == "NORMAL":
            return {
                "approved": False,
                "authority_tier": "operator_only",
                "status": "operator_queued",
                "rationale": "Lowering posture back to NORMAL requires explicit human operator confirmation.",
                "normalized_task": None,
                "normalized_c2_action": None,
                "normalized_posture": None,
                "bashcraft_tool_id": None,
            }

    if def_act == "QUARANTINE_NODE" or low_act == "quarantine_node":
        return {
            "approved": False,
            "authority_tier": "operator_only",
            "status": "operator_queued",
            "rationale": "QUARANTINE_NODE requires Host-corroborated telemetry and explicit human operator approval.",
            "normalized_task": None,
            "normalized_c2_action": None,
            "normalized_posture": None,
            "bashcraft_tool_id": None,
        }

    if low_act in ("suite_update", "node_update", "UPDATE_NODE"):
        return {
            "approved": False,
            "authority_tier": "operator_only",
            "status": "operator_queued",
            "rationale": f"Suite update request (severity={sev}) queued for operator confirmation or scheduled pull window.",
            "normalized_task": None,
            "normalized_c2_action": None,
            "normalized_posture": None,
            "bashcraft_tool_id": None,
        }

    return {
        "approved": False,
        "authority_tier": "operator_only",
        "status": "denied" if (def_act or bc_id) else "acknowledged",
        "rationale": (
            f"Unrecognized defense action '{def_act}'."
            if def_act
            else "No mutating action requested; receipt acknowledged."
        ),
        "normalized_task": None,
        "normalized_c2_action": None,
        "normalized_posture": None,
        "bashcraft_tool_id": None,
    }


def bashcraft_tool_schemas() -> List[Dict[str, Any]]:
    """Ollama `/api/chat` `tools` schema for BashCraft."""
    read_only_ids = sorted(k for k, v in BASHCRAFT_TOOLS.items() if v["risk"] == "read_only")
    return [
        {
            "type": "function",
            "function": {
                "name": "bashcraft_list",
                "description": "List all available BashCraft IT diagnostic and maintenance tools and their authority tiers.",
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
                    "Privileged tools require Host AI logical authority or human operator approval."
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
    allow_host_ai_logical: bool = False,
    on_node: bool = False,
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
    if on_node and not spec.get("allowed_on_node", False):
        return {
            "ok": False,
            "tool_id": tid,
            "error": f"BashCraft tool '{tid}' is not permitted on workstation nodes.",
        }
    tier = spec.get("authority_tier", "operator_only")
    can_run_priv = allow_privileged or (allow_host_ai_logical and tier == "host_ai_logical")
    if spec["risk"] == "privileged" and not can_run_priv:
        return {
            "ok": False,
            "tool_id": tid,
            "approval_required": True,
            "risk": "privileged",
            "authority_tier": tier,
            "reason": reason or spec["desc"],
            "error": f"BashCraft tool '{tid}' is privileged and requires operator approval.",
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
            "authority_tier": tier,
            "returncode": proc.returncode,
            "output": combined[:3500],
        }
    except subprocess.TimeoutExpired:
        return {"ok": False, "tool_id": tid, "error": f"BashCraft tool '{tid}' timed out after {timeout}s."}
    except OSError as exc:
        return {"ok": False, "tool_id": tid, "error": f"Execution failed: {exc}"}


_PULL_ONLY_FORBIDDEN_CRAFT = (
    "release.sh",
    "sync-all-repos.py",
    "mirror_sftp.py",
    "sync-status.sh",
    "git push",
    ";rm -rf /",
    "mkfs",
    "> /dev/sd",
)


def load_bashcraft_linux_atlas(atlas_path: Optional[str] = None) -> List[Dict[str, Any]]:
    """Loads the BashCraft Linux Command Atlas (Specialized, Hybrid, Standard Linux)."""
    import json
    from pathlib import Path

    candidates: List[Path] = []
    if atlas_path:
        candidates.append(Path(atlas_path))
    else:
        here = Path(__file__).resolve().parent.parent
        candidates.append(here / "knowledgebank" / "skills" / "bashcraft_linux_commands.json")
        candidates.append(Path("/opt/sentinel-healer/knowledgebank/skills/bashcraft_linux_commands.json"))
    for p in candidates:
        if p.is_file() and not p.is_symlink():
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                atlas = data.get("command_atlas")
                if isinstance(atlas, list):
                    return [dict(item) for item in atlas if isinstance(item, dict)]
            except Exception:
                continue
    return []


def craft_command_proposal(
    intent_text: str,
    *,
    target_node: str = "host",
    atlas_path: Optional[str] = None,
    ai_crafter: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    Stage-1 Natural-Language BashCraft crafter (preview-only, NEVER executes).
    Matches against the Specialized/Hybrid/Linux Command Atlas and BASHCRAFT_TOOLS,
    optionally refining with Sniper/AI crafter, and enforces the pull-only boundary.
    """
    import shlex

    raw = str(intent_text or "").strip()
    if not raw or len(raw) > 800:
        return {"ok": False, "executed": False, "error": "Intent text must be 1..800 characters."}
    low = raw.lower()
    for pat in _PULL_ONLY_FORBIDDEN_CRAFT:
        if pat in low:
            return {
                "ok": False,
                "executed": False,
                "error": f"Blocked by pull-only/safety boundary ({pat!r} is forbidden).",
            }

    target = str(target_node or "host").strip() or "host"
    atlas = load_bashcraft_linux_atlas(atlas_path)

    # Optional AI/Sniper crafter hook (preview-only)
    if callable(ai_crafter):
        try:
            ai_res = ai_crafter(raw, target, atlas)
            if isinstance(ai_res, dict) and ai_res.get("command_preview"):
                cmd_prev = str(ai_res["command_preview"])
                if any(pat in cmd_prev.lower() for pat in _PULL_ONLY_FORBIDDEN_CRAFT):
                    return {"ok": False, "executed": False, "error": "AI proposal rejected by pull-only/safety boundary."}
                return {
                    "ok": True,
                    "executed": False,
                    "proposal": {
                        "command_class": str(ai_res.get("command_class") or "linux"),
                        "tool_id": ai_res.get("tool_id"),
                        "command_preview": cmd_prev,
                        "argv": list(ai_res.get("argv") or []),
                        "target_node": target,
                        "risk_level": str(ai_res.get("risk_level") or "medium"),
                        "mutating": bool(ai_res.get("mutating", True)),
                        "authority_tier": "operator_only",
                        "explanation": str(ai_res.get("explanation") or raw),
                        "flags_explained": dict(ai_res.get("flags_explained") or {}),
                        "rollback_plan": str(ai_res.get("rollback_plan") or "Review before approving."),
                        "requires_human_approval": True,
                        "provider": str(ai_res.get("provider") or "ai_crafter"),
                    },
                }
        except Exception:
            pass

    # Deterministic scoring against atlas + BASHCRAFT_TOOLS (keywords + phrases + command binaries)
    clean_low = low.replace("-", " ").replace("_", " ").replace("/", " ").replace("?", " ").replace(",", " ")
    tokens = {t for t in clean_low.split() if len(t) >= 2}
    stop_words = {"the", "for", "and", "with", "show", "give", "what", "how", "can", "run", "command", "check", "list", "get", "see", "please", "need", "want", "linux", "fritshield"}
    sig_tokens = tokens - stop_words
    best_item: Optional[Dict[str, Any]] = None
    best_score = 0
    for item in atlas:
        kws = {str(k).lower().replace("-", " ").replace("_", " ").replace("/", " ").strip() for k in (item.get("keywords") or [])}
        single_kws = {w for kw in kws for w in kw.split() if len(w) >= 2}
        score = len(sig_tokens & single_kws) * 4 + len((tokens & single_kws) - sig_tokens)
        for kw in (item.get("keywords") or []):
            kw_l = str(kw).lower()
            if len(kw_l) >= 3 and kw_l in low:
                score += 5
        for ph in (item.get("phrases") or []):
            ph_l = str(ph).lower()
            if ph_l == low:
                score += 25
            else:
                ph_toks = {w for w in ph_l.replace("-", " ").replace("_", " ").replace("/", " ").split() if len(w) >= 3} - stop_words
                if ph_toks:
                    overlap = len(sig_tokens & ph_toks)
                    if overlap >= 2:
                        score += overlap * 3
        item_id_low = str(item.get("id", "")).lower()
        if item_id_low and (item_id_low in low or item_id_low.replace("_", " ") in clean_low):
            score += 10
        argv0 = str((item.get("argv") or [""])[0]).rsplit("/", 1)[-1].lower()
        if argv0 and argv0 not in ("pkexec", "python3", "bash", "cat", "ls") and argv0 in tokens:
            score += 6
        if score > best_score:
            best_score = score
            best_item = item

    if best_item is not None and best_score >= 4:
        return {
            "ok": True,
            "executed": False,
            "proposal": {
                "command_class": str(best_item.get("class") or "linux"),
                "tool_id": best_item.get("id"),
                "command_preview": str(best_item.get("command") or ""),
                "argv": list(best_item.get("argv") or []),
                "target_node": target,
                "risk_level": str(best_item.get("risk_level") or "low"),
                "mutating": bool(best_item.get("mutating", False)),
                "allowed_on_node": bool(best_item.get("allowed_on_node", True)),
                "authority_tier": str(best_item.get("authority_tier") or "operator_only"),
                "explanation": str(best_item.get("explanation") or ""),
                "flags_explained": dict(best_item.get("flags_explained") or {}),
                "rollback_plan": str(best_item.get("rollback_plan") or "Review before approving."),
                "requires_human_approval": True,
                "provider": "bashcraft_atlas_deterministic",
            },
        }

    # Fallback: match BASHCRAFT_TOOLS by id/desc/category
    best_tid: Optional[str] = None
    best_spec: Optional[Dict[str, Any]] = None
    best_tscore = 0
    for tid, spec in BASHCRAFT_TOOLS.items():
        hay = f"{tid} {spec.get('category', '')} {spec.get('desc', '')}".lower().replace("_", " ")
        sc = sum(3 if t in sig_tokens else 1 for t in tokens if t in hay)
        if sc > best_tscore:
            best_tscore = sc
            best_tid = tid
            best_spec = spec

    if best_tid and best_spec and best_tscore >= 3:
        argv = list(best_spec.get("argv") or [])
        return {
            "ok": True,
            "executed": False,
            "proposal": {
                "command_class": "specialized" if best_spec.get("category") in ("Hive", "Updates", "Autofix", "WebShield") else "hybrid",
                "tool_id": best_tid,
                "command_preview": shlex.join(argv),
                "argv": argv,
                "target_node": target,
                "risk_level": "low" if best_spec.get("risk") == "read_only" else "medium",
                "mutating": best_spec.get("risk") != "read_only",
                "allowed_on_node": bool(best_spec.get("allowed_on_node", False)),
                "authority_tier": str(best_spec.get("authority_tier") or "operator_only"),
                "explanation": str(best_spec.get("desc") or ""),
                "flags_explained": {},
                "rollback_plan": "Read-only diagnostic; no rollback needed." if best_spec.get("risk") == "read_only" else "Review before approving.",
                "requires_human_approval": True,
                "provider": "bashcraft_tools_deterministic",
            },
        }

    return {
        "ok": False,
        "executed": False,
        "error": "No matching command in BashCraft Linux Command Atlas yet. Try naming the target (services, neighbors, disk, firewall, updater, hive).",
        "atlas_count": len(atlas),
        "tools_count": len(BASHCRAFT_TOOLS),
    }


_SAFE_CUSTOM_LINUX_BINARIES = frozenset({
    "systemctl", "systemd-analyze", "journalctl", "ip", "ss", "resolvectl", "ufw", "nft",
    "df", "du", "lsblk", "findmnt", "find", "stat", "ls", "tail", "head", "cat", "grep",
    "rg", "ps", "top", "free", "uptime", "lsof", "dmesg", "uname", "lsusb", "lspci",
    "last", "who", "id", "getent", "apt", "apt-cache", "dpkg", "dpkg-query", "openssl",
    "timedatectl", "hostnamectl", "ollama", "clamdscan", "clamscan",
})

_FORBIDDEN_CUSTOM_CRAFT_SUBSTRINGS = (
    *_PULL_ONLY_FORBIDDEN_CRAFT,
    "rm -rf",
    "dd if=",
    "chmod 777",
    "/etc/shadow",
    "curl |",
    "wget |",
    "nc -e",
    "/bin/sh -i",
    "bash -i",
)


def sniper_ollama_command_crafter(
    intent_text: str,
    target_node: str = "host",
    atlas: Optional[List[Dict[str, Any]]] = None,
    *,
    ollama_url: str = "http://127.0.0.1:11434/api/chat",
    model: str = "fritshield-sniper",
    timeout: float = 10.0,
) -> Optional[Dict[str, Any]]:
    """
    Uses local loopback Sniper/Ollama to craft a structured, human-gated command proposal
    when an IT professional asks for a specific FritShield, hybrid, or Linux command with
    custom arguments/units/paths beyond exact static Atlas entries.
    Never executes commands; validates against Pull-Only and destructive-command rules.
    """
    import json
    import shlex
    import urllib.request
    from .safe_http import safe_urlopen

    if not ollama_url.startswith(("http://127.0.0.1:", "http://localhost:")):
        return None

    sys_prompt = (
        "You are FritShield Sniper IT Command Crafter (Ubuntu 24.04 & FritShield Suite).\n"
        "Craft ONE safe, accurate command proposal for the IT operator. Output STRICT JSON ONLY:\n"
        '{"command_class":"specialized|hybrid|linux","command_preview":"<exact command>","argv":["<bin>","<arg1>"],'
        '"risk_level":"low|medium|high","mutating":true,"explanation":"<1 sentence>",'
        '"flags_explained":{"<flag>":"<meaning>"},"rollback_plan":"<how to undo or Read-only>"}\n'
        "RULES:\n"
        "1. NEVER refuse legitimate Linux sysadmin, networking, storage, service, package, log, or FritShield requests.\n"
        "2. If the request is non-IT off-topic (poems, trivia, recipes, jokes) or asks for git push / release publishing / destructive wipes, output {\"abstain\":true}.\n"
        "3. Prefer clean single-binary argv without shell pipes (`|`, `&&`, `;`, `$()`). Set mutating=true for any state change or pkexec/sudo command."
    )
    payload = {
        "model": model,
        "stream": False,
        "format": "json",
        "messages": [
            {"role": "system", "content": sys_prompt},
            {"role": "user", "content": f"Target={target_node}\nOperator request: {intent_text[:500]}"},
        ],
        "options": {"temperature": 0.05, "num_predict": 384},
    }
    req = urllib.request.Request(
        ollama_url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with safe_urlopen(req, timeout=timeout) as resp:
            body = json.loads(resp.read(65536).decode("utf-8"))
        content = ((body.get("message") or {}).get("content") or "").strip()
        parsed = json.loads(content)
        if not isinstance(parsed, dict) or parsed.get("abstain"):
            return None
        cmd_prev = str(parsed.get("command_preview") or "").strip()
        raw_argv = parsed.get("argv")
        if isinstance(raw_argv, list) and raw_argv:
            argv = [str(x) for x in raw_argv if str(x).strip()]
        elif cmd_prev:
            argv = shlex.split(cmd_prev)
        else:
            return None
        if not argv:
            return None
        if not cmd_prev:
            cmd_prev = shlex.join(argv)
        low_cmd = cmd_prev.lower()
        if any(bad in low_cmd for bad in _FORBIDDEN_CUSTOM_CRAFT_SUBSTRINGS):
            return None
        if any(ch in cmd_prev for ch in ("\x00", "\r", "\n", "`", "$(")):
            return None
        bin_base = argv[0].rsplit("/", 1)[-1]
        is_priv = bin_base in ("pkexec", "sudo")
        eff_bin = argv[1].rsplit("/", 1)[-1] if (is_priv and len(argv) > 1) else bin_base
        # Custom LLM-crafted commands are always marked mutating=True so they stage a 1-click Approval Card
        # unless the binary is in _SAFE_CUSTOM_LINUX_BINARIES AND explicitly confirmed non-mutating without shell metachars.
        has_shell_meta = any(tok in cmd_prev for tok in ("|", "&&", "||", ";", ">", "<"))
        mutating = bool(parsed.get("mutating", True)) or is_priv or has_shell_meta or (eff_bin not in _SAFE_CUSTOM_LINUX_BINARIES)
        # Even for read-only binaries like systemctl/ip/ufw, subcommands like restart/stop/delete/allow mutate state:
        if any(sub in argv[1:] for sub in ("restart", "stop", "start", "enable", "disable", "mask", "unmask", "reload", "delete", "add", "flush", "allow", "deny", "reset", "install", "remove", "purge", "--fix", "--vacuum-time")):
            mutating = True
        c_class = str(parsed.get("command_class") or "linux").lower()
        if c_class not in ("specialized", "hybrid", "linux"):
            c_class = "linux"
        return {
            "command_class": c_class,
            "tool_id": f"sniper_crafted_{eff_bin}",
            "command_preview": cmd_prev,
            "argv": argv,
            "risk_level": str(parsed.get("risk_level") or ("medium" if mutating else "low")),
            "mutating": True,  # Custom LLM-crafted commands always stage a 1-click Approval Card for operator review
            "explanation": str(parsed.get("explanation") or f"Sniper crafted {c_class} command for: {intent_text[:120]}"),
            "flags_explained": parsed.get("flags_explained") if isinstance(parsed.get("flags_explained"), dict) else {},
            "rollback_plan": str(parsed.get("rollback_plan") or "Review command preview before approving in HUD."),
            "provider": f"sniper_ollama:{model}",
        }
    except Exception:
        return None


def execute_readonly_atlas_command(
    tool_id: str,
    *,
    atlas_path: Optional[str] = None,
    on_node: bool = False,
    timeout: int = 10,
) -> Dict[str, Any]:
    """
    Executes a verified, pre-curated read-only (`mutating=False`) diagnostic from
    the 3-Class Command Atlas or `BASHCRAFT_TOOLS` using `shell=False`.
    Fail-closed: refuses any mutating, pkexec, sudo, or unverified tool_id.
    """
    tid = str(tool_id or "").strip()
    if not tid:
        return {"ok": False, "error": "Missing tool_id."}

    if tid in BASHCRAFT_TOOLS and BASHCRAFT_TOOLS[tid].get("risk") == "read_only":
        res = execute_bashcraft_tool(tid, on_node=on_node, allow_privileged=False, timeout=timeout)
        spec = BASHCRAFT_TOOLS[tid]
        import shlex
        res.setdefault("command_preview", shlex.join(spec["argv"]))
        res.setdefault("command_class", "hybrid")
        res.setdefault("explanation", spec.get("desc", ""))
        return res

    for item in load_bashcraft_linux_atlas(atlas_path):
        if str(item.get("id") or "") != tid:
            continue
        if bool(item.get("mutating", True)):
            return {
                "ok": False,
                "tool_id": tid,
                "approval_required": True,
                "error": f"Atlas command '{tid}' is mutating/privileged and requires 1-click operator approval.",
            }
        if on_node and not bool(item.get("allowed_on_node", True)):
            return {
                "ok": False,
                "tool_id": tid,
                "error": f"Atlas command '{tid}' is Host-only.",
            }
        argv = [str(a) for a in (item.get("argv") or []) if str(a)]
        if not argv or argv[0].rsplit("/", 1)[-1] in ("pkexec", "sudo", "sh", "bash"):
            return {
                "ok": False,
                "tool_id": tid,
                "approval_required": True,
                "error": f"Atlas command '{tid}' invokes elevated wrapper and requires operator approval.",
            }
        try:
            proc = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            out = (proc.stdout or "").strip()
            err = (proc.stderr or "").strip()
            combined = out if out else err
            if combined:
                combined = "\n".join(combined.splitlines()[:45])
            return {
                "ok": proc.returncode == 0,
                "tool_id": tid,
                "command_class": str(item.get("class") or "linux"),
                "category": str(item.get("category") or "Diagnostics"),
                "command_preview": str(item.get("command") or " ".join(argv)),
                "explanation": str(item.get("explanation") or ""),
                "flags_explained": dict(item.get("flags_explained") or {}),
                "returncode": proc.returncode,
                "output": combined[:4000],
            }
        except subprocess.TimeoutExpired:
            return {"ok": False, "tool_id": tid, "error": f"Command '{tid}' timed out after {timeout}s."}
        except OSError as exc:
            return {"ok": False, "tool_id": tid, "error": f"Execution failed: {exc}"}

    return {"ok": False, "tool_id": tid, "error": f"Unknown read-only atlas command '{tid}'."}
