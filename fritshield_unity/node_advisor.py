"""
Context-Aware Node Next-Step Advisor & BashCraft Bridge for FritShield Unity.

Inspects live Hub-and-Spoke node telemetry (posture, attestation, ClamAV status,
auth failures, service health, online state, and active BashCraft remote tunnel
leases) and generates prioritized, role-safe, 1-click next steps — including
staging an ephemeral BashCraft Pop-Up Remote Admin Tunnel when hands-on kernel
or CLI intervention is appropriate.
"""

from __future__ import annotations

import getpass
import json
import re
from typing import Any, Dict, List, Optional

_GENERIC_HOST_PREFIXES = {
    "laptop",
    "desktop",
    "workstation",
    "ws",
    "node",
    "host",
    "server",
    "client",
    "mobileman",
    "phone",
    "android",
    "ubuntu",
    "debian",
    "linux",
    "pc",
    "vm",
    "test",
    "sandbox",
    "fritshield",
    "sentinel",
    "fritnet",
    "unity",
    "bashcraft",
    "hive",
    "root",
    "nobody",
    "daemon",
}
_SSH_USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")


def infer_node_ssh_user(
    node_id: str,
    *,
    state_file_path: Optional[Any] = None,
    hive_snapshot_path: Optional[Any] = None,
    node_info: Optional[Dict[str, Any]] = None,
    host_target: Optional[str] = None,
    ssh_port: int = 22,
    probe_lan: bool = False,
) -> str:
    """
    Pick a helpful default SSH username for a paired node:
    1. Telemetry-reported `ssh_user` from `node_info` or live `hive_snapshot.json`.
    2. Most recent *verified* `ssh_user` (at least one rc=0 command/transfer) for `node_id`
       in BashCraft history (never poisoned by failed Permission-denied sessions).
    3. Leading username prefix if hostname follows Ubuntu's `<user>-<model>`
       convention (e.g., `aaron-HP-Laptop-14-fq0xxx` -> `aaron`), skipping
       generic device prefixes (`laptop`, `ws`, `node`, `fritshield`, etc.).
    4. Optional fast key-only BatchMode LAN probe across candidate usernames (`probe_lan=True`).
    5. Current local Host username fallback.
    """
    if isinstance(node_info, dict):
        sec_info = node_info.get("security_telemetry") if isinstance(node_info.get("security_telemetry"), dict) else {}
        for raw_cand in (node_info.get("ssh_user"), sec_info.get("ssh_user")):
            cand_str = str(raw_cand or "").strip()
            if cand_str and _SSH_USER_RE.match(cand_str):
                return cand_str

    try:
        from pathlib import Path
        from bashcraft.remote_admin import (
            COMMON_LAN_SSH_USERS,
            DEFAULT_HIVE_SNAPSHOT,
            DEFAULT_STATE_FILE,
            SSH_USER_RE,
            probe_lan_ssh_user,
            session_has_verified_ssh_auth,
        )

        hf = Path(hive_snapshot_path) if hive_snapshot_path is not None else DEFAULT_HIVE_SNAPSHOT
        if hf.is_file():
            try:
                snap = json.loads(hf.read_text(encoding="utf-8"))
                for section in ("connected_nodes", "registered_nodes"):
                    for item in snap.get(section) or []:
                        if not isinstance(item, dict) or str(item.get("node_id") or "") != node_id:
                            continue
                        sec = item.get("security_telemetry") if isinstance(item.get("security_telemetry"), dict) else {}
                        for raw_cand in (item.get("ssh_user"), sec.get("ssh_user")):
                            cand_str = str(raw_cand or "").strip()
                            if cand_str and SSH_USER_RE.match(cand_str):
                                return cand_str
            except Exception:
                pass

        sf = Path(state_file_path) if state_file_path is not None else DEFAULT_STATE_FILE
        if sf.is_file():
            raw = json.loads(sf.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                matching = [
                    item
                    for item in raw.values()
                    if isinstance(item, dict)
                    and str(item.get("node_id") or "") == node_id
                    and item.get("ssh_user")
                    and session_has_verified_ssh_auth(item)
                ]
                matching.sort(key=lambda x: float(x.get("created_at") or 0.0), reverse=True)
                for item in matching:
                    cand = str(item.get("ssh_user") or "").strip()
                    if SSH_USER_RE.match(cand):
                        return cand
    except Exception:
        COMMON_LAN_SSH_USERS = ("ubuntu", "debian", "admin", "fritshield", "user")  # type: ignore[assignment]
        probe_lan_ssh_user = None  # type: ignore[assignment]

    prefix_cand: Optional[str] = None
    clean = str(node_id or "").strip()
    if "-" in clean:
        prefix = clean.split("-", 1)[0].strip()
        if (
            prefix
            and prefix.islower()
            and prefix not in _GENERIC_HOST_PREFIXES
            and _SSH_USER_RE.match(prefix)
            and len(prefix) >= 2
        ):
            prefix_cand = prefix

    local_usr = "root"
    try:
        usr = getpass.getuser()
        if _SSH_USER_RE.match(usr):
            local_usr = usr
    except Exception:
        pass

    eff_target = str(host_target or (node_info or {}).get("peer_ip") or "").strip()
    if probe_lan and eff_target and probe_lan_ssh_user is not None:
        cands: List[str] = []
        if prefix_cand:
            cands.append(prefix_cand)
        if local_usr != "root":
            cands.append(local_usr)
        cands.extend(COMMON_LAN_SSH_USERS)
        probed = probe_lan_ssh_user(eff_target, cands, ssh_port=ssh_port)
        if probed:
            return probed

    if prefix_cand:
        return prefix_cand
    return local_usr


def build_node_suggestions(
    node_id: str,
    *,
    fleet_snapshot: Dict[str, Any],
    remote_sessions: Optional[List[Dict[str, Any]]] = None,
    role: str = "host",
) -> Dict[str, Any]:
    """
    Build prioritized, immediately clickable next-step suggestions for `node_id`
    based on live Hive telemetry and active BashCraft remote sessions.
    """
    is_host = role == "host"
    nodes = fleet_snapshot.get("nodes") or []
    node = next((n for n in nodes if str(n.get("node_id") or "") == node_id), None)
    sessions = [
        s
        for s in (remote_sessions or [])
        if str(s.get("node_id") or "") == node_id and s.get("status") in ("active", "pending_approval")
    ]

    peer_ip = str((node or {}).get("peer_ip") or "").strip()
    ssh_user = infer_node_ssh_user(node_id, node_info=node)
    online = bool((node or {}).get("online", False))
    kind = str((node or {}).get("kind") or "node")
    posture = str((node or {}).get("posture") or ("UNKNOWN" if node is None else "OFFLINE"))
    score = float((node or {}).get("attestation_score") or 0.0)
    sec = (node or {}).get("security_telemetry") if isinstance((node or {}).get("security_telemetry"), dict) else {}
    svcs = (node or {}).get("service_health") if isinstance((node or {}).get("service_health"), dict) else {}
    ai_rep = (node or {}).get("ai_report") if isinstance((node or {}).get("ai_report"), dict) else {}

    def _tunnel_params(reason: str, *, remote_cmd: str = "") -> Dict[str, Any]:
        p: Dict[str, Any] = {
            "node_id": node_id,
            "ssh_user": ssh_user,
            "ttl_minutes": 15,
            "reason": reason[:200],
        }
        if peer_ip:
            p["host_target"] = peer_ip
        if remote_cmd:
            p["remote_cmd"] = remote_cmd
        return p

    steps: List[Dict[str, Any]] = []
    findings: List[str] = []
    risk_level = "low"

    # 0. Active BashCraft remote tunnel lease already open for this node
    if is_host and sessions:
        active_s = sessions[0]
        sid = str(active_s.get("session_id") or "")
        rem_sec = int(active_s.get("remaining_seconds") or 0)
        findings.append(f"Active BashCraft tunnel lease {sid} ({rem_sec}s remaining)")
        steps.append(
            {
                "title": f"Manage Active Tunnel ({sid})",
                "detail": (
                    f"Ephemeral session to {active_s.get('ssh_user')}@{active_s.get('host_target')} "
                    f"is {active_s.get('status')} ({rem_sec}s left). Revoke immediately once maintenance finishes."
                ),
                "tone": "red",
                "action": {
                    "type": "cli",
                    "label": f"Revoke {sid}",
                    "tone": "red",
                    "command": f"bashcraft revoke {sid}",
                },
            }
        )

    # 1. Node not found or mobile device
    if node is None:
        risk_level = "medium"
        findings.append(f"Node '{node_id}' is not currently present in the Host Hive snapshot.")
        steps.append(
            {
                "title": "Refresh Fleet Snapshot",
                "detail": "Confirm which nodes are currently paired and heartbeating to the Host Hive.",
                "tone": "cyan",
                "action": {"type": "skill", "label": "Inspect Fleet", "tone": "cyan", "skill_id": "hive_fleet_status", "params": {}},
            }
        )
        if is_host:
            steps.append(
                {
                    "title": "Open Ephemeral BashCraft Tunnel (mDNS Fallback)",
                    "detail": f"Stage a key-only LAN SSH pop-up CMD window to {node_id}.local if the Hive agent is down.",
                    "tone": "emerald",
                    "action": {
                        "type": "skill",
                        "label": "Open Pop-Up Tunnel",
                        "tone": "emerald",
                        "skill_id": "bashcraft_remote_terminal",
                        "params": _tunnel_params(f"Direct recovery tunnel to unreachable node {node_id}"),
                    },
                }
            )
        return {
            "ok": True,
            "node_id": node_id,
            "found": False,
            "risk_level": risk_level,
            "peer_ip": peer_ip,
            "suggested_ssh_user": ssh_user,
            "summary": f"Node '{node_id}' was not found in live fleet telemetry.",
            "findings": findings,
            "steps": steps,
            "suggested_actions": [s["action"] for s in steps if s.get("action")],
        }

    if kind == "mobile":
        steps.append(
            {
                "title": "Inspect MobileMan Node Telemetry",
                "detail": f"Mobile companion '{node_id}' ({posture}). Remote SSH tunnels apply to Linux workstations only.",
                "tone": "cyan",
                "action": {"type": "skill", "label": "Query Node", "tone": "cyan", "skill_id": "node_query_status", "params": {"node_id": node_id}},
            }
        )
        if is_host:
            steps.append(
                {
                    "title": "Revoke Mobile Companion (If Lost/Unused)",
                    "detail": "Immediately remove its signed mobile device credentials from the Host Hive.",
                    "tone": "red",
                    "action": {"type": "skill", "label": "Revoke Device", "tone": "red", "skill_id": "revoke_hive_node", "params": {"node_id": node_id}},
                }
            )
        return {
            "ok": True,
            "node_id": node_id,
            "found": True,
            "risk_level": "low",
            "peer_ip": peer_ip,
            "suggested_ssh_user": ssh_user,
            "summary": f"MobileMan companion '{node_id}' ({posture}).",
            "findings": [f"Mobile companion device (posture={posture})"],
            "steps": steps,
            "suggested_actions": [s["action"] for s in steps if s.get("action")],
        }

    # 2. High-priority incident signals (CONTAINMENT / ELEVATED / low attestation / auth spikes)
    auth_fails = int(sec.get("auth_failures_5m") or 0)
    containment_active = bool(sec.get("containment_active")) or posture == "CONTAINMENT"
    clam_status = str(sec.get("last_clam_status") or "").lower()
    exposed_ports = int(sec.get("exposed_ports_count") or 0)
    bad_units = [
        u
        for u, st in svcs.items()
        if str(st).lower() == "failed"
        or (u in ("ufw.service", "auditd.service", "fritshield-updater.service") and str(st).lower() != "active")
    ]

    if containment_active or posture == "ELEVATED" or (online and score < 85.0) or auth_fails >= 5:
        risk_level = "high"
        findings.append(
            f"Elevated risk posture={posture}, attestation={score:.0f}%, auth_failures_5m={auth_fails}."
        )
        if is_host:
            steps.append(
                {
                    "title": "Challenge Ed25519 Integrity Attestation",
                    "detail": f"Verify cryptographic attestation and runtime posture on {node_id} before lifting restrictions.",
                    "tone": "gold",
                    "action": {"type": "skill", "label": "Attest Integrity", "tone": "gold", "skill_id": "c2_attest_node", "params": {"node_id": node_id}},
                }
            )
            steps.append(
                {
                    "title": "Open BashCraft Pop-Up Tunnel for Kernel Forensics",
                    "detail": (
                        f"Launch a standalone CMD window tunnelled to {ssh_user}@{peer_ip or (node_id + '.local')} "
                        "to run `:kernel`, `:audit`, `:net`, or `:sudo` commands interactively."
                    ),
                    "tone": "emerald",
                    "action": {
                        "type": "skill",
                        "label": "Open Pop-Up Tunnel",
                        "tone": "emerald",
                        "skill_id": "bashcraft_remote_terminal",
                        "params": _tunnel_params(f"Incident forensics on {node_id} (posture={posture}, score={score:.0f})"),
                    },
                }
            )
            steps.append(
                {
                    "title": "Purge Remote AI Context Cache",
                    "detail": "Clear local AI sessions and temporary triage caches if context poisoning is suspected.",
                    "tone": "red",
                    "action": {"type": "skill", "label": "Purge AI Context", "tone": "red", "skill_id": "c2_purge_context", "params": {"node_id": node_id}},
                }
            )

    # 3. Offline node recovery
    if not online:
        risk_level = "medium" if risk_level == "low" else risk_level
        findings.append(f"Node '{node_id}' is currently OFFLINE (not heartbeating to Host Hive).")
        if is_host:
            steps.append(
                {
                    "title": "Open BashCraft Pop-Up Tunnel (Out-of-Band LAN Recovery)",
                    "detail": (
                        f"Hive heartbeats stopped. Open a specialized pop-up CMD window over key-only LAN SSH "
                        f"to inspect `fritnet-client-ai.service` (`:services`) and kernel logs (`:kernel`)."
                    ),
                    "tone": "emerald",
                    "action": {
                        "type": "skill",
                        "label": "Open Recovery Tunnel",
                        "tone": "emerald",
                        "skill_id": "bashcraft_remote_terminal",
                        "params": _tunnel_params(f"Recover offline node {node_id} via BashCraft tunnel"),
                    },
                }
            )

    # 4. Real ClamAV error detection (live telemetry aware!)
    if clam_status == "error":
        risk_level = "medium" if risk_level == "low" else risk_level
        findings.append("Last ClamAV scan on this node reported status='error'.")
        if is_host:
            steps.append(
                {
                    "title": "Investigate ClamAV Error via Pop-Up BashCraft Tunnel",
                    "detail": (
                        f"Last ClamAV scan on {node_id} errored. Launch the specialized pop-up CMD tunnel "
                        "and run `:clam` or `:sudo systemctl status clamav-daemon` to repair."
                    ),
                    "tone": "gold",
                    "action": {
                        "type": "skill",
                        "label": "Tunnel & Debug ClamAV",
                        "tone": "gold",
                        "skill_id": "bashcraft_remote_terminal",
                        "params": _tunnel_params(f"Investigate ClamAV scan error on {node_id}"),
                    },
                }
            )
            steps.append(
                {
                    "title": "Re-Trigger Remote ClamAV Scan",
                    "detail": "Queue an allowlisted `clam_scan` directive after verifying ClamAV health.",
                    "tone": "cyan",
                    "action": {"type": "skill", "label": "Push ClamAV Scan", "tone": "cyan", "skill_id": "dispatch_node_command", "params": {"node_id": node_id, "cmd": "clam_scan"}},
                }
            )

    # 5. Degraded security services on node
    if bad_units:
        risk_level = "medium" if risk_level == "low" else risk_level
        findings.append(f"Inactive/failed security service(s): {', '.join(bad_units)}.")
        if is_host:
            steps.append(
                {
                    "title": f"Inspect Service Fault ({bad_units[0]}) via BashCraft Tunnel",
                    "detail": f"Run `:services` and `:sudo systemctl restart {bad_units[0]}` inside the pop-up tunnel window.",
                    "tone": "gold",
                    "action": {
                        "type": "skill",
                        "label": "Open Tunnel for Services",
                        "tone": "gold",
                        "skill_id": "bashcraft_remote_terminal",
                        "params": _tunnel_params(f"Repair degraded service(s) {', '.join(bad_units)} on {node_id}"),
                    },
                }
            )

    # 6. Always offer crisp baseline / hands-on remote tunnel + telemetry verification
    steps.append(
        {
            "title": "Query Live Node Telemetry",
            "detail": f"Pull latest attestation ({score:.0f}%), exposed ports ({exposed_ports}), and service states from Host Hub.",
            "tone": "cyan",
            "action": {"type": "skill", "label": "Query Telemetry", "tone": "cyan", "skill_id": "node_query_status", "params": {"node_id": node_id}},
        }
    )

    if is_host and not any(
        s.get("action", {}).get("skill_id") == "bashcraft_remote_terminal" for s in steps
    ):
        steps.append(
            {
                "title": "Open BashCraft Pop-Up Remote Tunnel",
                "detail": (
                    f"Launch a standalone CMD window tunnelled to {ssh_user}@{peer_ip or (node_id + '.local')} "
                    "for interactive remote kernel commands (`:kernel`, `:sudo`, `:shell`), local CLI (`:local`, `:unity`), and `:ai` co-pilot."
                ),
                "tone": "emerald",
                "action": {
                    "type": "skill",
                    "label": "Open Pop-Up Tunnel",
                    "tone": "emerald",
                    "skill_id": "bashcraft_remote_terminal",
                    "params": _tunnel_params(f"Interactive BashCraft tunnel session on {node_id}"),
                },
            }
        )

    if is_host and not any(s.get("action", {}).get("skill_id") == "c2_attest_node" for s in steps):
        steps.append(
            {
                "title": "Run Ed25519 Integrity Attestation",
                "detail": f"Issue a signed C2 attestation challenge to verify {node_id}'s integrity and pin.",
                "tone": "primary",
                "action": {"type": "skill", "label": "Attest Integrity", "tone": "primary", "skill_id": "c2_attest_node", "params": {"node_id": node_id}},
            }
        )

    if is_host:
        steps.append(
            {
                "title": "Run One-Shot Remote Kernel & Uptime Probe",
                "detail": "Stage an audited, non-interactive key-only SSH probe (`uname -a && uptime && systemctl --failed --no-pager`).",
                "tone": "cyan",
                "action": {
                    "type": "skill",
                    "label": "Remote Kernel Probe",
                    "tone": "cyan",
                    "skill_id": "bashcraft_remote_terminal",
                    "params": _tunnel_params(
                        f"Quick remote kernel & systemd health probe on {node_id}",
                        remote_cmd="uname -a && uptime && systemctl --failed --no-pager",
                    ),
                },
            }
        )

    if not findings:
        ai_sum = str(ai_rep.get("summary") or "").strip()
        findings.append(ai_sum or f"Node {node_id} is healthy (posture={posture}, attestation={score:.0f}%).")

    summary = (
        f"{node_id} ({'ONLINE' if online else 'OFFLINE'} | {posture} | {score:.0f}%"
        f"{f' | {peer_ip}' if peer_ip else ''}): " + " ".join(findings[:2])
    )

    return {
        "ok": True,
        "node_id": node_id,
        "found": True,
        "online": online,
        "posture": posture,
        "attestation_score": score,
        "risk_level": risk_level,
        "peer_ip": peer_ip,
        "suggested_ssh_user": ssh_user,
        "summary": summary,
        "findings": findings,
        "steps": steps[:6],
        "suggested_actions": [s["action"] for s in steps[:6] if s.get("action")],
    }
