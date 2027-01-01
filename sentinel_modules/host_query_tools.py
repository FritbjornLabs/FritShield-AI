"""
Read-only Host/Node query tools for the FritShield Hive AI ("query this host from my phone").

Design rules:
- Every tool is READ-ONLY and allowlisted; no tool mutates the system or runs a shell.
- Tools avoid netlink/iptables (the hive service sandbox blocks AF_NETLINK), reading
  /proc, /etc/ufw, state JSON files and `systemctl is-active` instead.
- Output is compact, secret-redacted text suitable for an LLM context window.
- The same module is used on the Host (Host AI) and on nodes (node AI in Hive Chat).
"""

from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import time
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Tuple
from .safe_http import safe_urlopen

MAX_TOOL_OUTPUT = 1800
_SECRET_RE = re.compile(r"(?i)(token|secret|password|passwd|api[_-]?key|private)[\"'\s:=]+[^\s\"',}]+")

KEY_SERVICES = (
    "sentinel-healer.service",
    "fritnet-host-hive.service",
    "fritnet-client-ai.service",
    "fritshield-updater.service",
    "ufw.service",
    "auditd.service",
    "clamav-daemon.service",
    "clamav-freshclam.service",
    "ollama.service",
    "ssh.service",
    "usbguard.service",
)


def _clip(text: str, limit: int = MAX_TOOL_OUTPUT) -> str:
    text = _SECRET_RE.sub(lambda m: f"{m.group(1)}=<redacted>", str(text or ""))
    return text if len(text) <= limit else text[: limit - 20] + "\n…(truncated)"


def _read(path: str, limit: int = 65536) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read(limit)
    except OSError:
        return ""


def _run_ro(argv: List[str], timeout: float = 6.0) -> Tuple[int, str]:
    """Runs a fixed, allowlisted read-only argv (never via a shell)."""
    allowed = {"systemctl", "journalctl", "uptime", "hostname", "lsblk"}
    if not argv or os.path.basename(argv[0]) not in allowed:
        return 126, "blocked"
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
        return p.returncode, (p.stdout or p.stderr or "").strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, str(exc)


# ---------------------------------------------------------------------------
# Individual tools
# ---------------------------------------------------------------------------
def tool_system_overview(_ctx: Dict[str, Any]) -> str:
    load = _read("/proc/loadavg").split()[:3]
    up = float((_read("/proc/uptime").split() or ["0"])[0])
    mem = _meminfo()
    total = mem.get("MemTotal", 0) / 1024
    avail = mem.get("MemAvailable", 0) / 1024
    used_pct = (1 - avail / total) * 100 if total else 0.0
    cpus = os.cpu_count() or 1
    st = os.statvfs("/")
    root_used = (1 - st.f_bavail / st.f_blocks) * 100 if st.f_blocks else 0.0
    return (
        f"hostname={socket.gethostname()} uptime={up / 3600:.1f}h cpus={cpus} "
        f"load(1/5/15)={'/'.join(load)} mem_used={used_pct:.0f}% ({avail:.0f}MB free of {total:.0f}MB) "
        f"root_disk_used={root_used:.0f}% kernel={os.uname().release}"
    )


def _meminfo() -> Dict[str, int]:
    out: Dict[str, int] = {}
    for line in _read("/proc/meminfo").splitlines():
        parts = line.replace(":", "").split()
        if len(parts) >= 2 and parts[1].isdigit():
            out[parts[0]] = int(parts[1])
    return out


def tool_disk_usage(_ctx: Dict[str, Any]) -> str:
    rows = []
    seen = set()
    for line in _read("/proc/mounts").splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        dev, mnt, fstype = parts[0], parts[1], parts[2]
        if fstype in ("tmpfs", "devtmpfs", "proc", "sysfs", "cgroup2", "overlay", "squashfs", "securityfs",
                      "debugfs", "tracefs", "configfs", "fusectl", "pstore", "bpf", "mqueue", "hugetlbfs",
                      "autofs", "binfmt_misc", "efivarfs", "devpts", "nsfs", "ramfs", "fuse.portal", "rpc_pipefs"):
            continue
        if dev in seen or mnt.startswith("/snap"):
            continue
        seen.add(dev)
        try:
            st = os.statvfs(mnt)
        except OSError:
            continue
        if not st.f_blocks:
            continue
        size_gb = st.f_blocks * st.f_frsize / 1e9
        free_gb = st.f_bavail * st.f_frsize / 1e9
        rows.append(f"{mnt} ({fstype}) {size_gb:.1f}GB total, {free_gb:.1f}GB free, {(1 - free_gb / size_gb) * 100:.0f}% used")
    return "\n".join(rows[:12]) or "no block filesystems found"


def tool_services(_ctx: Dict[str, Any]) -> str:
    rows = []
    for svc in KEY_SERVICES:
        code, out = _run_ro(["systemctl", "is-active", svc], timeout=3)
        state = (out or "unknown").splitlines()[0] if out else "unknown"
        if state in ("inactive", "unknown") and code == 4:
            continue  # unit not installed
        rows.append(f"{svc}: {state}")
    code, failed = _run_ro(["systemctl", "--failed", "--no-legend", "--plain", "--no-pager"], timeout=4)
    failed_units = [ln.split()[0] for ln in (failed or "").splitlines() if ln.strip()]
    rows.append(f"failed_units: {', '.join(failed_units[:10]) or 'none'}")
    return "\n".join(rows)


def _parse_proc_net(path: str, v6: bool = False) -> List[Tuple[str, int]]:
    out = []
    for line in _read(path).splitlines()[1:]:
        parts = line.split()
        if len(parts) < 4 or parts[3] != "0A":  # LISTEN
            continue
        addr, port_hex = parts[1].rsplit(":", 1)
        port = int(port_hex, 16)
        if v6:
            loop = addr in ("00000000000000000000000001000000",)
            anyaddr = set(addr) == {"0"}
            ip = "::1" if loop else ("::" if anyaddr else "v6")
        else:
            b = bytes.fromhex(addr)[::-1]
            ip = ".".join(str(x) for x in b)
        out.append((ip, port))
    return out


def tool_listening_ports(_ctx: Dict[str, Any]) -> str:
    socks = _parse_proc_net("/proc/net/tcp") + _parse_proc_net("/proc/net/tcp6", v6=True)
    exposed, local = set(), set()
    for ip, port in socks:
        (local if ip.startswith("127.") or ip == "::1" else exposed).add(port)
    return (
        f"exposed (non-loopback) TCP listeners: {sorted(exposed) or 'none'}\n"
        f"loopback-only TCP listeners: {sorted(local - exposed) or 'none'}"
    )


def tool_firewall(_ctx: Dict[str, Any]) -> str:
    conf = _read("/etc/ufw/ufw.conf")
    enabled = "ENABLED=yes" in conf
    rules = []
    for path in ("/etc/ufw/user.rules", "/etc/ufw/user6.rules"):
        for line in _read(path).splitlines():
            if line.startswith("### tuple ###"):
                rules.append(line.replace("### tuple ###", "").strip())
    default = _read("/etc/default/ufw")
    pol = re.findall(r'DEFAULT_(INPUT|OUTPUT|FORWARD)_POLICY="(\w+)"', default)
    if not conf and not rules:
        return "ufw config not readable from this context"
    return (
        f"ufw enabled={enabled} default_policies={dict(pol)}\n"
        f"rules ({len(rules)}):\n" + "\n".join(rules[:25])
    )


def tool_auth_activity(_ctx: Dict[str, Any]) -> str:
    code, out = _run_ro(
        ["journalctl", "--since", "-6h", "--no-pager", "-q", "-o", "cat",
         "_COMM=sshd", "+", "_COMM=sudo", "+", "_COMM=pkexec", "+", "SYSLOG_IDENTIFIER=sshd-session"],
        timeout=6,
    )
    lines = out.splitlines() if code == 0 else []
    if not lines:
        log = _read("/var/log/auth.log", 400000).splitlines()[-400:]
        lines = log
    failed = [ln for ln in lines if re.search(r"Failed password|Invalid user|authentication failure", ln)]
    accepted = [ln for ln in lines if "Accepted " in ln]
    sudo = [ln for ln in lines if "COMMAND=" in ln]
    pk = [ln for ln in lines if "pkexec" in ln.lower() and "executing" in ln.lower()]
    srcs: Dict[str, int] = {}
    for ln in failed:
        m = re.search(r"from (\S+)", ln)
        if m:
            srcs[m.group(1)] = srcs.get(m.group(1), 0) + 1
    tail = "\n".join(_clip(ln, 200) for ln in (accepted[-3:] + failed[-3:]))
    return (
        f"last 6h: ssh_failed={len(failed)} ssh_accepted={len(accepted)} sudo_cmds={len(sudo)} pkexec={len(pk)}\n"
        f"top failed sources: {sorted(srcs.items(), key=lambda kv: -kv[1])[:5] or 'none'}\n{tail}"
    )


def tool_updates(_ctx: Dict[str, Any]) -> str:
    raw = _read("/run/sentinel-healer/updater_status.json")
    if not raw:
        return "updater status unavailable"
    try:
        d = json.loads(raw)
    except ValueError:
        return "updater status unreadable"
    repos = ", ".join(f"{r.get('name')}@{r.get('commit')}({r.get('status')}, behind={r.get('behind')})" for r in d.get("repos", []))
    return f"last_check={d.get('last_check_utc')} auto_update={d.get('auto_update')} repos: {repos}"


def tool_ollama(_ctx: Dict[str, Any]) -> str:
    try:
        with safe_urlopen("http://127.0.0.1:11434/api/ps", timeout=2) as r:
            ps = json.loads(r.read().decode())
        with safe_urlopen("http://127.0.0.1:11434/api/tags", timeout=2) as r:
            tags = json.loads(r.read().decode())
        loaded = [m.get("name") for m in ps.get("models", [])]
        avail = [m.get("name") for m in tags.get("models", [])]
        return f"ollama up; loaded={loaded or 'none'}; installed={avail[:12]}"
    except Exception as exc:
        return f"ollama unreachable ({type(exc).__name__})"


def tool_hive_fleet(ctx: Dict[str, Any]) -> str:
    snap = _snapshot(ctx)
    if not snap:
        return "hive snapshot unavailable"
    rows = [
        f"host={snap.get('host')} posture={(snap.get('posture') or {}).get('host_posture')} "
        f"rule_version={snap.get('rule_version')} online={snap.get('node_count')}"
    ]
    for n in (snap.get("registered_nodes") or [])[:20]:
        rm = n.get("resource_metrics") or {}
        age = ""
        if n.get("last_seen_epoch"):
            age = f" seen {int(time.time() - float(n['last_seen_epoch']))}s ago"
        rows.append(
            f"- {n.get('node_id')} [{n.get('kind', 'node')}] {'online' if n.get('online') else 'OFFLINE'} "
            f"posture={n.get('posture')} ver={n.get('software_version')} cpu={rm.get('cpu_percent')} ram={rm.get('ram_percent')}{age}"
        )
    return "\n".join(rows)


def tool_security_alerts(ctx: Dict[str, Any]) -> str:
    snap = _snapshot(ctx)
    if not snap:
        return "hive snapshot unavailable"
    alerts = snap.get("correlation_alerts") or []
    adv = snap.get("ai_advisories") or []
    rows = [f"correlation_alerts={len(alerts)} ai_advisories={len(adv)}"]
    for a in alerts[-5:]:
        rows.append(f"- ALERT {json.dumps(a, default=str)[:220]}")
    for a in adv[-5:]:
        rows.append(f"- ADVISORY {json.dumps(a, default=str)[:220]}")
    return "\n".join(rows)


def tool_recent_events(ctx: Dict[str, Any]) -> str:
    events_fn = ctx.get("recent_events")
    if callable(events_fn):
        evs = events_fn(15)
        return "\n".join(f"[{time.strftime('%H:%M:%S', time.localtime(e['ts']))}] {e['severity']} {e['kind']}: {e['title']}" for e in evs) or "no recent events"
    return "event feed unavailable"


def tool_node_detail(ctx: Dict[str, Any]) -> str:
    nid = str(ctx.get("node_id") or "").strip()
    snap = _snapshot(ctx)
    for n in (snap.get("connected_nodes") or []):
        if n.get("node_id") == nid:
            n2 = {k: v for k, v in n.items() if k not in ("token",)}
            return _clip(json.dumps(n2, default=str, indent=0))
    for n in (snap.get("registered_nodes") or []):
        if n.get("node_id") == nid:
            return _clip(json.dumps(n, default=str))
    return f"node '{nid}' not found"


def tool_clamav(ctx: Dict[str, Any]) -> str:
    snap = _snapshot(ctx)
    rows = []
    hc = snap.get("host_clam") or snap.get("last_host_clam")
    if hc:
        rows.append(f"host: {json.dumps(hc, default=str)[:300]}")
    for n in (snap.get("connected_nodes") or []):
        st = (n.get("security_telemetry") or {})
        rows.append(f"{n.get('node_id')}: last_clam_status={st.get('last_clam_status')} quarantine={st.get('quarantine_count')}")
    return "\n".join(rows) or "no ClamAV results recorded yet"


def tool_task_results(ctx: Dict[str, Any]) -> str:
    """Recent delegated node tasks (endpoint_check / clam_scan / ...) and their reported results."""
    fn = ctx.get("tasks")
    tasks = fn() if callable(fn) else []
    if not tasks:
        return "no node tasks recorded yet"
    rows = []
    for t in tasks[-10:]:
        res = t.get("result")
        res_txt = json.dumps(res, default=str)[:260] if res else "-"
        rows.append(f"- {t.get('task_type')} on {t.get('assigned_to') or 'any'}: {t.get('status')} result={res_txt}")
    return "\n".join(rows)


def tool_lan_devices(ctx: Dict[str, Any]) -> str:
    """LAN neighbours (ARP) known to the Host, newest first, with first/last seen times."""
    fn = ctx.get("lan_devices")
    devs = fn() if callable(fn) else {}
    if not devs:
        return "no LAN neighbour data yet"
    now = time.time()
    rows = sorted(devs.items(), key=lambda kv: -float(kv[1].get("first_seen") or 0))
    out = [f"{len(devs)} LAN neighbours known (ARP):"]
    for mac, d in rows[:20]:
        fs = float(d.get("first_seen") or 0)
        ls = float(d.get("last_seen") or 0)
        out.append(f"- {d.get('ip')} {mac} on {d.get('dev')} first_seen {int((now - fs) / 3600)}h ago, last_seen {int(now - ls)}s ago")
    return "\n".join(out)


def _snapshot(ctx: Dict[str, Any]) -> Dict[str, Any]:
    fn = ctx.get("snapshot")
    if callable(fn):
        try:
            return fn() or {}
        except Exception:
            return {}
    raw = _read("/run/sentinel-healer/hive_snapshot.json", 2_000_000)
    try:
        return json.loads(raw) if raw else {}
    except ValueError:
        return {}


# id -> (description, fn, keywords)
TOOLS: Dict[str, Tuple[str, Callable[[Dict[str, Any]], str], Tuple[str, ...]]] = {
    "system_overview": ("CPU load, memory, uptime, root disk, kernel", tool_system_overview,
                         ("load", "cpu", "memory", "ram", "uptime", "how is", "health", "status", "overview", "kernel", "slow")),
    "disk_usage": ("Per-filesystem disk usage", tool_disk_usage, ("disk", "space", "storage", "full", "drive", "partition")),
    "services": ("State of key FritShield/security systemd services + failed units", tool_services,
                 ("service", "daemon", "running", "systemd", "failed", "healer", "clamav", "ollama", "ssh", "usbguard", "audit")),
    "listening_ports": ("Exposed vs loopback TCP listening ports", tool_listening_ports, ("port", "listen", "exposed", "open", "socket")),
    "firewall": ("UFW enabled state, default policies and rules", tool_firewall, ("firewall", "ufw", "rule", "block", "allow", "gate")),
    "auth_activity": ("SSH logins/failures, sudo and pkexec use in last 6h", tool_auth_activity,
                      ("login", "ssh", "auth", "sudo", "pkexec", "brute", "failed password", "who", "intrus")),
    "updates": ("FritShield pull-only updater status per repo", tool_updates, ("update", "version", "commit", "upgrade", "behind")),
    "ollama": ("Local AI (Ollama) status and models", tool_ollama, ("ollama", "model", "ai ", "gemma", "llm")),
    "hive_fleet": ("Fleet: every registered node/phone, online state, posture", tool_hive_fleet,
                   ("node", "fleet", "laptop", "phone", "device", "online", "offline", "paired", "hive")),
    "security_alerts": ("Correlation alerts and AI advisories", tool_security_alerts,
                        ("alert", "threat", "advis", "anomal", "attack", "malware", "secure", "safe", "risk",
                         "suspicious", "compromis", "intrus", "hack", "wrong", "problem", "network")),
    "recent_events": ("Latest Hive events (pairing, revocations, posture changes)", tool_recent_events,
                      ("event", "recent", "happened", "log", "today", "latest")),
    "clamav": ("ClamAV scan status/quarantine per node", tool_clamav, ("clam", "scan", "virus", "quarantin", "infect")),
    "task_results": ("Recent node tasks (endpoint_check, clam_scan, ...) and their reported results", tool_task_results,
                     ("result", "task", "scan", "check", "finished", "done", "report")),
    "lan_devices": ("LAN neighbours seen by the Host (IP/MAC, first/last seen)", tool_lan_devices,
                    ("network", "lan", "wifi", "device", "neighbo", "unknown", "suspicious", "router", "who is on")),
}


def select_tools(prompt: str, max_tools: int = 4) -> List[str]:
    low = f" {prompt.lower()} "
    scored: List[Tuple[int, str]] = []
    for tid, (_d, _f, kws) in TOOLS.items():
        score = sum(1 for k in kws if k in low)
        if score:
            scored.append((score, tid))
    scored.sort(key=lambda s: -s[0])
    chosen = [t for _s, t in scored[:max_tools]]
    if not chosen:
        chosen = ["system_overview", "hive_fleet"]
    return chosen


def run_tool(tool_id: str, ctx: Optional[Dict[str, Any]] = None) -> str:
    spec = TOOLS.get(tool_id)
    if spec is None:
        return f"unknown tool '{tool_id}'"
    try:
        return _clip(spec[1](ctx or {}))
    except Exception as exc:  # tools must never crash the caller
        return f"tool error: {type(exc).__name__}: {exc}"


#: Actions the AI may *request*. Execution is decided by the caller-provided `request_action`
#: callback (operator approval gates, allowlists, rate limits live in the gateway, not here).
AI_ACTIONS: Dict[str, str] = {
    "endpoint_check": "Run a fresh endpoint/posture check on a node (read-only diagnostic; result is reported back later)",
    "clam_scan": "ClamAV malware scan of /tmp, /var/tmp, /dev/shm on a node (result is reported back later)",
    "attest": "Ask one node to re-attest its integrity (signed C2 directive)",
    "suite_update": "Pull-only FritShield update on node(s) (needs operator approval)",
    "lockdown": "Re-apply the node's security tier / lockdown (needs operator approval)",
    "revoke_node": "Revoke a node's credentials and evict it from the Hive (needs operator approval)",
}


def ollama_tool_schemas(include_actions: bool = False) -> List[Dict[str, Any]]:
    """Ollama `/api/chat` `tools` schema for native function calling."""
    out = []
    for tid, (desc, _f, _k) in TOOLS.items():
        params: Dict[str, Any] = {"type": "object", "properties": {}, "required": []}
        out.append({"type": "function", "function": {"name": tid, "description": desc, "parameters": params}})
    out.append({
        "type": "function",
        "function": {
            "name": "node_detail",
            "description": "Full telemetry record for one paired node (use the exact node_id from hive_fleet)",
            "parameters": {"type": "object", "properties": {"node_id": {"type": "string"}}, "required": ["node_id"]},
        },
    })
    if include_actions:
        out.append({
            "type": "function",
            "function": {
                "name": "request_action",
                "description": (
                    "Take a real FritShield action on the fleet. Low-risk diagnostics may run immediately; anything "
                    "else is sent to the human operator for approval. The tool result tells you exactly what happened. "
                    "Actions: " + "; ".join(f"{k}: {v}" for k, v in AI_ACTIONS.items())
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "action": {"type": "string", "enum": sorted(AI_ACTIONS)},
                        "target_node": {"type": "string", "description": "exact node_id, or * for all online nodes"},
                        "reason": {"type": "string", "description": "one sentence: why this action is needed"},
                    },
                    "required": ["action", "target_node", "reason"],
                },
            },
        })
    try:
        from .bashcraft import bashcraft_tool_schemas
        out.extend(bashcraft_tool_schemas())
    except Exception:
        pass
    return out


def _ollama_chat(messages: List[Dict[str, Any]], *, model: str, ctx_size: int, tools: Optional[List[Dict[str, Any]]] = None,
                 stream: bool = False, timeout: float = 90.0, url: str = "http://127.0.0.1:11434/api/chat",
                 num_predict: int = 700):
    body: Dict[str, Any] = {
        "model": model,
        "stream": stream,
        "think": False,
        "keep_alive": "30m",
        "messages": messages,
        "options": {"num_ctx": ctx_size, "num_predict": num_predict, "temperature": 0.2},
    }
    if tools:
        body["tools"] = tools
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}, method="POST")
    return safe_urlopen(req, timeout=timeout)


def _models_from_env() -> Tuple[Tuple[str, int], ...]:
    """`FRITSHIELD_CHAT_MODELS="gemma4:e4b=8192,gemma4:e2b=6144"` overrides the chat model ladder."""
    raw = os.environ.get("FRITSHIELD_CHAT_MODELS", "").strip()
    out: List[Tuple[str, int]] = []
    for part in raw.split(","):
        name, _, size = part.strip().partition("=")
        if re.fullmatch(r"[A-Za-z0-9._:/-]{1,80}", name or ""):
            out.append((name, int(size) if size.isdigit() else 8192))
    return tuple(out)


# Best-first. gemma4:e4b (7.5B total / ~4B effective) is the strongest model that runs at usable speed on
# the Host (8 CPU cores, 2 GB GTX 1050 → CPU inference, ~8 tok/s). `gemma4-smart` shares its weights but
# bakes in the JSON triage system prompt for sentinel-healer, so the raw tag is used for conversation.
DEFAULT_MODELS: Tuple[Tuple[str, int], ...] = _models_from_env() or (("gemma4:e4b", 8192), ("gemma4:e2b", 6144), ("gemma4-fast", 8192))
MAX_TOOL_ROUNDS = 4

_FALSE_ACTION_RE = re.compile(
    r"(?i)\b(i\s*(?:have|'ve)\s+(?:now\s+)?(?:run|started|launched|queued|initiated|scanned|executed|performed|triggered)"
    r"|scan\s+(?:is\s+|was\s+)?(?:complete|completed|finished|done)"
    r"|(?:has|have)\s+been\s+(?:scanned|locked\s+down|revoked|updated))"
)


def answer_question(
    prompt: str,
    *,
    role_desc: str,
    ctx: Optional[Dict[str, Any]] = None,
    history: Optional[List[Dict[str, Any]]] = None,
    models: Optional[Tuple[Tuple[str, int], ...]] = None,
    emit: Optional[Callable[[Dict[str, Any]], None]] = None,
    ollama_url: str = "http://127.0.0.1:11434/api/chat",
    max_rounds: int = MAX_TOOL_ROUNDS,
) -> Dict[str, Any]:
    """
    Answers an operator question as an investigating agent.

    1. Pre-runs keyword-matched read-only tools (cheap grounding; emits `{"type":"tool"}` events).
    2. Lets the model call further tools itself for up to `max_rounds` rounds, including
       `request_action` when the caller provides `ctx["request_action"]` (approval-gated in the gateway).
    3. Returns the final answer (`{"type":"delta"}`), falling back to a deterministic summary.
    """
    ctx = dict(ctx or {})
    models = models or DEFAULT_MODELS
    emit = emit or (lambda _e: None)
    request_action = ctx.get("request_action") if callable(ctx.get("request_action")) else None
    results: Dict[str, str] = {}
    actions_taken: List[Dict[str, Any]] = []
    for tid in select_tools(prompt):
        results[tid] = run_tool(tid, ctx)
        emit({"type": "tool", "name": tid, "summary": results[tid].splitlines()[0][:160] if results[tid] else ""})
    focus = str(ctx.get("focus_node") or "").strip()
    m = re.search(r"\b(?:node|laptop|device)\s+([A-Za-z0-9._-]{2,64})", prompt)
    nid = focus or (m.group(1) if m else "")
    if nid:
        results["node_detail"] = run_tool_node({**ctx, "node_id": nid})
        emit({"type": "tool", "name": "node_detail", "summary": f"node {nid}"})

    act_rule = (
        "You CAN act: call request_action to run FritShield actions (endpoint_check, clam_scan, attest, suite_update, "
        "lockdown, revoke_node). Diagnostics may run immediately; risky actions go to the operator for approval. "
        "When the operator asks you to do something, DO it with request_action instead of telling them to. "
        if request_action else
        "You cannot take actions in this context; recommend the specific FritShield action instead. "
    )
    sys_msg = (
        f"{role_desc} You are an investigating security agent, not a lookup table: call the read-only tools you need "
        "(several if useful) before answering, and correlate what you find. "
        f"{act_rule}"
        "HARD RULES: never invent facts, paths, versions or numbers; only state what tool results show. NEVER say an action "
        "ran, completed or found something unless a tool result in THIS conversation says so — queued work reports back "
        "later. If data is missing, say which tool or action would get it. Answer concisely (<=8 short lines), plain text."
    )
    facts = "\n\n".join(f"[{tid}]\n{out}" for tid, out in results.items())
    msgs: List[Dict[str, Any]] = [{"role": "system", "content": sys_msg}]
    for h in (history or [])[-8:]:
        if isinstance(h, dict) and h.get("role") in ("user", "assistant") and str(h.get("content") or "").strip():
            msgs.append({"role": h["role"], "content": str(h["content"])[:800]})
    msgs.append({"role": "user", "content": f"Pre-fetched tool results:\n{facts}\n\nOperator: {prompt}"})
    tools = ollama_tool_schemas(include_actions=bool(request_action))
    base_len = len(msgs)

    def _call_tool(name: str, args: Dict[str, Any]) -> str:
        if name == "node_detail":
            return run_tool_node({**ctx, "node_id": (args or {}).get("node_id")})
        if name == "request_action":
            if not request_action:
                return "request_action is not available here"
            try:
                res = request_action(str(args.get("action") or ""), str(args.get("target_node") or ""),
                                     str(args.get("reason") or "")[:300])
            except Exception as exc:  # gateway refusals must not crash the agent
                res = {"status": "error", "message": f"{type(exc).__name__}: {exc}"}
            actions_taken.append({"action": args.get("action"), "target_node": args.get("target_node"), **(res or {})})
            return json.dumps(res, default=str)[:900]
        return run_tool(name, ctx)

    for model, ctx_size in models:
        del msgs[base_len:]
        actions_taken.clear()
        try:
            content = ""
            for rnd in range(max(1, max_rounds) + 1):
                offer = tools if rnd < max_rounds else None  # last round: force a final answer
                with _ollama_chat(msgs, model=model, ctx_size=ctx_size, tools=offer, timeout=180, url=ollama_url) as resp:
                    out = json.loads(resp.read().decode())
                msg = out.get("message") or {}
                calls = msg.get("tool_calls") or []
                if not calls:
                    content = str(msg.get("content") or "").strip()
                    break
                msgs.append({"role": "assistant", "content": msg.get("content") or "", "tool_calls": calls})
                for call in calls[:4]:
                    fn = call.get("function") or {}
                    name = str(fn.get("name") or "")
                    args = fn.get("arguments") or {}
                    if isinstance(args, str):
                        try:
                            args = json.loads(args)
                        except ValueError:
                            args = {}
                    if name == "bashcraft_list":
                        from .bashcraft import list_bashcraft_tools
                        res_txt = json.dumps(list_bashcraft_tools(), indent=2)
                    elif name == "bashcraft_run":
                        from .bashcraft import execute_bashcraft_tool
                        bc_res = execute_bashcraft_tool(
                            str((args if isinstance(args, dict) else {}).get("tool_id") or ""),
                            reason=str((args if isinstance(args, dict) else {}).get("reason") or ""),
                            allow_privileged=False,
                        )
                        res_txt = bc_res.get("output") or bc_res.get("error") or json.dumps(bc_res)
                    else:
                        res_txt = _call_tool(name, args if isinstance(args, dict) else {})
                    results.setdefault(name, res_txt)
                    emit({"type": "tool", "name": name, "summary": res_txt.splitlines()[0][:160] if res_txt else ""})
                    msgs.append({"role": "tool", "content": res_txt, "tool_name": name})
            if content:
                executed = any(a.get("status") in ("queued", "executed", "issued") for a in actions_taken)
                if not executed and _FALSE_ACTION_RE.search(content):
                    content += "\n(Note: no action was actually executed in this turn.)"
                emit({"type": "delta", "text": content})
                return {"ok": True, "provider": f"ollama:{model}", "reply": content, "tools": list(results),
                        "actions": list(actions_taken)}
        except Exception:
            continue

    # Deterministic fallback: just present the facts.
    reply = "Local AI unavailable — raw readings:\n" + "\n".join(
        f"• {tid}: {out.splitlines()[0] if out else 'n/a'}" for tid, out in results.items()
    )
    emit({"type": "delta", "text": reply})
    return {"ok": True, "provider": "host_deterministic", "reply": reply, "tools": list(results), "actions": list(actions_taken)}


def summarize(text: str, *, instruction: str, models: Optional[Tuple[Tuple[str, int], ...]] = None,
              ollama_url: str = "http://127.0.0.1:11434/api/chat") -> Optional[str]:
    """One tool-less LLM pass (task-result interpretation, proactive digests). Returns None if no model answers."""
    msgs = [{"role": "system", "content": instruction}, {"role": "user", "content": _clip(text, 6000)}]
    for model, ctx_size in (models or DEFAULT_MODELS):
        try:
            with _ollama_chat(msgs, model=model, ctx_size=ctx_size, timeout=180, url=ollama_url, num_predict=400) as resp:
                out = json.loads(resp.read().decode())
            content = str(((out.get("message") or {}).get("content")) or "").strip()
            if content:
                return content
        except Exception:
            continue
    return None


def run_tool_node(ctx: Dict[str, Any]) -> str:
    try:
        return _clip(tool_node_detail(ctx))
    except Exception as exc:
        return f"tool error: {exc}"
