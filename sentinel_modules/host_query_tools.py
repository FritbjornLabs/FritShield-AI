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
        with urllib.request.urlopen("http://127.0.0.1:11434/api/ps", timeout=2) as r:
            ps = json.loads(r.read().decode())
        with urllib.request.urlopen("http://127.0.0.1:11434/api/tags", timeout=2) as r:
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
                        ("alert", "threat", "advis", "anomal", "attack", "malware", "secure", "safe", "risk")),
    "recent_events": ("Latest Hive events (pairing, revocations, posture changes)", tool_recent_events,
                      ("event", "recent", "happened", "log", "today", "latest")),
    "clamav": ("ClamAV scan status/quarantine per node", tool_clamav, ("clam", "scan", "virus", "quarantin", "infect")),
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


def ollama_tool_schemas() -> List[Dict[str, Any]]:
    """Ollama `/api/chat` `tools` schema for native function calling (read-only tools only)."""
    out = []
    for tid, (desc, _f, _k) in TOOLS.items():
        params: Dict[str, Any] = {"type": "object", "properties": {}, "required": []}
        out.append({"type": "function", "function": {"name": tid, "description": desc, "parameters": params}})
    out.append({
        "type": "function",
        "function": {
            "name": "node_detail",
            "description": "Full telemetry record for one paired node",
            "parameters": {"type": "object", "properties": {"node_id": {"type": "string"}}, "required": ["node_id"]},
        },
    })
    return out


def _ollama_chat(messages: List[Dict[str, Any]], *, model: str, ctx_size: int, tools: Optional[List[Dict[str, Any]]] = None,
                 stream: bool = False, timeout: float = 90.0, url: str = "http://127.0.0.1:11434/api/chat"):
    body: Dict[str, Any] = {
        "model": model,
        "stream": stream,
        "think": False,
        "keep_alive": "15m",
        "messages": messages,
        "options": {"num_ctx": ctx_size, "num_predict": 512, "temperature": 0.2},
    }
    if tools:
        body["tools"] = tools
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}, method="POST")
    return urllib.request.urlopen(req, timeout=timeout)


DEFAULT_MODELS: Tuple[Tuple[str, int], ...] = (("gemma4:e2b", 6144), ("gemma4-fast", 8192))


def answer_question(
    prompt: str,
    *,
    role_desc: str,
    ctx: Optional[Dict[str, Any]] = None,
    history: Optional[List[Dict[str, Any]]] = None,
    models: Tuple[Tuple[str, int], ...] = DEFAULT_MODELS,
    emit: Optional[Callable[[Dict[str, Any]], None]] = None,
    ollama_url: str = "http://127.0.0.1:11434/api/chat",
) -> Dict[str, Any]:
    """
    Answers an operator question with grounded, read-only tool results.

    1. Keyword-selects relevant tools and runs them (emits `{"type":"tool"}` events).
    2. Offers the model native tool-calling for one extra round.
    3. Streams the final answer (`{"type":"delta"}`), falling back to a deterministic summary.
    """
    ctx = dict(ctx or {})
    emit = emit or (lambda _e: None)
    results: Dict[str, str] = {}
    for tid in select_tools(prompt):
        results[tid] = run_tool(tid, ctx)
        emit({"type": "tool", "name": tid, "summary": results[tid].splitlines()[0][:160] if results[tid] else ""})
    m = re.search(r"\b(?:node|laptop|device)\s+([A-Za-z0-9._-]{2,64})", prompt)
    if m:
        ctx["node_id"] = m.group(1)
        results["node_detail"] = run_tool_node(ctx)
        emit({"type": "tool", "name": "node_detail", "summary": f"node {m.group(1)}"})

    sys_msg = (
        f"{role_desc} You can ONLY see the read-only tool results provided; never invent facts, "
        "paths, versions or numbers. If data is missing say so and name which tool would show it. "
        "You cannot change anything yourself: for changes, recommend the specific FritShield action "
        "(endpoint_check, clam_scan, attest, suite_update, lockdown, revoke_node) and the operator approves it. "
        "Answer concisely (<=8 short lines), plain text."
    )
    facts = "\n\n".join(f"[{tid}]\n{out}" for tid, out in results.items())
    msgs: List[Dict[str, Any]] = [{"role": "system", "content": sys_msg}]
    for h in (history or [])[-6:]:
        if isinstance(h, dict) and h.get("role") in ("user", "assistant") and str(h.get("content") or "").strip():
            msgs.append({"role": h["role"], "content": str(h["content"])[:800]})
    msgs.append({"role": "user", "content": f"Tool results:\n{facts}\n\nQuestion: {prompt}"})

    for model, ctx_size in models:
        try:
            # One optional native tool-calling round.
            with _ollama_chat(msgs, model=model, ctx_size=ctx_size, tools=ollama_tool_schemas(), timeout=60, url=ollama_url) as resp:
                first = json.loads(resp.read().decode())
            calls = ((first.get("message") or {}).get("tool_calls")) or []
            if calls:
                msgs.append(first["message"])
                for call in calls[:3]:
                    fn = (call.get("function") or {})
                    name = str(fn.get("name") or "")
                    args = fn.get("arguments") or {}
                    if name == "node_detail":
                        out = run_tool_node({**ctx, "node_id": (args or {}).get("node_id")})
                    else:
                        out = run_tool(name, ctx)
                    emit({"type": "tool", "name": name, "summary": out.splitlines()[0][:160] if out else ""})
                    msgs.append({"role": "tool", "content": out, "tool_name": name})
            else:
                content = str(((first.get("message") or {}).get("content")) or "").strip()
                if content:
                    emit({"type": "delta", "text": content})
                    return {"ok": True, "provider": f"ollama:{model}", "reply": content, "tools": list(results)}
            # Stream the final grounded answer.
            reply_parts: List[str] = []
            with _ollama_chat(msgs, model=model, ctx_size=ctx_size, stream=True, timeout=120, url=ollama_url) as resp:
                for raw in resp:
                    if not raw.strip():
                        continue
                    chunk = json.loads(raw.decode())
                    piece = ((chunk.get("message") or {}).get("content")) or ""
                    if piece:
                        reply_parts.append(piece)
                        emit({"type": "delta", "text": piece})
                    if chunk.get("done"):
                        break
            reply = "".join(reply_parts).strip()
            if reply:
                return {"ok": True, "provider": f"ollama:{model}", "reply": reply, "tools": list(results)}
        except Exception:
            continue

    # Deterministic fallback: just present the facts.
    reply = "Local AI unavailable — raw readings:\n" + "\n".join(
        f"• {tid}: {out.splitlines()[0] if out else 'n/a'}" for tid, out in results.items()
    )
    emit({"type": "delta", "text": reply})
    return {"ok": True, "provider": "host_deterministic", "reply": reply, "tools": list(results)}


def run_tool_node(ctx: Dict[str, Any]) -> str:
    try:
        return _clip(tool_node_detail(ctx))
    except Exception as exc:
        return f"tool error: {exc}"
