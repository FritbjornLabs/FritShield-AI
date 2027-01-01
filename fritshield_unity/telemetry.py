"""
Pure-Python Live System, GPU, Systemd, Ollama, Bridge & Journald Telemetry Collector
for FritShield Unity (v0.4). Zero external pip dependencies.

Designed so Unity HUD (:8797) is a full live-observability superset of sentinel-console:
- Live CPU %, load average, CPU temp, RAM/Swap, Root disk, Disk I/O, Network RX/TX
- Optional NVIDIA GPU utilization, VRAM, and temperature via `nvidia-smi`
- Live top processes (`ps`), live systemd unit states (`systemctl show`)
- Live loopback Ollama runtime models (`/api/tags` + `/api/ps`)
- Live `/run/sentinel-console-bridge/snapshot.json` telemetry (advice, vault, ledger, gaps)
- Live structured `journalctl` activity stream with noise filtering
- Bounded 60-sample ring buffer for live GenUI v2 SVG sparklines
"""

from __future__ import annotations

import glob
import json
import os
import shutil
import subprocess
import threading
import time
import urllib.request
from collections import deque
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Tuple

from .skillset import ALLOWED_RESTART_SERVICES_HOST, ALLOWED_RESTART_SERVICES_NODE
from sentinel_modules.safe_http import safe_urlopen

JOURNAL_NOISE_PATTERNS = (
    '"/api/tags"',
    '"/api/ps"',
    '"/api/version"',
    '"/api/show"',
    "sched_graph_realloc:",
    "srv  update_slots:",
    "ggml_",
    "llama_",
    "model_recommendations.go",
)


def _run_quick(argv: List[str], timeout: float = 2.5) -> Tuple[int, str]:
    try:
        proc = subprocess.run(
            argv,
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, (proc.stdout or "").strip()
    except Exception:
        return -1, ""


def _read_proc_cpu_jiffies() -> Tuple[int, int]:
    try:
        with open("/proc/stat", "r", encoding="utf-8") as fh:
            first = fh.readline()
        if first.startswith("cpu "):
            nums = [int(x) for x in first.split()[1:]]
            idle = nums[3] + (nums[4] if len(nums) > 4 else 0)
            return sum(nums), idle
    except Exception:
        pass
    return 0, 0


def _read_meminfo() -> Dict[str, float]:
    info: Dict[str, int] = {}
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as fh:
            for line in fh:
                if ":" not in line:
                    continue
                k, v = line.split(":", 1)
                parts = v.strip().split()
                if parts and parts[0].isdigit():
                    info[k.strip()] = int(parts[0])
    except Exception:
        pass
    total_kb = info.get("MemTotal", 0)
    avail_kb = info.get("MemAvailable", info.get("MemFree", 0))
    used_kb = max(0, total_kb - avail_kb)
    swap_total = info.get("SwapTotal", 0)
    swap_free = info.get("SwapFree", 0)
    swap_used = max(0, swap_total - swap_free)
    return {
        "total_mb": round(total_kb / 1024.0, 1),
        "used_mb": round(used_kb / 1024.0, 1),
        "available_mb": round(avail_kb / 1024.0, 1),
        "percent": round((used_kb / total_kb) * 100.0, 1) if total_kb else 0.0,
        "swap_total_mb": round(swap_total / 1024.0, 1),
        "swap_used_mb": round(swap_used / 1024.0, 1),
        "swap_percent": round((swap_used / swap_total) * 100.0, 1) if swap_total else 0.0,
    }


def _read_disk_usage_root() -> Dict[str, float]:
    try:
        du = shutil.disk_usage("/")
        gb = 1024.0 ** 3
        return {
            "total_gb": round(du.total / gb, 1),
            "used_gb": round(du.used / gb, 1),
            "free_gb": round(du.free / gb, 1),
            "percent": round((du.used / du.total) * 100.0, 1) if du.total else 0.0,
        }
    except Exception:
        return {"total_gb": 0.0, "used_gb": 0.0, "free_gb": 0.0, "percent": 0.0}


def _read_disk_io_sectors() -> Tuple[int, int]:
    r_sec = 0
    w_sec = 0
    try:
        with open("/proc/diskstats", "r", encoding="utf-8") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) < 14:
                    continue
                dev = parts[2]
                if dev.startswith(("loop", "ram", "dm-", "sr")):
                    continue
                if dev.startswith(("sd", "vd", "xvd")) and any(ch.isdigit() for ch in dev):
                    continue
                if dev.startswith("nvme") and "p" in dev.split("n", 1)[-1]:
                    continue
                r_sec += int(parts[5])
                w_sec += int(parts[9])
    except Exception:
        pass
    return r_sec, w_sec


def _read_net_bytes() -> Tuple[int, int]:
    rx_total = 0
    tx_total = 0
    try:
        with open("/proc/net/dev", "r", encoding="utf-8") as fh:
            for line in fh.readlines()[2:]:
                if ":" not in line:
                    continue
                iface, rest = line.split(":", 1)
                if iface.strip() == "lo":
                    continue
                parts = rest.split()
                if len(parts) >= 16:
                    rx_total += int(parts[0])
                    tx_total += int(parts[8])
    except Exception:
        pass
    return rx_total, tx_total


def _read_cpu_temp_c() -> Optional[float]:
    best: Optional[float] = None
    for path in sorted(glob.glob("/sys/class/thermal/thermal_zone*/temp")):
        try:
            val = int(Path(path).read_text(encoding="utf-8").strip()) / 1000.0
            if 5.0 < val < 125.0:
                zpath = Path(path).parent / "type"
                ztype = zpath.read_text(encoding="utf-8").strip().lower() if zpath.is_file() else ""
                if any(k in ztype for k in ("x86_pkg", "cpu", "core", "tctl", "k10temp")):
                    return round(val, 1)
                if best is None:
                    best = round(val, 1)
        except Exception:
            continue
    return best


def _read_gpu_stats() -> Optional[Dict[str, Any]]:
    if not shutil.which("nvidia-smi"):
        return None
    rc, out = _run_quick(
        [
            "nvidia-smi",
            "--query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu",
            "--format=csv,noheader,nounits",
        ],
        timeout=2.0,
    )
    if rc != 0 or not out:
        return None
    parts = [p.strip() for p in out.splitlines()[0].split(",")]
    if len(parts) < 5:
        return None
    try:
        used = float(parts[2])
        total = float(parts[3])
        return {
            "name": parts[0],
            "utilization_pct": round(float(parts[1]), 1),
            "memory_used_mb": round(used, 1),
            "memory_total_mb": round(total, 1),
            "memory_pct": round((used / total) * 100.0, 1) if total > 0 else 0.0,
            "temp_c": round(float(parts[4]), 1),
        }
    except ValueError:
        return None


def _read_uptime_sec() -> float:
    try:
        return float(Path("/proc/uptime").read_text(encoding="utf-8").split()[0])
    except Exception:
        return 0.0


def _read_top_processes(limit: int = 8) -> List[Dict[str, Any]]:
    rc, out = _run_quick(
        ["ps", "-eo", "pid,user,%cpu,%mem,stat,comm", "--sort=-%cpu", "--no-headers"],
        timeout=2.0,
    )
    if rc != 0 or not out:
        return []
    procs: List[Dict[str, Any]] = []
    for line in out.splitlines()[:limit]:
        parts = line.split(None, 5)
        if len(parts) < 6:
            continue
        try:
            procs.append(
                {
                    "pid": int(parts[0]),
                    "user": parts[1],
                    "cpu_pct": float(parts[2]),
                    "mem_pct": float(parts[3]),
                    "state": parts[4],
                    "command": parts[5].strip(),
                }
            )
        except ValueError:
            continue
    return procs


def _read_systemd_services(units: List[str]) -> List[Dict[str, Any]]:
    if not units or not shutil.which("systemctl"):
        return [{"unit": u, "active_state": "unknown", "sub_state": "unknown", "pid": 0} for u in units]
    rc, out = _run_quick(
        [
            "systemctl",
            "show",
            *units,
            "--property=Id,LoadState,ActiveState,SubState,MainPID",
            "--no-pager",
        ],
        timeout=3.0,
    )
    if rc != 0 or not out:
        return [{"unit": u, "active_state": "unknown", "sub_state": "unknown", "pid": 0} for u in units]
    rows: List[Dict[str, Any]] = []
    for blk in [b.strip() for b in out.split("\n\n") if b.strip()]:
        kv: Dict[str, str] = {}
        for ln in blk.splitlines():
            if "=" in ln:
                k, v = ln.split("=", 1)
                kv[k] = v
        uid = kv.get("Id")
        if uid:
            try:
                pid = int(kv.get("MainPID") or 0)
            except ValueError:
                pid = 0
            rows.append(
                {
                    "unit": uid,
                    "load_state": kv.get("LoadState", "unknown"),
                    "active_state": kv.get("ActiveState", "unknown"),
                    "sub_state": kv.get("SubState", "unknown"),
                    "pid": pid,
                }
            )
    return rows


def _read_failed_units(limit: int = 12) -> List[Dict[str, str]]:
    """Return failed systemd units (system + user) so oneshot failures like audit-rules.service stay visible."""
    if not shutil.which("systemctl"):
        return []
    failed: List[Dict[str, str]] = []
    for scope, base_cmd in (
        ("system", ["systemctl", "list-units", "--state=failed", "--no-legend", "--plain", "--no-pager"]),
        ("user", ["systemctl", "--user", "list-units", "--state=failed", "--no-legend", "--plain", "--no-pager"]),
    ):
        rc, out = _run_quick(base_cmd, timeout=2.0)
        if rc != 0 or not out:
            continue
        for line in out.splitlines():
            parts = line.strip().split(None, 4)
            if len(parts) < 4:
                continue
            failed.append(
                {
                    "scope": scope,
                    "unit": parts[0],
                    "load_state": parts[1],
                    "active_state": parts[2],
                    "sub_state": parts[3],
                    "description": parts[4] if len(parts) > 4 else "",
                }
            )
            if len(failed) >= limit:
                return failed
    return failed


def _probe_ollama_loopback(base_url: str = "http://127.0.0.1:11434") -> Dict[str, Any]:
    if not base_url.startswith(("http://127.0.0.1:", "http://localhost:")):
        return {"reachable": False, "models": [], "running": []}
    models: List[str] = []
    running: List[str] = []
    reachable = False
    try:
        with safe_urlopen(f"{base_url}/api/tags", timeout=1.2) as resp:
            data = json.loads(resp.read(65536).decode("utf-8"))
            models = [str(m.get("name")) for m in (data.get("models") or []) if isinstance(m, dict) and m.get("name")]
            reachable = True
    except Exception:
        return {"reachable": False, "models": [], "running": []}
    try:
        with safe_urlopen(f"{base_url}/api/ps", timeout=1.2) as resp:
            data = json.loads(resp.read(32768).decode("utf-8"))
            running = [str(m.get("name")) for m in (data.get("models") or []) if isinstance(m, dict) and m.get("name")]
    except Exception:
        pass
    return {"reachable": reachable, "models": models[:20], "running": running[:10]}


def _parse_journal_lines(out: str, *, default_unit: Optional[str] = None) -> List[Dict[str, Any]]:
    """Parse journalctl JSON lines into structured telemetry events."""
    events: List[Dict[str, Any]] = []
    for raw_line in out.splitlines():
        raw_line = raw_line.strip()
        if not raw_line:
            continue
        try:
            obj = json.loads(raw_line)
        except Exception:
            continue
        msg = str(obj.get("MESSAGE") or "").strip()
        if not msg:
            continue
        low = msg.lower()
        if any(noise in low for noise in JOURNAL_NOISE_PATTERNS):
            continue
        sys_unit = str(obj.get("_SYSTEMD_UNIT") or "")
        user_unit = str(obj.get("_SYSTEMD_USER_UNIT") or "")
        if user_unit and user_unit != "init.scope":
            unit = user_unit
        elif default_unit and (not sys_unit or sys_unit.startswith("user@")):
            unit = default_unit
        else:
            unit = sys_unit or str(obj.get("SYSLOG_IDENTIFIER") or "system")
        prio = str(obj.get("PRIORITY") or "6")
        sev = "info"
        if prio in ("0", "1", "2", "3") or any(w in low for w in ("error", "critical", "alert", "anomaly", "breach", "tamper", "failed")):
            sev = "alert"
        elif prio == "4" or any(w in low for w in ("warn", "blocked", "denied", "suspicious")):
            sev = "warn"
        elif any(w in low for w in ("[ok]", "verified", "clean", "healthy", "started", "completed")):
            sev = "ok"
        try:
            ts = round(int(obj.get("__REALTIME_TIMESTAMP", 0)) / 1_000_000.0, 3)
        except (TypeError, ValueError):
            ts = round(time.time(), 3)
        events.append(
            {
                "ts": ts,
                "unit": unit,
                "severity": sev,
                "message": msg[:260],
            }
        )
    return events


def read_recent_journal_events(
    units: List[str],
    *,
    limit: int = 100,
    unit_filter: Optional[str] = None,
    user_units: Optional[List[str]] = None,
) -> List[Dict[str, Any]]:
    """Read recent high-signal structured events from journald for FritShield services."""
    if not shutil.which("journalctl"):
        return []
    user_unit_list = list(user_units or [])
    if unit_filter:
        target_sys = [unit_filter] if unit_filter in units or not user_unit_list or unit_filter not in user_unit_list else []
        target_user = [unit_filter] if unit_filter in user_unit_list else []
    else:
        target_sys = list(units)
        target_user = user_unit_list
    if not target_sys and not target_user:
        return []

    n_lines = str(max(20, min(limit * 3, 450)))
    events: List[Dict[str, Any]] = []
    if target_sys:
        cmd = ["journalctl", "-o", "json", "-n", n_lines, "--no-pager"]
        for u in target_sys:
            cmd.extend(["-u", u])
        rc, out = _run_quick(cmd, timeout=3.0)
        if rc == 0 and out:
            events.extend(_parse_journal_lines(out))
    if target_user:
        for u in target_user:
            cmd = ["journalctl", "--user", "-o", "json", "-n", n_lines, "--no-pager", "-u", u]
            rc, out = _run_quick(cmd, timeout=3.0)
            if rc == 0 and out:
                events.extend(_parse_journal_lines(out, default_unit=u))

    events.sort(key=lambda e: e["ts"])
    return list(reversed(events[-max(1, min(limit, 300)) :]))


class UnityTelemetryCollector:
    """
    Lightweight live telemetry sampler & ring buffer for FritShield Unity HUD.
    Safe to instantiate without starting a background thread (e.g. in unit tests).
    """

    def __init__(
        self,
        *,
        role: str = "host",
        sandbox_mode: bool = True,
        bridge_snapshot_path: str = "/run/sentinel-console-bridge/snapshot.json",
        ollama_base_url: str = "http://127.0.0.1:11434",
        sample_interval_sec: float = 2.5,
        idle_after_sec: float = 15.0,
        idle_interval_sec: float = 60.0,
        history_size: int = 60,
        on_alert_event: Optional[Any] = None,
    ) -> None:
        self.role = role
        self.sandbox_mode = bool(sandbox_mode)
        self.bridge_snapshot_path = Path(bridge_snapshot_path)
        self.ollama_base_url = ollama_base_url
        self.sample_interval_sec = max(1.0, float(sample_interval_sec))
        self.idle_after_sec = max(self.sample_interval_sec, float(idle_after_sec))
        self.idle_interval_sec = max(self.sample_interval_sec, float(idle_interval_sec))
        self._on_alert_event = on_alert_event
        self._seen_alert_ts: Dict[str, float] = {}
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._last_client_poll_ts: float = 0.0

        self._prev_cpu: Tuple[int, int] = _read_proc_cpu_jiffies()
        self._prev_io: Tuple[int, int] = _read_disk_io_sectors()
        self._prev_net: Tuple[int, int] = _read_net_bytes()
        self._prev_ts: float = time.time()

        self._history: Deque[Dict[str, Any]] = deque(maxlen=max(10, history_size))
        self._latest: Dict[str, Any] = {}
        self._slow_cache_ts: float = 0.0
        self._ollama_cache_ts: float = 0.0
        self._cached_services: List[Dict[str, Any]] = []
        self._cached_failed_units: List[Dict[str, str]] = []
        self._cached_procs: List[Dict[str, Any]] = []
        self._cached_ollama: Dict[str, Any] = {"reachable": False, "models": [], "running": []}
        self._cached_journal: List[Dict[str, Any]] = []
        self.sample_once(include_slow=True)

    def set_role(self, role: str) -> None:
        with self._lock:
            self.role = role
            self._slow_cache_ts = 0.0

    def is_idle(self, now: Optional[float] = None) -> bool:
        ts = time.time() if now is None else now
        if self._last_client_poll_ts <= 0.0:
            return True
        return (ts - self._last_client_poll_ts) >= self.idle_after_sec

    def mark_client_active(self) -> None:
        with self._lock:
            now = time.time()
            was_idle = self.is_idle(now)
            self._last_client_poll_ts = now
        if was_idle:
            self._wake.set()

    def start(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop.clear()
            self._wake.clear()
            self._thread = threading.Thread(target=self._loop, name="unity-telemetry", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()

    def _loop(self) -> None:
        while not self._stop.is_set():
            wait_sec = self.idle_interval_sec if self.is_idle() else self.sample_interval_sec
            self._wake.wait(timeout=wait_sec)
            self._wake.clear()
            if self._stop.is_set():
                break
            try:
                self.sample_once(include_slow=False)
            except Exception:
                pass

    def _read_bridge_snapshot(self) -> Optional[Dict[str, Any]]:
        try:
            if self.bridge_snapshot_path.is_file() and not self.bridge_snapshot_path.is_symlink():
                data = json.loads(self.bridge_snapshot_path.read_text(encoding="utf-8"))
                return data if isinstance(data, dict) else None
        except Exception:
            pass
        return None

    def _role_units(self) -> List[str]:
        return list(ALLOWED_RESTART_SERVICES_HOST if self.role == "host" else ALLOWED_RESTART_SERVICES_NODE)

    def _role_user_units(self) -> List[str]:
        return ["website-sentinel.service"] if self.role == "host" else []

    def sample_once(self, *, include_slow: bool = False) -> Dict[str, Any]:
        now = time.time()
        dt = max(0.25, now - self._prev_ts)

        # CPU %
        tot, idle = _read_proc_cpu_jiffies()
        prev_tot, prev_idle = self._prev_cpu
        dtot = max(0, tot - prev_tot)
        didle = max(0, idle - prev_idle)
        cpu_pct = round(((dtot - didle) / dtot) * 100.0, 1) if dtot > 0 else 0.0
        self._prev_cpu = (tot, idle)

        # Disk I/O MB/s
        r_sec, w_sec = _read_disk_io_sectors()
        pr, pw = self._prev_io
        disk_read_mbs = round(max(0, r_sec - pr) * 512.0 / (1024.0 * 1024.0) / dt, 2)
        disk_write_mbs = round(max(0, w_sec - pw) * 512.0 / (1024.0 * 1024.0) / dt, 2)
        self._prev_io = (r_sec, w_sec)

        # Net KB/s
        rx, tx = _read_net_bytes()
        prx, ptx = self._prev_net
        net_rx_kbs = round(max(0, rx - prx) / 1024.0 / dt, 1)
        net_tx_kbs = round(max(0, tx - ptx) / 1024.0 / dt, 1)
        self._prev_net = (rx, tx)
        self._prev_ts = now

        try:
            load1, load5, load15 = os.getloadavg()
            loads = [round(load1, 2), round(load5, 2), round(load15, 2)]
        except Exception:
            loads = [0.0, 0.0, 0.0]

        mem = _read_meminfo()
        disk = _read_disk_usage_root()
        temp_c = _read_cpu_temp_c()
        gpu = _read_gpu_stats()
        uptime_sec = round(_read_uptime_sec(), 1)
        bridge = self._read_bridge_snapshot()

        if include_slow or (now - self._slow_cache_ts) >= 7.5:
            units = self._role_units()
            self._cached_services = _read_systemd_services(units)
            self._cached_failed_units = _read_failed_units()
            self._cached_procs = _read_top_processes(8)
            self._cached_journal = read_recent_journal_events(units, limit=100, user_units=self._role_user_units())
            self._slow_cache_ts = now
            if self._on_alert_event is not None:
                forwarded = 0
                for ev in self._cached_journal:
                    if str(ev.get("severity") or "").lower() != "alert":
                        continue
                    key = f"{ev.get('unit', '')}|{ev.get('message', '')[:120]}"
                    if (now - self._seen_alert_ts.get(key, 0.0)) < 300.0:
                        continue
                    self._seen_alert_ts[key] = now
                    try:
                        self._on_alert_event(dict(ev))
                    except Exception:
                        pass
                    forwarded += 1
                    if forwarded >= 5:
                        break
                if len(self._seen_alert_ts) > 200:
                    cutoff = now - 600.0
                    self._seen_alert_ts = {k: v for k, v in self._seen_alert_ts.items() if v >= cutoff}

        if include_slow or (now - self._ollama_cache_ts) >= 30.0:
            self._cached_ollama = _probe_ollama_loopback(self.ollama_base_url)
            self._ollama_cache_ts = now

        point = {
            "ts": round(now, 1),
            "cpu_pct": cpu_pct,
            "mem_pct": mem["percent"],
            "disk_pct": disk["percent"],
            "gpu_pct": gpu["utilization_pct"] if gpu else None,
            "net_rx_kbs": net_rx_kbs,
            "net_tx_kbs": net_tx_kbs,
        }

        bridge_status = bridge.get("status") if isinstance(bridge, dict) and isinstance(bridge.get("status"), dict) else {}
        raw_advice = bridge.get("advice") if isinstance(bridge, dict) and isinstance(bridge.get("advice"), list) else []
        live_advice = []
        for a in raw_advice:
            if not isinstance(a, dict):
                continue
            anom = a.get("anomaly") if isinstance(a.get("anomaly"), dict) else {}
            adv = a.get("advice") if isinstance(a.get("advice"), dict) else {}
            component = str(anom.get("component") or a.get("component") or "").strip() or "System Anomaly"
            code = str(anom.get("code") or a.get("code") or "").strip()
            description = str(anom.get("description") or a.get("description") or "").strip()
            raw_risk = str(adv.get("risk_level") or a.get("risk_level") or a.get("severity") or "info").strip()
            risk_level = raw_risk.upper() if raw_risk else "INFO"
            verdict = str(adv.get("verdict") or a.get("verdict") or "").strip()
            confidence = adv.get("confidence", a.get("confidence"))
            root_cause = str(adv.get("root_cause") or a.get("root_cause") or description or "").strip()
            cmds = adv.get("remediation_commands") or a.get("remediation_commands") or []
            proposed_fix = str(a.get("proposed_fix") or "").strip()
            if not proposed_fix and isinstance(cmds, list) and cmds:
                proposed_fix = "; ".join(str(c) for c in cmds)
            live_advice.append({
                "index": a.get("index"),
                "status": a.get("status", "unknown"),
                "timestamp": a.get("timestamp", ""),
                "component": component,
                "code": code,
                "description": description,
                "risk_level": risk_level,
                "verdict": verdict,
                "confidence": confidence,
                "root_cause": root_cause,
                "remediation_commands": cmds if isinstance(cmds, list) else [],
                "proposed_fix": proposed_fix,
                "title": f"[{risk_level}] {component} - {root_cause or 'Pending triage'}"
            })
        bridge_ledger = bridge.get("ledger") if isinstance(bridge, dict) and isinstance(bridge.get("ledger"), dict) else None
        bridge_gaps = bridge.get("knowledge_gaps") if isinstance(bridge, dict) and isinstance(bridge.get("knowledge_gaps"), dict) else None

        with self._lock:
            self._history.append(point)
            self._latest = {
                "collected_at": round(now, 3),
                "sampling_mode": "idle" if self.is_idle(now) else "active",
                "uptime_sec": uptime_sec,
                "cpu_pct": cpu_pct,
                "load_avg": loads,
                "cpu_temp_c": temp_c,
                "memory": mem,
                "disk": {**disk, "read_mbs": disk_read_mbs, "write_mbs": disk_write_mbs},
                "network": {"rx_kbs": net_rx_kbs, "tx_kbs": net_tx_kbs},
                "gpu": gpu,
                "services": list(self._cached_services),
                "failed_units": list(self._cached_failed_units),
                "top_processes": list(self._cached_procs),
                "ollama": dict(self._cached_ollama),
                "journal_events": list(self._cached_journal),
                "bridge_connected": bridge is not None,
                "bridge_status": bridge_status,
                "live_advice": live_advice[:20],
                "bridge_ledger": bridge_ledger,
                "bridge_knowledge_gaps": bridge_gaps,
                "history": list(self._history),
            }
            return dict(self._latest)

    def get_snapshot(self, *, mark_active: bool = True) -> Dict[str, Any]:
        if mark_active:
            self.mark_client_active()
        with self._lock:
            if not self._latest:
                return self.sample_once(include_slow=True)
            return dict(self._latest)

    def get_journal(self, *, unit: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        units = self._role_units()
        user_units = self._role_user_units()
        if unit:
            clean = unit if unit.endswith(".service") else f"{unit}.service"
            return read_recent_journal_events(units, limit=limit, unit_filter=clean, user_units=user_units)
        return read_recent_journal_events(units, limit=limit, user_units=user_units)
