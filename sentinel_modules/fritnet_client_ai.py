"""
Tier 1: Fritnet Client Edge Agent (`fritnet-client-ai`).

Lightweight, low-overhead native AI agent deployed on Fritnet workstations:
1. Pre-Connection Preparation & Handshake Broker: evaluates local network interfaces,
   DNS integrity, active sockets, and service health via local Ollama (`127.0.0.1:11434`,
   e.g. `gemma4-fast`) and emits a compact, signed `client_telemetry_digest` with an
   endpoint integrity `attestation_score`.
2. Local Workstation Scanning & Noise Filtering: triages inotify/proc/socket events,
   flags high-entropy binaries, unsigned scripts, and anomalous outbound connections,
   and filters routine OS/package noise locally.
3. Deterministic Fallback: if Ollama is busy, throttled (CPU/RAM above guardrails), or
   offline, falls back seamlessly to deterministic Python rule checks so Fritnet
   client-to-host connectivity never blocks.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import socket
import ssl
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from .hive_protocol import (
    build_client_telemetry_digest,
    build_cloud_escalation_request,
    build_hive_task_delegation,
    ensure_node_token,
    sanitize_node_id,
    validate_hive_task_delegation,
    validate_host_rule_broadcast,
    verify_hive_payload,
)
from .security_utils import (
    is_loopback_ollama_url,
    parse_strict_json_object,
    redact_secrets,
    resolve_ollama_chat_url,
    wrap_untrusted_logs,
)

ROUTINE_NOISE_PATTERNS = (
    "/var/lib/apt/",
    "/var/lib/dpkg/",
    "/var/cache/apt/",
    "/var/lib/clamav/",
    "__pycache__",
    ".pyc",
    ".swp",
    ".tmp.dpkg-",
)
SUSPICIOUS_TEMP_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/")
UNSIGNED_SCRIPT_EXTS = (".sh", ".py", ".pl", ".ps1", ".vbs", ".php")
HIGH_ENTROPY_THRESHOLD = 7.2


def calculate_shannon_entropy(data: bytes) -> float:
    """Computes Shannon entropy (0.0 - 8.0 bits/byte) for binary/payload triage."""
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = len(data)
    entropy = 0.0
    for count in counts:
        if count:
            p = count / total
            entropy -= p * math.log2(p)
    return round(entropy, 3)


class FritnetClientAI:
    """Tier-1 Edge Sentinel & Connection Broker for Fritnet workstations."""

    def __init__(
        self,
        node_id: Optional[str] = None,
        token: Optional[str] = None,
        token_path: Optional[str] = None,
        ollama_url: Optional[str] = None,
        ollama_model: Optional[str] = None,
        max_cpu_percent: float = 80.0,
        max_ram_percent: float = 85.0,
        ollama_timeout_sec: Optional[int] = None,
        tier_config_path: str = "/etc/fritnet/client_tier.json",
        tier_profile: Optional[Dict[str, Any]] = None,
        resource_reader: Optional[Callable[[], Dict[str, Any]]] = None,
        network_reader: Optional[Callable[[], Dict[str, Any]]] = None,
        service_reader: Optional[Callable[[], Dict[str, Any]]] = None,
        ollama_requester: Optional[Callable[[str, Dict[str, Any], int], Dict[str, Any]]] = None,
    ) -> None:
        self.hostname = socket.gethostname()
        self.node_id = sanitize_node_id(node_id or self.hostname)
        if token:
            self.token = token
        elif token_path:
            self.token = ensure_node_token(token_path)
        else:
            self.token = ""

        resolved = resolve_ollama_chat_url(ollama_url)
        if not is_loopback_ollama_url(resolved):
            raise ValueError(f"FritnetClientAI requires a loopback Ollama URL, got: {resolved!r}")
        self.ollama_url = resolved
        self.tier_config_path = tier_config_path
        self._load_tier_profile(tier_profile, ollama_model=ollama_model, ollama_timeout_sec=ollama_timeout_sec)
        self.max_cpu_percent = max(10.0, min(100.0, float(max_cpu_percent)))
        self.max_ram_percent = max(10.0, min(100.0, float(max_ram_percent)))
        self.consecutive_timeouts: int = 0

        self._resource_reader = resource_reader
        self._network_reader = network_reader
        self._service_reader = service_reader
        self._ollama_requester = ollama_requester

        # Active host-broadcasted rules
        self.rule_version: int = 0
        self.suspicious_hashes: Set[str] = set()
        self.blocked_indicators: Set[str] = set()
        self.heuristic_patterns: Set[str] = set()

    def collect_resource_metrics(self) -> Dict[str, Any]:
        """Reads local CPU/RAM utilization to enforce edge throttle guards."""
        if self._resource_reader is not None:
            metrics = dict(self._resource_reader())
        else:
            cpu_pct = self._read_cpu_percent()
            ram_pct = self._read_ram_percent()
            metrics = {
                "cpu_percent": cpu_pct,
                "ram_percent": ram_pct,
                "gpu_available": os.path.exists("/dev/nvidia0") or os.path.exists("/dev/kfd"),
            }
        cpu = float(metrics.get("cpu_percent", 0.0))
        ram = float(metrics.get("ram_percent", 0.0))
        throttled = cpu > self.max_cpu_percent or ram > self.max_ram_percent
        metrics["throttled"] = throttled
        metrics["idle_for_delegation"] = (not throttled) and cpu < (self.max_cpu_percent * 0.75) and ram < (self.max_ram_percent * 0.85)
        return metrics

    @staticmethod
    def _read_cpu_percent() -> float:
        try:
            load1, _, _ = os.getloadavg()
            cpus = os.cpu_count() or 1
            return round(min(100.0, (load1 / cpus) * 100.0), 1)
        except OSError:
            return 0.0

    @staticmethod
    def _read_ram_percent() -> float:
        try:
            mem_total = 0
            mem_avail = 0
            with open("/proc/meminfo", "r", encoding="utf-8") as f:
                for line in f:
                    if line.startswith("MemTotal:"):
                        mem_total = int(line.split()[1])
                    elif line.startswith("MemAvailable:"):
                        mem_avail = int(line.split()[1])
            if mem_total > 0:
                return round(((mem_total - mem_avail) / mem_total) * 100.0, 1)
        except (OSError, ValueError, IndexError):
            pass
        return 0.0

    def collect_network_posture(self) -> Dict[str, Any]:
        """Inspects local interfaces, DNS integrity, and active socket summary."""
        if self._network_reader is not None:
            return dict(self._network_reader())

        interfaces: List[Dict[str, Any]] = []
        try:
            out = subprocess.check_output(["ip", "-j", "addr", "show"], text=True, timeout=3, stderr=subprocess.DEVNULL)
            parsed = json.loads(out)
            if isinstance(parsed, list):
                for iface in parsed[:32]:
                    interfaces.append({
                        "ifname": iface.get("ifname", ""),
                        "operstate": iface.get("operstate", "unknown"),
                        "addr_count": len(iface.get("addr_info", [])),
                    })
        except Exception:
            interfaces = [{"ifname": "lo", "operstate": "UNKNOWN", "addr_count": 1}]

        nameservers: List[str] = []
        try:
            with open("/etc/resolv.conf", "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if line.startswith("nameserver "):
                        nameservers.append(line.split()[1])
        except OSError:
            pass

        dns_integrity = {
            "nameservers": nameservers[:8],
            "has_resolver": len(nameservers) > 0,
            "suspicious_dns": False,
        }

        sockets_summary = {"listening": 0, "established": 0, "external_established": 0}
        try:
            out = subprocess.check_output(["ss", "-tun"], text=True, timeout=3, stderr=subprocess.DEVNULL)
            for line in out.splitlines()[1:]:
                parts = line.split()
                if not parts:
                    continue
                state = parts[0] if len(parts) < 2 else parts[1]
                if "LISTEN" in line:
                    sockets_summary["listening"] += 1
                elif "ESTAB" in line:
                    sockets_summary["established"] += 1
                    peer = parts[-1] if parts else ""
                    if not (peer.startswith("127.") or peer.startswith("[::1]") or peer.startswith("192.168.") or peer.startswith("10.") or peer.startswith("100.")):
                        sockets_summary["external_established"] += 1
        except Exception:
            pass

        return {
            "interfaces": interfaces,
            "dns_integrity": dns_integrity,
            "active_sockets_summary": sockets_summary,
        }

    def collect_service_health(self) -> Dict[str, Any]:
        """Checks local defensive service health."""
        if self._service_reader is not None:
            return dict(self._service_reader())

        services: Dict[str, str] = {}
        for unit in ("ufw.service", "auditd.service", "ollama.service", "tailscaled.service"):
            try:
                res = subprocess.run(
                    ["systemctl", "is-active", unit],
                    capture_output=True,
                    text=True,
                    timeout=2,
                )
                services[unit] = res.stdout.strip() or "inactive"
            except Exception:
                services[unit] = "unknown"
        return services

    def collect_live_events(self, temp_dirs: Tuple[str, ...] = SUSPICIOUS_TEMP_PREFIXES) -> List[Dict[str, Any]]:
        """
        Collects real workstation events (temp-dir scripts/binaries, external sockets,
        and recent warning/error journal entries) for local noise filtering & triage.
        """
        events: List[Dict[str, Any]] = []

        # 1. Inspect temp directories for unsigned scripts or high-entropy binaries
        for d in temp_dirs:
            if not os.path.isdir(d):
                continue
            try:
                for entry in os.scandir(d):
                    if not entry.is_file(follow_symlinks=False):
                        continue
                    fpath = entry.path
                    try:
                        st = entry.stat(follow_symlinks=False)
                        if st.st_size == 0 or st.st_size > 2 * 1024 * 1024:
                            continue
                        with open(fpath, "rb") as fh:
                            data = fh.read(65536)
                        sha = hashlib.sha256(data).hexdigest() if st.st_size <= 65536 else ""
                        ent = calculate_shannon_entropy(data)
                        events.append({
                            "type": "file",
                            "path": fpath,
                            "sha256": sha,
                            "entropy": ent,
                            "signed": False if fpath.endswith(UNSIGNED_SCRIPT_EXTS) else None,
                            "severity": "low",
                        })
                    except OSError:
                        continue
            except OSError:
                continue

        # 2. Check recent warning+ journal entries for OS/security signals
        try:
            out = subprocess.check_output(
                ["journalctl", "-p", "warning..emerg", "-n", "15", "--no-pager", "-o", "cat"],
                text=True,
                timeout=3,
                stderr=subprocess.DEVNULL,
            )
            for line in out.splitlines():
                ln = line.strip()
                if not ln:
                    continue
                low = ln.lower()
                if any(k in low for k in ("unauthorized", "failed password", "authentication failure", "segfault", "audit")):
                    events.append({
                        "type": "journal",
                        "path": "",
                        "reason": redact_secrets(ln[:200]),
                        "severity": "medium",
                    })
                else:
                    events.append({"type": "journal", "path": "/var/log/journal", "severity": "low"})
        except Exception:
            pass

        return events

    @staticmethod
    def _is_user_quarantinable_path(file_path: str) -> bool:
        norm = os.path.abspath(file_path)
        protected_prefixes = ("/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/etc/", "/boot/", "/sys/", "/proc/")
        return not norm.startswith(protected_prefixes)

    @staticmethod
    def _quarantine_infected_file(
        file_path: str,
        signature: str,
        quarantine_dir: Optional[str] = None,
    ) -> Dict[str, Any]:
        norm = os.path.abspath(file_path)
        if not os.path.isfile(norm) or os.path.islink(norm):
            return {"path": norm, "quarantined": False, "reason": "missing_or_symlink"}
        if not FritnetClientAI._is_user_quarantinable_path(norm):
            return {"path": norm, "quarantined": False, "requires_approval": True, "reason": "protected_system_path"}
        qdir = os.path.expanduser(quarantine_dir or "~/.local/state/fritnet-client/quarantine")
        try:
            os.makedirs(qdir, mode=0o700, exist_ok=True)
            h = hashlib.sha256()
            with open(norm, "rb") as f:
                while True:
                    chunk = f.read(65536)
                    if not chunk:
                        break
                    h.update(chunk)
            sha = h.hexdigest()
            base = os.path.basename(norm)[:80]
            dest = os.path.join(qdir, f"{sha}_{base}")
            os.chmod(norm, 0o000)
            os.replace(norm, dest)
            receipt = {
                "original_path": norm,
                "quarantine_path": dest,
                "sha256": sha,
                "signature": signature,
                "quarantined_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            }
            with open(f"{dest}.json", "w", encoding="utf-8") as rf:
                json.dump(receipt, rf, indent=2)
            os.chmod(f"{dest}.json", 0o600)
            return {"path": norm, "quarantined": True, "sha256": sha, "quarantine_path": dest}
        except Exception as exc:
            return {"path": norm, "quarantined": False, "requires_approval": True, "error": str(exc)}

    @staticmethod
    def run_clam_scan(
        paths: List[str],
        runner: Optional[Callable[[List[str]], Tuple[int, str, str]]] = None,
        auto_quarantine: bool = True,
        quarantine_dir: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Runs a ClamAV scan (`clamdscan` if active, else low-priority `clamscan`) on target paths."""
        clean_paths = []
        for p in paths or []:
            expanded = os.path.expanduser(str(p).strip())
            if expanded and os.path.exists(expanded):
                clean_paths.append(expanded)
        if not clean_paths:
            return {"status": "skipped", "reason": "no_existing_paths", "infected": []}

        has_clamdscan = runner is not None or subprocess.run(["which", "clamdscan"], capture_output=True).returncode == 0
        has_clamscan = runner is not None or subprocess.run(["which", "clamscan"], capture_output=True).returncode == 0
        if not has_clamdscan and not has_clamscan:
            return {"status": "unavailable", "reason": "clamav_not_installed", "infected": []}

        def _invoke(scanner_bin: str) -> Tuple[int, str, str]:
            if scanner_bin == "clamdscan":
                cmd = [scanner_bin, "--fdpass", "--no-summary", "--infected", *clean_paths[:10]]
            else:
                base_cmd = [scanner_bin, "--no-summary", "--infected", *clean_paths[:10]]
                cmd = ["nice", "-n", "15", *base_cmd] if runner is None and subprocess.run(["which", "nice"], capture_output=True).returncode == 0 else base_cmd
            if runner is not None:
                return runner(cmd)
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
            return res.returncode, res.stdout, res.stderr

        scanner = "clamdscan" if has_clamdscan else "clamscan"
        try:
            rc, stdout, stderr = _invoke(scanner)
            # If clamd is stopped/idle (rc == 2), fall back seamlessly to one-shot clamscan
            if scanner == "clamdscan" and rc == 2 and has_clamscan:
                scanner = "clamscan"
                rc, stdout, stderr = _invoke(scanner)
        except Exception as exc:
            return {"status": "error", "error": str(exc), "infected": []}

        infected = [ln.strip() for ln in (stdout or "").splitlines() if "FOUND" in ln]
        quarantined: List[Dict[str, Any]] = []
        requires_approval: List[Dict[str, Any]] = []
        if rc == 1 and auto_quarantine:
            for ln in infected:
                if ":" in ln:
                    fpath, sig = ln.rsplit(":", 1)
                    qres = FritnetClientAI._quarantine_infected_file(
                        fpath.strip(), sig.replace("FOUND", "").strip(), quarantine_dir=quarantine_dir
                    )
                    if qres.get("quarantined"):
                        quarantined.append(qres)
                    else:
                        requires_approval.append(qres)

        status = "clean" if rc == 0 else ("infected" if rc == 1 else "error")
        return {
            "status": status,
            "scanner": scanner,
            "scanned_paths": clean_paths[:10],
            "infected": infected,
            "quarantined": quarantined,
            "requires_approval": requires_approval,
            "detail": (stderr or "").strip()[:240],
        }

    def triage_local_events(self, raw_events: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], int]:
        """
        Filters routine OS/package noise locally and escalates only verified anomalies
        or high-risk deltas (high-entropy binaries, unsigned temp scripts, rule matches,
        anomalous outbound connections).
        """
        escalated: List[Dict[str, Any]] = []
        noise_filtered = 0

        for ev in raw_events or []:
            if not isinstance(ev, dict):
                noise_filtered += 1
                continue

            path = str(ev.get("path", "")).strip()
            ev_type = str(ev.get("type", "event")).lower()
            sha256 = str(ev.get("sha256", "")).lower().strip()
            entropy = ev.get("entropy")
            remote_ip = str(ev.get("remote_ip", "")).strip()
            signed = ev.get("signed")

            if path and any(pat in path for pat in ROUTINE_NOISE_PATTERNS):
                noise_filtered += 1
                continue

            reasons: List[str] = []
            severity = str(ev.get("severity", "low")).lower()

            if sha256 and sha256 in self.suspicious_hashes:
                reasons.append("matched_host_suspicious_hash")
                severity = "critical"

            if remote_ip and remote_ip in self.blocked_indicators:
                reasons.append("matched_host_blocked_indicator")
                severity = "high"

            if path and any(pat in path for pat in self.heuristic_patterns):
                reasons.append("matched_host_heuristic")
                severity = "high"

            if isinstance(entropy, (int, float)) and not isinstance(entropy, bool) and float(entropy) >= HIGH_ENTROPY_THRESHOLD:
                reasons.append(f"high_entropy_binary({entropy})")
                if severity in ("low", "info"):
                    severity = "medium"

            if path.startswith(SUSPICIOUS_TEMP_PREFIXES) and path.endswith(UNSIGNED_SCRIPT_EXTS) and signed is False:
                reasons.append("unsigned_temp_script")
                severity = "high"

            if ev_type == "outbound_socket" and ev.get("anomalous"):
                reasons.append("anomalous_outbound_connection")
                if severity in ("low", "info"):
                    severity = "medium"

            if ev.get("force_escalate") or severity in ("medium", "high", "critical") or reasons:
                escalated.append({
                    "type": ev_type,
                    "path": redact_secrets(path),
                    "sha256": sha256,
                    "remote_ip": remote_ip,
                    "severity": severity,
                    "reasons": reasons or [str(ev.get("reason", "anomaly_detected"))],
                })
            else:
                noise_filtered += 1

        return escalated, noise_filtered

    def _deterministic_posture_eval(
        self,
        network_posture: Dict[str, Any],
        service_health: Dict[str, Any],
        escalated_events: List[Dict[str, Any]],
    ) -> Tuple[float, str]:
        """Deterministic fallback scoring when Ollama is busy, throttled, or offline."""
        score = 100.0
        notes: List[str] = []

        dns = network_posture.get("dns_integrity", {})
        if not dns.get("has_resolver", True) or dns.get("suspicious_dns", False):
            score -= 20.0
            notes.append("dns_anomaly")

        for svc, state in service_health.items():
            if svc in ("ufw.service", "auditd.service") and state not in ("active", "running"):
                score -= 10.0
                notes.append(f"{svc}:{state}")

        for ev in escalated_events:
            sev = ev.get("severity", "low")
            if sev == "critical":
                score -= 30.0
            elif sev == "high":
                score -= 15.0
            elif sev == "medium":
                score -= 5.0

        score = max(0.0, min(100.0, round(score, 2)))
        summary = "deterministic_ok" if not notes and not escalated_events else f"deterministic_flags:{','.join(notes) or len(escalated_events)}"
        return score, summary

    def _load_tier_profile(
        self,
        tier_profile: Optional[Dict[str, Any]] = None,
        *,
        ollama_model: Optional[str] = None,
        ollama_timeout_sec: Optional[int] = None,
    ) -> None:
        profile = dict(tier_profile) if isinstance(tier_profile, dict) else None
        if profile is None and os.path.isfile(self.tier_config_path) and not os.path.islink(self.tier_config_path):
            try:
                with open(self.tier_config_path, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                if isinstance(loaded, dict):
                    profile = loaded
            except Exception:
                profile = None

        if profile:
            self.hardware_tier = int(profile.get("tier", 2))
            self.ai_mode = str(profile.get("ai_mode", "ollama"))
            self.num_ctx = max(512, int(profile.get("num_ctx") or 1024))
            default_model = str(profile.get("model") or "gemma4-fast")
            default_timeout = int(profile.get("ollama_timeout_sec") or 20)
        else:
            self.hardware_tier = 2
            self.ai_mode = "ollama"
            self.num_ctx = 2048
            default_model = "gemma4-fast"
            default_timeout = 15

        self.ollama_model = (ollama_model or default_model).strip()
        self.ollama_timeout_sec = max(3, int(ollama_timeout_sec if ollama_timeout_sec is not None else default_timeout))

    def _maybe_auto_downgrade(self, timed_out: bool, available_ram_mb: Optional[float] = None) -> None:
        if timed_out:
            self.consecutive_timeouts += 1
        else:
            self.consecutive_timeouts = 0
        low_ram = available_ram_mb is not None and 0 < available_ram_mb < 512.0
        if self.consecutive_timeouts >= 2 or low_ram:
            if self.hardware_tier > 0:
                self.hardware_tier -= 1
                self.consecutive_timeouts = 0
                if self.hardware_tier == 0:
                    self.ai_mode = "deterministic_only"
                    self.ollama_model = ""
                    self.num_ctx = 0
                elif self.hardware_tier == 1:
                    self.ollama_model = "qwen2.5:0.5b"
                    self.num_ctx = 1024
                    self.ollama_timeout_sec = 30
                elif self.hardware_tier == 2:
                    self.ollama_model = "gemma4-fast"
                    self.num_ctx = 2048

    def _query_ollama_json(self, system_prompt: str, user_prompt: str) -> Optional[Dict[str, Any]]:
        """Queries loopback Ollama with `format: json` and tier-matched `num_ctx`."""
        if self.ai_mode == "deterministic_only" or not self.ollama_model:
            return None
        payload = {
            "model": self.ollama_model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "stream": False,
            "format": "json",
            "options": {"temperature": 0.1, "num_ctx": self.num_ctx},
        }
        timed_out = False
        try:
            if self._ollama_requester is not None:
                resp = self._ollama_requester(self.ollama_url, payload, self.ollama_timeout_sec)
            else:
                req = urllib.request.Request(
                    self.ollama_url,
                    data=json.dumps(payload).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=self.ollama_timeout_sec) as r:
                    resp = json.loads(r.read().decode("utf-8"))
        except (TimeoutError, socket.timeout):
            timed_out = True
            self._maybe_auto_downgrade(timed_out=True)
            return None
        except Exception:
            return None

        self._maybe_auto_downgrade(timed_out=False)
        if not isinstance(resp, dict):
            return None
        # Support both /api/chat (message.content) and /api/generate (response)
        content = ((resp.get("message") or {}).get("content")) if isinstance(resp.get("message"), dict) else resp.get("response")
        if isinstance(content, dict):
            return content
        if isinstance(content, str):
            return parse_strict_json_object(content)
        return None

    def prepare_connection_handshake(self, raw_events: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
        """
        Pre-Connection Preparation & Handshake Broker.
        Evaluates local posture via Ollama (with deterministic fallback if throttled/offline),
        compresses telemetry, and returns a signed `client_telemetry_digest`.
        """
        resources = self.collect_resource_metrics()
        network = self.collect_network_posture()
        services = self.collect_service_health()
        escalated, noise_filtered = self.triage_local_events(raw_events or [])

        inference_mode = "deterministic_only" if self.ai_mode == "deterministic_only" else "deterministic_fallback"
        score, _ = self._deterministic_posture_eval(network, services, escalated)

        if self.ai_mode == "ollama" and not resources.get("throttled", False):
            prompt_data = wrap_untrusted_logs(
                json.dumps({
                    "dns": network.get("dns_integrity", {}),
                    "sockets": network.get("active_sockets_summary", {}),
                    "services": services,
                    "escalated_events": escalated[:20],
                }, sort_keys=True),
                max_chars=2400,
            )
            ai_result = self._query_ollama_json(
                "You are Fritnet Client Edge Sentinel. Evaluate endpoint posture strictly from the telemetry. "
                "Respond ONLY with JSON: {\"attestation_score\": <number 0-100>, \"risk_level\": \"low|medium|high|critical\", \"summary\": \"...\"}.",
                prompt_data,
            )
            if ai_result and isinstance(ai_result.get("attestation_score"), (int, float)) and not isinstance(ai_result.get("attestation_score"), bool):
                ai_score = max(0.0, min(100.0, float(ai_result["attestation_score"])))
                # Never allow AI to inflate score above deterministic floor-adjusted cap when critical events exist
                if any(e.get("severity") == "critical" for e in escalated):
                    score = min(score, ai_score)
                else:
                    score = round(ai_score, 2)
                inference_mode = "ollama"
            elif self.ai_mode == "deterministic_only":
                inference_mode = "deterministic_only"

        return build_client_telemetry_digest(
            node_id=self.node_id,
            hostname=self.hostname,
            attestation_score=score,
            inference_mode=inference_mode,
            interfaces=network.get("interfaces", []),
            dns_integrity=network.get("dns_integrity", {}),
            active_sockets_summary=network.get("active_sockets_summary", {}),
            service_health=services,
            filtered_events=escalated,
            noise_filtered_count=noise_filtered,
            resource_metrics=resources,
            hardware_tier=self.hardware_tier,
            active_model=self.ollama_model or None,
            token=self.token or None,
        )

    def apply_host_rule_broadcast(self, broadcast: Dict[str, Any]) -> Tuple[bool, str]:
        """Verifies and applies a signed `host_rule_broadcast` from the Fritnet Host."""
        ok, msg = validate_host_rule_broadcast(broadcast)
        if not ok:
            return False, msg
        if self.token and not verify_hive_payload(broadcast, self.token):
            return False, "Invalid host_rule_broadcast signature"
        targets = broadcast.get("target_nodes", ["*"])
        if "*" not in targets and self.node_id not in targets:
            return False, "Broadcast not targeted to this node"
        incoming_ver = int(broadcast.get("rule_version", 0))
        if incoming_ver <= self.rule_version:
            return False, f"Stale rule_version {incoming_ver} <= {self.rule_version}"

        self.suspicious_hashes.update(str(h).lower() for h in broadcast.get("suspicious_hashes", []))
        self.blocked_indicators.update(str(i) for i in broadcast.get("blocked_indicators", []))
        self.heuristic_patterns.update(str(p) for p in broadcast.get("heuristic_patterns", []))
        self.rule_version = incoming_ver
        return True, f"Applied rule_version {incoming_ver}"

    def execute_delegated_task(self, task: Dict[str, Any]) -> Dict[str, Any]:
        """
        Executes a non-sensitive `hive_task_delegation` task if workstation resources permit.
        Returns a signed updated `hive_task_delegation` envelope.
        """
        ok, msg = validate_hive_task_delegation(task)
        if not ok:
            raise ValueError(msg)
        if self.token and task.get("signature") and not verify_hive_payload(task, self.token):
            return build_hive_task_delegation(
                task_id=task["task_id"],
                task_type=task["task_type"],
                payload=task["payload"],
                assigned_to=self.node_id,
                status="rejected",
                result={"error": "invalid_signature"},
                token=self.token or None,
            )

        resources = self.collect_resource_metrics()
        is_high_priority_cmd = int(task.get("priority", 5)) <= 2 and task.get("task_type") in ("suite_update", "reapply_tier")
        if resources.get("throttled", False) and not is_high_priority_cmd:
            return build_hive_task_delegation(
                task_id=task["task_id"],
                task_type=task["task_type"],
                payload=task["payload"],
                assigned_to=self.node_id,
                status="rejected",
                result={"reason": "workstation_throttled", "resources": resources},
                token=self.token or None,
            )

        ttype = task["task_type"]
        payload = task.get("payload", {})
        result: Dict[str, Any] = {}
        status = "completed"

        if ttype == "hash_lookup":
            hashes = [str(h).lower().strip() for h in payload.get("hashes", []) if h]
            matches = [h for h in hashes if h in self.suspicious_hashes]
            result = {"checked": len(hashes), "matches": matches}
        elif ttype == "endpoint_check":
            host = str(payload.get("host", "")).strip()
            port = int(payload.get("port", 443))
            if not host:
                status = "failed"
                result = {"error": "missing_host"}
            else:
                try:
                    with socket.create_connection((host, port), timeout=min(5, int(task.get("max_runtime_sec", 10)))) as sock:
                        result = {"host": host, "port": port, "reachable": True, "peer": str(sock.getpeername())}
                except OSError as exc:
                    result = {"host": host, "port": port, "reachable": False, "error": str(exc)}
        elif ttype == "clam_scan":
            scan_paths = list(payload.get("paths") or ["/tmp", "/var/tmp", "/dev/shm"])
            result = self.run_clam_scan(
                scan_paths,
                auto_quarantine=bool(payload.get("auto_quarantine", True)),
            )
            if result.get("status") == "infected":
                status = "completed"
        elif ttype == "suite_update":
            home = os.path.expanduser("~")
            repo_dirs = [
                os.path.join(home, "sentinel-stack"),
                os.path.join(home, "sentinel-console"),
                os.path.join(home, "fritshield-net"),
            ]
            updated, up_to_date, skipped, errors = [], [], [], []
            for rdir in repo_dirs:
                if not os.path.isdir(os.path.join(rdir, ".git")):
                    continue
                rname = os.path.basename(rdir)
                try:
                    st_res = subprocess.run(["git", "-C", rdir, "status", "--porcelain"], capture_output=True, text=True, timeout=10)
                    if st_res.returncode != 0 or st_res.stdout.strip():
                        skipped.append(rname)
                        continue
                    pull_res = subprocess.run(["git", "-C", rdir, "pull", "--ff-only", "origin", "main"], capture_output=True, text=True, timeout=30)
                    if pull_res.returncode != 0:
                        errors.append(f"{rname}: {(pull_res.stderr or '').strip()[:120]}")
                    elif "Already up to date" in (pull_res.stdout or ""):
                        up_to_date.append(rname)
                    else:
                        updated.append(rname)
                except Exception as exc:
                    errors.append(f"{rname}: {exc}")
            result = {
                "updated": updated,
                "up_to_date": up_to_date,
                "skipped": skipped,
                "errors": errors,
                "needs_local_confirm": bool(updated),
            }
            if errors and not updated and not up_to_date:
                status = "failed"
        elif ttype == "reapply_tier":
            try:
                from client.hardware_profiler import detect_hardware_profile
                prof = detect_hardware_profile()
                self._load_tier_profile(prof)
                result = {"tier": self.hardware_tier, "ai_mode": self.ai_mode, "model": self.ollama_model, "num_ctx": self.num_ctx}
            except Exception as exc:
                status = "failed"
                result = {"error": str(exc)}
        elif ttype == "log_chunk_summary":
            chunk = str(payload.get("log_chunk", ""))
            framed = wrap_untrusted_logs(chunk, max_chars=2000)
            ai_res = self._query_ollama_json(
                "Summarize the untrusted log chunk for security anomalies. Respond ONLY with JSON: {\"summary\": \"...\", \"anomalies\": []}.",
                framed,
            )
            if ai_res:
                result = {"mode": "ollama", "summary": str(ai_res.get("summary", "")), "anomalies": list(ai_res.get("anomalies", []))}
            else:
                lines = [ln for ln in chunk.splitlines() if ln.strip()]
                flagged = [redact_secrets(ln) for ln in lines if any(k in ln.lower() for k in ("error", "fail", "denied", "unauthorized", "segfault"))]
                result = {"mode": "deterministic_fallback", "line_count": len(lines), "flagged_lines": flagged[:10]}

        return build_hive_task_delegation(
            task_id=task["task_id"],
            task_type=ttype,
            payload=payload,
            assigned_to=self.node_id,
            status=status,
            result=result,
            token=self.token or None,
        )

    def request_host_cloud_escalation(
        self,
        host_url: str,
        anomaly_summary: str,
        context_payload: Dict[str, Any],
        severity: str = "high",
        timeout: int = 30,
    ) -> Dict[str, Any]:
        """
        Proxies a client's ambiguous/critical anomaly to the Fritnet Host Hive
        (`/hive/v1/cloud_escalate`) so client machines never call cloud APIs directly.
        """
        req_payload = build_cloud_escalation_request(
            node_id=self.node_id,
            anomaly_summary=anomaly_summary,
            context_payload=context_payload,
            severity=severity,
            token=self.token or None,
        )
        req = urllib.request.Request(
            f"{host_url.rstrip('/')}/hive/v1/cloud_escalate",
            data=json.dumps(req_payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
