#!/usr/bin/env python3
"""
64-Bit Hardware Profiler & Multi-Tier Ollama Model Matrix (`client/hardware_profiler.py`).

100% Python 3 standard library. Detects CPU cores, RAM, and optional GPU VRAM on
modern 64-bit Ubuntu/Debian workstations (`x86_64` / `amd64` and `aarch64` / `arm64`),
selects the optimal AI tier (Tier 0-3), persists `/etc/fritnet/client_tier.json` (0640),
writes `/etc/systemd/system/ollama.service.d/fritnet-limits.conf`, and supports
automatic runtime downgrade on consecutive timeouts or low available RAM (< 512 MB).
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import time
import urllib.request
from typing import Any, Dict, List, Optional
_PKG_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _PKG_ROOT not in sys.path:
    sys.path.insert(0, _PKG_ROOT)
from sentinel_modules.safe_http import safe_urlopen  # noqa: E402

SUPPORTED_64BIT_ARCHES = frozenset({"x86_64", "amd64", "aarch64", "arm64"})
DEFAULT_TIER_CONFIG_PATH = "/etc/fritnet/client_tier.json"
DEFAULT_OLLAMA_DROPIN_PATH = "/etc/systemd/system/ollama.service.d/fritnet-limits.conf"
DEFAULT_OLLAMA_TAGS_URL = "http://127.0.0.1:11434/api/tags"
OLLAMA_UNIT_PATHS = (
    "/etc/systemd/system/ollama.service",
    "/usr/lib/systemd/system/ollama.service",
    "/lib/systemd/system/ollama.service",
)
LIVE_SYSTEMD_UNIT_PREFIXES = (
    "/etc/systemd/system/",
    "/run/systemd/system/",
    "/usr/lib/systemd/system/",
    "/lib/systemd/system/",
)
MIN_FREE_RAM_MB = 512.0
THIRD_PARTY_AI_NOTICE = (
    "Third-party AI runtimes and models (e.g., Ollama, Qwen, Gemma, Gemini, or user-selected models) "
    "are independent third-party software provided strictly 'AS IS' without warranty under their "
    "respective upstream licenses. Fritbjorn Labs is not affiliated with any AI vendor. You may "
    "choose any compatible model (--model <tag>) or disable local AI entirely (--no-ai / --tier 0)."
)


def is_ollama_service_installed(unit_paths: tuple[str, ...] = OLLAMA_UNIT_PATHS) -> bool:
    """Returns True when both the `ollama` binary and `ollama.service` systemd unit exist."""
    has_bin = bool(shutil.which("ollama") or os.path.isfile("/usr/local/bin/ollama") or os.path.isfile("/usr/bin/ollama"))
    has_unit = any(os.path.isfile(p) for p in unit_paths)
    return has_bin and has_unit


def _is_live_systemd_path(path: str) -> bool:
    abs_path = os.path.abspath(path)
    return any(abs_path.startswith(prefix) for prefix in LIVE_SYSTEMD_UNIT_PREFIXES)


def reload_systemd_daemon() -> bool:
    """Runs `systemctl daemon-reload` when `systemctl` is available."""
    if not shutil.which("systemctl"):
        return False
    try:
        res = subprocess.run(
            ["systemctl", "daemon-reload"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        return res.returncode == 0
    except Exception:
        return False


def validate_64bit_architecture(arch: Optional[str] = None) -> str:
    """Validates that the host runs a supported 64-bit architecture (`x86_64` or `arm64`)."""
    raw = (arch or platform.machine() or "").strip().lower()
    if raw not in SUPPORTED_64BIT_ARCHES:
        raise RuntimeError(
            f"Unsupported architecture '{raw}'. Fritnet requires 64-bit x86_64/amd64 or aarch64/arm64."
        )
    return "x86_64" if raw in ("x86_64", "amd64") else "arm64"


def read_meminfo_mb() -> Dict[str, float]:
    """Reads `MemTotal` and `MemAvailable` in MiB from `/proc/meminfo`."""
    total_kb = 0.0
    avail_kb = 0.0
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    total_kb = float(line.split()[1])
                elif line.startswith("MemAvailable:"):
                    avail_kb = float(line.split()[1])
    except (OSError, ValueError, IndexError):
        pass
    return {
        "total_mb": round(total_kb / 1024.0, 1),
        "available_mb": round(avail_kb / 1024.0, 1),
        "total_gb": round(total_kb / (1024.0 * 1024.0), 2),
    }


def detect_gpu_vram_gb() -> float:
    """Detects discrete GPU VRAM in GiB via `nvidia-smi` or `rocm-smi` (returns 0.0 if none)."""
    try:
        out = subprocess.check_output(
            ["nvidia-smi", "--query-gpu=memory.total", "--format=csv,noheader,nounits"],
            text=True,
            timeout=3,
            stderr=subprocess.DEVNULL,
        )
        mibs = [float(x.strip()) for x in out.splitlines() if x.strip()]
        if mibs:
            return round(max(mibs) / 1024.0, 2)
    except Exception:
        pass
    try:
        out = subprocess.check_output(
            ["rocm-smi", "--showmeminfo", "vram"],
            text=True,
            timeout=3,
            stderr=subprocess.DEVNULL,
        )
        m = re.search(r"Total Memory \(B\):\s*(\d+)", out)
        if m:
            return round(int(m.group(1)) / (1024.0 ** 3), 2)
    except Exception:
        pass
    return 0.0


def build_tier_profile(
    tier: int,
    *,
    arch: str,
    cpu_cores: int,
    ram_gb: float,
    vram_gb: float = 0.0,
    model_override: Optional[str] = None,
) -> Dict[str, Any]:
    """Builds the exact configuration dictionary for Tier 0, 1, 2, or 3."""
    t = max(0, min(3, int(tier)))
    user_overridden = bool(model_override)
    if t == 0:
        return {
            "tier": 0,
            "tier_name": "deterministic_only",
            "ai_mode": "deterministic_only",
            "model": None,
            "fallback_model": None,
            "num_threads": 0,
            "num_ctx": 0,
            "keep_alive": "0s",
            "ollama_timeout_sec": 10,
            "cpu_quota": "25%",
            "nice": 10,
            "delegation_eligible": False,
            "user_overridden": user_overridden,
            "third_party_ai_notice": THIRD_PARTY_AI_NOTICE,
            "arch": arch,
            "cpu_cores": cpu_cores,
            "ram_gb": ram_gb,
            "vram_gb": vram_gb,
            "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
    if t == 1:
        model = model_override or ("fritshield-sniper-node" if ram_gb < 6.0 else "fritshield-sniper")
        return {
            "tier": 1,
            "tier_name": "lightweight_laptop_64bit",
            "ai_mode": "ollama",
            "model": model,
            "fallback_model": "qwen2.5:0.5b",
            "num_threads": 1,
            "num_ctx": 2048,
            "keep_alive": "90s",
            "ollama_timeout_sec": 30,
            "cpu_quota": "50%",
            "nice": 10,
            "delegation_eligible": True,
            "user_overridden": user_overridden,
            "third_party_ai_notice": THIRD_PARTY_AI_NOTICE,
            "arch": arch,
            "cpu_cores": cpu_cores,
            "ram_gb": ram_gb,
            "vram_gb": vram_gb,
            "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
    if t == 2:
        # Standard CPU-only workstations (4+ cores, 7-15 GB RAM, no discrete GPU) get ~1 GB fritshield-sniper (qwen2.5:1.5b)
        model = model_override or "fritshield-sniper"
        return {
            "tier": 2,
            "tier_name": "standard_cpu_workstation_64bit",
            "ai_mode": "ollama",
            "model": model,
            "fallback_model": "fritshield-sniper-node",
            "num_threads": max(2, cpu_cores - 2),
            "num_ctx": 4096,
            "keep_alive": "180s",
            "ollama_timeout_sec": 20,
            "cpu_quota": "75%",
            "nice": 10,
            "delegation_eligible": True,
            "user_overridden": user_overridden,
            "third_party_ai_notice": THIRD_PARTY_AI_NOTICE,
            "arch": arch,
            "cpu_cores": cpu_cores,
            "ram_gb": ram_gb,
            "vram_gb": vram_gb,
            "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
    # Tier 3: Discrete GPU (>=4 GB VRAM) or 16 GB+ RAM workstation -> fritshield-sniper (or gemma4-smart on 8 GB+ VRAM)
    default_t3_model = "gemma4-smart" if vram_gb >= 8.0 else "fritshield-sniper"
    model = model_override or default_t3_model
    return {
        "tier": 3,
        "tier_name": "high_spec_or_gpu_64bit",
        "ai_mode": "ollama",
        "model": model,
        "fallback_model": "fritshield-sniper-node" if model == "fritshield-sniper" else "fritshield-sniper",
        "num_threads": max(2, cpu_cores - 2),
        "num_ctx": 4096 if model == "fritshield-sniper" else 8192,
        "keep_alive": "300s",
        "ollama_timeout_sec": 20,
        "cpu_quota": "90%",
        "nice": 10,
        "delegation_eligible": True,
        "user_overridden": user_overridden,
        "third_party_ai_notice": THIRD_PARTY_AI_NOTICE,
        "arch": arch,
        "cpu_cores": cpu_cores,
        "ram_gb": ram_gb,
        "vram_gb": vram_gb,
        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


def detect_hardware_profile(
    *,
    arch: Optional[str] = None,
    cpu_cores: Optional[int] = None,
    ram_gb: Optional[float] = None,
    vram_gb: Optional[float] = None,
    tier_override: Optional[int] = None,
    model_override: Optional[str] = None,
) -> Dict[str, Any]:
    """Detects 64-bit hardware specs and selects the matching Tier 0-3 profile."""
    norm_arch = validate_64bit_architecture(arch)
    cores = int(cpu_cores if cpu_cores is not None else (os.cpu_count() or 2))
    mem = read_meminfo_mb()
    total_gb = float(ram_gb if ram_gb is not None else mem["total_gb"])
    gpu_vram = float(vram_gb if vram_gb is not None else detect_gpu_vram_gb())

    if tier_override is not None:
        selected_tier = max(0, min(3, int(tier_override)))
    elif model_override and str(model_override).strip().lower() in ("none", "off", "disabled", "deterministic"):
        selected_tier = 0
        model_override = None
    elif gpu_vram >= 4.0 or (cores >= 4 and total_gb >= 15.5):
        # Discrete GPU (>=4 GB VRAM) or 16 GB+ RAM workstation -> Tier 3 (gemma4-fast, or gemma4-smart if >=8 GB VRAM)
        selected_tier = 3
    elif cores >= 4 and total_gb >= 7.0:
        # Standard CPU-only PC (4+ cores, 8-15 GB RAM) -> Tier 2 lightweight qwen2.5:1.5b (~1 GB)
        selected_tier = 2
    elif cores >= 2 and total_gb >= 3.5:
        # Lightweight 4-6 GB laptop / dual-core PC -> Tier 1 (qwen2.5:0.5b ~400 MB on <6 GB, qwen2.5:1.5b on >=6 GB)
        selected_tier = 1
    else:
        # Ultra-constrained (<3.5 GB RAM or 1 core) -> Tier 0 (0 MB RAM deterministic_only + Host-delegated AI)
        selected_tier = 0

    prof = build_tier_profile(
        selected_tier,
        arch=norm_arch,
        cpu_cores=cores,
        ram_gb=round(total_gb, 2),
        vram_gb=round(gpu_vram, 2),
        model_override=model_override,
    )
    if tier_override is not None:
        prof["user_overridden"] = True
    return prof


def write_tier_config(profile: Dict[str, Any], config_path: str = DEFAULT_TIER_CONFIG_PATH) -> str:
    """Atomically writes `client_tier.json` with `0640` permissions (rejecting symlinks)."""
    if os.path.islink(config_path):
        raise ValueError(f"Refusing symlink config path: {config_path}")
    parent = os.path.dirname(os.path.abspath(config_path))
    if parent:
        os.makedirs(parent, mode=0o755, exist_ok=True)
    tmp_path = f"{config_path}.tmp.{os.getpid()}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp_path, flags, 0o640)
    try:
        try:
            os.fchmod(fd, 0o640)
        except OSError:
            pass
        if getattr(os, "geteuid", lambda: 1)() == 0:
            try:
                import grp
                os.fchown(fd, 0, grp.getgrnam("fritshield").gr_gid)
            except (ImportError, KeyError, OSError):
                pass
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(profile, f, indent=2, sort_keys=True)
            f.write("\n")
            f.flush()
        os.replace(tmp_path, config_path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    return config_path


def load_tier_config(config_path: str = DEFAULT_TIER_CONFIG_PATH) -> Optional[Dict[str, Any]]:
    """Loads `client_tier.json` if present and valid."""
    if os.path.islink(config_path) or not os.path.isfile(config_path):
        return None
    try:
        with open(config_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def write_ollama_systemd_dropin(
    profile: Dict[str, Any],
    dropin_path: str = DEFAULT_OLLAMA_DROPIN_PATH,
    *,
    reload_daemon: Optional[bool] = None,
) -> str:
    """Writes `/etc/systemd/system/ollama.service.d/fritnet-limits.conf` for tier resource limits and runs `systemctl daemon-reload`."""
    if os.path.islink(dropin_path):
        raise ValueError(f"Refusing symlink drop-in path: {dropin_path}")
    parent = os.path.dirname(os.path.abspath(dropin_path))
    if parent:
        os.makedirs(parent, mode=0o755, exist_ok=True)

    threads = max(1, int(profile.get("num_threads") or 1))
    raw_keep_alive = str(profile.get("keep_alive") or "").strip()
    keep_alive = "90s" if raw_keep_alive in ("", "0", "0s") else raw_keep_alive
    tier_num = int(profile.get("tier", 1))
    if tier_num <= 1:
        mem_high, mem_max = "1G", "1536M"
    elif tier_num == 2:
        mem_high, mem_max = "2G", "3G"
    else:
        mem_high, mem_max = "6G", "8G"
    content = (
        "# Managed by Fritnet Hardware Profiler — do not edit manually\n"
        "[Service]\n"
        f"Environment=\"OLLAMA_NUM_THREADS={threads}\"\n"
        "Environment=\"OLLAMA_MAX_LOADED_MODELS=1\"\n"
        f"Environment=\"OLLAMA_KEEP_ALIVE={keep_alive}\"\n"
        f"MemoryHigh={mem_high}\n"
        f"MemoryMax={mem_max}\n"
    )
    tmp_path = f"{dropin_path}.tmp.{os.getpid()}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp_path, flags, 0o644)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
            f.flush()
        os.replace(tmp_path, dropin_path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise

    should_reload = (
        bool(reload_daemon)
        if reload_daemon is not None
        else (os.geteuid() == 0 and _is_live_systemd_path(dropin_path))
    )
    if should_reload:
        reload_systemd_daemon()
    return dropin_path


def check_ollama_health(
    *,
    tags_url: str = DEFAULT_OLLAMA_TAGS_URL,
    timeout_sec: int = 3,
    retries: int = 1,
    retry_delay_sec: float = 1.0,
    unit_paths: tuple[str, ...] = OLLAMA_UNIT_PATHS,
) -> Dict[str, Any]:
    """
    Verifies `ollama.service` enabled/active state, pending daemon-reload state,
    and `http://127.0.0.1:11434/api/tags` reachability.
    """
    installed = is_ollama_service_installed(unit_paths=unit_paths)
    enabled_state = "unknown"
    is_enabled = False
    need_reload = False
    service_active = False
    api_reachable = False

    has_systemctl = bool(shutil.which("systemctl"))
    if has_systemctl:
        try:
            en_res = subprocess.run(
                ["systemctl", "is-enabled", "ollama.service"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            enabled_state = (en_res.stdout or en_res.stderr or "").strip().splitlines()[0] if (en_res.stdout or en_res.stderr) else "unknown"
            is_enabled = en_res.returncode == 0
        except Exception:
            enabled_state = "unknown"

        try:
            rel_res = subprocess.run(
                ["systemctl", "show", "-p", "NeedDaemonReload", "--value", "ollama.service"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            need_reload = (rel_res.stdout or "").strip().lower() == "yes"
        except Exception:
            need_reload = False

    curl_bin = shutil.which("curl")
    attempts = max(1, int(retries))
    for attempt in range(attempts):
        if has_systemctl:
            try:
                act_res = subprocess.run(
                    ["systemctl", "is-active", "--quiet", "ollama.service"],
                    capture_output=True,
                    timeout=5,
                )
                service_active = act_res.returncode == 0
            except Exception:
                service_active = False

        if curl_bin:
            try:
                curl_res = subprocess.run(
                    [curl_bin, "-sf", "--max-time", str(max(1, int(timeout_sec))), tags_url],
                    capture_output=True,
                    text=True,
                    timeout=max(2, int(timeout_sec) + 2),
                )
                api_reachable = curl_res.returncode == 0
            except Exception:
                api_reachable = False
        else:
            try:
                with safe_urlopen(tags_url, timeout=max(1, int(timeout_sec))) as resp:
                    api_reachable = int(getattr(resp, "status", 200)) == 200
            except Exception:
                api_reachable = False

        if service_active and api_reachable:
            break
        if attempt + 1 < attempts:
            time.sleep(max(0.1, float(retry_delay_sec)))

    issues: List[str] = []
    if not is_enabled:
        issues.append(f"ollama.service is {enabled_state or 'disabled'}")
    if not service_active:
        issues.append("ollama.service is inactive/stopped")
    if need_reload:
        issues.append("ollama.service has pending unit/drop-in changes on disk (NeedDaemonReload=yes)")
    if not api_reachable:
        issues.append(f"Ollama API unreachable at {tags_url}")

    return {
        "ok": bool(is_enabled and service_active and api_reachable and not need_reload),
        "installed": installed,
        "enabled": is_enabled,
        "enabled_state": enabled_state,
        "active": service_active,
        "need_daemon_reload": need_reload,
        "api_reachable": api_reachable,
        "tags_url": tags_url,
        "issues": issues,
    }


def ensure_ollama_service_active(
    *,
    tags_url: str = DEFAULT_OLLAMA_TAGS_URL,
    timeout_sec: int = 3,
    retries: int = 5,
    retry_delay_sec: float = 1.0,
    unit_paths: tuple[str, ...] = OLLAMA_UNIT_PATHS,
) -> Dict[str, Any]:
    """
    Ensures `systemctl daemon-reload` and `systemctl enable --now ollama.service`
    have been applied on nodes where Ollama is installed (unless explicitly masked),
    then verifies health via `systemctl is-active` and `127.0.0.1:11434/api/tags`.
    """
    if not is_ollama_service_installed(unit_paths=unit_paths):
        return {
            "ok": True,
            "installed": False,
            "enabled": False,
            "enabled_state": "not-found",
            "active": False,
            "need_daemon_reload": False,
            "api_reachable": False,
            "tags_url": tags_url,
            "remediated": False,
            "issues": [],
        }

    remediated = False
    if os.geteuid() == 0 and shutil.which("systemctl"):
        reload_systemd_daemon()
        try:
            en_res = subprocess.run(
                ["systemctl", "is-enabled", "ollama.service"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            en_state = (en_res.stdout or en_res.stderr or "").strip().lower()
            is_en = en_res.returncode == 0
        except Exception:
            en_state = "unknown"
            is_en = False

        if "masked" not in en_state:
            try:
                act_res = subprocess.run(
                    ["systemctl", "is-active", "--quiet", "ollama.service"],
                    capture_output=True,
                    timeout=5,
                )
                is_act = act_res.returncode == 0
            except Exception:
                is_act = False

            if not is_en or not is_act:
                subprocess.run(
                    ["systemctl", "reset-failed", "ollama.service"],
                    capture_output=True,
                    timeout=10,
                )
                subprocess.run(
                    ["systemctl", "enable", "--now", "ollama.service"],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                remediated = True

    health = check_ollama_health(
        tags_url=tags_url,
        timeout_sec=timeout_sec,
        retries=retries,
        retry_delay_sec=retry_delay_sec,
        unit_paths=unit_paths,
    )
    health["remediated"] = remediated
    return health


def should_auto_downgrade(consecutive_timeouts: int, available_ram_mb: Optional[float] = None) -> bool:
    """Returns True if runtime watchdog should step down one tier."""
    if int(consecutive_timeouts) >= 2:
        return True
    avail = available_ram_mb if available_ram_mb is not None else read_meminfo_mb()["available_mb"]
    return avail > 0 and avail < MIN_FREE_RAM_MB


def downgrade_tier(
    config_path: str = DEFAULT_TIER_CONFIG_PATH,
    dropin_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Steps down one tier (e.g. 2 -> 1 -> 0) and persists the downgraded profile."""
    current = load_tier_config(config_path)
    if current is None:
        current = detect_hardware_profile()
    new_tier = max(0, int(current.get("tier", 1)) - 1)
    downgraded = build_tier_profile(
        new_tier,
        arch=str(current.get("arch", "x86_64")),
        cpu_cores=int(current.get("cpu_cores", 2)),
        ram_gb=float(current.get("ram_gb", 4.0)),
        vram_gb=float(current.get("vram_gb", 0.0)),
    )
    write_tier_config(downgraded, config_path=config_path)
    if dropin_path and (
        downgraded["ai_mode"] == "ollama"
        or os.path.isfile(dropin_path)
        or (dropin_path == DEFAULT_OLLAMA_DROPIN_PATH and is_ollama_service_installed())
    ):
        write_ollama_systemd_dropin(downgraded, dropin_path=dropin_path)
    return downgraded


def main() -> int:
    parser = argparse.ArgumentParser(description="Fritnet 64-bit Hardware Profiler & Lightweight Workstation AI Selector")
    parser.add_argument("--tier", type=int, choices=[0, 1, 2, 3], default=None)
    parser.add_argument("--no-ai", action="store_true", help="Disable local AI model (force Tier 0 deterministic_only + Host-delegated AI)")
    parser.add_argument("--model", default=None, help="Choose any custom Ollama model tag (e.g. qwen2.5:1.5b, qwen2.5:0.5b, llama3.2:1b, gemma4-fast, or 'none')")
    parser.add_argument("--write-config", action="store_true", help="Write client_tier.json (0640)")
    parser.add_argument("--apply-systemd", action="store_true", help="Write Ollama systemd drop-in limits")
    parser.add_argument("--downgrade", action="store_true", help="Step down one tier in client_tier.json")
    parser.add_argument("--check-ollama-health", action="store_true", help="Verify ollama.service active state and 127.0.0.1:11434/api/tags")
    parser.add_argument("--ensure-ollama", action="store_true", help="Reload systemd, enable --now ollama.service if installed, and verify health")
    parser.add_argument("--config-path", default=DEFAULT_TIER_CONFIG_PATH)
    parser.add_argument("--dropin-path", default=DEFAULT_OLLAMA_DROPIN_PATH)
    args = parser.parse_args()

    try:
        if args.ensure_ollama:
            health = ensure_ollama_service_active()
            print(json.dumps(health, indent=2, sort_keys=True))
            return 0 if health.get("ok") else 1
        if args.check_ollama_health:
            health = check_ollama_health()
            print(json.dumps(health, indent=2, sort_keys=True))
            return 0 if health.get("ok") else 1
        if args.downgrade:
            profile = downgrade_tier(
                config_path=args.config_path,
                dropin_path=args.dropin_path if args.apply_systemd else None,
            )
        else:
            explicit_choice = args.no_ai or (args.tier is not None) or (args.model is not None)
            existing_cfg = load_tier_config(args.config_path) if (args.write_config and not explicit_choice) else None
            if isinstance(existing_cfg, dict) and existing_cfg.get("user_overridden") is True:
                eff_tier = int(existing_cfg.get("tier", 0))
                eff_model = None if eff_tier == 0 else (str(existing_cfg.get("model") or "").strip() or None)
                profile = detect_hardware_profile(tier_override=eff_tier, model_override=eff_model)
                profile["user_overridden"] = True
            else:
                eff_tier = 0 if args.no_ai else args.tier
                if eff_tier is None and args.model and str(args.model).strip().lower() not in ("none", "off", "disabled", "deterministic"):
                    # Ensure user-chosen model activates local Ollama mode even on ultra-low-spec hardware if explicitly requested
                    probe = detect_hardware_profile()
                    eff_tier = max(1, int(probe.get("tier", 1)))
                profile = detect_hardware_profile(tier_override=eff_tier, model_override=None if args.no_ai else args.model)
                if explicit_choice:
                    profile["user_overridden"] = True
            if args.write_config:
                write_tier_config(profile, config_path=args.config_path)
            if args.apply_systemd and (
                profile.get("ai_mode") == "ollama"
                or os.path.isfile(args.dropin_path)
                or (args.dropin_path == DEFAULT_OLLAMA_DROPIN_PATH and is_ollama_service_installed())
            ):
                write_ollama_systemd_dropin(profile, dropin_path=args.dropin_path)
    except Exception as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 1

    print(json.dumps(profile, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
