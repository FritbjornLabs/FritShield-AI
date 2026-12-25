#!/usr/bin/env python3
"""
FritShield Suite Auto-Update Daemon (`updater/suite_updater.py`).

100% Python 3 standard library. Routinely polls official Fritbjörn Labs
repositories (`sentinel-stack`, `sentinel-console`/`FritShield-HUD`, `fritshield-net`)
via `git fetch --quiet` (30s timeout), verifies a clean working tree before running
`git pull --ff-only`, logs old/new SHAs & changed files to `ForensicLedger`,
re-applies hardware profiling & permissions, gracefully restarts mapped systemd units
via `systemctl try-restart`, and exports status for `FritShield-HUD`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if "/opt/sentinel-healer" not in sys.path and os.path.isdir("/opt/sentinel-healer"):
    sys.path.append("/opt/sentinel-healer")

from client.hardware_profiler import (
    check_ollama_health,
    ensure_ollama_service_active,
    is_ollama_service_installed,
    reload_systemd_daemon,
)
from sentinel_modules.ledger import ForensicLedger
from sentinel_modules.security_utils import atomic_write_json, redact_secrets_in_obj

DEFAULT_REPOS_MANIFEST = "/etc/fritnet/update_repos.json"
DEFAULT_UPDATER_CONF = "/etc/fritnet/updater.conf"
DEFAULT_UNITY_OPTOUT_FLAG = "/etc/fritshield-unity/disabled"
DEFAULT_APT_SOURCE_LIST = "/etc/apt/sources.list.d/fritshield.list"
DEFAULT_UPDATER_STATUS_PATH = "/run/sentinel-healer/updater_status.json"
DEFAULT_NOTIFY_STATE_PATH = "/run/sentinel-healer/updater_notify_state.json"
DEFAULT_ALLOWED_SIGNERS_PATH = "/etc/fritshield/updater_allowed_signers"
DEFAULT_GPG_HOMEDIR = "/etc/fritshield/updater-gnupg"
DEFAULT_APPROVED_UPDATES_PATH = "/etc/fritshield/approved_updates.json"
DEFAULT_STAGED_UPDATES_PATH = "/run/sentinel-healer/staged_updates.json"
DEFAULT_HOST_PUBKEY_PATH = "/etc/fritshield/host_pubkey.ed25519"
DEFAULT_LAST_HOST_CACHE_PATH = "/var/lib/fritshield/last_host.json"
DEFAULT_POSTURE_STATE_PATH = "/var/lib/fritshield/posture_state.json"
DEFAULT_POLL_INTERVAL_SEC = 900
DEFAULT_NOTIFY_COOLDOWN_SEC = 21600  # 6 hours per repo+error state
GIT_FETCH_TIMEOUT_SEC = 30
SELF_RESTART_TRIGGERS = ("updater/", "systemd/fritshield-updater.service")
UNITY_REPO_NAME = "fritshield-unity"
UNITY_USER_UNIT = "fritshield-unity-hud.service"
UNITY_REMOTE_URLS = (
    "https://fritbjornlabs.com/repos/fritshield-unity.git",
    "https://github.com/FritbjornLabs/FritShield-Unity.git",
)


def discover_default_repos(home_dir: Optional[str] = None) -> List[Dict[str, Any]]:
    """Auto-discovers local Fritbjörn Labs suite checkouts (including `/home/*` when running as root)."""
    bases: List[Path] = [Path(home_dir or Path.home())]
    if os.geteuid() == 0 and home_dir is None and os.path.isdir("/home"):
        for entry in sorted(os.listdir("/home")):
            p = Path("/home") / entry
            if p.is_dir() and p not in bases:
                bases.append(p)

    found: List[Dict[str, Any]] = []
    seen_paths = set()
    for base in bases:
        candidates = [
            {
                "name": "sentinel-stack",
                "local_path": str(base / "sentinel-stack"),
                "remote_name": "origin",
                "branch": "main",
                "service_units": ["sentinel-healer.service", "fritnet-host-hive.service", "fritnet-client-ai.service"],
            },
            {
                "name": "sentinel-console",
                "local_path": str(base / "sentinel-console"),
                "remote_name": "origin",
                "branch": "main",
                "service_units": ["sentinel-console.service"],
            },
            {
                "name": "fritshield-net",
                "local_path": str(base / "fritshield-net"),
                "remote_name": "origin",
                "branch": "main",
                "service_units": [],
            },
            {
                "name": UNITY_REPO_NAME,
                "local_path": str(base / UNITY_REPO_NAME),
                "remote_name": "origin",
                "branch": "main",
                "service_units": [UNITY_USER_UNIT],
            },
        ]
        for c in candidates:
            if c["local_path"] not in seen_paths and os.path.isdir(os.path.join(c["local_path"], ".git")):
                seen_paths.add(c["local_path"])
                found.append(c)
    return found


def load_updater_config(conf_path: str = DEFAULT_UPDATER_CONF) -> Dict[str, Any]:
    """Loads `/etc/fritnet/updater.conf` with safe defaults."""
    cfg: Dict[str, Any] = {
        "auto_update": True,
        "poll_interval_sec": DEFAULT_POLL_INTERVAL_SEC,
        "unity_auto_upgrade": True,
        "unity_disabled": False,
        "disabled_components": [],
        "components": {},
        "require_verified_updates": None,
        "allowed_signers_path": DEFAULT_ALLOWED_SIGNERS_PATH,
        "gpg_homedir": DEFAULT_GPG_HOMEDIR,
        "approved_updates_path": DEFAULT_APPROVED_UPDATES_PATH,
        "staged_updates_path": DEFAULT_STAGED_UPDATES_PATH,
        "lan_host_url": "",
        "host_pubkey_path": DEFAULT_HOST_PUBKEY_PATH,
    }
    if os.path.isfile(conf_path) and not os.path.islink(conf_path):
        try:
            with open(conf_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                if "auto_update" in data:
                    cfg["auto_update"] = bool(data["auto_update"])
                if "poll_interval_sec" in data:
                    cfg["poll_interval_sec"] = max(60, int(data["poll_interval_sec"]))
                if "unity_auto_upgrade" in data:
                    cfg["unity_auto_upgrade"] = bool(data["unity_auto_upgrade"])
                if "unity_disabled" in data:
                    cfg["unity_disabled"] = bool(data["unity_disabled"])
                if "require_verified_updates" in data and data["require_verified_updates"] is not None:
                    cfg["require_verified_updates"] = bool(data["require_verified_updates"])
                for k_path in ("allowed_signers_path", "gpg_homedir", "approved_updates_path", "staged_updates_path", "lan_host_url", "host_pubkey_path"):
                    if isinstance(data.get(k_path), str) and data[k_path].strip():
                        cfg[k_path] = data[k_path].strip()
                if isinstance(data.get("disabled_components"), list):
                    cfg["disabled_components"] = [str(x).strip().lower() for x in data["disabled_components"] if str(x).strip()]
                if isinstance(data.get("components"), dict):
                    cfg["components"] = {str(k).strip().lower(): bool(v) for k, v in data["components"].items()}
        except Exception:
            pass
    return cfg


def is_unity_opted_out(
    conf: Optional[Dict[str, Any]] = None,
    *,
    optout_flag_path: Optional[str] = DEFAULT_UNITY_OPTOUT_FLAG,
    conf_path: Optional[str] = None,
) -> tuple[bool, str]:
    """
    Returns `(opted_out, reason)` indicating whether `fritshield-unity` has been
    uninstalled / opted out via `/etc/fritshield-unity/disabled` or `/etc/fritnet/updater.conf`.
    """
    if optout_flag_path and os.path.isfile(optout_flag_path) and not os.path.islink(optout_flag_path):
        return True, f"flag:{optout_flag_path}"

    cfg = conf if isinstance(conf, dict) else (load_updater_config(conf_path) if conf_path else {})
    if cfg.get("unity_disabled") is True:
        return True, "config:unity_disabled"
    if cfg.get("unity_auto_upgrade") is False:
        return True, "config:unity_auto_upgrade=false"
    disabled_list = [str(x).strip().lower() for x in (cfg.get("disabled_components") or [])]
    if "fritshield-unity" in disabled_list or "fritshield_unity" in disabled_list:
        return True, "config:disabled_components"
    comps = cfg.get("components")
    if isinstance(comps, dict):
        for key in ("fritshield-unity", "fritshield_unity"):
            if key in comps and comps[key] is False:
                return True, f"config:components.{key}=false"
    return False, ""


def _strip_unity_from_repos(repos: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Removes standalone Unity repo entries and `fritshield-unity-hud.service` restarts when Unity is opted out."""
    filtered: List[Dict[str, Any]] = []
    for r in repos:
        if str(r.get("name") or "") == UNITY_REPO_NAME:
            continue
        item = dict(r)
        item.pop("_force_reconcile_unity", None)
        units = [u for u in (item.get("service_units") or []) if u != UNITY_USER_UNIT]
        item["service_units"] = units
        filtered.append(item)
    return filtered


def load_repos_manifest(manifest_path: str = DEFAULT_REPOS_MANIFEST) -> List[Dict[str, Any]]:
    """Loads `/etc/fritnet/update_repos.json` or falls back to auto-discovery."""
    if os.path.isfile(manifest_path) and not os.path.islink(manifest_path):
        try:
            with open(manifest_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, list):
                parsed = [r for r in data if isinstance(r, dict) and r.get("local_path")]
                if parsed:
                    return parsed
            elif isinstance(data, dict) and isinstance(data.get("repos"), list):
                parsed = [r for r in data["repos"] if isinstance(r, dict) and r.get("local_path")]
                if parsed:
                    return parsed
        except Exception:
            pass
    return discover_default_repos()


def _run_git(repo_path: str, args: List[str], timeout: int = GIT_FETCH_TIMEOUT_SEC) -> subprocess.CompletedProcess:
    run_kwargs: Dict[str, Any] = {
        "capture_output": True,
        "text": True,
        "timeout": timeout,
    }
    if os.geteuid() == 0:
        owner = _repo_owner_name(repo_path)
        if owner and owner != "root":
            try:
                import pwd
                pw = pwd.getpwnam(owner)
                if pw.pw_uid != os.getuid():
                    run_kwargs["user"] = owner
                    run_kwargs["group"] = pw.pw_gid
                    env = dict(os.environ)
                    env["HOME"] = pw.pw_dir
                    env["USER"] = owner
                    env["LOGNAME"] = owner
                    run_kwargs["env"] = env
            except Exception:
                pass
    return subprocess.run(
        ["git", "-c", f"safe.directory={repo_path}", "-C", repo_path, *args],
        **run_kwargs,
    )


def _record_ledger_event(
    ledger: Optional[ForensicLedger],
    *,
    event_type: str,
    severity: str,
    code: str,
    description: str,
    metadata: Dict[str, Any],
) -> None:
    if ledger is None:
        return
    try:
        ledger.append(
            event_type=event_type,
            severity=severity,
            component="fritshield-updater",
            code=code,
            description=description,
            metadata=metadata,
        )
    except Exception:
        pass


def _is_self_restart_needed(repo_name: str, changed_files: List[str]) -> bool:
    if repo_name != "sentinel-stack":
        return False
    return any(
        cf == trig or cf.startswith(trig)
        for cf in changed_files
        for trig in SELF_RESTART_TRIGGERS
    )


def notify_desktop_sessions(
    title: str,
    body: str,
    *,
    urgency: str = "normal",
    cooldown_key: Optional[str] = None,
    cooldown_sec: int = DEFAULT_NOTIFY_COOLDOWN_SEC,
    state_path: str = DEFAULT_NOTIFY_STATE_PATH,
) -> int:
    """
    Dispatches a desktop notification (`notify-send`) to active logged-in desktop
    user sessions (`/run/user/<uid>/bus`) by dropping UID/GID (works under
    `NoNewPrivileges=true` without `pkexec`). Cooldown-throttles repeated alerts.
    Returns number of user sessions notified.
    """
    import shutil

    notify_bin = shutil.which("notify-send")
    if not notify_bin:
        return 0

    now = time.time()
    notify_state: Dict[str, float] = {}
    if cooldown_key and os.path.isfile(state_path) and not os.path.islink(state_path):
        try:
            with open(state_path, "r", encoding="utf-8") as sf:
                loaded = json.load(sf)
            if isinstance(loaded, dict):
                notify_state = {str(k): float(v) for k, v in loaded.items()}
        except Exception:
            notify_state = {}
        last_sent = notify_state.get(cooldown_key, 0.0)
        if cooldown_sec > 0 and (now - last_sent) < cooldown_sec:
            return 0

    sent = 0
    if not os.path.isdir("/run/user"):
        return 0
    try:
        import pwd
    except ImportError:
        return 0

    for entry in sorted(os.listdir("/run/user")):
        if not entry.isdigit():
            continue
        uid = int(entry)
        if uid < 1000:
            continue
        bus_sock = f"/run/user/{uid}/bus"
        if not os.path.exists(bus_sock):
            continue
        try:
            pw = pwd.getpwuid(uid)
        except KeyError:
            continue
        env = {
            "HOME": pw.pw_dir,
            "USER": pw.pw_name,
            "LOGNAME": pw.pw_name,
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "XDG_RUNTIME_DIR": f"/run/user/{uid}",
            "DBUS_SESSION_BUS_ADDRESS": f"unix:path={bus_sock}",
        }
        # Discover Wayland or X11 display if present
        wayland_socks = [
            fn for fn in os.listdir(f"/run/user/{uid}")
            if fn.startswith("wayland-") and not fn.endswith(".lock")
        ]
        if wayland_socks:
            env["WAYLAND_DISPLAY"] = sorted(wayland_socks)[0]
        env["DISPLAY"] = ":0"
        run_kwargs: Dict[str, Any] = {
            "env": env,
            "capture_output": True,
            "timeout": 5,
        }
        if os.geteuid() == 0:
            run_kwargs["user"] = pw.pw_uid
            run_kwargs["group"] = pw.pw_gid
        elif os.geteuid() != uid:
            continue
        try:
            res = subprocess.run(
                [notify_bin, "-a", "FritShield Updater", "-u", urgency, title, body],
                **run_kwargs,
            )
            if res.returncode == 0:
                sent += 1
        except Exception:
            continue

    if sent > 0 and cooldown_key:
        notify_state[cooldown_key] = round(now, 3)
        try:
            parent = os.path.dirname(os.path.abspath(state_path))
            if parent:
                os.makedirs(parent, mode=0o755, exist_ok=True)
            atomic_write_json(state_path, notify_state, mode=0o644)
        except OSError:
            pass
    return sent


def verify_repo_commit_integrity(
    repo_path: str,
    target_ref: str = "HEAD",
    *,
    repo_name: str = "sentinel-stack",
    allowed_signers_path: str = DEFAULT_ALLOWED_SIGNERS_PATH,
    gpg_homedir: str = DEFAULT_GPG_HOMEDIR,
    approved_updates_path: str = DEFAULT_APPROVED_UPDATES_PATH,
) -> tuple[bool, str, str]:
    """
    Verifies target commit/tag integrity before root updates or root installer execution.
    Accepts:
      1. Explicit root operator approval in `/etc/fritshield/approved_updates.json`
      2. Valid OpenSSH commit or tag signature against `/etc/fritshield/updater_allowed_signers`
      3. Valid GPG commit or tag signature against `/etc/fritshield/updater-gnupg`
    Returns `(verified, method_or_reason, full_commit_sha)`.
    """
    rev = _run_git(repo_path, ["rev-parse", "--verify", f"{target_ref}^{{commit}}"], timeout=10)
    full_sha = (rev.stdout or "").strip().lower() if rev.returncode == 0 else ""
    if len(full_sha) != 40 or any(c not in "0123456789abcdef" for c in full_sha):
        return False, f"invalid_commit_ref:{target_ref}", ""

    # 1. Explicit operator approval file (fail-closed on symlinks or non-root ownership when running as root)
    if approved_updates_path and not os.path.islink(approved_updates_path) and os.path.isfile(approved_updates_path):
        try:
            st = os.stat(approved_updates_path)
            owner_ok = (os.geteuid() != 0) or (st.st_uid == 0 and (st.st_mode & 0o022) == 0)
            if owner_ok:
                with open(approved_updates_path, "r", encoding="utf-8") as fh:
                    approved_data = json.load(fh)
                if isinstance(approved_data, dict):
                    entries = approved_data.get(repo_name) or approved_data.get("*") or []
                    if isinstance(entries, list):
                        for item in entries:
                            tok = str(item.get("sha") if isinstance(item, dict) else item or "").strip().lower()
                            if len(tok) >= 12 and full_sha.startswith(tok):
                                return True, f"operator_approved:{full_sha[:12]}", full_sha
        except Exception:
            pass

    # 2. OpenSSH allowed_signers commit / tag verification
    if allowed_signers_path and not os.path.islink(allowed_signers_path) and os.path.isfile(allowed_signers_path):
        try:
            st_sig = os.stat(allowed_signers_path)
            sig_owner_ok = (os.geteuid() != 0) or (st_sig.st_uid == 0 and (st_sig.st_mode & 0o022) == 0)
            if sig_owner_ok and st_sig.st_size > 0:
                ssh_args = ["-c", "gpg.format=ssh", "-c", f"gpg.ssh.allowedSignersFile={allowed_signers_path}"]
                vc = _run_git(repo_path, [*ssh_args, "verify-commit", full_sha], timeout=10)
                if vc.returncode == 0:
                    return True, f"ssh_commit_signature:{full_sha[:12]}", full_sha
                tags_res = _run_git(repo_path, ["tag", "--points-at", full_sha], timeout=10)
                if tags_res.returncode == 0:
                    for tag in [t.strip() for t in (tags_res.stdout or "").splitlines() if t.strip()]:
                        vt = _run_git(repo_path, [*ssh_args, "verify-tag", tag], timeout=10)
                        if vt.returncode == 0:
                            return True, f"ssh_tag_signature:{tag}", full_sha
        except Exception:
            pass

    # 3. GPG keyring commit / tag verification
    if gpg_homedir and not os.path.islink(gpg_homedir) and os.path.isdir(gpg_homedir):
        try:
            st_gpg = os.stat(gpg_homedir)
            gpg_owner_ok = (os.geteuid() != 0) or (st_gpg.st_uid == 0 and (st_gpg.st_mode & 0o022) == 0)
            if gpg_owner_ok:
                gpg_env = dict(os.environ)
                gpg_env["GNUPGHOME"] = gpg_homedir
                vc_gpg = subprocess.run(
                    ["git", "-C", repo_path, "verify-commit", full_sha],
                    env=gpg_env,
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                if vc_gpg.returncode == 0:
                    return True, f"gpg_commit_signature:{full_sha[:12]}", full_sha
                tags_res = _run_git(repo_path, ["tag", "--points-at", full_sha], timeout=10)
                if tags_res.returncode == 0:
                    for tag in [t.strip() for t in (tags_res.stdout or "").splitlines() if t.strip()]:
                        vt_gpg = subprocess.run(
                            ["git", "-C", repo_path, "verify-tag", tag],
                            env=gpg_env,
                            capture_output=True,
                            text=True,
                            timeout=10,
                        )
                        if vt_gpg.returncode == 0:
                            return True, f"gpg_tag_signature:{tag}", full_sha
        except Exception:
            pass

    return False, f"unverified_commit:{full_sha[:12]}", full_sha


def record_staged_update(
    *,
    repo_name: str,
    repo_path: str,
    current_commit: str,
    candidate_commit: str,
    reason: str,
    changed_files: Optional[List[str]] = None,
    staged_updates_path: str = DEFAULT_STAGED_UPDATES_PATH,
) -> None:
    """Stages an unverified remote update for explicit operator review instead of executing as root."""
    if not staged_updates_path or os.path.islink(staged_updates_path):
        return
    existing: Dict[str, Any] = {"staged": {}}
    if os.path.isfile(staged_updates_path):
        try:
            with open(staged_updates_path, "r", encoding="utf-8") as fh:
                loaded = json.load(fh)
            if isinstance(loaded, dict) and isinstance(loaded.get("staged"), dict):
                existing = loaded
        except Exception:
            existing = {"staged": {}}
    existing["updated_at_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    existing["staged"][repo_name] = {
        "repo": repo_name,
        "path": repo_path,
        "current_commit": current_commit,
        "candidate_commit": candidate_commit,
        "changed_files": list(changed_files or [])[:50],
        "reason": reason,
        "staged_at_utc": existing["updated_at_utc"],
        "approve_command": f"pkexec /usr/bin/python3 /opt/sentinel-healer/updater/suite_updater.py --approve-staged {repo_name} --sha {candidate_commit}",
    }
    try:
        parent = os.path.dirname(os.path.abspath(staged_updates_path))
        if parent:
            os.makedirs(parent, mode=0o755, exist_ok=True)
        atomic_write_json(staged_updates_path, existing, mode=0o644)
    except OSError:
        pass


def approve_staged_update(
    repo_name: str,
    *,
    sha: Optional[str] = None,
    approved_updates_path: str = DEFAULT_APPROVED_UPDATES_PATH,
    staged_updates_path: str = DEFAULT_STAGED_UPDATES_PATH,
) -> Dict[str, Any]:
    """Records an explicit root-operator approval for a staged commit SHA."""
    if os.path.islink(approved_updates_path):
        raise RuntimeError(f"Refusing symlink approved_updates_path: {approved_updates_path}")
    staged_map: Dict[str, Any] = {}
    if staged_updates_path and os.path.isfile(staged_updates_path) and not os.path.islink(staged_updates_path):
        try:
            with open(staged_updates_path, "r", encoding="utf-8") as fh:
                staged_map = (json.load(fh) or {}).get("staged") or {}
        except Exception:
            staged_map = {}

    targets: List[tuple[str, str]] = []
    if repo_name == "all":
        for r_key, info in staged_map.items():
            cand = str((info or {}).get("candidate_commit") or "").strip().lower()
            if len(cand) >= 12:
                targets.append((r_key, cand))
    else:
        cand = str(sha or (staged_map.get(repo_name) or {}).get("candidate_commit") or "").strip().lower()
        if len(cand) < 12 or any(c not in "0123456789abcdef" for c in cand):
            raise ValueError(f"Provide a valid >=12-char commit SHA via --sha (no staged SHA found for {repo_name!r})")
        targets.append((repo_name, cand))

    if not targets:
        raise ValueError("No staged updates found to approve")

    approved: Dict[str, Any] = {}
    if os.path.isfile(approved_updates_path):
        try:
            with open(approved_updates_path, "r", encoding="utf-8") as fh:
                loaded = json.load(fh)
            if isinstance(loaded, dict):
                approved = loaded
        except Exception:
            approved = {}

    now_utc = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    for r_key, cand_sha in targets:
        lst = approved.get(r_key)
        if not isinstance(lst, list):
            lst = []
        if not any(str(x.get("sha") if isinstance(x, dict) else x).lower().startswith(cand_sha) for x in lst):
            lst.append({"sha": cand_sha, "approved_at_utc": now_utc})
        approved[r_key] = lst[-25:]

    parent = os.path.dirname(os.path.abspath(approved_updates_path))
    if parent:
        os.makedirs(parent, mode=0o700, exist_ok=True)
    atomic_write_json(approved_updates_path, approved, mode=0o600)
    return {"ok": True, "approved": [{"repo": r, "sha": s} for r, s in targets], "path": approved_updates_path}


def _is_workstation_lan_client(conf: Optional[Dict[str, Any]] = None) -> bool:
    """Returns True when this host is a Hive workstation client (not the active Host Hive)."""
    if str((conf or {}).get("lan_host_url") or "").strip().startswith(("http://", "https://")):
        return True
    if os.path.isfile("/run/sentinel-healer/hive_snapshot.json"):
        return False
    return os.path.isfile("/var/lib/fritshield/node.token") or not os.path.exists("/usr/local/bin/sentinel-healer")


def resolve_lan_hive_host_url(
    conf: Optional[Dict[str, Any]] = None,
    *,
    last_host_cache_path: str = DEFAULT_LAST_HOST_CACHE_PATH,
    posture_state_path: str = DEFAULT_POSTURE_STATE_PATH,
    allow_discovery: bool = True,
) -> str:
    """Resolves the paired LAN Host Hive URL (`http://<host-lan-ip>:8790`) on workstations."""
    explicit = str((conf or {}).get("lan_host_url") or "").strip()
    if explicit.startswith(("http://", "https://")):
        return explicit.rstrip("/")

    if last_host_cache_path and os.path.isfile(last_host_cache_path) and not os.path.islink(last_host_cache_path):
        try:
            with open(last_host_cache_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            url = str((data or {}).get("url") or "").strip()
            if url.startswith(("http://", "https://")):
                return url.rstrip("/")
        except Exception:
            pass

    if posture_state_path and os.path.isfile(posture_state_path) and not os.path.islink(posture_state_path):
        try:
            with open(posture_state_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            hip = str((data or {}).get("hive_host_ip") or "").strip()
            if hip:
                return f"http://{hip}:8790"
        except Exception:
            pass

    if allow_discovery and _is_workstation_lan_client(conf):
        try:
            from sentinel_modules.fritnet_transport import discover_hive_host
            found = discover_hive_host(port=8790, timeout=1.5)
            if isinstance(found, dict) and str(found.get("url") or "").startswith("http"):
                return str(found["url"]).rstrip("/")
        except Exception:
            pass
    return ""


def fetch_verified_lan_host_manifest(
    lan_host_url: str,
    *,
    host_pubkey_path: str = DEFAULT_HOST_PUBKEY_PATH,
    timeout: float = 5.0,
) -> tuple[bool, str, Optional[Dict[str, Any]]]:
    """
    Fetches `<lan_host_url>/workstation/version` and cryptographically verifies its
    Ed25519 signature against the workstation's pinned Host C2 public key.
    """
    base = str(lan_host_url or "").strip().rstrip("/")
    if not base.startswith(("http://", "https://")):
        return False, "no_lan_host_url", None
    try:
        with urllib.request.urlopen(f"{base}/workstation/version", timeout=timeout) as resp:
            raw = resp.read(65536)
        manifest = json.loads(raw.decode("utf-8"))
        if not isinstance(manifest, dict) or not manifest.get("ok"):
            return False, "invalid_lan_manifest", None
    except Exception as exc:
        return False, f"lan_host_unreachable:{type(exc).__name__}", None

    from sentinel_modules.c2_protocol import verify_lan_update_manifest

    ok_sig, reason = verify_lan_update_manifest(manifest, host_pubkey_path=host_pubkey_path)
    if not ok_sig:
        return False, reason, None
    return True, reason, manifest


def check_working_tree_clean_for_ff(repo_path: str, target_ref: str) -> tuple[bool, str]:
    """
    Checks whether `repo_path` can safely fast-forward to `target_ref`:
      1. Any modified/staged/deleted *tracked* file (`--untracked-files=no`) blocks auto-pull.
      2. Untracked files (`??`) are preserved untouched UNLESS an untracked path collides with
         a path added/modified in `HEAD..<target_ref>`.
    """
    tracked_res = _run_git(repo_path, ["status", "--porcelain", "--untracked-files=no"], timeout=10)
    if tracked_res.returncode != 0 or tracked_res.stdout.strip():
        return False, "tracked_changes_present"

    untracked_res = _run_git(repo_path, ["ls-files", "--others", "--exclude-standard"], timeout=10)
    if untracked_res.returncode != 0:
        return False, "git_ls_files_error"
    untracked_set = {ln.strip() for ln in (untracked_res.stdout or "").splitlines() if ln.strip()}
    if not untracked_set:
        return True, "clean"

    incoming_res = _run_git(repo_path, ["diff", "--name-only", f"HEAD..{target_ref}"], timeout=10)
    if incoming_res.returncode != 0:
        return False, "git_diff_error"
    incoming_set = {ln.strip() for ln in (incoming_res.stdout or "").splitlines() if ln.strip()}
    collisions = sorted(untracked_set & incoming_set)
    if collisions:
        return False, f"untracked_collision:{collisions[0]}"
    return True, "clean_with_preserved_untracked"


def update_single_repo(
    repo: Dict[str, Any],
    *,
    auto_update: bool = True,
    ledger: Optional[ForensicLedger] = None,
    reconciler: Optional[Callable[[Dict[str, Any]], None]] = None,
    service_restarter: Optional[Callable[[List[str]], None]] = None,
    require_verified: Optional[bool] = None,
    allowed_signers_path: str = DEFAULT_ALLOWED_SIGNERS_PATH,
    gpg_homedir: str = DEFAULT_GPG_HOMEDIR,
    approved_updates_path: str = DEFAULT_APPROVED_UPDATES_PATH,
    staged_updates_path: str = DEFAULT_STAGED_UPDATES_PATH,
    lan_host_manifest: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Fetches upstream commits for one repo, verifies clean working tree,
    runs `git pull --ff-only`, reconciles profiler/permissions/installers, and restarts mapped units.
    """
    name = str(repo.get("name") or os.path.basename(str(repo["local_path"])))
    path = str(repo["local_path"])
    remote = str(repo.get("remote_name") or "origin")
    branch = str(repo.get("branch") or "main")
    units = list(repo.get("service_units") or [])

    if not os.path.isdir(os.path.join(path, ".git")):
        return {"name": name, "path": path, "status": "missing_repo", "commit": None}

    head_res = _run_git(path, ["rev-parse", "--short", "HEAD"], timeout=10)
    old_sha = head_res.stdout.strip() if head_res.returncode == 0 else ""

    target_ref = f"{remote}/{branch}"
    used_lan_host_git = False
    lan_git_url = (
        str((lan_host_manifest or {}).get("git_repo_url") or "").strip()
        if (name == "sentinel-stack" and isinstance(lan_host_manifest, dict) and lan_host_manifest.get("git_mirror_available"))
        else ""
    )
    fetch_res: Optional[subprocess.CompletedProcess] = None
    if lan_git_url:
        try:
            lan_fetch = _run_git(
                path,
                ["fetch", "--quiet", lan_git_url, f"+refs/heads/{branch}:refs/remotes/lan-host/{branch}"],
                timeout=15,
            )
            if lan_fetch.returncode == 0:
                fetch_res = lan_fetch
                target_ref = f"lan-host/{branch}"
                used_lan_host_git = True
        except subprocess.TimeoutExpired:
            fetch_res = None

    if fetch_res is None:
        try:
            fetch_res = _run_git(path, ["fetch", "--quiet", remote, branch], timeout=GIT_FETCH_TIMEOUT_SEC)
        except subprocess.TimeoutExpired:
            _record_ledger_event(
                ledger,
                event_type="suite_auto_update_error",
                severity="medium",
                code="FETCH_TIMEOUT",
                description=f"Timed out fetching {name} ({remote}/{branch})",
                metadata={"repo": name, "commit": old_sha},
            )
            return {"name": name, "path": path, "status": "fetch_error", "commit": old_sha, "error": "fetch_timeout"}

    if fetch_res.returncode != 0:
        err_msg = (fetch_res.stderr or "").strip()[:200]
        _record_ledger_event(
            ledger,
            event_type="suite_auto_update_error",
            severity="medium",
            code="FETCH_ERROR",
            description=f"Failed fetching {name}: {err_msg}",
            metadata={"repo": name, "commit": old_sha, "error": err_msg},
        )
        return {
            "name": name,
            "path": path,
            "status": "fetch_error",
            "commit": old_sha,
            "error": err_msg,
        }

    cnt_res = _run_git(path, ["rev-list", "--count", f"HEAD..{target_ref}"], timeout=10)
    behind = 0
    if cnt_res.returncode == 0:
        try:
            behind = int(cnt_res.stdout.strip() or "0")
        except ValueError:
            behind = 0

    if behind <= 0:
        if (
            auto_update
            and name == "sentinel-stack"
            and os.geteuid() == 0
            and old_sha
            and os.path.isfile("/opt/sentinel-healer/VERSION")
        ):
            try:
                with open("/opt/sentinel-healer/VERSION", "r", encoding="utf-8") as vf:
                    installed_sha = vf.read().strip()
            except Exception:
                installed_sha = ""
            if installed_sha != old_sha:
                drift_changed: List[str] = []
                if installed_sha and installed_sha != "unknown":
                    diff_res = _run_git(path, ["diff", "--name-only", f"{installed_sha}..{old_sha}"], timeout=10)
                    if diff_res.returncode == 0:
                        drift_changed = [f.strip() for f in diff_res.stdout.splitlines() if f.strip()]
                reconcile_err = ""
                if reconciler is not None:
                    repo_ctx = dict(repo)
                    repo_ctx["_changed_files"] = drift_changed
                    repo_ctx["_allowed_signers_path"] = allowed_signers_path
                    repo_ctx["_gpg_homedir"] = gpg_homedir
                    repo_ctx["_approved_updates_path"] = approved_updates_path
                    repo_ctx["_staged_updates_path"] = staged_updates_path
                    repo_ctx["_lan_host_manifest"] = lan_host_manifest
                    try:
                        reconciler(repo_ctx)
                    except Exception as exc:
                        reconcile_err = str(exc)[:240]
                if reconcile_err:
                    _record_ledger_event(
                        ledger,
                        event_type="suite_auto_update_error",
                        severity="high",
                        code="RECONCILE_ERROR",
                        description=f"Reconciliation failed for {name} ({installed_sha} -> {old_sha}): {reconcile_err}",
                        metadata={"repo": name, "old_sha": installed_sha, "new_sha": old_sha, "error": reconcile_err},
                    )
                    return {
                        "name": name,
                        "path": path,
                        "status": "reconcile_error",
                        "old_commit": installed_sha,
                        "commit": old_sha,
                        "error": reconcile_err,
                        "behind": 0,
                    }
                if service_restarter is not None and units:
                    if service_restarter is _default_service_restarter:
                        _default_service_restarter(units, repo_path=path)
                    else:
                        service_restarter(units)
                return {
                    "name": name,
                    "path": path,
                    "status": "updated",
                    "old_commit": installed_sha,
                    "commit": old_sha,
                    "behind": 0,
                    "restart_self": _is_self_restart_needed(name, drift_changed),
                }
        if auto_update and repo.get("_force_reconcile_unity") and name in (UNITY_REPO_NAME, "sentinel-stack"):
            reconcile_err = ""
            if reconciler is not None:
                repo_ctx = dict(repo)
                repo_ctx["_changed_files"] = ["fritshield_unity/hud_server.py", "scripts/install-unity-hud.sh", "install.sh"]
                try:
                    reconciler(repo_ctx)
                except Exception as exc:
                    reconcile_err = str(exc)[:240]
            if reconcile_err:
                _record_ledger_event(
                    ledger,
                    event_type="suite_auto_update_error",
                    severity="high",
                    code="UNITY_RECONCILE_ERROR",
                    description=f"FritShield Unity co-install reconciliation failed: {reconcile_err}",
                    metadata={"repo": name, "commit": old_sha, "error": reconcile_err},
                )
                return {
                    "name": name,
                    "path": path,
                    "status": "reconcile_error",
                    "commit": old_sha,
                    "error": reconcile_err,
                    "behind": 0,
                }
            if service_restarter is not None and units:
                if service_restarter is _default_service_restarter:
                    _default_service_restarter(units, repo_path=path)
                else:
                    service_restarter(units)
            return {
                "name": name,
                "path": path,
                "status": "updated",
                "old_commit": "uninstalled",
                "commit": old_sha,
                "behind": 0,
                "changed_files": ["fritshield_unity/hud_server.py"],
                "restart_self": False,
            }
        return {"name": name, "path": path, "status": "up_to_date", "commit": old_sha, "behind": 0}

    if not auto_update:
        return {"name": name, "path": path, "status": "update_available", "commit": old_sha, "behind": behind}

    clean_for_ff, clean_reason = check_working_tree_clean_for_ff(path, target_ref)
    if not clean_for_ff:
        _record_ledger_event(
            ledger,
            event_type="suite_auto_update_skipped",
            severity="low",
            code="DIRTY_SKIPPED",
            description=f"Skipped auto-update for {name} ({behind} commit(s) behind): {clean_reason}",
            metadata={"repo": name, "commit": old_sha, "behind": behind, "reason": clean_reason},
        )
        return {"name": name, "path": path, "status": "dirty_skipped", "commit": old_sha, "behind": behind}

    env_req_ver = os.environ.get("FRITSHIELD_REQUIRE_VERIFIED_UPDATES", "").strip().lower() in ("1", "true", "yes")
    must_verify = (
        bool(require_verified)
        if require_verified is not None
        else ((os.geteuid() == 0 or env_req_ver) and reconciler is _default_reconciler)
    )
    verification_method = "not_required"
    if must_verify:
        cand_rev = _run_git(path, ["rev-parse", "--verify", f"{target_ref}^{{commit}}"], timeout=10)
        full_cand_sha = (cand_rev.stdout or "").strip().lower() if cand_rev.returncode == 0 else ""
        attested_sha = str((lan_host_manifest or {}).get("git_commit") or "").strip().lower()
        if (
            name == "sentinel-stack"
            and len(full_cand_sha) == 40
            and len(attested_sha) >= 7
            and full_cand_sha.startswith(attested_sha)
        ):
            ok_sig, verify_reason = True, f"host_lan_ed25519:{full_cand_sha[:12]}"
        else:
            ok_sig, verify_reason, full_cand_sha = verify_repo_commit_integrity(
                path,
                target_ref,
                repo_name=name,
                allowed_signers_path=allowed_signers_path,
                gpg_homedir=gpg_homedir,
                approved_updates_path=approved_updates_path,
            )
        if not ok_sig:
            cand_diff = _run_git(path, ["diff", "--name-only", f"HEAD..{target_ref}"], timeout=10)
            cand_files = [f.strip() for f in (cand_diff.stdout or "").splitlines() if f.strip()] if cand_diff.returncode == 0 else []
            record_staged_update(
                repo_name=name,
                repo_path=path,
                current_commit=old_sha,
                candidate_commit=full_cand_sha or target_ref,
                reason=verify_reason,
                changed_files=cand_files,
                staged_updates_path=staged_updates_path,
            )
            _record_ledger_event(
                ledger,
                event_type="suite_auto_update_staged",
                severity="medium",
                code="UPDATE_STAGED_UNVERIFIED",
                description=f"Staged unverified update for {name} ({old_sha} -> {(full_cand_sha or '?')[:12]}): {verify_reason}",
                metadata={
                    "repo": name,
                    "old_sha": old_sha,
                    "candidate_sha": full_cand_sha,
                    "behind": behind,
                    "reason": verify_reason,
                },
            )
            return {
                "name": name,
                "path": path,
                "status": "staged_approval_required",
                "commit": old_sha,
                "candidate_commit": full_cand_sha,
                "behind": behind,
                "reason": verify_reason,
            }
        verification_method = verify_reason

    if used_lan_host_git:
        pull_res = _run_git(path, ["merge", "--ff-only", target_ref], timeout=GIT_FETCH_TIMEOUT_SEC)
    else:
        pull_res = _run_git(path, ["pull", "--ff-only", remote, branch], timeout=GIT_FETCH_TIMEOUT_SEC)
    if pull_res.returncode != 0:
        err_msg = (pull_res.stderr or "").strip()[:200]
        _record_ledger_event(
            ledger,
            event_type="suite_auto_update_error",
            severity="medium",
            code="PULL_ERROR",
            description=f"Fast-forward pull failed for {name}: {err_msg}",
            metadata={"repo": name, "commit": old_sha, "error": err_msg},
        )
        return {
            "name": name,
            "path": path,
            "status": "fetch_error",
            "commit": old_sha,
            "error": err_msg,
        }

    new_res = _run_git(path, ["rev-parse", "--short", "HEAD"], timeout=10)
    new_sha = new_res.stdout.strip() if new_res.returncode == 0 else old_sha
    diff_res = _run_git(path, ["diff", "--name-only", f"{old_sha}..{new_sha}"], timeout=10)
    changed_files = [f.strip() for f in diff_res.stdout.splitlines() if f.strip()] if diff_res.returncode == 0 else []

    _record_ledger_event(
        ledger,
        event_type="suite_auto_update",
        severity="info",
        code="REPO_UPDATED",
        description=f"Updated {name} ({old_sha} -> {new_sha}, {len(changed_files)} file(s))",
        metadata={"repo": name, "old_sha": old_sha, "new_sha": new_sha, "changed_files": changed_files[:50]},
    )

    reconcile_err = ""
    if reconciler is not None:
        repo_ctx = dict(repo)
        repo_ctx["_changed_files"] = changed_files
        repo_ctx["_verified_by"] = verification_method
        repo_ctx["_allowed_signers_path"] = allowed_signers_path
        repo_ctx["_gpg_homedir"] = gpg_homedir
        repo_ctx["_approved_updates_path"] = approved_updates_path
        repo_ctx["_staged_updates_path"] = staged_updates_path
        repo_ctx["_lan_host_manifest"] = lan_host_manifest
        try:
            reconciler(repo_ctx)
        except Exception as exc:
            reconcile_err = str(exc)[:240]

    if reconcile_err:
        _record_ledger_event(
            ledger,
            event_type="suite_auto_update_error",
            severity="high",
            code="RECONCILE_ERROR",
            description=f"Reconciliation failed for {name} ({old_sha} -> {new_sha}): {reconcile_err}",
            metadata={"repo": name, "old_sha": old_sha, "new_sha": new_sha, "error": reconcile_err},
        )
        return {
            "name": name,
            "path": path,
            "status": "reconcile_error",
            "old_commit": old_sha,
            "commit": new_sha,
            "changed_files": changed_files[:50],
            "error": reconcile_err,
        }

    if service_restarter is not None and units:
        if service_restarter is _default_service_restarter:
            _default_service_restarter(units, repo_path=path)
        else:
            service_restarter(units)

    return {
        "name": name,
        "path": path,
        "status": "updated",
        "source": "lan_host" if used_lan_host_git else remote,
        "verified_by": verification_method,
        "old_commit": old_sha,
        "commit": new_sha,
        "changed_files": changed_files[:50],
        "restart_self": _is_self_restart_needed(name, changed_files),
    }


def _repo_owner_name(repo_path: str) -> Optional[str]:
    if not repo_path or not os.path.exists(repo_path):
        return None
    try:
        import pwd
        uid = os.stat(repo_path).st_uid
        return pwd.getpwuid(uid).pw_name
    except Exception:
        return None


def _stage_copy_tree(src_dir: str, dst_dir: str) -> None:
    """Stages a copy of `src_dir` before swapping into `dst_dir` while preserving execute bits."""
    import shutil

    stage_dir = f"{dst_dir}.new.{os.getpid()}"
    backup_dir = f"{dst_dir}.old.{os.getpid()}"
    shutil.rmtree(stage_dir, ignore_errors=True)
    shutil.rmtree(backup_dir, ignore_errors=True)
    shutil.copytree(src_dir, stage_dir)
    os.chmod(stage_dir, 0o755)
    for walk_root, dir_names, file_names in os.walk(stage_dir):
        for dname in dir_names:
            dp = os.path.join(walk_root, dname)
            if not os.path.islink(dp):
                os.chmod(dp, 0o755)
        for fname in file_names:
            fp = os.path.join(walk_root, fname)
            if os.path.isfile(fp) and not os.path.islink(fp):
                mode = os.stat(fp).st_mode
                os.chmod(fp, 0o755 if (mode & 0o111) else 0o644)
    if os.path.exists(dst_dir):
        os.rename(dst_dir, backup_dir)
    try:
        os.rename(stage_dir, dst_dir)
    except Exception:
        if os.path.exists(backup_dir) and not os.path.exists(dst_dir):
            os.rename(backup_dir, dst_dir)
        raise
    finally:
        shutil.rmtree(backup_dir, ignore_errors=True)


def _run_as_repo_owner(repo_path: str, cmd: List[str], *, cwd: Optional[str] = None, timeout: int = 120) -> subprocess.CompletedProcess:
    owner = _repo_owner_name(repo_path)
    if not owner or owner == "root":
        return subprocess.run(cmd, cwd=cwd or repo_path, capture_output=True, text=True, timeout=timeout)
    import pwd
    pw = pwd.getpwnam(owner)
    env = {
        "HOME": pw.pw_dir,
        "USER": owner,
        "LOGNAME": owner,
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "XDG_RUNTIME_DIR": f"/run/user/{pw.pw_uid}",
        "DBUS_SESSION_BUS_ADDRESS": f"unix:path=/run/user/{pw.pw_uid}/bus",
    }
    return subprocess.run(
        cmd,
        cwd=cwd or repo_path,
        env=env,
        user=pw.pw_uid,
        group=pw.pw_gid,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _default_reconciler(repo: Dict[str, Any]) -> None:
    if os.geteuid() != 0:
        return
    import shutil

    repo_name = str(repo.get("name") or "")
    repo_path = str(repo.get("local_path") or "")
    changed_files = [str(f) for f in (repo.get("_changed_files") or [])]

    if os.path.isdir(os.path.join(repo_path, ".git")):
        head_rev = _run_git(repo_path, ["rev-parse", "--verify", "HEAD^{commit}"], timeout=10)
        head_full = (head_rev.stdout or "").strip().lower() if head_rev.returncode == 0 else ""
        lan_man = repo.get("_lan_host_manifest") if isinstance(repo.get("_lan_host_manifest"), dict) else None
        attested_sha = str((lan_man or {}).get("git_commit") or "").strip().lower()
        if (
            repo_name == "sentinel-stack"
            and len(head_full) == 40
            and len(attested_sha) >= 7
            and head_full.startswith(attested_sha)
        ):
            ok_sig, sig_reason = True, f"host_lan_ed25519:{head_full[:12]}"
        else:
            ok_sig, sig_reason, head_full = verify_repo_commit_integrity(
                repo_path,
                "HEAD",
                repo_name=repo_name or os.path.basename(repo_path),
                allowed_signers_path=str(repo.get("_allowed_signers_path") or DEFAULT_ALLOWED_SIGNERS_PATH),
                gpg_homedir=str(repo.get("_gpg_homedir") or DEFAULT_GPG_HOMEDIR),
                approved_updates_path=str(repo.get("_approved_updates_path") or DEFAULT_APPROVED_UPDATES_PATH),
            )
        if not ok_sig:
            record_staged_update(
                repo_name=repo_name or os.path.basename(repo_path),
                repo_path=repo_path,
                current_commit="installed",
                candidate_commit=head_full or "HEAD",
                reason=sig_reason,
                changed_files=changed_files,
                staged_updates_path=str(repo.get("_staged_updates_path") or DEFAULT_STAGED_UPDATES_PATH),
            )
            raise RuntimeError(
                f"Refusing unverified root update/installer execution for {repo_name} ({sig_reason}); "
                f"staged for operator approval in {repo.get('_staged_updates_path') or DEFAULT_STAGED_UPDATES_PATH}"
            )

    if repo_name == "sentinel-stack" and os.path.isdir(repo_path):
        is_host = os.path.exists("/usr/local/bin/sentinel-healer")
        is_workstation = os.path.isfile("/etc/fritnet/client_tier.json") and not is_host

        installer_triggers = ("install-client.sh", "install.sh", "systemd/", "requirements.txt")
        needs_installer = any(
            cf == t or cf.startswith(t) for cf in changed_files for t in installer_triggers
        )

        unity_opted_out, _ = is_unity_opted_out(
            optout_flag_path=DEFAULT_UNITY_OPTOUT_FLAG,
            conf_path=DEFAULT_UPDATER_CONF,
        )

        # Stage-copy core Python packages + Modelfiles (+ integrated Unity HUD unless opted out)
        hive_src = os.path.join(repo_path, "fritnet_hive.py")
        if os.path.isfile(hive_src):
            shutil.copy2(hive_src, "/opt/sentinel-healer/fritnet_hive.py")
            os.chmod("/opt/sentinel-healer/fritnet_hive.py", 0o755)
        sub_pkgs: List[str] = ["sentinel_modules", "client", "updater", "knowledgebank", "ollama"]
        if not unity_opted_out:
            sub_pkgs.append("fritshield_unity")
        for sub_pkg in sub_pkgs:
            src_dir = os.path.join(repo_path, sub_pkg)
            dst_dir = os.path.join("/opt/sentinel-healer", sub_pkg)
            if os.path.isdir(src_dir):
                _stage_copy_tree(src_dir, dst_dir)

        if os.path.isdir("/opt/sentinel-healer/scripts"):
            for helper_script in ("install-unity-hud.sh", "uninstall-unity-hud.sh"):
                s_src = os.path.join(repo_path, "scripts", helper_script)
                if os.path.isfile(s_src):
                    s_dst = os.path.join("/opt/sentinel-healer/scripts", helper_script)
                    shutil.copy2(s_src, s_dst)
                    os.chmod(s_dst, 0o755)

        unity_monorepo_inst = os.path.join(repo_path, "scripts", "install-unity-hud.sh")
        if not unity_opted_out and os.path.isfile(unity_monorepo_inst):
            owner = _repo_owner_name(repo_path)
            owner_home = ""
            if owner:
                try:
                    import pwd
                    owner_home = pwd.getpwnam(owner).pw_dir
                except Exception:
                    owner_home = ""
            unity_changed = any(
                cf == "scripts/install-unity-hud.sh" or cf.startswith("fritshield_unity/")
                for cf in changed_files
            )
            if unity_changed or repo.get("_force_reconcile_unity") or (owner_home and not _is_unity_hud_installed(owner_home)):
                role = detect_unity_role()
                res = _run_as_repo_owner(repo_path, ["bash", unity_monorepo_inst, "--role", role], cwd=repo_path, timeout=120)
                if res.returncode != 0:
                    raise RuntimeError(f"scripts/install-unity-hud.sh failed (rc={res.returncode}): {(res.stderr or res.stdout).strip()[:200]}")

        if is_host and not needs_installer:
            # Sync Host CLI binaries & scripts cleanly so normal code pulls update live Host daemons
            healer_src = os.path.join(repo_path, "self_healer.py")
            if os.path.isfile(healer_src):
                was_active = subprocess.run(
                    ["systemctl", "is-active", "--quiet", "sentinel-healer.service"],
                    capture_output=True,
                ).returncode == 0
                if was_active:
                    subprocess.run(["systemctl", "stop", "sentinel-healer.service"], capture_output=True, timeout=30)
                try:
                    with open(healer_src, "r", encoding="utf-8") as hf:
                        body = hf.read()
                    if os.path.isfile("/opt/sentinel-healer/venv/bin/python3"):
                        lines = body.splitlines(True)
                        if lines and lines[0].startswith("#!"):
                            lines[0] = "#!/opt/sentinel-healer/venv/bin/python3\n"
                        else:
                            lines.insert(0, "#!/opt/sentinel-healer/venv/bin/python3\n")
                        body = "".join(lines)
                    tmp_bin = f"/usr/local/bin/sentinel-healer.tmp.{os.getpid()}"
                    with open(tmp_bin, "w", encoding="utf-8") as tf:
                        tf.write(body)
                    os.chmod(tmp_bin, 0o755)
                    os.replace(tmp_bin, "/usr/local/bin/sentinel-healer")
                finally:
                    subprocess.run(
                        ["/usr/local/bin/sentinel-healer", "--config", "/etc/sentinel-healer/sentinel_config.json", "--init-baseline"],
                        capture_output=True,
                        timeout=60,
                    )
                    if was_active:
                        subprocess.run(["systemctl", "start", "sentinel-healer.service"], capture_output=True, timeout=30)
            hands_src = os.path.join(repo_path, "agent_hands.py")
            if os.path.isfile(hands_src):
                shutil.copy2(hands_src, "/opt/sentinel-healer/agent_hands.py")
                os.chmod("/opt/sentinel-healer/agent_hands.py", 0o755)

        if is_workstation and not needs_installer:
            os.makedirs("/usr/local/libexec", mode=0o755, exist_ok=True)
            for helper_name in ("fritshield-nft-lockdown", "fritshield-key-promote"):
                hsrc = os.path.join(repo_path, "scripts", helper_name)
                if os.path.isfile(hsrc):
                    hdst = os.path.join("/usr/local/libexec", helper_name)
                    shutil.copy2(hsrc, hdst)
                    os.chmod(hdst, 0o755)
            sud_src = os.path.join(repo_path, "config", "sudoers.d", "fritshield-c2")
            if os.path.isfile(sud_src):
                visudo_bin = shutil.which("visudo")
                sud_tmp = f"/etc/sudoers.d/.fritshield-c2.tmp.{os.getpid()}"
                shutil.copy2(sud_src, sud_tmp)
                os.chmod(sud_tmp, 0o440)
                ok_sud = True
                if visudo_bin:
                    ok_sud = subprocess.run([visudo_bin, "-cf", sud_tmp], capture_output=True).returncode == 0
                if ok_sud:
                    os.replace(sud_tmp, "/etc/sudoers.d/fritshield-c2")
                else:
                    os.unlink(sud_tmp)
                    raise RuntimeError("Invalid sudoers syntax in config/sudoers.d/fritshield-c2")
            # Self-heal /var/lib/fritshield ownership if a prior root CLI command created state files
            try:
                from fritnet_hive import ensure_fritshield_state_ownership
                ensure_fritshield_state_ownership(
                    token_path="/var/lib/fritshield/node.token",
                    pubkey_path="/etc/fritshield/host_pubkey.ed25519",
                )
            except Exception:
                pass

        ver_res = _run_git(repo_path, ["rev-parse", "--short", "HEAD"], timeout=5)
        if ver_res.returncode == 0 and ver_res.stdout.strip():
            with open("/opt/sentinel-healer/VERSION", "w", encoding="utf-8") as vf:
                vf.write(ver_res.stdout.strip() + "\n")
            os.chmod("/opt/sentinel-healer/VERSION", 0o644)

        if needs_installer:
            inst_env = dict(os.environ)
            inst_env["FRITSHIELD_UPDATER_NO_SELF_RESTART"] = "1"
            owner = _repo_owner_name(repo_path)
            if owner and owner != "root":
                inst_env["SUDO_USER"] = owner
            if is_workstation:
                client_inst = os.path.join(repo_path, "install-client.sh")
                if os.path.isfile(client_inst):
                    res = subprocess.run(["bash", client_inst], cwd=repo_path, env=inst_env, capture_output=True, text=True, timeout=600)
                    if res.returncode != 0:
                        raise RuntimeError(f"install-client.sh failed (rc={res.returncode}): {(res.stderr or res.stdout).strip()[:200]}")
            elif is_host:
                host_inst = os.path.join(repo_path, "install.sh")
                if os.path.isfile(host_inst):
                    res = subprocess.run(["bash", host_inst], cwd=repo_path, env=inst_env, capture_output=True, text=True, timeout=600)
                    if res.returncode != 0:
                        raise RuntimeError(f"install.sh failed (rc={res.returncode}): {(res.stderr or res.stdout).strip()[:200]}")

    elif repo_name == "sentinel-console" and os.path.isdir(repo_path):
        owner = _repo_owner_name(repo_path)
        owner_home = ""
        if owner:
            try:
                import pwd
                owner_home = pwd.getpwnam(owner).pw_dir
            except Exception:
                owner_home = ""
        has_user_install = bool(
            owner_home
            and (
                os.path.isfile(os.path.join(owner_home, ".config", "systemd", "user", "sentinel-console.service"))
                or os.path.exists(os.path.join(owner_home, ".local", "bin", "sentinel-console"))
            )
        )
        console_inst = os.path.join(repo_path, "install.sh")
        if has_user_install and os.path.isfile(console_inst):
            res = _run_as_repo_owner(repo_path, ["bash", console_inst], cwd=repo_path, timeout=120)
            if res.returncode != 0:
                raise RuntimeError(f"sentinel-console/install.sh failed (rc={res.returncode}): {(res.stderr or res.stdout).strip()[:200]}")
        bridge_changed = any(
            cf == "install-bridge.sh" or cf.startswith("bridge/") or cf.startswith("systemd/sentinel-console-bridge")
            for cf in changed_files
        )
        bridge_inst = os.path.join(repo_path, "install-bridge.sh")
        if bridge_changed and os.path.isfile("/etc/systemd/system/sentinel-console-bridge.timer") and os.path.isfile(bridge_inst):
            res = subprocess.run(["bash", bridge_inst], cwd=repo_path, capture_output=True, text=True, timeout=120)
            if res.returncode != 0:
                raise RuntimeError(f"sentinel-console/install-bridge.sh failed (rc={res.returncode}): {(res.stderr or res.stdout).strip()[:200]}")

    elif repo_name == "fritshield-net" and os.path.isdir(repo_path):
        owner = _repo_owner_name(repo_path)
        owner_home = ""
        if owner:
            try:
                import pwd
                owner_home = pwd.getpwnam(owner).pw_dir
            except Exception:
                owner_home = ""
        has_net_install = bool(
            owner_home
            and (
                os.path.isdir(os.path.join(owner_home, ".config", "fritshield-net"))
                or os.path.exists(os.path.join(owner_home, ".local", "bin", "fritshield-tunnel"))
            )
        )
        net_inst = os.path.join(repo_path, "install.sh")
        if has_net_install and os.path.isfile(net_inst):
            res = _run_as_repo_owner(repo_path, ["bash", net_inst], cwd=repo_path, timeout=120)
            if res.returncode != 0:
                raise RuntimeError(f"fritshield-net/install.sh failed (rc={res.returncode}): {(res.stderr or res.stdout).strip()[:200]}")

    elif repo_name == UNITY_REPO_NAME and os.path.isdir(repo_path):
        unity_opted_out, _ = is_unity_opted_out(
            optout_flag_path=DEFAULT_UNITY_OPTOUT_FLAG,
            conf_path=DEFAULT_UPDATER_CONF,
        )
        if not unity_opted_out:
            unity_inst = os.path.join(repo_path, "install.sh")
            if os.path.isfile(unity_inst):
                role = detect_unity_role()
                res = _run_as_repo_owner(repo_path, ["bash", unity_inst, "--role", role], cwd=repo_path, timeout=120)
                if res.returncode != 0:
                    raise RuntimeError(f"fritshield-unity/install.sh failed (rc={res.returncode}): {(res.stderr or res.stdout).strip()[:200]}")

    profiler = "/opt/sentinel-healer/client/hardware_profiler.py"
    if os.path.isfile(profiler) and os.path.isfile("/etc/fritnet/client_tier.json"):
        prof_res = subprocess.run(["python3", profiler, "--write-config", "--apply-systemd"], capture_output=True, text=True, timeout=15)
        if prof_res.returncode != 0:
            raise RuntimeError(f"hardware_profiler failed (rc={prof_res.returncode}): {(prof_res.stderr or prof_res.stdout).strip()[:200]}")
        reload_systemd_daemon()
        if os.path.isfile("/etc/fritnet/client_tier.json"):
            try:
                os.chmod("/etc/fritnet/client_tier.json", 0o644)
            except Exception:
                pass
    _reconcile_and_verify_ollama()
    tok_dir = "/etc/sentinel-healer/hive_tokens"
    if os.path.isdir(tok_dir):
        for fn in os.listdir(tok_dir):
            fp = os.path.join(tok_dir, fn)
            if os.path.isfile(fp) and not os.path.islink(fp):
                os.chmod(fp, 0o600)


def _reconcile_and_verify_ollama(ledger: Optional[ForensicLedger] = None) -> Dict[str, Any]:
    """
    Ensures `systemctl daemon-reload` and `systemctl enable --now ollama.service`
    run whenever Ollama is installed on the Host or Node, then verifies
    `systemctl is-active --quiet ollama.service` and `http://127.0.0.1:11434/api/tags`.
    """
    tier_expects_ollama = False
    if os.path.isfile("/etc/fritnet/client_tier.json") and not os.path.islink("/etc/fritnet/client_tier.json"):
        try:
            with open("/etc/fritnet/client_tier.json", "r", encoding="utf-8") as tf:
                tier_cfg = json.load(tf)
            if isinstance(tier_cfg, dict) and tier_cfg.get("ai_mode") == "ollama":
                tier_expects_ollama = True
        except Exception:
            pass

    installed = is_ollama_service_installed()
    if not installed and not tier_expects_ollama:
        return {"ok": True, "installed": False, "skipped": "ollama_not_installed", "issues": []}

    if installed:
        health = ensure_ollama_service_active()
    else:
        health = check_ollama_health(retries=1)
        health["issues"] = ["ollama binary or ollama.service missing while ai_mode=ollama", *list(health.get("issues") or [])]
        health["ok"] = False

    if health.get("ok"):
        if health.get("remediated"):
            msg = f"Reloaded systemd, enabled/started ollama.service, and verified {health.get('tags_url')}"
            print(f"[fritshield-updater] {msg}", flush=True)
            _record_ledger_event(
                ledger,
                event_type="suite_auto_update",
                severity="info",
                code="OLLAMA_SERVICE_RECOVERED",
                description=msg,
                metadata=health,
            )
    else:
        issues_txt = "; ".join(str(x) for x in (health.get("issues") or [])) or "unknown ollama failure"
        print(f"[fritshield-updater] WARNING: Ollama post-deploy health check failed: {issues_txt}", file=sys.stderr, flush=True)
        _record_ledger_event(
            ledger,
            event_type="suite_auto_update_error",
            severity="medium",
            code="OLLAMA_HEALTH_FAILED",
            description=f"Ollama health check failed: {issues_txt}",
            metadata=health,
        )
    return health


def _restart_user_unit(owner: str, unit: str) -> None:
    try:
        import pwd
        pw = pwd.getpwnam(owner)
    except Exception:
        return
    bus_sock = f"/run/user/{pw.pw_uid}/bus"
    if not os.path.exists(bus_sock):
        return
    env = {
        "HOME": pw.pw_dir,
        "USER": owner,
        "LOGNAME": owner,
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "XDG_RUNTIME_DIR": f"/run/user/{pw.pw_uid}",
        "DBUS_SESSION_BUS_ADDRESS": f"unix:path={bus_sock}",
    }
    try:
        subprocess.run(
            ["systemctl", "--user", "try-restart", unit],
            env=env,
            user=pw.pw_uid,
            group=pw.pw_gid,
            capture_output=True,
            timeout=15,
        )
    except Exception:
        pass


def detect_unity_role() -> str:
    """Detect whether this machine should co-install FritShield Unity Host or Node Edition."""
    if os.path.exists("/usr/local/bin/sentinel-healer") or os.path.isfile("/etc/systemd/system/sentinel-healer.service"):
        return "host"
    if os.path.isfile("/etc/fritnet/client_tier.json") or os.path.isfile("/etc/systemd/system/fritnet-client-ai.service"):
        return "node"
    return "host"


def _is_unity_hud_installed(owner_home: str) -> bool:
    if not owner_home:
        return False
    return (
        os.path.isfile(os.path.join(owner_home, ".local", "bin", "fritshield-unity-hud"))
        and os.path.isfile(os.path.join(owner_home, ".config", "systemd", "user", UNITY_USER_UNIT))
    )


def _resolve_target_home_and_owner(repos: List[Dict[str, Any]], home_dir: Optional[str] = None) -> tuple[str, Optional[str]]:
    if home_dir:
        return str(home_dir), _repo_owner_name(str(home_dir))
    for r in repos:
        lp = str(r.get("local_path") or "")
        if lp and os.path.isdir(lp):
            owner = _repo_owner_name(lp)
            if owner and owner != "root":
                try:
                    import pwd
                    return pwd.getpwnam(owner).pw_dir, owner
                except Exception:
                    pass
            return os.path.dirname(os.path.abspath(lp)), owner
    return str(Path.home()), None


def _clone_unity_repo(target_path: str, *, owner: Optional[str], remote_urls: tuple[str, ...] = UNITY_REMOTE_URLS) -> tuple[bool, str]:
    """Pull-only clone of fritshield-unity as the target desktop user (never creates root-owned files in $HOME)."""
    run_kwargs: Dict[str, Any] = {"capture_output": True, "text": True, "timeout": 90}
    if os.geteuid() == 0 and owner and owner != "root":
        try:
            import pwd
            pw = pwd.getpwnam(owner)
            if pw.pw_uid != os.getuid():
                run_kwargs["user"] = owner
                run_kwargs["group"] = pw.pw_gid
                env = dict(os.environ)
                env["HOME"] = pw.pw_dir
                env["USER"] = owner
                env["LOGNAME"] = owner
                run_kwargs["env"] = env
        except Exception:
            pass

    last_err = "no remote URLs configured"
    for url in remote_urls:
        try:
            res = subprocess.run(
                ["git", "clone", "--branch", "main", "--single-branch", url, target_path],
                **run_kwargs,
            )
            if res.returncode == 0 and os.path.isdir(os.path.join(target_path, ".git")):
                return True, url
            last_err = (res.stderr or res.stdout or f"rc={res.returncode}").strip()[:200]
        except Exception as exc:
            last_err = str(exc)[:200]
    return False, last_err


def ensure_unity_coinstall_upgrade(
    repos: List[Dict[str, Any]],
    *,
    manifest_path: str = DEFAULT_REPOS_MANIFEST,
    ledger: Optional[ForensicLedger] = None,
    home_dir: Optional[str] = None,
    unity_remote_urls: tuple[str, ...] = UNITY_REMOTE_URLS,
    optout_flag_path: Optional[str] = None,
    conf: Optional[Dict[str, Any]] = None,
) -> tuple[List[Dict[str, Any]], Optional[Dict[str, Any]]]:
    """
    Ensures every Host and Node automatically pulls and co-installs FritShield Unity HUD
    on the next updater run (unless Unity has been explicitly opted out / uninstalled)
    without disrupting existing sentinel-stack / sentinel-console daemons.
    Returns `(updated_repos_list, optional_error_result)`.
    """
    eff_flag = optout_flag_path if optout_flag_path is not None else (DEFAULT_UNITY_OPTOUT_FLAG if home_dir is None else "")
    opted_out, _reason = is_unity_opted_out(conf, optout_flag_path=eff_flag)
    if opted_out:
        return _strip_unity_from_repos(repos), None

    out_repos = [dict(r) for r in repos]
    target_home, owner = _resolve_target_home_and_owner(out_repos, home_dir=home_dir)

    # Monorepo-first path: if sentinel-stack already contains fritshield_unity/, reconcile directly from sentinel-stack!
    stack_entry = next((r for r in out_repos if r.get("name") == "sentinel-stack"), None)
    if stack_entry and os.path.isfile(os.path.join(str(stack_entry.get("local_path") or ""), "fritshield_unity", "hud_server.py")):
        units = list(stack_entry.get("service_units") or [])
        if UNITY_USER_UNIT not in units:
            units.append(UNITY_USER_UNIT)
            stack_entry["service_units"] = units
        if not _is_unity_hud_installed(target_home):
            stack_entry["_force_reconcile_unity"] = True
        return out_repos, None

    unity_entry = next((r for r in out_repos if r.get("name") == UNITY_REPO_NAME), None)
    unity_path = str(unity_entry["local_path"]) if unity_entry and unity_entry.get("local_path") else os.path.join(target_home, UNITY_REPO_NAME)
    bootstrapped = False

    if not os.path.isdir(os.path.join(unity_path, ".git")):
        ok, info = _clone_unity_repo(unity_path, owner=owner, remote_urls=unity_remote_urls)
        if not ok:
            _record_ledger_event(
                ledger,
                event_type="suite_auto_update_error",
                severity="medium",
                code="UNITY_UPGRADE_CLONE_ERROR",
                description=f"FritShield Unity auto-upgrade clone failed (existing daemons untouched): {info}",
                metadata={"repo": UNITY_REPO_NAME, "path": unity_path, "error": info},
            )
            return out_repos, {
                "name": UNITY_REPO_NAME,
                "path": unity_path,
                "status": "fetch_error",
                "error": f"unity_bootstrap_clone_failed: {info}",
            }
        bootstrapped = True
        _record_ledger_event(
            ledger,
            event_type="suite_auto_update",
            severity="info",
            code="UNITY_UPGRADE_BOOTSTRAPPED",
            description=f"Bootstrapped {UNITY_REPO_NAME} from {info} into {unity_path} for safe co-install.",
            metadata={"repo": UNITY_REPO_NAME, "path": unity_path, "remote_url": info},
        )

    if unity_entry is None:
        unity_entry = {
            "name": UNITY_REPO_NAME,
            "local_path": unity_path,
            "remote_name": "origin",
            "branch": "main",
            "service_units": [UNITY_USER_UNIT],
        }
        out_repos.append(unity_entry)
        # Persist into existing manifest so future cycles track fritshield-unity natively
        if manifest_path and os.path.isfile(manifest_path) and not os.path.islink(manifest_path):
            try:
                clean_manifest = [
                    {k: v for k, v in r.items() if not str(k).startswith("_")}
                    for r in out_repos
                ]
                atomic_write_json(manifest_path, clean_manifest, mode=0o644)
            except OSError:
                pass

    if bootstrapped or not _is_unity_hud_installed(target_home):
        unity_entry["_force_reconcile_unity"] = True

    return out_repos, None


def check_and_upgrade_lan_host_deb(
    lan_host_manifest: Dict[str, Any],
    *,
    auto_update: bool = True,
    ledger: Optional[ForensicLedger] = None,
) -> Optional[Dict[str, Any]]:
    """
    Host-first LAN `.deb` auto-updater for workstations where `fritshield-unity-node`
    is installed. Uses the Ed25519-verified Host `/workstation/version` manifest,
    compares Debian versions via `dpkg --compare-versions`, verifies exact SHA-256
    and byte size of the downloaded `.deb`, and installs cleanly without external internet.
    """
    if os.geteuid() != 0 or os.path.isfile("/run/sentinel-healer/hive_snapshot.json"):
        return None
    if not isinstance(lan_host_manifest, dict) or not lan_host_manifest.get("node_deb_available"):
        return None

    pkg = "fritshield-unity-node"
    try:
        q = subprocess.run(
            ["dpkg-query", "-W", "-f=${db:Status-Abbrev}|${Version}", pkg],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if q.returncode != 0 or "|" not in q.stdout:
            return None
        st, installed_ver = q.stdout.strip().split("|", 1)
        if not st.strip().startswith("ii") or not installed_ver.strip():
            return None
        installed_ver = installed_ver.strip()
    except Exception:
        return None

    remote_ver = str(lan_host_manifest.get("version") or "").strip()
    deb_url = str(lan_host_manifest.get("deb_url") or "").strip()
    expected_sha = str(lan_host_manifest.get("sha256") or "").strip().lower()
    expected_size = int(lan_host_manifest.get("size_bytes") or 0)
    if not remote_ver or not deb_url or len(expected_sha) != 64 or expected_size <= 0:
        return None

    cmp_res = subprocess.run(
        ["dpkg", "--compare-versions", remote_ver, "gt", installed_ver],
        capture_output=True,
        timeout=5,
    )
    if cmp_res.returncode != 0:
        return {"status": "up_to_date", "source": "lan_host", "installed": {pkg: installed_ver}, "host_version": remote_ver}

    if not auto_update:
        return {
            "status": "update_available",
            "source": "lan_host",
            "installed": {pkg: installed_ver},
            "available": {pkg: remote_ver},
        }

    fd, tmp_deb = tempfile.mkstemp(prefix="fritshield-lan-node-", suffix=".deb")
    try:
        os.fchmod(fd, 0o600)
        with urllib.request.urlopen(deb_url, timeout=30) as resp:
            payload = resp.read(max(expected_size + 1024, 32 * 1024 * 1024))
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
            fh.flush()

        actual_sha = hashlib.sha256(payload).hexdigest().lower()
        if len(payload) != expected_size or actual_sha != expected_sha:
            _record_ledger_event(
                ledger,
                event_type="suite_auto_update_error",
                severity="critical",
                code="LAN_DEB_HASH_MISMATCH",
                description=f"Refused LAN Host .deb for {pkg}: size/SHA-256 mismatch (expected {expected_sha[:12]}, got {actual_sha[:12]})",
                metadata={"deb_url": deb_url, "expected_sha256": expected_sha, "actual_sha256": actual_sha},
            )
            return {"status": "integrity_mismatch", "source": "lan_host", "error": "sha256_or_size_mismatch"}

        env = dict(os.environ)
        env["DEBIAN_FRONTEND"] = "noninteractive"
        inst = subprocess.run(["dpkg", "-i", tmp_deb], env=env, capture_output=True, text=True, timeout=180)
        if inst.returncode != 0:
            subprocess.run(["apt-get", "install", "-f", "-y", "-qq"], env=env, capture_output=True, text=True, timeout=180)
            q2 = subprocess.run(["dpkg-query", "-W", "-f=${Version}", pkg], capture_output=True, text=True, timeout=5)
            if q2.returncode != 0 or q2.stdout.strip() != remote_ver:
                err = (inst.stderr or inst.stdout or "").strip()[:200]
                return {"status": "lan_deb_install_error", "source": "lan_host", "error": err}

        _record_ledger_event(
            ledger,
            event_type="suite_auto_update",
            severity="info",
            code="LAN_HOST_DEB_UPDATED",
            description=f"Upgraded {pkg} ({installed_ver} -> {remote_ver}) directly from Ed25519-verified LAN Host",
            metadata={"package": pkg, "old_version": installed_ver, "new_version": remote_ver, "sha256": actual_sha, "deb_url": deb_url},
        )
        return {
            "status": "updated",
            "source": "lan_host",
            "installed": {pkg: remote_ver},
            "upgraded": {pkg: {"old_version": installed_ver, "new_version": remote_ver}},
        }
    except Exception as exc:
        return {"status": "lan_deb_error", "source": "lan_host", "error": str(exc)[:200]}
    finally:
        try:
            if os.path.exists(tmp_deb):
                os.unlink(tmp_deb)
        except OSError:
            pass


def check_and_upgrade_apt_packages(
    *,
    auto_update: bool = True,
    unity_opted_out: bool = False,
    apt_source_list: str = DEFAULT_APT_SOURCE_LIST,
    ledger: Optional[ForensicLedger] = None,
) -> Optional[Dict[str, Any]]:
    """
    Pull-only APT package auto-updater for `.deb`-deployed workstations/hosts
    (zero git repository in `$HOME` required). Checks installed `fritshield-unity-*`
    packages against `/etc/apt/sources.list.d/fritshield.list` and upgrades cleanly.
    """
    if os.geteuid() != 0 or not apt_source_list or not os.path.isfile(apt_source_list) or os.path.islink(apt_source_list):
        return None

    try:
        src_txt = Path(apt_source_list).read_text(encoding="utf-8")
    except OSError:
        return None
    if "trusted=yes" in src_txt or "signed-by=" not in src_txt:
        _record_ledger_event(
            ledger,
            event_type="suite_auto_update_error",
            severity="high",
            code="APT_UNSIGNED_SOURCE_REJECTED",
            description=f"Refused APT auto-upgrade: {apt_source_list} must use signed-by= keyring without trusted=yes",
            metadata={"apt_source_list": apt_source_list},
        )
        return {
            "status": "apt_unsigned_source_rejected",
            "error": f"{apt_source_list} must specify signed-by=/etc/apt/keyrings/fritshield-archive-keyring.gpg (trusted=yes forbidden)",
        }

    tracked_pkgs = ["fritshield-unity-node", "fritshield-unity-host"]
    if not unity_opted_out:
        tracked_pkgs.append("fritshield-unity")

    installed_versions: Dict[str, str] = {}
    for pkg in tracked_pkgs:
        try:
            q = subprocess.run(
                ["dpkg-query", "-W", "-f=${db:Status-Abbrev}|${Version}", pkg],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if q.returncode == 0 and "|" in q.stdout:
                st, ver = q.stdout.strip().split("|", 1)
                if st.strip().startswith("ii") and ver.strip():
                    installed_versions[pkg] = ver.strip()
        except Exception:
            continue

    if not installed_versions:
        return None

    if not auto_update:
        return {"status": "checked_only", "installed": installed_versions}

    try:
        upd = subprocess.run(
            [
                "apt-get",
                "update",
                "-qq",
                f"-o=Dir::Etc::sourcelist={apt_source_list}",
                "-o=Dir::Etc::sourceparts=-",
                "-o=APT::Get::List-Cleanup=0",
            ],
            capture_output=True,
            text=True,
            timeout=45,
        )
        if upd.returncode != 0:
            err = (upd.stderr or upd.stdout or "").strip()[:200]
            return {"status": "apt_update_error", "installed": installed_versions, "error": err}

        env = dict(os.environ)
        env["DEBIAN_FRONTEND"] = "noninteractive"
        upg = subprocess.run(
            ["apt-get", "install", "--only-upgrade", "-y", "-qq", *sorted(installed_versions.keys())],
            env=env,
            capture_output=True,
            text=True,
            timeout=180,
        )
        if upg.returncode != 0:
            err = (upg.stderr or upg.stdout or "").strip()[:200]
            return {"status": "apt_upgrade_error", "installed": installed_versions, "error": err}

        after_versions: Dict[str, str] = {}
        upgraded: Dict[str, Dict[str, str]] = {}
        for pkg, old_ver in installed_versions.items():
            q2 = subprocess.run(
                ["dpkg-query", "-W", "-f=${Version}", pkg],
                capture_output=True,
                text=True,
                timeout=5,
            )
            new_ver = q2.stdout.strip() if q2.returncode == 0 and q2.stdout.strip() else old_ver
            after_versions[pkg] = new_ver
            if new_ver != old_ver:
                upgraded[pkg] = {"old_version": old_ver, "new_version": new_ver}

        if upgraded:
            _record_ledger_event(
                ledger,
                event_type="suite_auto_update",
                severity="info",
                code="APT_PACKAGE_UPDATED",
                description=f"Upgraded FritShield APT package(s): {upgraded}",
                metadata={"upgraded": upgraded},
            )
            return {"status": "updated", "installed": after_versions, "upgraded": upgraded}
        return {"status": "up_to_date", "installed": after_versions}
    except Exception as exc:
        return {"status": "apt_error", "installed": installed_versions, "error": str(exc)[:200]}


def _default_service_restarter(units: List[str], repo_path: str = "") -> None:
    if os.geteuid() != 0:
        return
    unity_opted_out, _ = is_unity_opted_out(
        optout_flag_path=DEFAULT_UNITY_OPTOUT_FLAG,
        conf_path=DEFAULT_UPDATER_CONF,
    )
    owner = _repo_owner_name(repo_path)
    for unit in units:
        if unit == UNITY_USER_UNIT and unity_opted_out:
            continue
        if unit in ("sentinel-console.service", UNITY_USER_UNIT) and owner:
            _restart_user_unit(owner, unit)
            continue
        # Only try-restart system units that actually exist on this host
        if not (
            os.path.exists(f"/etc/systemd/system/{unit}")
            or os.path.exists(f"/usr/lib/systemd/system/{unit}")
            or os.path.exists(f"/lib/systemd/system/{unit}")
        ):
            if owner:
                _restart_user_unit(owner, unit)
            continue
        # Revive masked or enabled units stuck in `failed` state (e.g. after StartLimitBurst or package deconfigure)
        # while leaving intentionally stopped/paused units untouched via `try-restart`.
        en_proc = subprocess.run(["systemctl", "is-enabled", unit], capture_output=True, text=True, timeout=10)
        en_state = ((en_proc.stdout or en_proc.stderr or "").strip().splitlines() or [""])[0].lower()
        was_masked = "masked" in en_state or (
            os.path.islink(f"/etc/systemd/system/{unit}")
            and os.readlink(f"/etc/systemd/system/{unit}") == "/dev/null"
        )
        if was_masked and unit in (
            "sentinel-healer.service",
            "fritnet-host-hive.service",
            "fritnet-client-ai.service",
            "fritshield-updater.service",
        ):
            if os.path.islink(f"/etc/systemd/system/{unit}") and os.readlink(f"/etc/systemd/system/{unit}") == "/dev/null":
                try:
                    os.unlink(f"/etc/systemd/system/{unit}")
                except OSError:
                    pass
            subprocess.run(["systemctl", "unmask", unit], capture_output=True, timeout=15)
            subprocess.run(["systemctl", "daemon-reload"], capture_output=True, timeout=15)
            subprocess.run(["systemctl", "reset-failed", unit], capture_output=True, timeout=15)
            res = subprocess.run(["systemctl", "enable", "--now", unit], capture_output=True, timeout=15)
        else:
            is_failed = subprocess.run(["systemctl", "is-failed", "--quiet", unit], capture_output=True, timeout=10).returncode == 0
            is_enabled = en_proc.returncode == 0
            if is_failed and is_enabled:
                subprocess.run(["systemctl", "reset-failed", unit], capture_output=True, timeout=15)
                res = subprocess.run(["systemctl", "restart", unit], capture_output=True, timeout=15)
            else:
                res = subprocess.run(["systemctl", "try-restart", unit], capture_output=True, timeout=15)
        if res.returncode != 0 and owner:
            _restart_user_unit(owner, unit)


def run_update_cycle(
    *,
    manifest_path: str = DEFAULT_REPOS_MANIFEST,
    conf_path: str = DEFAULT_UPDATER_CONF,
    status_path: str = DEFAULT_UPDATER_STATUS_PATH,
    ledger: Optional[ForensicLedger] = None,
    reconciler: Optional[Callable[[Dict[str, Any]], None]] = _default_reconciler,
    service_restarter: Optional[Callable[[List[str]], None]] = _default_service_restarter,
    notifier: Optional[Callable[..., int]] = None,
    ensure_unity_upgrade: Optional[bool] = None,
    unity_home_dir: Optional[str] = None,
    unity_remote_urls: tuple[str, ...] = UNITY_REMOTE_URLS,
    unity_optout_path: Optional[str] = None,
    ollama_health_checker: Optional[Callable[[], Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Runs one update check cycle across all configured repos, writes status JSON, and notifies active desktops."""
    cfg = load_updater_config(conf_path)
    repos = load_repos_manifest(manifest_path)
    pre_results: List[Dict[str, Any]] = []
    eff_optout_path = (
        unity_optout_path
        if unity_optout_path is not None
        else (DEFAULT_UNITY_OPTOUT_FLAG if conf_path == DEFAULT_UPDATER_CONF else "")
    )
    unity_opted_out, unity_optout_reason = is_unity_opted_out(cfg, optout_flag_path=eff_optout_path)
    if unity_opted_out:
        repos = _strip_unity_from_repos(repos)
        should_upgrade_unity = False
    else:
        should_upgrade_unity = (
            bool(ensure_unity_upgrade)
            if ensure_unity_upgrade is not None
            else (bool(cfg.get("unity_auto_upgrade", True)) and manifest_path == DEFAULT_REPOS_MANIFEST)
        )
    if cfg["auto_update"] and should_upgrade_unity:
        repos, unity_err = ensure_unity_coinstall_upgrade(
            repos,
            manifest_path=manifest_path,
            ledger=ledger,
            home_dir=unity_home_dir,
            unity_remote_urls=unity_remote_urls,
            optout_flag_path=eff_optout_path,
            conf=cfg,
        )
        if unity_err is not None:
            pre_results.append(unity_err)
    lan_host_url = ""
    verified_lan_manifest: Optional[Dict[str, Any]] = None
    lan_verify_status = ""
    is_workstation_host = _is_workstation_lan_client(cfg)
    if is_workstation_host and (manifest_path == DEFAULT_REPOS_MANIFEST or bool(cfg.get("lan_host_url"))):
        lan_host_url = resolve_lan_hive_host_url(
            cfg,
            allow_discovery=(manifest_path == DEFAULT_REPOS_MANIFEST),
        )
        if lan_host_url:
            ok_lan, lan_verify_status, verified_lan_manifest = fetch_verified_lan_host_manifest(
                lan_host_url,
                host_pubkey_path=str(cfg.get("host_pubkey_path") or DEFAULT_HOST_PUBKEY_PATH),
            )
            if not ok_lan:
                verified_lan_manifest = None

    results = pre_results + [
        update_single_repo(
            r,
            auto_update=cfg["auto_update"],
            ledger=ledger,
            reconciler=reconciler,
            service_restarter=service_restarter,
            require_verified=cfg.get("require_verified_updates"),
            allowed_signers_path=str(cfg.get("allowed_signers_path") or DEFAULT_ALLOWED_SIGNERS_PATH),
            gpg_homedir=str(cfg.get("gpg_homedir") or DEFAULT_GPG_HOMEDIR),
            approved_updates_path=str(cfg.get("approved_updates_path") or DEFAULT_APPROVED_UPDATES_PATH),
            staged_updates_path=str(cfg.get("staged_updates_path") or DEFAULT_STAGED_UPDATES_PATH),
            lan_host_manifest=verified_lan_manifest,
        )
        for r in repos
    ]
    restart_self_required = any(bool(r.get("restart_self")) for r in results)
    ollama_health: Optional[Dict[str, Any]] = None
    if ollama_health_checker is not None:
        ollama_health = ollama_health_checker()
    elif os.geteuid() == 0 and reconciler is _default_reconciler and manifest_path == DEFAULT_REPOS_MANIFEST:
        ollama_health = _reconcile_and_verify_ollama(ledger=ledger)

    apt_status: Optional[Dict[str, Any]] = None
    if os.geteuid() == 0 and reconciler is _default_reconciler and manifest_path == DEFAULT_REPOS_MANIFEST:
        if verified_lan_manifest is not None:
            apt_status = check_and_upgrade_lan_host_deb(
                verified_lan_manifest,
                auto_update=cfg["auto_update"],
                ledger=ledger,
            )
        if apt_status is None:
            apt_status = check_and_upgrade_apt_packages(
                auto_update=cfg["auto_update"],
                unity_opted_out=unity_opted_out,
                ledger=ledger,
            )

    summary_payload: Dict[str, Any] = {
        "last_check_epoch": round(time.time(), 3),
        "last_check_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "auto_update": cfg["auto_update"],
        "poll_interval_sec": cfg["poll_interval_sec"],
        "unity_opted_out": unity_opted_out,
        "unity_optout_reason": unity_optout_reason,
        "restart_self_required": restart_self_required,
        "repos": results,
    }
    if apt_status is not None:
        summary_payload["apt_packages"] = apt_status
    if lan_host_url:
        summary_payload["lan_host"] = {
            "url": lan_host_url,
            "verified": verified_lan_manifest is not None,
            "status": lan_verify_status,
            "host_version": (verified_lan_manifest or {}).get("version"),
            "host_git_commit": (verified_lan_manifest or {}).get("git_short_commit"),
        }
    if ollama_health is not None:
        summary_payload["ollama_health"] = ollama_health
    summary = redact_secrets_in_obj(summary_payload)
    try:
        parent = os.path.dirname(os.path.abspath(status_path))
        if parent:
            os.makedirs(parent, mode=0o755, exist_ok=True)
        atomic_write_json(status_path, summary, mode=0o644)
    except OSError:
        pass

    eff_notifier = notifier if notifier is not None else (notify_desktop_sessions if os.geteuid() == 0 else None)
    if eff_notifier is not None:
        updated = [r for r in results if r.get("status") == "updated"]
        if updated:
            parts = [f"{r['name']} ({r.get('old_commit') or '?'} -> {r.get('commit') or '?'})" for r in updated]
            try:
                eff_notifier(
                    "FritShield Auto-Update Installed",
                    "Updated: " + ", ".join(parts),
                    urgency="normal",
                )
            except Exception:
                pass
        for r in results:
            st = r.get("status")
            if st in ("dirty_skipped", "fetch_error", "reconcile_error", "staged_approval_required"):
                detail = r.get("error") or r.get("reason") or (
                    f"{r.get('behind', 0)} commit(s) behind with uncommitted local changes"
                    if st == "dirty_skipped"
                    else st
                )
                try:
                    eff_notifier(
                        f"FritShield Updater Attention ({r['name']})",
                        f"{st}: {detail}",
                        urgency="critical" if st == "reconcile_error" else "normal",
                        cooldown_key=f"{r['name']}:{st}",
                    )
                except Exception:
                    pass
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="FritShield Suite Auto-Update Daemon")
    parser.add_argument("--check-now", action="store_true", help="Run one update check cycle and exit")
    parser.add_argument("--daemon", action="store_true", help="Run continuously on poll_interval_sec")
    parser.add_argument("--list-staged", action="store_true", help="List unverified updates staged for operator approval")
    parser.add_argument("--approve-staged", metavar="REPO_OR_ALL", help="Approve a staged repo commit ('sentinel-stack' or 'all') as root")
    parser.add_argument("--sha", default="", help="Explicit commit SHA to approve with --approve-staged")
    parser.add_argument("--manifest", default=DEFAULT_REPOS_MANIFEST)
    parser.add_argument("--conf", default=DEFAULT_UPDATER_CONF)
    parser.add_argument("--status-path", default=DEFAULT_UPDATER_STATUS_PATH)
    parser.add_argument("--ledger-path", default="/var/lib/sentinel-healer/forensic_ledger.jsonl")
    args = parser.parse_args()

    cfg = load_updater_config(args.conf)
    if args.list_staged:
        sp = str(cfg.get("staged_updates_path") or DEFAULT_STAGED_UPDATES_PATH)
        data = {}
        if os.path.isfile(sp) and not os.path.islink(sp):
            try:
                with open(sp, "r", encoding="utf-8") as fh:
                    data = json.load(fh)
            except Exception:
                data = {}
        print(json.dumps(data or {"staged": {}}, indent=2, sort_keys=True))
        return 0

    if args.approve_staged:
        if os.geteuid() != 0:
            print("Error: --approve-staged requires root privileges (use pkexec).", file=sys.stderr)
            return 1
        out = approve_staged_update(
            args.approve_staged.strip(),
            sha=args.sha.strip() or None,
            approved_updates_path=str(cfg.get("approved_updates_path") or DEFAULT_APPROVED_UPDATES_PATH),
            staged_updates_path=str(cfg.get("staged_updates_path") or DEFAULT_STAGED_UPDATES_PATH),
        )
        print(json.dumps(out, indent=2, sort_keys=True))
        return 0

    ledger = ForensicLedger(args.ledger_path) if os.access(os.path.dirname(args.ledger_path) or "/", os.W_OK) else None

    if args.check_now or not args.daemon:
        res = run_update_cycle(
            manifest_path=args.manifest,
            conf_path=args.conf,
            status_path=args.status_path,
            ledger=ledger,
        )
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    stop = False

    def _sig(*_a):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGINT, _sig)
    signal.signal(signal.SIGTERM, _sig)

    while not stop:
        res = run_update_cycle(
            manifest_path=args.manifest,
            conf_path=args.conf,
            status_path=args.status_path,
            ledger=ledger,
        )
        print(f"[fritshield-updater] checked {len(res.get('repos', []))} repo(s)", flush=True)
        if res.get("restart_self_required"):
            print("[fritshield-updater] Updater code/unit updated; exiting cleanly so systemd restarts daemon.", flush=True)
            return 0
        interval = int(res.get("poll_interval_sec", DEFAULT_POLL_INTERVAL_SEC))
        slept = 0
        while not stop and slept < interval:
            time.sleep(1)
            slept += 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
