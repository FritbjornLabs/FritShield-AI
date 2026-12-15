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
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if "/opt/sentinel-healer" not in sys.path and os.path.isdir("/opt/sentinel-healer"):
    sys.path.append("/opt/sentinel-healer")

from sentinel_modules.ledger import ForensicLedger
from sentinel_modules.security_utils import atomic_write_json, redact_secrets_in_obj

DEFAULT_REPOS_MANIFEST = "/etc/fritnet/update_repos.json"
DEFAULT_UPDATER_CONF = "/etc/fritnet/updater.conf"
DEFAULT_UPDATER_STATUS_PATH = "/run/sentinel-healer/updater_status.json"
DEFAULT_POLL_INTERVAL_SEC = 900
GIT_FETCH_TIMEOUT_SEC = 30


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
        ]
        for c in candidates:
            if c["local_path"] not in seen_paths and os.path.isdir(os.path.join(c["local_path"], ".git")):
                seen_paths.add(c["local_path"])
                found.append(c)
    return found


def load_updater_config(conf_path: str = DEFAULT_UPDATER_CONF) -> Dict[str, Any]:
    """Loads `/etc/fritnet/updater.conf` with safe defaults."""
    cfg: Dict[str, Any] = {"auto_update": True, "poll_interval_sec": DEFAULT_POLL_INTERVAL_SEC}
    if os.path.isfile(conf_path) and not os.path.islink(conf_path):
        try:
            with open(conf_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                if "auto_update" in data:
                    cfg["auto_update"] = bool(data["auto_update"])
                if "poll_interval_sec" in data:
                    cfg["poll_interval_sec"] = max(60, int(data["poll_interval_sec"]))
        except Exception:
            pass
    return cfg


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


def update_single_repo(
    repo: Dict[str, Any],
    *,
    auto_update: bool = True,
    ledger: Optional[ForensicLedger] = None,
    reconciler: Optional[Callable[[Dict[str, Any]], None]] = None,
    service_restarter: Optional[Callable[[List[str]], None]] = None,
) -> Dict[str, Any]:
    """
    Fetches upstream commits for one repo, verifies clean working tree,
    runs `git pull --ff-only`, reconciles profiler/permissions, and restarts mapped units.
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

    try:
        fetch_res = _run_git(path, ["fetch", "--quiet", remote, branch], timeout=GIT_FETCH_TIMEOUT_SEC)
    except subprocess.TimeoutExpired:
        return {"name": name, "path": path, "status": "fetch_error", "commit": old_sha, "error": "fetch_timeout"}

    if fetch_res.returncode != 0:
        return {
            "name": name,
            "path": path,
            "status": "fetch_error",
            "commit": old_sha,
            "error": (fetch_res.stderr or "").strip()[:200],
        }

    cnt_res = _run_git(path, ["rev-list", "--count", f"HEAD..{remote}/{branch}"], timeout=10)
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
                if reconciler is not None:
                    repo_ctx = dict(repo)
                    repo_ctx["_changed_files"] = drift_changed
                    reconciler(repo_ctx)
                if service_restarter is not None and units:
                    if service_restarter is _default_service_restarter:
                        _default_service_restarter(units, repo_path=path)
                    else:
                        service_restarter(units)
                return {"name": name, "path": path, "status": "updated", "old_commit": installed_sha, "commit": old_sha, "behind": 0}
        return {"name": name, "path": path, "status": "up_to_date", "commit": old_sha, "behind": 0}

    if not auto_update:
        return {"name": name, "path": path, "status": "update_available", "commit": old_sha, "behind": behind}

    dirty_res = _run_git(path, ["status", "--porcelain"], timeout=10)
    if dirty_res.returncode != 0 or dirty_res.stdout.strip():
        return {"name": name, "path": path, "status": "dirty_skipped", "commit": old_sha, "behind": behind}

    pull_res = _run_git(path, ["pull", "--ff-only", remote, branch], timeout=GIT_FETCH_TIMEOUT_SEC)
    if pull_res.returncode != 0:
        return {
            "name": name,
            "path": path,
            "status": "fetch_error",
            "commit": old_sha,
            "error": (pull_res.stderr or "").strip()[:200],
        }

    new_res = _run_git(path, ["rev-parse", "--short", "HEAD"], timeout=10)
    new_sha = new_res.stdout.strip() if new_res.returncode == 0 else old_sha
    diff_res = _run_git(path, ["diff", "--name-only", f"{old_sha}..{new_sha}"], timeout=10)
    changed_files = [f.strip() for f in diff_res.stdout.splitlines() if f.strip()] if diff_res.returncode == 0 else []

    if ledger is not None:
        ledger.append(
            event_type="suite_auto_update",
            severity="info",
            component="fritshield-updater",
            code="REPO_UPDATED",
            description=f"Updated {name} ({old_sha} -> {new_sha}, {len(changed_files)} file(s))",
            metadata={"repo": name, "old_sha": old_sha, "new_sha": new_sha, "changed_files": changed_files[:50]},
        )

    if reconciler is not None:
        repo_ctx = dict(repo)
        repo_ctx["_changed_files"] = changed_files
        reconciler(repo_ctx)
    if service_restarter is not None and units:
        if service_restarter is _default_service_restarter:
            _default_service_restarter(units, repo_path=path)
        else:
            service_restarter(units)

    return {
        "name": name,
        "path": path,
        "status": "updated",
        "old_commit": old_sha,
        "commit": new_sha,
        "changed_files": changed_files[:50],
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


def _default_reconciler(repo: Dict[str, Any]) -> None:
    if os.geteuid() != 0:
        return
    repo_path = str(repo.get("local_path") or "")
    changed_files = [str(f) for f in (repo.get("_changed_files") or [])]
    if repo.get("name") == "sentinel-stack" and os.path.isdir(repo_path):
        import shutil
        hive_src = os.path.join(repo_path, "fritnet_hive.py")
        if os.path.isfile(hive_src):
            shutil.copy2(hive_src, "/opt/sentinel-healer/fritnet_hive.py")
            os.chmod("/opt/sentinel-healer/fritnet_hive.py", 0o755)
        ver_res = _run_git(repo_path, ["rev-parse", "--short", "HEAD"], timeout=5)
        if ver_res.returncode == 0 and ver_res.stdout.strip():
            with open("/opt/sentinel-healer/VERSION", "w", encoding="utf-8") as vf:
                vf.write(ver_res.stdout.strip() + "\n")
            os.chmod("/opt/sentinel-healer/VERSION", 0o644)
        for sub_pkg in ("sentinel_modules", "client", "updater", "knowledgebank"):
            src_dir = os.path.join(repo_path, sub_pkg)
            dst_dir = os.path.join("/opt/sentinel-healer", sub_pkg)
            if os.path.isdir(src_dir):
                shutil.rmtree(dst_dir, ignore_errors=True)
                shutil.copytree(src_dir, dst_dir)
                os.chmod(dst_dir, 0o755)
                for walk_root, dir_names, file_names in os.walk(dst_dir):
                    for dname in dir_names:
                        dp = os.path.join(walk_root, dname)
                        if not os.path.islink(dp):
                            os.chmod(dp, 0o755)
                    for fname in file_names:
                        fp = os.path.join(walk_root, fname)
                        if os.path.isfile(fp) and not os.path.islink(fp):
                            os.chmod(fp, 0o644)

        installer_triggers = ("install-client.sh", "install.sh", "systemd/", "requirements.txt")
        needs_installer = any(
            cf == t or cf.startswith(t) for cf in changed_files for t in installer_triggers
        )
        if needs_installer:
            inst_env = dict(os.environ)
            owner = _repo_owner_name(repo_path)
            if owner and owner != "root":
                inst_env["SUDO_USER"] = owner
            if os.path.isfile("/etc/fritnet/client_tier.json") and not os.path.exists("/usr/local/bin/sentinel-healer"):
                client_inst = os.path.join(repo_path, "install-client.sh")
                if os.path.isfile(client_inst):
                    subprocess.run(["bash", client_inst], cwd=repo_path, env=inst_env, capture_output=True, timeout=180)
            elif os.path.exists("/usr/local/bin/sentinel-healer"):
                host_inst = os.path.join(repo_path, "install.sh")
                if os.path.isfile(host_inst):
                    subprocess.run(["bash", host_inst], cwd=repo_path, env=inst_env, capture_output=True, timeout=180)

    profiler = "/opt/sentinel-healer/client/hardware_profiler.py"
    if os.path.isfile(profiler) and os.path.isfile("/etc/fritnet/client_tier.json"):
        subprocess.run(["python3", profiler, "--write-config", "--apply-systemd"], capture_output=True, timeout=15)
        if os.path.isfile("/etc/fritnet/client_tier.json"):
            try:
                os.chmod("/etc/fritnet/client_tier.json", 0o644)
            except Exception:
                pass
    tok_dir = "/etc/sentinel-healer/hive_tokens"
    if os.path.isdir(tok_dir):
        for fn in os.listdir(tok_dir):
            fp = os.path.join(tok_dir, fn)
            if os.path.isfile(fp) and not os.path.islink(fp):
                os.chmod(fp, 0o600)


def _default_service_restarter(units: List[str], repo_path: str = "") -> None:
    if os.geteuid() != 0:
        return
    owner = _repo_owner_name(repo_path)
    for unit in units:
        if unit == "sentinel-console.service" and owner:
            subprocess.run(
                ["systemctl", "--machine", f"{owner}@.host", "--user", "try-restart", unit],
                capture_output=True,
                timeout=15,
            )
            continue
        res = subprocess.run(["systemctl", "try-restart", unit], capture_output=True, timeout=15)
        if res.returncode != 0 and owner:
            subprocess.run(
                ["systemctl", "--machine", f"{owner}@.host", "--user", "try-restart", unit],
                capture_output=True,
                timeout=15,
            )


def run_update_cycle(
    *,
    manifest_path: str = DEFAULT_REPOS_MANIFEST,
    conf_path: str = DEFAULT_UPDATER_CONF,
    status_path: str = DEFAULT_UPDATER_STATUS_PATH,
    ledger: Optional[ForensicLedger] = None,
    reconciler: Optional[Callable[[Dict[str, Any]], None]] = _default_reconciler,
    service_restarter: Optional[Callable[[List[str]], None]] = _default_service_restarter,
) -> Dict[str, Any]:
    """Runs one update check cycle across all configured repos and writes status JSON."""
    cfg = load_updater_config(conf_path)
    repos = load_repos_manifest(manifest_path)
    results = [
        update_single_repo(
            r,
            auto_update=cfg["auto_update"],
            ledger=ledger,
            reconciler=reconciler,
            service_restarter=service_restarter,
        )
        for r in repos
    ]
    summary = redact_secrets_in_obj({
        "last_check_epoch": round(time.time(), 3),
        "last_check_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "auto_update": cfg["auto_update"],
        "poll_interval_sec": cfg["poll_interval_sec"],
        "repos": results,
    })
    try:
        atomic_write_json(status_path, summary, mode=0o644)
    except OSError:
        pass
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="FritShield Suite Auto-Update Daemon")
    parser.add_argument("--check-now", action="store_true", help="Run one update check cycle and exit")
    parser.add_argument("--daemon", action="store_true", help="Run continuously on poll_interval_sec")
    parser.add_argument("--manifest", default=DEFAULT_REPOS_MANIFEST)
    parser.add_argument("--conf", default=DEFAULT_UPDATER_CONF)
    parser.add_argument("--status-path", default=DEFAULT_UPDATER_STATUS_PATH)
    parser.add_argument("--ledger-path", default="/var/lib/sentinel-healer/forensic_ledger.jsonl")
    args = parser.parse_args()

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
        interval = int(res.get("poll_interval_sec", DEFAULT_POLL_INTERVAL_SEC))
        slept = 0
        while not stop and slept < interval:
            time.sleep(1)
            slept += 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
