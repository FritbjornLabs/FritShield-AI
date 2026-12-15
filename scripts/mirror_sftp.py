#!/usr/bin/env python3
"""
mirror_sftp.py - Idempotent, resumable SFTP bare-repo mirror publisher for Sentinel Stack.

Builds a clean bare mirror of the local git repository in a temporary directory
(with `git repack -a -d` and `git update-server-info` for dumb-HTTP compatibility),
uploads git objects BEFORE refs/info so partial network failures never corrupt the
remote mirror, and verifies the published commit over public HTTPS.

Credentials are loaded from website-sentinel-agent/.env (or environment variables)
and are never printed. SSH host keys are verified against ~/.ssh/known_hosts.
"""

from __future__ import annotations

import argparse
import os
import posixpath
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

import paramiko

REPO_DIR = Path(__file__).resolve().parent.parent
if str(REPO_DIR) not in sys.path:
    sys.path.insert(0, str(REPO_DIR))

try:
    from sentinel_modules.security_utils import redact_secrets
except Exception:
    def redact_secrets(text: str, extra_secrets=None) -> str:  # type: ignore[misc]
        return "" if text is None else str(text)

DEFAULT_ENV_FILE = REPO_DIR / "website-sentinel-agent" / ".env"
DEFAULT_REMOTE_HTTPS_URL = "https://fritbjornlabs.com/repos/sentinel-stack.git"
DEFAULT_KNOWN_HOSTS = Path.home() / ".ssh" / "known_hosts"
DEFAULT_GIT_TIMEOUT = 120
DEFAULT_SSH_TIMEOUT = 20


def load_env(env_path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if env_path.is_symlink():
        raise RuntimeError(f"Refusing to read symlinked env file: {env_path}")
    if env_path.is_file():
        for raw_line in env_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            values[key.strip()] = val.strip().strip("\"'")
    for key in (
        "HOST_ADDR",
        "HOST_USER",
        "HOST_PASSWORD",
        "SSH_PORT",
        "SSH_KEY_PATH",
        "SSH_KNOWN_HOSTS",
        "SSH_TIMEOUT",
        "REMOTE_GIT_REPO_PATH",
        "REMOTE_GIT_HTTPS_URL",
    ):
        if os.environ.get(key):
            values[key] = os.environ[key]
    return values


def _parse_ssh_port(raw_port: str) -> int:
    try:
        port = int(str(raw_port or "22").strip())
    except ValueError as exc:
        raise RuntimeError(f"Invalid SSH_PORT value: {raw_port!r}") from exc
    if not (1 <= port <= 65535):
        raise RuntimeError(f"SSH_PORT out of range (1..65535): {port}")
    return port


def _parse_ssh_timeout(raw_timeout: str) -> int:
    try:
        timeout = int(str(raw_timeout or DEFAULT_SSH_TIMEOUT).strip())
    except ValueError:
        timeout = DEFAULT_SSH_TIMEOUT
    return max(5, min(120, timeout))


def run_git(
    args: list[str],
    cwd: Path | None = None,
    capture: bool = True,
    timeout: int = DEFAULT_GIT_TIMEOUT,
) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd) if cwd else None,
        text=True,
        capture_output=capture,
        timeout=timeout,
        check=True,
    )
    return proc.stdout.strip() if capture else ""


def ensure_remote_dir(sftp: paramiko.SFTPClient, remote_dir: str, created_cache: set[str]) -> None:
    if remote_dir in created_cache or remote_dir in ("", "."):
        return
    parts = remote_dir.split("/")
    current = ""
    for part in parts:
        if not part:
            continue
        current = f"{current}/{part}" if current else part
        if current in created_cache:
            continue
        try:
            sftp.stat(current)
        except FileNotFoundError:
            sftp.mkdir(current)
        created_cache.add(current)


def remote_file_size(sftp: paramiko.SFTPClient, remote_path: str) -> int | None:
    try:
        st = sftp.stat(remote_path)
        if stat.S_ISREG(st.st_mode):
            return st.st_size
    except FileNotFoundError:
        return None
    return None


def upload_file_atomic(
    sftp: paramiko.SFTPClient,
    local_path: Path,
    remote_path: str,
    created_cache: set[str],
    skip_if_same_size: bool = False,
    dry_run: bool = False,
) -> bool:
    local_size = local_path.stat().st_size
    if skip_if_same_size:
        rsize = remote_file_size(sftp, remote_path)
        if rsize == local_size:
            return False

    if dry_run:
        print(f"  [dry-run] upload {local_path.name} -> {remote_path} ({local_size} bytes)")
        return True

    remote_dir = posixpath.dirname(remote_path)
    ensure_remote_dir(sftp, remote_dir, created_cache)

    tmp_path = f"{remote_path}.tmp.{os.getpid()}"
    try:
        sftp.put(str(local_path), tmp_path)
        try:
            sftp.posix_rename(tmp_path, remote_path)
        except Exception:
            # Fallback if server lacks posix-rename extension
            try:
                sftp.remove(remote_path)
            except FileNotFoundError:
                pass
            sftp.rename(tmp_path, remote_path)
    except Exception:
        try:
            sftp.remove(tmp_path)
        except Exception:
            pass
        raise
    return True


def verify_https_mirror(remote_https_url: str, branch: str, expected_head: str) -> bool:
    if not remote_https_url.startswith("https://"):
        print("[FAIL] Refusing non-HTTPS remote mirror verification URL.")
        return False
    out = run_git(["ls-remote", remote_https_url, f"refs/heads/{branch}"], timeout=60)
    if not out:
        print(f"[FAIL] HTTPS mirror returned empty ref for refs/heads/{branch}")
        return False
    remote_head = out.split()[0]
    if remote_head == expected_head:
        print(f"[OK] Verified public HTTPS mirror: refs/heads/{branch} == {remote_head[:12]}")
        return True
    print(f"[FAIL] HTTPS mirror mismatch: remote={remote_head[:12]} expected={expected_head[:12]}")
    return False


def _open_tcp_socket_prefer_ipv4(host: str, port: int, timeout: int) -> socket.socket:
    """Connects via TCP preferring IPv4 so broken/blackholed IPv6 routes don't stall SFTP."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        return socket.create_connection((host, port), timeout=timeout)
    ordered = sorted(infos, key=lambda item: 0 if item[0] == socket.AF_INET else 1)
    seen_addrs: list[str] = []
    for _family, _socktype, _proto, _canon, sockaddr in ordered:
        addr = sockaddr[0]
        if addr not in seen_addrs:
            seen_addrs.append(addr)
    if not seen_addrs:
        return socket.create_connection((host, port), timeout=timeout)
    last_err: Exception | None = None
    per_try_timeout = max(3, min(timeout, 10)) if len(seen_addrs) > 1 else timeout
    for addr in seen_addrs:
        try:
            sock = socket.create_connection((addr, port), timeout=per_try_timeout)
            sock.settimeout(timeout)
            return sock
        except Exception as exc:
            last_err = exc
    raise last_err if last_err is not None else OSError(f"Unable to resolve {host}:{port}")


def connect_sftp(env: dict[str, str]) -> tuple[paramiko.SSHClient, paramiko.SFTPClient]:
    host = (env.get("HOST_ADDR", "") or "").strip()
    user = (env.get("HOST_USER", "") or "").strip()
    password = env.get("HOST_PASSWORD", "")
    port = _parse_ssh_port(env.get("SSH_PORT", "22"))
    timeout = _parse_ssh_timeout(env.get("SSH_TIMEOUT", str(DEFAULT_SSH_TIMEOUT)))
    key_path = os.path.expanduser(env.get("SSH_KEY_PATH", "")) if env.get("SSH_KEY_PATH") else ""
    known_hosts = Path(os.path.expanduser(env.get("SSH_KNOWN_HOSTS", str(DEFAULT_KNOWN_HOSTS))))

    if not host or not user:
        raise RuntimeError(f"Missing HOST_ADDR or HOST_USER in {DEFAULT_ENV_FILE}")

    client = paramiko.SSHClient()
    if not known_hosts.is_file():
        raise RuntimeError(f"SSH known_hosts file not found: {known_hosts}")
    client.load_system_host_keys(str(known_hosts))
    client.set_missing_host_key_policy(paramiko.RejectPolicy())

    connect_kwargs: dict[str, object] = {
        "hostname": host,
        "port": port,
        "username": user,
        "timeout": timeout,
        "banner_timeout": timeout,
        "auth_timeout": timeout,
    }
    if key_path and os.path.isfile(key_path):
        connect_kwargs["key_filename"] = key_path
    elif password:
        connect_kwargs["password"] = password
    else:
        raise RuntimeError("Neither SSH_KEY_PATH nor HOST_PASSWORD is configured.")

    sftp = None
    sock = None
    try:
        sock = _open_tcp_socket_prefer_ipv4(host, port, timeout)
        connect_kwargs["sock"] = sock
        client.connect(**connect_kwargs)
        sftp = client.open_sftp()
        chan = sftp.get_channel()
        if chan is not None:
            chan.settimeout(timeout)
        return client, sftp
    except Exception:
        if sftp is not None:
            try:
                sftp.close()
            except Exception:
                pass
        try:
            client.close()
        except Exception:
            pass
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description="Mirror local Sentinel Stack git repo to a remote SFTP bare repo")
    parser.add_argument("--env-file", type=Path, default=DEFAULT_ENV_FILE, help="Path to SFTP .env file")
    parser.add_argument("--remote-path", default="", help="Remote SFTP bare repo path (or set REMOTE_GIT_REPO_PATH in .env)")
    parser.add_argument("--https-url", default="", help="Public HTTPS git URL for verification (or set REMOTE_GIT_HTTPS_URL in .env)")
    parser.add_argument("--branch", default="main", help="Primary branch to verify (default: main)")
    parser.add_argument("--dry-run", action="store_true", help="Show planned uploads without modifying remote")
    parser.add_argument("--verify-only", action="store_true", help="Only verify HTTPS mirror matches local HEAD")
    args = parser.parse_args()

    local_head = run_git(["rev-parse", f"refs/heads/{args.branch}"], cwd=REPO_DIR)
    print(f"[*] Local refs/heads/{args.branch}: {local_head[:12]}")

    env = load_env(args.env_file)
    https_url = args.https_url or env.get("REMOTE_GIT_HTTPS_URL", "")
    if not https_url:
        try:
            origin_url = run_git(["remote", "get-url", "origin"], cwd=REPO_DIR)
            if origin_url.startswith("https://"):
                https_url = origin_url
        except Exception:
            pass
    https_url = https_url or DEFAULT_REMOTE_HTTPS_URL
    args.https_url = https_url

    if args.verify_only:
        return 0 if verify_https_mirror(args.https_url, args.branch, local_head) else 1

    remote_path = args.remote_path or env.get("REMOTE_GIT_REPO_PATH", "")
    if not remote_path:
        raise RuntimeError(
            "REMOTE_GIT_REPO_PATH is not configured. Set REMOTE_GIT_REPO_PATH in "
            f"{args.env_file} or pass --remote-path."
        )
    args.remote_path = remote_path

    with tempfile.TemporaryDirectory(prefix="sentinel-git-mirror-") as tmp_str:
        bare_dir = Path(tmp_str) / "sentinel-stack.git"
        print("[*] Building clean local bare mirror (repack + update-server-info)...")
        run_git(["clone", "--bare", "--no-hardlinks", str(REPO_DIR), str(bare_dir)])
        # Ensure bare HEAD, packed-refs, loose refs/heads/<branch>, and dumb-HTTP info/refs all match
        run_git(["symbolic-ref", "HEAD", f"refs/heads/{args.branch}"], cwd=bare_dir)
        run_git(["pack-refs", "--all"], cwd=bare_dir)
        loose_ref = bare_dir / "refs" / "heads" / args.branch
        loose_ref.parent.mkdir(parents=True, exist_ok=True)
        loose_ref.write_text(f"{local_head}\n", encoding="utf-8")
        run_git(["repack", "-a", "-d", "-q"], cwd=bare_dir)
        run_git(["update-server-info"], cwd=bare_dir)

        # Partition files into Phase 1 (immutable objects/packs) and Phase 2 (refs & metadata)
        # so an interrupted transfer NEVER exposes dangling refs on the public mirror.
        phase1_objects: list[tuple[Path, str]] = []
        phase2_metadata: list[tuple[Path, str]] = []
        local_pack_names: set[str] = set()

        for root, dirs, files in os.walk(bare_dir):
            # Skip local hooks and sample files
            rel_root = Path(root).relative_to(bare_dir)
            if rel_root.parts and rel_root.parts[0] in ("hooks", "branches"):
                dirs[:] = []
                continue
            for fname in sorted(files):
                if fname.endswith(".sample"):
                    continue
                local_file = Path(root) / fname
                rel_posix = local_file.relative_to(bare_dir).as_posix()
                remote_file = posixpath.join(args.remote_path, rel_posix)

                if rel_posix.startswith("objects/pack/"):
                    local_pack_names.add(fname)
                    phase1_objects.append((local_file, remote_file))
                elif rel_posix.startswith("objects/") and not rel_posix.startswith("objects/info/"):
                    phase1_objects.append((local_file, remote_file))
                else:
                    phase2_metadata.append((local_file, remote_file))

        print(f"[*] Connecting via SFTP ({env.get('HOST_ADDR', 'unknown')})...")
        client, sftp = connect_sftp(env)
        try:
            created_cache: set[str] = set()
            if not args.dry_run:
                ensure_remote_dir(sftp, args.remote_path, created_cache)

            uploaded_obj = 0
            skipped_obj = 0
            for local_file, remote_file in phase1_objects:
                changed = upload_file_atomic(
                    sftp,
                    local_file,
                    remote_file,
                    created_cache,
                    skip_if_same_size=True,
                    dry_run=args.dry_run,
                )
                if changed:
                    uploaded_obj += 1
                else:
                    skipped_obj += 1
            print(f"[*] Phase 1 (objects/packs): uploaded={uploaded_obj}, skipped_existing={skipped_obj}")

            uploaded_meta = 0
            for local_file, remote_file in phase2_metadata:
                upload_file_atomic(
                    sftp,
                    local_file,
                    remote_file,
                    created_cache,
                    skip_if_same_size=False,
                    dry_run=args.dry_run,
                )
                uploaded_meta += 1
            print(f"[*] Phase 2 (refs/HEAD/info): uploaded={uploaded_meta}")

            # Prune obsolete pack files ONLY after refs and objects/info/packs are updated
            remote_pack_dir = posixpath.join(args.remote_path, "objects/pack")
            pruned = 0
            try:
                for entry in sftp.listdir(remote_pack_dir):
                    if entry.endswith((".pack", ".idx", ".rev", ".bitmap")) and entry not in local_pack_names:
                        if args.dry_run:
                            print(f"  [dry-run] prune old pack {entry}")
                        else:
                            sftp.remove(posixpath.join(remote_pack_dir, entry))
                        pruned += 1
            except FileNotFoundError:
                pass
            if pruned:
                print(f"[*] Pruned {pruned} superseded pack/idx file(s)")
        finally:
            sftp.close()
            client.close()

    if args.dry_run:
        print("[*] Dry run complete (no remote changes made).")
        return 0

    if not verify_https_mirror(args.https_url, args.branch, local_head):
        return 1

    # Refresh local git tracking refs if origin points to HTTPS
    try:
        origin_url = run_git(["remote", "get-url", "origin"], cwd=REPO_DIR)
        if origin_url.startswith("https://"):
            run_git(["fetch", "origin"], cwd=REPO_DIR)
            print("[OK] Refreshed local git tracking branch (origin/main).")
    except Exception:
        pass

    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(f"[ERROR] {redact_secrets(str(exc))}", file=sys.stderr)
        sys.exit(1)
