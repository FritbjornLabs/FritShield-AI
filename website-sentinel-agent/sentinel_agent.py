#!/usr/bin/env python3
"""
Website Sentinel Agent v3.1 (SFTP-Native Multi-Root Scanner + Baseline + Gemini Forensic Agent)
Supports SSH Password and SSH Key authentication over SFTP-only (rssh) shared hosting accounts
as well as full SSH hosts. Recursively scans all configured webroots (e.g., main domain + subdomains).
"""

import argparse
import hashlib
import json
import os
import posixpath
import stat
import sys
from pathlib import Path
import paramiko
from google import genai
from google.genai import types

# Configuration via environment variables
GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY", "")
GEMINI_MODEL = os.environ.get("GEMINI_MODEL", "gemini-2.5-pro")
HOST_ADDR = os.environ.get("HOST_ADDR", "")
HOST_USER = os.environ.get("HOST_USER", "")
HOST_PASSWORD = os.environ.get("HOST_PASSWORD", "")
SSH_PORT = int(os.environ.get("SSH_PORT", "22"))
SSH_KEY_PATH = os.path.expanduser(os.environ.get("SSH_KEY_PATH", ""))
REMOTE_WEBROOT = os.environ.get("REMOTE_WEBROOT", ".")
REMOTE_WEBROOTS_RAW = os.environ.get("REMOTE_WEBROOTS", "")
BASELINE_FILE = Path(os.environ.get("BASELINE_FILE", "./baseline_hashes.json"))

MONITORED_EXTS = {
    ".php", ".phtml", ".phar", ".html", ".htm", ".js", ".mjs", ".css",
    ".json", ".ico", ".svg", ".cgi", ".pl", ".py", ".sh",
}
MONITORED_NAMES = {".htaccess", ".user.ini"}
SKIP_DIR_SUFFIXES = (".git",)
SKIP_DIR_NAMES = {".git", "node_modules", "__pycache__"}
SKIP_FILE_SUFFIXES = (".sqlite", ".sqlite-wal", ".sqlite-shm", ".db-wal", ".db-shm", ".log")


def get_configured_roots() -> list[str]:
    """Returns the list of remote directories to scan (supports comma-separated REMOTE_WEBROOTS)."""
    raw = REMOTE_WEBROOTS_RAW.strip() or REMOTE_WEBROOT.strip() or "."
    roots = [r.strip().rstrip("/") or "." for r in raw.split(",") if r.strip()]
    return roots or ["."]


def open_sftp_connection() -> tuple[paramiko.Transport, paramiko.SFTPClient]:
    """Establishes an authenticated SFTP session using password or private key file."""
    if not HOST_ADDR or not HOST_USER:
        raise RuntimeError("Missing HOST_ADDR or HOST_USER in .env")

    transport = paramiko.Transport((HOST_ADDR, SSH_PORT))
    pkey = None
    if SSH_KEY_PATH and os.path.isfile(SSH_KEY_PATH):
        for key_cls in (paramiko.Ed25519Key, paramiko.RSAKey, paramiko.ECDSAKey):
            try:
                pkey = key_cls.from_private_key_file(SSH_KEY_PATH)
                break
            except Exception:
                continue

    if pkey is not None:
        transport.connect(username=HOST_USER, pkey=pkey)
    elif HOST_PASSWORD:
        transport.connect(username=HOST_USER, password=HOST_PASSWORD)
    else:
        transport.close()
        raise RuntimeError(
            f"No valid authentication method found. Either set HOST_PASSWORD in .env, "
            f"or point SSH_KEY_PATH to a valid private key file (current value: '{SSH_KEY_PATH}')."
        )

    sftp = paramiko.SFTPClient.from_transport(transport)
    return transport, sftp


def _should_skip_dir(dirname: str) -> bool:
    if dirname in SKIP_DIR_NAMES:
        return True
    return any(dirname.endswith(suf) for suf in SKIP_DIR_SUFFIXES)


def _is_monitored_file(filename: str) -> bool:
    lower = filename.lower()
    if any(lower.endswith(suf) for suf in SKIP_FILE_SUFFIXES):
        return False
    if lower in MONITORED_NAMES:
        return True
    _, ext = posixpath.splitext(lower)
    return ext in MONITORED_EXTS


def _sftp_walk(sftp: paramiko.SFTPClient, root_dir: str, max_depth: int = 8):
    """Yields (remote_path, SFTPAttributes) recursively over SFTP."""
    stack = [(root_dir, 0)]
    while stack:
        cur_dir, depth = stack.pop()
        if depth > max_depth:
            continue
        try:
            entries = sftp.listdir_attr(cur_dir)
        except Exception as e:
            print(f"[WARN] Could not list '{cur_dir}': {e}")
            continue
        for entry in sorted(entries, key=lambda x: x.filename):
            name = entry.filename
            if name in (".", ".."):
                continue
            full_path = name if cur_dir == "." else posixpath.join(cur_dir, name)
            mode = entry.st_mode or 0
            if stat.S_ISDIR(mode):
                if not _should_skip_dir(name):
                    stack.append((full_path, depth + 1))
            elif stat.S_ISREG(mode):
                yield full_path, entry


def list_remote_files(remote_dir: str = ".") -> str:
    """Lists all files (including hidden dotfiles and permission-locked files) on the server via SFTP."""
    print(f"[TOOL] Listing remote files in: {remote_dir}")
    transport, sftp = open_sftp_connection()
    try:
        lines: list[str] = []
        lines.append("=== HOST FORENSIC LOGS ===")
        try:
            for e in sorted(sftp.listdir_attr("logs/forensic"), key=lambda x: x.filename):
                lines.append(f"logs/forensic/{e.filename} ({e.st_size} bytes)")
        except Exception:
            lines.append("(no logs/forensic directory)")

        locked: list[str] = []
        all_files: list[str] = []
        roots = [remote_dir] if remote_dir != "." else get_configured_roots()
        for root in roots:
            for fpath, attr in _sftp_walk(sftp, root, max_depth=8):
                perm = stat.S_IMODE(attr.st_mode or 0)
                entry_line = f"{oct(perm)} {attr.st_size:8d} {fpath}"
                all_files.append(entry_line)
                if perm in (0o000, 0o200):
                    locked.append(entry_line)

        lines.append("=== LOCKED (000/200) FILES ===")
        lines.extend(locked if locked else ["(none)"])
        lines.append("=== MONITORED SERVER FILES ===")
        lines.extend(all_files)
        return "\n".join(lines)[:30000]
    finally:
        sftp.close()
        transport.close()


def read_remote_file(remote_path: str) -> str:
    """Reads a suspicious file from the server via SFTP for inspection. Automatically unlocks chmod 200 files to 400 first."""
    print(f"[TOOL] Reading remote file: {remote_path}")
    transport, sftp = open_sftp_connection()
    try:
        try:
            st = sftp.stat(remote_path)
        except FileNotFoundError:
            return f"FILE_DOES_NOT_EXIST: '{remote_path}' is not on the server. Call list_remote_files('.') to see actual file paths."

        perm = stat.S_IMODE(st.st_mode or 0)
        if perm in (0o000, 0o200):
            try:
                sftp.chmod(remote_path, 0o400)
            except Exception:
                pass

        with sftp.open(remote_path, "r") as f:
            content = f.read(30000).decode("utf-8", errors="replace")
        return content
    except Exception as e:
        return f"Error reading {remote_path}: {e}"
    finally:
        sftp.close()
        transport.close()


def quarantine_remote_file(remote_path: str) -> str:
    """Moves a confirmed webshell out of the web root via SFTP and strips execute/read permissions."""
    print(f"[TOOL] Quarantining remote file: {remote_path}")
    transport, sftp = open_sftp_connection()
    try:
        qdir = "quarantine"
        try:
            sftp.stat(qdir)
        except FileNotFoundError:
            sftp.mkdir(qdir)
        dest = posixpath.join(qdir, posixpath.basename(remote_path) + ".quarantined")
        sftp.chmod(remote_path, 0o000)
        sftp.rename(remote_path, dest)
        return f"Quarantined {remote_path} to {dest}"
    except Exception as e:
        return f"Error quarantining {remote_path}: {e}"
    finally:
        sftp.close()
        transport.close()


def check_remote_persistence() -> str:
    """Inspects user crontab and running PHP processes when SSH shell is available (graceful on SFTP-only hosts)."""
    print("[TOOL] Checking remote crontab and active PHP processes...")
    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        connect_kwargs = {
            "hostname": HOST_ADDR,
            "port": SSH_PORT,
            "username": HOST_USER,
            "timeout": 15,
        }
        if SSH_KEY_PATH and os.path.isfile(SSH_KEY_PATH):
            connect_kwargs["key_filename"] = SSH_KEY_PATH
        if HOST_PASSWORD:
            connect_kwargs["password"] = HOST_PASSWORD
        ssh.connect(**connect_kwargs)
        cmd = "echo '=== CRONTAB ==='; crontab -l 2>&1; echo '=== PHP PROCESSES ==='; ps aux | grep -i php"
        _, stdout, stderr = ssh.exec_command(cmd)
        out = stdout.read().decode("utf-8", errors="replace").strip()
        err = stderr.read().decode("utf-8", errors="replace").strip()
        if "rssh" in err.lower() or "allowed commands: sftp" in err.lower():
            return "Remote host is SFTP-only (rssh); shell persistence check not applicable."
        return out or err or "(no output)"
    except Exception as e:
        return f"Persistence check skipped: {e}"
    finally:
        ssh.close()


def run_full_malware_hunt() -> None:
    """Automatically inventories all configured webroots, checks forensic logs, and audits suspicious files with Gemini."""
    if not GEMINI_API_KEY:
        raise RuntimeError("Missing GEMINI_API_KEY environment variable.")

    roots = get_configured_roots()
    print(f"[*] Connecting to {HOST_ADDR} to inventory {roots}, permissions, and persistence...")
    inventory = list_remote_files(".")
    persistence = check_remote_persistence()

    print("\n" + inventory)
    print("\n" + persistence)

    client = genai.Client(api_key=GEMINI_API_KEY)
    prompt = (
        f"You are auditing a remote webspace covering these configured roots: {', '.join(roots)}. "
        "Below is the full live server inventory plus persistence status.\n\n"
        f"{inventory}\n\n{persistence}\n\n"
        "Instructions:\n"
        "1. Review the file list above. DO NOT guess filenames that are not in the list above.\n"
        "2. If you see any suspicious files (.php, .htaccess, .user.ini, or strange .js/.html files), "
        "call read_remote_file on their exact paths from the list.\n"
        "3. If a file is confirmed malicious, call quarantine_remote_file on it.\n"
        "4. Provide a clear summary of what files are currently on the server, whether any active malware or "
        "locked files exist, and what actions you took."
    )

    chat = client.chats.create(
        model=GEMINI_MODEL,
        config=types.GenerateContentConfig(
            tools=[list_remote_files, read_remote_file, quarantine_remote_file, check_remote_persistence],
            temperature=0.1,
        ),
    )
    response = chat.send_message(prompt)
    print("\n=== GEMINI SENTINEL FULL HUNT REPORT ===")
    print(response.text)


def audit_suspicious_path(flagged_path: str) -> None:
    """Invokes the Gemini model via Chat.send_message to inspect a specific file."""
    if not GEMINI_API_KEY:
        raise RuntimeError("Missing GEMINI_API_KEY environment variable.")

    client = genai.Client(api_key=GEMINI_API_KEY)
    prompt = (
        f"Inspect '{flagged_path}' on our web server. "
        "First call read_remote_file on that exact path. If it returns FILE_DOES_NOT_EXIST, "
        "call list_remote_files('.') once to see the real files on the server instead of guessing filenames. "
        "If malicious, call quarantine_remote_file and check_remote_persistence, then summarize your findings."
    )

    chat = client.chats.create(
        model=GEMINI_MODEL,
        config=types.GenerateContentConfig(
            tools=[list_remote_files, read_remote_file, quarantine_remote_file, check_remote_persistence],
            temperature=0.1,
        ),
    )
    response = chat.send_message(prompt)
    print("\n=== GEMINI SENTINEL AUDIT REPORT ===")
    print(response.text)


def compute_remote_hashes(remote_roots: list[str]) -> tuple[dict[str, str], dict[str, int], list[str]]:
    """Computes SHA-256 hashes of all monitored code/config files across all remote roots via SFTP."""
    transport, sftp = open_sftp_connection()
    hashes: dict[str, str] = {}
    counts_by_root: dict[str, int] = {}
    locked_files: list[str] = []

    try:
        for root in remote_roots:
            count = 0
            for fpath, attr in _sftp_walk(sftp, root, max_depth=8):
                perm = stat.S_IMODE(attr.st_mode or 0)
                if perm in (0o000, 0o200):
                    locked_files.append(fpath)
                fname = posixpath.basename(fpath)
                if not _is_monitored_file(fname):
                    continue
                h = hashlib.sha256()
                try:
                    with sftp.open(fpath, "rb") as f:
                        while True:
                            chunk = f.read(65536)
                            if not chunk:
                                break
                            h.update(chunk)
                    hashes[fpath] = h.hexdigest()
                    count += 1
                except Exception as e:
                    print(f"[WARN] Could not hash '{fpath}': {e}")
                    hashes[fpath] = f"UNREADABLE:{oct(perm)}"
                    count += 1
            counts_by_root[root] = count
        return hashes, counts_by_root, locked_files
    finally:
        sftp.close()
        transport.close()


def build_baseline(remote_roots: list[str]) -> None:
    """Saves a clean SHA-256 manifest covering all configured remote webroots."""
    print(f"[*] Building clean SHA-256 baseline for {remote_roots} on {HOST_ADDR}...")
    hashes, counts, locked = compute_remote_hashes(remote_roots)
    BASELINE_FILE.write_text(json.dumps(hashes, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    summary = ", ".join(f"{r}={c}" for r, c in counts.items())
    print(f"[+] Saved {len(hashes)} clean file hashes ({summary}) to {BASELINE_FILE}")
    if locked:
        print(f"[WARN] Locked (000/200) files found during baseline: {locked}")


def scan_against_baseline(remote_roots: list[str]) -> None:
    """Compares current remote file hashes against the local baseline and triggers Gemini on anomalies."""
    if not BASELINE_FILE.exists():
        print(f"[!] Baseline file {BASELINE_FILE} not found. Run with --baseline first once your site is clean.")
        sys.exit(1)

    baseline = json.loads(BASELINE_FILE.read_text(encoding="utf-8"))
    if not baseline:
        print(f"[!] Baseline file {BASELINE_FILE} is empty. Run with --baseline first.")
        sys.exit(1)

    current, counts, locked = compute_remote_hashes(remote_roots)
    summary = ", ".join(f"{r}={c}" for r, c in counts.items())

    flagged: list[str] = []
    for path in locked:
        print(f"[ALERT] Locked (000/200) file detected: {path}")
        flagged.append(path)

    for path, sha in sorted(current.items()):
        if path not in baseline:
            print(f"[ALERT] New untracked file detected: {path}")
            if path not in flagged:
                flagged.append(path)
        elif baseline[path] != sha:
            print(f"[ALERT] Modified file hash detected: {path}")
            if path not in flagged:
                flagged.append(path)

    removed = [p for p in sorted(baseline.keys()) if p not in current]
    for path in removed:
        print(f"[WARN] Previously baselined file missing: {path}")

    if not flagged:
        print(f"[OK] Integrity verified ({len(current)} files match baseline: {summary}). Zero tokens used.")
        return

    for path in flagged:
        audit_suspicious_path(path)


def main():
    parser = argparse.ArgumentParser(description="Website Sentinel AI Antivirus Agent (SFTP Multi-Root)")
    parser.add_argument("--hunt", action="store_true", help="Automatically discover all server files, forensic logs, and locked malware, then audit with Gemini")
    parser.add_argument("--baseline", action="store_true", help="Record clean SHA-256 baseline of all configured remote webroots")
    parser.add_argument("--scan", action="store_true", help="Scan all configured remote webroots against baseline and audit anomalies")
    parser.add_argument("--audit-file", type=str, help="Directly audit a specific remote file path with Gemini")
    args = parser.parse_args()

    roots = get_configured_roots()

    if args.hunt:
        run_full_malware_hunt()
    elif args.baseline:
        build_baseline(roots)
    elif args.scan:
        scan_against_baseline(roots)
    elif args.audit_file:
        audit_suspicious_path(args.audit_file)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
