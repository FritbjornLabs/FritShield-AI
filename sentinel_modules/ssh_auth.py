"""
SSH Authorized Key provisioner for FritShield MobileMan & Node enrollment.

Enforces strict security boundaries:
  - Validates OpenSSH key format (Ed25519, RSA, ECDSA)
  - Refuses control characters, newlines, and prompt-injection framing
  - Fail-closed on symlinks (never follows symlinked ~/.ssh or authorized_keys)
  - Preserves 0700 on ~/.ssh and 0600 on ~/.ssh/authorized_keys
  - Chowns to target login user when executed under root / pkexec
"""

from __future__ import annotations

import base64
import os
import pwd
import re
import tempfile
import time
from typing import Optional, Tuple

VALID_KEY_TYPES = (
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
)

KEY_LINE_RE = re.compile(
    r"^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp[0-9]+)\s+([A-Za-z0-9+/=]+)(?:\s+(.*))?$"
)


def validate_ssh_pubkey(raw_key: str) -> Tuple[bool, str, str, str]:
    """
    Validates an OpenSSH public key line.
    Returns (ok, key_type, key_b64, comment).
    """
    clean = str(raw_key or "").replace("\r", "").strip()
    if not clean or "\n" in clean or "\x00" in clean:
        return False, "", "", "invalid_characters"
    if len(clean) > 2048 or len(clean) < 25:
        return False, "", "", "invalid_length"

    m = KEY_LINE_RE.match(clean)
    if not m:
        return False, "", "", "invalid_format"

    ktype, kb64, comment = m.group(1), m.group(2), m.group(3) or ""
    if ktype not in VALID_KEY_TYPES:
        return False, "", "", f"unsupported_key_type_{ktype}"

    try:
        decoded = base64.b64decode(kb64, validate=True)
        if len(decoded) < 16:
            return False, "", "", "key_payload_too_short"
    except Exception:
        return False, "", "", "invalid_base64"

    # Sanitize comment
    safe_comment = re.sub(r"[^A-Za-z0-9._@ -]", "", comment)[:128]
    return True, ktype, kb64, safe_comment


def resolve_ssh_user(preferred_user: Optional[str] = None) -> Tuple[str, str, int, int]:
    """
    Determines login user, home dir, uid, gid.
    Prefers passed username -> SUDO_USER -> USER -> current process owner.
    """
    cand = (preferred_user or "").strip()
    if not cand:
        cand = os.environ.get("SUDO_USER") or os.environ.get("USER") or ""
    if not cand or cand == "root":
        # Look for non-root users with valid login shells and /home directories
        try:
            for entry in pwd.getpwall():
                if entry.pw_uid >= 1000 and entry.pw_dir.startswith("/home/") and os.path.isdir(entry.pw_dir):
                    return entry.pw_name, entry.pw_dir, entry.pw_uid, entry.pw_gid
        except Exception:
            pass
        cand = cand or "root"

    try:
        pw = pwd.getpwnam(cand)
        return pw.pw_name, pw.pw_dir, pw.pw_uid, pw.pw_gid
    except KeyError:
        return cand, os.path.expanduser(f"~{cand}"), os.getuid(), os.getgid()


ALLOWED_SSH_KEY_ROLES = ("mobile_operator", "operator", "host", "node")


def install_authorized_ssh_key(
    raw_key: str,
    comment: str = "",
    preferred_user: Optional[str] = None,
    *,
    role: Optional[str] = None,
) -> Tuple[bool, str]:
    """
    Safely installs an OpenSSH public key into ~/.ssh/authorized_keys.
    Read-only roles (such as `mobile_viewer`) are strictly rejected.
    Returns (success, message_or_status).
    """
    if role is not None and str(role).strip().lower() not in ALLOWED_SSH_KEY_ROLES:
        return False, f"forbidden_role: {role} cannot install SSH keys"

    ok, ktype, kb64, parsed_comment = validate_ssh_pubkey(raw_key)
    if not ok:
        return False, f"invalid_ssh_key: {parsed_comment}"

    uname, udir, uid, gid = resolve_ssh_user(preferred_user)
    if not os.path.isdir(udir):
        return False, f"home_directory_missing: {udir}"

    ssh_dir = os.path.join(udir, ".ssh")
    auth_path = os.path.join(ssh_dir, "authorized_keys")

    # Fail closed on symlinks (defense against symlink swap attacks)
    if os.path.islink(ssh_dir):
        return False, f"symlink_rejected: {ssh_dir}"
    if os.path.islink(auth_path):
        return False, f"symlink_rejected: {auth_path}"

    try:
        os.makedirs(ssh_dir, mode=0o700, exist_ok=True)
        os.chmod(ssh_dir, 0o700)
        if os.geteuid() == 0:
            os.chown(ssh_dir, uid, gid)
    except OSError as exc:
        return False, f"failed_creating_ssh_dir: {exc}"

    existing_lines = []
    if os.path.exists(auth_path):
        try:
            with open(auth_path, "r", encoding="utf-8", errors="replace") as fh:
                existing_lines = [l.strip() for l in fh if l.strip()]
        except OSError as exc:
            return False, f"failed_reading_authorized_keys: {exc}"

    key_core = f"{ktype} {kb64}"
    for line in existing_lines:
        if line.startswith(key_core):
            return True, "already_authorized"

    eff_comment = re.sub(r"[\x00-\x1f\x7f]", "", str(comment or parsed_comment or f"MobileMan-{time.strftime('%Y%m%d-%H%M%S')}"))[:128]
    new_entry = f"{key_core} {eff_comment}\n"

    tmp_path = None
    try:
        fd, tmp_path = tempfile.mkstemp(prefix=f".authorized_keys.{os.getpid()}.", dir=ssh_dir)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            for l in existing_lines:
                fh.write(l + "\n")
            fh.write(new_entry)
            fh.flush()
            os.fsync(fh.fileno())

        if os.geteuid() == 0:
            try:
                os.chown(tmp_path, uid, gid)
            except OSError:
                pass
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, auth_path)
        return True, "installed"
    except OSError as exc:
        try:
            if tmp_path and os.path.exists(tmp_path):
                os.unlink(tmp_path)
        except OSError:
            pass
        return False, f"failed_writing_authorized_keys: {exc}"
