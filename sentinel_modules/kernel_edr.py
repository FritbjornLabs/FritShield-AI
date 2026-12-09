"""
Kernel-Level EDR Engine for Sentinel Stack:
1. Real-time pure-Python Linux `inotify` watcher (via ctypes libc.so.6 — zero pip deps)
   monitoring critical security files, persistence directories, and temp staging paths
   (including hidden dotfiles & newly created temp subdirs, with watch recovery on rename)
   for sub-second tamper/drop detection.
2. Kernel `auditd` syscall telemetry parser (incremental offset cursor over
   /var/log/audit/audit.log) catching short-lived executions from /tmp, /dev/shm,
   /var/tmp, fileless memfd executions, pipe-to-shell cradles, unauthorized kernel
   module loads, persistence writes, and /etc/shadow or /etc/passwd modifications.
"""

from __future__ import annotations

import binascii
import ctypes
import ctypes.util
import errno
import json
import os
import pwd
import queue
import re
import select
import stat
import struct
import sys
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from sentinel_modules.security_utils import (
    atomic_write_json,
    extract_interpreter_script_arg,
    is_safe_path_within,
    is_snap_managed_unit,
    is_verified_sentinel_companion_unit,
)


# Linux inotify constants
IN_MODIFY = 0x00000002
IN_ATTRIB = 0x00000004
IN_CLOSE_WRITE = 0x00000008
IN_MOVED_FROM = 0x00000040
IN_MOVED_TO = 0x00000080
IN_CREATE = 0x00000100
IN_DELETE = 0x00000200
IN_DELETE_SELF = 0x00000400
IN_MOVE_SELF = 0x00000800
IN_IGNORED = 0x00008000
IN_ISDIR = 0x40000000
IN_NONBLOCK = 0x00000800
IN_CLOEXEC = 0x00080000

DEFAULT_FILE_MASK = IN_CLOSE_WRITE | IN_ATTRIB | IN_MOVED_TO | IN_CREATE | IN_DELETE | IN_DELETE_SELF | IN_MOVE_SELF
TEMP_STAGING_MASK = IN_CLOSE_WRITE | IN_ATTRIB | IN_MOVED_TO | IN_CREATE

_AUDIT_MSG_RE = re.compile(r"type=(\S+)\s+msg=audit\(([\d.]+):(\d+)\):\s*(.*)")
_AUDIT_KV_RE = re.compile(r'(\w+)=(?:"([^"]*)"|(\S+))')

SUSPICIOUS_TEMP_PREFIXES = ("/tmp/", "/dev/shm/", "/var/tmp/")
SUSPICIOUS_TEMP_ROOTS = ("/tmp", "/dev/shm", "/var/tmp")
PIPE_SHELL_PATTERNS = (
    re.compile(r"\b(curl|wget)\b.*\|\s*(?:/\S*/)?(ba|da|z)?sh\b", re.IGNORECASE),
    re.compile(r"\bbase64\s+-d\b.*\|\s*(?:/\S*/)?(ba|da|z)?sh\b", re.IGNORECASE),
    re.compile(r"\bpython3?\s+-c\s+.*(socket|pty\.spawn|exec\(|urllib)", re.IGNORECASE),
    re.compile(r"\b(nc|ncat|netcat)\s+.*-e\s+/(?:usr/)?(?:bin/)?(ba|da)?sh\b", re.IGNORECASE),
    re.compile(r"/dev/tcp/\d+\.\d+\.\d+\.\d+/\d+", re.IGNORECASE),
)
INTERPRETER_BASENAMES = {"sh", "bash", "dash", "zsh", "python", "python3", "perl", "php", "ruby", "node", "awk"}
EXECUTABLE_SCRIPT_EXTENSIONS = (
    ".sh",
    ".bash",
    ".zsh",
    ".dash",
    ".ksh",
    ".csh",
    ".py",
    ".pl",
    ".rb",
    ".php",
    ".awk",
    ".expect",
    ".run",
    ".bin",
    ".elf",
    ".out",
)
# Staging-path allowlist patterns. The named `root` group is the staging directory whose
# ownership/permissions are verified (derived from the match rather than re-built from a
# hard-coded prefix, so the test suite can remap these off the live EDR-watched /tmp).
_CLAMAV_TMP_PATH_RE = re.compile(r"^(?P<root>/tmp/clamav-[0-9a-f]{32}\.tmp)(?P<rest>/.*)?$")
_APT_KEY_GPG_HELPER_RE = re.compile(r"^/tmp/apt-key-gpghome\.[A-Za-z0-9]{10}/gpg\.[0-9]+\.sh$")
_MKINITRAMFS_TMP_PATH_RE = re.compile(r"^(?P<root>/var/tmp/mkinitramfs_[A-Za-z0-9]{6})/.+$")
_VBOX_DKMS_TMP_PATH_RE = re.compile(r"^(?P<root>/tmp/vbox\.[0-9]+)/.+$")
_PIP_UNINSTALL_TMP_PATH_RE = re.compile(r"^(?P<root>/tmp/pip-uninstall-[A-Za-z0-9_]{8})/.+$")
_SNAP_SYSTEMD_UNIT_NAME_RE = re.compile(
    r"^(?:snap-[A-Za-z0-9\\._-]+\.mount|snap\.[A-Za-z0-9._-]+\.(?:service|timer|socket))$"
)
_APT_KEY_FORBIDDEN_TOKENS = (";", "|", "&&", "||", "`", "$(", "curl", "wget", "/dev/tcp", "base64", "python", "perl", "nc ", "ncat")
_PIP_SCRIPT_FORBIDDEN_TOKENS = (
    ";",
    "|",
    "&&",
    "||",
    "`",
    "$(",
    "curl",
    "wget",
    "/dev/tcp",
    "socket",
    "subprocess",
    "os.system",
    "eval(",
    "exec(",
    "base64",
    "urllib",
    "pty.spawn",
)
_KMOD_ROUTINE_SYSCALLS = frozenset({"313", "350", "176", "129"})  # finit_module / delete_module (b64/b32)
MAX_DYNAMIC_TEMP_WATCHES = 256
CRITICAL_PERSISTENCE_ALLOWLIST = frozenset(
    {
        "/etc/ssh/sshd_config",
        "/etc/crontab",
        "/etc/sudoers",
        "/etc/hosts",
        "/etc/passwd",
        "/etc/group",
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/ld.so.preload",
        "/root/.ssh/authorized_keys",
    }
)
CRITICAL_PERSISTENCE_PREFIXES = (
    "/etc/ssh/sshd_config.d/",
    "/etc/sudoers.d/",
    "/etc/cron.d/",
    "/var/spool/cron/crontabs/",
    "/etc/systemd/system/",
    "/etc/pam.d/",
)


def decode_audit_arg(val: str) -> str:
    """Decodes hex-encoded auditd proctitle/argv fields when present."""
    if not val:
        return ""
    if len(val) >= 4 and len(val) % 2 == 0 and re.fullmatch(r"[0-9A-Fa-f]+", val):
        try:
            decoded = binascii.unhexlify(val).replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
            if decoded and all(32 <= ord(ch) < 127 or ch in "\t\n" for ch in decoded):
                return decoded
        except Exception:
            pass
    return val


class LinuxInotifyWatcher:
    """Pure-Python ctypes wrapper around Linux inotify_init1 / inotify_add_watch."""

    def __init__(self, logger: Any, on_event: Callable[[Dict[str, Any]], None]):
        self.logger = logger
        self.on_event = on_event
        self._libc: Optional[Any] = None
        self._fd: int = -1
        self._wd_to_path: Dict[int, str] = {}
        self._path_to_mask: Dict[str, int] = {}
        self._temp_roots: set[str] = set()
        self._dynamic_temp_watches: int = 0
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._available = False

        libc_name = ctypes.util.find_library("c") or "libc.so.6"
        try:
            self._libc = ctypes.CDLL(libc_name, use_errno=True)
            if hasattr(self._libc, "inotify_init1") and hasattr(self._libc, "inotify_add_watch"):
                self._available = True
        except Exception as exc:
            if self.logger:
                self.logger.debug(f"LinuxInotifyWatcher unavailable: {exc}")

    @property
    def is_available(self) -> bool:
        return self._available

    @property
    def watch_count(self) -> int:
        return len(self._wd_to_path)

    def start(self, paths: List[str], temp_paths: Optional[List[str]] = None) -> bool:
        if not self._available or self._libc is None:
            return False
        if self._thread and self._thread.is_alive():
            return True

        fd = self._libc.inotify_init1(IN_NONBLOCK | IN_CLOEXEC)
        if fd < 0:
            err = ctypes.get_errno()
            if self.logger:
                self.logger.warning(f"inotify_init1 failed (errno={err}).")
            return False

        self._fd = fd
        self._wd_to_path.clear()
        self._path_to_mask.clear()
        self._temp_roots = set(temp_paths or [])
        self._dynamic_temp_watches = 0
        self._stop_event.clear()

        for p in paths:
            self._add_watch(p, DEFAULT_FILE_MASK)
        for tp in (temp_paths or []):
            self._add_watch(tp, TEMP_STAGING_MASK)

        self._thread = threading.Thread(target=self._loop, name="sentinel-inotify", daemon=True)
        self._thread.start()
        if self.logger:
            self.logger.info(f"Kernel EDR real-time inotify watcher started ({len(self._wd_to_path)} active watches).")
        return True

    def _add_watch(self, path: str, mask: int) -> bool:
        if not path or not os.path.exists(path) or self._fd < 0 or self._libc is None:
            return False
        wd = self._libc.inotify_add_watch(self._fd, path.encode("utf-8"), ctypes.c_uint32(mask))
        if wd >= 0:
            self._wd_to_path[wd] = path
            self._path_to_mask[path] = mask
            return True
        return False

    def _is_under_temp_root(self, path: str) -> bool:
        for root in self._temp_roots:
            if path == root or path.startswith(root.rstrip("/") + "/"):
                return True
        return False

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        if self._fd >= 0:
            try:
                os.close(self._fd)
            except OSError:
                pass
            self._fd = -1

    def _loop(self) -> None:
        header_fmt = "iIII"
        header_size = struct.calcsize(header_fmt)
        consecutive_errors = 0
        max_consecutive_errors = 20

        while not self._stop_event.is_set():
            fd = self._fd
            if fd < 0:
                break
            try:
                readable, _, _ = select.select([fd], [], [], 0.5)
                if not readable:
                    consecutive_errors = 0
                    continue
                buf = os.read(fd, 65536)
                if not buf:
                    break
                consecutive_errors = 0
                offset = 0
                while offset + header_size <= len(buf):
                    wd, mask, _cookie, name_len = struct.unpack_from(header_fmt, buf, offset)
                    offset += header_size
                    if name_len > (len(buf) - offset):
                        break
                    name_bytes = buf[offset : offset + name_len].rstrip(b"\x00")
                    offset += name_len

                    base_path = self._wd_to_path.get(wd)
                    if not base_path:
                        continue

                    # Re-register watches dropped by atomic rename/replace (vim/sed -i/attacker mv)
                    # and reclaim dynamic temp watch slots when temporary subdirectories are removed
                    if mask & IN_IGNORED:
                        old_mask = self._path_to_mask.get(base_path, DEFAULT_FILE_MASK)
                        self._wd_to_path.pop(wd, None)
                        if os.path.exists(base_path):
                            self._add_watch(base_path, old_mask)
                        else:
                            self._path_to_mask.pop(base_path, None)
                            if self._is_under_temp_root(base_path) and base_path not in self._temp_roots:
                                self._dynamic_temp_watches = max(0, self._dynamic_temp_watches - 1)
                        continue

                    name = name_bytes.decode("utf-8", errors="replace")
                    full_path = os.path.join(base_path, name) if name else base_path

                    # Dynamically watch newly created subdirectories inside temp staging roots (bounded)
                    if (
                        (mask & IN_ISDIR)
                        and (mask & (IN_CREATE | IN_MOVED_TO))
                        and self._is_under_temp_root(base_path)
                        and self._dynamic_temp_watches < MAX_DYNAMIC_TEMP_WATCHES
                        and not os.path.islink(full_path)
                        and os.path.isdir(full_path)
                    ):
                        if self._add_watch(full_path, TEMP_STAGING_MASK):
                            self._dynamic_temp_watches += 1

                    event = {
                        "path": full_path,
                        "base_path": base_path,
                        "name": name,
                        "mask": mask,
                        "is_dir": bool(mask & IN_ISDIR),
                        "is_temp": self._is_under_temp_root(base_path),
                        "timestamp": time.time(),
                    }
                    try:
                        self.on_event(event)
                    except Exception as exc:
                        if self.logger:
                            self.logger.debug(f"inotify callback error for {full_path}: {exc}")
            except (InterruptedError, BlockingIOError):
                continue
            except OSError as exc:
                if self._stop_event.is_set():
                    break
                if exc.errno in (errno.EINTR, errno.EAGAIN, errno.EWOULDBLOCK):
                    continue
                if exc.errno == errno.EBADF:
                    if self.logger:
                        self.logger.warning(f"inotify watcher fd closed (EBADF); stopping watcher thread: {exc}")
                    break
                consecutive_errors += 1
                backoff = min(30.0, 0.25 * (2 ** min(consecutive_errors - 1, 7)))
                if self.logger and (consecutive_errors == 1 or consecutive_errors % 5 == 0):
                    self.logger.warning(
                        f"inotify watcher OSError (attempt {consecutive_errors}/{max_consecutive_errors}, "
                        f"backoff={backoff:.2f}s): {exc}"
                    )
                if consecutive_errors >= max_consecutive_errors:
                    if self.logger:
                        self.logger.error("inotify watcher exceeded consecutive error limit; stopping watcher loop.")
                    break
                self._stop_event.wait(backoff)
            except Exception as exc:
                if self._stop_event.is_set():
                    break
                consecutive_errors += 1
                backoff = min(30.0, 0.25 * (2 ** min(consecutive_errors - 1, 7)))
                if self.logger and (consecutive_errors == 1 or consecutive_errors % 5 == 0):
                    self.logger.warning(
                        f"inotify watcher unexpected error (attempt {consecutive_errors}/{max_consecutive_errors}, "
                        f"backoff={backoff:.2f}s): {exc}"
                    )
                if consecutive_errors >= max_consecutive_errors:
                    if self.logger:
                        self.logger.error("inotify watcher exceeded consecutive error limit; stopping watcher loop.")
                    break
                self._stop_event.wait(backoff)


class LinuxFanotifyExecGate:
    """
    Optional Linux fanotify FAN_OPEN_EXEC_PERM pre-execution gate via ctypes.
    Halts execve() under monitored temp/staging roots until evaluated, blocking
    untrusted temp executables before the process spawns.
    """

    FAN_CLOEXEC = 0x01
    FAN_CLASS_CONTENT = 0x04
    FAN_OPEN_EXEC_PERM = 0x40000
    FAN_MARK_ADD = 0x01
    FAN_MARK_MOUNT = 0x10
    FAN_ALLOW = 0x01
    FAN_DENY = 0x02

    def __init__(self, logger: Any, evaluator: Callable[[str, int], Tuple[bool, str]]) -> None:
        self.logger = logger
        self.evaluator = evaluator
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._fd: Optional[int] = None
        self._libc: Any = None
        self.active = False

    def start(self, mount_paths: Optional[List[str]] = None) -> bool:
        if not sys.platform.startswith("linux") or os.geteuid() != 0:
            return False
        try:
            libc = ctypes.CDLL("libc.so.6", use_errno=True)
            libc.fanotify_init.argtypes = [ctypes.c_uint, ctypes.c_uint]
            libc.fanotify_init.restype = ctypes.c_int
            libc.fanotify_mark.argtypes = [
                ctypes.c_int,
                ctypes.c_uint,
                ctypes.c_uint64,
                ctypes.c_int,
                ctypes.c_char_p,
            ]
            libc.fanotify_mark.restype = ctypes.c_int

            fd = libc.fanotify_init(self.FAN_CLASS_CONTENT | self.FAN_CLOEXEC, os.O_RDONLY)
            if fd < 0:
                return False
            targets = mount_paths or ["/tmp", "/var/tmp", "/dev/shm"]
            marked = 0
            for mp in targets:
                if os.path.isdir(mp):
                    ret = libc.fanotify_mark(
                        fd,
                        self.FAN_MARK_ADD | self.FAN_MARK_MOUNT,
                        self.FAN_OPEN_EXEC_PERM,
                        -1,
                        mp.encode("utf-8"),
                    )
                    if ret == 0:
                        marked += 1
            if marked == 0:
                os.close(fd)
                return False
            self._libc = libc
            self._fd = fd
            self.active = True
            self._stop_event.clear()
            self._thread = threading.Thread(target=self._loop, daemon=True, name="sentinel-fanotify")
            self._thread.start()
            self.logger.info(f"LinuxFanotifyExecGate active on {marked} mount/staging root(s).")
            return True
        except Exception as exc:
            self.logger.debug(f"LinuxFanotifyExecGate unavailable: {exc}")
            return False

    def stop(self) -> None:
        self._stop_event.set()
        self.active = False
        if self._fd is not None:
            try:
                os.close(self._fd)
            except OSError:
                pass
            self._fd = None
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.5)

    def _loop(self) -> None:
        if self._fd is None:
            return
        meta_fmt = "I B B H i i i"
        meta_size = struct.calcsize(meta_fmt)
        resp_fmt = "i I"
        poller = select.poll()
        poller.register(self._fd, select.POLLIN)
        while not self._stop_event.is_set():
            try:
                events = poller.poll(500)
            except OSError:
                break
            if not events:
                continue
            try:
                buf = os.read(self._fd, 4096)
            except OSError:
                break
            offset = 0
            while offset + meta_size <= len(buf):
                ev_len, _, _, _, _, pid, file_fd = struct.unpack_from(meta_fmt, buf, offset)
                if ev_len < meta_size:
                    break
                target_path = ""
                if file_fd >= 0:
                    try:
                        target_path = os.readlink(f"/proc/self/fd/{file_fd}")
                    except OSError:
                        target_path = ""
                allowed = True
                if target_path:
                    try:
                        allowed, _ = self.evaluator(target_path, int(pid))
                    except Exception:
                        allowed = True
                decision = self.FAN_ALLOW if allowed else self.FAN_DENY
                try:
                    os.write(self._fd, struct.pack(resp_fmt, file_fd, decision))
                except OSError:
                    pass
                if file_fd >= 0:
                    try:
                        os.close(file_fd)
                    except OSError:
                        pass
                offset += ev_len


class KernelEDREngine:
    """
    Combines real-time Linux inotify watching with incremental kernel auditd syscall
    log ingestion to deliver out-of-the-box kernel-level EDR detection.
    """

    def __init__(self, logger: Any, config: Dict[str, Any]):
        self.logger = logger
        self.config = config
        self.edr_cfg = config.get("kernel_edr", {})
        self.enabled = bool(self.edr_cfg.get("enabled", True))
        self.audit_log_path = self.edr_cfg.get("audit_log_path", "/var/log/audit/audit.log")
        self.rules_file = self.edr_cfg.get("rules_file", "/etc/audit/rules.d/99-sentinel-edr.rules")
        self.max_audit_lines_per_cycle = max(1, int(self.edr_cfg.get("max_audit_lines_per_cycle", 25000)))
        self.max_events_per_poll = max(1, int(self.edr_cfg.get("max_events_per_poll", 5000)))
        self.realtime_inotify_enabled = bool(self.edr_cfg.get("realtime_inotify", True))
        self.fanotify_exec_gate_enabled = bool(self.edr_cfg.get("fanotify_exec_gate_enabled", False))
        self.ignore_routine_kmod_modprobe = bool(self.edr_cfg.get("ignore_routine_kmod_modprobe", True))
        self._root_uid: int = 0
        state_dir = (
            os.path.dirname(
                str(config.get("global", {}).get("state_file") or "/var/lib/sentinel-healer/state.json")
            )
            or "/var/lib/sentinel-healer"
        )
        self.runtime_state_file = str(
            self.edr_cfg.get("runtime_state_file") or os.path.join(state_dir, "edr_runtime.json")
        )

        self.watched_dirs = list(
            self.edr_cfg.get(
                "watched_persistence_paths",
                [
                    "/etc/ssh",
                    "/etc/ssh/sshd_config.d",
                    "/etc/sudoers.d",
                    "/etc/cron.d",
                    "/var/spool/cron/crontabs",
                    "/etc/systemd/system",
                    "/etc/pam.d",
                    "/root/.ssh",
                ],
            )
        )
        self.watched_temp_dirs = list(
            self.edr_cfg.get("watched_temp_paths", ["/tmp", "/var/tmp", "/dev/shm"])
        )
        self.allowed_exec_prefixes = tuple(
            self.edr_cfg.get("allowed_temp_exec_patterns", [])
        )

        self._event_queue: "queue.Queue[Dict[str, Any]]" = queue.Queue(maxsize=2048)
        self._watcher: Optional[LinuxInotifyWatcher] = None
        self._audit_inode: Optional[int] = None
        self._audit_offset: int = 0
        self._audit_initialized: bool = False
        self._realtime_callback: Optional[Callable[[Dict[str, Any]], None]] = None
        self._recent_inotify: Dict[Tuple[str, str], float] = {}
        self._self_write_lock = threading.Lock()
        self._self_write_suppressed: Dict[str, float] = {}
        self._fanotify_gate: Optional[LinuxFanotifyExecGate] = None
        self.auto_revert_paths: set[str] = self._get_auto_revert_paths()
        try:
            self._clamav_uid: Optional[int] = pwd.getpwnam("clamav").pw_uid
        except KeyError:
            self._clamav_uid = None
        apt_uids: set[int] = {0}
        try:
            apt_uids.add(pwd.getpwnam("_apt").pw_uid)
        except KeyError:
            pass
        self._apt_allowed_uids: set[int] = apt_uids

    def _is_apt_key_temp_helper(self, path: str) -> bool:
        """
        Returns True only for genuine apt-key GPG verification wrappers under
        /tmp/apt-key-gpghome.<10alnum>/gpg.<n>.sh owned strictly by root or _apt
        with verified tiny `exec sh ... gpg --keyring ... "$@"` content.
        Prevents `apt-get update` / `unattended-upgrades` from flooding CRITICAL alerts
        while still catching spoofed user-owned or tampered scripts.
        """
        if not path:
            return False
        norm = os.path.normpath(path)
        if not _APT_KEY_GPG_HELPER_RE.fullmatch(norm):
            return False
        if os.path.islink(norm):
            return False
        parent_dir = os.path.dirname(norm)
        try:
            parent_st = os.lstat(parent_dir)
            if (
                not stat.S_ISDIR(parent_st.st_mode)
                or parent_st.st_uid not in self._apt_allowed_uids
                or (parent_st.st_mode & 0o022) != 0
            ):
                return False
        except OSError:
            return False
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(norm, flags)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or st.st_uid not in self._apt_allowed_uids:
                    return False
                if st.st_size <= 0 or st.st_size > 1024:
                    return False
                raw = os.read(fd, 1025)
                if len(raw) > 1024:
                    return False
            finally:
                os.close(fd)
        except OSError:
            return False
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            return False
        lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
        if len(lines) != 2 or lines[0] != "#!/bin/sh":
            return False
        exec_line = lines[1]
        lower_exec = exec_line.lower()
        if any(tok in lower_exec for tok in _APT_KEY_FORBIDDEN_TOKENS):
            return False
        if not exec_line.startswith("exec sh '") or "--keyring '" not in exec_line or not exec_line.endswith('"$@"'):
            return False
        if "gpg" not in lower_exec:
            return False
        return True

    def _is_clamav_temp_staging_file(self, path: str) -> bool:
        """
        Returns True only for genuine non-executable ClamAV scan staging buffers under
        /tmp/clamav-<32hex>.tmp owned strictly by the `clamav` service user (symlink-safe).
        Prevents clamdscan/clamd from self-triggering EDR_TEMP_EXECUTABLE_DROPPED while still
        catching user/root-owned spoofed filenames, +x payloads, or actual temp executions.
        """
        if self._clamav_uid is None or not path:
            return False
        norm = os.path.normpath(path)
        clam_match = _CLAMAV_TMP_PATH_RE.fullmatch(norm)
        if not clam_match:
            return False
        if os.path.islink(norm):
            return False
        # If nested inside /tmp/clamav-<32hex>.tmp/..., ensure the staging parent dir is also clamav-owned
        if clam_match.group("rest"):
            staging_root = clam_match.group("root")
            try:
                root_st = os.lstat(staging_root)
                if not stat.S_ISDIR(root_st.st_mode) or root_st.st_uid != self._clamav_uid:
                    return False
            except OSError:
                return False
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(norm, flags)
            try:
                st = os.fstat(fd)
            finally:
                os.close(fd)
        except OSError:
            return False
        if not stat.S_ISREG(st.st_mode):
            return False
        if st.st_uid != self._clamav_uid:
            return False
        if st.st_mode & 0o111:
            return False
        return True

    def _is_root_temp_build_staging_file(self, path: str) -> bool:
        """
        Returns True only for genuine root-owned OS/kernel build staging files under:
        - /var/tmp/mkinitramfs_<6alnum>/... (Ubuntu update-initramfs ramdisk builder)
        - /tmp/vbox.<digits>/... (VirtualBox DKMS kernel module compilation)
        Verifies the staging root directory is a non-symlink directory owned by root
        without group/world write bits, and the target file is a root-owned regular file.
        Prevents Sentinel from quarantining initrd/libc files during kernel upgrades.
        """
        if not path:
            return False
        norm = os.path.normpath(path)
        build_match = _MKINITRAMFS_TMP_PATH_RE.fullmatch(norm) or _VBOX_DKMS_TMP_PATH_RE.fullmatch(norm)
        if not build_match:
            return False
        staging_root = build_match.group("root")
        if not staging_root or os.path.islink(norm):
            return False
        try:
            root_st = os.lstat(staging_root)
            if (
                not stat.S_ISDIR(root_st.st_mode)
                or root_st.st_uid != self._root_uid
                or (root_st.st_mode & 0o022) != 0
            ):
                return False
        except OSError:
            return False
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(norm, flags)
            try:
                st = os.fstat(fd)
            finally:
                os.close(fd)
        except OSError:
            return False
        if not stat.S_ISREG(st.st_mode) or st.st_uid != self._root_uid:
            return False
        return True

    def _is_pip_uninstall_temp_file(self, path: str) -> bool:
        """
        Returns True only for benign Python console-script entrypoints temporarily moved
        into a strict 0700 /tmp/pip-uninstall-<8alnum>/... rollback directory during
        `pip uninstall` / `pip install --upgrade`. Rejects ELF binaries, world/group
        accessible directories, mismatched owners, and scripts containing shell/network tokens.
        """
        if not path:
            return False
        norm = os.path.normpath(path)
        pip_match = _PIP_UNINSTALL_TMP_PATH_RE.fullmatch(norm)
        if not pip_match or os.path.islink(norm):
            return False
        staging_root = pip_match.group("root")
        try:
            root_st = os.lstat(staging_root)
            if not stat.S_ISDIR(root_st.st_mode) or (root_st.st_mode & 0o077) != 0:
                return False
        except OSError:
            return False
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(norm, flags)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or st.st_uid != root_st.st_uid:
                    return False
                if st.st_size <= 0 or st.st_size > 2048:
                    return False
                raw = os.read(fd, 2049)
                if len(raw) > 2048 or raw.startswith(b"\x7fELF"):
                    return False
            finally:
                os.close(fd)
        except OSError:
            return False
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            return False
        lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
        if not lines or not lines[0].startswith("#!") or "python" not in lines[0].lower():
            return False
        lower_text = text.lower()
        if any(tok in lower_text for tok in _PIP_SCRIPT_FORBIDDEN_TOKENS):
            return False
        return "sys.exit(" in text

    def set_realtime_callback(self, callback: Callable[[Dict[str, Any]], None]) -> None:
        """Registers a callback invoked immediately when a high-priority inotify event fires."""
        self._realtime_callback = callback

    def suppress_self_write(self, path: str, ttl_seconds: float = 10.0) -> None:
        """
        Temporarily suppresses Sentinel-generated inotify and child-process auditd
        alerts for a path while Sentinel itself restores that file from the vault.
        """
        if not path:
            return
        norm = os.path.normpath(path)
        deadline = time.monotonic() + max(0.5, float(ttl_seconds))
        with self._self_write_lock:
            now = time.monotonic()
            if len(self._self_write_suppressed) > 256:
                self._self_write_suppressed = {k: v for k, v in self._self_write_suppressed.items() if v > now}
            self._self_write_suppressed[norm] = max(self._self_write_suppressed.get(norm, 0.0), deadline)

    def _is_self_write_suppressed(self, path: str) -> bool:
        if not path:
            return False
        norm = os.path.normpath(path)
        now = time.monotonic()
        with self._self_write_lock:
            deadline = self._self_write_suppressed.get(norm)
            if deadline is None:
                return False
            if now <= deadline:
                return True
            self._self_write_suppressed.pop(norm, None)
            return False

    def _write_runtime_state(self, active: bool, watches: int) -> None:
        if not self.runtime_state_file:
            return
        try:
            parent = os.path.dirname(self.runtime_state_file)
            if parent:
                os.makedirs(parent, mode=0o700, exist_ok=True)
            atomic_write_json(
                self.runtime_state_file,
                {
                    "pid": os.getpid(),
                    "inotify_active": bool(active),
                    "inotify_watches": int(watches),
                    "updated_at": round(time.time(), 3),
                },
                mode=0o600,
            )
        except OSError:
            pass

    def _read_live_daemon_runtime_state(self) -> Optional[Dict[str, Any]]:
        if not self.runtime_state_file or not os.path.isfile(self.runtime_state_file):
            return None
        try:
            with open(self.runtime_state_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                return None
            pid = int(data.get("pid") or 0)
            if pid <= 1 or not os.path.isdir(f"/proc/{pid}"):
                return None
            return data
        except Exception:
            return None

    def start_realtime_watcher(self, extra_files: Optional[List[str]] = None) -> bool:
        if not self.enabled or not self.realtime_inotify_enabled:
            return False
        watch_targets: List[str] = []
        for p in list(self.watched_dirs) + list(extra_files or []):
            if os.path.exists(p) and p not in watch_targets:
                watch_targets.append(p)
        temp_targets = [p for p in self.watched_temp_dirs if os.path.isdir(p)]

        self._watcher = LinuxInotifyWatcher(self.logger, self._handle_inotify_event)
        started = self._watcher.start(watch_targets, temp_paths=temp_targets)
        if self.fanotify_exec_gate_enabled:
            self._fanotify_gate = LinuxFanotifyExecGate(self.logger, self.evaluate_fanotify_exec)
            self._fanotify_gate.start(mount_paths=temp_targets or list(self.watched_temp_dirs))
        if started:
            self._write_runtime_state(True, self._watcher.watch_count)
        return started

    def stop_realtime_watcher(self) -> None:
        if self._fanotify_gate:
            self._fanotify_gate.stop()
            self._fanotify_gate = None
        if self._watcher:
            self._watcher.stop()
            self._write_runtime_state(False, 0)

    def evaluate_fanotify_exec(self, target_path: str, pid: int = 0) -> Tuple[bool, str]:
        """
        Pre-execution policy evaluator for LinuxFanotifyExecGate.
        Returns `(True, "allow")` or `(False, reason)` and queues a critical
        `EDR_FANOTIFY_EXEC_BLOCKED` finding when denying untrusted temp execution.
        """
        norm = os.path.normpath(target_path)
        if not any(norm.startswith(tp) for tp in SUSPICIOUS_TEMP_PREFIXES):
            return True, "outside_temp_staging"
        if (
            self._matches_allowed_exec(norm)
            or self._is_apt_key_temp_helper(norm)
            or self._is_clamav_temp_staging_file(norm)
            or self._is_root_temp_build_staging_file(norm)
            or self._is_pip_uninstall_temp_file(norm)
        ):
            return True, "allowlisted_temp_helper"
        finding = {
            "source": "kernel_edr_fanotify",
            "severity": "critical",
            "code": "EDR_FANOTIFY_EXEC_BLOCKED",
            "component": f"edr_fanotify:{norm}",
            "description": f"Blocked pre-execution attempt from temp staging path '{norm}' (pid={pid})",
            "suggested_action": "quarantine_local_file",
            "file_path": norm,
            "pid": str(pid),
        }
        self._event_queue.put(finding)
        if self._realtime_callback:
            try:
                self._realtime_callback(finding)
            except Exception:
                pass
        return False, "blocked_untrusted_temp_exec"

    def get_status(self) -> Dict[str, Any]:
        in_proc_active = bool(self._watcher and self._watcher.watch_count > 0)
        in_proc_watches = self._watcher.watch_count if self._watcher else 0
        inotify_active = in_proc_active
        inotify_watches = in_proc_watches
        if not in_proc_active:
            rt = self._read_live_daemon_runtime_state()
            if rt and rt.get("inotify_active"):
                inotify_active = True
                inotify_watches = int(rt.get("inotify_watches") or 0)
        return {
            "enabled": self.enabled,
            "inotify_active": inotify_active,
            "inotify_watches": inotify_watches,
            "audit_log_present": os.path.isfile(self.audit_log_path),
            "audit_rules_installed": os.path.isfile(self.rules_file),
            "fanotify_gate_active": bool(self._fanotify_gate and self._fanotify_gate.active),
            "queued_realtime_events": self._event_queue.qsize(),
        }

    def _is_elf_or_script_executable(self, path: str) -> bool:
        if os.path.islink(path) or not os.path.isfile(path):
            return False
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(path, flags)
            try:
                st = os.fstat(fd)
                head = os.read(fd, 18)
            finally:
                os.close(fd)
        except OSError:
            return False

        # Real ELF binary/shared object dropped into temp staging (with or without +x).
        # Skip non-executable ELF core dumps (ET_CORE, e_type == 4) such as Ubuntu Apport
        # crash dumps (/tmp/apport_core_*), which start with \x7fELF but cannot be executed.
        if head[:4] == b"\x7fELF":
            if len(head) >= 18 and (st.st_mode & 0o111) == 0:
                ei_data = head[5]
                if ei_data in (1, 2):
                    e_type = struct.unpack("<H" if ei_data == 1 else ">H", head[16:18])[0]
                    if e_type == 4:
                        return False
            return True

        basename = os.path.basename(path).lower()
        # Real shebang script (skip disabled git *.sample hook templates)
        if head.startswith(b"#!"):
            return not basename.endswith(".sample")

        # Require an executable script/binary extension when only +x mode bits are set
        # so non-executable POSIX shm data (e.g. Steam /dev/shm/u1000-Shm_*) or unpacked
        # JSON/CSS/GPG files with 0755 permissions are not falsely quarantined.
        if st.st_mode & 0o111:
            return basename.endswith(EXECUTABLE_SCRIPT_EXTENSIONS)

        return False

    def _matches_allowed_exec(self, path: str) -> bool:
        if not self.allowed_exec_prefixes:
            return False
        try:
            norm = os.path.realpath(path)
        except OSError:
            norm = os.path.normpath(path)
        for pref in self.allowed_exec_prefixes:
            try:
                pref_norm = os.path.realpath(pref) if os.path.exists(pref) else os.path.normpath(pref)
            except OSError:
                pref_norm = pref
            if norm.startswith(pref_norm):
                return True
        return False

    @staticmethod
    def _is_critical_persistence_path(path: str) -> bool:
        if not path or not path.startswith("/"):
            return False
        norm = os.path.normpath(path)
        if ".." in norm.split("/"):
            return False
        if norm in CRITICAL_PERSISTENCE_ALLOWLIST:
            return True
        return any(norm.startswith(pref) and len(norm) > len(pref) for pref in CRITICAL_PERSISTENCE_PREFIXES)

    def _get_auto_revert_paths(self) -> set[str]:
        """
        Computes auto-revertable paths dynamically from configured `watched_files`
        (or `monitored_files`) intersected with the critical persistence allowlist.
        """
        fi_cfg = self.config.get("local_sentinel", {}).get("file_integrity", {})
        configured = list(fi_cfg.get("watched_files") or fi_cfg.get("monitored_files") or [])
        allowed: set[str] = set()
        for raw_path in configured:
            s = str(raw_path or "").strip()
            if not s or not s.startswith("/"):
                continue
            norm = os.path.normpath(s)
            if self._is_critical_persistence_path(norm):
                allowed.add(norm)
        return allowed

    def _handle_inotify_event(self, event: Dict[str, Any]) -> None:
        path = event["path"]
        base_path = event["base_path"]
        mask = event["mask"]
        is_temp = bool(event.get("is_temp")) or (base_path in self.watched_temp_dirs)
        name = event.get("name", "")

        finding: Optional[Dict[str, Any]] = None
        if is_temp:
            # In temp staging dirs (including hidden dotfiles like /tmp/.payload and subdirs),
            # alert on dropped ELF binaries, shebang scripts, or chmod +x (IN_ATTRIB)
            if (
                not event["is_dir"]
                and (mask & (IN_CLOSE_WRITE | IN_ATTRIB | IN_MOVED_TO))
                and not self._is_clamav_temp_staging_file(path)
                and not self._is_apt_key_temp_helper(path)
                and not self._is_root_temp_build_staging_file(path)
                and not self._is_pip_uninstall_temp_file(path)
                and self._is_elf_or_script_executable(path)
            ):
                if not self._matches_allowed_exec(path):
                    finding = {
                        "domain": "kernel_edr",
                        "component": f"edr_inotify:{path}",
                        "severity": "critical",
                        "code": "EDR_TEMP_EXECUTABLE_DROPPED",
                        "description": f"Real-time inotify detected executable/ELF dropped in temp path: {path}",
                        "remediation_action": "quarantine_local_file",
                        "metadata": {"file_path": path, "base_path": base_path, "source": "inotify", "is_temp_execution": True},
                    }
        else:
            # Ignore Sentinel's own active vault restorations to prevent self-triggering loops
            if self._is_self_write_suppressed(path):
                return
            # Ignore only known editor/package-manager/systemd atomic staging artifacts in persistence dirs
            # (never ignore hidden dotfiles like authorized_keys or real persistence targets)
            is_transient_staging = (
                name.endswith((".swp", ".swx", "~", ".dpkg-new", ".dpkg-tmp", ".dpkg-old", ".dpkg-dist"))
                or name.startswith(".#")
            )
            if is_transient_staging and not name.startswith("authorized_keys"):
                return
            # Ignore genuine snapd auto-generated units (verified service & squashfs mount units),
            # as well as snapd removing old revision units during routine Snap refreshes
            if is_snap_managed_unit(path):
                return
            # Recognize genuine, untampered Sentinel Suite companion units (e.g. sentinel-console-bridge)
            # while still alerting immediately if the unit is modified with an unauthorized ExecStart/symlink.
            if is_verified_sentinel_companion_unit(path):
                self.logger.info(f"Kernel EDR recognized verified Sentinel Suite companion unit: {path}")
                return
            if (
                base_path == "/etc/systemd/system"
                and (mask & IN_DELETE)
                and not os.path.exists(path)
                and _SNAP_SYSTEMD_UNIT_NAME_RE.fullmatch(name)
            ):
                return
            auto_revert = bool(
                self.config.get("local_sentinel", {})
                .get("file_integrity", {})
                .get("auto_revert_unauthorized_changes", True)
            )
            norm_path = os.path.normpath(path)
            auto_revert_paths = self._get_auto_revert_paths()
            action = (
                "restore_from_vault"
                if (auto_revert and norm_path in auto_revert_paths)
                else "investigate_edr_event"
            )
            finding = {
                "domain": "kernel_edr",
                "component": f"edr_inotify:{path}",
                "severity": "high",
                "code": "EDR_PERSISTENCE_MODIFIED_REALTIME",
                "description": f"Real-time inotify detected modification in protected persistence path: {path}",
                "remediation_action": action,
                "metadata": {"file_path": path, "base_path": base_path, "mask": mask, "source": "inotify"},
            }

        if finding:
            now = time.time()
            debounce_key = (finding["component"], finding["code"])
            last_ts = self._recent_inotify.get(debounce_key, 0.0)
            if (now - last_ts) < 2.0:
                return
            if len(self._recent_inotify) > 1024:
                self._recent_inotify = {k: ts for k, ts in self._recent_inotify.items() if (now - ts) < 60.0}
            self._recent_inotify[debounce_key] = now
            try:
                self._event_queue.put_nowait(finding)
            except queue.Full:
                pass
            if self._realtime_callback:
                try:
                    self._realtime_callback(finding)
                except Exception:
                    pass

    def drain_realtime_findings(self) -> List[Dict[str, Any]]:
        """Drains accumulated real-time inotify findings (deduplicated by path+code)."""
        seen = set()
        findings: List[Dict[str, Any]] = []
        while True:
            try:
                item = self._event_queue.get_nowait()
            except queue.Empty:
                break
            key = (item["component"], item["code"])
            if key not in seen:
                seen.add(key)
                findings.append(item)
        return findings

    def parse_audit_lines(self, lines: List[str]) -> List[Dict[str, Any]]:
        """
        Groups raw kernel auditd lines by audit event ID and extracts EDR detections:
        - Short-lived binaries or scripts executed from /tmp, /dev/shm, /var/tmp
        - Fileless memfd_create executions
        - Reverse-shell / curl|sh / base64|sh command lines
        - Unauthorized kernel module loads (sentinel_kmod)
        - Persistence or identity file writes (sentinel_persistence / sentinel_identity)
        - Process injection via ptrace / process_vm_writev (sentinel_inject)
        """
        grouped: Dict[str, Dict[str, Any]] = {}
        dropped_events = 0
        for line in lines:
            m = _AUDIT_MSG_RE.search(line)
            if not m:
                continue
            rec_type, ts_str, event_id, body = m.groups()
            if event_id not in grouped:
                if len(grouped) >= self.max_events_per_poll:
                    dropped_events += 1
                    continue
                grouped[event_id] = {"timestamp": ts_str, "records": {}, "paths": []}
            kv: Dict[str, str] = {}
            for k, qv, uv in _AUDIT_KV_RE.findall(body):
                kv[k] = qv if qv != "" else uv

            bucket = grouped[event_id]
            bucket["records"][rec_type] = kv
            if rec_type == "PATH" and kv.get("name") and len(bucket["paths"]) < 64:
                bucket["paths"].append(kv["name"])

        if dropped_events and self.logger:
            self.logger.warning(
                f"KernelEDR: audit burst exceeded max_events_per_poll={self.max_events_per_poll}; "
                f"dropped {dropped_events} excess event records."
            )

        findings: List[Dict[str, Any]] = []
        seen_keys = set()
        my_pid_str = str(os.getpid())

        for event_id, data in grouped.items():
            recs = data["records"]
            syscall = recs.get("SYSCALL", {})
            key = syscall.get("key", "")
            exe = syscall.get("exe", "")
            comm = syscall.get("comm", "unknown")
            pid = syscall.get("pid", "")
            ppid = syscall.get("ppid", "")
            uid = syscall.get("uid", "")
            auid = syscall.get("auid", "")
            cwd = recs.get("CWD", {}).get("cwd", "")

            # Reconstruct full command line from EXECVE or PROCTITLE
            cmdline_parts: List[str] = []
            if "EXECVE" in recs:
                ev = recs["EXECVE"]
                argc = int(ev.get("argc", "0")) if ev.get("argc", "0").isdigit() else 0
                for idx in range(argc):
                    arg_val = ev.get(f"a{idx}")
                    if arg_val is not None:
                        cmdline_parts.append(decode_audit_arg(arg_val))
            elif "PROCTITLE" in recs:
                pt = decode_audit_arg(recs["PROCTITLE"].get("proctitle", ""))
                if pt:
                    cmdline_parts.append(pt)
            cmdline = " ".join(cmdline_parts).strip()

            def _emit(severity: str, code: str, component: str, desc: str, action: Optional[str], extra: Dict[str, Any]) -> None:
                dedup = (code, component)
                if dedup in seen_keys:
                    return
                seen_keys.add(dedup)
                findings.append(
                    {
                        "domain": "kernel_edr",
                        "component": component,
                        "severity": severity,
                        "code": code,
                        "description": desc,
                        "remediation_action": action,
                        "metadata": {
                            "audit_event_id": event_id,
                            "pid": int(pid) if pid.isdigit() else None,
                            "uid": uid,
                            "auid": auid,
                            "comm": comm,
                            "exe": exe,
                            "cmdline": cmdline[:500],
                            "source": "auditd",
                            **extra,
                        },
                    }
                )

            # 1. Fileless memfd execution (actual execve/execveat of a memfd target, NOT benign memfd_create IPC/SHM)
            if exe.startswith("memfd:") or "/memfd:" in exe:
                _emit(
                    "critical",
                    "EDR_FILELESS_MEMFD_EXEC",
                    f"edr_audit:memfd:{comm}",
                    f"Kernel auditd caught fileless memfd execution: exe='{exe}', comm='{comm}', pid={pid}, uid={uid}",
                    "contain_process" if pid.isdigit() else None,
                    {"exe_path": exe, "is_temp_execution": False, "is_fileless": True},
                )

            # 2. Direct execution from temp paths (/tmp, /dev/shm, /var/tmp)
            if any(exe.startswith(tp) for tp in SUSPICIOUS_TEMP_PREFIXES):
                if not self._matches_allowed_exec(exe) and not self._is_apt_key_temp_helper(exe):
                    safe_temp, resolved_exe = is_safe_path_within(exe, SUSPICIOUS_TEMP_ROOTS, reject_symlink=True)
                    action = "contain_process" if pid.isdigit() else ("quarantine_local_file" if safe_temp else None)
                    _emit(
                        "critical",
                        "EDR_AUDIT_TEMP_EXEC",
                        f"edr_audit:exec:{exe}",
                        f"Kernel auditd caught execution from temp directory: '{exe}' (comm='{comm}', pid={pid}, uid={uid})",
                        action,
                        {"exe_path": resolved_exe or exe, "file_path": resolved_exe or exe, "is_temp_execution": safe_temp},
                    )

            # 3. Interpreted script executed from temp path (including via `env python3 /tmp/x.py`)
            exe_base = os.path.basename(exe) if exe else comm
            tokens = cmdline_parts if len(cmdline_parts) > 1 else cmdline.split()
            effective_interp = exe_base
            search_tokens = tokens[1:]
            if exe_base == "env" and search_tokens:
                for i, tok in enumerate(search_tokens):
                    if tok.startswith("-") or "=" in tok:
                        continue
                    effective_interp = os.path.basename(tok)
                    search_tokens = search_tokens[i + 1 :]
                    break

            if effective_interp in INTERPRETER_BASENAMES and search_tokens:
                script_arg = extract_interpreter_script_arg(search_tokens)
                temp_arg = (
                    script_arg
                    if (script_arg and any(script_arg.startswith(tp) for tp in SUSPICIOUS_TEMP_PREFIXES))
                    else None
                )
                if (
                    temp_arg
                    and not self._matches_allowed_exec(temp_arg)
                    and not self._is_apt_key_temp_helper(temp_arg)
                    and not os.path.isdir(temp_arg)
                ):
                    # Verify resolved path is strictly inside temp dirs (prevents /tmp/../etc/passwd traversal!)
                    is_in_temp, resolved_arg = is_safe_path_within(temp_arg, SUSPICIOUS_TEMP_ROOTS, reject_symlink=True)
                    can_quarantine = is_in_temp and os.path.isfile(resolved_arg)
                    _emit(
                        "critical",
                        "EDR_AUDIT_TEMP_SCRIPT_EXEC",
                        f"edr_audit:script:{resolved_arg if is_in_temp else temp_arg}",
                        f"Kernel auditd caught interpreter '{effective_interp}' executing temp script '{temp_arg}' (pid={pid}, uid={uid})",
                        "quarantine_local_file" if can_quarantine else None,
                        {
                            "file_path": resolved_arg if is_in_temp else temp_arg,
                            "interpreter": effective_interp,
                            "is_temp_execution": is_in_temp,
                        },
                    )

            # 4. Suspicious shell cradle / reverse-shell exec patterns
            if cmdline and any(pat.search(cmdline) for pat in PIPE_SHELL_PATTERNS):
                _emit(
                    "critical",
                    "EDR_SUSPICIOUS_SHELL_CRADLE",
                    f"edr_audit:cradle:{comm}:{event_id}",
                    f"Kernel auditd caught suspicious download/reverse-shell command (pid={pid}, uid={uid}): {cmdline[:240]}",
                    None,
                    {},
                )

            # 4b. Anti-forensic & defense-evasion commands in execve telemetry
            if key == "sentinel_exec" and pid != my_pid_str and not (ppid == my_pid_str and uid == "0"):
                exe_name = os.path.basename(exe) if exe else comm
                lower_cmd = cmdline.lower()
                is_antiforensic_cmd = (
                    (exe_name == "auditctl" and (" -d" in lower_cmd or lower_cmd.endswith(" -d") or " -e 0" in lower_cmd))
                    or (exe_name == "ufw" and " disable" in lower_cmd)
                    or (
                        exe_name == "systemctl"
                        and any(act in lower_cmd for act in (" stop ", " disable ", " mask "))
                        and any(svc in lower_cmd for svc in ("sentinel-healer", "auditd"))
                    )
                    or (exe_name == "shred" and ("/var/log/" in lower_cmd or "forensic_ledger" in lower_cmd))
                )
                if is_antiforensic_cmd:
                    _emit(
                        "critical",
                        "EDR_ANTIFORENSIC_TAMPERING",
                        f"edr_audit:antiforensic:{exe_name}",
                        f"Anti-forensic / defense-evasion command detected: '{cmdline[:160]}' (exe='{exe}', pid={pid}, uid={uid})",
                        None,
                        {},
                    )

            # 5. Kernel module tampering (suppress routine root modprobe finit/delete_module
            # from /usr/bin/kmod without custom paths; always alert on insmod, init_module,
            # non-kmod binaries, non-root attempts, or custom directory arguments)
            if key == "sentinel_kmod":
                syscall_nr = str(syscall.get("syscall", ""))
                cmdline_lower = cmdline.lower()
                extra_args = " ".join(cmdline_parts[1:]) if len(cmdline_parts) > 1 else ""
                has_suspicious_modprobe_args = (
                    " -d " in f" {cmdline_lower} "
                    or "--dirname" in cmdline_lower
                    or ".." in cmdline
                    or "/" in extra_args
                )
                is_routine_root_modprobe = (
                    self.ignore_routine_kmod_modprobe
                    and comm == "modprobe"
                    and exe in ("/usr/bin/kmod", "/bin/kmod")
                    and uid == "0"
                    and syscall_nr in _KMOD_ROUTINE_SYSCALLS
                    and not has_suspicious_modprobe_args
                )
                if not is_routine_root_modprobe:
                    _emit(
                        "critical",
                        "EDR_KERNEL_MODULE_ACTIVITY",
                        f"edr_audit:kmod:{comm}",
                        f"Kernel module syscall invoked by '{comm}' (exe='{exe}', pid={pid}, uid={uid})",
                        None,
                        {},
                    )

            # 6. Process injection (ptrace / process_vm_writev)
            if key == "sentinel_inject":
                _emit(
                    "high",
                    "EDR_PROCESS_INJECTION_PTRACE",
                    f"edr_audit:ptrace:{comm}",
                    f"Suspicious process injection syscall by '{comm}' (exe='{exe}', pid={pid}, uid={uid})",
                    None,
                    {},
                )

            # 7. Persistence, identity, anti-forensic, or Sentinel self-defense tamper writes
            if key in ("sentinel_persistence", "sentinel_identity", "sentinel_selfdefense", "sentinel_antiforensic"):
                # Filter out Linux auditd `(null)` anonymous unlink/rename PATH records
                real_paths = [p for p in data["paths"] if p and p != "(null)"]
                if not real_paths:
                    if key == "sentinel_persistence" and exe == "/usr/lib/snapd/snapd" and uid == "0":
                        continue
                    raw_target = key
                else:
                    raw_target = real_paths[-1]
                if raw_target and not raw_target.startswith("/") and cwd:
                    target_path = os.path.normpath(os.path.join(cwd, raw_target))
                else:
                    target_path = raw_target

                # Do NOT trust spoofable `comm == "sentinel-healer"`; only ignore our own daemon PID
                # Also skip dpkg/snapd/systemd transient atomic staging filenames (real target file write is still audited)
                target_base = os.path.basename(target_path)
                is_transient_staging = (
                    target_base.endswith((".dpkg-new", ".dpkg-tmp", ".dpkg-old", ".dpkg-dist", "~"))
                    or target_base.startswith(".#")
                )
                is_self_daemon = (pid == my_pid_str)
                # Suppress Sentinel's own direct child remediation processes (e.g. cp/gnucp restoring from vault)
                # using kernel-enforced ppid == our daemon PID + active self-write suppression window.
                is_self_child_remediation = (
                    ppid == my_pid_str
                    and uid == "0"
                    and self._is_self_write_suppressed(target_path)
                )
                # Genuine root-owned snapd managing snap mount/service/timer/socket units under /etc/systemd/system
                is_genuine_snapd_unit_op = (
                    key == "sentinel_persistence"
                    and exe == "/usr/lib/snapd/snapd"
                    and uid == "0"
                    and (
                        target_path == "/etc/systemd/system"
                        or (
                            os.path.dirname(target_path) == "/etc/systemd/system"
                            and bool(_SNAP_SYSTEMD_UNIT_NAME_RE.fullmatch(target_base))
                            and (not os.path.exists(target_path) or is_snap_managed_unit(target_path))
                        )
                    )
                )
                is_failed_pycache_write = (
                    key == "sentinel_selfdefense"
                    and syscall.get("success") == "no"
                    and target_path.startswith("/opt/sentinel-healer/sentinel_modules/__pycache__")
                    and comm.startswith("python")
                )
                is_legit_antiforensic_owner = (
                    key == "sentinel_antiforensic"
                    and uid == "0"
                    and (
                        exe in ("/usr/sbin/auditd", "/sbin/auditd", "/usr/sbin/augenrules")
                        or (ppid == my_pid_str and target_path.startswith("/etc/ufw"))
                    )
                )
                if (
                    not is_self_daemon
                    and not is_self_child_remediation
                    and not is_transient_staging
                    and not is_genuine_snapd_unit_op
                    and not is_failed_pycache_write
                    and not is_legit_antiforensic_owner
                    and not (key == "sentinel_persistence" and is_snap_managed_unit(target_path))
                    and not target_path.startswith("/var/lib/sentinel-healer")
                ):
                    if key == "sentinel_identity":
                        sev, code = "critical", "EDR_IDENTITY_FILE_MODIFIED"
                    elif key == "sentinel_selfdefense":
                        sev, code = "critical", "EDR_SENTINEL_TAMPERING"
                    elif key == "sentinel_antiforensic":
                        sev, code = "high", "EDR_ANTIFORENSIC_TAMPERING"
                    else:
                        sev, code = "high", "EDR_PERSISTENCE_WRITE"
                    _emit(
                        sev,
                        code,
                        f"edr_audit:path:{target_path}",
                        f"Kernel auditd logged write to sensitive path '{target_path}' by '{comm}' (exe='{exe}', uid={uid})",
                        None,
                        {"file_path": target_path},
                    )

        return findings

    def poll_audit_log(self) -> List[Dict[str, Any]]:
        """
        Incrementally reads new lines from /var/log/audit/audit.log using inode+offset tracking.
        On the very first cycle, seeks to end-of-file so historical pre-boot logs do not flood alerts.
        """
        if not self.enabled or not os.path.isfile(self.audit_log_path):
            return []

        try:
            st = os.stat(self.audit_log_path)
        except OSError:
            return []

        # Handle log rotation or first-time initialization
        if not self._audit_initialized:
            self._audit_inode = st.st_ino
            self._audit_offset = st.st_size
            self._audit_initialized = True
            return []

        if self._audit_inode != st.st_ino or st.st_size < self._audit_offset:
            self._audit_inode = st.st_ino
            self._audit_offset = 0

        if st.st_size == self._audit_offset:
            return []

        lines: List[str] = []
        try:
            with open(self.audit_log_path, "r", encoding="utf-8", errors="replace") as f:
                f.seek(self._audit_offset)
                for _ in range(self.max_audit_lines_per_cycle):
                    line = f.readline()
                    if not line:
                        break
                    lines.append(line)
                self._audit_offset = f.tell()
        except OSError as exc:
            if self.logger:
                self.logger.debug(f"Unable to read audit log {self.audit_log_path}: {exc}")
            return []

        if not lines:
            return []
        return self.parse_audit_lines(lines)

    def collect_findings(self) -> List[Dict[str, Any]]:
        """Collects all kernel EDR findings from both real-time inotify and auditd."""
        if not self.enabled:
            return []
        findings: List[Dict[str, Any]] = []
        findings.extend(self.drain_realtime_findings())
        findings.extend(self.poll_audit_log())
        return findings
