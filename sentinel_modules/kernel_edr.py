"""
Kernel-Level EDR Engine for Sentinel Stack:
1. Real-time pure-Python Linux `inotify` watcher (via ctypes libc.so.6 — zero pip deps)
   monitoring critical security files, persistence directories, and temp staging paths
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
import os
import queue
import re
import select
import struct
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple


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
IN_ISDIR = 0x40000000
IN_NONBLOCK = 0x00000800
IN_CLOEXEC = 0x00080000

DEFAULT_FILE_MASK = IN_CLOSE_WRITE | IN_ATTRIB | IN_MOVED_TO | IN_CREATE | IN_DELETE | IN_DELETE_SELF | IN_MOVE_SELF
TEMP_STAGING_MASK = IN_CLOSE_WRITE | IN_ATTRIB | IN_MOVED_TO | IN_CREATE

_AUDIT_MSG_RE = re.compile(r"type=(\S+)\s+msg=audit\(([\d.]+):(\d+)\):\s*(.*)")
_AUDIT_KV_RE = re.compile(r'(\w+)=(?:"([^"]*)"|(\S+))')

SUSPICIOUS_TEMP_PREFIXES = ("/tmp/", "/dev/shm/", "/var/tmp/")
PIPE_SHELL_PATTERNS = (
    re.compile(r"\b(curl|wget)\b.*\|\s*(ba)?sh\b", re.IGNORECASE),
    re.compile(r"\bbase64\s+-d\b.*\|\s*(ba)?sh\b", re.IGNORECASE),
    re.compile(r"\bpython3?\s+-c\s+.*(socket|pty\.spawn|exec\(|urllib)", re.IGNORECASE),
    re.compile(r"\b(nc|ncat|netcat)\s+.*-e\s+/(bin/)?(ba)?sh\b", re.IGNORECASE),
    re.compile(r"/dev/tcp/\d+\.\d+\.\d+\.\d+/\d+", re.IGNORECASE),
)
INTERPRETER_BASENAMES = {"sh", "bash", "dash", "zsh", "python", "python3", "perl", "php", "ruby", "node", "awk"}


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

    def _add_watch(self, path: str, mask: int) -> None:
        if not path or not os.path.exists(path) or self._fd < 0 or self._libc is None:
            return
        wd = self._libc.inotify_add_watch(self._fd, path.encode("utf-8"), ctypes.c_uint32(mask))
        if wd >= 0:
            self._wd_to_path[wd] = path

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

        while not self._stop_event.is_set() and self._fd >= 0:
            try:
                readable, _, _ = select.select([self._fd], [], [], 0.5)
                if not readable:
                    continue
                buf = os.read(self._fd, 65536)
                offset = 0
                while offset + header_size <= len(buf):
                    wd, mask, _cookie, name_len = struct.unpack_from(header_fmt, buf, offset)
                    offset += header_size
                    name_bytes = buf[offset : offset + name_len].rstrip(b"\x00")
                    offset += name_len

                    base_path = self._wd_to_path.get(wd)
                    if not base_path:
                        continue
                    name = name_bytes.decode("utf-8", errors="replace")
                    full_path = os.path.join(base_path, name) if name else base_path
                    event = {
                        "path": full_path,
                        "base_path": base_path,
                        "name": name,
                        "mask": mask,
                        "is_dir": bool(mask & IN_ISDIR),
                        "timestamp": time.time(),
                    }
                    try:
                        self.on_event(event)
                    except Exception as exc:
                        if self.logger:
                            self.logger.debug(f"inotify callback error for {full_path}: {exc}")
            except OSError:
                if self._stop_event.is_set():
                    break
                time.sleep(0.25)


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
        self.max_audit_lines_per_cycle = int(self.edr_cfg.get("max_audit_lines_per_cycle", 5000))
        self.realtime_inotify_enabled = bool(self.edr_cfg.get("realtime_inotify", True))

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

    def set_realtime_callback(self, callback: Callable[[Dict[str, Any]], None]) -> None:
        """Registers a callback invoked immediately when a high-priority inotify event fires."""
        self._realtime_callback = callback

    def start_realtime_watcher(self, extra_files: Optional[List[str]] = None) -> bool:
        if not self.enabled or not self.realtime_inotify_enabled:
            return False
        watch_targets: List[str] = []
        for p in list(self.watched_dirs) + list(extra_files or []):
            if os.path.exists(p) and p not in watch_targets:
                watch_targets.append(p)
        temp_targets = [p for p in self.watched_temp_dirs if os.path.isdir(p)]

        self._watcher = LinuxInotifyWatcher(self.logger, self._handle_inotify_event)
        return self._watcher.start(watch_targets, temp_paths=temp_targets)

    def stop_realtime_watcher(self) -> None:
        if self._watcher:
            self._watcher.stop()

    def get_status(self) -> Dict[str, Any]:
        return {
            "enabled": self.enabled,
            "inotify_active": bool(self._watcher and self._watcher.watch_count > 0),
            "inotify_watches": self._watcher.watch_count if self._watcher else 0,
            "audit_log_present": os.path.isfile(self.audit_log_path),
            "audit_rules_installed": os.path.isfile(self.rules_file),
            "queued_realtime_events": self._event_queue.qsize(),
        }

    def _is_elf_or_script_executable(self, path: str) -> bool:
        if not os.path.isfile(path):
            return False
        try:
            st = os.stat(path)
            if st.st_mode & 0o111:
                return True
            with open(path, "rb") as f:
                head = f.read(4)
            return head == b"\x7fELF" or head.startswith(b"#!")
        except OSError:
            return False

    def _handle_inotify_event(self, event: Dict[str, Any]) -> None:
        path = event["path"]
        base_path = event["base_path"]
        mask = event["mask"]

        # Ignore benign editor swap/temp files in persistence dirs
        name = event.get("name", "")
        if name.endswith((".swp", ".swx", "~")) or name.startswith("."):
            if not path.startswith("/root/.ssh"):
                return

        finding: Optional[Dict[str, Any]] = None
        if base_path in self.watched_temp_dirs:
            # In temp staging dirs, alert on dropped ELF binaries, scripts, or chmod +x (IN_ATTRIB)
            if not event["is_dir"] and (mask & (IN_CLOSE_WRITE | IN_ATTRIB | IN_MOVED_TO)) and self._is_elf_or_script_executable(path):
                if not any(path.startswith(pref) for pref in self.allowed_exec_prefixes):
                    finding = {
                        "domain": "kernel_edr",
                        "component": f"edr_inotify:{path}",
                        "severity": "critical",
                        "code": "EDR_TEMP_EXECUTABLE_DROPPED",
                        "description": f"Real-time inotify detected executable/ELF dropped in temp path: {path}",
                        "remediation_action": "quarantine_local_file",
                        "metadata": {"file_path": path, "base_path": base_path, "source": "inotify"},
                    }
        else:
            # Persistence or critical config directory modified in real time
            action = "restore_from_vault" if path in ("/etc/ssh/sshd_config", "/etc/crontab", "/etc/sudoers", "/etc/hosts") else "investigate_edr_event"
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
        - Process injection via ptrace (sentinel_inject)
        """
        grouped: Dict[str, Dict[str, Any]] = {}
        for line in lines:
            m = _AUDIT_MSG_RE.search(line)
            if not m:
                continue
            rec_type, ts_str, event_id, body = m.groups()
            kv: Dict[str, str] = {}
            for k, qv, uv in _AUDIT_KV_RE.findall(body):
                kv[k] = qv if qv != "" else uv

            bucket = grouped.setdefault(event_id, {"timestamp": ts_str, "records": {}, "paths": []})
            bucket["records"][rec_type] = kv
            if rec_type == "PATH" and kv.get("name"):
                bucket["paths"].append(kv["name"])

        findings: List[Dict[str, Any]] = []
        seen_keys = set()

        for event_id, data in grouped.items():
            recs = data["records"]
            syscall = recs.get("SYSCALL", {})
            key = syscall.get("key", "")
            exe = syscall.get("exe", "")
            comm = syscall.get("comm", "unknown")
            pid = syscall.get("pid", "")
            uid = syscall.get("uid", "")
            auid = syscall.get("auid", "")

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

            # 1. Fileless memfd execution
            if exe.startswith("memfd:") or "/memfd:" in exe:
                _emit(
                    "critical",
                    "EDR_FILELESS_MEMFD_EXEC",
                    f"edr_audit:memfd:{comm}",
                    f"Kernel auditd caught fileless memfd execution: exe='{exe}', comm='{comm}', pid={pid}, uid={uid}",
                    "contain_process" if pid.isdigit() else None,
                    {"exe_path": exe, "is_temp_execution": True},
                )
                continue

            # 2. Direct execution from temp paths (/tmp, /dev/shm, /var/tmp)
            if any(exe.startswith(tp) for tp in SUSPICIOUS_TEMP_PREFIXES):
                if not any(exe.startswith(pref) for pref in self.allowed_exec_prefixes):
                    _emit(
                        "critical",
                        "EDR_AUDIT_TEMP_EXEC",
                        f"edr_audit:exec:{exe}",
                        f"Kernel auditd caught execution from temp directory: '{exe}' (comm='{comm}', pid={pid}, uid={uid})",
                        "contain_process" if pid.isdigit() else "quarantine_local_file",
                        {"exe_path": exe, "file_path": exe, "is_temp_execution": True},
                    )
                    continue

            # 3. Interpreted script executed from temp path (e.g. python3 /tmp/drop.py)
            exe_base = os.path.basename(exe) if exe else comm
            if exe_base in INTERPRETER_BASENAMES and cmdline:
                temp_arg = next(
                    (tok for tok in cmdline.split()[1:] if any(tok.startswith(tp) for tp in SUSPICIOUS_TEMP_PREFIXES)),
                    None,
                )
                if temp_arg and not any(temp_arg.startswith(pref) for pref in self.allowed_exec_prefixes):
                    _emit(
                        "critical",
                        "EDR_AUDIT_TEMP_SCRIPT_EXEC",
                        f"edr_audit:script:{temp_arg}",
                        f"Kernel auditd caught interpreter '{exe_base}' executing temp script '{temp_arg}' (pid={pid}, uid={uid})",
                        "quarantine_local_file" if os.path.isfile(temp_arg) else None,
                        {"file_path": temp_arg, "interpreter": exe_base},
                    )

            # 4. Suspicious shell cradle / reverse-shell exec patterns
            if cmdline and any(pat.search(cmdline) for pat in PIPE_SHELL_PATTERNS):
                _emit(
                    "critical",
                    "EDR_SUSPICIOUS_SHELL_CRADLE",
                    f"edr_audit:cradle:{comm}",
                    f"Kernel auditd caught suspicious download/reverse-shell command (pid={pid}, uid={uid}): {cmdline[:240]}",
                    None,
                    {},
                )

            # 5. Kernel module tampering
            if key == "sentinel_kmod":
                _emit(
                    "critical",
                    "EDR_KERNEL_MODULE_ACTIVITY",
                    f"edr_audit:kmod:{comm}",
                    f"Kernel module syscall invoked by '{comm}' (exe='{exe}', pid={pid}, uid={uid})",
                    None,
                    {},
                )

            # 6. Process injection (ptrace)
            if key == "sentinel_inject":
                _emit(
                    "high",
                    "EDR_PROCESS_INJECTION_PTRACE",
                    f"edr_audit:ptrace:{comm}",
                    f"Suspicious ptrace write/attach syscall by '{comm}' (exe='{exe}', pid={pid}, uid={uid})",
                    None,
                    {},
                )

            # 7. Persistence or identity writes
            if key in ("sentinel_persistence", "sentinel_identity"):
                target_path = data["paths"][-1] if data["paths"] else key
                if not target_path.startswith("/var/lib/sentinel-healer") and comm != "sentinel-healer":
                    sev = "critical" if key == "sentinel_identity" else "high"
                    code = "EDR_IDENTITY_FILE_MODIFIED" if key == "sentinel_identity" else "EDR_PERSISTENCE_WRITE"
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
