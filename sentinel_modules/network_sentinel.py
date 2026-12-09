"""
Network & NAS Share Sentinel Engine for Sentinel Stack.
Monitors mounted SMB/NFS shares without hanging on stale network mounts:
- Fast stat/mtime/size baseline + periodic SHA-256 deep hashing
- Suspicious executable/script extension detection
- World-writable (0o002) and locked (0o000 / 0o200) permission audits
- Optional ClamAV malware scanning of new or modified files + chmod 000 quarantine
- Hardened against subpath traversal, TOCTOU symlinks (O_NOFOLLOW), and timestomp baseline poisoning
"""

from __future__ import annotations

import errno
import fnmatch
import hashlib
import json
import os
import re
import stat
import subprocess
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from sentinel_modules.security_utils import atomic_write_json

_STALE_MOUNT_ERRNOS = frozenset(
    {errno.ENOTCONN, errno.EHOSTDOWN, errno.ETIMEDOUT, errno.EIO, getattr(errno, "ESTALE", errno.EIO)}
)
_REMOTE_FUSE_FSTYPES = frozenset(
    {"cifs", "smb3", "smbfs", "nfs", "nfs4", "9p", "davfs", "sshfs", "fuse", "ceph", "glusterfs", "lustre", "afs"}
)
_OCTAL_ESCAPE_RE = re.compile(r"\\([0-7]{3})")


class NetworkSentinelEngine:
    """Integrity, permission, and malware guard for mounted SMB/NFS network shares."""

    def __init__(
        self,
        logger: Any,
        config: Dict[str, Any],
        malware_scanner: Optional[Callable[[str, int], Tuple[int, str, str]]] = None,
        mounts_reader: Optional[Callable[[], Any]] = None,
    ):
        self.logger = logger
        self.config = config
        self.net_cfg = config.get("network_sentinel", {})
        self.enabled = bool(self.net_cfg.get("enabled", False))
        self.scan_interval_cycles = max(1, int(self.net_cfg.get("scan_interval_cycles", 1)))
        self.deep_hash_interval_cycles = max(1, int(self.net_cfg.get("deep_hash_interval_cycles", 12)))
        self.stat_timeout_seconds = max(1, int(self.net_cfg.get("stat_timeout_seconds", 5)))
        self.max_files_per_scan = max(1, int(self.net_cfg.get("max_files_per_scan", 25000)))
        self.max_walk_depth = max(1, int(self.net_cfg.get("max_walk_depth", 16)))
        self.stale_mount_cooldown_seconds = max(0, int(self.net_cfg.get("stale_mount_cooldown_seconds", 900)))
        self.baseline_file = self.net_cfg.get("baseline_file", "/var/lib/sentinel-healer/netdrive_baseline.json")
        self.quarantine_infected = bool(self.net_cfg.get("quarantine_infected", False))
        self.malware_scan_new_or_modified = bool(self.net_cfg.get("malware_scan_new_or_modified", True))
        self.flag_world_writable = bool(self.net_cfg.get("flag_world_writable", True))
        self.flag_locked_permissions = bool(self.net_cfg.get("flag_locked_permissions", True))
        self.suspicious_extensions: Set[str] = {
            ext.lower() for ext in self.net_cfg.get("suspicious_extensions", [".exe", ".scr", ".bat", ".ps1", ".vbs", ".sh", ".php", ".elf"])
        }
        self.targets: List[Dict[str, Any]] = list(self.net_cfg.get("targets", []))
        self.malware_scanner = malware_scanner
        self._mounts_reader = mounts_reader
        self._cycle_count = 0
        self._stale_alert_timestamps: Dict[str, float] = {}

    def _read_mounts(self) -> Dict[str, str]:
        """Reads active mounts from `/proc/self/mounts` (or injected `mounts_reader`)."""
        if self._mounts_reader is not None:
            return self._coerce_mounts_mapping(self._mounts_reader())
        mounts: Dict[str, str] = {}
        try:
            with open("/proc/self/mounts", "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    parts = line.split()
                    if len(parts) >= 3:
                        mp = _OCTAL_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 8)), parts[1])
                        mounts[os.path.normpath(mp)] = parts[2]
        except OSError:
            return {}
        return mounts

    @staticmethod
    def _coerce_mounts_mapping(raw_mounts: Any) -> Dict[str, str]:
        if isinstance(raw_mounts, dict):
            return {os.path.normpath(str(k)): str(v) for k, v in raw_mounts.items()}
        mounts: Dict[str, str] = {}
        if isinstance(raw_mounts, Iterable) and not isinstance(raw_mounts, (str, bytes)):
            for item in raw_mounts:
                if isinstance(item, (tuple, list)) and len(item) >= 2:
                    mounts[os.path.normpath(str(item[0]))] = str(item[1])
                elif isinstance(item, str) and item.strip():
                    mounts[os.path.normpath(item.strip())] = ""
        return mounts

    def _has_active_mount(self, mount_point: str) -> bool:
        """Verifies `/proc/self/mounts` + `os.path.ismount` for `mount_point` or remote/FUSE ancestor."""
        mounts = self._coerce_mounts_mapping(self._read_mounts())
        if not mount_point or not mounts:
            return False
        norm_mp = os.path.normpath(os.path.abspath(mount_point))
        try:
            real_mp = os.path.realpath(norm_mp)
        except OSError:
            return False
        for cand in (norm_mp,) if real_mp == norm_mp else (norm_mp, real_mp):
            if cand in mounts and os.path.ismount(cand):
                return True
            cur = os.path.dirname(cand)
            while cur and cur != "/":
                if cur in mounts and os.path.ismount(cur):
                    ft = mounts.get(cur, "").strip().lower()
                    if ft == "" or ft in _REMOTE_FUSE_FSTYPES or ft.startswith("fuse."):
                        return True
                parent = os.path.dirname(cur)
                if parent == cur:
                    break
                cur = parent
        return False

    def _verify_target_mount(self, target: Dict[str, Any], mount_point: str) -> Tuple[bool, str]:
        needs_mount = (target.get("require_mount") is True) or bool(target.get("protocol"))
        if not self._is_mount_responsive(mount_point):
            return False, f"is not accessible or timed out after {self.stat_timeout_seconds}s"
        if needs_mount and not self._has_active_mount(mount_point):
            return False, "is not backed by an active mount in /proc/self/mounts"
        return True, ""

    def _record_unreachable(
        self, findings: List[Dict[str, Any]], target: Dict[str, Any], name: str, mount_point: str, reason: str
    ) -> None:
        try:
            cooldown = max(0, int(target.get("stale_mount_cooldown_seconds", self.stale_mount_cooldown_seconds)))
        except (TypeError, ValueError):
            cooldown = self.stale_mount_cooldown_seconds
        now = time.time()
        if len(self._stale_alert_timestamps) > 256:
            cutoff = now - max(cooldown, self.stale_mount_cooldown_seconds, 3600)
            self._stale_alert_timestamps = {k: ts for k, ts in self._stale_alert_timestamps.items() if ts >= cutoff}
        share_key = f"{name}:{mount_point}"
        last_ts = self._stale_alert_timestamps.get(share_key)
        if cooldown > 0 and last_ts is not None and (now - last_ts) < cooldown:
            return
        self._stale_alert_timestamps[share_key] = now
        findings.append(
            {
                "domain": "network_share",
                "component": f"netshare:{name}",
                "severity": "medium",
                "code": "NETSHARE_UNREACHABLE_OR_STALE",
                "description": f"Network share '{name}' at '{mount_point}' {reason}.",
                "remediation_action": None,
                "metadata": {"share": name, "mount_point": mount_point},
            }
        )

    def _is_mount_responsive(self, mount_point: str) -> bool:
        """Uses a bounded subprocess `stat` so stale NFS/SMB mounts cannot hang the daemon."""
        if not mount_point:
            return False
        try:
            res = subprocess.run(
                ["stat", "-t", "--", mount_point],
                capture_output=True,
                text=True,
                timeout=self.stat_timeout_seconds,
                check=False,
            )
            return res.returncode == 0 and os.path.isdir(mount_point)
        except (subprocess.TimeoutExpired, OSError):
            return False

    def _load_baseline(self) -> Dict[str, Dict[str, Any]]:
        if os.path.islink(self.baseline_file) or not os.path.isfile(self.baseline_file):
            return {}
        try:
            with open(self.baseline_file, "r", encoding="utf-8") as f:
                data = json.load(f)
                return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _save_baseline(self, baseline: Dict[str, Dict[str, Any]]) -> None:
        if os.path.islink(self.baseline_file):
            return
        try:
            atomic_write_json(self.baseline_file, baseline, mode=0o600)
        except OSError as exc:
            if self.logger:
                self.logger.warning(f"NetworkSentinel: Failed to save baseline {self.baseline_file}: {exc}")

    @staticmethod
    def _read_sha256(path: str, max_bytes: int = 50 * 1024 * 1024) -> Tuple[Optional[str], Optional[int]]:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(path, flags)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
                    return None, None
                h = hashlib.sha256()
                with os.fdopen(fd, "rb") as f:
                    fd = -1  # owned by file object
                    while chunk := f.read(65536):
                        h.update(chunk)
                return h.hexdigest(), None
            finally:
                if fd >= 0:
                    os.close(fd)
        except OSError as exc:
            return None, exc.errno

    @classmethod
    def _sha256_file(cls, path: str, max_bytes: int = 50 * 1024 * 1024) -> Optional[str]:
        digest, _ = cls._read_sha256(path, max_bytes=max_bytes)
        return digest

    @staticmethod
    def _is_excluded(filename: str, rel_path: str, patterns: List[str]) -> bool:
        for pat in patterns:
            if fnmatch.fnmatch(filename, pat) or fnmatch.fnmatch(rel_path, pat):
                return True
        return False

    def run_scan(self) -> List[Dict[str, Any]]:
        if not self.enabled or not self.targets:
            return []

        self._cycle_count += 1
        if (self._cycle_count - 1) % self.scan_interval_cycles != 0:
            return []

        do_deep_hash = ((self._cycle_count - 1) % self.deep_hash_interval_cycles == 0)
        baseline = self._load_baseline()
        baseline_exists = bool(baseline)
        updated_baseline = dict(baseline)
        baseline_changed = False
        findings: List[Dict[str, Any]] = []
        total_files_scanned = 0

        for target in self.targets:
            name = target.get("name", "unnamed_share")
            mount_point = target.get("mount_point", "")
            watch_subpaths = target.get("watch_subpaths", ["."])
            exclude_patterns = target.get("exclude_patterns", [])
            share_key = f"{name}:{mount_point}"

            mount_ok, mount_reason = self._verify_target_mount(target, mount_point)
            if not mount_ok:
                self._record_unreachable(findings, target, name, mount_point, mount_reason)
                continue

            try:
                mount_real = os.path.realpath(mount_point)
            except OSError as exc:
                if exc.errno in _STALE_MOUNT_ERRNOS:
                    self._record_unreachable(findings, target, name, mount_point, f"failed mid-check ({exc})")
                continue

            share_failed = False
            share_drop_reason = ""
            scan_cap_hit = False
            target_updates: Dict[str, Dict[str, Any]] = {}
            target_findings: List[Dict[str, Any]] = []

            def _on_walk_error(exc: OSError) -> None:
                nonlocal share_failed, share_drop_reason
                if exc.errno in _STALE_MOUNT_ERRNOS:
                    share_failed = True
                    share_drop_reason = f"dropped mid-walk ({exc.strerror or exc})"

            for sub in watch_subpaths:
                if share_failed or total_files_scanned >= self.max_files_per_scan:
                    break
                try:
                    root_dir = os.path.realpath(os.path.join(mount_real, sub))
                    if os.path.commonpath([root_dir, mount_real]) != mount_real:
                        if self.logger:
                            self.logger.warning(f"NetworkSentinel: Ignoring subpath '{sub}' escaping mount '{mount_point}'.")
                        continue
                    if not os.path.isdir(root_dir):
                        continue
                except OSError as exc:
                    if exc.errno in _STALE_MOUNT_ERRNOS:
                        share_failed = True
                        share_drop_reason = f"dropped resolving subpath '{sub}' ({exc.strerror or exc})"
                        break
                    continue
                except ValueError:
                    continue

                for dirpath, dirnames, filenames in os.walk(root_dir, followlinks=False, onerror=_on_walk_error):
                    if share_failed:
                        dirnames[:] = []
                        break
                    rel_dir = os.path.relpath(dirpath, root_dir)
                    depth = 0 if rel_dir == "." else rel_dir.count(os.sep) + 1
                    if depth >= self.max_walk_depth:
                        dirnames[:] = []
                    if depth > self.max_walk_depth:
                        continue

                    for fname in filenames:
                        if total_files_scanned >= self.max_files_per_scan:
                            scan_cap_hit = True
                            dirnames[:] = []
                            break
                        full_path = os.path.join(dirpath, fname)
                        rel_path = os.path.relpath(full_path, mount_real)
                        if self._is_excluded(fname, rel_path, exclude_patterns):
                            continue

                        try:
                            st = os.lstat(full_path)
                        except OSError as exc:
                            if exc.errno in _STALE_MOUNT_ERRNOS:
                                share_failed = True
                                share_drop_reason = f"dropped mid-walk on '{rel_path}' ({exc.strerror or exc})"
                                dirnames[:] = []
                                break
                            continue
                        if not stat.S_ISREG(st.st_mode):
                            continue
                        total_files_scanned += 1

                        mode_bits = stat.S_IMODE(st.st_mode)
                        ext = os.path.splitext(fname)[1].lower()
                        prev = baseline.get(full_path)
                        is_new = prev is None
                        is_modified = (
                            not is_new
                            and (prev.get("size") != st.st_size or int(prev.get("mtime", 0)) != int(st.st_mtime))
                        )

                        # Suspicious extension on new/modified file (or initial discovery)
                        if ext in self.suspicious_extensions and (is_new or is_modified or not baseline_exists):
                            target_findings.append(
                                {
                                    "domain": "network_share",
                                    "component": f"netshare:{name}:{rel_path}",
                                    "severity": "high",
                                    "code": "NETSHARE_SUSPICIOUS_EXTENSION",
                                    "description": f"Suspicious executable/script file '{rel_path}' on share '{name}' (ext={ext}, size={st.st_size}).",
                                    "remediation_action": None,
                                    "metadata": {"share": name, "file_path": full_path, "extension": ext},
                                }
                            )

                        # Permission anomalies
                        if self.flag_locked_permissions and mode_bits in (0o000, 0o200):
                            target_findings.append(
                                {
                                    "domain": "network_share",
                                    "component": f"netshare:{name}:{rel_path}",
                                    "severity": "high",
                                    "code": "NETSHARE_LOCKED_PERMISSION_FILE",
                                    "description": f"Locked permission file (mode {oct(mode_bits)}) detected on share '{name}': {rel_path}",
                                    "remediation_action": None,
                                    "metadata": {"share": name, "file_path": full_path, "mode": oct(mode_bits)},
                                }
                            )
                        elif self.flag_world_writable and (mode_bits & 0o002) and ext in self.suspicious_extensions:
                            target_findings.append(
                                {
                                    "domain": "network_share",
                                    "component": f"netshare:{name}:{rel_path}",
                                    "severity": "medium",
                                    "code": "NETSHARE_WORLD_WRITABLE_EXECUTABLE",
                                    "description": f"World-writable script/binary (mode {oct(mode_bits)}) on share '{name}': {rel_path}",
                                    "remediation_action": None,
                                    "metadata": {"share": name, "file_path": full_path, "mode": oct(mode_bits)},
                                }
                            )

                        # Deep SHA-256 tamper check (catches mtime-spoofed modifications!)
                        current_hash: Optional[str] = prev.get("sha256") if prev else None
                        timestomped = False
                        if do_deep_hash or is_new or is_modified:
                            computed, hash_errno = self._read_sha256(full_path)
                            if hash_errno in _STALE_MOUNT_ERRNOS:
                                share_failed = True
                                share_drop_reason = f"dropped hashing '{rel_path}' (errno={hash_errno})"
                                dirnames[:] = []
                                break
                            if computed:
                                if (
                                    not is_new
                                    and not is_modified
                                    and prev
                                    and prev.get("sha256")
                                    and prev["sha256"] != computed
                                ):
                                    timestomped = True
                                    target_findings.append(
                                        {
                                            "domain": "network_share",
                                            "component": f"netshare:{name}:{rel_path}",
                                            "severity": "critical",
                                            "code": "NETSHARE_TIMESTOMPED_TAMPERING",
                                            "description": f"SHA-256 changed without mtime/size change (possible timestomping) on share '{name}': {rel_path}",
                                            "remediation_action": None,
                                            "metadata": {
                                                "share": name,
                                                "file_path": full_path,
                                                "expected_hash": prev["sha256"],
                                                "current_hash": computed,
                                            },
                                        }
                                    )
                                else:
                                    current_hash = computed

                        # Malware scan new/modified files when scanner callback is available
                        if self.malware_scan_new_or_modified and self.malware_scanner and (is_new or is_modified or timestomped):
                            try:
                                rc, out, _err = self.malware_scanner(full_path, 30)
                            except OSError as exc:
                                if exc.errno in _STALE_MOUNT_ERRNOS:
                                    share_failed = True
                                    share_drop_reason = f"dropped during malware scan ({exc.strerror or exc})"
                                    dirnames[:] = []
                                    break
                                rc, out = 0, ""
                            if rc == 1:
                                target_findings.append(
                                    {
                                        "domain": "network_share",
                                        "component": f"netshare:{name}:{rel_path}",
                                        "severity": "critical",
                                        "code": "NETSHARE_MALWARE_DETECTED",
                                        "description": f"ClamAV detected malware on share '{name}': {rel_path} ({out[:200]})",
                                        "remediation_action": "quarantine_local_file" if self.quarantine_infected else None,
                                        "metadata": {"share": name, "file_path": full_path, "scan_output": out[:300]},
                                    }
                                )

                        # Preserve original known-good hash if timestomping was detected so baseline is not poisoned
                        target_updates[full_path] = {
                            "size": st.st_size,
                            "mtime": int(st.st_mtime),
                            "mode": mode_bits,
                            "sha256": prev["sha256"] if (timestomped and prev and prev.get("sha256")) else current_hash,
                            "last_seen": int(time.time()),
                        }

                    if share_failed or scan_cap_hit:
                        break

            if share_failed:
                # Never poison netdrive_baseline.json or emit false deletions from a dropped share
                self._record_unreachable(findings, target, name, mount_point, share_drop_reason or "dropped mid-scan")
                continue

            if scan_cap_hit and self.logger:
                self.logger.warning(
                    f"NetworkSentinel: Reached max_files_per_scan={self.max_files_per_scan} while scanning '{name}'."
                )

            self._stale_alert_timestamps.pop(share_key, None)
            findings.extend(target_findings)
            if target_updates:
                updated_baseline.update(target_updates)
                baseline_changed = True

        if baseline_changed:
            self._save_baseline(updated_baseline)
        return findings
