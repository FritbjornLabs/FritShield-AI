"""
Network & NAS Share Sentinel Engine for Sentinel Stack.
Monitors mounted SMB/NFS shares without hanging on stale network mounts:
- Fast stat/mtime/size baseline + periodic SHA-256 deep hashing
- Suspicious executable/script extension detection
- World-writable (0o002) and locked (0o000 / 0o200) permission audits
- Optional ClamAV malware scanning of new or modified files + chmod 000 quarantine
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import stat
import subprocess
import time
from typing import Any, Callable, Dict, List, Optional, Set, Tuple


class NetworkSentinelEngine:
    """Integrity, permission, and malware guard for mounted SMB/NFS network shares."""

    def __init__(
        self,
        logger: Any,
        config: Dict[str, Any],
        malware_scanner: Optional[Callable[[str, int], Tuple[int, str, str]]] = None,
    ):
        self.logger = logger
        self.config = config
        self.net_cfg = config.get("network_sentinel", {})
        self.enabled = bool(self.net_cfg.get("enabled", False))
        self.scan_interval_cycles = max(1, int(self.net_cfg.get("scan_interval_cycles", 1)))
        self.deep_hash_interval_cycles = max(1, int(self.net_cfg.get("deep_hash_interval_cycles", 12)))
        self.stat_timeout_seconds = max(1, int(self.net_cfg.get("stat_timeout_seconds", 5)))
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
        self._cycle_count = 0

    def _is_mount_responsive(self, mount_point: str) -> bool:
        """Uses a bounded subprocess `stat` so stale NFS/SMB mounts cannot hang the daemon."""
        if not mount_point:
            return False
        try:
            res = subprocess.run(
                ["stat", "-t", mount_point],
                capture_output=True,
                text=True,
                timeout=self.stat_timeout_seconds,
                check=False,
            )
            return res.returncode == 0 and os.path.isdir(mount_point)
        except (subprocess.TimeoutExpired, OSError):
            return False

    def _load_baseline(self) -> Dict[str, Dict[str, Any]]:
        if not os.path.isfile(self.baseline_file):
            return {}
        try:
            with open(self.baseline_file, "r", encoding="utf-8") as f:
                data = json.load(f)
                return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _save_baseline(self, baseline: Dict[str, Dict[str, Any]]) -> None:
        try:
            parent = os.path.dirname(os.path.abspath(self.baseline_file))
            if parent:
                os.makedirs(parent, mode=0o700, exist_ok=True)
            with open(self.baseline_file, "w", encoding="utf-8") as f:
                json.dump(baseline, f, indent=2)
            try:
                os.chmod(self.baseline_file, 0o600)
            except OSError:
                pass
        except OSError as exc:
            if self.logger:
                self.logger.warning(f"NetworkSentinel: Failed to save baseline {self.baseline_file}: {exc}")

    @staticmethod
    def _sha256_file(path: str, max_bytes: int = 50 * 1024 * 1024) -> Optional[str]:
        try:
            if os.path.getsize(path) > max_bytes:
                return None
            h = hashlib.sha256()
            with open(path, "rb") as f:
                while chunk := f.read(65536):
                    h.update(chunk)
            return h.hexdigest()
        except OSError:
            return None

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
        findings: List[Dict[str, Any]] = []

        for target in self.targets:
            name = target.get("name", "unnamed_share")
            mount_point = target.get("mount_point", "")
            watch_subpaths = target.get("watch_subpaths", ["."])
            exclude_patterns = target.get("exclude_patterns", [])

            if not self._is_mount_responsive(mount_point):
                findings.append(
                    {
                        "domain": "network_share",
                        "component": f"netshare:{name}",
                        "severity": "medium",
                        "code": "NETSHARE_UNREACHABLE_OR_STALE",
                        "description": f"Network share '{name}' at '{mount_point}' is not mounted or timed out after {self.stat_timeout_seconds}s.",
                        "remediation_action": None,
                        "metadata": {"share": name, "mount_point": mount_point},
                    }
                )
                continue

            for sub in watch_subpaths:
                root_dir = os.path.normpath(os.path.join(mount_point, sub))
                if not os.path.isdir(root_dir):
                    continue

                for dirpath, _dirnames, filenames in os.walk(root_dir):
                    for fname in filenames:
                        full_path = os.path.join(dirpath, fname)
                        rel_path = os.path.relpath(full_path, mount_point)
                        if self._is_excluded(fname, rel_path, exclude_patterns):
                            continue

                        try:
                            st = os.lstat(full_path)
                        except OSError:
                            continue
                        if not stat.S_ISREG(st.st_mode):
                            continue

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
                            findings.append(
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
                            findings.append(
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
                            findings.append(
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
                        if do_deep_hash or is_new or is_modified:
                            computed = self._sha256_file(full_path)
                            if computed:
                                if (
                                    not is_new
                                    and not is_modified
                                    and prev
                                    and prev.get("sha256")
                                    and prev["sha256"] != computed
                                ):
                                    findings.append(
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
                                current_hash = computed

                        # Malware scan new/modified files when scanner callback is available
                        if self.malware_scan_new_or_modified and self.malware_scanner and (is_new or is_modified):
                            rc, out, _err = self.malware_scanner(full_path, 30)
                            if rc == 1:
                                findings.append(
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

                        updated_baseline[full_path] = {
                            "size": st.st_size,
                            "mtime": int(st.st_mtime),
                            "mode": mode_bits,
                            "sha256": current_hash,
                            "last_seen": int(time.time()),
                        }

        self._save_baseline(updated_baseline)
        return findings
