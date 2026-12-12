"""
Tier 2: Fritnet Host Hive Orchestrator (`fritnet-host-hive`).

Higher-context native AI orchestrator integrated with `sentinel-stack`:
1. Ingests signed `client_telemetry_digest` payloads from Fritnet workstations,
   performs cross-node correlation (shared suspicious hashes, lateral movement,
   synchronized anomalies), and publishes signed `host_rule_broadcast` updates.
2. Orchestrates multi-target deep scanning across local/mounted host drives
   (`NetworkSentinelEngine`), `website-sentinel` (SFTP/HTTP/TLS integrity), and
   remote assigned client targets.
3. Manages the bidirectional `hive_task_delegation` queue to distribute
   non-sensitive analysis tasks to idle Fritnet clients.
4. Logs every rule broadcast and remediation to the SHA-256 `ForensicLedger` and
   exports a zero-touch sanitized JSON snapshot for `FritShield-HUD`.
"""

from __future__ import annotations

import hmac
import json
import os
import secrets
import socket
import sqlite3
import time
import urllib.request
import uuid
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from .fritnet_client_ai import FritnetClientAI
from .hive_protocol import (
    HIVE_SCHEMA_VERSION,
    build_hive_task_delegation,
    build_host_rule_broadcast,
    ensure_node_token,
    sanitize_node_id,
    validate_client_telemetry_digest,
    validate_cloud_escalation_request,
    validate_hive_task_delegation,
    verify_hive_payload,
)
from .ledger import ForensicLedger
from .security_utils import atomic_write_json, parse_strict_json_object, redact_secrets_in_obj, wrap_untrusted_logs

DEFAULT_HIVE_SNAPSHOT_PATH = "/run/sentinel-healer/hive_snapshot.json"
MAX_RING_ITEMS = 100


class FritnetHostHive:
    """Tier-2 Host Hive Orchestrator & Cross-Node Correlator."""

    def __init__(
        self,
        ledger: Optional[ForensicLedger] = None,
        token_dir: Optional[str] = None,
        snapshot_path: str = DEFAULT_HIVE_SNAPSHOT_PATH,
        require_interactive_confirmation: bool = True,
    ) -> None:
        self.hostname = socket.gethostname()
        self.ledger = ledger
        self.token_dir = token_dir
        self.snapshot_path = snapshot_path
        self.require_interactive_confirmation = bool(require_interactive_confirmation)

        self._node_tokens: Dict[str, str] = {}
        self._pairing_codes: Dict[str, Dict[str, Any]] = {}
        self.nodes: Dict[str, Dict[str, Any]] = {}
        self.rule_version: int = 0
        self.suspicious_hashes: Set[str] = set()
        self.blocked_indicators: Set[str] = set()
        self.heuristic_patterns: Set[str] = set()

        # Cross-node correlation tracking
        self._hash_to_nodes: Dict[str, Set[str]] = {}
        self._ip_to_nodes: Dict[str, Set[str]] = {}
        self.correlation_alerts: List[Dict[str, Any]] = []
        self.rule_broadcasts: List[Dict[str, Any]] = []
        self.tasks: Dict[str, Dict[str, Any]] = {}
        self.website_sentinel_feed: Dict[str, Any] = {"status": "idle", "targets": []}
        self.host_drives_summary: Dict[str, Any] = {"status": "idle", "anomalies": []}
        self.clam_scan_summary: Dict[str, Any] = {"status": "idle", "infected": []}
        self.cloud_escalations: List[Dict[str, Any]] = []
        self.remote_targets_feed: List[Dict[str, Any]] = []
        self.auto_clam_on_redflag: bool = False
        self._last_node_clam_epoch: Dict[str, float] = {}
        self._last_node_redflag_clam_epoch: Dict[str, float] = {}

    def register_node(self, node_id: str, token: Optional[str] = None) -> str:
        """Registers a Fritnet client node and returns its `0600` HMAC token."""
        nid = sanitize_node_id(node_id)
        if token:
            self._node_tokens[nid] = token
            return token
        if self.token_dir:
            tok = ensure_node_token(os.path.join(self.token_dir, f"{nid}.token"))
            self._node_tokens[nid] = tok
            return tok
        raise ValueError("Either token or token_dir must be provided to register a node")

    def _get_node_token(self, node_id: str) -> Optional[str]:
        nid = sanitize_node_id(node_id)
        if nid in self._node_tokens:
            return self._node_tokens[nid]
        if self.token_dir:
            path = os.path.join(self.token_dir, f"{nid}.token")
            if os.path.isfile(path):
                tok = ensure_node_token(path)
                self._node_tokens[nid] = tok
                return tok
        return None

    def create_pairing_code(self, node_id: Optional[str] = None, ttl_sec: int = 300) -> str:
        """Creates a single-use, time-limited pairing code for zero-scp node enrollment."""
        raw = secrets.token_hex(6).upper()
        code = f"FRIT-{raw[:4]}-{raw[4:8]}-{raw[8:12]}"
        self._pairing_codes[code] = {
            "node_id": sanitize_node_id(node_id) if node_id else None,
            "expires_at": time.time() + max(30, min(3600, int(ttl_sec))),
        }
        return code

    def redeem_pairing_code(self, pair_code: str, node_id: str) -> Tuple[bool, str, Optional[str]]:
        """
        Verifies and consumes a single-use pairing code in constant time.
        Returns `(ok, message, permanent_0600_token)`.
        """
        submitted = str(pair_code or "").strip().upper()
        if not submitted:
            return False, "Missing pairing code", None

        matched_key: Optional[str] = None
        for key in list(self._pairing_codes.keys()):
            if hmac.compare_digest(submitted, key):
                matched_key = key
                break
        if matched_key is None:
            return False, "Invalid or already-used pairing code", None

        entry = self._pairing_codes.pop(matched_key)
        if time.time() > float(entry["expires_at"]):
            return False, "Pairing code expired", None

        nid = sanitize_node_id(node_id)
        if entry["node_id"] and entry["node_id"] != nid:
            return False, f"Pairing code bound to node '{entry['node_id']}', not '{nid}'", None

        token = self.register_node(nid)
        self._record_ledger(
            "hive_node_paired",
            "info",
            "NODE_PAIRED",
            f"Paired node '{nid}' via single-use pairing code",
            {"node_id": nid},
        )
        return True, f"Paired node {nid}", token

    def _record_ledger(self, event_type: str, severity: str, code: str, description: str, metadata: Dict[str, Any]) -> None:
        if self.ledger is not None:
            self.ledger.append(
                event_type=event_type,
                severity=severity,
                component="fritnet-host-hive",
                code=code,
                description=description,
                metadata=metadata,
            )

    def ingest_client_digest(self, digest: Dict[str, Any]) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
        """
        Verifies and ingests a `client_telemetry_digest`, runs cross-node correlation,
        and returns `(ok, message, optional_host_rule_broadcast)`.
        """
        ok, msg = validate_client_telemetry_digest(digest)
        if not ok:
            return False, msg, None

        nid = sanitize_node_id(digest["node_id"])
        token = self._get_node_token(nid)
        if not token:
            return False, f"Unregistered node_id: {nid}", None
        if not verify_hive_payload(digest, token):
            self._record_ledger(
                "hive_auth_failure",
                "high",
                "INVALID_DIGEST_SIGNATURE",
                f"Rejected client_telemetry_digest with invalid HMAC from {nid}",
                {"node_id": nid, "digest_id": digest.get("digest_id")},
            )
            return False, f"Invalid HMAC signature for node {nid}", None

        now = time.time()
        events = list(digest.get("filtered_events", []))
        self.nodes[nid] = {
            "node_id": nid,
            "hostname": digest.get("hostname", nid),
            "last_seen_epoch": round(now, 3),
            "attestation_score": float(digest.get("attestation_score", 0.0)),
            "inference_mode": digest.get("inference_mode", "deterministic_fallback"),
            "hardware_tier": digest.get("hardware_tier"),
            "active_model": digest.get("active_model"),
            "outbox_queued": int(digest.get("outbox_queued", 0)),
            "noise_filtered_count": int(digest.get("noise_filtered_count", 0)),
            "escalated_count": len(events),
            "resource_metrics": dict(digest.get("resource_metrics", {})),
            "dns_integrity": dict(digest.get("dns_integrity", {})),
            "service_health": dict(digest.get("service_health", {})),
        }

        new_hashes: List[str] = []
        new_ips: List[str] = []

        for ev in events:
            sha = str(ev.get("sha256", "")).lower().strip()
            rip = str(ev.get("remote_ip", "")).strip()
            sev = str(ev.get("severity", "low")).lower()
            if sha:
                nodes_set = self._hash_to_nodes.setdefault(sha, set())
                nodes_set.add(nid)
                if len(nodes_set) >= 2 and sha not in self.suspicious_hashes:
                    new_hashes.append(sha)
                    self._add_correlation_alert(
                        "cross_node_shared_hash",
                        "critical",
                        f"Shared suspicious hash {sha[:16]}... detected across {len(nodes_set)} nodes",
                        sorted(nodes_set),
                        {"sha256": sha},
                    )
                elif sev == "critical" and sha not in self.suspicious_hashes:
                    new_hashes.append(sha)

            if rip:
                ip_nodes = self._ip_to_nodes.setdefault(rip, set())
                ip_nodes.add(nid)
                if len(ip_nodes) >= 2 and rip not in self.blocked_indicators:
                    new_ips.append(rip)
                    self._add_correlation_alert(
                        "cross_node_lateral_or_c2_ip",
                        "high",
                        f"Synchronized anomalous IP {rip} reported across {len(ip_nodes)} nodes",
                        sorted(ip_nodes),
                        {"remote_ip": rip},
                    )

        broadcast: Optional[Dict[str, Any]] = None
        if new_hashes or new_ips:
            broadcast = self.publish_rule_broadcast(
                suspicious_hashes=new_hashes,
                blocked_indicators=new_ips,
                heuristic_patterns=[],
                reason="cross_node_correlation",
            )

        # Red-flag targeted ClamAV orchestration: if client reports high/critical file anomaly,
        # immediately push a targeted one-shot clam_scan task to that workstation (with 120s cooldown).
        redflag_paths: List[str] = []
        has_redflag = False
        for ev in events:
            sev = str(ev.get("severity", "low")).lower()
            ev_type = str(ev.get("type", "")).lower()
            ev_path = str(ev.get("path", "")).strip()
            if sev in ("high", "critical") or ev_type in ("file_anomaly", "high_entropy_binary", "unsigned_script"):
                has_redflag = True
                if ev_path:
                    parent_dir = os.path.dirname(ev_path) or ev_path
                    if parent_dir not in redflag_paths:
                        redflag_paths.append(parent_dir)

        if self.auto_clam_on_redflag and has_redflag and (now - self._last_node_redflag_clam_epoch.get(nid, 0.0) >= 120.0):
            self._last_node_redflag_clam_epoch[nid] = now
            self._last_node_clam_epoch[nid] = now
            scan_targets = redflag_paths[:5] if redflag_paths else ["/tmp", "/var/tmp", "/dev/shm", "~/Downloads"]
            self.enqueue_task(
                "clam_scan",
                {"paths": scan_targets, "trigger": "red_flag", "auto_quarantine": True},
                priority=1,
                max_runtime_sec=180,
                assigned_to=nid,
            )
            self._record_ledger(
                "hive_redflag_clam_push",
                "high",
                "REDFLAG_CLAM_DISPATCHED",
                f"Pushed targeted ClamAV scan to {nid} on red-flag event",
                {"node_id": nid, "paths": scan_targets},
            )

        return True, f"Ingested digest from {nid}", broadcast

    def _add_correlation_alert(
        self,
        alert_type: str,
        severity: str,
        summary: str,
        nodes: List[str],
        metadata: Dict[str, Any],
    ) -> None:
        alert = {
            "alert_id": str(uuid.uuid4()),
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "epoch": round(time.time(), 3),
            "alert_type": alert_type,
            "severity": severity,
            "summary": summary,
            "nodes": nodes,
            "metadata": redact_secrets_in_obj(metadata),
        }
        self.correlation_alerts.append(alert)
        if len(self.correlation_alerts) > MAX_RING_ITEMS:
            self.correlation_alerts = self.correlation_alerts[-MAX_RING_ITEMS:]
        self._record_ledger("hive_correlation", severity, alert_type.upper(), summary, alert)

    def publish_rule_broadcast(
        self,
        *,
        suspicious_hashes: List[str],
        blocked_indicators: List[str],
        heuristic_patterns: List[str],
        reason: str,
        target_nodes: Optional[List[str]] = None,
        signing_node_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Publishes a new signed `host_rule_broadcast` and logs it to `ForensicLedger`."""
        self.rule_version += 1
        self.suspicious_hashes.update(str(h).lower().strip() for h in suspicious_hashes if h)
        self.blocked_indicators.update(str(i).strip() for i in blocked_indicators if i)
        self.heuristic_patterns.update(str(p).strip() for p in heuristic_patterns if p)

        # If a specific signing_node_id is given, sign with its token; otherwise sign with first available or unsigned
        tok = self._get_node_token(signing_node_id) if signing_node_id else None
        if not tok and self._node_tokens:
            tok = next(iter(self._node_tokens.values()))

        broadcast = build_host_rule_broadcast(
            rule_version=self.rule_version,
            suspicious_hashes=sorted(self.suspicious_hashes),
            blocked_indicators=sorted(self.blocked_indicators),
            heuristic_patterns=sorted(self.heuristic_patterns),
            reason=reason,
            target_nodes=target_nodes,
            token=tok,
        )
        self.rule_broadcasts.append(broadcast)
        if len(self.rule_broadcasts) > MAX_RING_ITEMS:
            self.rule_broadcasts = self.rule_broadcasts[-MAX_RING_ITEMS:]

        self._record_ledger(
            "hive_rule_broadcast",
            "info",
            f"RULE_V{self.rule_version}",
            f"Published host_rule_broadcast v{self.rule_version}: {reason}",
            {
                "rule_version": self.rule_version,
                "hashes_count": len(self.suspicious_hashes),
                "indicators_count": len(self.blocked_indicators),
                "require_interactive_confirmation": self.require_interactive_confirmation,
            },
        )
        return broadcast

    def sign_broadcast_for_node(self, broadcast: Dict[str, Any], node_id: str) -> Dict[str, Any]:
        """Signs an existing rule broadcast with a specific node's `0600` token."""
        tok = self._get_node_token(node_id)
        if not tok:
            raise ValueError(f"Unknown node_id: {node_id}")
        return build_host_rule_broadcast(
            rule_version=int(broadcast["rule_version"]),
            suspicious_hashes=list(broadcast["suspicious_hashes"]),
            blocked_indicators=list(broadcast["blocked_indicators"]),
            heuristic_patterns=list(broadcast["heuristic_patterns"]),
            reason=str(broadcast["reason"]),
            target_nodes=list(broadcast.get("target_nodes", ["*"])),
            token=tok,
        )

    def enqueue_task(
        self,
        task_type: str,
        payload: Dict[str, Any],
        priority: int = 5,
        max_runtime_sec: int = 30,
        assigned_to: str = "",
    ) -> Dict[str, Any]:
        """Enqueues a non-sensitive task into the `hive_task_delegation` queue."""
        task = build_hive_task_delegation(
            task_type=task_type,
            payload=payload,
            assigned_to=assigned_to,
            priority=priority,
            max_runtime_sec=max_runtime_sec,
            status="queued",
        )
        self.tasks[task["task_id"]] = task
        return task

    def dispatch_pending_tasks(self) -> List[Dict[str, Any]]:
        """Dispatches queued tasks to idle Fritnet clients (or targeted nodes for operator commands)."""
        idle_nodes = [
            nid for nid, info in self.nodes.items()
            if info.get("resource_metrics", {}).get("idle_for_delegation", False)
        ]
        all_nodes = list(self.nodes.keys())

        dispatched: List[Dict[str, Any]] = []
        queued = sorted(
            (t for t in self.tasks.values() if t["status"] == "queued"),
            key=lambda x: x.get("priority", 5),
        )
        for idx, task in enumerate(queued):
            explicit_target = str(task.get("assigned_to") or "").strip()
            if explicit_target:
                if explicit_target not in self.nodes:
                    continue
                target_nid = explicit_target
            elif int(task.get("priority", 5)) <= 2 and all_nodes:
                target_nid = all_nodes[idx % len(all_nodes)]
            elif idle_nodes:
                target_nid = idle_nodes[idx % len(idle_nodes)]
            else:
                continue

            tok = self._get_node_token(target_nid)
            signed_task = build_hive_task_delegation(
                task_id=task["task_id"],
                task_type=task["task_type"],
                payload=task["payload"],
                assigned_to=target_nid,
                priority=task["priority"],
                max_runtime_sec=task["max_runtime_sec"],
                status="dispatched",
                token=tok,
            )
            self.tasks[task["task_id"]] = signed_task
            dispatched.append(signed_task)
        return dispatched

    @staticmethod
    def enqueue_local_command(db_path: str, target_node: str, task_type: str, payload: Optional[Dict[str, Any]] = None) -> int:
        """Queues an allowlisted Host-to-Workstation command in a local SQLite IPC DB."""
        from .hive_protocol import ALLOWED_TASK_TYPES
        if task_type not in ALLOWED_TASK_TYPES:
            raise ValueError(f"Unsupported command '{task_type}'. Allowed: {sorted(ALLOWED_TASK_TYPES)}")
        parent = os.path.dirname(os.path.abspath(db_path))
        if parent:
            os.makedirs(parent, mode=0o700, exist_ok=True)
        with sqlite3.connect(db_path, timeout=10.0) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS host_commands (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    target_node TEXT NOT NULL,
                    task_type TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_epoch REAL NOT NULL,
                    processed INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            cur = conn.execute(
                "INSERT INTO host_commands (target_node, task_type, payload_json, created_epoch, processed) VALUES (?, ?, ?, ?, 0)",
                (str(target_node or "*").strip(), task_type, json.dumps(payload or {}), time.time()),
            )
            conn.commit()
            return int(cur.lastrowid or 0)

    def drain_local_commands(self, db_path: str) -> int:
        """Drains pending allowlisted Host-to-Workstation commands from `db_path`."""
        if not os.path.isfile(db_path):
            return 0
        count = 0
        try:
            with sqlite3.connect(db_path, timeout=10.0) as conn:
                conn.row_factory = sqlite3.Row
                has_tbl = conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='host_commands'"
                ).fetchone()
                if not has_tbl:
                    return 0
                rows = conn.execute(
                    "SELECT id, target_node, task_type, payload_json FROM host_commands WHERE processed = 0 ORDER BY id ASC"
                ).fetchall()
                for row in rows:
                    target = str(row["target_node"]).strip()
                    ttype = str(row["task_type"]).strip()
                    try:
                        payload = json.loads(row["payload_json"])
                    except Exception:
                        payload = {}
                    targets = list(self.nodes.keys()) if target in ("*", "all", "") else [sanitize_node_id(target)]
                    for nid in targets:
                        self.enqueue_task(ttype, payload, priority=1, max_runtime_sec=60, assigned_to=nid)
                        self._record_ledger(
                            "hive_command_pushed",
                            "info",
                            ttype.upper(),
                            f"Pushed allowlisted command '{ttype}' to node '{nid}'",
                            {"target_node": nid, "task_type": ttype},
                        )
                        count += 1
                    conn.execute("UPDATE host_commands SET processed = 1 WHERE id = ?", (row["id"],))
                conn.commit()
        except sqlite3.OperationalError:
            return 0
        return count

    def submit_task_result(self, task_envelope: Dict[str, Any]) -> Tuple[bool, str]:
        """Processes a completed/rejected `hive_task_delegation` envelope from a client."""
        ok, msg = validate_hive_task_delegation(task_envelope)
        if not ok:
            return False, msg
        tid = task_envelope["task_id"]
        if tid not in self.tasks:
            return False, f"Unknown task_id: {tid}"
        nid = task_envelope.get("assigned_to", "")
        tok = self._get_node_token(nid) if nid else None
        if tok and task_envelope.get("signature") and not verify_hive_payload(task_envelope, tok):
            return False, "Invalid task result signature"

        if task_envelope["status"] == "rejected":
            # Re-queue so another idle client can pick it up
            requeued = build_hive_task_delegation(
                task_id=tid,
                task_type=task_envelope["task_type"],
                payload=task_envelope["payload"],
                priority=task_envelope["priority"],
                max_runtime_sec=task_envelope["max_runtime_sec"],
                status="queued",
            )
            self.tasks[tid] = requeued
            return True, f"Task {tid} rejected by {nid}; re-queued"

        self.tasks[tid] = dict(task_envelope)
        return True, f"Task {tid} recorded with status={task_envelope['status']}"

    def run_host_drive_scan(self, network_sentinel: Any) -> Dict[str, Any]:
        """Integrates `NetworkSentinelEngine` deep/fast scans into the Host Hive."""
        if network_sentinel is None or not hasattr(network_sentinel, "run_cycle"):
            self.host_drives_summary = {"status": "unavailable", "anomalies": []}
            return self.host_drives_summary
        result = network_sentinel.run_cycle()
        self.host_drives_summary = redact_secrets_in_obj({
            "status": "scanned",
            "scanned_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "result": result,
        })
        return self.host_drives_summary

    def ingest_website_sentinel_feed(self, feed: Dict[str, Any]) -> None:
        """Records latest `website-sentinel` SFTP/HTTP/TLS integrity scan feed."""
        self.website_sentinel_feed = redact_secrets_in_obj(dict(feed or {}))

    @staticmethod
    def is_node_idle(
        node_info: Dict[str, Any],
        max_cpu_pct: float = 35.0,
        min_avail_mb: float = 512.0,
    ) -> bool:
        """Returns True if a workstation's telemetry shows it is idle enough for a scheduled scan."""
        rm = node_info.get("resource_metrics") or {}
        if not rm:
            return False
        if rm.get("throttled"):
            return False
        cpu = float(rm.get("cpu_percent", 100.0))
        avail_mb = float(rm.get("mem_available_mb", 0.0))
        if avail_mb <= 0.0:
            # Fallback if only ram_percent is reported
            return bool(rm.get("idle_for_delegation", False)) and cpu <= max_cpu_pct
        return cpu <= max_cpu_pct and avail_mb >= min_avail_mb

    @staticmethod
    def is_host_idle(max_load_per_core: float = 0.65, min_avail_mb: float = 1024.0) -> bool:
        """Returns True if the Host PC itself has low load and sufficient free RAM for idle scanning."""
        try:
            load_1m = os.getloadavg()[0]
            cpus = max(1, os.cpu_count() or 1)
            if (load_1m / cpus) > max_load_per_core:
                return False
            with open("/proc/meminfo", "r", encoding="utf-8") as mf:
                for line in mf:
                    if line.startswith("MemAvailable:"):
                        kb = int(line.split()[1])
                        return (kb / 1024.0) >= min_avail_mb
        except Exception:
            pass
        return True

    def schedule_idle_clam_scans(
        self,
        now: Optional[float] = None,
        interval_sec: float = 21600.0,
    ) -> List[Dict[str, Any]]:
        """
        Host-controlled idle-aware ClamAV scheduler: pushes scheduled `clam_scan` orders
        only to connected workstations whose telemetry indicates they are idle.
        """
        ts = float(now if now is not None else time.time())
        scheduled: List[Dict[str, Any]] = []
        active_clam_targets = {
            t.get("assigned_to")
            for t in self.tasks.values()
            if t.get("task_type") == "clam_scan" and t.get("status") in ("queued", "dispatched")
        }
        for nid, info in self.nodes.items():
            if nid in active_clam_targets:
                continue
            if ts - self._last_node_clam_epoch.get(nid, 0.0) < interval_sec:
                continue
            if not self.is_node_idle(info):
                continue
            task = self.enqueue_task(
                "clam_scan",
                {
                    "paths": ["/tmp", "/var/tmp", "/dev/shm", "~/Downloads"],
                    "trigger": "idle_scheduled",
                    "auto_quarantine": True,
                },
                priority=6,
                max_runtime_sec=180,
                assigned_to=nid,
            )
            self._last_node_clam_epoch[nid] = ts
            scheduled.append(task)
        return scheduled

    def run_host_clam_scan(
        self,
        paths: Optional[List[str]] = None,
        runner: Optional[Callable[[List[str]], Tuple[int, str, str]]] = None,
    ) -> Dict[str, Any]:
        """Runs a Host ClamAV scan across target paths and logs any detections."""
        res = FritnetClientAI.run_clam_scan(paths or ["/tmp", "/var/tmp", "/dev/shm"], runner=runner)
        res["scanned_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self.clam_scan_summary = redact_secrets_in_obj(res)
        if res.get("status") == "infected":
            self._record_ledger(
                "hive_clam_detection",
                "critical",
                "CLAM_INFECTED",
                f"Host ClamAV scan detected {len(res.get('infected', []))} infected file(s)",
                self.clam_scan_summary,
            )
        return self.clam_scan_summary

    def handle_cloud_escalation(
        self,
        request_payload: Dict[str, Any],
        advisor_fn: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
    ) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
        """
        Handles a client's `cloud_escalation_request` on the Host so clients never
        call cloud APIs directly. Evaluates via Host Ollama (`gemma4-smart`) or
        injected `advisor_fn`, logs to `ForensicLedger`, and returns the verdict.
        """
        ok, msg = validate_cloud_escalation_request(request_payload)
        if not ok:
            return False, msg, None
        nid = sanitize_node_id(request_payload["node_id"])
        tok = self._get_node_token(nid)
        if not tok or not verify_hive_payload(request_payload, tok):
            return False, f"Unauthorized cloud escalation request from {nid}", None

        verdict: Dict[str, Any]
        if advisor_fn is not None:
            verdict = dict(advisor_fn(request_payload))
        else:
            verdict = self._query_host_ollama_escalation(request_payload)

        record = redact_secrets_in_obj({
            "request_id": request_payload["request_id"],
            "node_id": nid,
            "severity": request_payload["severity"],
            "anomaly_summary": request_payload["anomaly_summary"],
            "verdict": verdict,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        })
        self.cloud_escalations.append(record)
        if len(self.cloud_escalations) > MAX_RING_ITEMS:
            self.cloud_escalations = self.cloud_escalations[-MAX_RING_ITEMS:]

        self._record_ledger(
            "hive_cloud_escalation",
            request_payload.get("severity", "high"),
            "HOST_CLOUD_PROXY",
            f"Proxied AI escalation for {nid}: {request_payload['anomaly_summary'][:120]}",
            record,
        )
        return True, "ok", record

    @staticmethod
    def _query_host_ollama_escalation(request_payload: Dict[str, Any]) -> Dict[str, Any]:
        """Evaluates a client escalation using the Host's local `gemma4-smart` Ollama endpoint."""
        framed = wrap_untrusted_logs(
            json.dumps({
                "node_id": request_payload.get("node_id"),
                "severity": request_payload.get("severity"),
                "summary": request_payload.get("anomaly_summary"),
                "context": request_payload.get("context_payload"),
            }, sort_keys=True),
            max_chars=2400,
        )
        body = {
            "model": "gemma4-smart",
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "You are Fritnet Host Hive Tier-2 AI. Triage the client escalation. "
                        "Respond ONLY with JSON: {\"verdict\": \"benign|suspicious|malicious\", \"recommended_action\": \"...\", \"confidence\": 0.0}."
                    ),
                },
                {"role": "user", "content": framed},
            ],
            "stream": False,
            "format": "json",
            "options": {"temperature": 0.1},
        }
        try:
            req = urllib.request.Request(
                "http://127.0.0.1:11434/api/chat",
                data=json.dumps(body).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                raw = json.loads(resp.read().decode("utf-8"))
            content = ((raw.get("message") or {}).get("content")) if isinstance(raw.get("message"), dict) else ""
            parsed = parse_strict_json_object(content) if isinstance(content, str) else None
            if parsed:
                parsed["provider"] = "host_ollama_gemma4_smart"
                return parsed
        except Exception:
            pass
        return {
            "verdict": "suspicious" if request_payload.get("severity") in ("high", "critical") else "review",
            "recommended_action": "quarantine_or_review_on_host",
            "confidence": 0.6,
            "provider": "host_deterministic_fallback",
        }

    def audit_remote_targets(
        self,
        targets: List[Dict[str, Any]],
        checker: Optional[Callable[[str, int], Tuple[bool, str]]] = None,
    ) -> List[Dict[str, Any]]:
        """Polls remote WAN / assigned client targets for reachability and TLS posture."""
        results: List[Dict[str, Any]] = []
        for target in targets or []:
            host = str(target.get("host", "")).strip()
            port = int(target.get("port", 443))
            name = str(target.get("name", host))
            if not host:
                continue
            if checker is not None:
                ok, detail = checker(host, port)
            else:
                try:
                    with socket.create_connection((host, port), timeout=5):
                        ok, detail = True, "reachable"
                except OSError as exc:
                    ok, detail = False, str(exc)
            results.append({
                "name": name,
                "host": host,
                "port": port,
                "reachable": bool(ok),
                "detail": detail,
                "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            })
        self.remote_targets_feed = results
        return results

    def build_hud_snapshot(self) -> Dict[str, Any]:
        """Builds a sanitized zero-touch telemetry snapshot for `FritShield-HUD`."""
        task_counts = {"queued": 0, "dispatched": 0, "completed": 0, "failed": 0}
        for t in self.tasks.values():
            st = t.get("status", "queued")
            if st in task_counts:
                task_counts[st] += 1

        snapshot = {
            "schema_version": HIVE_SCHEMA_VERSION,
            "collected_at": round(time.time(), 3),
            "host": self.hostname,
            "rule_version": self.rule_version,
            "connected_nodes": list(self.nodes.values()),
            "node_count": len(self.nodes),
            "correlation_alerts": self.correlation_alerts[-20:],
            "recent_broadcasts": [
                {
                    "broadcast_id": b.get("broadcast_id"),
                    "rule_version": b.get("rule_version"),
                    "reason": b.get("reason"),
                    "timestamp": b.get("timestamp"),
                    "hashes_count": len(b.get("suspicious_hashes", [])),
                    "indicators_count": len(b.get("blocked_indicators", [])),
                }
                for b in self.rule_broadcasts[-10:]
            ],
            "delegation_queue": task_counts,
            "website_sentinel": self.website_sentinel_feed,
            "host_drives": self.host_drives_summary,
            "clam_scan": self.clam_scan_summary,
            "cloud_escalations": self.cloud_escalations[-10:],
            "remote_targets": self.remote_targets_feed,
            "ledger_tip": self.ledger.get_tip_checkpoint() if self.ledger else None,
        }
        return redact_secrets_in_obj(snapshot)

    def export_hud_snapshot(self, snapshot_path: Optional[str] = None) -> str:
        """Atomically writes the sanitized hive snapshot for `FritShield-HUD`."""
        target = snapshot_path or self.snapshot_path
        snapshot = self.build_hud_snapshot()
        atomic_write_json(target, snapshot, mode=0o644)
        return target
