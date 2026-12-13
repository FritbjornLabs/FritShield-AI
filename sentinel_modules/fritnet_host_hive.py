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

import contextlib
import hmac
import json
import os
import secrets
import socket
import sqlite3
import threading
import time
import urllib.request
import uuid
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from .c2_protocol import (
    ACTION_PARAM_MODELS,
    ALLOWED_C2_ACTIONS,
    C2DirectiveEnvelope,
    CANONICAL_DOMAIN_C2,
    CANONICAL_DOMAIN_C2_ACK,
    CANONICAL_DOMAIN_C2_POLL,
    CANONICAL_DOMAIN_QUORUM_REQ,
    DEFAULT_HOST_PRIVKEY_PATH,
    HostC2Signer,
    build_signing_input,
    export_ed25519_pubkey_pem,
    export_x25519_pubkey_b64,
    generate_x25519_keypair,
    parse_json_payload_bounded,
    parse_utc_timestamp,
    sign_key_rotation_pop,
    unseal_node_hmac_token,
    utc_iso_now,
    verify_c2_ack_envelope,
    verify_c2_hmac_payload,
    verify_c2_poll_request,
    verify_quorum_check_request,
)
from .fritnet_client_ai import FritnetClientAI
from .hive_protocol import (
    ALLOWED_ADVISORY_VERDICTS,
    ALLOWED_RISK_LEVELS,
    ALLOWED_TASK_TYPES,
    HIVE_SCHEMA_VERSION,
    build_hive_task_delegation,
    build_host_ai_advisory,
    build_host_rule_broadcast,
    ensure_node_token,
    normalize_ai_report,
    sanitize_node_id,
    validate_client_telemetry_digest,
    validate_cloud_escalation_request,
    validate_hive_task_delegation,
    verify_hive_payload,
)
from .ledger import ForensicLedger
from .security_utils import atomic_write_json, parse_strict_json_object, redact_secrets_in_obj, wrap_untrusted_logs

try:
    from .triage_skill import build_workstation_skill_block
except ImportError:  # pragma: no cover - fallback before M1 lands
    def build_workstation_skill_block(
        tier: int = 2,
        skill_ids: Optional[List[str]] = None,
        kb_dir: Optional[Any] = None,
        max_tokens: Optional[int] = None,
    ) -> str:
        return (
            "# Host Workstation Triage & Containment Skills\n"
            "- TT-01..TT-04: Telemetry triage & noise filtering.\n"
            "- TI-01..TI-05: Threat indicators (entropy>=7.2, unsigned temp scripts, outbound C2, auth spikes, USB deltas).\n"
            "- SH-01..SH-03: Defensive service health & DNS integrity.\n"
            "- CC-01..CC-04: Containment criteria & allowlisted C2 actions."
        )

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
        c2_privkey_path: Optional[str] = None,
        c2_signer: Optional[HostC2Signer] = None,
        quorum_breach_threshold: int = 2,
        quorum_window_sec: float = 120.0,
        host_posture: str = "NORMAL",
        ai_evaluator: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
        host_ai_timeout_sec: float = 20.0,
    ) -> None:
        self.hostname = socket.gethostname()
        self.ledger = ledger
        self.token_dir = token_dir
        self.snapshot_path = snapshot_path
        self.require_interactive_confirmation = bool(require_interactive_confirmation)
        self.c2_privkey_path = c2_privkey_path
        self._c2_signer: Optional[HostC2Signer] = c2_signer
        self.quorum_breach_threshold = max(1, int(quorum_breach_threshold))
        self.quorum_window_sec = max(1.0, float(quorum_window_sec))
        if host_posture not in ("NORMAL", "ELEVATED", "CONTAINMENT"):
            raise ValueError(f"Invalid host_posture: {host_posture!r}")
        self.host_posture: str = host_posture
        self.ai_evaluator = ai_evaluator
        self.host_ai_timeout_sec: float = max(1.0, min(60.0, float(host_ai_timeout_sec)))
        self._host_ollama_backoff_until: float = 0.0
        self._state_lock = threading.RLock()

        self._node_tokens: Dict[str, str] = {}
        self._node_pending_tokens: Dict[str, Dict[str, Any]] = {}
        self._pairing_codes: Dict[str, Dict[str, Any]] = {}
        self.nodes: Dict[str, Dict[str, Any]] = {}
        self.rule_version: int = 0
        self.suspicious_hashes: Set[str] = set()
        self.blocked_indicators: Set[str] = set()
        self.heuristic_patterns: Set[str] = set()

        # Cross-node correlation tracking
        self._hash_to_nodes: Dict[str, Set[str]] = {}
        self._ip_to_nodes: Dict[str, Set[str]] = {}
        self._indicator_to_nodes: Dict[str, Set[str]] = {}
        self.correlation_alerts: List[Dict[str, Any]] = []
        self.rule_broadcasts: List[Dict[str, Any]] = []
        self.tasks: Dict[str, Dict[str, Any]] = {}
        self.ai_advisories: List[Dict[str, Any]] = []
        self.peer_clam_results: List[Dict[str, Any]] = []
        self.last_advisories_by_node: Dict[str, Dict[str, Any]] = {}
        self.c2_directives: Dict[str, Dict[str, Any]] = {}
        self._c2_delivered_to: Dict[str, Set[str]] = {}
        self.c2_acks: List[Dict[str, Any]] = []
        self.c2_forensic_alerts: List[Dict[str, Any]] = []
        self._quorum_breach_reports: Dict[str, List[Dict[str, Any]]] = {}
        self.website_sentinel_feed: Dict[str, Any] = {"status": "idle", "targets": []}
        self.host_drives_summary: Dict[str, Any] = {"status": "idle", "anomalies": []}
        self.clam_scan_summary: Dict[str, Any] = {"status": "idle", "infected": []}
        self.cloud_escalations: List[Dict[str, Any]] = []
        self.remote_targets_feed: List[Dict[str, Any]] = []
        self.auto_clam_on_redflag: bool = False
        self._last_node_clam_epoch: Dict[str, float] = {}
        self._last_node_redflag_clam_epoch: Dict[str, float] = {}

    def _get_c2_signer(self, *, required: bool = False) -> Optional[HostC2Signer]:
        if self._c2_signer is not None:
            return self._c2_signer
        candidate_path = self.c2_privkey_path or os.environ.get("FRITSHIELD_HOST_PRIVKEY_PATH")
        if candidate_path is None:
            if os.path.isfile(DEFAULT_HOST_PRIVKEY_PATH) and not os.path.islink(DEFAULT_HOST_PRIVKEY_PATH):
                candidate_path = DEFAULT_HOST_PRIVKEY_PATH
        if candidate_path and os.path.exists(candidate_path):
            self._c2_signer = HostC2Signer(privkey_path=candidate_path)
            return self._c2_signer
        if required:
            raise RuntimeError("Host C2 Ed25519 private key is not configured")
        return None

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

    def _get_candidate_node_tokens(self, node_id: str, *, now_epoch: Optional[float] = None) -> List[str]:
        nid = sanitize_node_id(node_id)
        now = time.time() if now_epoch is None else float(now_epoch)
        tokens: List[str] = []
        primary = self._get_node_token(nid)
        if primary:
            tokens.append(primary)
        pending = self._node_pending_tokens.get(nid)
        if pending:
            exp = float(pending.get("expires_at", 0.0))
            ptok = pending.get("token")
            if now <= exp:
                if isinstance(ptok, str) and len(ptok) >= 16 and ptok not in tokens:
                    tokens.append(ptok)
            elif pending.get("stage") == "committed":
                self._node_pending_tokens.pop(nid, None)
        return tokens

    def _verify_node_token_or_pending(
        self,
        node_id: str,
        payload: Dict[str, Any],
        *,
        domain_tag: Optional[bytes] = None,
        now_epoch: Optional[float] = None,
    ) -> bool:
        cands = self._get_candidate_node_tokens(node_id, now_epoch=now_epoch)
        if not cands:
            return False
        if domain_tag is not None:
            return verify_c2_hmac_payload(domain_tag, payload, cands)
        return any(verify_hive_payload(payload, tok) for tok in cands)

    def _write_node_token_file(self, node_id: str, token: str) -> None:
        if not self.token_dir:
            return
        nid = sanitize_node_id(node_id)
        path = os.path.join(self.token_dir, f"{nid}.token")
        if os.path.islink(path):
            raise ValueError(f"Refusing symlink node token path: {path}")
        os.makedirs(self.token_dir, mode=0o700, exist_ok=True)
        import tempfile

        fd, tmp_path = tempfile.mkstemp(prefix=f".{nid}_tok_", dir=self.token_dir)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(token.strip() + "\n")
                fh.flush()
            os.replace(tmp_path, path)
            os.chmod(path, 0o600)
        except Exception:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
            raise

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
        if not self._get_candidate_node_tokens(nid):
            return False, f"Unregistered node_id: {nid}", None
        if not self._verify_node_token_or_pending(nid, digest):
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
        raw_ai_report = digest.get("ai_report")
        ai_report = normalize_ai_report(raw_ai_report) if isinstance(raw_ai_report, dict) else None

        correlated_peers: List[str] = []
        peer_context: Dict[str, Any] = {}
        broadcast: Optional[Dict[str, Any]] = None

        with self._state_lock:
            prev_node = self.nodes.get(nid) or {}
            prev_sec = prev_node.get("security_telemetry") or {}
            sec_tel = dict(digest.get("security_telemetry") or {})
            node_record: Dict[str, Any] = {
                "node_id": nid,
                "hostname": digest.get("hostname", nid),
                "last_seen_epoch": round(now, 3),
                "attestation_score": float(digest.get("attestation_score", 0.0)),
                "inference_mode": digest.get("inference_mode", "deterministic_fallback"),
                "hardware_tier": digest.get("hardware_tier"),
                "active_model": digest.get("active_model"),
                "software_version": digest.get("software_version"),
                "security_telemetry": sec_tel,
                "outbox_queued": int(digest.get("outbox_queued", 0)),
                "noise_filtered_count": int(digest.get("noise_filtered_count", 0)),
                "escalated_count": len(events),
                "resource_metrics": dict(digest.get("resource_metrics", {})),
                "dns_integrity": dict(digest.get("dns_integrity", {})),
                "service_health": dict(digest.get("service_health", {})),
                "ai_report": ai_report if ai_report is not None else prev_node.get("ai_report"),
                "last_ai_report_epoch": round(now, 3) if ai_report is not None else prev_node.get("last_ai_report_epoch"),
                "host_ai_advisory": prev_node.get("host_ai_advisory"),
                "last_clam_result": prev_node.get("last_clam_result"),
            }
            if "posture" in prev_node:
                node_record["posture"] = prev_node["posture"]
            if "last_c2_poll_utc" in prev_node:
                node_record["last_c2_poll_utc"] = prev_node["last_c2_poll_utc"]
            self.nodes[nid] = node_record

            prev_fp = prev_sec.get("integrity_fingerprint")
            new_fp = sec_tel.get("integrity_fingerprint")
            if prev_fp and new_fp and prev_fp != new_fp:
                self._add_correlation_alert(
                    "node_integrity_fingerprint_drift",
                    "high",
                    f"Core file integrity fingerprint changed on {nid} ({prev_fp} -> {new_fp})",
                    [nid],
                    {"prev_fingerprint": prev_fp, "new_fingerprint": new_fp},
                )
            if int(sec_tel.get("auth_failures_5m") or 0) >= 5:
                self._add_correlation_alert(
                    "node_auth_failure_spike",
                    "high",
                    f"Authentication failure spike on {nid}: {sec_tel.get('auth_failures_5m')} failures in 5m",
                    [nid],
                    {"auth_failures_5m": sec_tel.get("auth_failures_5m")},
                )

            new_hashes: List[str] = []
            new_ips: List[str] = []
            corr_set: Set[str] = set()

            for ev in events:
                sha = str(ev.get("sha256", "")).lower().strip()
                rip = str(ev.get("remote_ip", "")).strip()
                sev = str(ev.get("severity", "low")).lower()
                if sha:
                    nodes_set = self._hash_to_nodes.setdefault(sha, set())
                    nodes_set.add(nid)
                    for other in nodes_set:
                        if other != nid:
                            corr_set.add(other)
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
                    for other in ip_nodes:
                        if other != nid:
                            corr_set.add(other)
                    if len(ip_nodes) >= 2 and rip not in self.blocked_indicators:
                        new_ips.append(rip)
                        self._add_correlation_alert(
                            "cross_node_lateral_or_c2_ip",
                            "high",
                            f"Synchronized anomalous IP {rip} reported across {len(ip_nodes)} nodes",
                            sorted(ip_nodes),
                            {"remote_ip": rip},
                        )

            if ai_report is not None:
                for finding in ai_report.get("findings", []):
                    ind = str(finding.get("indicator", "") or "").strip()
                    if not ind:
                        continue
                    ind_nodes = self._indicator_to_nodes.setdefault(ind, set())
                    was_present = nid in ind_nodes
                    ind_nodes.add(nid)
                    for other in ind_nodes:
                        if other != nid:
                            corr_set.add(other)
                    if not was_present and len(ind_nodes) >= 2:
                        self._add_correlation_alert(
                            "cross_node_ai_indicator_correlation",
                            "high",
                            f"AI finding indicator '{ind[:64]}' correlated across {len(ind_nodes)} nodes",
                            sorted(ind_nodes),
                            {"indicator": ind},
                        )

                baseline_refs = {"telemetry_triage", "TT-01", "TT-03"}
                my_sig_refs = {r for r in ai_report.get("skill_refs", []) if r not in baseline_refs}
                for other_nid, other_info in self.nodes.items():
                    if other_nid == nid:
                        continue
                    other_ai = other_info.get("ai_report") or {}
                    if not isinstance(other_ai, dict):
                        continue
                    other_risk = str(other_ai.get("risk_level", "low")).lower()
                    other_refs = {r for r in (other_ai.get("skill_refs") or []) if r not in baseline_refs}
                    if other_risk in ("high", "critical") or (my_sig_refs and (my_sig_refs & other_refs)):
                        corr_set.add(other_nid)

            correlated_peers = sorted(corr_set)

            if new_hashes or new_ips:
                broadcast = self.publish_rule_broadcast(
                    suspicious_hashes=new_hashes,
                    blocked_indicators=new_ips,
                    heuristic_patterns=[],
                    reason="cross_node_correlation",
                )

            # Red-flag targeted ClamAV orchestration: MUST run BEFORE evaluate_peer_ai_report
            # so _last_node_clam_epoch is updated and AI never duplicates or suppresses red-flag scans.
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

            if ai_report is not None:
                peer_context = self._snapshot_peer_context_locked(nid)

        if ai_report is not None:
            self.evaluate_peer_ai_report(
                nid,
                digest,
                correlated_peers=correlated_peers,
                peer_context=peer_context,
            )

        return True, f"Ingested digest from {nid}", broadcast

    def _snapshot_peer_context_locked(self, exclude_nid: str) -> Dict[str, Any]:
        peers: Dict[str, Any] = {}
        for other_nid, info in self.nodes.items():
            if other_nid == exclude_nid:
                continue
            other_ai = info.get("ai_report") or {}
            peers[other_nid] = {
                "attestation_score": info.get("attestation_score"),
                "risk_level": other_ai.get("risk_level", "low") if isinstance(other_ai, dict) else "low",
                "summary": other_ai.get("summary", "") if isinstance(other_ai, dict) else "",
                "skill_refs": list(other_ai.get("skill_refs", []))[:8] if isinstance(other_ai, dict) else [],
                "findings": list(other_ai.get("findings", []))[:5] if isinstance(other_ai, dict) else [],
            }
        return {
            "peers": peers,
            "shared_hashes": sorted(k for k, v in self._hash_to_nodes.items() if len(v) >= 2)[:10],
            "shared_ips": sorted(k for k, v in self._ip_to_nodes.items() if len(v) >= 2)[:10],
            "shared_indicators": sorted(k for k, v in self._indicator_to_nodes.items() if len(v) >= 2)[:10],
        }

    def _query_host_ollama_advisory(self, eval_context: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Queries Host loopback `gemma4-smart` for peer AI report evaluation without holding locks."""
        skill_block = str(eval_context.get("skill_block") or "")
        framed = wrap_untrusted_logs(
            json.dumps({
                "node_id": eval_context.get("node_id"),
                "ai_report": eval_context.get("ai_report"),
                "peer_questions": eval_context.get("peer_questions"),
                "filtered_events": eval_context.get("filtered_events"),
                "security_telemetry": eval_context.get("security_telemetry"),
                "correlated_peers": eval_context.get("correlated_peers"),
                "peer_context": eval_context.get("peer_context"),
            }, sort_keys=True),
            max_chars=4000,
        )
        system_prompt = (
            f"{skill_block}\n\n"
            "You are Fritnet Host Hive Tier-2/3 AI Coordinator (`gemma4-smart`). "
            "Evaluate the workstation `ai_report`, answer any `peer_questions` using cross-peer context, "
            "and recommend ONLY allowlisted tasks (`clam_scan`, `hash_lookup`, `endpoint_check`, `log_chunk_summary`) "
            "or C2 action (`ENFORCE_POSTURE` with `ELEVATED` or `CONTAINMENT`, or null). "
            'Respond ONLY with JSON: {"verdict": "benign|monitor|suspicious|malicious|action_recommended", '
            '"risk_level": "low|medium|high|critical", "summary": "<=512 chars", '
            '"answers": [{"question": "...", "answer": "...", "confidence": 0.9}], '
            '"skill_refs": ["TI-01"], "recommended_tasks": [], '
            '"recommended_c2_action": null, "recommended_posture": null}.'
        )
        body = {
            "model": "gemma4-smart",
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": framed},
            ],
            "stream": False,
            "format": "json",
            "options": {"temperature": 0.1},
        }
        if time.time() < self._host_ollama_backoff_until:
            return None
        try:
            req = urllib.request.Request(
                "http://127.0.0.1:11434/api/chat",
                data=json.dumps(body).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=self.host_ai_timeout_sec) as resp:
                raw = json.loads(resp.read().decode("utf-8"))
            content = ((raw.get("message") or {}).get("content")) if isinstance(raw.get("message"), dict) else raw.get("response")
            if isinstance(content, dict):
                return content
            if isinstance(content, str):
                return parse_strict_json_object(content)
        except Exception:
            self._host_ollama_backoff_until = time.time() + 120.0
            return None
        return None

    def evaluate_peer_ai_report(
        self,
        nid: str,
        digest: Dict[str, Any],
        *,
        correlated_peers: Optional[List[str]] = None,
        peer_context: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Evaluates a peer's `ai_report` + `peer_questions` via `ai_evaluator` / `gemma4-smart`
        (or fast deterministic fallback), enforces allowlists, triggers `clam_scan` / C2 directives,
        signs `host_ai_advisory`, and stores it in Host state & ForensicLedger.
        """
        nid = sanitize_node_id(nid)
        raw_ai = digest.get("ai_report")
        ai_report = normalize_ai_report(raw_ai) if isinstance(raw_ai, dict) else normalize_ai_report({})
        risk_level = ai_report["risk_level"]
        findings = list(ai_report.get("findings") or [])
        peer_questions = list(ai_report.get("peer_questions") or [])
        filtered_events = list(digest.get("filtered_events") or [])
        corr_peers = list(correlated_peers or [])
        digest_id = str(digest.get("digest_id") or str(uuid.uuid4()))

        is_actionable = bool(
            peer_questions
            or risk_level != "low"
            or findings
            or filtered_events
            or corr_peers
            or self.ai_evaluator is not None
        )

        provider = "host_deterministic_fallback"
        verdict = "benign"
        out_risk = risk_level
        summary = ai_report.get("summary") or f"Routine healthy posture from {nid}; no threats detected."
        answers: List[Dict[str, Any]] = []
        skill_refs: List[str] = list(ai_report.get("skill_refs") or ["telemetry_triage"])
        recommended_tasks: List[str] = []
        recommended_c2_action: Optional[str] = None
        recommended_posture: Optional[str] = None

        if is_actionable:
            if peer_context is None:
                with self._state_lock:
                    peer_context = self._snapshot_peer_context_locked(nid)
            skill_block = build_workstation_skill_block(tier=3)
            eval_context = {
                "node_id": nid,
                "digest_id": digest_id,
                "ai_report": ai_report,
                "peer_questions": peer_questions,
                "filtered_events": filtered_events[:20],
                "security_telemetry": dict(digest.get("security_telemetry") or {}),
                "correlated_peers": corr_peers,
                "peer_context": peer_context,
                "skill_block": skill_block,
            }
            ai_out: Optional[Dict[str, Any]] = None
            if self.ai_evaluator is not None:
                try:
                    raw_eval = self.ai_evaluator(eval_context)
                    if isinstance(raw_eval, dict):
                        ai_out = raw_eval
                except Exception:
                    ai_out = None
            else:
                needs_host_llm = (
                    risk_level in ("medium", "high", "critical")
                    or bool(peer_questions)
                    or bool(eval_context.get("filtered_events"))
                    or bool(corr_peers)
                )
                if needs_host_llm:
                    ai_out = self._query_host_ollama_advisory(eval_context)

            if isinstance(ai_out, dict):
                provider = str(ai_out.get("provider") or "host_ollama_gemma4_smart")
                raw_verdict = str(ai_out.get("verdict") or "").strip().lower()
                if raw_verdict in ALLOWED_ADVISORY_VERDICTS:
                    verdict = raw_verdict
                else:
                    verdict = "suspicious" if risk_level in ("high", "critical") else ("monitor" if risk_level == "medium" else "benign")

                raw_risk = str(ai_out.get("risk_level") or "").strip().lower()
                if raw_risk in ALLOWED_RISK_LEVELS:
                    out_risk = raw_risk

                raw_sum = ai_out.get("summary")
                if isinstance(raw_sum, str) and raw_sum.strip():
                    summary = raw_sum.strip()[:512]

                if isinstance(ai_out.get("answers"), list):
                    for a in ai_out["answers"]:
                        if isinstance(a, dict) and a.get("question") and a.get("answer"):
                            answers.append(a)

                if isinstance(ai_out.get("skill_refs"), list):
                    for ref in ai_out["skill_refs"]:
                        rs = str(ref or "").strip()
                        if rs and rs not in skill_refs:
                            skill_refs.append(rs)

                for t in (ai_out.get("recommended_tasks") or []):
                    ts = str(t).strip()
                    if ts in ALLOWED_TASK_TYPES and ts not in recommended_tasks:
                        recommended_tasks.append(ts)

                raw_c2 = ai_out.get("recommended_c2_action")
                if isinstance(raw_c2, str) and raw_c2.strip() in ALLOWED_C2_ACTIONS:
                    recommended_c2_action = raw_c2.strip()

                raw_pos = ai_out.get("recommended_posture")
                if isinstance(raw_pos, str) and raw_pos.strip().upper() in ("NORMAL", "ELEVATED", "CONTAINMENT"):
                    recommended_posture = raw_pos.strip().upper()
            else:
                provider = "host_deterministic_fallback"
                verdict = (
                    "suspicious"
                    if (risk_level in ("high", "critical") or corr_peers)
                    else ("monitor" if (risk_level == "medium" or findings) else "benign")
                )
                if self.auto_clam_on_redflag and (
                    any(f.get("recommended_action") == "clam_scan" for f in findings)
                    or (risk_level in ("high", "critical") and any(f.get("category") == "file" for f in findings))
                ):
                    recommended_tasks = ["clam_scan"]

            answered_qs = {str(a.get("question", "")).strip() for a in answers}
            for q in peer_questions:
                if q not in answered_qs:
                    if corr_peers:
                        ans_text = f"Correlated across peer(s): {', '.join(corr_peers)}."
                        conf = 0.85
                    else:
                        ans_text = "Not observed on other connected peers; continue local monitoring."
                        conf = 0.7
                    answers.append({"question": q, "answer": ans_text, "confidence": conf})

        now = time.time()
        with self._state_lock:
            if "clam_scan" in recommended_tasks:
                has_active_clam = any(
                    t.get("task_type") == "clam_scan"
                    and t.get("assigned_to") == nid
                    and t.get("status") in ("queued", "dispatched")
                    for t in self.tasks.values()
                )
                if not has_active_clam and (now - self._last_node_clam_epoch.get(nid, 0.0) >= 120.0):
                    scan_paths: List[str] = []
                    for ev in filtered_events:
                        p = str(ev.get("path", "")).strip()
                        if p:
                            pdir = os.path.dirname(p) or p
                            if pdir not in scan_paths:
                                scan_paths.append(pdir)
                    for f in findings:
                        if f.get("category") == "file" and f.get("indicator", "").startswith("/"):
                            pdir = os.path.dirname(f["indicator"]) or f["indicator"]
                            if pdir not in scan_paths:
                                scan_paths.append(pdir)
                    if not scan_paths:
                        scan_paths = ["/tmp", "/var/tmp", "/dev/shm"]
                    self.enqueue_task(
                        "clam_scan",
                        {"paths": scan_paths[:5], "trigger": "host_ai_advisory", "auto_quarantine": True},
                        priority=1 if out_risk in ("high", "critical") else 3,
                        max_runtime_sec=180,
                        assigned_to=nid,
                    )
                    self._last_node_clam_epoch[nid] = now

            if (
                recommended_c2_action == "ENFORCE_POSTURE"
                and recommended_posture in ("ELEVATED", "CONTAINMENT")
                and self._get_c2_signer(required=False) is not None
            ):
                clean_reason = "".join(ch if ch.isprintable() else " " for ch in summary)[:256]
                self.issue_c2_directive(
                    nid,
                    "ENFORCE_POSTURE",
                    {"posture": recommended_posture, "reason": clean_reason or f"Host AI {recommended_posture}"},
                )

            tok = self._get_node_token(nid)
            c2_signer = self._get_c2_signer(required=False)

        advisory = build_host_ai_advisory(
            node_id=nid,
            digest_id=digest_id,
            provider=provider,
            verdict=verdict,
            risk_level=out_risk,
            summary=summary,
            answers=answers,
            skill_refs=skill_refs,
            correlated_peers=corr_peers,
            recommended_tasks=recommended_tasks,
            recommended_c2_action=recommended_c2_action,
            recommended_posture=recommended_posture,
            token=tok,
            c2_signer=c2_signer,
        )

        with self._state_lock:
            self.nodes.setdefault(nid, {"node_id": nid, "hostname": nid})["host_ai_advisory"] = advisory
            self.last_advisories_by_node[nid] = advisory
            self.ai_advisories.append(advisory)
            if len(self.ai_advisories) > MAX_RING_ITEMS:
                self.ai_advisories = self.ai_advisories[-MAX_RING_ITEMS:]

        self._record_ledger(
            "hive_ai_advisory",
            "high" if out_risk in ("high", "critical") else "info",
            f"AI_ADVISORY_{verdict.upper()}",
            f"Host AI advisory for {nid}: verdict={verdict} risk={out_risk}",
            {
                "node_id": nid,
                "advisory_id": advisory["advisory_id"],
                "digest_id": digest_id,
                "verdict": verdict,
                "risk_level": out_risk,
                "correlated_peers": corr_peers,
            },
        )
        return advisory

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
        with self._state_lock:
            self.tasks[task["task_id"]] = task
        return task

    def dispatch_pending_tasks(self) -> List[Dict[str, Any]]:
        """Dispatches queued tasks to idle Fritnet clients (or targeted nodes for operator commands)."""
        with self._state_lock:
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
        with contextlib.closing(sqlite3.connect(db_path, timeout=10.0)) as conn:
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
            with contextlib.closing(sqlite3.connect(db_path, timeout=10.0)) as conn:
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
        with self._state_lock:
            existing = self.tasks.get(tid)
            if existing is None:
                return False, f"Unknown task_id: {tid}"
            nid = task_envelope.get("assigned_to", "")
            if nid and self._get_candidate_node_tokens(nid) and task_envelope.get("signature") and not self._verify_node_token_or_pending(nid, task_envelope):
                return False, "Invalid task result signature"

            if task_envelope["status"] == "rejected":
                res_obj = task_envelope.get("result")
                err_code = res_obj.get("error") if isinstance(res_obj, dict) else None
                is_targeted = bool(existing.get("assigned_to"))
                if task_envelope.get("task_type") == "clam_scan" or err_code == "containment_audit_lock" or is_targeted:
                    self.tasks[tid] = dict(task_envelope)
                    return True, f"Task {tid} rejected by {nid}; recorded terminal rejection"
                # Re-queue unassigned pool task so another idle client can pick it up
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
            if task_envelope.get("task_type") == "clam_scan":
                res = dict(task_envelope.get("result") or {})
                clam_record = redact_secrets_in_obj({
                    "node_id": nid or "unknown",
                    "task_id": tid,
                    "status": str(res.get("status") or task_envelope.get("status") or "unknown"),
                    "scanner": str(res.get("scanner") or "unknown"),
                    "infected": list(res.get("infected") or []),
                    "quarantined": list(res.get("quarantined") or []),
                    "scanned_paths": list(res.get("scanned_paths") or (task_envelope.get("payload") or {}).get("paths") or []),
                    "timestamp": task_envelope.get("timestamp") or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "epoch": round(time.time(), 3),
                })
                if nid and nid in self.nodes:
                    self.nodes[nid]["last_clam_result"] = clam_record
                self.peer_clam_results.append(clam_record)
                if len(self.peer_clam_results) > MAX_RING_ITEMS:
                    self.peer_clam_results = self.peer_clam_results[-MAX_RING_ITEMS:]
                if clam_record.get("status") == "infected":
                    self._record_ledger(
                        "hive_peer_clam_detection",
                        "critical",
                        "PEER_CLAM_INFECTED",
                        f"Peer {nid} ClamAV scan detected {len(clam_record.get('infected', []))} infected file(s)",
                        clam_record,
                    )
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
        with self._state_lock:
            active_clam_targets = {
                t.get("assigned_to")
                for t in self.tasks.values()
                if t.get("task_type") == "clam_scan" and t.get("status") in ("queued", "dispatched")
            }
            for nid, info in list(self.nodes.items()):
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
        if not self._get_candidate_node_tokens(nid) or not self._verify_node_token_or_pending(nid, request_payload):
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

    # -----------------------------------------------------------------------
    # Hardened Ed25519 / X25519 C2 Control Plane & Collective Quorum
    # -----------------------------------------------------------------------

    def _enqueue_signed_c2_directive(self, signed: Dict[str, Any]) -> Dict[str, Any]:
        env = C2DirectiveEnvelope.model_validate(signed)
        issued_epoch = parse_utc_timestamp(env.issued_at_utc).timestamp()
        self.c2_directives[env.command_id] = {
            "directive": dict(signed),
            "issued_at_epoch": issued_epoch,
            "expires_at_epoch": issued_epoch + float(env.ttl_seconds),
            "status": "queued",
            "acks": {},
        }
        self._c2_delivered_to.setdefault(env.command_id, set())
        if env.action == "ENFORCE_POSTURE" and env.target_node_id == "BROADCAST":
            self.host_posture = str(getattr(env.params, "posture", self.host_posture))
        return dict(signed)

    def _promote_pending_node_hmac(
        self,
        node_id: str,
        rotation_id: str,
        key_commitment_sha256: str,
        grace_seconds: int = 300,
    ) -> None:
        nid = sanitize_node_id(node_id)
        pending = self._node_pending_tokens.get(nid)
        if not pending:
            raise ValueError(f"No pending node_hmac rotation staged for {nid}")
        if pending.get("rotation_id") != rotation_id:
            raise ValueError(f"rotation_id mismatch for {nid}")
        if str(pending.get("key_commitment_sha256", "")).lower() != str(key_commitment_sha256).lower():
            raise ValueError(f"key_commitment_sha256 mismatch for {nid}")
        new_token = pending.get("token")
        if not isinstance(new_token, str) or len(new_token) < 32:
            raise ValueError(f"Unsealed pending token unavailable for {nid}")

        old_token = self._get_node_token(nid)
        self._node_tokens[nid] = new_token
        self._write_node_token_file(nid, new_token)
        if old_token and grace_seconds > 0:
            self._node_pending_tokens[nid] = {
                "rotation_id": rotation_id,
                "key_type": "node_hmac",
                "stage": "committed",
                "token": old_token,
                "key_commitment_sha256": key_commitment_sha256,
                "expires_at": time.time() + float(grace_seconds),
            }
        else:
            self._node_pending_tokens.pop(nid, None)

    def issue_c2_directive(
        self,
        target_node_id: str,
        action: str,
        params: Dict[str, Any],
        ttl_seconds: int = 60,
        *,
        command_id: Optional[str] = None,
        nonce: Optional[str] = None,
        issued_at_utc: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Builds, validates, Ed25519-signs, and queues a `C2DirectiveEnvelope`."""
        signer = self._get_c2_signer(required=True)
        assert signer is not None
        norm_target = "BROADCAST" if target_node_id in ("BROADCAST", "*", "all") else sanitize_node_id(target_node_id)
        if (
            action == "ROTATE_NODE_KEYS"
            and norm_target != "BROADCAST"
            and isinstance(params, dict)
            and params.get("key_type", "node_hmac") == "node_hmac"
            and params.get("stage") == "commit"
            and norm_target in self._node_pending_tokens
        ):
            self._promote_pending_node_hmac(
                norm_target,
                str(params.get("rotation_id", "")),
                str(params.get("key_commitment_sha256", "")),
                int(params.get("grace_seconds", 300)),
            )

        signed = signer.sign_directive(
            action=action,
            params=params,
            target_node_id=norm_target,
            ttl_seconds=int(ttl_seconds),
            command_id=command_id,
            nonce=nonce,
            issued_at_utc=issued_at_utc,
        )
        with self._state_lock:
            self._enqueue_signed_c2_directive(signed)
        self._record_ledger(
            "hive_c2_directive_issued",
            "high" if action in ("QUARANTINE_NODE", "ENFORCE_POSTURE") else "info",
            f"C2_{action}",
            f"Issued signed C2 directive {action} to {norm_target}",
            {
                "command_id": signed["command_id"],
                "target_node_id": norm_target,
                "action": action,
                "ttl_seconds": int(ttl_seconds),
            },
        )
        return signed

    def issue_broadcast_breach_alert(
        self,
        reason: str,
        *,
        host_ip: Optional[str] = None,
        ssh_port: int = 22,
        hive_port: int = 8790,
        ttl_seconds: int = 120,
    ) -> Optional[Dict[str, Any]]:
        """Transitions Host posture to CONTAINMENT and broadcasts `ENFORCE_POSTURE(CONTAINMENT)`."""
        self.host_posture = "CONTAINMENT"
        clean_reason = "".join(ch if ch.isprintable() else " " for ch in str(reason or "Collective breach detected"))[:256]
        self._record_ledger(
            "hive_collective_breach_broadcast",
            "critical",
            "COLLECTIVE_CONTAINMENT",
            f"Collective CONTAINMENT broadcast triggered: {clean_reason}",
            {"reason": clean_reason, "host_ip": host_ip},
        )
        signer = self._get_c2_signer(required=False)
        if signer is None:
            return None
        return self.issue_c2_directive(
            "BROADCAST",
            "ENFORCE_POSTURE",
            {
                "posture": "CONTAINMENT",
                "reason": clean_reason,
                "host_ip": host_ip,
                "ssh_port": int(ssh_port),
                "hive_port": int(hive_port),
                "dry_run": False,
                "arm_rollback": False,
            },
            ttl_seconds=ttl_seconds,
        )

    def initiate_c2_key_rotation(
        self,
        target_node_id: str,
        *,
        key_type: str = "node_hmac",
        stage: str = "propose",
        grace_seconds: int = 300,
        rotation_id: Optional[str] = None,
        new_host_privkey: Optional[Any] = None,
        ttl_seconds: int = 120,
    ) -> Dict[str, Any]:
        """Issues staged `ROTATE_NODE_KEYS` directives (`node_hmac` X25519/AESGCM or `host_ed25519` PoP)."""
        rot_id = rotation_id or str(uuid.uuid4())
        if key_type == "node_hmac":
            nid = sanitize_node_id(target_node_id)
            if stage == "propose":
                x_priv, x_pub = generate_x25519_keypair()
                challenge_nonce = secrets.token_hex(24)
                self._node_pending_tokens[nid] = {
                    "rotation_id": rot_id,
                    "key_type": "node_hmac",
                    "stage": "proposed",
                    "x25519_privkey": x_priv,
                    "grace_seconds": int(grace_seconds),
                    "expires_at": time.time() + max(60.0, float(grace_seconds)),
                    "token": None,
                    "key_commitment_sha256": None,
                }
                return self.issue_c2_directive(
                    nid,
                    "ROTATE_NODE_KEYS",
                    {
                        "stage": "propose",
                        "rotation_id": rot_id,
                        "key_type": "node_hmac",
                        "challenge_nonce": challenge_nonce,
                        "grace_seconds": int(grace_seconds),
                        "host_x25519_pubkey_b64": export_x25519_pubkey_b64(x_pub),
                    },
                    ttl_seconds=ttl_seconds,
                )
            if stage == "commit":
                pending = self._node_pending_tokens.get(nid)
                if not pending or pending.get("rotation_id") != rot_id or not pending.get("key_commitment_sha256"):
                    raise ValueError(f"No verified rotation_response staged for {nid} ({rot_id})")
                return self.issue_c2_directive(
                    nid,
                    "ROTATE_NODE_KEYS",
                    {
                        "stage": "commit",
                        "rotation_id": rot_id,
                        "key_type": "node_hmac",
                        "grace_seconds": int(grace_seconds),
                        "key_commitment_sha256": pending["key_commitment_sha256"],
                    },
                    ttl_seconds=ttl_seconds,
                )
            if stage == "abort":
                self._node_pending_tokens.pop(nid, None)
                return self.issue_c2_directive(
                    nid,
                    "ROTATE_NODE_KEYS",
                    {"stage": "abort", "rotation_id": rot_id, "key_type": "node_hmac", "grace_seconds": 0},
                    ttl_seconds=ttl_seconds,
                )
            raise ValueError(f"Unsupported stage: {stage!r}")

        if key_type == "host_ed25519":
            norm_target = "BROADCAST" if target_node_id in ("BROADCAST", "*", "all") else sanitize_node_id(target_node_id)
            if stage == "propose":
                if new_host_privkey is None:
                    raise ValueError("new_host_privkey is required for host_ed25519 propose")
                challenge_nonce = secrets.token_hex(24)
                new_pem = export_ed25519_pubkey_pem(new_host_privkey.public_key())
                pop_sig = sign_key_rotation_pop(new_host_privkey, challenge_nonce=challenge_nonce, rotation_id=rot_id)
                return self.issue_c2_directive(
                    norm_target,
                    "ROTATE_NODE_KEYS",
                    {
                        "stage": "propose",
                        "rotation_id": rot_id,
                        "key_type": "host_ed25519",
                        "challenge_nonce": challenge_nonce,
                        "grace_seconds": int(grace_seconds),
                        "new_host_pubkey_pem": new_pem,
                        "new_key_pop_signature": pop_sig,
                    },
                    ttl_seconds=ttl_seconds,
                )
            if stage in ("commit", "abort"):
                return self.issue_c2_directive(
                    norm_target,
                    "ROTATE_NODE_KEYS",
                    {
                        "stage": stage,
                        "rotation_id": rot_id,
                        "key_type": "host_ed25519",
                        "grace_seconds": int(grace_seconds),
                    },
                    ttl_seconds=ttl_seconds,
                )
            raise ValueError(f"Unsupported stage: {stage!r}")
        raise ValueError(f"Unsupported key_type: {key_type!r}")

    @staticmethod
    def enqueue_local_c2_directive(
        db_path: str,
        target_node: str,
        action: str,
        params: Optional[Dict[str, Any]] = None,
        ttl_seconds: int = 60,
        signed_directive: Optional[Dict[str, Any]] = None,
    ) -> int:
        """Queues a validated C2 directive in `hive_commands.db` (`c2_directives` table)."""
        if action not in ALLOWED_C2_ACTIONS:
            raise ValueError(f"Unsupported C2 action '{action}'. Allowed: {ALLOWED_C2_ACTIONS}")
        norm_target = "BROADCAST" if str(target_node or "BROADCAST").strip() in ("BROADCAST", "*", "all", "") else sanitize_node_id(str(target_node).strip())
        validated_params = ACTION_PARAM_MODELS[action].model_validate(params or {}).model_dump()
        signed_json = None
        if signed_directive is not None:
            env = C2DirectiveEnvelope.model_validate(signed_directive)
            if env.action != action or env.target_node_id != norm_target:
                raise ValueError("signed_directive action/target mismatch")
            signed_json = json.dumps(signed_directive, separators=(",", ":"))
        ttl = int(ttl_seconds)
        if ttl < 1 or ttl > 3600:
            raise ValueError("ttl_seconds must be between 1 and 3600")

        parent = os.path.dirname(os.path.abspath(db_path))
        if parent:
            os.makedirs(parent, mode=0o700, exist_ok=True)
        with contextlib.closing(sqlite3.connect(db_path, timeout=10.0)) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS c2_directives (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    target_node TEXT NOT NULL,
                    action TEXT NOT NULL,
                    params_json TEXT NOT NULL,
                    ttl_seconds INTEGER NOT NULL DEFAULT 60,
                    signed_directive_json TEXT,
                    created_epoch REAL NOT NULL,
                    processed INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            cur = conn.execute(
                """
                INSERT INTO c2_directives (
                    target_node, action, params_json, ttl_seconds, signed_directive_json, created_epoch, processed
                ) VALUES (?, ?, ?, ?, ?, ?, 0)
                """,
                (norm_target, action, json.dumps(validated_params, separators=(",", ":")), ttl, signed_json, time.time()),
            )
            conn.commit()
            return int(cur.lastrowid or 0)

    def drain_local_c2_directives(self, db_path: str) -> int:
        """Drains pending `c2_directives` from `hive_commands.db`, signing if needed."""
        if not os.path.isfile(db_path):
            return 0
        count = 0
        try:
            with contextlib.closing(sqlite3.connect(db_path, timeout=10.0)) as conn:
                conn.row_factory = sqlite3.Row
                has_tbl = conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='c2_directives'"
                ).fetchone()
                if not has_tbl:
                    return 0
                rows = conn.execute(
                    "SELECT id, target_node, action, params_json, ttl_seconds, signed_directive_json "
                    "FROM c2_directives WHERE processed = 0 ORDER BY id ASC"
                ).fetchall()
                for row in rows:
                    try:
                        target = str(row["target_node"]).strip()
                        action = str(row["action"]).strip()
                        ttl = int(row["ttl_seconds"] or 60)
                        signed_raw = row["signed_directive_json"]
                        if signed_raw:
                            signed_obj = parse_json_payload_bounded(signed_raw)
                            env = C2DirectiveEnvelope.model_validate(signed_obj)
                            signer = self._get_c2_signer(required=False)
                            if signer is not None:
                                import base64
                                sig_bytes = base64.b64decode(env.signature.encode("ascii"), validate=True)
                                signer.public_key.verify(sig_bytes, build_signing_input(CANONICAL_DOMAIN_C2, signed_obj))
                            self._enqueue_signed_c2_directive(signed_obj)
                            self._record_ledger(
                                "hive_c2_directive_drained",
                                "info",
                                f"C2_{env.action}",
                                f"Queued pre-signed C2 directive {env.action} for {env.target_node_id}",
                                {"command_id": env.command_id, "target_node_id": env.target_node_id, "action": env.action},
                            )
                        else:
                            params = json.loads(row["params_json"]) if row["params_json"] else {}
                            self.issue_c2_directive(target, action, params, ttl_seconds=ttl)
                        conn.execute("UPDATE c2_directives SET processed = 1 WHERE id = ?", (row["id"],))
                        count += 1
                    except Exception as exc:
                        self._record_ledger(
                            "hive_c2_directive_drain_error",
                            "high",
                            "CORRUPT_C2_DIRECTIVE_ROW",
                            f"Quarantined malformed local c2_directives row id={row['id']}: {exc}",
                            {"row_id": row["id"], "error": str(exc)},
                        )
                        conn.execute("UPDATE c2_directives SET processed = -1 WHERE id = ?", (row["id"],))
                conn.commit()
        except sqlite3.OperationalError:
            return 0
        return count

    def handle_c2_poll(
        self,
        payload: Any,
        *,
        now_epoch: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Verifies `C2PollRequest` (dual-token HMAC + clock skew <= 30s), drains pending
        directives for `node_id` and `BROADCAST`, and returns signed `C2PollResponse`.
        """
        now = time.time() if now_epoch is None else float(now_epoch)
        try:
            data = parse_json_payload_bounded(payload)
            nid = sanitize_node_id(str(data.get("node_id", "")))
        except Exception as exc:
            return {"ok": False, "error_code": "INVALID_SCHEMA", "error": f"Invalid poll payload: {exc}"}

        cands = self._get_candidate_node_tokens(nid, now_epoch=now)
        if not cands:
            return {"ok": False, "error_code": "UNREGISTERED_NODE", "error": f"Unregistered node_id: {nid}"}

        ok, err, req = verify_c2_poll_request(data, cands, now_epoch=now)
        if not ok or req is None:
            if err == "INVALID_SIGNATURE":
                self._record_ledger(
                    "hive_c2_auth_failure",
                    "high",
                    "INVALID_C2_POLL_SIGNATURE",
                    f"Rejected C2PollRequest with invalid HMAC from {nid}",
                    {"node_id": nid},
                )
            return {"ok": False, "error_code": err.split(":", 1)[0], "error": err}

        signer = self._get_c2_signer(required=False)
        if signer is None:
            return {"ok": False, "error_code": "C2_KEY_UNCONFIGURED", "error": "Host C2 Ed25519 key not configured"}

        with self._state_lock:
            node_entry = self.nodes.setdefault(nid, {"node_id": nid, "hostname": nid})
            node_entry["last_seen_epoch"] = round(now, 3)
            node_entry["posture"] = req.posture
            node_entry["last_c2_poll_utc"] = req.issued_at_utc

            pending_directives: List[Dict[str, Any]] = []
            expired_ids: List[str] = []
            for cmd_id, item in list(self.c2_directives.items()):
                if now > float(item.get("expires_at_epoch", 0.0)):
                    expired_ids.append(cmd_id)
                    continue
                env = item["directive"]
                if env.get("target_node_id") not in (nid, "BROADCAST"):
                    continue
                delivered = self._c2_delivered_to.setdefault(cmd_id, set())
                if nid in delivered:
                    continue
                delivered.add(nid)
                pending_directives.append(dict(env))
                if env.get("target_node_id") == nid:
                    item["status"] = "dispatched"

            for eid in expired_ids:
                self.c2_directives.pop(eid, None)
                self._c2_delivered_to.pop(eid, None)

            host_posture = self.host_posture

        hb_ack = signer.sign_heartbeat_ack(
            node_id=nid,
            nonce=req.nonce,
            host_posture=host_posture,
            ttl_seconds=60,
            issued_at_utc=utc_iso_now(now),
        )
        return {
            "ok": True,
            "heartbeat_ack": hb_ack,
            "directives": pending_directives,
        }

    def handle_c2_ack(
        self,
        payload: Any,
        *,
        now_epoch: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Verifies `C2AckEnvelope` (dual-token HMAC + freshness <= 60s), records ack,
        handles X25519 `rotation_response` unsealing, and commits `forensic_alerts`
        into `ForensicLedger` before returning `ok=True`.
        """
        now = time.time() if now_epoch is None else float(now_epoch)
        try:
            data = parse_json_payload_bounded(payload)
            nid = sanitize_node_id(str(data.get("node_id", "")))
        except Exception as exc:
            return {"ok": False, "error_code": "INVALID_SCHEMA", "error": f"Invalid ack payload: {exc}"}

        cands = self._get_candidate_node_tokens(nid, now_epoch=now)
        if not cands:
            return {"ok": False, "error_code": "UNREGISTERED_NODE", "error": f"Unregistered node_id: {nid}"}

        ok, err, ack = verify_c2_ack_envelope(data, cands, now_epoch=now)
        if not ok or ack is None:
            if err == "INVALID_SIGNATURE":
                self._record_ledger(
                    "hive_c2_auth_failure",
                    "high",
                    "INVALID_C2_ACK_SIGNATURE",
                    f"Rejected C2AckEnvelope with invalid HMAC from {nid}",
                    {"node_id": nid},
                )
            return {"ok": False, "error_code": err.split(":", 1)[0], "error": err}

        node_entry = self.nodes.setdefault(nid, {"node_id": nid, "hostname": nid})
        node_entry["last_seen_epoch"] = round(now, 3)
        node_entry["posture"] = ack.posture

        if ack.rotation_response is not None:
            pending = self._node_pending_tokens.get(nid)
            if not pending or pending.get("x25519_privkey") is None:
                return {"ok": False, "error_code": "ROTATION_NOT_STAGED", "error": f"No pending X25519 rotation for {nid}"}
            if ack.rotation_response.get("rotation_id") != pending.get("rotation_id"):
                return {"ok": False, "error_code": "ROTATION_MISMATCH", "error": "rotation_id mismatch in rotation_response"}
            try:
                unsealed_tok = unseal_node_hmac_token(pending["x25519_privkey"], ack.rotation_response, nid)
            except Exception as exc:
                return {"ok": False, "error_code": "ROTATION_UNSEAL_FAILED", "error": f"Failed to unseal node_hmac token: {exc}"}
            pending["token"] = unsealed_tok
            pending["key_commitment_sha256"] = str(ack.rotation_response.get("key_commitment_sha256", "")).lower()
            pending["expires_at"] = now + max(60.0, float(pending.get("grace_seconds", 300)))
            self._record_ledger(
                "hive_c2_key_rotation_proposed",
                "info",
                "NODE_HMAC_UNSEALED",
                f"Unsealed and verified key commitment for {nid} rotation {pending['rotation_id']}",
                {"node_id": nid, "rotation_id": pending["rotation_id"]},
            )

        # Durable ForensicLedger commit BEFORE returning ok=True
        if ack.forensic_alerts:
            try:
                for alert in ack.forensic_alerts:
                    ev_type = str(alert.get("event_type", "CLIENT_FORENSIC_ALERT"))
                    sev = str(alert.get("severity", "high")).lower()
                    if self.ledger is not None:
                        self.ledger.append(
                            event_type="client_forensic_alert",
                            severity=sev,
                            component=f"node:{nid}",
                            code=ev_type.upper()[:64],
                            description=f"Workstation forensic alert ({nid}): {ev_type}",
                            metadata={"node_id": nid, "alert": alert},
                        )
                    self.c2_forensic_alerts.append(redact_secrets_in_obj({"node_id": nid, **alert}))
                if len(self.c2_forensic_alerts) > MAX_RING_ITEMS:
                    self.c2_forensic_alerts = self.c2_forensic_alerts[-MAX_RING_ITEMS:]
            except Exception as exc:
                return {
                    "ok": False,
                    "error_code": "LEDGER_COMMIT_FAILED",
                    "error": f"Durable forensic ledger commit failed: {exc}",
                }

        if ack.command_id and ack.command_id in self.c2_directives:
            d_rec = self.c2_directives[ack.command_id]
            d_rec.setdefault("acks", {})[nid] = ack.model_dump()
            if d_rec["directive"].get("target_node_id") == nid:
                d_rec["status"] = ack.status

        ack_summary = redact_secrets_in_obj({
            "ack_id": ack.ack_id,
            "command_id": ack.command_id,
            "node_id": nid,
            "action": ack.action,
            "status": ack.status,
            "posture": ack.posture,
            "detail": ack.detail,
            "alerts_count": len(ack.forensic_alerts),
            "received_epoch": round(now, 3),
        })
        self.c2_acks.append(ack_summary)
        if len(self.c2_acks) > MAX_RING_ITEMS:
            self.c2_acks = self.c2_acks[-MAX_RING_ITEMS:]

        if ack.command_id or ack.status != "alert_flush":
            self._record_ledger(
                "hive_c2_ack",
                "info" if ack.status == "applied" else "high",
                f"C2_ACK_{ack.status.upper()}",
                f"C2 ACK from {nid}: action={ack.action} status={ack.status} posture={ack.posture}",
                ack_summary,
            )

        return {
            "ok": True,
            "ack_id": ack.ack_id,
            "ingested_alerts": len(ack.forensic_alerts),
            "host_posture": self.host_posture,
        }

    def handle_quorum_check(
        self,
        payload: Any,
        *,
        now_epoch: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Verifies `QuorumCheckRequest` (dual-token HMAC + <=30s skew / <=60s age), records
        the breach trigger, confirms collective breach if critical trigger OR multi-node
        threshold OR Host already in CONTAINMENT, automatically enqueues a signed
        `BROADCAST` `ENFORCE_POSTURE(CONTAINMENT)`, and returns an Ed25519-signed
        `QuorumCheckResponse`.
        """
        now = time.time() if now_epoch is None else float(now_epoch)
        try:
            data = parse_json_payload_bounded(payload)
            nid = sanitize_node_id(str(data.get("node_id", "")))
        except Exception as exc:
            return {"ok": False, "error_code": "INVALID_SCHEMA", "error": f"Invalid quorum request: {exc}"}

        cands = self._get_candidate_node_tokens(nid, now_epoch=now)
        if not cands:
            return {"ok": False, "error_code": "UNREGISTERED_NODE", "error": f"Unregistered node_id: {nid}"}

        ok, err, req = verify_quorum_check_request(data, cands, now_epoch=now)
        if not ok or req is None:
            if err == "INVALID_SIGNATURE":
                self._record_ledger(
                    "hive_c2_auth_failure",
                    "high",
                    "INVALID_QUORUM_SIGNATURE",
                    f"Rejected QuorumCheckRequest with invalid HMAC from {nid}",
                    {"node_id": nid},
                )
            return {"ok": False, "error_code": err.split(":", 1)[0], "error": err}

        signer = self._get_c2_signer(required=False)
        if signer is None:
            return {"ok": False, "error_code": "C2_KEY_UNCONFIGURED", "error": "Host C2 Ed25519 key not configured"}

        self._record_ledger(
            "hive_quorum_check",
            "high",
            req.trigger,
            f"Quorum check requested by {nid}: trigger={req.trigger}",
            {
                "request_id": req.request_id,
                "node_id": nid,
                "trigger": req.trigger,
                "evidence_summary": req.evidence_summary,
            },
        )

        reports = self._quorum_breach_reports.setdefault(nid, [])
        reports.append({"epoch": now, "trigger": req.trigger, "request_id": req.request_id})
        cutoff = now - self.quorum_window_sec
        active_nodes: List[str] = []
        for node_k in list(self._quorum_breach_reports.keys()):
            kept = [r for r in self._quorum_breach_reports[node_k] if float(r["epoch"]) >= cutoff]
            if kept:
                self._quorum_breach_reports[node_k] = kept
                active_nodes.append(node_k)
            else:
                del self._quorum_breach_reports[node_k]

        critical_trigger = req.trigger in ("HASH_DRIFT", "LOCAL_PRIVESC_INDICATOR")
        quorum_reached = len(active_nodes) >= self.quorum_breach_threshold
        already_contained = self.host_posture == "CONTAINMENT"
        breach_confirmed = bool(critical_trigger or quorum_reached or already_contained)

        if breach_confirmed:
            status = "containment"
            self.issue_broadcast_breach_alert(
                reason=f"Collective breach confirmed ({req.trigger} from {nid}, active_nodes={len(active_nodes)})",
            )
        else:
            status = "quorum_healthy"

        return signer.sign_quorum_response(
            request_id=req.request_id,
            node_id=nid,
            challenge_nonce=req.challenge_nonce,
            status=status,
            breach_confirmed=breach_confirmed,
            active_breach_nodes=len(active_nodes),
            ttl_seconds=30,
            issued_at_utc=utc_iso_now(now),
        )

    def build_hud_snapshot(self) -> Dict[str, Any]:
        """Builds a sanitized zero-touch telemetry snapshot for `FritShield-HUD`."""
        with self._state_lock:
            task_counts = {"queued": 0, "dispatched": 0, "completed": 0, "failed": 0, "rejected": 0}
            for t in self.tasks.values():
                st = t.get("status", "queued")
                if st in task_counts:
                    task_counts[st] += 1

            c2_counts = {"queued": 0, "dispatched": 0, "applied": 0, "rejected": 0, "failed": 0}
            for item in self.c2_directives.values():
                st = str(item.get("status", "queued"))
                if st in c2_counts:
                    c2_counts[st] += 1

            node_postures = {
                nid: info.get("posture", "NORMAL")
                for nid, info in self.nodes.items()
            }

            connected_nodes: List[Dict[str, Any]] = []
            for info in self.nodes.values():
                item = dict(info)
                item.setdefault("ai_report", None)
                item.setdefault("host_ai_advisory", None)
                item.setdefault("last_clam_result", None)
                connected_nodes.append(item)

            snapshot = {
                "schema_version": HIVE_SCHEMA_VERSION,
                "collected_at": round(time.time(), 3),
                "host": self.hostname,
                "posture": {
                    "host_posture": self.host_posture,
                    "node_postures": node_postures,
                    "active_quorum_breach_nodes": len(self._quorum_breach_reports),
                },
                "rule_version": self.rule_version,
                "connected_nodes": connected_nodes,
                "node_count": len(connected_nodes),
                "correlation_alerts": self.correlation_alerts[-20:],
                "ai_advisories": self.ai_advisories[-20:],
                "peer_clam_results": self.peer_clam_results[-20:],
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
                "c2_directives": {
                    "counts": c2_counts,
                    "recent_acks": self.c2_acks[-10:],
                    "forensic_alerts_count": len(self.c2_forensic_alerts),
                },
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
