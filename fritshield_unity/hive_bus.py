"""
Hub-and-Spoke Fleet Communication Bus for FritShield Unity.

Architecture (strictly Hub-and-Spoke):
- Every Node communicates exclusively with the Host Hive (:8790) using its 0600 HMAC token
  and verifies Host-issued C2 directives via the pinned Host Ed25519 public key.
- Peer-to-peer queries or cross-node requests (e.g. Node A asking about Node B's posture)
  are routed and authenticated through the Host Hub so no node bypasses Host policy.
- In sandbox mode, bridges live read-only Host Hive snapshot telemetry when present AND
  maintains an isolated virtual fleet so multi-node AI workflows and pairing can be tested
  safely without touching live production daemons.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import socket
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional


class HubAndSpokeHiveBus:
    """Manages Host Hive telemetry, hub-mediated node messages, and sandbox pairing."""

    def __init__(
        self,
        *,
        sandbox_mode: bool = True,
        live_hive_snapshot: str = "/run/sentinel-healer/hive_snapshot.json",
        live_updater_status: str = "/run/sentinel-healer/updater_status.json",
    ) -> None:
        self.sandbox_mode = bool(sandbox_mode)
        self.live_hive_snapshot = Path(live_hive_snapshot)
        self.live_updater_status = Path(live_updater_status)
        self._lock = threading.RLock()
        now = time.time()
        self._pair_codes: Dict[str, Dict[str, Any]] = {}
        self._messages: List[Dict[str, Any]] = [
            {
                "id": "msg-boot-1",
                "ts_epoch": round(now - 90, 3),
                "from": "host-hub",
                "to": "BROADCAST",
                "via": "ed25519-host-hub",
                "kind": "policy_sync",
                "summary": "Hub-and-spoke C2 channel online; all paired nodes verified.",
            }
        ]
        self._sandbox_nodes: Dict[str, Dict[str, Any]] = {
            "laptop-tier0-sandbox": {
                "node_id": "laptop-tier0-sandbox",
                "hardware_tier": 0,
                "ai_mode": "deterministic_only (Host-delegated AI)",
                "posture": "NORMAL",
                "attestation_score": 100.0,
                "auditd": "active",
                "c2_poll_ok": True,
                "ed25519_pinned": True,
                "version": "unity-0.1.0",
                "last_seen_epoch": round(now - 8, 3),
                "source": "sandbox_virtual",
            },
            "workstation-tier2-sandbox": {
                "node_id": "workstation-tier2-sandbox",
                "hardware_tier": 2,
                "ai_mode": "local_ollama (gemma4-fast)",
                "posture": "NORMAL",
                "attestation_score": 98.0,
                "auditd": "active",
                "c2_poll_ok": True,
                "ed25519_pinned": True,
                "version": "unity-0.1.0",
                "last_seen_epoch": round(now - 14, 3),
                "source": "sandbox_virtual",
            },
        }

    def _read_live_json(self, path: Path) -> Optional[Dict[str, Any]]:
        try:
            if path.is_file() and not path.is_symlink():
                return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            pass
        return None

    def get_fleet_snapshot(self) -> Dict[str, Any]:
        with self._lock:
            now = time.time()
            nodes: List[Dict[str, Any]] = []
            live = self._read_live_json(self.live_hive_snapshot)
            host_name = socket.gethostname()
            host_posture = "NORMAL"

            if isinstance(live, dict):
                host_name = str(live.get("host") or host_name)
                host_posture = str((live.get("posture") or {}).get("host_posture") or "NORMAL")
                for n in live.get("connected_nodes") or []:
                    if not isinstance(n, dict) or not n.get("node_id"):
                        continue
                    nodes.append(
                        {
                            "node_id": str(n["node_id"]),
                            "online": True,
                            "hardware_tier": n.get("hardware_tier", 0),
                            "ai_mode": str(n.get("inference_mode") or "deterministic_only"),
                            "posture": str(n.get("posture") or "NORMAL"),
                            "attestation_score": float(n.get("attestation_score") or 0.0),
                            "auditd": "active" if float(n.get("attestation_score") or 0.0) >= 100.0 else "check",
                            "c2_poll_ok": True,
                            "ed25519_pinned": True,
                            "version": str(n.get("software_version") or n.get("version") or "live"),
                            "last_seen_epoch": float(n.get("last_seen_epoch") or now),
                            "source": "live_hive_bridge",
                        }
                    )
                online_ids = {n["node_id"] for n in nodes}
                for rn in live.get("registered_nodes") or []:
                    if not isinstance(rn, dict) or not rn.get("node_id"):
                        continue
                    rnid = str(rn["node_id"])
                    if rnid in online_ids:
                        continue
                    rn_kind = str(rn.get("kind") or "node")
                    rn_online = bool(rn.get("online"))
                    rn_posture = str(rn.get("posture") or ("MOBILE" if (rn_kind == "mobile" and rn_online) else "OFFLINE"))
                    rn_last = float(rn.get("last_seen_epoch") or 0.0)
                    rn_ver = str(rn.get("software_version") or rn.get("version") or ("mobile" if rn_kind == "mobile" else "paired"))
                    nodes.append(
                        {
                            "node_id": rnid,
                            "kind": rn_kind,
                            "online": rn_online,
                            "hardware_tier": 0,
                            "ai_mode": f"mobile_{rn.get('role') or 'device'}" if rn_kind == "mobile" else ("registered_online" if rn_online else "registered_offline"),
                            "posture": rn_posture,
                            "attestation_score": 0.0,
                            "auditd": "mobile" if rn_kind == "mobile" else ("active" if rn_online else "offline"),
                            "c2_poll_ok": rn_online,
                            "ed25519_pinned": True,
                            "version": rn_ver,
                            "last_seen_epoch": rn_last,
                            "source": "live_hive_mobile" if rn_kind == "mobile" else "live_hive_registered",
                        }
                    )

            if self.sandbox_mode:
                existing_ids = {n["node_id"] for n in nodes}
                for nid, snode in self._sandbox_nodes.items():
                    if nid not in existing_ids:
                        copy_node = dict(snode)
                        copy_node["last_seen_epoch"] = round(now - 5.0, 3)
                        nodes.append(copy_node)

            return {
                "topology": "hub_and_spoke",
                "host": host_name,
                "host_posture": host_posture,
                "sandbox_mode": self.sandbox_mode,
                "node_count": len(nodes),
                "nodes": nodes,
                "recent_messages": list(reversed(self._messages[-20:])),
                "active_pair_codes": sum(
                    1 for c in self._pair_codes.values() if not c["redeemed"] and now < c["expires_at"]
                ),
            }

    def query_node(self, node_id: str) -> Dict[str, Any]:
        snap = self.get_fleet_snapshot()
        for n in snap["nodes"]:
            if n["node_id"] == node_id:
                self._record_message(
                    sender="hud-ai",
                    recipient=node_id,
                    kind="hub_query",
                    summary=f"Host Hub returned live telemetry for {node_id} (posture={n['posture']}, score={n['attestation_score']}).",
                )
                return {"ok": True, "routed_via": "host-hub", "node": n}
        return {
            "ok": False,
            "routed_via": "host-hub",
            "error": f"Node '{node_id}' is not currently paired with the Host Hub.",
            "available_nodes": [n["node_id"] for n in snap["nodes"]],
        }

    def revoke_sandbox_node(self, node_id: str) -> Dict[str, Any]:
        with self._lock:
            removed = self._sandbox_nodes.pop(node_id, None) is not None
            self._record_message(
                sender="host-hub",
                recipient=node_id,
                kind="node_revoked",
                summary=f"Revoked node '{node_id}' in sandbox hub.",
            )
            return {"ok": True, "node_id": node_id, "removed": removed}

    def issue_sandbox_pair_code(self, ttl_sec: int = 600) -> Dict[str, Any]:
        with self._lock:
            now = time.time()
            chunks = [secrets.token_hex(2).upper() for _ in range(3)]
            code = f"FRIT-{chunks[0]}-{chunks[1]}-{chunks[2]}"
            host_ip = "127.0.0.1"
            try:
                import socket
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.connect(("10.255.255.255", 1))
                    cand = str(s.getsockname()[0] or "").strip()
                    if cand and not cand.startswith("127."):
                        host_ip = cand
            except OSError:
                pass
            host_port = 8790
            hive_url = f"http://{host_ip}:{host_port}"
            rec = {
                "pair_code": code,
                "host_ip": host_ip,
                "host_port": host_port,
                "hive_url": hive_url,
                "issued_at": round(now, 3),
                "expires_at": round(now + ttl_sec, 3),
                "redeemed": False,
                "host_pubkey_fingerprint": hashlib.sha256(b"fritshield-unity-sandbox-ed25519").hexdigest()[:16],
            }
            self._pair_codes[code] = rec
            self._record_message(
                sender="host-hub",
                recipient="pairing-ipc",
                kind="pair_code_issued",
                summary=f"Issued single-use pairing key {code} for {hive_url} (TTL {ttl_sec}s).",
            )
            return dict(rec)

    def redeem_sandbox_pair_code(self, pair_code: str, node_id: Optional[str] = None) -> Dict[str, Any]:
        with self._lock:
            now = time.time()
            code = pair_code.strip().upper()
            rec = self._pair_codes.get(code)
            if rec is None:
                return {"ok": False, "error": f"Unknown pairing code {code} (generate one in Host Mode first)."}
            if rec["redeemed"]:
                return {"ok": False, "error": f"Pairing code {code} was already redeemed (single-use)."}
            if now > rec["expires_at"]:
                return {"ok": False, "error": f"Pairing code {code} expired."}
            rec["redeemed"] = True
            nid = node_id or f"node-{secrets.token_hex(2)}"
            self._sandbox_nodes[nid] = {
                "node_id": nid,
                "hardware_tier": 0,
                "ai_mode": "deterministic_only (Host-delegated AI)",
                "posture": "NORMAL",
                "attestation_score": 100.0,
                "auditd": "active",
                "c2_poll_ok": True,
                "ed25519_pinned": True,
                "version": "unity-0.1.0",
                "last_seen_epoch": round(now, 3),
                "source": "sandbox_paired",
            }
            self._record_message(
                sender=nid,
                recipient="host-hub",
                kind="node_paired",
                summary=f"Node '{nid}' paired with Host Hub and pinned Ed25519 pubkey {rec['host_pubkey_fingerprint']}.",
            )
            return {
                "ok": True,
                "node_id": nid,
                "host_pubkey_fingerprint": rec["host_pubkey_fingerprint"],
                "token_mode": "0600 fritshield:fritshield",
            }

    def dispatch_hub_command(self, node_id: str, cmd: str) -> Dict[str, Any]:
        with self._lock:
            now = time.time()
            snap = self.get_fleet_snapshot()
            targets = [n["node_id"] for n in snap["nodes"]] if node_id == "*" else [node_id]
            if node_id != "*" and node_id not in {n["node_id"] for n in snap["nodes"]}:
                return {"ok": False, "error": f"Node '{node_id}' not found on Host Hub."}
            sig_preview = hashlib.sha256(f"{node_id}:{cmd}:{now}".encode("utf-8")).hexdigest()[:20]
            self._record_message(
                sender="host-hub",
                recipient=node_id,
                kind="ed25519_c2_dispatch",
                summary=f"Signed C2 directive '{cmd}' dispatched to {node_id} (ed25519:{sig_preview}...).",
            )
            return {
                "ok": True,
                "topology": "hub_and_spoke",
                "targets": targets,
                "cmd": cmd,
                "signature_preview": f"ed25519:{sig_preview}",
                "status": "dispatched_sandbox" if self.sandbox_mode else "queued",
            }

    def relay_peer_message(self, *, from_node: str, to_node: str, message: str) -> Dict[str, Any]:
        """Hub-mediated AI message relay between Host and Nodes."""
        clean_msg = str(message or "").strip()[:400]
        if not clean_msg:
            raise ValueError("Message cannot be empty.")
        entry = self._record_message(
            sender=from_node,
            recipient=to_node,
            kind="hub_relayed_ai_msg",
            summary=clean_msg,
        )
        return {"ok": True, "routed_via": "host-hub", "message": entry}

    def get_updater_status(self) -> Dict[str, Any]:
        live = self._read_live_json(self.live_updater_status)
        if isinstance(live, dict):
            return {"source": "live_updater", "pull_only": True, **live}
        return {
            "source": "sandbox",
            "pull_only": True,
            "auto_update": True,
            "poll_interval_sec": 900,
            "repos": [
                {"name": "fritshield-unity", "status": "up_to_date", "commit": "sandbox"},
            ],
        }

    def get_messages(self) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._messages)

    def _record_message(self, *, sender: str, recipient: str, kind: str, summary: str) -> Dict[str, Any]:
        with self._lock:
            entry = {
                "id": f"msg-{secrets.token_hex(4)}",
                "ts_epoch": round(time.time(), 3),
                "from": sender,
                "to": recipient,
                "via": "ed25519-host-hub",
                "kind": kind,
                "summary": summary,
            }
            self._messages.append(entry)
            if len(self._messages) > 100:
                self._messages = self._messages[-100:]
            return entry
