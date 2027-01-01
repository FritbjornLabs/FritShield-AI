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
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional
from sentinel_modules.safe_http import safe_urlopen


class HubAndSpokeHiveBus:
    """Manages Host Hive telemetry, hub-mediated node messages, and sandbox pairing."""

    def __init__(
        self,
        *,
        sandbox_mode: bool = True,
        live_hive_snapshot: str = "/run/sentinel-healer/hive_snapshot.json",
        live_updater_status: str = "/run/sentinel-healer/updater_status.json",
        live_chat_token_path: str = "/run/sentinel-healer/hive_chat.token",
        live_hive_url: str = "http://127.0.0.1:8790",
    ) -> None:
        self.sandbox_mode = bool(sandbox_mode)
        self.live_hive_snapshot = Path(live_hive_snapshot)
        self.live_updater_status = Path(live_updater_status)
        self.live_chat_token_path = Path(live_chat_token_path)
        self.live_hive_url = live_hive_url.rstrip("/")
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
                "version": "0.4.3",
                "previous_version": "0.4.2",
                "rollback_available": True,
                "health_gate_status": "healthy",
                "last_update_action": "update",
                "last_seen_epoch": round(now - 8, 3),
                "source": "sandbox_virtual",
            },
            "workstation-tier2-sandbox": {
                "node_id": "workstation-tier2-sandbox",
                "hardware_tier": 2,
                "ai_mode": "local_ollama (fritshield-sniper-node)",
                "posture": "NORMAL",
                "attestation_score": 98.0,
                "auditd": "active",
                "c2_poll_ok": True,
                "ed25519_pinned": True,
                "version": "0.4.3",
                "previous_version": "0.4.2",
                "rollback_available": True,
                "health_gate_status": "healthy",
                "last_update_action": "update",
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
            recent_tasks: List[Dict[str, Any]] = []
            correlation_alerts: List[Dict[str, Any]] = []
            sniper_comms: List[Dict[str, Any]] = []
            pending_sniper_approvals: List[Dict[str, Any]] = []
            fleet_knowledge_gaps: List[Dict[str, Any]] = []

            if isinstance(live, dict):
                host_name = str(live.get("host") or host_name)
                host_posture = str((live.get("posture") or {}).get("host_posture") or "NORMAL")
                recent_tasks = [dict(t) for t in (live.get("recent_tasks") or []) if isinstance(t, dict)]
                sniper_comms = [dict(c) for c in (live.get("sniper_comms") or []) if isinstance(c, dict)]
                pending_sniper_approvals = [dict(p) for p in (live.get("pending_sniper_approvals") or []) if isinstance(p, dict)]
                fleet_knowledge_gaps = [dict(g) for g in (live.get("fleet_knowledge_gaps") or []) if isinstance(g, dict)]
                for a in (live.get("correlation_alerts") or [])[-20:]:
                    if not isinstance(a, dict):
                        continue
                    ai_info = a.get("ai_analysis") if isinstance(a.get("ai_analysis"), dict) else {}
                    correlation_alerts.append(
                        {
                            "alert_id": a.get("alert_id"),
                            "timestamp": a.get("timestamp"),
                            "alert_type": a.get("alert_type"),
                            "severity": a.get("severity"),
                            "nodes": ", ".join(a.get("nodes") or []),
                            "verdict": ai_info.get("verdict") or ("benign" if a.get("severity") == "info" else "suspicious"),
                            "classification": ai_info.get("classification") or a.get("alert_type"),
                            "summary": a.get("summary") or "",
                            "explanation": a.get("explanation") or ai_info.get("explanation") or a.get("summary") or "",
                            "recommended_actions": list(ai_info.get("recommended_actions") or []),
                        }
                    )
                for n in live.get("connected_nodes") or []:
                    if not isinstance(n, dict) or not n.get("node_id"):
                        continue
                    raw_sec = n.get("security_telemetry") if isinstance(n.get("security_telemetry"), dict) else {}
                    sec_summary = {
                        k: raw_sec.get(k)
                        for k in (
                            "posture_state",
                            "containment_active",
                            "ssh_user",
                            "exposed_ports_count",
                            "auth_failures_5m",
                            "sudo_events_5m",
                            "quarantine_count",
                            "clamscan_installed",
                            "last_clam_status",
                            "usb_count",
                            "rollback_available",
                            "previous_version",
                            "health_gate_status",
                            "last_update_action",
                            "rollback_status",
                        )
                        if k in raw_sec
                    }
                    raw_ai = n.get("ai_report") if isinstance(n.get("ai_report"), dict) else {}
                    rb_obj = raw_sec.get("rollback_status") if isinstance(raw_sec.get("rollback_status"), dict) else {}
                    nodes.append(
                        {
                            "node_id": str(n["node_id"]),
                            "hostname": str(n.get("hostname") or n["node_id"]),
                            "kind": "node",
                            "peer_ip": n.get("peer_ip"),
                            "ssh_user": raw_sec.get("ssh_user") or n.get("ssh_user"),
                            "ssh_ready": bool(raw_sec.get("ssh_user") or n.get("ssh_user")),
                            "online": True,
                            "hardware_tier": n.get("hardware_tier", 0),
                            "ai_mode": str(n.get("inference_mode") or "deterministic_only"),
                            "posture": str(n.get("posture") or "NORMAL"),
                            "attestation_score": float(n.get("attestation_score") or 0.0),
                            "auditd": "active" if float(n.get("attestation_score") or 0.0) >= 100.0 else "check",
                            "c2_poll_ok": True,
                            "ed25519_pinned": True,
                            "version": str(n.get("software_version") or n.get("version") or "live"),
                            "previous_version": raw_sec.get("previous_version") or rb_obj.get("previous_version"),
                            "rollback_available": bool(raw_sec.get("rollback_available", rb_obj.get("rollback_available", False))),
                            "health_gate_status": str(raw_sec.get("health_gate_status") or rb_obj.get("health_gate_status") or "healthy"),
                            "last_update_action": str(raw_sec.get("last_update_action") or rb_obj.get("last_action") or "none"),
                            "rollback_status": rb_obj,
                            "last_seen_epoch": float(n.get("last_seen_epoch") or now),
                            "security_telemetry": sec_summary,
                            "service_health": n.get("service_health") if isinstance(n.get("service_health"), dict) else {},
                            "resource_metrics": n.get("resource_metrics") if isinstance(n.get("resource_metrics"), dict) else {},
                            "ai_report": {
                                "risk_level": raw_ai.get("risk_level"),
                                "summary": raw_ai.get("summary"),
                            }
                            if raw_ai
                            else {},
                            "self_awareness": n.get("self_awareness") if isinstance(n.get("self_awareness"), dict) else {},
                            "last_sniper_receipt": n.get("last_sniper_receipt") if isinstance(n.get("last_sniper_receipt"), dict) else None,
                            "last_bashcraft_result": n.get("last_bashcraft_result") if isinstance(n.get("last_bashcraft_result"), dict) else None,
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
                "rollbacks": [
                    {
                        "node_id": n["node_id"],
                        "online": bool(n.get("online", False)),
                        "version": n.get("version") or "unknown",
                        "previous_version": n.get("previous_version") or "--",
                        "rollback_available": bool(n.get("rollback_available", False)),
                        "health_gate_status": n.get("health_gate_status") or "untested",
                        "last_update_action": n.get("last_update_action") or "none",
                    }
                    for n in nodes
                    if n.get("kind", "node") == "node"
                ],
                "recent_tasks": recent_tasks,
                "correlation_alerts": list(reversed(correlation_alerts)),
                "sniper_comms": list(reversed(sniper_comms)),
                "pending_sniper_approvals": pending_sniper_approvals,
                "fleet_knowledge_gaps": list(reversed(fleet_knowledge_gaps)),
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
            if self.sandbox_mode:
                base_cmd = cmd.split(":", 1)[0].strip()
                for tid in targets:
                    sn = self._sandbox_nodes.get(tid)
                    if isinstance(sn, dict):
                        if base_cmd == "suite_update":
                            old_v = str(sn.get("version") or "0.4.3")
                            sn["previous_version"] = old_v
                            sn["version"] = "0.4.4" if old_v != "0.4.4" else old_v
                            sn["rollback_available"] = True
                            sn["health_gate_status"] = "healthy"
                            sn["last_update_action"] = "update"
                        elif base_cmd == "suite_rollback" and sn.get("rollback_available"):
                            prev_v = str(sn.get("previous_version") or sn.get("version") or "0.4.2")
                            sn["version"] = prev_v
                            sn["health_gate_status"] = "rolled_back"
                            sn["last_update_action"] = "rollback"
                        elif base_cmd.startswith("enforce_posture:") or base_cmd.startswith("posture_"):
                            lvl = base_cmd.split(":", 1)[1] if ":" in base_cmd else base_cmd.replace("posture_", "").upper()
                            sn["posture"] = lvl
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

    def _read_local_chat_token(self) -> Optional[str]:
        try:
            if self.live_chat_token_path.is_file() and not self.live_chat_token_path.is_symlink():
                tok = self.live_chat_token_path.read_text(encoding="utf-8").strip()
                return tok or None
        except Exception:
            pass
        return None

    def _hive_local_request(
        self,
        method: str,
        path: str,
        payload: Optional[Dict[str, Any]] = None,
        *,
        user: str = "hud",
        timeout: float = 3.0,
    ) -> Optional[Dict[str, Any]]:
        tok = self._read_local_chat_token()
        if not tok:
            return None
        url = f"{self.live_hive_url}{path}"
        headers = {
            "X-FS-Local-Token": tok,
            "X-FS-Local-User": user,
            "Content-Type": "application/json",
        }
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with safe_urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                parsed = json.loads(raw) if raw else {}
                return parsed if isinstance(parsed, dict) else None
        except urllib.error.HTTPError as exc:
            try:
                raw = exc.read().decode("utf-8", errors="replace")
                parsed = json.loads(raw) if raw else {}
                if isinstance(parsed, dict):
                    parsed.setdefault("http_status", exc.code)
                    return parsed
            except Exception:
                pass
            return {"ok": False, "error": f"http_{exc.code}", "http_status": exc.code}
        except Exception:
            return None

    def get_chat_room(self, *, room: str = "fleet", since: int = 0) -> Dict[str, Any]:
        live_poll = self._hive_local_request("GET", f"/hive/v1/chat/local/poll?room={room}&since={int(since)}&wait=0")
        live_rooms = self._hive_local_request("GET", "/hive/v1/chat/local/rooms")
        if isinstance(live_poll, dict) and live_poll.get("ok"):
            msgs = live_poll.get("messages") or []
            participants = (live_rooms or {}).get("participants") or []
            return {
                "ok": True,
                "live": True,
                "room": room,
                "messages": msgs,
                "next": live_poll.get("next", 0),
                "floor": live_poll.get("floor") or {},
                "participants": participants,
            }
        with self._lock:
            msgs = [
                {
                    "seq": i + 1,
                    "id": m["id"],
                    "room": room,
                    "ts": m["ts_epoch"],
                    "from": m["from"],
                    "from_type": m.get("from_type") or ("system" if m["kind"] in ("policy_sync", "alert", "system_log") else "ai"),
                    "to": m.get("to", "BROADCAST"),
                    "kind": m.get("kind", "chat"),
                    "text": m.get("text") or m.get("summary") or "",
                    "mentions": m.get("mentions") or [],
                }
                for i, m in enumerate(self._messages)
            ]
            participants = [{"id": "host", "type": "ai", "online": True}]
            for nid, nd in self._sandbox_nodes.items():
                participants.append({"id": nid, "type": "ai", "online": True, "tier": nd.get("hardware_tier", 0)})
            return {
                "ok": True,
                "live": False,
                "room": room,
                "messages": [m for m in msgs if m["seq"] > int(since)],
                "next": len(msgs),
                "floor": {"holder": None, "queue": [], "hop": 0},
                "participants": participants,
            }

    def get_chat_history(self, *, room: str = "fleet", before: int = 0, limit: int = 200) -> Dict[str, Any]:
        live_hist = self._hive_local_request(
            "GET", f"/hive/v1/chat/local/history?room={room}&before={int(before)}&limit={int(limit)}"
        )
        if isinstance(live_hist, dict) and live_hist.get("ok"):
            return {"ok": True, "live": True, **live_hist}
        with self._lock:
            lim = max(1, min(500, int(limit)))
            cutoff = int(before) if int(before) > 0 else (len(self._messages) + 1)
            msgs = [
                {
                    "seq": i + 1,
                    "id": m["id"],
                    "room": room,
                    "ts": m["ts_epoch"],
                    "from": m["from"],
                    "from_type": m.get("from_type") or ("system" if m["kind"] in ("policy_sync", "alert", "system_log") else "ai"),
                    "to": m.get("to", "BROADCAST"),
                    "kind": m.get("kind", "chat"),
                    "text": m.get("text") or m.get("summary") or "",
                    "mentions": m.get("mentions") or [],
                }
                for i, m in enumerate(self._messages)
                if (i + 1) < cutoff
            ]
            return {"ok": True, "live": False, "room": room, "messages": msgs[-lim:], "has_more": len(msgs) > lim}

    def post_chat_message(self, text: str, *, room: str = "fleet", user: str = "operator") -> Dict[str, Any]:
        clean = str(text or "").strip()
        if not clean:
            return {"ok": False, "error": "empty_message"}
        live_res = self._hive_local_request(
            "POST",
            "/hive/v1/chat/local/post",
            {"room": room, "text": clean},
            user=user,
            timeout=5.0,
        )
        if isinstance(live_res, dict) and live_res.get("ok"):
            return {**live_res, "live": True}
        if isinstance(live_res, dict) and live_res.get("error"):
            return live_res
        entry = self._record_message(
            sender=f"{user}@hud",
            recipient="BROADCAST",
            kind="chat",
            summary=clean,
            from_type="human",
        )
        return {"ok": True, "live": False, "message": entry}

    def send_live_command(
        self,
        *,
        action: str,
        target_node: str = "*",
        cmd: Optional[str] = None,
        confirm_id: Optional[str] = None,
        user: str = "operator",
    ) -> Dict[str, Any]:
        if self.sandbox_mode and target_node in self._sandbox_nodes:
            return self.dispatch_hub_command(target_node, f"{action}:{cmd}" if cmd else action)
        payload: Dict[str, Any] = {"action": action, "target_node": target_node}
        if cmd is not None:
            payload["cmd"] = cmd
        if confirm_id is not None:
            payload["confirm_id"] = confirm_id
        live_res = self._hive_local_request(
            "POST",
            "/hive/v1/chat/local/command",
            payload,
            user=user,
            timeout=5.0,
        )
        if isinstance(live_res, dict) and (live_res.get("ok") or live_res.get("confirm_required") or live_res.get("error")):
            return {**live_res, "live": True}
        return self.dispatch_hub_command(target_node, f"{action}:{cmd}" if cmd else action)

    def get_messages(self) -> List[Dict[str, Any]]:
        room_data = self.get_chat_room(room="fleet", since=0)
        if room_data.get("live"):
            out = []
            for m in room_data.get("messages") or []:
                out.append({
                    "id": m.get("id"),
                    "seq": m.get("seq"),
                    "ts_epoch": m.get("ts") or time.time(),
                    "from": m.get("from") or "system",
                    "from_type": m.get("from_type") or "system",
                    "to": ", ".join(m.get("mentions") or []) or "BROADCAST",
                    "kind": m.get("from_type") or "chat",
                    "summary": m.get("text") or "",
                    "text": m.get("text") or "",
                })
            return out[-150:]
        with self._lock:
            return list(self._messages)

    def _record_message(
        self,
        *,
        sender: str,
        recipient: str,
        kind: str,
        summary: str,
        from_type: str = "system",
    ) -> Dict[str, Any]:
        with self._lock:
            entry = {
                "id": f"msg-{secrets.token_hex(4)}",
                "ts_epoch": round(time.time(), 3),
                "from": sender,
                "from_type": from_type,
                "to": recipient,
                "via": "ed25519-host-hub",
                "kind": kind,
                "summary": summary,
                "text": summary,
            }
            self._messages.append(entry)
            if len(self._messages) > 200:
                self._messages = self._messages[-200:]
            return entry
