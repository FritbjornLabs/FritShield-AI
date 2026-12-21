"""
Host-Down Delegation & Failover Manager for FritShield Unity & MobileMan.

When the primary Host misses heartbeats (>90s by default), this module
delegates host functions to the highest-priority online Node AI team member
and gates elevated actions (containment posture changes, emergency overrides)
behind MobileMan human operator confirmation.
"""

from __future__ import annotations

import threading
import time
import uuid
from typing import Any, Dict, List, Optional

DEFAULT_FAILOVER_THRESHOLD_SEC = 90.0

LOW_RISK_DELEGATED_ACTIONS = frozenset({"clam_scan", "endpoint_check", "suite_update"})
ELEVATED_DELEGATED_ACTIONS = frozenset(
    {"reapply_tier", "posture_change", "containment", "elevated", "emergency_override"}
)


class DelegationManager:
    """Manages host-down detection, node AI team delegation, and MobileMan approvals."""

    def __init__(self, *, failover_threshold_sec: float = DEFAULT_FAILOVER_THRESHOLD_SEC) -> None:
        self.failover_threshold_sec = max(5.0, float(failover_threshold_sec))
        self._lock = threading.RLock()
        self._last_host_heartbeat_ts: float = time.time()
        self._nodes: Dict[str, Dict[str, Any]] = {}
        self._pending_approvals: Dict[str, Dict[str, Any]] = {}
        self._audit_log: List[Dict[str, Any]] = []

    def record_host_heartbeat(self, *, ts: Optional[float] = None) -> None:
        """Record a live heartbeat from the primary Host."""
        with self._lock:
            self._last_host_heartbeat_ts = float(ts) if ts is not None else time.time()

    def register_node(
        self,
        node_id: str,
        *,
        priority: int = 100,
        online: bool = True,
        capabilities: Optional[List[str]] = None,
    ) -> None:
        """Register or update a Node AI team member eligible for delegation."""
        with self._lock:
            self._nodes[node_id] = {
                "node_id": node_id,
                "priority": int(priority),
                "online": bool(online),
                "capabilities": list(capabilities or ["telemetry", "c2_dispatch"]),
            }

    def is_host_down(self, *, now: Optional[float] = None) -> bool:
        """Return True if the host has missed heartbeats beyond the failover threshold."""
        with self._lock:
            cur = float(now) if now is not None else time.time()
            return (cur - self._last_host_heartbeat_ts) > self.failover_threshold_sec

    def select_delegate_node(self, *, now: Optional[float] = None) -> Optional[str]:
        """Select the highest-priority online node when the host is down."""
        with self._lock:
            if not self.is_host_down(now=now):
                return None
            online = [n for n in self._nodes.values() if n.get("online")]
            if not online:
                return None
            online.sort(key=lambda n: (n["priority"], n["node_id"]))
            return online[0]["node_id"]

    def aggregate_fleet_telemetry(
        self, nodes_snapshot: List[Dict[str, Any]], *, now: Optional[float] = None
    ) -> Dict[str, Any]:
        """Aggregate fleet health & telemetry under host or delegated node authority."""
        with self._lock:
            host_down = self.is_host_down(now=now)
            delegate = self.select_delegate_node(now=now) if host_down else None
            online_count = sum(1 for n in nodes_snapshot if n.get("online"))
            return {
                "host_status": "DOWN_DELEGATED" if host_down else "ONLINE",
                "delegated_by": delegate,
                "total_nodes": len(nodes_snapshot),
                "online_nodes": online_count,
                "nodes": list(nodes_snapshot),
            }

    def dispatch_delegated_c2(
        self,
        target_node_id: str,
        action: str,
        *,
        operator_confirmed: bool = False,
        mobile_operator_id: Optional[str] = None,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Dispatch a C2 action or posture change when the host is down.
        Elevated actions require MobileMan operator confirmation.
        """
        with self._lock:
            if not self.is_host_down(now=now):
                return {"ok": True, "authority": "host", "target_node_id": target_node_id, "action": action}

            delegate = self.select_delegate_node(now=now)
            if not delegate:
                return {"ok": False, "error": "No online delegate node available while host is down."}

            norm_action = action.strip().lower()
            is_elevated = norm_action in ELEVATED_DELEGATED_ACTIONS or norm_action not in LOW_RISK_DELEGATED_ACTIONS
            if is_elevated and not (operator_confirmed and mobile_operator_id):
                approval_id = f"apr-{uuid.uuid4().hex[:8]}"
                entry = {
                    "approval_id": approval_id,
                    "target_node_id": target_node_id,
                    "action": action,
                    "requested_by_delegate": delegate,
                    "status": "pending",
                    "created_ts": float(now) if now is not None else time.time(),
                }
                self._pending_approvals[approval_id] = entry
                return {
                    "ok": False,
                    "requires_mobile_confirmation": True,
                    "approval_id": approval_id,
                    "delegated_by": delegate,
                    "reason": f"Elevated action '{action}' requires MobileMan operator confirmation while host is down.",
                }

            self._audit_log.append(
                {
                    "ts": float(now) if now is not None else time.time(),
                    "delegate": delegate,
                    "target_node_id": target_node_id,
                    "action": action,
                    "mobile_operator_id": mobile_operator_id,
                }
            )
            return {
                "ok": True,
                "authority": "delegated_node",
                "delegated_by": delegate,
                "mobile_operator_id": mobile_operator_id,
                "target_node_id": target_node_id,
                "action": action,
            }

    def confirm_mobile_approval(
        self,
        approval_id: str,
        *,
        mobile_operator_id: str,
        approved: bool = True,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Approve or deny a pending delegated action from the MobileMan mobile deck."""
        with self._lock:
            entry = self._pending_approvals.get(approval_id)
            if not entry:
                return {"ok": False, "error": f"Unknown approval_id: {approval_id}"}
            if entry["status"] != "pending":
                return {"ok": False, "error": f"Approval {approval_id} already {entry['status']}"}

            entry["status"] = "approved" if approved else "denied"
            entry["mobile_operator_id"] = mobile_operator_id
            entry["resolved_ts"] = float(now) if now is not None else time.time()
            if not approved:
                return {"ok": True, "approval_id": approval_id, "status": "denied"}

            return self.dispatch_delegated_c2(
                entry["target_node_id"],
                entry["action"],
                operator_confirmed=True,
                mobile_operator_id=mobile_operator_id,
                now=now,
            )

    def get_delegation_status(self, *, now: Optional[float] = None) -> Dict[str, Any]:
        """Return current failover & delegation state for Unity HUD and MobileMan."""
        with self._lock:
            cur = float(now) if now is not None else time.time()
            host_down = self.is_host_down(now=cur)
            return {
                "host_status": "DOWN_DELEGATED" if host_down else "ONLINE",
                "seconds_since_heartbeat": round(max(0.0, cur - self._last_host_heartbeat_ts), 1),
                "failover_threshold_sec": self.failover_threshold_sec,
                "delegate_node": self.select_delegate_node(now=cur),
                "delegated_functions": (
                    ["telemetry_aggregation", "c2_dispatch", "mobileman_approvals"] if host_down else []
                ),
                "pending_approvals": [
                    dict(v) for v in self._pending_approvals.values() if v.get("status") == "pending"
                ],
            }
