"""
FritShield Fleet Node Groups, Trust Levels, Canary Rollout & RBAC (P2-1).

Provides explicit, deny-by-default RBAC (`viewer`, `operator`, `admin`),
node group membership (`canary`, `workstations`, `servers`, `isolated`),
trust levels (`untrusted`, `standard`, `privileged`), and staged canary-first
rollout planning.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Set, Tuple

OPERATOR_ROLES = frozenset({"viewer", "operator", "admin"})
NODE_GROUPS = frozenset({"canary", "workstations", "servers", "isolated"})
TRUST_LEVELS = frozenset({"untrusted", "standard", "privileged"})

ROLE_PERMISSIONS: Dict[str, Set[str]] = {
    "viewer": {
        "read_telemetry",
        "read_policy_status",
        "read_ledger",
    },
    "operator": {
        "read_telemetry",
        "read_policy_status",
        "read_ledger",
        "approve_low_medium",
        "toggle_safe_mode",
        "enqueue_clam_scan",
        "enqueue_endpoint_check",
        "restart_unit",
    },
    "admin": {
        "read_telemetry",
        "read_policy_status",
        "read_ledger",
        "approve_low_medium",
        "approve_high_critical",
        "toggle_safe_mode",
        "change_policy_profile",
        "enqueue_clam_scan",
        "enqueue_endpoint_check",
        "restart_unit",
        "quarantine_node",
        "revoke_node",
        "suite_update",
        "suite_rollback",
        "promote_skill_delta",
    },
}


@dataclass
class FleetNodeProfile:
    node_id: str
    group: str = "workstations"
    trust_level: str = "standard"
    revoked: bool = False
    tags: Set[str] = field(default_factory=set)

    def __post_init__(self) -> None:
        if self.group not in NODE_GROUPS:
            raise ValueError(f"Unsupported node group: {self.group!r}")
        if self.trust_level not in TRUST_LEVELS:
            raise ValueError(f"Unsupported trust level: {self.trust_level!r}")


class FleetRBACRegistry:
    """In-memory / serializable Fleet RBAC, node group, and canary rollout manager."""

    def __init__(self) -> None:
        self.nodes: Dict[str, FleetNodeProfile] = {}

    def register_node(
        self,
        node_id: str,
        *,
        group: str = "workstations",
        trust_level: str = "standard",
    ) -> FleetNodeProfile:
        prof = FleetNodeProfile(node_id=node_id, group=group, trust_level=trust_level)
        self.nodes[node_id] = prof
        return prof

    def revoke_node(self, node_id: str) -> bool:
        prof = self.nodes.get(node_id)
        if prof is None:
            return False
        prof.revoked = True
        prof.group = "isolated"
        prof.trust_level = "untrusted"
        return True

    def can_perform(self, role: str, permission: str, *, target_node: str = "") -> Tuple[bool, str]:
        """Deny-by-default RBAC check."""
        if role not in ROLE_PERMISSIONS:
            return False, f"unknown_role:{role}"
        if permission not in ROLE_PERMISSIONS[role]:
            return False, f"permission_denied:{role}:{permission}"
        if target_node:
            prof = self.nodes.get(target_node)
            if prof is not None and prof.revoked and permission not in ("read_telemetry", "read_ledger"):
                return False, f"target_node_revoked:{target_node}"
        return True, "allowed"

    def build_canary_rollout_waves(self) -> List[Dict[str, object]]:
        """
        Orders non-revoked nodes into staged rollout waves:
        Wave 1: `canary` group
        Wave 2: `workstations` group
        Wave 3: `servers` group
        (`isolated` and revoked nodes are excluded from rollouts.)
        """
        waves: List[Dict[str, object]] = []
        for idx, grp in enumerate(("canary", "workstations", "servers"), start=1):
            members = sorted(
                nid for nid, p in self.nodes.items()
                if not p.revoked and p.group == grp
            )
            if members:
                waves.append({"wave": idx, "group": grp, "nodes": members})
        return waves
