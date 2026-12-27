"""
FritShield Plugin & Adapter Capability Manifests (P2-2).

Enforces least-privilege capability declarations for detectors, remediators,
and adapters:
- Detectors (`kind == "detector"`) may ONLY declare read-only observation
  capabilities (never mutating or privileged broker capabilities).
- Every plugin call is checked deny-by-default against its registered manifest
  (`PluginCapabilityEnforcer.authorize_call`).
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Dict, FrozenSet, Tuple

PLUGIN_MANIFEST_SCHEMA_VERSION = "1.0"
_PLUGIN_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")

READ_ONLY_CAPABILITIES = frozenset({
    "read_telemetry",
    "read_logs",
    "read_proc",
    "hash_files",
    "emit_evidence",
})

MUTATING_CAPABILITIES = frozenset({
    "propose_remediation",
    "invoke_exec_broker",
    "quarantine_file",
    "network_egress",
})

ALL_PLUGIN_CAPABILITIES = READ_ONLY_CAPABILITIES | MUTATING_CAPABILITIES
VALID_PLUGIN_KINDS = frozenset({"detector", "remediator", "adapter"})


@dataclass(frozen=True)
class PluginCapabilityManifest:
    plugin_id: str
    version: str
    kind: str  # detector | remediator | adapter
    capabilities: FrozenSet[str]
    allowed_paths: Tuple[str, ...] = ()
    allow_network: bool = False
    schema_version: str = PLUGIN_MANIFEST_SCHEMA_VERSION

    def validate(self) -> Tuple[bool, str]:
        if not _PLUGIN_ID_RE.fullmatch(self.plugin_id or ""):
            return False, f"invalid_plugin_id:{self.plugin_id}"
        if not self.version or len(self.version) > 32:
            return False, "invalid_version"
        if self.kind not in VALID_PLUGIN_KINDS:
            return False, f"invalid_plugin_kind:{self.kind}"
        if not self.capabilities:
            return False, "empty_capabilities"
        unknown = set(self.capabilities) - ALL_PLUGIN_CAPABILITIES
        if unknown:
            return False, f"unknown_capabilities:{sorted(unknown)}"
        if self.kind == "detector":
            forbidden = set(self.capabilities) & MUTATING_CAPABILITIES
            if forbidden:
                return False, f"detector_cannot_declare_mutating_capabilities:{sorted(forbidden)}"
            if self.allow_network:
                return False, "detector_cannot_declare_network_egress"
        if "network_egress" in self.capabilities and not self.allow_network:
            return False, "network_egress_requires_allow_network_true"
        for p in self.allowed_paths:
            if not p.startswith("/") or ".." in p.split("/"):
                return False, f"invalid_allowed_path:{p}"
        return True, "ok"


class PluginCapabilityEnforcer:
    """Deny-by-default runtime capability gate for registered plugins/adapters."""

    def __init__(self) -> None:
        self._manifests: Dict[str, PluginCapabilityManifest] = {}

    def register(self, manifest: PluginCapabilityManifest) -> Tuple[bool, str]:
        ok, err = manifest.validate()
        if not ok:
            return False, err
        self._manifests[manifest.plugin_id] = manifest
        return True, "registered"

    def authorize_call(
        self,
        plugin_id: str,
        capability: str,
        *,
        target_path: str = "",
    ) -> Tuple[bool, str]:
        man = self._manifests.get(plugin_id)
        if man is None:
            return False, f"unregistered_plugin:{plugin_id}"
        if capability not in man.capabilities:
            return False, f"capability_not_declared:{plugin_id}:{capability}"
        if target_path:
            if not man.allowed_paths:
                return False, f"no_allowed_paths_declared:{plugin_id}"
            resolved = os.path.realpath(target_path)
            if not any(resolved == p or resolved.startswith(p.rstrip("/") + "/") for p in man.allowed_paths):
                return False, f"path_outside_manifest:{plugin_id}:{resolved}"
        return True, "authorized"
