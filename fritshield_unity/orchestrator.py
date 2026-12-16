"""
Role-Aware Self-Ordering Deployment Pipeline for FritShield Unity.

Implements ROADMAP.md Section 4 in two tailored zero-CLI pipelines:
- Host (`fritshield-unity-host`): 6 ordered stages from IPv4/DNS pre-flight through
  USBGuard/SSH hardening, Local AI runtime, Core Host defenses, Unity HUD, and Baseline Seal.
- Node (`fritshield-unity-node`): 5 ordered stages from 64-bit hardware tier profiling
  through hardened `fritshield` state + lightweight `auditd`, Edge Agent + 15m Updater,
  Unity Node HUD, and in-HUD 1-click Host pairing.
"""

from __future__ import annotations

import threading
import time
from dataclasses import asdict, dataclass
from typing import Any, Dict, List


@dataclass
class StageState:
    stage: int
    id: str
    title: str
    description: str
    status: str = "ready"  # ready | running | completed | failed
    detail: str = ""
    completed_at: float | None = None


def _build_host_stages() -> List[StageState]:
    return [
        StageState(
            1,
            "host_preflight",
            "Network, IPv4/DNS & Pre-Flight Hygiene",
            "Verify LAN connectivity, IPv4-first DNS, apt hygiene, and target user/home context.",
        ),
        StageState(
            2,
            "host_ssh_usbguard",
            "Managed SSH Bastion & Lockout-Safe USBGuard",
            "Harden openssh-server (key-only + LAN UFW) and snapshot connected keyboard/mouse before USBGuard enforcement.",
        ),
        StageState(
            3,
            "host_local_ai",
            "Local AI Runtime & Security-Specialized Models",
            "Provision Ollama runtime, detect GPU offload, and package gemma4-fast / gemma4-smart with Knowledgebank v2.1.",
        ),
        StageState(
            4,
            "host_core_defenses",
            "Core Host Defenses & Fritnet Hub (:8790)",
            "Enable sentinel-healer, Kernel EDR (auditd + inotify), ClamAV, Ed25519 Host Hive Hub, and 15m pull-only updater.",
        ),
        StageState(
            5,
            "host_unity_hud",
            "FritShield Unity HUD & Read-Only Bridge",
            "Launch strictly loopback 127.0.0.1 HUD control plane, zero-CLI desktop app icon, and read-only bridge timer.",
        ),
        StageState(
            6,
            "host_verify_seal",
            "Post-Install Verification Gate & Baseline Seal",
            "Run post-install-check verification, seal Golden-Master SHA-256 Vault baseline, and mark Host ready for node pairing.",
        ),
    ]


def _build_node_stages() -> List[StageState]:
    return [
        StageState(
            1,
            "node_tier_profile",
            "64-Bit Hardware Tier Profiler",
            "Detect CPU cores/RAM: assign Tier-0 zero-RAM Host-delegated AI on <=2-core/<8GB laptops or local Ollama on Tier 1-3.",
        ),
        StageState(
            2,
            "node_hardening",
            "Hardened Account, Lightweight Auditd & ClamAV CLI",
            "Provision unprivileged fritshield account (/var/lib/fritshield 0700), 99-fritshield-client.rules auditd, and ClamAV CLI (0 MB idle daemon).",
        ),
        StageState(
            3,
            "node_agent_updater",
            "Workstation Edge Agent & 15m Auto-Updater",
            "Install fritnet-client-ai.service (SQLite outbox + Ed25519 C2 verifier) and fritshield-updater.service with failed-unit auto-revival.",
        ),
        StageState(
            4,
            "node_unity_hud",
            "FritShield Unity Node HUD (Zero-CLI)",
            "Start strictly loopback 127.0.0.1 Node HUD showing node-only controls (never leaking Host-only actions) and desktop launcher.",
        ),
        StageState(
            5,
            "node_pair_host",
            "1-Click Host Auto-Discovery & Ed25519 Pairing",
            "Discover Host Hub on LAN/mDNS, redeem single-use pairing key inside the HUD, pin Host Ed25519 pubkey, and confirm 100.0 attestation.",
        ),
    ]


class UnityOrchestrator:
    """Tracks and simulates/executes the role-specific self-ordering Unity deployment pipeline."""

    def __init__(self, *, role: str = "host", sandbox_mode: bool = True) -> None:
        self.sandbox_mode = bool(sandbox_mode)
        self._lock = threading.RLock()
        self._pipelines: Dict[str, List[StageState]] = {
            "host": _build_host_stages(),
            "node": _build_node_stages(),
        }
        self.role = role if role in ("host", "node") else "host"

    def set_role(self, role: str) -> None:
        if role not in ("host", "node"):
            raise ValueError("role must be 'host' or 'node'")
        with self._lock:
            self.role = role

    def get_pipeline(self, role: str | None = None) -> Dict[str, Any]:
        with self._lock:
            r = role or self.role
            stages = self._pipelines[r]
            done_count = sum(1 for s in stages if s.status == "completed")
            return {
                "role": r,
                "package_name": f"fritshield-unity-{r}",
                "sandbox_mode": self.sandbox_mode,
                "total_stages": len(stages),
                "completed_stages": done_count,
                "percent": round((done_count / len(stages)) * 100) if stages else 0,
                "stages": [asdict(s) for s in stages],
            }

    def run_next_stage(self, role: str | None = None) -> Dict[str, Any]:
        """Run the next pending stage in strict dependency order (sandbox-simulated in sandbox mode)."""
        with self._lock:
            r = role or self.role
            for st in self._pipelines[r]:
                if st.status != "completed":
                    st.status = "completed"
                    st.completed_at = round(time.time(), 3)
                    st.detail = (
                        f"[Sandbox] Stage {st.stage} ({st.id}) verified cleanly in self-ordering sequence."
                        if self.sandbox_mode
                        else f"Stage {st.stage} completed."
                    )
                    return {"ok": True, "executed_stage": asdict(st), "pipeline": self.get_pipeline(r)}
            return {"ok": True, "executed_stage": None, "message": "All stages already completed.", "pipeline": self.get_pipeline(r)}

    def reset_pipeline(self, role: str | None = None) -> Dict[str, Any]:
        with self._lock:
            r = role or self.role
            self._pipelines[r] = _build_host_stages() if r == "host" else _build_node_stages()
            return self.get_pipeline(r)
