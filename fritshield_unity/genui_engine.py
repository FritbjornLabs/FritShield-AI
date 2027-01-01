"""
True Composable Generative UI (GenUI) Engine for FritShield Unity (v0.3).

Transforms FritShield Unity from a fixed card dashboard into a genuinely generative,
declarative UI runtime where natural language, CLI workflows, Local Ollama, or Cloud BYOK AI
can synthesize custom, interactive admin interfaces from safe composable primitives:

Primitives (100% declarative JSON, zero raw HTML/JS injection, CSP-safe):
- `kpi_strip`   : Live-bound metric tiles with semantic tones
- `bar_meter`   : Visual progress / health / attestation meters
- `mini_chart`  : Pure-SVG bar / horizontal_bar / donut charts from live or computed series
- `data_table`  : Live-bound searchable tables with per-row governed skill/CLI action buttons
- `action_form` : Dynamically synthesized interactive forms wired to governed skills or CLI
- `action_bar`  : Governed action button strips (skills, CLI commands, presets, GenUI prompts)
- `kv_list`     : Live-bound key-value telemetry & policy lists
- `callout`     : Contextual operator guidance, alerts, or incident banners
- `stepper`     : Interactive multi-step admin runbooks with per-step executable buttons
- `tabs`        : Multi-tabbed panels containing nested safe components
- `log_stream`  : Live tail of SHA-256 audit entries, fleet messages, or stage/CLI transcripts
- `cli_snippet` : Embedded quick-run CLI commands inside any generated workspace card
- `file_drop`   : Drag-and-drop Host -> Node one-way file/folder transfer box (SSH-capable nodes only)

Every interactive control still routes strictly through `SkillExecutor` allowlists,
role isolation (Host vs Node), Pull-Only enforcement, and 1-click HUD Approval Cards.
"""

from __future__ import annotations

import copy
import json
import re
import secrets
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .skillset import (
    ALLOWED_NODE_C2_ACTIONS,
    ALLOWED_POSTURES,
    ALLOWED_RESTART_SERVICES_HOST,
    ALLOWED_RESTART_SERVICES_NODE,
    ALLOWED_SCAN_ROOTS,
    SkillExecutor,
)

# Legacy domain widget types (preserved for full backwards compatibility)
ALLOWED_WIDGET_TYPES: Set[str] = {
    "security_posture",
    "system_gauges",
    "advice_queue",
    "c2_command_panel",
    "doctor_workbench",
    "policy_control_center",
    "usbguard_matrix",
    "vault_fim_explorer",
    "quarantine_manager",
    "webshield_panel",
    "knowledge_trainer_studio",
    "fleet_map",
    "service_matrix",
    "updater_card",
    "skill_audit_log",
    "mobileman_reach",
    # Composable generative panel type (renders arbitrary validated component trees)
    "composed",
}

ALLOWED_COMPONENT_KINDS: Set[str] = {
    "kpi_strip",
    "bar_meter",
    "mini_chart",
    "data_table",
    "action_form",
    "action_bar",
    "kv_list",
    "callout",
    "stepper",
    "tabs",
    "log_stream",
    "cli_snippet",
    "file_drop",
    "diff_view",
    "exec_timeline",
    "target_matrix",
}

ALLOWED_TONES: Set[str] = {"emerald", "cyan", "gold", "red", "muted", "primary"}
ALLOWED_CHART_TYPES: Set[str] = {"bar", "horizontal_bar", "donut", "sparkline"}
ALLOWED_FIELD_TYPES: Set[str] = {"text", "number", "select", "checkbox"}
ALLOWED_OPTION_SOURCES: Set[str] = {
    "$fleet_nodes",
    "$ssh_fleet_nodes",
    "$fleet_nodes_with_all",
    "$rollback_ready_nodes",
    "$allowed_services",
    "$allowed_scan_roots",
    "$postures",
    "$c2_actions",
    "$sniper_operations",
    "$role_skills",
    "$ai_providers",
    "$bashcraft_tools",
}
ALLOWED_TABLE_SOURCES: Set[str] = {
    "fleet.nodes",
    "fleet.rollbacks",
    "fleet.recent_tasks",
    "fleet.correlation_alerts",
    "sniper.executions",
    "remote_sessions",
    "skills",
    "audit_recent",
    "approvals",
    "pipeline.stages",
    "fleet.recent_messages",
    "telemetry.top_processes",
    "telemetry.services",
    "telemetry.journal_events",
    "telemetry.live_advice",
    "static",
}
ALLOWED_LOG_SOURCES: Set[str] = {
    "audit_recent",
    "fleet.recent_messages",
    "fleet.recent_tasks",
    "fleet.correlation_alerts",
    "sniper.executions",
    "stage_transcript",
    "cli_history",
    "telemetry.journal_events",
}

FORBIDDEN_GENUI_TOKENS = (
    "git push",
    "publish-release",
    "sftp-mirror",
    "repo-push",
    "<script",
    "javascript:",
    "onerror=",
    "onload=",
)

WIDGET_KEYWORDS = {
    "advice": ("advice_queue", "AI Advice Triage Queue", 6),
    "c2": ("c2_command_panel", "Host Ed25519 C2 Console", 6),
    "doctor": ("doctor_workbench", "Post-Install Doctor", 6),
    "policy": ("policy_control_center", "Policy, Pause & Cloud AI Config", 6),
    "pause": ("policy_control_center", "Policy, Pause & Cloud AI Config", 6),
    "cloud": ("policy_control_center", "Policy, Pause & Cloud AI Config", 6),
    "usb": ("usbguard_matrix", "USBGuard Device Matrix", 6),
    "vault": ("vault_fim_explorer", "Golden-Master Vault & FIM", 6),
    "fim": ("vault_fim_explorer", "Golden-Master Vault & FIM", 6),
    "quarantine": ("quarantine_manager", "ClamAV & Quarantine Manager", 6),
    "clam": ("quarantine_manager", "ClamAV & Quarantine Manager", 6),
    "webshield": ("webshield_panel", "WebShield SFTP Monitor", 6),
    "website": ("webshield_panel", "WebShield SFTP Monitor", 6),
    "knowledge": ("knowledge_trainer_studio", "Self-Improving AI & Drills", 6),
    "drill": ("knowledge_trainer_studio", "Self-Improving AI & Drills", 6),
    "fleet": ("fleet_map", "Hub-and-Spoke Fleet", 6),
    "service": ("service_matrix", "Role Services Matrix", 6),
    "updater": ("updater_card", "Pull-Only Auto-Updater", 4),
    "audit": ("skill_audit_log", "SHA-256 Skill Audit Trail", 6),
    "gauge": ("system_gauges", "Live System Telemetry", 4),
    "posture": ("security_posture", "Security Posture", 4),
}

DEFAULT_GENUI_PRESETS: Dict[str, Dict[str, Any]] = {
    "command_center": {
        "schema_version": 2,
        "name": "Unity Command Center",
        "description": "Balanced zero-CLI stage: posture, telemetry, AI advice, fleet hub, doctor & audit trail.",
        "widgets": [
            {"id": "w1", "type": "security_posture", "title": "Security Posture", "col_span": 4},
            {"id": "w2", "type": "system_gauges", "title": "Live Telemetry", "col_span": 4},
            {"id": "w3", "type": "policy_control_center", "title": "Policy, Pause & AI Engine", "col_span": 4},
            {"id": "w4", "type": "fleet_map", "title": "Hub-and-Spoke Fleet", "col_span": 6},
            {"id": "w5", "type": "advice_queue", "title": "AI Advice Triage Queue", "col_span": 6},
            {"id": "w6", "type": "doctor_workbench", "title": "Post-Install Doctor", "col_span": 6},
            {"id": "w7", "type": "skill_audit_log", "title": "SHA-256 Skill Audit Trail", "col_span": 6},
            {"id": "w8", "type": "composed", "title": "System Reporting Log", "col_span": 6, "components": [{"kind": "log_stream", "source": "telemetry.journal_events", "limit": 8}]},
            {"id": "w9", "type": "composed", "title": "AI Advisory Log", "col_span": 6, "components": [{"kind": "data_table", "source": "telemetry.live_advice", "searchable": True, "columns": [{"key": "timestamp", "label": "Time"}, {"key": "component", "label": "Target"}, {"key": "risk_level", "label": "Risk", "badge": True}, {"key": "status", "label": "Status", "badge": True}]}]},
            {"id": "w10", "type": "composed", "title": "Fleet Correlation & Sniper Incident Explanations", "col_span": 12, "components": [{"kind": "exec_timeline", "title": "Analyzed Cross-Node & Integrity Correlation Incidents", "source": "fleet.correlation_alerts", "limit": 6}]},
        ],
    },
    "incident_response": {
        "schema_version": 2,
        "name": "Incident Response & Containment",
        "description": "Auto-focused workspace for active threats: Ed25519 C2, AI advice, ClamAV quarantine & Vault FIM.",
        "widgets": [
            {"id": "w1", "type": "c2_command_panel", "title": "Host Ed25519 C2 Console", "col_span": 6},
            {"id": "w2", "type": "advice_queue", "title": "AI Advice Triage Queue", "col_span": 6},
            {"id": "w3", "type": "quarantine_manager", "title": "ClamAV & Quarantine Manager", "col_span": 6},
            {"id": "w4", "type": "vault_fim_explorer", "title": "Golden-Master Vault & FIM", "col_span": 6},
            {"id": "w5", "type": "usbguard_matrix", "title": "USBGuard Device Matrix", "col_span": 6},
            {"id": "w6", "type": "skill_audit_log", "title": "Forensic Audit Chain", "col_span": 6},
        ],
    },
    "fleet_c2": {
        "schema_version": 2,
        "name": "Fleet & Hub-and-Spoke C2",
        "description": "Paired workstations, Ed25519 C2 directives, LAN services, and pull-only updates.",
        "widgets": [
            {"id": "w1", "type": "fleet_map", "title": "Paired Workstations & Hub Relay", "col_span": 6},
            {"id": "w2", "type": "c2_command_panel", "title": "Host Ed25519 C2 Console", "col_span": 6},
            {"id": "w3", "type": "service_matrix", "title": "Managed Security Daemons", "col_span": 6},
            {"id": "w4", "type": "updater_card", "title": "Pull-Only 15m Auto-Updater", "col_span": 6},
        ],
    },
    "sniper_ops": {
        "schema_version": 2,
        "name": "Remote Sniper AI Command & Execution Cockpit",
        "description": "Schema-strict Remote Sniper AI planner, Ed25519 Hive C2 / delegated execution, live before/after diff preview, and execution timeline.",
        "widgets": [
            {
                "id": "w1",
                "type": "composed",
                "title": "Remote Sniper AI Command & Planner",
                "subtitle": "fritshield-sniper profile + $0 deterministic guardrails • Hive C2/Task first, BashCraft SSH fallback",
                "col_span": 6,
                "components": [
                    {
                        "kind": "callout",
                        "tone": "emerald",
                        "title": "Precision Over Chatter (Zero Arbitrary Shell • Safe Abstention)",
                        "text": "Sniper translates natural-language or structured commands into allowlisted workstation directives over Ed25519 Hive C2 / delegated tasks (no SSH required), staging explicit operator approval for mutating actions.",
                    },
                    {
                        "kind": "action_form",
                        "title": "Dispatch Natural-Language or Structured Sniper Instruction",
                        "cli_template": "sniper exec {node_id} {instruction}",
                        "submit_label": "Plan & Execute Sniper Command",
                        "submit_tone": "emerald",
                        "fields": [
                            {"name": "node_id", "label": "Target Node (or ALL NODES)", "type": "select", "default": "*", "options_source": "$fleet_nodes_with_all"},
                            {"name": "instruction", "label": "Sniper Instruction", "type": "text", "default": "probe health and rollback status", "placeholder": "e.g. scan /tmp for malware, update suite, rollback to LKG, enforce ELEVATED posture"},
                        ],
                    },
                    {
                        "kind": "action_form",
                        "title": "Dry-Run Sniper Plan Preview (Zero Mutation)",
                        "cli_template": "sniper plan {node_id} {operation}",
                        "submit_label": "Preview Plan & Diff",
                        "submit_tone": "cyan",
                        "fields": [
                            {"name": "node_id", "label": "Target Node", "type": "select", "default": "*", "options_source": "$fleet_nodes_with_all"},
                            {"name": "operation", "label": "Allowlisted Sniper Operation", "type": "select", "default": "sniper_telemetry_probe", "options_source": "$sniper_operations"},
                        ],
                    },
                ],
            },
            {
                "id": "w2",
                "type": "composed",
                "title": "Sniper Before / After Plan Diff & Shortcuts",
                "col_span": 6,
                "components": [
                    {
                        "kind": "diff_view",
                        "title": "Latest Sniper Plan / Execution Diff",
                        "source": "sniper.latest_diff",
                        "left_label": "Current Node State",
                        "right_label": "Planned Sniper Outcome",
                    },
                    {
                        "kind": "cli_snippet",
                        "title": "Quick Sniper CLI Commands",
                        "commands": [
                            {"label": "sniper status", "command": "sniper status"},
                            {"label": "sniper probe *", "command": "sniper exec * probe"},
                            {"label": "sniper history", "command": "sniper history"},
                            {"label": "sniper profile", "command": "sniper profile"},
                        ],
                    },
                ],
            },
            {
                "id": "w3",
                "type": "composed",
                "title": "Multi-Node Sniper Target Matrix",
                "col_span": 6,
                "components": [
                    {
                        "kind": "target_matrix",
                        "title": "Paired Fleet Nodes — 1-Click Sniper & Rollback Controls",
                        "source": "fleet.nodes",
                        "show_rollback": True,
                        "show_sniper": True,
                    }
                ],
            },
            {
                "id": "w4",
                "type": "composed",
                "title": "Live Sniper & Hive Delegated Execution Timeline",
                "col_span": 6,
                "components": [
                    {
                        "kind": "tabs",
                        "tabs": [
                            {
                                "label": "Sniper Executions",
                                "components": [
                                    {"kind": "exec_timeline", "title": "Recent Sniper Plans & Dispatches", "source": "sniper.executions", "limit": 8}
                                ],
                            },
                            {
                                "label": "Hive Task Results",
                                "components": [
                                    {"kind": "exec_timeline", "title": "Completed & Queued Node Tasks", "source": "fleet.recent_tasks", "limit": 10}
                                ],
                            },
                        ],
                    }
                ],
            },
        ],
    },
    "fleet_updates_rollback": {
        "schema_version": 2,
        "name": "Fleet Node Updates, Health Gate & Rollback Center",
        "description": "Remote pull-only workstation updates with Last-Known-Good .deb/git snapshot caching, post-update health gates, automatic self-rollback, and Ed25519-signed 1-click rollback.",
        "widgets": [
            {
                "id": "w1",
                "type": "composed",
                "title": "Fleet Update & Rollback Readiness Overview",
                "col_span": 12,
                "components": [
                    {
                        "kind": "kpi_strip",
                        "items": [
                            {"label": "Paired Nodes", "bind": "fleet.node_count", "tone": "cyan"},
                            {"label": "Host Posture", "bind": "fleet.host_posture", "tone": "emerald"},
                            {"label": "Update Boundary", "value": "Pull-Only + Ed25519 LKG", "tone": "emerald"},
                            {"label": "Health Gate", "value": "Auto Self-Rollback Armed", "tone": "gold"},
                        ],
                    },
                    {
                        "kind": "action_bar",
                        "actions": [
                            {"type": "cli", "label": "Probe All Nodes", "tone": "cyan", "command": "node probe *"},
                            {"type": "cli", "label": "Pull Update on All Nodes", "tone": "emerald", "command": "node update *"},
                            {"type": "cli", "label": "Rollback All Nodes to LKG", "tone": "gold", "command": "node rollback *"},
                            {"type": "cli", "label": "Check Host Updater", "tone": "primary", "command": "updates status"},
                        ],
                    },
                ],
            },
            {
                "id": "w2",
                "type": "composed",
                "title": "Node Version, Health Gate & 1-Click Rollback Matrix",
                "col_span": 6,
                "components": [
                    {
                        "kind": "target_matrix",
                        "title": "Workstation Version & LKG Snapshot Matrix",
                        "source": "fleet.nodes",
                        "show_rollback": True,
                        "show_sniper": False,
                    }
                ],
            },
            {
                "id": "w3",
                "type": "composed",
                "title": "Version Diff & Governed Update / Rollback Launcher",
                "col_span": 6,
                "components": [
                    {
                        "kind": "diff_view",
                        "title": "Fleet Active Version vs. Cached LKG Snapshot",
                        "source": "fleet.version_diff",
                        "left_label": "Cached LKG Snapshot (Rollback Target)",
                        "right_label": "Active Running Version & Health Gate",
                    },
                    {
                        "kind": "action_form",
                        "title": "Targeted Node Update or Ed25519 Rollback",
                        "cli_template": "node {operation} {node_id}",
                        "submit_label": "Stage Node Lifecycle Action",
                        "submit_tone": "gold",
                        "fields": [
                            {"name": "node_id", "label": "Target Workstation", "type": "select", "default": "*", "options_source": "$fleet_nodes_with_all"},
                            {
                                "name": "operation",
                                "label": "Lifecycle Operation",
                                "type": "select",
                                "default": "update",
                                "options": [
                                    {"value": "probe", "label": "probe — Read-Only Version & Health Gate Check"},
                                    {"value": "update", "label": "update — Snapshot LKG + Pull Verified Update + Health Gate"},
                                    {"value": "rollback", "label": "rollback — Ed25519-Signed Rollback to Cached LKG Snapshot"},
                                ],
                            },
                        ],
                    },
                ],
            },
            {
                "id": "w4",
                "type": "composed",
                "title": "Fleet Rollback Inventory & Delegated Task Timeline",
                "col_span": 12,
                "components": [
                    {
                        "kind": "data_table",
                        "source": "fleet.rollbacks",
                        "searchable": True,
                        "limit": 15,
                        "columns": [
                            {"key": "node_id", "label": "Node ID"},
                            {"key": "version", "label": "Active Version", "badge": True},
                            {"key": "previous_version", "label": "Cached LKG"},
                            {"key": "rollback_available", "label": "LKG Ready"},
                            {"key": "health_gate_status", "label": "Health Gate", "badge": True},
                            {"key": "last_update_action", "label": "Last Action"},
                        ],
                        "row_actions": [
                            {"type": "cli", "label": "Probe", "tone": "cyan", "command": "node probe {node_id}"},
                            {"type": "cli", "label": "Update", "tone": "emerald", "command": "node update {node_id}"},
                            {"type": "cli", "label": "Rollback", "tone": "gold", "command": "node rollback {node_id}"},
                        ],
                    },
                    {
                        "kind": "exec_timeline",
                        "title": "Recent Node Update, Rollback & Probe Task Lifecycle",
                        "source": "fleet.recent_tasks",
                        "limit": 8,
                    },
                ],
            },
        ],
    },
    "bashcraft_ops": {
        "schema_version": 2,
        "name": "BashCraft IT Carrier & Remote Tunnel Cockpit",
        "description": "Launch ephemeral pop-up CMD remote tunnels to paired nodes, run governed BashCraft diagnostics, and manage active SSH leases.",
        "widgets": [
            {
                "id": "w1",
                "type": "composed",
                "title": "BashCraft Ephemeral Pop-Up Remote Tunnel",
                "subtitle": "Standalone CMD window: key-only LAN SSH + remote kernel commands + local CLI + AI Co-Pilot",
                "col_span": 6,
                "components": [
                    {
                        "kind": "callout",
                        "tone": "emerald",
                        "title": "Specialized Pop-Up Command Prompt (pkexec + Key-Only LAN SSH + One-Way :send)",
                        "text": "Approving launches a standalone terminal window tunnelled into the node with remote kernel presets (:kernel, :sudo, :shell), one-way Host -> Node file transfer (:send <local> [remote]; Node -> Host blocked), local CLI (:local, :unity, :bc, :carrier), and :ai Co-Pilot.",
                    },
                    {
                        "kind": "action_form",
                        "title": "Stage Ephemeral Remote Admin Tunnel",
                        "description": "Leave 'One-Shot Remote Command' blank to open the interactive specialized pop-up CMD window.",
                        "skill_id": "bashcraft_remote_terminal",
                        "submit_label": "Stage Pop-Up Tunnel (Approval + pkexec)",
                        "submit_tone": "emerald",
                        "fields": [
                            {"name": "node_id", "label": "Target Paired Node", "type": "select", "options_source": "$ssh_fleet_nodes"},
                            {"name": "ssh_user", "label": "Remote SSH User (auto-inferred if blank)", "type": "text", "placeholder": "e.g. alice"},
                            {"name": "host_target", "label": "LAN IP / .local (auto-resolved if blank)", "type": "text", "placeholder": "auto from Hive peer_ip"},
                            {"name": "ttl_minutes", "label": "Lease TTL (minutes, 1-60)", "type": "number", "default": 15},
                            {"name": "remote_cmd", "label": "Optional One-Shot Command (blank = Pop-Up Tunnel)", "type": "text", "placeholder": "Leave blank for pop-up BashCraft Tunnel window"},
                            {"name": "reason", "label": "Operational Reason", "type": "text", "default": "Interactive remote admin intervention via BashCraft"},
                        ],
                    },
                ],
            },
            {
                "id": "w2",
                "type": "composed",
                "title": "Paired Nodes & Instant Target Actions",
                "col_span": 6,
                "components": [
                    {
                        "kind": "data_table",
                        "source": "fleet.nodes",
                        "searchable": True,
                        "columns": [
                            {"key": "node_id", "label": "Node ID"},
                            {"key": "peer_ip", "label": "LAN IP"},
                            {"key": "posture", "label": "Posture", "badge": True},
                            {"key": "attestation_score", "label": "Score"},
                        ],
                        "row_actions": [
                            {"type": "genui", "label": "War Room", "tone": "primary", "prompt": "build a containment war room for {node_id}"},
                            {"type": "skill", "label": "Pop-Up Tunnel", "tone": "emerald", "skill_id": "bashcraft_remote_terminal", "param_map": {"node_id": "node_id"}},
                            {"type": "skill", "label": "AI Steps", "tone": "cyan", "skill_id": "suggest_node_next_steps", "param_map": {"node_id": "node_id"}},
                        ],
                    },
                    {
                        "kind": "file_drop",
                        "title": "Drag & Drop File / Folder Transfer (One-Way Host -> Node Only)",
                        "description": "Drop files or folders here (or click Browse) to send to an SSH-paired workstation over BashCraft with resumable rsync. Mobile PWA companions and reverse Node -> Host pulls are excluded.",
                        "skill_id": "bashcraft_send_file",
                        "submit_label": "Stage Host -> Node Transfer (Approval + pkexec)",
                        "submit_tone": "cyan",
                    },
                    {
                        "kind": "cli_snippet",
                        "title": "BashCraft Governed CLI Shortcuts",
                        "commands": [
                            {"label": "bashcraft list", "command": "bashcraft list"},
                            {"label": "bashcraft sessions", "command": "bashcraft sessions"},
                            {"label": "bashcraft run systemd_failed", "command": "bashcraft run systemd_failed"},
                            {"label": "bashcraft run hive_journal", "command": "bashcraft run hive_journal"},
                            {"label": "bashcraft run net_sockets", "command": "bashcraft run net_sockets"},
                            {"label": "bashcraft run df_health", "command": "bashcraft run df_health"},
                        ],
                    },
                ],
            },
            {
                "id": "w3",
                "type": "composed",
                "title": "Active BashCraft Remote Tunnel Leases",
                "col_span": 12,
                "components": [
                    {
                        "kind": "data_table",
                        "source": "remote_sessions",
                        "searchable": True,
                        "limit": 12,
                        "columns": [
                            {"key": "session_id", "label": "Session"},
                            {"key": "node_id", "label": "Node"},
                            {"key": "host_target", "label": "LAN Target"},
                            {"key": "ssh_user", "label": "User"},
                            {"key": "status", "label": "Status", "badge": True},
                            {"key": "remaining_seconds", "label": "TTL (s)"},
                            {"key": "reason", "label": "Reason"},
                        ],
                        "row_actions": [
                            {"type": "cli", "label": "Revoke & Close", "tone": "red", "command": "bashcraft revoke {session_id}"},
                        ],
                    }
                ],
            },
        ],
    },
    "ai_lab": {
        "schema_version": 2,
        "name": "Self-Improving AI & WebShield Studio",
        "description": "Knowledgebank v2.1 drills, gap escalation, Cloud BYOK controls, and WebShield SFTP monitoring.",
        "widgets": [
            {"id": "w1", "type": "knowledge_trainer_studio", "title": "Self-Improving AI & 24 Drills", "col_span": 6},
            {"id": "w2", "type": "webshield_panel", "title": "WebShield SFTP Monitor", "col_span": 6},
            {"id": "w3", "type": "policy_control_center", "title": "AI Engine & Alerting Policy", "col_span": 6},
            {"id": "w4", "type": "vault_fim_explorer", "title": "Vault & Forensic Ledger", "col_span": 6},
        ],
    },
    "minimal_tier0": {
        "schema_version": 2,
        "name": "Minimal Tier-0 Workstation",
        "description": "Lightweight low-CPU Node workspace for 2-core laptops (Host-delegated AI).",
        "widgets": [
            {"id": "w1", "type": "security_posture", "title": "Node Attestation", "col_span": 4},
            {"id": "w2", "type": "updater_card", "title": "15m Pull-Only Updater", "col_span": 4},
            {"id": "w3", "type": "policy_control_center", "title": "Pause & AI Engine", "col_span": 4},
            {"id": "w4", "type": "fleet_map", "title": "Host Hub Connection & Pairing", "col_span": 6},
            {"id": "w5", "type": "quarantine_manager", "title": "ClamAV Quick Scan", "col_span": 6},
            {"id": "w6", "type": "skill_audit_log", "title": "Recent Actions", "col_span": 12},
        ],
    },
    "mobileman_reach": {
        "schema_version": 2,
        "name": "MobileMan Capabilities & WAN Reach",
        "description": "Register and manage MobileMan LAN pairing, Host Ed25519 WAN identity, single-tenant VPS relay reach, and per-phone read-only WAN credentials.",
        "widgets": [
            {"id": "w1", "type": "mobileman_reach", "title": "MobileMan WAN Reach & Phone Registration", "subtitle": "Host-only read-only WAN provisioning, scannable QR codes & device revocation", "col_span": 12},
            {"id": "w2", "type": "fleet_map", "title": "Connected Nodes & Mobile Companions", "col_span": 6},
            {"id": "w3", "type": "skill_audit_log", "title": "Registration & Access Audit Trail", "col_span": 6},
        ],
    },
}


def _safe_str(val: Any, max_len: int = 240, default: str = "") -> str:
    s = str(val if val is not None else default).strip()
    low = s.lower()
    for bad in FORBIDDEN_GENUI_TOKENS:
        if bad in low:
            raise ValueError(f"GenUI security gate blocked forbidden token: {bad!r}")
    return s[:max_len]


def _safe_tone(val: Any, default: str = "cyan") -> str:
    t = str(val or default).strip().lower()
    return t if t in ALLOWED_TONES else default


def _validate_action(raw: Any, *, allowed_skill_ids: Optional[Set[str]] = None) -> Optional[Dict[str, Any]]:
    if not isinstance(raw, dict):
        return None
    label = _safe_str(raw.get("label") or raw.get("title") or "Run", 48)
    tone = _safe_tone(raw.get("tone"), "cyan")
    action_type = str(raw.get("type") or "").strip().lower()

    if action_type == "skill" or (not action_type and raw.get("skill_id")):
        sid = _safe_str(raw.get("skill_id"), 64)
        if not sid or (allowed_skill_ids is not None and sid not in allowed_skill_ids):
            return None
        params = raw.get("params") if isinstance(raw.get("params"), dict) else {}
        clean_params = {
            _safe_str(k, 32): (v if isinstance(v, (int, float, bool)) else _safe_str(v, 160))
            for k, v in list(params.items())[:8]
        }
        return {"type": "skill", "label": label, "tone": tone, "skill_id": sid, "params": clean_params}

    if action_type == "cli" or (not action_type and raw.get("command")):
        cmd = _safe_str(raw.get("command"), 200)
        if not cmd:
            return None
        return {"type": "cli", "label": label, "tone": tone, "command": cmd}

    if action_type == "preset":
        preset = _safe_str(raw.get("preset"), 48)
        if preset not in DEFAULT_GENUI_PRESETS:
            return None
        return {"type": "preset", "label": label, "tone": tone, "preset": preset}

    if action_type == "genui":
        prompt = _safe_str(raw.get("prompt"), 220)
        if not prompt:
            return None
        return {"type": "genui", "label": label, "tone": tone, "prompt": prompt}

    if action_type == "guide":
        sec = _safe_str(raw.get("section") or raw.get("section_id") or "visual_tour", 48)
        mode = _safe_str(raw.get("mode") or "drawer", 16).lower()
        if mode not in ("drawer", "pin"):
            mode = "drawer"
        query = _safe_str(raw.get("query") or "", 120)
        return {"type": "guide", "label": label, "tone": tone, "section": sec, "mode": mode, "query": query}

    return None


def _validate_component(
    raw: Any,
    *,
    allowed_skill_ids: Optional[Set[str]] = None,
    depth: int = 0,
) -> Optional[Dict[str, Any]]:
    if not isinstance(raw, dict) or depth > 3:
        return None
    kind = str(raw.get("kind") or "").strip().lower()
    if kind not in ALLOWED_COMPONENT_KINDS:
        return None

    if kind == "callout":
        return {
            "kind": "callout",
            "tone": _safe_tone(raw.get("tone"), "cyan"),
            "title": _safe_str(raw.get("title"), 80),
            "text": _safe_str(raw.get("text"), 360),
        }

    if kind == "kpi_strip":
        items = []
        for it in (raw.get("items") or [])[:6]:
            if not isinstance(it, dict):
                continue
            items.append(
                {
                    "label": _safe_str(it.get("label"), 48),
                    "value": _safe_str(it.get("value"), 48) if it.get("value") is not None else None,
                    "bind": _safe_str(it.get("bind"), 80) if it.get("bind") else None,
                    "suffix": _safe_str(it.get("suffix"), 16),
                    "tone": _safe_tone(it.get("tone"), "cyan"),
                }
            )
        if not items:
            return None
        return {"kind": "kpi_strip", "items": items}

    if kind == "bar_meter":
        meters = []
        for m in (raw.get("meters") or [])[:8]:
            if not isinstance(m, dict):
                continue
            val = m.get("value")
            num_val = max(0.0, min(100.0, float(val))) if isinstance(val, (int, float)) else None
            meters.append(
                {
                    "label": _safe_str(m.get("label"), 64),
                    "value": num_val,
                    "bind": _safe_str(m.get("bind"), 80) if m.get("bind") else None,
                    "max": max(1.0, float(m.get("max") or 100.0)),
                    "unit": _safe_str(m.get("unit"), 16, "%"),
                    "tone": _safe_tone(m.get("tone"), "emerald"),
                }
            )
        if not meters:
            return None
        return {"kind": "bar_meter", "meters": meters}

    if kind == "mini_chart":
        ctype = str(raw.get("chart_type") or "bar").strip().lower()
        if ctype not in ALLOWED_CHART_TYPES:
            ctype = "bar"
        source = _safe_str(raw.get("source"), 64) if raw.get("source") else "static"
        series = []
        for pt in (raw.get("series") or [])[:12]:
            if not isinstance(pt, dict):
                continue
            try:
                v = float(pt.get("value", 0))
            except (TypeError, ValueError):
                v = 0.0
            series.append(
                {
                    "label": _safe_str(pt.get("label"), 36),
                    "value": v,
                    "tone": _safe_tone(pt.get("tone"), "cyan"),
                }
            )
        return {
            "kind": "mini_chart",
            "chart_type": ctype,
            "title": _safe_str(raw.get("title"), 80),
            "source": source,
            "series": series,
        }

    if kind == "kv_list":
        rows = []
        for r in (raw.get("rows") or [])[:12]:
            if not isinstance(r, dict):
                continue
            rows.append(
                {
                    "key": _safe_str(r.get("key"), 64),
                    "value": _safe_str(r.get("value"), 120) if r.get("value") is not None else None,
                    "bind": _safe_str(r.get("bind"), 80) if r.get("bind") else None,
                    "badge": bool(r.get("badge", False)),
                    "tone": _safe_tone(r.get("tone"), "cyan"),
                }
            )
        if not rows:
            return None
        return {"kind": "kv_list", "rows": rows}

    if kind == "action_bar":
        actions = []
        for a in (raw.get("actions") or [])[:8]:
            va = _validate_action(a, allowed_skill_ids=allowed_skill_ids)
            if va:
                actions.append(va)
        if not actions:
            return None
        return {"kind": "action_bar", "actions": actions}

    if kind == "action_form":
        submit_skill = _safe_str(raw.get("skill_id"), 64) if raw.get("skill_id") else None
        submit_cli = _safe_str(raw.get("cli_template"), 180) if raw.get("cli_template") else None
        if submit_skill and allowed_skill_ids is not None and submit_skill not in allowed_skill_ids:
            return None
        if not submit_skill and not submit_cli:
            return None
        fields = []
        for f in (raw.get("fields") or [])[:8]:
            if not isinstance(f, dict):
                continue
            fname = _safe_str(f.get("name"), 40)
            if not fname or not re.match(r"^[A-Za-z0-9_]+$", fname):
                continue
            ftype = str(f.get("type") or "text").strip().lower()
            if ftype not in ALLOWED_FIELD_TYPES:
                ftype = "text"
            opt_src = _safe_str(f.get("options_source"), 48) if f.get("options_source") else None
            if opt_src and opt_src not in ALLOWED_OPTION_SOURCES:
                opt_src = None
            opts = []
            for o in (f.get("options") or [])[:24]:
                if isinstance(o, dict):
                    opts.append({"value": _safe_str(o.get("value"), 80), "label": _safe_str(o.get("label") or o.get("value"), 80)})
                else:
                    s = _safe_str(o, 80)
                    opts.append({"value": s, "label": s})
            fields.append(
                {
                    "name": fname,
                    "label": _safe_str(f.get("label") or fname, 60),
                    "type": ftype,
                    "default": f.get("default") if isinstance(f.get("default"), (int, float, bool)) else _safe_str(f.get("default"), 120),
                    "placeholder": _safe_str(f.get("placeholder"), 100),
                    "options_source": opt_src,
                    "options": opts,
                    "required": bool(f.get("required", False)),
                }
            )
        return {
            "kind": "action_form",
            "title": _safe_str(raw.get("title"), 80),
            "description": _safe_str(raw.get("description"), 180),
            "skill_id": submit_skill,
            "cli_template": submit_cli,
            "submit_label": _safe_str(raw.get("submit_label") or "Execute", 40),
            "submit_tone": _safe_tone(raw.get("submit_tone"), "emerald"),
            "fields": fields,
        }

    if kind == "data_table":
        source = _safe_str(raw.get("source") or "static", 48)
        if source not in ALLOWED_TABLE_SOURCES:
            source = "static"
        columns = []
        for c in (raw.get("columns") or [])[:8]:
            if isinstance(c, dict):
                columns.append(
                    {
                        "key": _safe_str(c.get("key"), 40),
                        "label": _safe_str(c.get("label") or c.get("key"), 40),
                        "badge": bool(c.get("badge", False)),
                    }
                )
        row_actions = []
        for ra in (raw.get("row_actions") or [])[:4]:
            va = _validate_action(ra, allowed_skill_ids=allowed_skill_ids)
            if va:
                if isinstance(ra, dict) and isinstance(ra.get("param_map"), dict):
                    va["param_map"] = {
                        _safe_str(k, 32): _safe_str(v, 48)
                        for k, v in list(ra["param_map"].items())[:4]
                    }
                row_actions.append(va)
        static_rows = []
        if source == "static":
            for sr in (raw.get("rows") or [])[:30]:
                if isinstance(sr, dict):
                    static_rows.append({_safe_str(k, 40): _safe_str(v, 160) for k, v in list(sr.items())[:8]})
        return {
            "kind": "data_table",
            "source": source,
            "searchable": bool(raw.get("searchable", True)),
            "filter_key": _safe_str(raw.get("filter_key"), 40) if raw.get("filter_key") else None,
            "filter_value": _safe_str(raw.get("filter_value"), 80) if raw.get("filter_value") else None,
            "limit": max(1, min(50, int(raw.get("limit") or 12))),
            "columns": columns,
            "rows": static_rows,
            "row_actions": row_actions,
        }

    if kind == "stepper":
        steps = []
        for idx, st in enumerate((raw.get("steps") or [])[:8], start=1):
            if not isinstance(st, dict):
                continue
            act = _validate_action(st.get("action"), allowed_skill_ids=allowed_skill_ids) if st.get("action") else None
            steps.append(
                {
                    "step": idx,
                    "title": _safe_str(st.get("title"), 80),
                    "detail": _safe_str(st.get("detail"), 220),
                    "status": _safe_str(st.get("status") or "ready", 24),
                    "action": act,
                }
            )
        if not steps:
            return None
        return {"kind": "stepper", "steps": steps}

    if kind == "log_stream":
        source = _safe_str(raw.get("source") or "audit_recent", 48)
        if source not in ALLOWED_LOG_SOURCES:
            source = "audit_recent"
        return {
            "kind": "log_stream",
            "source": source,
            "limit": max(1, min(30, int(raw.get("limit") or 8))),
            "title": _safe_str(raw.get("title"), 64),
        }

    if kind == "cli_snippet":
        cmds = []
        for c in (raw.get("commands") or [])[:6]:
            if isinstance(c, dict):
                cmd = _safe_str(c.get("command"), 180)
                if cmd:
                    cmds.append({"label": _safe_str(c.get("label") or cmd, 64), "command": cmd})
            else:
                cmd = _safe_str(c, 180)
                if cmd:
                    cmds.append({"label": cmd, "command": cmd})
        return {
            "kind": "cli_snippet",
            "title": _safe_str(raw.get("title"), 64),
            "placeholder": _safe_str(raw.get("placeholder") or "Run governed CLI command...", 80),
            "commands": cmds,
        }

    if kind == "file_drop":
        submit_skill = _safe_str(raw.get("skill_id") or "bashcraft_send_file", 64)
        if allowed_skill_ids is not None and submit_skill not in allowed_skill_ids:
            return None
        return {
            "kind": "file_drop",
            "title": _safe_str(raw.get("title") or "Drag & Drop Host -> Node File Transfer", 80),
            "description": _safe_str(
                raw.get("description")
                or "Drop local files/folders here or browse to stage an approved one-way BashCraft SSH transfer.",
                220,
            ),
            "skill_id": submit_skill,
            "default_node": _safe_str(raw.get("default_node"), 64),
            "default_remote_dest": _safe_str(raw.get("default_remote_dest"), 120),
            "default_resume": bool(raw.get("default_resume", True)),
            "submit_label": _safe_str(raw.get("submit_label") or "Stage Host -> Node Transfer (Approval + pkexec)", 60),
            "submit_tone": _safe_tone(raw.get("submit_tone"), "cyan"),
        }

    if kind == "diff_view":
        src = _safe_str(raw.get("source") or "static", 48)
        if src not in ("sniper.latest_diff", "fleet.version_diff", "static"):
            src = "static"
        before_raw = raw.get("before") if isinstance(raw.get("before"), dict) else {}
        after_raw = raw.get("after") if isinstance(raw.get("after"), dict) else {}
        before = {_safe_str(k, 48): _safe_str(v, 140) for k, v in list(before_raw.items())[:12]}
        after = {_safe_str(k, 48): _safe_str(v, 140) for k, v in list(after_raw.items())[:12]}
        actions = []
        for a in (raw.get("actions") or [])[:4]:
            va = _validate_action(a, allowed_skill_ids=allowed_skill_ids)
            if va:
                actions.append(va)
        return {
            "kind": "diff_view",
            "title": _safe_str(raw.get("title") or "State Comparison Diff", 80),
            "source": src,
            "left_label": _safe_str(raw.get("left_label") or "Before / Baseline", 56),
            "right_label": _safe_str(raw.get("right_label") or "After / Target", 56),
            "before": before,
            "after": after,
            "actions": actions,
        }

    if kind == "exec_timeline":
        src = _safe_str(raw.get("source") or "sniper.executions", 48)
        if src not in ("sniper.executions", "fleet.recent_tasks", "fleet.correlation_alerts", "static"):
            src = "sniper.executions"
        items = []
        for it in (raw.get("items") or [])[:12]:
            if isinstance(it, dict):
                items.append(
                    {
                        "title": _safe_str(it.get("title"), 80),
                        "target": _safe_str(it.get("target"), 64),
                        "status": _safe_str(it.get("status") or "done", 32),
                        "detail": _safe_str(it.get("detail"), 220),
                    }
                )
        return {
            "kind": "exec_timeline",
            "title": _safe_str(raw.get("title") or "Live Execution Timeline", 80),
            "source": src,
            "limit": max(1, min(25, int(raw.get("limit") or 8))),
            "items": items,
        }

    if kind == "target_matrix":
        src = _safe_str(raw.get("source") or "fleet.nodes", 48)
        if src != "fleet.nodes":
            src = "fleet.nodes"
        node_actions = []
        for na in (raw.get("node_actions") or [])[:4]:
            va = _validate_action(na, allowed_skill_ids=allowed_skill_ids)
            if va:
                node_actions.append(va)
        return {
            "kind": "target_matrix",
            "title": _safe_str(raw.get("title") or "Fleet Target Matrix", 80),
            "source": src,
            "show_rollback": bool(raw.get("show_rollback", True)),
            "show_sniper": bool(raw.get("show_sniper", True)),
            "node_actions": node_actions,
        }

    if kind == "tabs":
        tabs = []
        for idx, t in enumerate((raw.get("tabs") or [])[:5], start=1):
            if not isinstance(t, dict):
                continue
            children = []
            for ch in (t.get("components") or [])[:6]:
                vc = _validate_component(ch, allowed_skill_ids=allowed_skill_ids, depth=depth + 1)
                if vc:
                    children.append(vc)
            if children:
                tabs.append(
                    {
                        "id": f"tab-{idx}",
                        "label": _safe_str(t.get("label") or f"Tab {idx}", 40),
                        "components": children,
                    }
                )
        if not tabs:
            return None
        return {"kind": "tabs", "tabs": tabs}

    return None


def validate_genui_blueprint(
    bp: Dict[str, Any],
    *,
    allowed_skill_ids: Optional[Set[str]] = None,
) -> Dict[str, Any]:
    """Validate and sanitize a v1 (fixed widgets) or v2 (composable component tree) GenUI blueprint."""
    if not isinstance(bp, dict):
        raise ValueError("Blueprint must be a JSON object.")
    name = _safe_str(bp.get("name") or "Custom Unity Layout", 80)
    desc = _safe_str(bp.get("description") or "AI-composed FritShield Unity workspace.", 240)
    raw_widgets = bp.get("widgets")
    if not isinstance(raw_widgets, list) or not raw_widgets:
        raise ValueError("Blueprint must include a non-empty 'widgets' list.")

    clean_widgets: List[Dict[str, Any]] = []
    for idx, w in enumerate(raw_widgets[:12], start=1):
        if not isinstance(w, dict):
            continue
        wtype = str(w.get("type") or "").strip()
        if wtype not in ALLOWED_WIDGET_TYPES:
            continue
        try:
            col = max(3, min(12, int(w.get("col_span") or 6)))
        except (TypeError, ValueError):
            col = 6

        entry: Dict[str, Any] = {
            "id": f"w{idx}",
            "type": wtype,
            "title": _safe_str(w.get("title") or wtype.replace("_", " ").title(), 64),
            "col_span": col,
        }
        if w.get("subtitle"):
            entry["subtitle"] = _safe_str(w.get("subtitle"), 120)

        if wtype == "composed":
            comps = []
            for ch in (w.get("components") or [])[:10]:
                vc = _validate_component(ch, allowed_skill_ids=allowed_skill_ids, depth=0)
                if vc:
                    comps.append(vc)
            if not comps:
                continue
            entry["components"] = comps

        clean_widgets.append(entry)

    if not clean_widgets:
        raise ValueError("No valid widget types in blueprint.")

    out: Dict[str, Any] = {
        "schema_version": 2,
        "name": name,
        "description": desc,
        "widgets": clean_widgets,
    }
    if bp.get("rationale"):
        out["rationale"] = _safe_str(bp.get("rationale"), 240)
    if isinstance(bp.get("suggested_followups"), list):
        out["suggested_followups"] = [_safe_str(x, 80) for x in bp["suggested_followups"][:4] if str(x).strip()]
    return out


def _composed_panel(
    title: str,
    components: List[Dict[str, Any]],
    *,
    col_span: int = 6,
    subtitle: str = "",
) -> Dict[str, Any]:
    panel: Dict[str, Any] = {
        "type": "composed",
        "title": title,
        "col_span": col_span,
        "components": components,
    }
    if subtitle:
        panel["subtitle"] = subtitle
    return panel


def _build_node_warroom(
    node_id: str,
    role: str,
    fleet_nodes: List[Dict[str, Any]],
    remote_sessions: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    from .node_advisor import build_node_suggestions

    node = next((n for n in fleet_nodes if n["node_id"] == node_id), None)
    posture = node["posture"] if node else "UNKNOWN"
    tier = node["hardware_tier"] if node else 0
    score = float(node["attestation_score"]) if node else 0.0
    peer_ip = str((node or {}).get("peer_ip") or "").strip()
    online = bool((node or {}).get("online", False))
    is_host = role == "host"

    advisory = build_node_suggestions(
        node_id,
        fleet_snapshot={"nodes": fleet_nodes},
        remote_sessions=remote_sessions or [],
        role=role,
    )
    ssh_user = advisory.get("suggested_ssh_user") or ""
    tunnel_params: Dict[str, Any] = {
        "node_id": node_id,
        "ssh_user": ssh_user,
        "ttl_minutes": 15,
        "reason": f"War Room interactive BashCraft pop-up tunnel to {node_id}",
    }
    if peer_ip:
        tunnel_params["host_target"] = peer_ip

    widgets: List[Dict[str, Any]] = [
        _composed_panel(
            f"Target Node Dossier: {node_id}",
            [
                {
                    "kind": "callout",
                    "tone": "red" if advisory.get("risk_level") == "high" else ("gold" if advisory.get("risk_level") == "medium" or posture != "NORMAL" else "cyan"),
                    "title": f"Focused Operations on {node_id} ({'ONLINE' if online else 'OFFLINE'})",
                    "text": advisory.get("summary") or f"Tier-{tier} workstation routed via Host Hub. Live posture={posture}, attestation={score}.",
                },
                {
                    "kind": "kpi_strip",
                    "items": [
                        {"label": "Node ID", "value": node_id, "tone": "cyan"},
                        {"label": "LAN Target", "value": peer_ip or f"{node_id}.local", "tone": "primary"},
                        {"label": "Posture", "value": posture, "tone": "emerald" if posture == "NORMAL" else "gold"},
                        {"label": "Attestation", "value": f"{score:.0f}%", "tone": "emerald" if score >= 90 else "gold"},
                        {"label": "Hardware Tier", "value": f"Tier {tier}", "tone": "cyan"},
                    ],
                },
                {
                    "kind": "action_bar",
                    "actions": [
                        {"type": "skill", "label": "Query Live Telemetry", "tone": "primary", "skill_id": "node_query_status", "params": {"node_id": node_id}},
                        {"type": "skill", "label": "AI Suggest Next Steps", "tone": "cyan", "skill_id": "suggest_node_next_steps", "params": {"node_id": node_id}},
                        *(
                            [
                                {"type": "skill", "label": "Open BashCraft Pop-Up Tunnel", "tone": "emerald", "skill_id": "bashcraft_remote_terminal", "params": tunnel_params},
                                {"type": "skill", "label": "Attest Integrity", "tone": "cyan", "skill_id": "c2_attest_node", "params": {"node_id": node_id}},
                                {"type": "skill", "label": "Enforce ELEVATED", "tone": "gold", "skill_id": "c2_set_posture", "params": {"node_id": node_id, "posture": "ELEVATED"}},
                                {"type": "skill", "label": "CONTAINMENT", "tone": "red", "skill_id": "c2_set_posture", "params": {"node_id": node_id, "posture": "CONTAINMENT"}},
                                {"type": "skill", "label": "Restore NORMAL", "tone": "emerald", "skill_id": "c2_set_posture", "params": {"node_id": node_id, "posture": "NORMAL"}},
                                {"type": "skill", "label": "Purge AI Context", "tone": "gold", "skill_id": "c2_purge_context", "params": {"node_id": node_id}},
                                {"type": "skill", "label": "Revoke Node", "tone": "red", "skill_id": "revoke_hive_node", "params": {"node_id": node_id}},
                            ]
                            if is_host
                            else []
                        ),
                    ],
                },
            ],
            col_span=12,
            subtitle="Dynamically generated node war room with immediate controls & BashCraft remote tunnel",
        )
    ]

    # AI-Suggested Next Steps Panel (telemetry-aware, every step immediately clickable)
    widgets.append(
        _composed_panel(
            f"AI-Suggested Next Steps for {node_id}",
            [
                {
                    "kind": "callout",
                    "tone": "emerald" if advisory.get("risk_level") == "low" else "gold",
                    "title": f"Contextual Recommendations (Risk: {str(advisory.get('risk_level', 'low')).upper()})",
                    "text": " ".join(advisory.get("findings") or [])[:320],
                },
                {
                    "kind": "stepper",
                    "steps": [
                        {
                            "title": f"{idx}. {st['title']}",
                            "detail": st["detail"],
                            "action": st.get("action"),
                        }
                        for idx, st in enumerate(advisory.get("steps") or [], start=1)
                    ],
                },
            ],
            col_span=6,
            subtitle="Live telemetry-driven actions + 1-click BashCraft tunnel staging",
        )
    )

    if is_host:
        widgets.append(
            _composed_panel(
                f"BashCraft Ephemeral Remote Tunnel -> {node_id}",
                [
                    {
                        "kind": "callout",
                        "tone": "emerald",
                        "title": "Pop-Up CMD Window Tunnel (Remote Kernel + One-Way :send + Local CLI + AI Co-Pilot)",
                        "text": "Approving opens a standalone terminal window tunnelled via key-only LAN SSH with :send <local> [remote] (Host -> Node ONLY; Node -> Host blocked), :kernel, :sudo, :shell, :local, :unity, :bc, :carrier, and :ai commands.",
                    },
                    {
                        "kind": "action_form",
                        "title": "Launch Specialized Pop-Up Tunnel or One-Shot Probe",
                        "description": "Leave 'Optional One-Shot Command' blank to open the interactive pop-up CMD window.",
                        "skill_id": "bashcraft_remote_terminal",
                        "submit_label": "Stage Pop-Up Tunnel (Approval + pkexec)",
                        "submit_tone": "emerald",
                        "fields": [
                            {"name": "node_id", "label": "Target Node", "type": "select", "default": node_id, "options_source": "$ssh_fleet_nodes"},
                            {"name": "ssh_user", "label": "Remote SSH Username", "type": "text", "default": ssh_user, "placeholder": "e.g. alice"},
                            {"name": "host_target", "label": "LAN IP / .local Target", "type": "text", "default": peer_ip, "placeholder": f"{node_id}.local"},
                            {"name": "ttl_minutes", "label": "Lease TTL (minutes, 1-60)", "type": "number", "default": 15},
                            {"name": "remote_cmd", "label": "Optional One-Shot Command (blank = Pop-Up CMD Window)", "type": "text", "placeholder": "Leave blank for interactive pop-up tunnel"},
                            {"name": "reason", "label": "Audit Justification", "type": "text", "default": f"War Room admin intervention on {node_id}"},
                        ],
                    },
                    {
                        "kind": "file_drop",
                        "title": f"Drag & Drop File / Backup -> {node_id} (Host -> Node Only)",
                        "description": "Drop files or folders here (or paste a multi-GB archive path) to transfer over the active BashCraft SSH tunnel with resumable rsync.",
                        "skill_id": "bashcraft_send_file",
                        "default_node": node_id,
                        "submit_label": "Stage One-Way Transfer (Approval + pkexec)",
                        "submit_tone": "cyan",
                    },
                    {
                        "kind": "cli_snippet",
                        "title": "BashCraft Tunnel & Node CLI Shortcuts",
                        "commands": [
                            {"label": f"bashcraft tunnel {node_id}", "command": f"bashcraft tunnel {node_id}"},
                            {"label": f"bashcraft suggest {node_id}", "command": f"bashcraft suggest {node_id}"},
                            {"label": "bashcraft sessions", "command": "bashcraft sessions"},
                            {"label": "bashcraft list", "command": "bashcraft list"},
                        ],
                    },
                ],
                col_span=6,
                subtitle="Human-approved, pkexec-gated, time-boxed & SHA-256 audited",
            )
        )

        widgets.append(
            _composed_panel(
                f"Dispatch Signed Directive -> {node_id}",
                [
                    {
                        "kind": "action_form",
                        "title": "Ed25519 C2 Command Builder",
                        "description": "Every directive creates a 1-click Approval Card before execution.",
                        "skill_id": "dispatch_node_command",
                        "submit_label": "Queue C2 Directive",
                        "submit_tone": "gold",
                        "fields": [
                            {"name": "node_id", "label": "Target Node", "type": "select", "default": node_id, "options_source": "$fleet_nodes_with_all"},
                            {"name": "cmd", "label": "Allowlisted Command", "type": "select", "default": "endpoint_check", "options_source": "$c2_actions"},
                        ],
                    },
                    {
                        "kind": "cli_snippet",
                        "title": "Direct C2 CLI Shortcuts",
                        "commands": [
                            {"label": f"fleet query {node_id}", "command": f"fleet query {node_id}"},
                            {"label": f"c2 attest {node_id}", "command": f"c2 attest {node_id}"},
                            {"label": f"c2 purge {node_id}", "command": f"c2 purge {node_id}"},
                        ],
                    },
                ],
                col_span=6,
            )
        )

        widgets.append(
            _composed_panel(
                "Active BashCraft Remote Tunnel Leases",
                [
                    {
                        "kind": "data_table",
                        "source": "remote_sessions",
                        "searchable": True,
                        "limit": 8,
                        "columns": [
                            {"key": "session_id", "label": "Session"},
                            {"key": "node_id", "label": "Node"},
                            {"key": "host_target", "label": "Target"},
                            {"key": "status", "label": "Status", "badge": True},
                            {"key": "remaining_seconds", "label": "TTL (s)"},
                        ],
                        "row_actions": [
                            {"type": "cli", "label": "Revoke", "tone": "red", "command": "bashcraft revoke {session_id}"},
                        ],
                    }
                ],
                col_span=6,
            )
        )

    widgets.append(
        _composed_panel(
            "Fleet Attestation & Hub Messages",
            [
                {"kind": "mini_chart", "chart_type": "horizontal_bar", "title": "Fleet Attestation Scores (%)", "source": "fleet_attestation"},
                {"kind": "log_stream", "source": "fleet.recent_messages", "limit": 6, "title": "Recent Hub-and-Spoke Traffic"},
            ],
            col_span=12,
        )
    )

    return {
        "name": f"Node War Room: {node_id}",
        "description": f"Dynamically synthesized target operations workspace for {node_id} with AI next steps & BashCraft remote tunnel.",
        "rationale": f"Synthesized a targeted war room for {node_id} with live telemetry next steps, BashCraft pop-up tunnel controls, and signed C2 directives.",
        "suggested_followups": [
            "add an audit log table",
            "add a clamav scan form",
            "switch to bashcraft_ops",
            "switch to command center",
        ],
        "widgets": widgets,
    }


def synthesize_genui_blueprint(
    instruction: str,
    *,
    role: str,
    fleet_snapshot: Dict[str, Any],
    skills: List[Dict[str, Any]],
    current_blueprint: Optional[Dict[str, Any]] = None,
    remote_sessions: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """
    True generative synthesizer: reads the operator's prompt + live role/fleet/skill state
    and composes a bespoke, interactive declarative UI blueprint from composable primitives.
    """
    text = str(instruction or "").strip()
    low = text.lower()
    is_host = role == "host"
    allowed_ids = {s["id"] for s in skills}
    fleet_nodes = fleet_snapshot.get("nodes") or []

    # 0. Interactive User's Guide / Training Panel synthesis ("build a user guide for ...", "pin the guide for ...")
    if any(
        tok in low
        for tok in (
            "user guide", "user's guide", "users guide", "training guide",
            "guide panel", "hud guide", "coach panel", "tutorial panel",
            "interactive guide", "pin the guide", "pin guide", "manifest guide",
        )
    ):
        from .guide_engine import manifest_guide_into_blueprint, search_user_guide

        srch = search_user_guide(text, role=role, allowed_skill_ids=allowed_ids, limit=1)
        sec_id = (srch.get("matches") or [{}])[0].get("id") or "visual_tour"
        base_bp = current_blueprint or DEFAULT_GENUI_PRESETS["minimal_tier0" if role == "node" else "command_center"]
        return manifest_guide_into_blueprint(
            base_bp,
            sec_id,
            role=role,
            allowed_skill_ids=allowed_ids,
            mode="pin" if current_blueprint else "replace",
        )

    # 1. Targeted node war room if prompt mentions a specific paired node
    for node in fleet_nodes:
        nid = node["node_id"]
        if nid.lower() in low:
            raw = _build_node_warroom(nid, role, fleet_nodes, remote_sessions=remote_sessions)
            return validate_genui_blueprint(raw, allowed_skill_ids=allowed_ids)

    # 1b. BashCraft & Remote Admin Tunnel / Drag-and-Drop File Transfer Cockpit
    if is_host and any(
        tok in low
        for tok in (
            "bashcraft",
            "remote tunnel",
            "remote admin",
            "ssh tunnel",
            "pop-up tunnel",
            "popup tunnel",
            "drag and drop",
            "drag-and-drop",
            "file drop",
            "file transfer",
            "dropzone",
        )
    ):
        return validate_genui_blueprint(copy.deepcopy(DEFAULT_GENUI_PRESETS["bashcraft_ops"]), allowed_skill_ids=allowed_ids)

    # 2. Onboarding / Pairing interactive wizard
    if any(tok in low for tok in ("onboard", "wizard", "enroll", "pair a new", "setup workstation", "new laptop", "pairing workflow")):
        steps = (
            [
                {
                    "title": "1. Verify Host Hub & Fleet Readiness",
                    "detail": "Confirm Host Hive (:8790) posture and current paired workstations.",
                    "action": {"type": "skill", "label": "Inspect Fleet", "tone": "cyan", "skill_id": "hive_fleet_status", "params": {}},
                },
                {
                    "title": "2. Run Pre-Enrollment Doctor Check",
                    "detail": "Confirm IPv4/DNS, UFW, Ed25519 keys, and pull-only boundary.",
                    "action": {"type": "skill", "label": "Run Doctor", "tone": "cyan", "skill_id": "doctor_check", "params": {}},
                },
                {
                    "title": "3. Issue Single-Use 10m Pairing Key",
                    "detail": "Generate a cryptographic FRIT-XXXX-XXXX-XXXX key for a workstation (1-click Approval Card).",
                    "action": {"type": "skill", "label": "Generate Node Key", "tone": "emerald", "skill_id": "generate_pair_code", "params": {}},
                },
                {
                    "title": "4. Pair MobileMan Phone (Operator)",
                    "detail": "Issue a single-use mobile_operator key for HTTPS (:8791) and print the Android setup link & CA fingerprint.",
                    "action": {"type": "skill", "label": "Pair Phone", "tone": "cyan", "skill_id": "generate_mobile_pair_code", "params": {"role": "mobile_operator"}},
                },
                {
                    "title": "5. Attest Newly Paired Fleet",
                    "detail": "Verify Ed25519 pinning and 100% attestation once the node joins.",
                    "action": {"type": "skill", "label": "Attest All", "tone": "gold", "skill_id": "c2_attest_node", "params": {"node_id": "*"}},
                },
            ]
            if is_host
            else [
                {
                    "title": "1. Auto-Discover Host Hub on LAN",
                    "detail": "Probe LAN/mDNS for FritShield Host Hive (:8790).",
                    "action": {"type": "skill", "label": "Discover Host", "tone": "cyan", "skill_id": "discover_host", "params": {}},
                },
                {
                    "title": "2. Verify Lightweight Auditd & Local Health",
                    "detail": "Confirm auditd rules and Tier-0/1/2/3 readiness before joining.",
                    "action": {"type": "skill", "label": "Check Auditd", "tone": "cyan", "skill_id": "auditd_status", "params": {}},
                },
                {
                    "title": "3. Redeem Host Pairing Key",
                    "detail": "Paste the single-use FRIT-XXXX-XXXX-XXXX key in the form on the right.",
                    "action": {"type": "cli", "label": "CLI Help: pair", "tone": "muted", "command": "man pair"},
                },
            ]
        )
        right_panel = (
            _composed_panel(
                "Paired Workstations Table",
                [
                    {
                        "kind": "data_table",
                        "source": "fleet.nodes",
                        "searchable": True,
                        "columns": [
                            {"key": "node_id", "label": "Node ID"},
                            {"key": "hardware_tier", "label": "Tier", "badge": True},
                            {"key": "posture", "label": "Posture", "badge": True},
                            {"key": "attestation_score", "label": "Score"},
                        ],
                        "row_actions": [
                            {"type": "skill", "label": "Query", "tone": "cyan", "skill_id": "node_query_status", "param_map": {"node_id": "node_id"}},
                            {"type": "skill", "label": "Attest", "tone": "gold", "skill_id": "c2_attest_node", "param_map": {"node_id": "node_id"}},
                        ],
                    }
                ],
                col_span=6,
            )
            if is_host
            else _composed_panel(
                "1-Click Ed25519 Host Pairing Form",
                [
                    {
                        "kind": "action_form",
                        "title": "Redeem Pairing Key",
                        "description": "Pins Host Ed25519 pubkey and stores 0600 node token safely.",
                        "skill_id": "pair_with_host",
                        "submit_label": "Request Pairing Approval",
                        "submit_tone": "emerald",
                        "fields": [
                            {"name": "pair_code", "label": "Host Pairing Key", "type": "text", "placeholder": "FRIT-XXXX-XXXX-XXXX", "required": True},
                        ],
                    }
                ],
                col_span=6,
            )
        )
        return validate_genui_blueprint(
            {
                "name": "Interactive Workstation Onboarding Wizard",
                "description": f"Generated step-by-step Ed25519 pairing & fleet verification wizard ({role.upper()} edition).",
                "rationale": "Composed an interactive stepper + live pairing controls tailored to your current role.",
                "suggested_followups": ["add a chart of fleet attestation", "add audit log stream", "switch to fleet_c2"],
                "widgets": [
                    _composed_panel("Onboarding Steps", [{"kind": "stepper", "steps": steps}], col_span=6),
                    right_panel,
                    _composed_panel(
                        "Live Hub-and-Spoke Pairing Bus",
                        [{"kind": "log_stream", "source": "fleet.recent_messages", "limit": 8}],
                        col_span=12,
                    ),
                ],
            },
            allowed_skill_ids=allowed_ids,
        )

    # 2b. Live System Monitor (CPU/RAM/GPU Sparklines, Top Processes, Live Services & Journald)
    if any(tok in low for tok in ("system monitor", "live monitor", "vitals", "sparkline", "cpu", "gpu", "top process", "journal", "live telemetry")):
        return validate_genui_blueprint(
            {
                "name": f"Live System & Security Monitor ({role.upper()})",
                "description": "Real-time CPU/RAM/Disk/GPU sparklines, top processes, live systemd unit states & journald security stream.",
                "rationale": "Synthesized a full live observability dashboard powered by Unity's pure-Python telemetry collector.",
                "suggested_followups": ["add a service restart form", "add an audit log table", "switch to command_center"],
                "widgets": [
                    _composed_panel(
                        "Live System Vitals",
                        [
                            {
                                "kind": "kpi_strip",
                                "items": [
                                    {"label": "CPU Load", "bind": "telemetry.cpu_pct", "suffix": "%", "tone": "cyan"},
                                    {"label": "RAM Used", "bind": "telemetry.memory.percent", "suffix": "%", "tone": "emerald"},
                                    {"label": "Root Disk", "bind": "telemetry.disk.percent", "suffix": "%", "tone": "gold"},
                                    {"label": "Net RX", "bind": "telemetry.network.rx_kbs", "suffix": " KB/s", "tone": "primary"},
                                ],
                            },
                            {
                                "kind": "bar_meter",
                                "meters": [
                                    {"label": "CPU Utilization", "bind": "telemetry.cpu_pct", "max": 100, "unit": "%", "tone": "cyan"},
                                    {"label": "Memory Utilization", "bind": "telemetry.memory.percent", "max": 100, "unit": "%", "tone": "emerald"},
                                    {"label": "Root Filesystem", "bind": "telemetry.disk.percent", "max": 100, "unit": "%", "tone": "gold"},
                                ],
                            },
                        ],
                        col_span=6,
                    ),
                    _composed_panel(
                        "Real-Time Sparklines (2m Rolling)",
                        [
                            {"kind": "mini_chart", "chart_type": "sparkline", "title": "CPU % Trend", "source": "cpu_history"},
                            {"kind": "mini_chart", "chart_type": "sparkline", "title": "Memory % Trend", "source": "mem_history"},
                        ],
                        col_span=6,
                    ),
                    _composed_panel(
                        "Top Running Processes",
                        [
                            {
                                "kind": "data_table",
                                "source": "telemetry.top_processes",
                                "searchable": True,
                                "limit": 8,
                                "columns": [
                                    {"key": "pid", "label": "PID"},
                                    {"key": "command", "label": "Process"},
                                    {"key": "user", "label": "User"},
                                    {"key": "cpu_pct", "label": "CPU %", "badge": True},
                                    {"key": "mem_pct", "label": "MEM %"},
                                ],
                            }
                        ],
                        col_span=6,
                    ),
                    _composed_panel(
                        "Live Systemd Security Units",
                        [
                            {
                                "kind": "data_table",
                                "source": "telemetry.services",
                                "searchable": True,
                                "limit": 10,
                                "columns": [
                                    {"key": "unit", "label": "Unit"},
                                    {"key": "active_state", "label": "State", "badge": True},
                                    {"key": "sub_state", "label": "Sub"},
                                    {"key": "pid", "label": "PID"},
                                ],
                                "row_actions": [
                                    {"type": "cli", "label": "Logs", "tone": "cyan", "command": "logs {unit} 15"},
                                ],
                            }
                        ],
                        col_span=6,
                    ),
                    _composed_panel(
                        "Live Journald Security Activity Feed",
                        [
                            {"kind": "log_stream", "source": "telemetry.journal_events", "limit": 12, "title": "Filtered FritShield + Ollama Journald Stream"},
                            {
                                "kind": "cli_snippet",
                                "title": "Observability CLI Shortcuts",
                                "commands": [
                                    {"label": "vitals", "command": "vitals"},
                                    {"label": "logs 20", "command": "logs 20"},
                                    {"label": "logs | grep -i warn", "command": "logs | grep -i warn"},
                                ],
                            },
                        ],
                        col_span=12,
                    ),
                ],
            },
            allowed_skill_ids=allowed_ids,
        )

    # 3. Service Manager / Daemon Control Center
    if any(tok in low for tok in ("service manager", "daemon", "restart service", "systemctl", "services console", "service control")):
        return validate_genui_blueprint(
            {
                "name": f"Governed Service Control Center ({role.upper()})",
                "description": "Inspect live systemd state, restart allowlisted services via pkexec approval, and toggle Game Mode pause.",
                "rationale": "Synthesized an interactive service manager bound strictly to role-allowlisted units.",
                "suggested_followups": ["add system gauges", "add a forensic audit table", "make restart form full width"],
                "widgets": [
                    _composed_panel(
                        "Service Operations & Quick Diagnostics",
                        [
                            {
                                "kind": "kpi_strip",
                                "items": [
                                    {"label": "Package Role", "bind": "role", "tone": "emerald"},
                                    {"label": "Pending Approvals", "bind": "approvals.length", "tone": "gold"},
                                    {"label": "Audit Entries", "bind": "audit_verify.entries", "tone": "cyan"},
                                ],
                            },
                            {
                                "kind": "action_bar",
                                "actions": [
                                    {"type": "skill", "label": "Inspect All Services", "tone": "primary", "skill_id": "service_status", "params": {}},
                                    {"type": "skill", "label": "Check Auditd", "tone": "cyan", "skill_id": "auditd_status", "params": {}},
                                    {"type": "skill", "label": "Check UFW", "tone": "cyan", "skill_id": "firewall_status", "params": {}},
                                    {"type": "skill", "label": "Pause (Game Mode)", "tone": "gold", "skill_id": "pause_monitoring", "params": {}},
                                    {"type": "skill", "label": "Resume All", "tone": "emerald", "skill_id": "resume_monitoring", "params": {}},
                                ],
                            },
                        ],
                        col_span=6,
                    ),
                    _composed_panel(
                        "Allowlisted Service Restart Form",
                        [
                            {
                                "kind": "action_form",
                                "title": "Safe Service Restart",
                                "description": "Only role-approved systemd units appear in this dropdown; execution requires 1-click approval.",
                                "skill_id": "restart_sentinel_service",
                                "submit_label": "Request Restart Approval",
                                "submit_tone": "gold",
                                "fields": [
                                    {"name": "service", "label": "Systemd Unit", "type": "select", "options_source": "$allowed_services"},
                                ],
                            }
                        ],
                        col_span=6,
                    ),
                    {"type": "service_matrix", "title": "Managed Role Units", "col_span": 6},
                    _composed_panel(
                        "Service CLI & Audit Stream",
                        [
                            {
                                "kind": "cli_snippet",
                                "title": "Service CLI Commands",
                                "commands": [
                                    {"label": "service status", "command": "service status"},
                                    {"label": "doctor", "command": "doctor"},
                                    {"label": "audit tail 8", "command": "audit tail 8"},
                                ],
                            },
                            {"kind": "log_stream", "source": "audit_recent", "limit": 6, "title": "Recent Audit Ledger"},
                        ],
                        col_span=6,
                    ),
                ],
            },
            allowed_skill_ids=allowed_ids,
        )

    # 4. Tabbed All-in-One Admin Cockpit
    if any(tok in low for tok in ("tab", "tabs", "all-in-one", "cockpit", "everything", "admin hub", "full admin")):
        sec_components: List[Dict[str, Any]] = [
            {
                "kind": "action_form",
                "title": "ClamAV On-Demand Scanner",
                "skill_id": "clam_scan_path",
                "submit_label": "Request Scan",
                "submit_tone": "emerald",
                "fields": [{"name": "path", "label": "Allowlisted Root", "type": "select", "default": "/tmp", "options_source": "$allowed_scan_roots"}],
            },
            {
                "kind": "action_bar",
                "actions": [
                    {"type": "skill", "label": "Doctor Check", "tone": "primary", "skill_id": "doctor_check", "params": {}},
                    {"type": "skill", "label": "UFW Firewall", "tone": "cyan", "skill_id": "firewall_status", "params": {}},
                    {"type": "skill", "label": "List USB", "tone": "cyan", "skill_id": "usb_devices", "params": {}},
                    *([{"type": "skill", "label": "Verify Ledger", "tone": "emerald", "skill_id": "verify_ledger", "params": {}}] if is_host else []),
                ],
            },
        ]
        fleet_components: List[Dict[str, Any]] = [
            {
                "kind": "data_table",
                "source": "fleet.nodes",
                "searchable": True,
                "columns": [
                    {"key": "node_id", "label": "Node"},
                    {"key": "hardware_tier", "label": "Tier", "badge": True},
                    {"key": "posture", "label": "Posture", "badge": True},
                    {"key": "attestation_score", "label": "Attestation"},
                ],
                "row_actions": [
                    {"type": "skill", "label": "Query", "tone": "cyan", "skill_id": "node_query_status", "param_map": {"node_id": "node_id"}},
                    *([{"type": "skill", "label": "Attest", "tone": "gold", "skill_id": "c2_attest_node", "param_map": {"node_id": "node_id"}}] if is_host else []),
                ],
            }
        ]
        ai_components: List[Dict[str, Any]] = [
            {
                "kind": "kv_list",
                "rows": [
                    {"key": "Active AI Engine", "bind": "ai_engine.provider", "badge": True, "tone": "cyan"},
                    {"key": "Local Ollama Model", "bind": "ai_engine.ollama_model"},
                    {"key": "Cloud Model (BYOK)", "bind": "ai_engine.cloud_model"},
                    {"key": "Cloud Key Configured", "bind": "ai_engine.cloud_key.configured", "badge": True, "tone": "emerald"},
                ],
            },
            {
                "kind": "action_bar",
                "actions": [
                    {"type": "skill", "label": "List Ollama Models", "tone": "cyan", "skill_id": "ollama_models", "params": {}},
                    *(
                        [
                            {"type": "skill", "label": "AI Advice Queue", "tone": "primary", "skill_id": "sentinel_advice", "params": {}},
                            {"type": "skill", "label": "Inspect Gaps", "tone": "cyan", "skill_id": "inspect_knowledge_gaps", "params": {}},
                            {"type": "skill", "label": "Run 24 Drills", "tone": "emerald", "skill_id": "run_gemma_drills", "params": {}},
                        ]
                        if is_host
                        else []
                    ),
                ],
            },
        ]
        return validate_genui_blueprint(
            {
                "name": "Zero-CLI Unified Admin Cockpit",
                "description": "Tabbed generative cockpit combining Security, Fleet, AI, Analytics, and Governed Skills.",
                "rationale": "Synthesized a multi-tab cockpit with live charts, searchable tables, and interactive forms.",
                "suggested_followups": ["add a usb allow/block form", "add a c2 posture form", "save this workspace"],
                "widgets": [
                    _composed_panel(
                        "Live Command Metrics",
                        [
                            {
                                "kind": "kpi_strip",
                                "items": [
                                    {"label": "Host Posture", "bind": "fleet.host_posture", "tone": "emerald"},
                                    {"label": "Paired Nodes", "bind": "fleet.node_count", "tone": "cyan"},
                                    {"label": "Pending Approvals", "bind": "approvals.length", "tone": "gold"},
                                    {"label": "Audit Chain", "bind": "audit_verify.entries", "suffix": " entries", "tone": "cyan"},
                                ],
                            }
                        ],
                        col_span=12,
                    ),
                    _composed_panel(
                        "Tabbed Operations Deck",
                        [
                            {
                                "kind": "tabs",
                                "tabs": [
                                    {"label": "Security & Scans", "components": sec_components},
                                    {"label": "Fleet & Nodes", "components": fleet_components},
                                    {"label": "AI & Models", "components": ai_components},
                                ],
                            }
                        ],
                        col_span=8,
                    ),
                    _composed_panel(
                        "Analytics & Telemetry Charts",
                        [
                            {"kind": "mini_chart", "chart_type": "donut", "title": "Skills by Risk Tier", "source": "skills_by_risk"},
                            {"kind": "mini_chart", "chart_type": "horizontal_bar", "title": "Node Attestation (%)", "source": "fleet_attestation"},
                        ],
                        col_span=4,
                    ),
                    _composed_panel(
                        "Searchable Forensic Audit Ledger",
                        [
                            {
                                "kind": "data_table",
                                "source": "audit_recent",
                                "searchable": True,
                                "limit": 10,
                                "columns": [
                                    {"key": "seq", "label": "#"},
                                    {"key": "event_type", "label": "Event", "badge": True},
                                    {"key": "entry_hash", "label": "SHA-256"},
                                ],
                            }
                        ],
                        col_span=12,
                    ),
                ],
            },
            allowed_skill_ids=allowed_ids,
        )

    # 5. Dynamic Multi-Topic Composer — assemble bespoke interactive components from ANY combination of user goals!
    composed_widgets: List[Dict[str, Any]] = []
    matched_topics: List[str] = []

    want_chart = any(w in low for w in ("chart", "graph", "visual", "analytics", "metric", "telemetry", "score", "breakdown"))
    want_table = any(w in low for w in ("table", "explorer", "search", "catalog", "inventory", "list"))
    want_form = any(w in low for w in ("form", "tool", "builder", "control", "manager", "station", "triage", "workbench", "custom"))

    if any(w in low for w in ("usb", "hardware", "usbguard", "peripheral")):
        matched_topics.append("USBGuard")
        comps: List[Dict[str, Any]] = [
            {
                "kind": "action_bar",
                "actions": [{"type": "skill", "label": "List Attached USB Devices", "tone": "primary", "skill_id": "usb_devices", "params": {}}],
            }
        ]
        if is_host:
            comps.append(
                {
                    "kind": "action_form",
                    "title": "Allow USB Device (Lockout-Safe)",
                    "skill_id": "usbguard_allow_device",
                    "submit_label": "Request Allow",
                    "submit_tone": "emerald",
                    "fields": [{"name": "device_id", "label": "USBGuard Device ID", "type": "number", "default": 1, "required": True}],
                }
            )
            comps.append(
                {
                    "kind": "action_form",
                    "title": "Block USB Device",
                    "skill_id": "usbguard_block_device",
                    "submit_label": "Request Block",
                    "submit_tone": "red",
                    "fields": [{"name": "device_id", "label": "USBGuard Device ID", "type": "number", "default": 1, "required": True}],
                }
            )
        composed_widgets.append(_composed_panel("USB Hardware & USBGuard Station", comps, col_span=6))

    if any(w in low for w in ("clam", "malware", "virus", "quarantine", "scan", "storage", "disk")):
        matched_topics.append("Malware & Storage")
        composed_widgets.append(
            _composed_panel(
                "Malware Triage & Storage Scanner",
                [
                    {
                        "kind": "action_form",
                        "title": "ClamAV Allowlisted Directory Scanner",
                        "description": "Scans remain safely constrained to /tmp, /var/tmp, and /home.",
                        "skill_id": "clam_scan_path",
                        "submit_label": "Request Scan Approval",
                        "submit_tone": "emerald",
                        "fields": [{"name": "path", "label": "Directory", "type": "select", "default": "/tmp", "options_source": "$allowed_scan_roots"}],
                    },
                    {
                        "kind": "action_bar",
                        "actions": [
                            {"type": "skill", "label": "Check Disk Usage", "tone": "cyan", "skill_id": "disk_usage", "params": {}},
                            {"type": "skill", "label": "System Health", "tone": "cyan", "skill_id": "system_health", "params": {}},
                        ],
                    },
                ],
                col_span=6,
            )
        )

    if any(w in low for w in ("sniper", "precision", "target matrix", "execution timeline")) and is_host:
        matched_topics.append("Remote Sniper AI")
        composed_widgets.append(
            _composed_panel(
                "Remote Sniper AI Planner & Execution",
                [
                    {
                        "kind": "action_form",
                        "title": "Sniper Precision Remote Command",
                        "cli_template": "sniper exec {node_id} {instruction}",
                        "submit_label": "Plan & Execute Sniper Command",
                        "submit_tone": "emerald",
                        "fields": [
                            {"name": "node_id", "label": "Target Node", "type": "select", "default": "*", "options_source": "$fleet_nodes_with_all"},
                            {"name": "instruction", "label": "Sniper Instruction", "type": "text", "default": "probe health and rollback status"},
                        ],
                    },
                    {"kind": "diff_view", "title": "Latest Sniper Plan Diff", "source": "sniper.latest_diff"},
                    {"kind": "exec_timeline", "title": "Sniper Execution Timeline", "source": "sniper.executions", "limit": 6},
                ],
                col_span=6,
            )
        )
        composed_widgets.append(
            _composed_panel(
                "Multi-Node Sniper Target Matrix",
                [{"kind": "target_matrix", "title": "Paired Fleet Nodes", "source": "fleet.nodes", "show_rollback": True, "show_sniper": True}],
                col_span=6,
            )
        )

    if any(w in low for w in ("rollback", "health gate", "lkg", "downgrade", "node update", "fleet update")) and is_host:
        matched_topics.append("Updates & Rollback")
        composed_widgets.append(
            _composed_panel(
                "Fleet Updates, Health Gate & 1-Click Rollback",
                [
                    {"kind": "diff_view", "title": "Active Version vs. Cached LKG Snapshot", "source": "fleet.version_diff"},
                    {
                        "kind": "action_bar",
                        "actions": [
                            {"type": "cli", "label": "Probe All Nodes", "tone": "cyan", "command": "node probe *"},
                            {"type": "cli", "label": "Update All Nodes", "tone": "emerald", "command": "node update *"},
                            {"type": "cli", "label": "Rollback All to LKG", "tone": "gold", "command": "node rollback *"},
                        ],
                    },
                    {"kind": "target_matrix", "title": "Node Rollback Matrix", "source": "fleet.nodes", "show_rollback": True, "show_sniper": False},
                ],
                col_span=6,
            )
        )

    if any(w in low for w in ("c2", "posture", "containment", "contain", "ed25519")) and is_host:
        matched_topics.append("Ed25519 C2")
        composed_widgets.append(
            _composed_panel(
                "Interactive Ed25519 C2 Posture Builder",
                [
                    {
                        "kind": "action_form",
                        "title": "Enforce Signed Fleet Posture",
                        "skill_id": "c2_set_posture",
                        "submit_label": "Queue Posture Directive",
                        "submit_tone": "gold",
                        "fields": [
                            {"name": "node_id", "label": "Target Node", "type": "select", "default": "*", "options_source": "$fleet_nodes_with_all"},
                            {"name": "posture", "label": "Posture Level", "type": "select", "default": "ELEVATED", "options_source": "$postures"},
                        ],
                    },
                    {
                        "kind": "action_bar",
                        "actions": [
                            {"type": "skill", "label": "Attest All Nodes", "tone": "cyan", "skill_id": "c2_attest_node", "params": {"node_id": "*"}},
                            {"type": "skill", "label": "Purge All AI Context", "tone": "red", "skill_id": "c2_purge_context", "params": {"node_id": "*"}},
                        ],
                    },
                    {
                        "kind": "action_form",
                        "title": "Revoke Paired Node & Token",
                        "skill_id": "revoke_hive_node",
                        "submit_label": "Revoke Node",
                        "submit_tone": "red",
                        "fields": [
                            {"name": "node_id", "label": "Target Node ID", "type": "select", "options_source": "$fleet_nodes"},
                        ],
                    },
                ],
                col_span=6,
            )
        )

    if any(w in low for w in ("network", "firewall", "ufw", "ssh", "samba", "lan", "port")):
        matched_topics.append("Network & Perimeter")
        composed_widgets.append(
            _composed_panel(
                "LAN Perimeter & Network Inspector",
                [
                    {
                        "kind": "action_bar",
                        "actions": [
                            {"type": "skill", "label": "LAN Interfaces", "tone": "primary", "skill_id": "network_interfaces", "params": {}},
                            {"type": "skill", "label": "UFW Firewall", "tone": "emerald", "skill_id": "firewall_status", "params": {}},
                            {"type": "skill", "label": "SSH Bastion", "tone": "cyan", "skill_id": "ssh_status", "params": {}},
                            {"type": "skill", "label": "Samba SMBv3", "tone": "cyan", "skill_id": "samba_status", "params": {}},
                        ],
                    },
                    {
                        "kind": "cli_snippet",
                        "title": "Network CLI Probes",
                        "commands": [
                            {"label": "network", "command": "network"},
                            {"label": "firewall", "command": "firewall"},
                            {"label": "doctor", "command": "doctor"},
                        ],
                    },
                ],
                col_span=6,
            )
        )

    if any(w in low for w in ("audit", "forensic", "ledger", "log", "compliance", "vault")):
        matched_topics.append("Forensic Audit")
        composed_widgets.append(
            _composed_panel(
                "Forensic Audit Explorer",
                [
                    {
                        "kind": "kpi_strip",
                        "items": [
                            {"label": "Ledger Valid", "bind": "audit_verify.valid", "tone": "emerald"},
                            {"label": "Total Entries", "bind": "audit_verify.entries", "tone": "cyan"},
                        ],
                    },
                    {
                        "kind": "data_table",
                        "source": "audit_recent",
                        "searchable": True,
                        "limit": 12,
                        "columns": [
                            {"key": "seq", "label": "#"},
                            {"key": "event_type", "label": "Event", "badge": True},
                            {"key": "entry_hash", "label": "SHA-256 Hash"},
                        ],
                    },
                    *(
                        [
                            {
                                "kind": "action_bar",
                                "actions": [{"type": "skill", "label": "Verify Full SHA-256 Chain", "tone": "emerald", "skill_id": "verify_ledger", "params": {}}],
                            }
                        ]
                        if is_host
                        else []
                    ),
                ],
                col_span=6,
            )
        )

    if any(w in low for w in ("webshield", "website", "sftp")) and is_host:
        matched_topics.append("WebShield")
        composed_widgets.append({"type": "webshield_panel", "title": "WebShield SFTP Monitor", "col_span": 6})

    if any(w in low for w in ("advice", "triage")) and is_host:
        matched_topics.append("AI Advice")
        composed_widgets.append(
            _composed_panel(
                "AI Advice Triage Console",
                [
                    {
                        "kind": "action_bar",
                        "actions": [{"type": "skill", "label": "Fetch Pending Advice", "tone": "primary", "skill_id": "sentinel_advice", "params": {}}],
                    },
                    {
                        "kind": "action_form",
                        "title": "Escalate Pending Item -> Cloud AI",
                        "skill_id": "escalate_advice",
                        "submit_label": "Request Escalation",
                        "submit_tone": "gold",
                        "fields": [{"name": "index", "label": "Advice Index", "type": "number", "default": 0}],
                    },
                    {
                        "kind": "action_form",
                        "title": "Apply Validated Advice",
                        "skill_id": "apply_advice",
                        "submit_label": "Request Apply",
                        "submit_tone": "emerald",
                        "fields": [{"name": "index", "label": "Advice Index", "type": "number", "default": 0}],
                    },
                ],
                col_span=6,
            )
        )

    if want_chart:
        matched_topics.append("Analytics")
        composed_widgets.append(
            _composed_panel(
                "Live Visual Analytics",
                [
                    {"kind": "mini_chart", "chart_type": "horizontal_bar", "title": "Fleet Attestation Scores (%)", "source": "fleet_attestation"},
                    {"kind": "mini_chart", "chart_type": "donut", "title": "Role Skills by Risk Tier", "source": "skills_by_risk"},
                    {"kind": "mini_chart", "chart_type": "bar", "title": "Skills by Category", "source": "skills_by_category"},
                ],
                col_span=6,
            )
        )

    if want_table and not any(w.get("title") == "Forensic Audit Explorer" for w in composed_widgets):
        matched_topics.append("Skill Explorer")
        composed_widgets.append(
            _composed_panel(
                "Interactive Governed Skill Explorer",
                [
                    {
                        "kind": "data_table",
                        "source": "skills",
                        "searchable": True,
                        "limit": 15,
                        "columns": [
                            {"key": "id", "label": "Skill ID"},
                            {"key": "category", "label": "Category", "badge": True},
                            {"key": "risk", "label": "Risk", "badge": True},
                            {"key": "title", "label": "Title"},
                        ],
                        "row_actions": [
                            {"type": "cli", "label": "Inspect", "tone": "cyan", "command": "man {id}"},
                        ],
                    }
                ],
                col_span=12,
            )
        )

    if composed_widgets and (len(matched_topics) >= 2 or want_chart or want_form or want_table or "usb" in low or "network" in low or "audit" in low):
        # Always top with a crisp KPI header if >= 2 custom panels were synthesized
        if len(composed_widgets) >= 2:
            composed_widgets.insert(
                0,
                _composed_panel(
                    "Workspace Overview",
                    [
                        {
                            "kind": "kpi_strip",
                            "items": [
                                {"label": "Role", "bind": "role", "tone": "emerald"},
                                {"label": "Host Posture", "bind": "fleet.host_posture", "tone": "cyan"},
                                {"label": "Paired Nodes", "bind": "fleet.node_count", "tone": "cyan"},
                                {"label": "Pending Approvals", "bind": "approvals.length", "tone": "gold"},
                            ],
                        }
                    ],
                    col_span=12,
                ),
            )
        topic_str = " + ".join(dict.fromkeys(matched_topics))
        return validate_genui_blueprint(
            {
                "name": f"Generated: {topic_str}"[:80],
                "description": f"Bespoke interactive workspace synthesized for: {text[:150]}",
                "rationale": f"Dynamically composed {len(composed_widgets)} interactive panels from live state and governed primitives.",
                "suggested_followups": [
                    "add a chart of fleet attestation",
                    "add a searchable audit log table",
                    "add a service restart form",
                ],
                "widgets": composed_widgets,
            },
            allowed_skill_ids=allowed_ids,
        )

    # 6. Named preset intents (preserving existing test expectations!)
    if "mobileman" in low or ("wan" in low and ("reach" in low or "phone" in low or "relay" in low or "register" in low)):
        return validate_genui_blueprint(copy.deepcopy(DEFAULT_GENUI_PRESETS["mobileman_reach"]), allowed_skill_ids=allowed_ids)
    if "sniper" in low:
        return validate_genui_blueprint(copy.deepcopy(DEFAULT_GENUI_PRESETS["sniper_ops"]), allowed_skill_ids=allowed_ids)
    if "rollback" in low or "health gate" in low or ("update" in low and ("fleet" in low or "node" in low)):
        return validate_genui_blueprint(copy.deepcopy(DEFAULT_GENUI_PRESETS["fleet_updates_rollback"]), allowed_skill_ids=allowed_ids)
    if "incident" in low or "breach" in low or "containment" in low:
        return validate_genui_blueprint(copy.deepcopy(DEFAULT_GENUI_PRESETS["incident_response"]), allowed_skill_ids=allowed_ids)
    if "fleet" in low or "c2" in low or "node" in low:
        return validate_genui_blueprint(copy.deepcopy(DEFAULT_GENUI_PRESETS["fleet_c2"]), allowed_skill_ids=allowed_ids)
    if "ai" in low or "drill" in low or "webshield" in low or "lab" in low:
        return validate_genui_blueprint(copy.deepcopy(DEFAULT_GENUI_PRESETS["ai_lab"]), allowed_skill_ids=allowed_ids)
    if "minimal" in low or "compact" in low or "tier 0" in low:
        return validate_genui_blueprint(copy.deepcopy(DEFAULT_GENUI_PRESETS["minimal_tier0"]), allowed_skill_ids=allowed_ids)

    return validate_genui_blueprint(copy.deepcopy(DEFAULT_GENUI_PRESETS["command_center"]), allowed_skill_ids=allowed_ids)


def refine_blueprint_conversationally(
    current_bp: Dict[str, Any],
    instruction: str,
    *,
    role: str = "host",
    allowed_skill_ids: Optional[Set[str]] = None,
) -> Optional[Dict[str, Any]]:
    """
    Incrementally refine the active GenUI layout without wiping existing panels:
    - Add/remove fixed domain widgets OR newly synthesized composable panels (charts, tables, forms, checklists, CLI runners)
    - Resize panels (`make <panel> full width` / `half width` / `compact`)
    - Rename workspace (`rename workspace to ...`)
    """
    low = instruction.lower().strip()
    widgets = [copy.deepcopy(w) for w in (current_bp.get("widgets") or [])]
    changed = False
    new_name = str(current_bp.get("name") or "Unity Layout")

    # Rename workspace
    m_rename = re.search(r"rename(?:\s+(?:workspace|dashboard|layout|view))?\s+(?:to\s+)?(.+)$", instruction, re.I)
    if m_rename:
        new_name = m_rename.group(1).strip(" '\"")[:80]
        changed = True

    # Resize panel
    if any(tok in low for tok in ("full width", "full-width", "12 col", "wide", "half width", "compact")):
        target_span = 12 if any(t in low for t in ("full width", "full-width", "12 col", "wide")) else (4 if "compact" in low else 6)
        for w in widgets:
            w_title_low = str(w.get("title") or "").lower()
            w_type_low = str(w.get("type") or "").lower()
            if any(word in w_title_low or word in w_type_low for word in re.findall(r"[a-z0-9_]{3,}", low) if word not in ("make", "full", "width", "half", "compact", "wide", "panel", "widget", "card")):
                w["col_span"] = target_span
                changed = True

    is_drag_drop = any(tok in low for tok in ("drag and drop", "drag-and-drop", "file drop", "drop box", "dropzone", "file transfer"))
    is_add = any(tok in low for tok in ("add ", "include ", "show me ", "pin ", "append ", "insert "))
    is_remove = (not is_drag_drop) and any(tok in low for tok in ("remove ", "hide ", "drop ", "delete "))

    if is_add:
        if any(tok in low for tok in ("user guide", "guide panel", "training guide", "coach panel", "help panel")):
            from .guide_engine import build_guide_genui_widget, search_user_guide

            srch = search_user_guide(instruction, role=role, allowed_skill_ids=allowed_skill_ids, limit=1)
            sec_id = (srch.get("matches") or [{}])[0].get("id") or "visual_tour"
            gw = build_guide_genui_widget(sec_id, role=role, allowed_skill_ids=allowed_skill_ids)
            widgets = [
                w
                for w in widgets
                if w.get("id") != "w_guide_coach"
                and not str(w.get("title") or "").startswith("Interactive User Guide:")
            ]
            widgets.insert(0, gw)
            changed = True
        if is_drag_drop and role == "host":
            widgets.append(
                _composed_panel(
                    "Drag & Drop Host -> Node File Transfer",
                    [
                        {
                            "kind": "file_drop",
                            "title": "Drag & Drop File / Folder Transfer",
                            "skill_id": "bashcraft_send_file",
                        }
                    ],
                    col_span=6,
                )
            )
            changed = True
        # Composable chart addition
        if "chart" in low or "graph" in low or "attestation" in low and "chart" in low:
            source = "fleet_attestation" if "fleet" in low or "attestation" in low else ("skills_by_category" if "category" in low else "skills_by_risk")
            ctype = "donut" if "donut" in low or "pie" in low else ("horizontal_bar" if source == "fleet_attestation" else "bar")
            widgets.append(
                _composed_panel(
                    f"Chart: {source.replace('_', ' ').title()}",
                    [{"kind": "mini_chart", "chart_type": ctype, "title": source.replace("_", " ").title(), "source": source}],
                    col_span=6,
                )
            )
            changed = True

        # Composable searchable table addition
        if "table" in low:
            if "audit" in low or "ledger" in low:
                widgets.append(
                    _composed_panel(
                        "Searchable Audit Table",
                        [
                            {
                                "kind": "data_table",
                                "source": "audit_recent",
                                "searchable": True,
                                "limit": 12,
                                "columns": [
                                    {"key": "seq", "label": "#"},
                                    {"key": "event_type", "label": "Event", "badge": True},
                                    {"key": "entry_hash", "label": "SHA-256"},
                                ],
                            }
                        ],
                        col_span=12,
                    )
                )
                changed = True
            elif "skill" in low:
                widgets.append(
                    _composed_panel(
                        "Governed Skills Table",
                        [
                            {
                                "kind": "data_table",
                                "source": "skills",
                                "searchable": True,
                                "limit": 15,
                                "columns": [
                                    {"key": "id", "label": "Skill ID"},
                                    {"key": "category", "label": "Category", "badge": True},
                                    {"key": "risk", "label": "Risk", "badge": True},
                                    {"key": "title", "label": "Title"},
                                ],
                                "row_actions": [{"type": "cli", "label": "Man", "tone": "cyan", "command": "man {id}"}],
                            }
                        ],
                        col_span=12,
                    )
                )
                changed = True
            elif "fleet" in low or "node" in low:
                widgets.append(
                    _composed_panel(
                        "Paired Fleet Table",
                        [
                            {
                                "kind": "data_table",
                                "source": "fleet.nodes",
                                "searchable": True,
                                "columns": [
                                    {"key": "node_id", "label": "Node ID"},
                                    {"key": "hardware_tier", "label": "Tier", "badge": True},
                                    {"key": "posture", "label": "Posture", "badge": True},
                                    {"key": "attestation_score", "label": "Attestation"},
                                ],
                                "row_actions": [{"type": "skill", "label": "Query", "tone": "cyan", "skill_id": "node_query_status", "param_map": {"node_id": "node_id"}}],
                            }
                        ],
                        col_span=12,
                    )
                )
                changed = True

        # Composable form addition
        if "form" in low:
            if "service" in low or "restart" in low:
                widgets.append(
                    _composed_panel(
                        "Service Restart Form",
                        [
                            {
                                "kind": "action_form",
                                "title": "Restart Allowlisted Service",
                                "skill_id": "restart_sentinel_service",
                                "submit_label": "Request Restart",
                                "submit_tone": "gold",
                                "fields": [{"name": "service", "label": "Service", "type": "select", "options_source": "$allowed_services"}],
                            }
                        ],
                        col_span=6,
                    )
                )
                changed = True
            elif "scan" in low or "clam" in low:
                widgets.append(
                    _composed_panel(
                        "ClamAV Scan Form",
                        [
                            {
                                "kind": "action_form",
                                "title": "On-Demand Malware Scan",
                                "skill_id": "clam_scan_path",
                                "submit_label": "Request Scan",
                                "submit_tone": "emerald",
                                "fields": [{"name": "path", "label": "Directory", "type": "select", "default": "/tmp", "options_source": "$allowed_scan_roots"}],
                            }
                        ],
                        col_span=6,
                    )
                )
                changed = True
            elif ("c2" in low or "posture" in low) and role == "host":
                widgets.append(
                    _composed_panel(
                        "Ed25519 C2 Posture Form",
                        [
                            {
                                "kind": "action_form",
                                "title": "Enforce Node Posture",
                                "skill_id": "c2_set_posture",
                                "submit_label": "Queue C2 Directive",
                                "submit_tone": "gold",
                                "fields": [
                                    {"name": "node_id", "label": "Node", "type": "select", "default": "*", "options_source": "$fleet_nodes_with_all"},
                                    {"name": "posture", "label": "Posture", "type": "select", "default": "ELEVATED", "options_source": "$postures"},
                                ],
                            }
                        ],
                        col_span=6,
                    )
                )
                changed = True

        # Embedded CLI widget addition
        if "cli" in low or "terminal" in low or "runner" in low:
            widgets.append(
                _composed_panel(
                    "Embedded Quick CLI Runner",
                    [
                        {
                            "kind": "cli_snippet",
                            "title": "Run Any Governed CLI Command",
                            "commands": [
                                {"label": "doctor", "command": "doctor"},
                                {"label": "fleet status", "command": "fleet status"},
                                {"label": "audit verify", "command": "audit verify"},
                            ],
                        }
                    ],
                    col_span=6,
                )
            )
            changed = True

    # Legacy & keyword-matched widget add/remove (preserves backwards compatibility!)
    if is_add or is_remove:
        for kw, (wtype, title, span) in WIDGET_KEYWORDS.items():
            if kw not in low:
                continue
            if is_remove:
                new_w = [w for w in widgets if w.get("type") != wtype and kw not in str(w.get("title") or "").lower()]
                if len(new_w) != len(widgets) and new_w:
                    widgets = new_w
                    changed = True
            elif is_add and not changed:
                if not any(w.get("type") == wtype for w in widgets):
                    widgets.append({"id": f"w{len(widgets)+1}", "type": wtype, "title": title, "col_span": span})
                    changed = True
            elif is_add:
                # Allow adding multiple legacy keywords in one prompt ("add usbguard and webshield to dashboard")
                if not any(w.get("type") == wtype for w in widgets) and not any(t in low for t in ("chart", "table", "form", "cli")):
                    widgets.append({"id": f"w{len(widgets)+1}", "type": wtype, "title": title, "col_span": span})
                    changed = True

        # Also support removing composed widgets by title keyword ("remove chart", "remove table", "remove checklist")
        if is_remove and not changed:
            tokens = [t for t in re.findall(r"[a-z0-9_]{3,}", low) if t not in ("remove", "hide", "drop", "delete", "from", "the", "dashboard", "layout", "workspace", "widget", "panel")]
            if tokens:
                new_w = [w for w in widgets if not any(t in str(w.get("title") or "").lower() for t in tokens)]
                if len(new_w) != len(widgets) and new_w:
                    widgets = new_w
                    changed = True

    if not changed:
        return None

    display_name = new_name if new_name.endswith("(Refined)") or m_rename else f"{new_name} (Refined)"
    return validate_genui_blueprint(
        {
            "name": display_name,
            "description": f"Refined via prompt: {instruction[:120]}",
            "widgets": widgets,
        },
        allowed_skill_ids=allowed_skill_ids,
    )


class WorkspaceStore:
    """Persists named user-generated GenUI blueprints locally in the HUD state directory."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _load_all(self) -> Dict[str, Dict[str, Any]]:
        if not self.path.is_file() or self.path.is_symlink():
            return {}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _save_all(self, items: Dict[str, Dict[str, Any]]) -> None:
        if self.path.is_symlink():
            raise ValueError("Refusing symlink workspace store.")
        self.path.write_text(json.dumps(items, indent=2, sort_keys=True), encoding="utf-8")

    def list_workspaces(self) -> List[Dict[str, Any]]:
        items = self._load_all()
        out = [
            {
                "id": wid,
                "name": rec.get("name", wid),
                "role": rec.get("role", "host"),
                "saved_at": rec.get("saved_at", 0),
                "widget_count": len((rec.get("blueprint") or {}).get("widgets") or []),
            }
            for wid, rec in items.items()
        ]
        out.sort(key=lambda r: r["saved_at"], reverse=True)
        return out

    def save_workspace(
        self,
        name: str,
        blueprint: Dict[str, Any],
        *,
        role: str,
        allowed_skill_ids: Optional[Set[str]] = None,
    ) -> Dict[str, Any]:
        clean_name = _safe_str(name, 60)
        if not clean_name:
            raise ValueError("Workspace name cannot be empty.")
        clean_bp = validate_genui_blueprint(blueprint, allowed_skill_ids=allowed_skill_ids)
        slug = re.sub(r"[^a-z0-9]+", "-", clean_name.lower()).strip("-")[:32] or f"ws-{secrets.token_hex(3)}"
        items = self._load_all()
        items[slug] = {
            "id": slug,
            "name": clean_name,
            "role": role,
            "saved_at": round(time.time(), 3),
            "blueprint": clean_bp,
        }
        self._save_all(items)
        return items[slug]

    def get_workspace(self, workspace_id: str) -> Optional[Dict[str, Any]]:
        items = self._load_all()
        return items.get(str(workspace_id or "").strip())

    def delete_workspace(self, workspace_id: str) -> bool:
        items = self._load_all()
        wid = str(workspace_id or "").strip()
        if wid in items:
            del items[wid]
            self._save_all(items)
            return True
        return False


def genui_schema_prompt_hint() -> str:
    """Compact schema description passed to Local Ollama and Cloud Gemini for true GenUI synthesis."""
    return (
        "GenUI v2 Blueprints support BOTH legacy widget types AND truly generative 'composed' panels!\n"
        "A 'composed' widget has: {\"type\":\"composed\",\"title\":\"...\",\"col_span\":6,\"components\":[...]}.\n"
        "Allowed component kinds:\n"
        "- kpi_strip: {kind:'kpi_strip', items:[{label, value|bind, tone}]}\n"
        "- bar_meter: {kind:'bar_meter', meters:[{label, value|bind, max, unit, tone}]}\n"
        "- mini_chart: {kind:'mini_chart', chart_type:'bar|horizontal_bar|donut|sparkline', title, source:'fleet_attestation|skills_by_risk|skills_by_category|cpu_history|mem_history|gpu_history|static', series:[{label,value,tone}]}\n"
        "- data_table: {kind:'data_table', source:'fleet.nodes|skills|audit_recent|approvals|pipeline.stages|fleet.recent_messages|telemetry.top_processes|telemetry.services|telemetry.journal_events|telemetry.live_advice|static', searchable:true, columns:[{key,label,badge}], row_actions:[{type:'skill|cli',label,tone,skill_id,command,param_map}]}\n"
        "- action_form: {kind:'action_form', title, skill_id, submit_label, submit_tone, fields:[{name,label,type:'text|number|select|checkbox',default,options_source:'$fleet_nodes|$fleet_nodes_with_all|$allowed_services|$allowed_scan_roots|$postures|$c2_actions'}]}\n"
        "- action_bar: {kind:'action_bar', actions:[{type:'skill|cli|preset|genui|guide', label, tone, skill_id, params, command, preset, prompt, section, mode}]}\n"
        "- kv_list: {kind:'kv_list', rows:[{key, value|bind, badge, tone}]}\n"
        "- callout: {kind:'callout', tone, title, text}\n"
        "- stepper: {kind:'stepper', steps:[{title, detail, action}]}\n"
        "- tabs: {kind:'tabs', tabs:[{label, components:[...]}]}\n"
        "- log_stream: {kind:'log_stream', source:'audit_recent|fleet.recent_messages|stage_transcript|cli_history|telemetry.journal_events', limit:8}\n"
        "- cli_snippet: {kind:'cli_snippet', title, commands:[{label, command}]}\n"
        "- file_drop: {kind:'file_drop', title, description, skill_id:'bashcraft_send_file', default_node, submit_label, submit_tone}\n"
        "- diff_view: {kind:'diff_view', title, source:'sniper.latest_diff|fleet.version_diff|static', left_label, right_label, before:{}, after:{}}\n"
        "- exec_timeline: {kind:'exec_timeline', title, source:'sniper.executions|fleet.recent_tasks|static', limit:8}\n"
        "- target_matrix: {kind:'target_matrix', title, source:'fleet.nodes', show_rollback:true, show_sniper:true}\n"
        "Allowed tones: emerald, cyan, gold, red, muted, primary.\n"
    )
