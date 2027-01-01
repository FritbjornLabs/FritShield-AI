"""
Program-Aware Full-Fledged Governed CLI & Knowledge Engine for FritShield Unity (v0.3).

Designed to power the HUD's top-bar CLI Dropdown Console so an administrator can perform
100% of FritShield Unity administration, diagnostics, fleet C2, approval triage, GenUI
synthesis, and documentation lookup right inside the HUD without ever opening a terminal.

Capabilities:
- Authentic CLI grammar (supports bare commands AND `/slash` commands + safe in-process pipes)
- Deep built-in Program Knowledge (`man`, `explain`, `ask`, `apropos`, `topics`, `inspect`)
- Context-aware Tab Autocomplete (commands, subcommands, skills, live nodes, services, approvals, topics)
- Interactive operational Runbooks (`runbook <name>`) that can auto-spawn matching GenUI workspaces
- Direct GenUI control (`ui build`, `ui refine`, `ui preset`, `ui undo/redo`, `ui save/load`)
- Direct Approval triage (`approvals`, `approve <id>`, `reject <id>`)
- Strict zero-shell security invariant: every real action routes through `SkillExecutor`
  allowlists, role isolation, Pull-Only enforcement, and the SHA-256 audit ledger.
"""

from __future__ import annotations

import json
import re
import shlex
import socket
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import __version__
from .genui_engine import (
    ALLOWED_COMPONENT_KINDS,
    DEFAULT_GENUI_PRESETS,
    refine_blueprint_conversationally,
    synthesize_genui_blueprint,
    validate_genui_blueprint,
)
from .skillset import (
    ALLOWED_NODE_C2_ACTIONS,
    ALLOWED_POSTURES,
    ALLOWED_RESTART_SERVICES_HOST,
    ALLOWED_RESTART_SERVICES_NODE,
    ALLOWED_SCAN_ROOTS,
    FORBIDDEN_PUBLISH_TOKENS,
    SkillSecurityError,
)


PROGRAM_KNOWLEDGE: Dict[str, Dict[str, Any]] = {
    "architecture": {
        "title": "FritShield Unity Architecture",
        "summary": "Zero-CLI dual-package (.deb) security suite where the loopback HUD runs the entire show.",
        "details": (
            "FritShield Unity packages the FritShield security stack into two isolated Debian archives:\n"
            "  1. fritshield-unity-host: Full Host Hive Hub (:8790), Ed25519 C2 signer, Kernel EDR, USBGuard,\n"
            "     WebShield SFTP monitor, Golden-Master Vault, 24-drill AI trainer, and Host HUD.\n"
            "  2. fritshield-unity-node: Lightweight adaptive workstation agent (Tier 0-3), lightweight auditd,\n"
            "     ClamAV CLI (0 MB idle daemon), 15m pull-only updater, and Node-only HUD.\n"
            "All operator actions run inside the strictly loopback (127.0.0.1) HUD via governed skills."
        ),
        "commands": ["whoami", "inspect state", "pipeline status", "doctor"],
        "skills": ["system_health", "doctor_check", "hive_fleet_status"],
    },
    "guardrails": {
        "title": "Zero-Shell Governed Skillset & Tiered Guardrails",
        "summary": "No arbitrary shell execution (`shell=False`); strict argv allowlists + 1-click approvals.",
        "details": (
            "Every action in FritShield Unity — whether triggered by a button, GenUI form, CLI command,\n"
            "Local Ollama, or Cloud Gemini BYOK — compiles to a strictly validated argv list:\n"
            "  - `read_only` skills auto-execute immediately with strict timeouts.\n"
            "  - `mutating` and `privileged` skills NEVER auto-run: they queue a single-use, time-limited\n"
            "    Approval Card showing the exact argv preview. Approval happens via 1-click or `approve <id>`.\n"
            "  - Every attempt (executed, approved, rejected, or blocked) is appended to the SHA-256 ledger."
        ),
        "commands": ["skills", "approvals", "audit verify", "man run"],
        "skills": ["verify_ledger", "doctor_check"],
    },
    "pull-only": {
        "title": "Pull-Only End-User Security Boundary",
        "summary": "End-user packages may only pull updates; maintainer push/release/mirror actions are blocked.",
        "details": (
            "To prevent supply-chain or external tampering risk, FritShield Unity strictly forbids\n"
            "`git push`, `publish-release`, `sftp-mirror`, `repo-push`, and maintainer secrets at:\n"
            "  1. .deb build time (security build gate in deb_builder/build_debs.py)\n"
            "  2. SkillExecutor argv validation (_assert_pull_only_argv)\n"
            "  3. AI Router, GenUI validator, and CLI Engine command parser."
        ),
        "commands": ["updates status", "updates pull"],
        "skills": ["updater_status", "pull_suite_updates"],
    },
    "host-vs-node": {
        "title": "Host vs. Node Role Isolation",
        "summary": "Host-only controls (C2, pairing key issuance, USBGuard mutations, WebShield) never leak onto Nodes.",
        "details": (
            "Host Edition manages the fleet hub, signs Ed25519 C2 directives, triages AI advice, runs\n"
            "WebShield SFTP checks, and trains Gemma Knowledgebank drills.\n"
            "Node Edition exposes only workstation-safe skills (`discover_host`, `pair_with_host`,\n"
            "local diagnostics, ClamAV scan, allowlisted node service restarts, pull-only updates).\n"
            "In Sandbox Mode you can preview both editions live using `role host` or `role node`."
        ),
        "commands": ["role", "skills", "pipeline status"],
        "skills": ["hive_fleet_status", "discover_host", "pair_with_host"],
    },
    "hive": {
        "title": "Hub-and-Spoke Fritnet Hive Bus",
        "summary": "All node telemetry, pairing, AI relays, and C2 directives route through the Host Hub (:8790).",
        "details": (
            "Workstations never bypass Host policy or talk directly peer-to-peer without Host mediation.\n"
            "Each node authenticates with a 0600 `fritshield:fritshield` HMAC token and verifies Host\n"
            "commands against the pinned Host Ed25519 public key in `/etc/fritshield/host_pubkey.ed25519`."
        ),
        "commands": ["fleet status", "fleet query <node>", "fleet revoke <node>", "fleet message <node> <msg>", "pair generate"],
        "skills": ["hive_fleet_status", "node_query_status", "revoke_hive_node", "generate_pair_code", "generate_mobile_pair_code", "pair_with_host"],
    },
    "c2": {
        "title": "Ed25519 Signed Command & Control (C2)",
        "summary": "Host-only cryptographic directives for posture enforcement, attestation, key rotation & AI purge.",
        "details": (
            "Supported C2 operations (all require Host role + 1-click Approval Card):\n"
            "  - `c2 posture <NORMAL|ELEVATED|CONTAINMENT> [node|*]` : Enforce security posture.\n"
            "  - `c2 attest [node|*]`                                : Challenge node integrity attestation.\n"
            "  - `c2 rotate <node>`                                  : Rotate node credentials.\n"
            "  - `c2 purge [node|*]`                                 : Clear local AI context on a node.\n"
            "  - `fleet dispatch <node|*> <clam_scan|endpoint_check|suite_update|reapply_tier>`"
        ),
        "commands": ["c2 attest *", "c2 posture ELEVATED laptop-tier0-sandbox", "c2 purge *"],
        "skills": ["c2_set_posture", "c2_attest_node", "c2_rotate_keys", "c2_purge_context", "dispatch_node_command"],
    },
    "pairing": {
        "title": "Zero-CLI Ed25519 Workstation Pairing",
        "summary": "Single-use 10-minute FRIT-XXXX-XXXX-XXXX pairing keys with automatic Ed25519 pubkey pinning.",
        "details": (
            "1. On Host: run `pair generate` (or click Generate Pairing Key) and approve the card.\n"
            "2. On Node: run `pair discover` to locate Host Hub, then `pair redeem FRIT-XXXX-XXXX-XXXX`.\n"
            "3. Node pins the Host Ed25519 public key, saves its 0600 token, and joins the fleet at 100% attestation."
        ),
        "commands": ["pair generate", "pair discover", "pair redeem FRIT-XXXX-XXXX-XXXX", "runbook onboard-node"],
        "skills": ["generate_pair_code", "discover_host", "pair_with_host"],
    },
    "genui": {
        "title": "True Composable Generative UI (GenUI v2)",
        "summary": "Synthesize custom interactive dashboards, forms, tables, SVG charts, diffs, timelines, tabs & steppers on demand.",
        "details": (
            "FritShield Unity GenUI v2 can compose arbitrary interactive admin tools from 16 declarative,\n"
            "XSS-safe UI primitives (`kpi_strip`, `bar_meter`, `mini_chart`, `data_table`, `action_form`,\n"
            "`action_bar`, `kv_list`, `callout`, `stepper`, `tabs`, `log_stream`, `cli_snippet`,\n"
            "`file_drop`, `diff_view`, `exec_timeline`, `target_matrix`) plus all 16 domain widgets.\n"
            "Every form/button stays strictly bound to governed skills & 1-click approvals.\n"
            "Use `ui build <description>`, `ui refine <change>`, `ui undo`, `ui redo`, `ui save <name>`, or `ui export`."
        ),
        "commands": [
            "ui build containment war room for laptop-tier0-sandbox",
            "ui build interactive service manager",
            "ui refine add a chart of fleet attestation",
            "ui save my-ops",
        ],
        "skills": [],
    },
    "ai-engines": {
        "title": "Selectable 6-Mode AI Engine (Sniper Local, Cloud BYOK, Hybrid, Deterministic)",
        "summary": "Switch engines live in the HUD or CLI; all 6 obey the exact same security allowlist.",
        "details": (
            "  - `deterministic`: $0 / 0 MB RAM instant planner, GenUI synthesizer & CLI engine.\n"
            "  - `local_ollama` : Private loopback 127.0.0.1:11434 (FritShield Sniper default: `fritshield-sniper` / `fritshield-sniper-node`, or any custom Ollama tag).\n"
            "  - `cloud_gemini` : Opt-in BYOK Google AI Studio (`gemini-flash-lite-latest`), 0600 local vault.\n"
            "  - `cloud_claude` : Opt-in BYOK Anthropic Claude (`claude-sonnet-4-5`), 0600 local vault.\n"
            "  - `cloud_openai` : Opt-in BYOK OpenAI GPT (`gpt-4.1-mini`), 0600 local vault.\n"
            "  - `hybrid_auto`  : Local Sniper first -> optional BYOK Cloud cascade -> Deterministic fallback.\n"
            "Switch anytime with `ai engine <provider>` or click `Model: ...` in the top bar."
        ),
        "commands": ["ai status", "ai engine deterministic", "ai engine local_ollama", "models"],
        "skills": ["ollama_models", "inspect_knowledge_gaps", "run_gemma_drills", "rebuild_gemma_models"],
    },
    "guide": {
        "title": "FritShield Unity HUD Symbols, Acronyms & Quick Guide",
        "summary": "Plain-English decoder for HUD glyphs, color badges, acronyms, GenUI controls & shortcuts.",
        "details": (
            "TOPBAR SYMBOLS & CONTROLS:\n"
            "  - Green dot        : Loopback HUD active on 127.0.0.1:8797\n"
            "  - >_ CLI Console   : Slide-down governed CLI dropdown (Ctrl+`)\n"
            "  - Model: <x> [gear]: Choose local Sniper/Ollama or BYOK Cloud model (Gemini/Claude/GPT)\n"
            "  - { } Blueprint    : Inspect or live-edit the active GenUI v2 JSON (zero-XSS validated)\n"
            "  - ? Guide          : Open the in-HUD visual legend (Symbols, Acronyms, Recipes, Guardrails)\n"
            "  - Ledger: INTACT   : SHA-256 hash-chained unity_audit.jsonl integrity check\n\n"
            "VITALS & GRID SYMBOLS:\n"
            "  - NET down/up      : Live RX (download) / TX (upload) KB/s on non-loopback interfaces\n"
            "  - SNIPER AI        : Loopback Ollama runtime (127.0.0.1:11434) online model count\n"
            "  - BRIDGE           : LIVE (/run/sentinel-console-bridge/snapshot.json) vs STANDALONE\n"
            "  - Panel 4 / 6 / 12 : Resize card to 1/3, 1/2, or full width on the 12-column grid\n"
            "  - *                : Broadcast wildcard targeting ALL paired workstations\n"
            "  - @host / @all     : Address Host AI or all online AIs in Fleet Chat Room\n\n"
            "KEY ACRONYMS:\n"
            "  HUD=Heads-Up Display | GenUI=Generative UI | C2=Ed25519 Signed Command & Control\n"
            "  LKG=Last-Known-Good Rollback Snapshot | BYOK=Bring Your Own Key (0600 vault)\n"
            "  EDR=Endpoint Detection & Response | FIM=File Integrity Monitoring | TTL=Time To Live\n"
            "  PKEXEC=Desktop Root Authorization Prompt | UFW=Uncomplicated Firewall | WAL=Write-Ahead Log\n"
            "Full documentation: docs/UNITY_HUD_USERS_GUIDE.md"
        ),
        "commands": ["topics", "help", "runbook list", "ui presets"],
        "skills": [],
    },
    "approvals": {
        "title": "1-Click Approval Cards & CLI Approval Workflow",
        "summary": "Mutating/privileged operations pause for human review with exact argv preview & 5m TTL.",
        "details": (
            "Whenever a skill with risk=`mutating` or `privileged` is requested, Unity queues a\n"
            "single-use approval token (`apr-...`) valid for 300 seconds.\n"
            "You can review pending requests via `approvals`, approve with `approve <id>` (or `approve all`),\n"
            "or reject with `reject <id>`. Replaying an already-decided approval ID is always rejected."
        ),
        "commands": ["approvals", "approve <id>", "reject <id>"],
        "skills": [],
    },
    "audit-ledger": {
        "title": "SHA-256 Hash-Chained Forensic Audit Ledger",
        "summary": "Append-only `unity_audit.jsonl` cryptographically links every skill, approval, block & HUD event.",
        "details": (
            "Each ledger entry embeds `seq`, `ts_epoch`, `event_type`, `detail`, `prev_hash`, and its\n"
            "SHA-256 `entry_hash`. Any tampering breaks the hash chain and is flagged immediately by\n"
            "`audit verify` and the topbar Ledger badge."
        ),
        "commands": ["audit verify", "audit tail 15", "audit search skill_blocked"],
        "skills": ["verify_ledger"],
    },
    "usbguard": {
        "title": "Lockout-Safe USBGuard Hardware Control",
        "summary": "List attached USB devices and allow/block device IDs without losing keyboard or mouse access.",
        "details": (
            "Host Stage 2 snapshots connected HID input devices before enforcing USBGuard rules.\n"
            "Inspect devices with `usb list` (`lsusb`), then allow or block specific IDs with\n"
            "`usb allow <id>` or `usb block <id>` (Host-only, requires pkexec approval)."
        ),
        "commands": ["usb list", "usb allow 1", "usb block 1", "runbook usb-audit"],
        "skills": ["usb_devices", "usbguard_allow_device", "usbguard_block_device"],
    },
    "clamav": {
        "title": "ClamAV On-Demand Malware Scanning",
        "summary": "Scan allowlisted directories (`/tmp`, `/var/tmp`, `/home`) safely without path traversal.",
        "details": (
            "Host runs `clamav-daemon` + `clamav-freshclam`; Node uses lightweight `clamav` CLI (0 MB idle RAM).\n"
            "Paths outside `/tmp`, `/var/tmp`, `/home` or containing `..` / shell tokens are statically rejected."
        ),
        "commands": ["scan /tmp", "scan /var/tmp"],
        "skills": ["clam_scan_path"],
    },
    "webshield": {
        "title": "WebShield SFTP Website Integrity Monitor",
        "summary": "Host-only multi-root SHA-256 SFTP integrity monitoring with local-first Gemma triage.",
        "details": (
            "Run `webshield scan` to verify configured webroots with zero cloud tokens on clean runs.\n"
            "After authorized deployments, run `webshield baseline` (requires approval) to seal fresh hashes."
        ),
        "commands": ["webshield scan", "webshield baseline", "runbook web-integrity"],
        "skills": ["webshield_scan", "webshield_baseline"],
    },
    "pipeline": {
        "title": "Self-Ordering Deployment Pipeline",
        "summary": "6 ordered stages on Host, 5 ordered stages on Node — zero terminal setup.",
        "details": (
            "Inspect deployment progress with `pipeline status`, advance step-by-step with `pipeline next`,\n"
            "run all remaining stages with `pipeline run-all`, or reset in sandbox with `pipeline reset`."
        ),
        "commands": ["pipeline status", "pipeline next", "pipeline run-all", "pipeline reset"],
        "skills": ["doctor_check", "post_install_doctor_fix"],
    },
    "sandbox": {
        "title": "Isolated Sandbox Mode vs. Live Mode",
        "summary": "By default Unity runs in sandbox mode: mutating/privileged approvals dry-run safely.",
        "details": (
            "In Sandbox Mode (`sandbox_mode=True`), read-only diagnostics execute safely, while approved\n"
            "mutating/privileged actions simulate execution and update the virtual sandbox fleet without\n"
            "modifying live host daemons, UFW rules, or system files. Live mode (`--live`) runs real argv."
        ),
        "commands": ["whoami", "env", "role host", "role node"],
        "skills": [],
    },
    "services": {
        "title": "Role-Scoped Allowlisted Systemd Services",
        "summary": "Inspect live unit states, restart allowlisted services, or pause/resume monitoring (Game Mode).",
        "details": (
            f"Host allowlisted units: {', '.join(ALLOWED_RESTART_SERVICES_HOST)}\n"
            f"Node allowlisted units: {', '.join(ALLOWED_RESTART_SERVICES_NODE)}\n"
            "Use `service status`, `service restart <unit>`, `service pause`, or `service resume`."
        ),
        "commands": ["service status", "service restart auditd.service", "service pause", "service resume"],
        "skills": ["service_status", "restart_sentinel_service", "pause_monitoring", "resume_monitoring"],
    },
    "telemetry": {
        "title": "Live Host/Node Telemetry & Journald Activity Feed",
        "summary": "Real-time CPU, RAM, Disk, GPU, top processes, systemd states & filtered journald events.",
        "details": (
            "Unity's pure-Python telemetry collector samples CPU %, memory/swap, disk & I/O, LAN RX/TX,\n"
            "optional NVIDIA GPU utilization/VRAM/temp, top processes, live systemd unit states, and\n"
            "filtered journald events for role-scoped security units — zero external pip dependencies.\n"
            "Inspect live right in the CLI via `vitals`, `top`, `logs [unit] [n]`, or `ui build live system monitor`."
        ),
        "commands": ["vitals", "top", "logs 15", "ui build live system monitor"],
        "skills": ["system_health", "disk_usage", "service_status"],
    },
    "sniper": {
        "title": "Remote Sniper AI Command Planner & Governed Execution",
        "summary": "Schema-strict remote AI planning (fritshield-sniper) over Ed25519 Hive C2 / delegated tasks with BashCraft SSH fallback.",
        "details": (
            "FritShield Sniper enforces precision over chatter: instructions are compiled into canonical\n"
            "`fritshield_sniper_v1` JSON plans restricted to allowlisted workstation operations, with safe\n"
            "abstention (`operation='abstain'`) on unsafe or out-of-scope requests. Transport prioritizes\n"
            "Ed25519-signed Hive C2 and HMAC-authenticated Hive delegated tasks first (working on 100% of\n"
            "paired nodes without SSH), falling back to BashCraft key-only LAN SSH for systemd recovery."
        ),
        "commands": ["sniper status", "sniper ops", "sniper plan * probe", "sniper exec * probe", "sniper history", "ui preset sniper_ops"],
        "skills": ["dispatch_node_command", "c2_set_posture", "c2_attest_node"],
    },
    "rollback": {
        "title": "Remote & Local Node Updates, Health Gate & Ed25519 Rollback",
        "summary": "Pre-upgrade Last-Known-Good .deb/git snapshot caching, post-update health gate, auto self-rollback, and 1-click remote rollback.",
        "details": (
            "Before upgrading any `.deb` or git checkout, `suite_updater.py` captures a Last-Known-Good (LKG)\n"
            "snapshot in `/var/cache/fritshield-rollback/`. After installing, it runs `run_post_update_health_gate()`\n"
            "(module import sanity + systemd service continuity). If unhealthy, the node automatically self-rolls\n"
            "back on the spot. Operators can also trigger Ed25519-signed remote rollbacks anytime via `node rollback <node|*>`."
        ),
        "commands": ["node list", "node probe *", "node update *", "node rollback *", "updates rollback-status", "ui preset fleet_updates_rollback"],
        "skills": ["rollback_status", "rollback_suite_updates", "dispatch_node_command"],
    },
}


ADMIN_RUNBOOKS: Dict[str, Dict[str, Any]] = {
    "daily-health": {
        "title": "Daily Fleet & System Health Check",
        "role": "shared",
        "description": "Non-destructive morning check across doctor diagnostics, services, fleet status, and audit ledger.",
        "steps": [
            {"title": "1. Run Post-Install Doctor Check", "command": "doctor", "skill_id": "doctor_check", "params": {}},
            {"title": "2. Inspect Security Services", "command": "service status", "skill_id": "service_status", "params": {}},
            {"title": "3. Check Fritnet Hive Fleet", "command": "fleet status", "skill_id": "hive_fleet_status", "params": {}},
            {"title": "4. Check Pull-Only Auto-Updater", "command": "updates status", "skill_id": "updater_status", "params": {}},
        ],
    },
    "incident-containment": {
        "title": "Active Incident Triage & Fleet Containment",
        "role": "host",
        "description": "Escalate fleet posture, attest nodes, inspect AI advice, scan /tmp, and verify forensic ledger.",
        "steps": [
            {"title": "1. Review Pending AI Advice", "command": "sentinel advice", "skill_id": "sentinel_advice", "params": {}},
            {"title": "2. Attest All Paired Nodes", "command": "c2 attest *", "skill_id": "c2_attest_node", "params": {"node_id": "*"}},
            {"title": "3. Enforce ELEVATED Fleet Posture", "command": "c2 posture ELEVATED *", "skill_id": "c2_set_posture", "params": {"node_id": "*", "posture": "ELEVATED"}},
            {"title": "4. Scan /tmp with ClamAV", "command": "scan /tmp", "skill_id": "clam_scan_path", "params": {"path": "/tmp"}},
            {"title": "5. Verify SHA-256 Forensic Ledger", "command": "audit verify", "skill_id": "verify_ledger", "params": {}},
        ],
    },
    "onboard-node": {
        "title": "Onboard & Pair a New Workstation",
        "role": "shared",
        "description": "Guided Ed25519 workstation enrollment workflow tailored to Host or Node role.",
        "steps": [
            {"title": "1. Verify Pre-Flight Doctor", "command": "doctor", "skill_id": "doctor_check", "params": {}},
            {"title": "2. Inspect Current Fleet", "command": "fleet status", "skill_id": "hive_fleet_status", "params": {}},
            {"title": "3. Issue Pairing Key (Host) / Discover Host (Node)", "command": "pair generate", "skill_id": "generate_pair_code", "params": {}},
        ],
    },
    "usb-audit": {
        "title": "USB Hardware & USBGuard Audit",
        "role": "shared",
        "description": "Enumerate attached USB devices and verify auditd + UFW posture.",
        "steps": [
            {"title": "1. List Connected USB Devices", "command": "usb list", "skill_id": "usb_devices", "params": {}},
            {"title": "2. Check Kernel Auditd", "command": "auditd", "skill_id": "auditd_status", "params": {}},
            {"title": "3. Verify Forensic Audit Ledger", "command": "audit verify", "skill_id": "verify_ledger", "params": {}},
        ],
    },
    "ai-retrain": {
        "title": "Self-Improving Local AI & 24-Drill Validation",
        "role": "host",
        "description": "Inspect local Ollama models, check knowledge gaps, and run the 24-scenario security drill harness.",
        "steps": [
            {"title": "1. List Installed Ollama Models", "command": "models", "skill_id": "ollama_models", "params": {}},
            {"title": "2. Inspect Knowledge Gaps & Agreement", "command": "ai gaps", "skill_id": "inspect_knowledge_gaps", "params": {}},
            {"title": "3. Run 24-Scenario Gemma Drills", "command": "ai drills", "skill_id": "run_gemma_drills", "params": {}},
        ],
    },
    "web-integrity": {
        "title": "WebShield SFTP Integrity Audit",
        "role": "host",
        "description": "Scan configured SFTP webroots and verify SHA-256 ledger integrity.",
        "steps": [
            {"title": "1. Run WebShield SFTP Scan", "command": "webshield scan", "skill_id": "webshield_scan", "params": {}},
            {"title": "2. Verify SHA-256 Forensic Ledger", "command": "audit verify", "skill_id": "verify_ledger", "params": {}},
        ],
    },
    "sniper-triage": {
        "title": "Remote Sniper AI Fleet Probe & Triage",
        "role": "host",
        "description": "Verify Sniper profile, run read-only deep telemetry & rollback probes across paired nodes, and attest integrity.",
        "steps": [
            {"title": "1. Inspect Sniper AI Profile & Operations", "command": "sniper status", "skill_id": "hive_fleet_status", "params": {}},
            {"title": "2. Dispatch Sniper Telemetry Probe to Fleet", "command": "sniper exec * probe", "skill_id": "dispatch_node_command", "params": {"node_id": "*", "cmd": "sniper_probe"}},
            {"title": "3. Cryptographically Attest All Nodes", "command": "c2 attest *", "skill_id": "c2_attest_node", "params": {"node_id": "*"}},
        ],
    },
    "fleet-update-rollback": {
        "title": "Governed Fleet Node Update, Health Gate & Rollback Drill",
        "role": "host",
        "description": "Audit fleet versions & LKG snapshots, dispatch verified pull-only updates, and keep Ed25519 rollback ready.",
        "steps": [
            {"title": "1. Inspect Node Versions & LKG Snapshots", "command": "node list", "skill_id": "hive_fleet_status", "params": {}},
            {"title": "2. Probe Live Node Health Gates", "command": "node probe *", "skill_id": "dispatch_node_command", "params": {"node_id": "*", "cmd": "sniper_probe"}},
            {"title": "3. Pull Verified Update on Fleet", "command": "node update *", "skill_id": "dispatch_node_command", "params": {"node_id": "*", "cmd": "suite_update"}},
        ],
    },
}


COMMAND_SPEC: Dict[str, Dict[str, Any]] = {
    "help": {"category": "Knowledge", "synopsis": "help [command]", "desc": "Show CLI command reference or detailed help for a command."},
    "guide": {"category": "Knowledge", "synopsis": "guide [section|pin <section>|<search>]", "desc": "Open HUD symbols/acronyms decoder, inspect a User Guide section, or pin it into the GenUI grid."},
    "man": {"category": "Knowledge", "synopsis": "man <command|skill_id|topic>", "desc": "Open full program manual page for any command, skill, or architecture topic."},
    "explain": {"category": "Knowledge", "synopsis": "explain <topic>", "desc": "Deep architectural explanation of a FritShield Unity subsystem."},
    "ask": {"category": "Knowledge", "synopsis": "ask <question>", "desc": "Ask the CLI a question about FritShield Unity or live system state."},
    "apropos": {"category": "Knowledge", "synopsis": "apropos <keyword>", "desc": "Search across commands, role skills, knowledge topics, and runbooks."},
    "topics": {"category": "Knowledge", "synopsis": "topics", "desc": "List all built-in program knowledge topics."},
    "inspect": {"category": "System", "synopsis": "inspect <state|fleet|skills|approvals|pipeline|blueprint|audit|ai|services|env>", "desc": "Inspect live structured runtime state of any subsystem."},
    "whoami": {"category": "System", "synopsis": "whoami", "desc": "Show current Unity role, package, hostname, AI engine, and sandbox mode."},
    "env": {"category": "System", "synopsis": "env", "desc": "Show active Unity runtime configuration & security invariants."},
    "version": {"category": "System", "synopsis": "version", "desc": "Show FritShield Unity version and package edition."},
    "history": {"category": "System", "synopsis": "history [n]", "desc": "Show recent CLI command history."},
    "clear": {"category": "System", "synopsis": "clear", "desc": "Clear the CLI terminal transcript."},
    "skills": {"category": "Skills", "synopsis": "skills [--category CAT] [--risk TIER] [--search QUERY]", "desc": "List role-scoped governed skills with filtering."},
    "skill": {"category": "Skills", "synopsis": "skill <skill_id>", "desc": "Show detailed schema, risk tier, and examples for a skill."},
    "run": {"category": "Skills", "synopsis": "run <skill_id> [key=value ...]", "desc": "Execute (or queue approval for) any role-scoped governed skill."},
    "approvals": {"category": "Guardrails", "synopsis": "approvals", "desc": "List pending 1-click Approval Cards with exact argv previews."},
    "approve": {"category": "Guardrails", "synopsis": "approve <approval_id|all>", "desc": "Approve and execute a pending mutating/privileged skill right from CLI."},
    "reject": {"category": "Guardrails", "synopsis": "reject <approval_id|all>", "desc": "Reject a pending approval request without executing."},
    "status": {"category": "Diagnostics", "synopsis": "status", "desc": "Run Host Sentinel Healer status (Host) or System Health (Node)."},
    "vitals": {"category": "Diagnostics", "synopsis": "vitals", "desc": "Show live CPU, RAM, Disk, Temp, GPU, Net I/O & top processes snapshot."},
    "top": {"category": "Diagnostics", "synopsis": "top", "desc": "Alias for `vitals` — show live host telemetry and top CPU processes."},
    "logs": {"category": "Diagnostics", "synopsis": "logs [unit] [n]", "desc": "Show recent filtered journald security activity events (supports pipes!)."},
    "journal": {"category": "Diagnostics", "synopsis": "journal [unit] [n]", "desc": "Alias for `logs` — tail filtered FritShield & Ollama journald logs."},
    "health": {"category": "Diagnostics", "synopsis": "health", "desc": "Inspect host uptime, CPU load, and memory."},
    "disk": {"category": "Diagnostics", "synopsis": "disk", "desc": "Check local filesystem disk usage."},
    "network": {"category": "Network", "synopsis": "network", "desc": "Inspect LAN interfaces & addresses."},
    "firewall": {"category": "Network", "synopsis": "firewall", "desc": "Check UFW firewall active state."},
    "ssh": {"category": "Network", "synopsis": "ssh", "desc": "Check OpenSSH bastion daemon state."},
    "samba": {"category": "Network", "synopsis": "samba", "desc": "Inspect active encrypted SMBv3 sessions."},
    "usb": {"category": "Hardware", "synopsis": "usb [list|allow <id>|block <id>]", "desc": "List USB devices or manage Host USBGuard allow/block rules."},
    "auditd": {"category": "Security", "synopsis": "auditd", "desc": "Check kernel auditd daemon status."},
    "models": {"category": "AI", "synopsis": "models", "desc": "List locally installed Ollama models."},
    "doctor": {"category": "Diagnostics", "synopsis": "doctor [check|fix]", "desc": "Run non-destructive post-install doctor check or Host auto-fix."},
    "sentinel": {"category": "Host", "synopsis": "sentinel <status|advice|escalate <idx>|apply <idx>|test-alert>", "desc": "Manage Host Sentinel Healer daemon & AI Advice queue."},
    "service": {"category": "Services", "synopsis": "service <status|restart <unit>|pause|resume>", "desc": "Inspect/restart allowlisted systemd units or toggle Game Mode pause."},
    "scan": {"category": "Security", "synopsis": "scan [/tmp|/var/tmp|/home]", "desc": "Request ClamAV on-demand scan on an allowlisted directory."},
    "webshield": {"category": "WebShield", "synopsis": "webshield <scan|baseline>", "desc": "Run Host WebShield SFTP integrity scan or seal authorized baseline."},
    "ai": {"category": "AI", "synopsis": "ai <status|engine <provider>|gaps|drills|rebuild|escalate-gaps>", "desc": "Inspect/configure AI engine and run Host Knowledgebank drills."},
    "fleet": {"category": "Fleet", "synopsis": "fleet <status|query <node>|revoke <node>|message <node> <text>|dispatch <node|*> <cmd>>", "desc": "Inspect fleet, query nodes, revoke node tokens, relay hub messages, or dispatch signed commands."},
    "pair": {"category": "Fleet", "synopsis": "pair <generate|discover|redeem <FRIT-...>>", "desc": "Issue Host pairing keys or enroll a Node with Ed25519 pinning."},
    "c2": {"category": "Fleet C2", "synopsis": "c2 <attest|posture <LEVEL>|rotate|purge> [node|*]", "desc": "Issue Host Ed25519-signed C2 directives to paired workstations."},
    "sniper": {"category": "Sniper AI", "synopsis": "sniper <status|profile|ops|plan <node|*> <cmd>|exec <node|*> <cmd>|confirm <id>|history>", "desc": "Precision Remote Sniper AI planner & governed execution across paired nodes."},
    "node": {"category": "Fleet Lifecycle", "synopsis": "node <list|status [node]|probe <node|*>|update <node|*>|rollback <node|*>|confirm <id>>", "desc": "Inspect node versions/LKG snapshots and trigger verified remote updates or Ed25519 rollbacks."},
    "remote": {"category": "Fleet C2", "synopsis": "remote <node|*> <command or plain English>", "desc": "Send a governed CLI command or plain-English instruction to any paired node (or * for all)."},
    "bashcraft": {"category": "IT Carrier", "synopsis": "bashcraft <list|run <tool_id>|tunnel <node>|remote <node> [user] [--ttl N] [--cmd ...]|suggest <node>|sessions|revoke <id>>", "desc": "List/run governed BashCraft tools, get AI next steps, or open a specialized pop-up CMD remote admin tunnel to a paired node."},
    "updates": {"category": "Updates", "synopsis": "updates <status|pull|rollback-status|rollback>", "desc": "Check pull-only auto-updater/LKG snapshot status, pull updates, or rollback local suite."},
    "audit": {"category": "Forensics", "synopsis": "audit <verify|tail [n]|search <term>>", "desc": "Cryptographically verify, tail, or search the SHA-256 forensic ledger."},
    "pipeline": {"category": "Deployment", "synopsis": "pipeline <status|next|run-all|reset>", "desc": "Inspect or advance the self-ordering Host/Node setup pipeline."},
    "ui": {"category": "GenUI", "synopsis": "ui <status|presets|preset <name>|build <prompt>|refine <change>|undo|redo|save <name>|load <id>|saved|export>", "desc": "Synthesize, refine, undo/redo, save, or export custom GenUI workspaces right from CLI."},
    "runbook": {"category": "Runbooks", "synopsis": "runbook [list|<name> [--spawn-ui]]", "desc": "Inspect guided operational runbooks and spawn interactive stepper UIs."},
    "role": {"category": "Sandbox", "synopsis": "role [host|node]", "desc": "Show or switch sandbox package role (Host Edition <-> Node Edition)."},
}


def _apply_pipe_stages(text: str, stages: List[str]) -> str:
    """Apply safe, in-process Unix-style output filters (zero shell execution)."""
    current = text
    for raw_stage in stages:
        stage = raw_stage.strip()
        if not stage:
            continue
        try:
            parts = shlex.split(stage)
        except ValueError:
            parts = stage.split()
        if not parts:
            continue
        op = parts[0].lower()
        args = parts[1:]

        if op == "grep":
            case_insensitive = "-i" in args
            invert = "-v" in args
            patterns = [a for a in args if a not in ("-i", "-v")]
            if not patterns:
                continue
            pat = patterns[0]
            lines = current.splitlines()
            matched = []
            for ln in lines:
                hit = (pat.lower() in ln.lower()) if case_insensitive else (pat in ln)
                if invert:
                    hit = not hit
                if hit:
                    matched.append(ln)
            current = "\n".join(matched) if matched else f"(no lines matched {pat!r})"
        elif op == "head":
            n = 10
            for a in args:
                if a.lstrip("-n").isdigit():
                    n = max(1, min(200, int(a.lstrip("-n"))))
            current = "\n".join(current.splitlines()[:n])
        elif op == "tail":
            n = 10
            for a in args:
                if a.lstrip("-n").isdigit():
                    n = max(1, min(200, int(a.lstrip("-n"))))
            current = "\n".join(current.splitlines()[-n:])
        elif op in ("count", "wc"):
            lines = current.splitlines()
            words = sum(len(l.split()) for l in lines)
            current = f"lines={len(lines)} words={words} chars={len(current)}"
        elif op == "keys":
            try:
                obj = json.loads(current)
                if isinstance(obj, dict):
                    current = "\n".join(sorted(obj.keys()))
                elif isinstance(obj, list) and obj and isinstance(obj[0], dict):
                    current = "\n".join(sorted(obj[0].keys()))
            except Exception:
                pass
        else:
            current += f"\n[pipe: unsupported filter '{op}'. Supported: grep [-i|-v] <pat>, head [n], tail [n], count, keys]"
    return current


def _split_pipes(command_line: str) -> Tuple[str, List[str]]:
    """Split a CLI line on unquoted `|` characters."""
    parts: List[str] = []
    buf: List[str] = []
    in_single = False
    in_double = False
    for ch in command_line:
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
        elif ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
        elif ch == "|" and not in_single and not in_double:
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    parts.append("".join(buf).strip())
    return (parts[0] if parts else ""), [p for p in parts[1:] if p]


class UnityCLIEngine:
    """Full-fledged program-aware CLI engine attached to `UnityRuntime`."""

    def __init__(self, runtime: Any) -> None:
        self.rt = runtime
        self.history: List[Dict[str, Any]] = []

    def prompt_label(self) -> str:
        host = socket.gethostname()
        role = self.rt.executor.role.upper()
        mode = "SANDBOX" if self.rt.sandbox_mode else "LIVE"
        return f"fritshield@{host} [{role}|{mode}] $"

    def get_knowledge_index(self) -> Dict[str, Any]:
        return {
            "prompt": self.prompt_label(),
            "role": self.rt.executor.role,
            "commands": [
                {"name": name, **spec}
                for name, spec in COMMAND_SPEC.items()
            ],
            "topics": [
                {"id": tid, "title": t["title"], "summary": t["summary"]}
                for tid, t in PROGRAM_KNOWLEDGE.items()
            ],
            "runbooks": [
                {"id": rid, "title": rb["title"], "role": rb["role"], "description": rb["description"], "steps": len(rb["steps"])}
                for rid, rb in ADMIN_RUNBOOKS.items()
                if rb["role"] in ("shared", self.rt.executor.role)
            ],
            "genui_primitives": sorted(ALLOWED_COMPONENT_KINDS),
        }

    def execute(self, raw_line: str, *, confirm_id: Optional[str] = None) -> Dict[str, Any]:
        line = str(raw_line or "").strip()
        if not line:
            return {
                "ok": True,
                "command": "",
                "prompt": self.prompt_label(),
                "intent": "cli",
                "provider": "unity_cli",
                "reply": "",
                "output": "",
            }

        # Pull-only & dangerous shell boundary check
        low = line.lower()
        for bad in FORBIDDEN_PUBLISH_TOKENS:
            if bad in low:
                self.rt.audit.append("cli_blocked", {"command": line[:200], "reason": f"pull_only:{bad}"})
                res = {
                    "ok": False,
                    "command": line,
                    "prompt": self.prompt_label(),
                    "intent": "blocked",
                    "provider": "unity_cli",
                    "reply": f"Blocked by Pull-Only Security Boundary: '{bad}' is forbidden in end-user Unity.",
                    "output": "End-user packages may only pull updates (`updates pull`). Maintainer push/mirror tools are strictly disallowed.",
                    "error": f"Forbidden action: {bad}",
                }
                self._record_history(line, res)
                return res

        # Reject shell-escape attempts cleanly with guidance
        if any(tok in low for tok in ("$(", "`", "&&", "; rm ", "sudo ", "/bin/sh", "bash -c")):
            self.rt.audit.append("cli_blocked", {"command": line[:200], "reason": "arbitrary_shell_rejected"})
            res = {
                "ok": False,
                "command": line,
                "prompt": self.prompt_label(),
                "intent": "blocked",
                "provider": "unity_cli",
                "reply": "Blocked by Zero-Shell Guardrail: arbitrary shell syntax is disabled in Unity CLI.",
                "output": (
                    "FritShield Unity executes strictly allowlisted governed skills (`shell=False`) plus safe\n"
                    "in-process output pipes (`| grep`, `| head`, `| tail`, `| count`, `| keys`).\n"
                    "Type `skills` to see available governed operations, or `explain guardrails` to learn more."
                ),
                "error": "Arbitrary shell syntax rejected",
            }
            self._record_history(line, res)
            return res

        main_cmd, pipe_stages = _split_pipes(line)
        # Allow optional leading `/` seamlessly
        normalized_main = main_cmd[1:] if main_cmd.startswith("/") else main_cmd
        try:
            tokens = shlex.split(normalized_main)
        except ValueError:
            tokens = normalized_main.split()

        if not tokens:
            return {"ok": True, "command": line, "prompt": self.prompt_label(), "intent": "cli", "provider": "unity_cli", "reply": "", "output": ""}

        cmd = tokens[0].lower()
        args = tokens[1:]

        try:
            res = self._dispatch_command(cmd, args, raw_line=line, confirm_id=confirm_id)
        except (SkillSecurityError, ValueError) as exc:
            res = {
                "ok": False,
                "intent": "blocked",
                "reply": f"Guardrail / validation error: {exc}",
                "output": str(exc),
                "error": str(exc),
            }

        # Apply safe in-process pipe filters to output
        if pipe_stages and res.get("output"):
            res["output"] = _apply_pipe_stages(str(res["output"]), pipe_stages)

        res["command"] = line
        res["prompt"] = self.prompt_label()
        res.setdefault("provider", "unity_cli")
        res.setdefault("intent", "cli")
        self._record_history(line, res)
        return res

    @staticmethod
    def _parse_remote_service_restart(clean_cmd: str) -> Optional[Tuple[bool, List[str], str]]:
        """
        Detects remote service restart/unmask requests and validates against `ALLOWED_RESTART_SERVICES_NODE`.
        Never emits `all.service`. Returns:
          - `None` if `clean_cmd` is not a service restart/unmask request
          - `(True, allowlisted_units, "")` on valid single or service-wide restart
          - `(False, [], error_msg)` if a non-allowlisted unit was requested
        """
        from .ai_router import normalize_service_unit_token

        low = clean_cmd.strip().lower()
        if any(w in low for w in ("status", "check", "inspect", "list", "is-active")) and not any(
            w in low for w in ("restart", "unmask")
        ):
            return None

        m_cli = re.match(r"^service\s+(?:restart|unmask)\s+([A-Za-z0-9._*-]+)$", clean_cmd.strip(), re.IGNORECASE)
        raw_tok: Optional[str] = m_cli.group(1) if m_cli else None
        if raw_tok is None:
            if re.search(
                r"\b(?:restart|unmask)\s+(?:all\b|every\b|(?:all\s+)?(?:fritshield|sentinel|workstation|node)?\s*services\b)",
                low,
            ):
                raw_tok = "all"
            else:
                m_nl = re.search(r"\b(?:restart|unmask)\s+(?:service\s+)?([A-Za-z0-9._*-]+(?:\.service)?)", clean_cmd, re.IGNORECASE)
                if m_nl:
                    raw_tok = m_nl.group(1)

        if raw_tok is None:
            return None
        if raw_tok.strip().lower() == "all.service":
            return False, [], "'all.service' is invalid; use 'restart all services' for allowlisted node services"

        norm = normalize_service_unit_token(raw_tok, role="node")
        if norm == "all":
            return True, list(ALLOWED_RESTART_SERVICES_NODE), ""
        if norm not in ALLOWED_RESTART_SERVICES_NODE:
            return (
                False,
                [],
                f"Service {norm!r} is not in the workstation service allowlist: {ALLOWED_RESTART_SERVICES_NODE}",
            )
        return True, [norm], ""

    def execute_remote(
        self,
        target_node: str,
        raw_command: str,
        *,
        confirm_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Dispatch a governed CLI command or plain-English instruction to any paired node (or '*')."""
        target = str(target_node or "*").strip()
        cmd_text = str(raw_command or "").strip()
        if not cmd_text:
            return {"ok": False, "intent": "remote", "reply": "Remote command cannot be empty.", "output": ""}
        low = cmd_text.lower()
        for bad in FORBIDDEN_PUBLISH_TOKENS:
            if bad in low:
                self.rt.audit.append("cli_blocked", {"command": cmd_text[:200], "target": target, "reason": f"pull_only:{bad}"})
                return {
                    "ok": False,
                    "intent": "blocked",
                    "reply": f"Blocked by Pull-Only Security Boundary: '{bad}' is forbidden.",
                    "output": "",
                    "error": f"Forbidden action: {bad}",
                }
        if any(tok in low for tok in ("$(", "`", "&&", "; rm ", "sudo ", "/bin/sh", "bash -c")):
            self.rt.audit.append("cli_blocked", {"command": cmd_text[:200], "target": target, "reason": "arbitrary_shell_rejected"})
            return {
                "ok": False,
                "intent": "blocked",
                "reply": "Blocked by Zero-Shell Guardrail: arbitrary shell syntax is disabled.",
                "output": "",
                "error": "Arbitrary shell syntax rejected",
            }

        clean = cmd_text[1:].strip() if cmd_text.startswith("/") else cmd_text
        m_wrap = re.match(
            r"^(?:send|dispatch)\s+[A-Za-z0-9._*-]+\s+(?:a\s+)?command\s+(?:to\s+|:\s*)(.+)$",
            clean,
            re.IGNORECASE,
        )
        if m_wrap:
            clean = m_wrap.group(1).strip()
        clow = clean.lower()

        # 1. Governed remote service restart / unmask (allowlisted workstation units only, never all.service)
        svc_restart = self._parse_remote_service_restart(clean)
        if svc_restart is not None:
            ok_svc, units, err_svc = svc_restart
            if not ok_svc:
                self.rt.audit.append("cli_blocked", {"command": clean[:200], "target": target, "reason": err_svc})
                return {
                    "ok": False,
                    "intent": "blocked",
                    "target_node": target,
                    "reply": f"Blocked by Workstation Service Allowlist: {err_svc}",
                    "output": "",
                    "error": err_svc,
                }
            units_str = " ".join(units)
            remote_systemctl = (
                f"sudo systemctl unmask {units_str}; "
                f"sudo systemctl reset-failed {units_str}; "
                f"sudo systemctl enable {units_str}; "
                f"sudo systemctl restart {units_str}"
            )
            if target != "*" and self.rt.executor.role == "host":
                try:
                    outcome = self.rt.executor.request_skill(
                        "bashcraft_remote_terminal",
                        {
                            "node_id": target,
                            "remote_cmd": remote_systemctl,
                            "reason": f"Governed remote service restart on {target}: {units_str}",
                        },
                        requested_by="unity_remote_governed",
                        reason=f"Remote service restart ({units_str}) on {target}",
                    )
                    if outcome.get("status") == "approval_required":
                        apr = outcome["approval"]
                        return {
                            "ok": True,
                            "intent": "approval_required",
                            "status": "approval_required",
                            "provider": "unity_remote_governed",
                            "target_node": target,
                            "services": units,
                            "approval": apr,
                            "reply": (
                                f"Prepared governed remote service restart on '{target}' for {', '.join(units)}. "
                                "Review the exact command preview and click Approve & Run."
                            ),
                            "output": f"[APPROVAL REQUIRED] {apr['approval_id']} -> {apr['command_preview']}",
                        }
                except SkillSecurityError:
                    pass

            # Fleet-wide '*' or non-BashCraft fallback: two-step server confirmation + governed C2 reapply_tier/chat dispatch
            rem_confirms: Dict[str, Dict[str, Any]] = getattr(self, "_remote_confirms", {})
            self._remote_confirms = rem_confirms
            now_ts = time.time()
            for k in [k for k, v in rem_confirms.items() if float(v.get("exp", 0)) < now_ts]:
                rem_confirms.pop(k, None)
            pending = rem_confirms.get(str(confirm_id or "")) if confirm_id else None
            if not pending or pending.get("target") != target or pending.get("units") != units:
                cid = f"rsvc-{secrets.token_hex(8)}"
                rem_confirms[cid] = {
                    "target": target,
                    "action": "remote_service_restart",
                    "units": units,
                    "command_preview": remote_systemctl,
                    "exp": now_ts + 120.0,
                }
                return {
                    "ok": False,
                    "intent": "confirm_required",
                    "confirm_required": True,
                    "confirm_id": cid,
                    "action": "remote_service_restart",
                    "target_node": target,
                    "services": units,
                    "command_preview": remote_systemctl,
                    "reply": f"Confirmation required to restart allowlisted workstation service(s) [{', '.join(units)}] on '{target}'.",
                    "output": json.dumps({"confirm_required": True, "confirm_id": cid, "target_node": target, "services": units, "command_preview": remote_systemctl}, indent=2),
                }
            rem_confirms.pop(str(confirm_id), None)
            c2_res = self.rt.hive_bus.send_live_command(action="lockdown", target_node=target, confirm_id=confirm_id, user="operator")
            self.rt.audit.append("remote_service_restart", {"target": target, "services": units, "command_preview": remote_systemctl, "ok": True})
            return {
                "ok": True,
                "intent": "remote_c2",
                "provider": "unity_hive_c2",
                "target_node": target,
                "action": "remote_service_restart",
                "services": units,
                "command_preview": remote_systemctl,
                "reply": f"Dispatched governed service recovery for [{', '.join(units)}] to `{target}`.",
                "output": json.dumps(c2_res, indent=2),
            }

        action: Optional[str] = None
        if clow in ("clam_scan", "scan", "malware scan") or "clam" in clow or "malware scan" in clow or "virus scan" in clow:
            action = "clam_scan"
        elif clow in ("sniper_probe", "sniper probe", "probe", "rollback status", "rollback-status"):
            action = "sniper_probe"
        elif clow in ("suite_rollback", "rollback", "roll back", "revert", "downgrade") or "rollback" in clow or "roll back" in clow:
            action = "suite_rollback"
        elif clow in ("endpoint_check", "check", "doctor", "health", "status") or "endpoint check" in clow or "health check" in clow:
            action = "endpoint_check"
        elif clow in ("suite_update", "update", "updates pull") or "update suite" in clow or "pull update" in clow:
            action = "suite_update"
        elif clow.startswith("attest") or "attest" in clow:
            action = "attest"
        elif "containment" in clow:
            action = "posture_containment"
        elif "elevated" in clow:
            action = "posture_elevated"
        elif "normal" in clow and "posture" in clow:
            action = "posture_normal"
        elif clow in ("lockdown", "reapply_tier") or "lockdown" in clow or "reapply tier" in clow:
            action = "lockdown"

        if action is not None:
            # Enforce explicit confirmation for mutating/destructive C2 directives even in standalone/sandbox mode
            needs_local_confirm = action in (
                "suite_update",
                "suite_rollback",
                "lockdown",
                "posture_containment",
                "posture_elevated",
                "posture_normal",
            )
            rem_confirms = getattr(self, "_remote_confirms", {})
            self._remote_confirms = rem_confirms
            now_ts = time.time()
            for k in [k for k, v in rem_confirms.items() if float(v.get("exp", 0)) < now_ts]:
                rem_confirms.pop(k, None)
            if needs_local_confirm and not self.rt.hive_bus._read_local_chat_token():
                pending = rem_confirms.get(str(confirm_id or "")) if confirm_id else None
                if not pending or pending.get("target") != target or pending.get("action") != action:
                    cid = f"rc2-{secrets.token_hex(8)}"
                    rem_confirms[cid] = {"target": target, "action": action, "exp": now_ts + 120.0}
                    return {
                        "ok": False,
                        "intent": "confirm_required",
                        "confirm_required": True,
                        "confirm_id": cid,
                        "action": action,
                        "target_node": target,
                        "command_preview": f"c2:{action} -> {target}",
                        "reply": f"Confirmation required for `{action}` on `{target}`.",
                        "output": json.dumps({"confirm_required": True, "confirm_id": cid, "action": action, "target_node": target}, indent=2),
                    }
                rem_confirms.pop(str(confirm_id), None)

            res = self.rt.hive_bus.send_live_command(
                action=action,
                target_node=target,
                confirm_id=confirm_id,
                user="operator",
            )
            if res.get("confirm_required"):
                return {
                    "ok": False,
                    "intent": "confirm_required",
                    "confirm_required": True,
                    "confirm_id": res.get("confirm_id"),
                    "action": action,
                    "target_node": target,
                    "reply": res.get("summary") or f"Confirmation required for {action} on {target}.",
                    "output": json.dumps(res, indent=2),
                }
            ok = bool(res.get("ok", True))
            if ok:
                mention = "@all" if target == "*" else f"@{target}"
                self.rt.hive_bus.post_chat_message(
                    f"[REMOTE CLI -> {mention}] Dispatched `{action}` (from: {clean})",
                    room="fleet",
                    user="operator",
                )
            self.rt.audit.append("remote_cli_exec", {"target": target, "action": action, "ok": ok})
            return {
                "ok": ok,
                "intent": "remote_c2",
                "provider": "unity_hive_c2",
                "target_node": target,
                "action": action,
                "reply": f"Dispatched `{action}` to `{target}`." if ok else str(res.get("error") or "Remote command failed"),
                "output": json.dumps(res, indent=2),
            }

        # Plain-English or general diagnostic query (e.g. "check services on <node>") -> route to node's local AI in Fleet Chat!
        mention = "@all" if target == "*" else f"@{target}"
        chat_res = self.rt.hive_bus.post_chat_message(f"{mention} {clean}", room="fleet", user="operator")
        ok = bool(chat_res.get("ok", False))
        node_snap = self.rt.hive_bus.query_node(target) if target != "*" else None
        out_payload: Dict[str, Any] = {"chat_relay": chat_res}
        if isinstance(node_snap, dict) and node_snap.get("ok"):
            out_payload["cached_node_telemetry"] = node_snap.get("node")
        self.rt.audit.append("remote_chat_exec", {"target": target, "text": clean[:160], "ok": ok})
        return {
            "ok": ok,
            "intent": "remote_chat",
            "provider": "hive_chat_relay",
            "target_node": target,
            "reply": f"Sent to {mention} in Fleet Chat Room (node local AI responder will answer)." if ok else str(chat_res.get("error") or "Failed to send"),
            "output": json.dumps(out_payload, indent=2),
        }

    def _record_history(self, command: str, res: Dict[str, Any]) -> None:
        entry = {
            "ts_epoch": round(time.time(), 3),
            "command": command[:240],
            "ok": bool(res.get("ok", True)),
            "intent": str(res.get("intent", "cli")),
            "reply": str(res.get("reply", ""))[:240],
            "output": str(res.get("output", ""))[:2000],
            "approval": res.get("approval"),
        }
        self.history.append(entry)
        if len(self.history) > 80:
            self.history = self.history[-80:]

    def _run_skill_for_cli(self, skill_id: str, params: Optional[Dict[str, Any]] = None, *, raw_line: str) -> Dict[str, Any]:
        outcome = self.rt.executor.request_skill(
            skill_id,
            params or {},
            requested_by="unity_cli",
            reason=f"CLI: {raw_line[:160]}",
        )
        if outcome.get("status") == "approval_required":
            apr = outcome["approval"]
            out_lines = [
                f"[APPROVAL REQUIRED] {apr['title']} ({apr['risk'].upper()}{' + PKEXEC' if apr['requires_root'] else ''})",
                f"  Approval ID : {apr['approval_id']}",
                f"  Exact argv  : {apr['command_preview']}",
                f"  Next step   : Click [Approve & Run] below OR type `approve {apr['approval_id']}` (or `reject {apr['approval_id']}`)",
            ]
            return {
                "ok": True,
                "intent": "approval_required",
                "reply": f"Queued approval {apr['approval_id']} for '{apr['title']}'.",
                "output": "\n".join(out_lines),
                "approval": apr,
                "suggested_commands": [f"approve {apr['approval_id']}", f"reject {apr['approval_id']}", "approvals"],
            }
        sugs = self.rt.ai_router._build_contextual_suggested_actions(skill_id, params or {}, outcome)
        reply = f"Executed '{outcome['title']}' in {outcome['duration_ms']} ms [{outcome['mode']}]."
        if skill_id == "suggest_node_next_steps":
            try:
                parsed = json.loads(outcome.get("output") or "{}")
                if isinstance(parsed, dict) and parsed.get("summary"):
                    reply = str(parsed["summary"])
            except Exception:
                pass
        res_dict: Dict[str, Any] = {
            "ok": bool(outcome.get("ok", True)),
            "intent": "skill_executed",
            "reply": reply,
            "output": str(outcome.get("output") or ""),
            "execution": outcome,
        }
        if sugs:
            res_dict["suggested_actions"] = sugs
        return res_dict

    def _dispatch_command(
        self,
        cmd: str,
        args: List[str],
        *,
        raw_line: str,
        confirm_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        role = self.rt.executor.role

        if cmd in ("help", "?"):
            if args:
                return self._render_man_page(args[0])
            by_cat: Dict[str, List[str]] = {}
            for name, spec in COMMAND_SPEC.items():
                by_cat.setdefault(spec["category"], []).append(f"  {spec['synopsis']:44} {spec['desc']}")
            lines = [
                f"FritShield Unity {__version__} Program-Aware CLI ({role.upper()} Edition | {'SANDBOX' if self.rt.sandbox_mode else 'LIVE'})",
                "Tips: Press TAB for live autocomplete | Use pipes (`| grep -i foo`, `| head 10`, `| count`) | Type `man <topic>` or `ask <question>`",
                "",
            ]
            for cat, rows in by_cat.items():
                lines.append(f"[{cat}]")
                lines.extend(rows)
                lines.append("")
            return {
                "ok": True,
                "reply": f"Showing {len(COMMAND_SPEC)} built-in CLI commands across {len(by_cat)} categories.",
                "output": "\n".join(lines).strip(),
                "suggested_commands": ["topics", "skills", "runbook list", "ui presets", "doctor"],
            }

        if cmd == "clear":
            self.history.clear()
            return {"ok": True, "intent": "clear_cli", "reply": "CLI terminal cleared.", "output": ""}

        if cmd == "version":
            return {
                "ok": True,
                "reply": f"FritShield Unity {__version__}",
                "output": f"FritShield Unity v{__version__} (package=fritshield-unity-{role}, sandbox={self.rt.sandbox_mode}, genui=v2)",
            }

        if cmd == "whoami":
            eng = self.rt.ai_router.engine_status()
            return {
                "ok": True,
                "reply": f"{role.upper()} package ({'SANDBOX' if self.rt.sandbox_mode else 'LIVE'})",
                "output": (
                    f"Hostname   : {socket.gethostname()}\n"
                    f"Edition    : fritshield-unity-{role} ({role.upper()})\n"
                    f"Mode       : {'SANDBOX (dry-run mutations)' if self.rt.sandbox_mode else 'LIVE'}\n"
                    f"AI Engine  : {eng['provider']} (ollama={eng['ollama_model']}, cloud={eng['cloud_model']})\n"
                    f"Boundary   : Pull-Only Enforced (zero-shell allowlist)\n"
                    f"Skills     : {len(self.rt.executor.list_skills())} role-scoped skills loaded\n"
                    f"Workspace  : {self.rt.active_blueprint.get('name')}"
                ),
            }

        if cmd == "env":
            st = self.rt.get_state()
            env_map = {
                "UNITY_VERSION": st["version"],
                "UNITY_ROLE": st["role"],
                "UNITY_PACKAGE": st["package_name"],
                "UNITY_SANDBOX_MODE": st["sandbox_mode"],
                "UNITY_PULL_ONLY_BOUNDARY": st["pull_only_boundary"],
                "UNITY_TOPOLOGY": st["topology"],
                "UNITY_AI_PROVIDER": st["ai_engine"]["provider"],
                "UNITY_OLLAMA_MODEL": st["ai_engine"]["ollama_model"],
                "UNITY_CLOUD_MODEL": st["ai_engine"]["cloud_model"],
                "UNITY_CLOUD_KEY_SET": st["ai_engine"]["cloud_key"]["configured"],
                "UNITY_ALLOWED_SCAN_ROOTS": ",".join(ALLOWED_SCAN_ROOTS),
                "UNITY_ALLOWED_SERVICES": ",".join(ALLOWED_RESTART_SERVICES_HOST if role == "host" else ALLOWED_RESTART_SERVICES_NODE),
            }
            return {
                "ok": True,
                "reply": "Active Unity runtime environment.",
                "output": "\n".join(f"{k}={v}" for k, v in env_map.items()),
            }

        if cmd == "history":
            limit = int(args[0]) if args and args[0].isdigit() else 20
            rows = self.history[-max(1, min(limit, 80)) :]
            lines = [f"{i:3d}  {'OK ' if r['ok'] else 'ERR'}  {r['command']}" for i, r in enumerate(rows, start=1)]
            return {"ok": True, "reply": f"Last {len(rows)} CLI command(s).", "output": "\n".join(lines) or "(history empty)"}

        if cmd == "topics":
            lines = [f"  {tid:16} - {t['title']}: {t['summary']}" for tid, t in PROGRAM_KNOWLEDGE.items()]
            return {
                "ok": True,
                "reply": f"{len(PROGRAM_KNOWLEDGE)} program knowledge topics available. Use `explain <topic>` or `man <topic>`.",
                "output": "\n".join(lines),
                "suggested_commands": ["explain architecture", "explain genui", "explain guardrails", "explain c2"],
            }

        if cmd in ("guide", "glossary", "legend"):
            from .guide_engine import (
                SECTION_ID_ORDER,
                build_guide_ai_response,
                get_guide_section,
                list_guide_sections,
                manifest_guide_into_blueprint,
            )

            allowed_ids = {s["id"] for s in self.rt.executor.list_skills()}
            if not args:
                base = self._render_man_page("guide")
                secs = list_guide_sections(role=role, allowed_skill_ids=allowed_ids)
                sec_lines = ["", "FULL USER'S GUIDE SECTIONS (`guide <id>` or `guide pin <id>`):"] + [
                    f"  {s['number']:2d}. {s['id']:15} - {s['short_title']}" for s in secs
                ]
                base["output"] = str(base.get("output") or "") + "\n" + "\n".join(sec_lines)
                base["suggested_commands"] = ["guide genui", "guide acronyms", "guide pin visual_tour", "topics"]
                base["suggested_actions"] = [
                    {"type": "guide", "label": "Open Guide Coach Drawer", "tone": "cyan", "section": "visual_tour", "mode": "drawer"},
                    {"type": "guide", "label": "Manifest in GenUI Grid", "tone": "emerald", "section": "visual_tour", "mode": "pin"},
                    {"type": "guide", "label": "Symbols & Colors", "tone": "gold", "section": "symbols", "mode": "drawer"},
                    {"type": "guide", "label": "Acronyms (A-Z)", "tone": "primary", "section": "acronyms", "mode": "drawer"},
                ]
                return base

            sub = args[0].lower()
            if sub in ("pin", "manifest", "dock"):
                sec_arg = args[1] if len(args) >= 2 else "visual_tour"
                sec = get_guide_section(sec_arg, role=role, allowed_skill_ids=allowed_ids)
                if sec is None:
                    return {
                        "ok": False,
                        "reply": f"Unknown User's Guide section '{sec_arg}'.",
                        "output": f"Available sections: {', '.join(SECTION_ID_ORDER)}",
                    }
                bp = manifest_guide_into_blueprint(
                    self.rt.active_blueprint,
                    sec["id"],
                    role=role,
                    allowed_skill_ids=allowed_ids,
                    mode="pin",
                )
                applied = self.rt.apply_blueprint(bp, source=f"cli_guide_pin:{sec['id']}")
                return {
                    "ok": True,
                    "intent": "genui",
                    "reply": f"Manifested User's Guide section '{sec['short_title']}' into your active GenUI workspace.",
                    "output": f"Pinned Section {sec['number']} ({sec['title']}) to top of '{applied['name']}'. Click × or `ui undo` to dismiss.",
                    "blueprint": applied,
                    "suggested_actions": [
                        {"type": "guide", "label": f"Open Coach: {sec['short_title']}", "tone": "cyan", "section": sec["id"], "mode": "drawer"},
                    ],
                }

            query_str = " ".join(args[1:] if sub == "search" and len(args) >= 2 else args).strip()
            g_res = build_guide_ai_response(query_str, role=role, allowed_skill_ids=allowed_ids, provider="unity_cli_guide")
            return {
                "ok": True,
                "intent": "guide_help",
                "reply": g_res["reply"],
                "output": g_res.get("output") or "",
                "suggested_commands": [f"guide pin {g_res.get('guide_section', 'visual_tour')}", "guide", "topics"],
                "suggested_actions": g_res.get("suggested_actions") or [],
            }

        if cmd in ("man", "explain"):
            if not args:
                return {"ok": False, "reply": f"Usage: {cmd} <command|skill_id|topic>", "output": f"Available topics: {', '.join(sorted(PROGRAM_KNOWLEDGE))}"}
            return self._render_man_page(args[0])

        if cmd in ("ask", "know"):
            question = " ".join(args).strip()
            if not question:
                return {"ok": False, "reply": "Usage: ask <question about FritShield Unity or live state>", "output": ""}
            return self.answer_program_question(question)

        if cmd == "apropos":
            kw = " ".join(args).strip().lower()
            if not kw:
                return {"ok": False, "reply": "Usage: apropos <keyword>", "output": ""}
            hits: List[str] = []
            for cname, spec in COMMAND_SPEC.items():
                if kw in cname or kw in spec["desc"].lower() or kw in spec["category"].lower():
                    hits.append(f"[CMD]     {cname:22} - {spec['desc']}")
            for sk in self.rt.executor.list_skills():
                if kw in sk["id"].lower() or kw in sk["title"].lower() or kw in sk["description"].lower() or kw in sk["category"].lower():
                    hits.append(f"[SKILL]   {sk['id']:22} ({sk['risk']}) - {sk['title']}")
            for tid, t in PROGRAM_KNOWLEDGE.items():
                if kw in tid or kw in t["title"].lower() or kw in t["summary"].lower() or kw in t["details"].lower():
                    hits.append(f"[TOPIC]   {tid:22} - {t['title']}")
            for rid, rb in ADMIN_RUNBOOKS.items():
                if rb["role"] in ("shared", role) and (kw in rid or kw in rb["title"].lower() or kw in rb["description"].lower()):
                    hits.append(f"[RUNBOOK] {rid:22} - {rb['title']}")
            return {
                "ok": True,
                "reply": f"Found {len(hits)} match(es) for '{kw}'.",
                "output": "\n".join(hits) if hits else f"No commands, skills, topics, or runbooks matched '{kw}'.",
            }

        if cmd == "inspect":
            target = (args[0].lower() if args else "state")
            st = self.rt.get_state()
            mapping = {
                "state": {k: st[k] for k in ("version", "role", "package_name", "sandbox_mode", "pull_only_boundary", "ai_engine", "audit_verify")},
                "fleet": st["fleet"],
                "rollbacks": st["fleet"].get("rollbacks", []),
                "sniper": st.get("sniper", {}),
                "skills": st["skills"],
                "approvals": st["approvals"],
                "pipeline": st["pipeline"],
                "blueprint": st["blueprint"],
                "audit": {"verify": st["audit_verify"], "recent": st["audit_recent"][:10]},
                "ai": st["ai_engine"],
                "services": list(ALLOWED_RESTART_SERVICES_HOST if role == "host" else ALLOWED_RESTART_SERVICES_NODE),
                "telemetry": st.get("telemetry"),
                "journal": (st.get("telemetry") or {}).get("journal_events", []),
                "advice": (st.get("telemetry") or {}).get("live_advice", []),
                "env": {"role": role, "sandbox": st["sandbox_mode"], "scan_roots": list(ALLOWED_SCAN_ROOTS)},
            }
            if target not in mapping:
                return {"ok": False, "reply": f"Unknown inspect target '{target}'.", "output": f"Choose from: {', '.join(sorted(mapping))}"}
            return {
                "ok": True,
                "reply": f"Live inspection of `{target}`.",
                "output": json.dumps(mapping[target], indent=2),
            }

        if cmd == "skills":
            skills = self.rt.executor.list_skills()
            cat_filter = None
            risk_filter = None
            search_filter = None
            i = 0
            while i < len(args):
                if args[i] in ("--category", "-c") and i + 1 < len(args):
                    cat_filter = args[i + 1].lower()
                    i += 2
                elif args[i] in ("--risk", "-r") and i + 1 < len(args):
                    risk_filter = args[i + 1].lower()
                    i += 2
                elif args[i] in ("--search", "-s") and i + 1 < len(args):
                    search_filter = args[i + 1].lower()
                    i += 2
                else:
                    search_filter = args[i].lower()
                    i += 1
            filtered = []
            for s in skills:
                if cat_filter and cat_filter not in s["category"].lower():
                    continue
                if risk_filter and risk_filter != s["risk"].lower():
                    continue
                if search_filter and search_filter not in (s["id"] + " " + s["title"] + " " + s["description"]).lower():
                    continue
                filtered.append(s)
            lines = [f"{s['id']:26} [{s['risk']:10}] ({s['category']:11}) {s['title']}" for s in filtered]
            return {
                "ok": True,
                "reply": f"{len(filtered)} governed skill(s) in {role.upper()} mode.",
                "output": "\n".join(lines) if lines else "(no skills matched filters)",
                "suggested_commands": ["skill doctor_check", "run doctor_check", "skills --risk read_only"],
            }

        if cmd == "skill":
            if not args:
                return {"ok": False, "reply": "Usage: skill <skill_id>", "output": ""}
            return self._render_man_page(args[0])

        if cmd == "run":
            if not args:
                return {"ok": False, "reply": "Usage: run <skill_id> [key=value ...]", "output": ""}
            sid = args[0]
            params: Dict[str, Any] = {}
            for tok in args[1:]:
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    params[k.strip()] = v.strip()
            return self._run_skill_for_cli(sid, params, raw_line=raw_line)

        if cmd == "approvals":
            items = self.rt.executor.list_approvals()
            if not items:
                return {"ok": True, "reply": "No pending approvals.", "output": "Approval queue is empty."}
            lines = []
            for a in items:
                lines.append(f"{a['approval_id']}  [{a['risk'].upper():10}]  {a['title']}")
                lines.append(f"   argv: {a['command_preview']}")
            return {
                "ok": True,
                "reply": f"{len(items)} pending approval(s).",
                "output": "\n".join(lines),
                "suggested_commands": [f"approve {items[0]['approval_id']}", f"reject {items[0]['approval_id']}"],
            }

        if cmd in ("approve", "reject"):
            if not args:
                return {"ok": False, "reply": f"Usage: {cmd} <approval_id|all>", "output": ""}
            do_approve = cmd == "approve"
            target = args[0]
            if target.lower() == "all":
                pending = self.rt.executor.list_approvals()
                if not pending:
                    return {"ok": True, "reply": "No pending approvals.", "output": "Nothing to decide."}
                outputs = []
                for p in pending:
                    dec = self.rt.executor.decide_approval(p["approval_id"], approve=do_approve, actor="unity_cli")
                    outputs.append(f"{p['approval_id']} -> {dec.get('status')}: {str(dec.get('output', ''))[:240]}")
                return {
                    "ok": True,
                    "intent": "approval_decided",
                    "reply": f"{'Approved' if do_approve else 'Rejected'} {len(pending)} pending request(s).",
                    "output": "\n".join(outputs),
                }
            dec = self.rt.executor.decide_approval(target, approve=do_approve, actor="unity_cli")
            return {
                "ok": bool(dec.get("ok", True)),
                "intent": "approval_decided",
                "reply": f"{'Approved & executed' if do_approve else 'Rejected'} {target}.",
                "output": str(dec.get("output") or json.dumps(dec, indent=2)),
                "execution": dec if do_approve else None,
            }

        # --- Direct Domain Admin Commands ---
        if cmd == "status":
            return self._run_skill_for_cli("sentinel_status" if role == "host" else "system_health", {}, raw_line=raw_line)
        if cmd in ("vitals", "top"):
            tel = self.rt.telemetry.sample_once(include_slow=True)
            mem = tel.get("memory") or {}
            disk = tel.get("disk") or {}
            net = tel.get("network") or {}
            gpu = tel.get("gpu")
            lines = [
                f"LIVE TELEMETRY ({role.upper()} | uptime={int(tel.get('uptime_sec', 0))}s | bridge={'CONNECTED' if tel.get('bridge_connected') else 'standalone'})",
                f"  CPU     : {tel.get('cpu_pct', 0)}%  load={tel.get('load_avg')}  temp={tel.get('cpu_temp_c') if tel.get('cpu_temp_c') is not None else 'n/a'}°C",
                f"  Memory  : {mem.get('used_mb', 0):.0f} / {mem.get('total_mb', 0):.0f} MB ({mem.get('percent', 0)}%)  swap={mem.get('swap_percent', 0)}%",
                f"  Disk /  : {disk.get('used_gb', 0)} / {disk.get('total_gb', 0)} GB ({disk.get('percent', 0)}%)  io R={disk.get('read_mbs', 0)} W={disk.get('write_mbs', 0)} MB/s",
                f"  Network : RX={net.get('rx_kbs', 0)} KB/s  TX={net.get('tx_kbs', 0)} KB/s",
            ]
            if gpu:
                lines.append(
                    f"  GPU     : {gpu.get('name')}  util={gpu.get('utilization_pct')}%  VRAM={gpu.get('memory_used_mb'):.0f}/{gpu.get('memory_total_mb'):.0f} MB ({gpu.get('memory_pct')}%)  temp={gpu.get('temp_c')}°C"
                )
            oll = tel.get("ollama") or {}
            lines.append(
                f"  Ollama  : {'ONLINE' if oll.get('reachable') else 'offline'}  installed={len(oll.get('models') or [])}  loaded={', '.join(oll.get('running') or ['none'])}"
            )
            procs = tel.get("top_processes") or []
            if procs:
                lines.append("")
                lines.append("TOP PROCESSES (by CPU%):")
                for p in procs[:8]:
                    lines.append(f"  PID {p['pid']:6d}  {p['cpu_pct']:5.1f}% CPU  {p['mem_pct']:4.1f}% MEM  {p['user']:10s}  {p['command']}")
            return {
                "ok": True,
                "reply": f"CPU {tel.get('cpu_pct', 0)}% | RAM {mem.get('percent', 0)}% | Disk {disk.get('percent', 0)}%",
                "output": "\n".join(lines),
                "suggested_commands": ["ui build live system monitor", "logs 15", "service status"],
            }
        if cmd in ("logs", "journal"):
            unit_arg: Optional[str] = None
            limit = 20
            for a in args:
                if a.isdigit():
                    limit = max(1, min(60, int(a)))
                else:
                    unit_arg = a
            events = self.rt.telemetry.get_journal(unit=unit_arg, limit=limit)
            if not events:
                return {
                    "ok": True,
                    "reply": f"No recent journald events{' for ' + unit_arg if unit_arg else ''}.",
                    "output": "(no matching journald entries available in this environment)",
                }
            lines = [f"[{e['severity'].upper():5}] {e['unit']:28}  {e['message']}" for e in events]
            return {
                "ok": True,
                "reply": f"Showing {len(events)} recent journald event(s){' for ' + unit_arg if unit_arg else ''}.",
                "output": "\n".join(lines),
                "suggested_commands": ["logs | grep -i warn", "logs | grep -i alert", "ui build live system monitor"],
            }
        if cmd == "health":
            return self._run_skill_for_cli("system_health", {}, raw_line=raw_line)
        if cmd == "disk":
            return self._run_skill_for_cli("disk_usage", {}, raw_line=raw_line)
        if cmd == "network":
            return self._run_skill_for_cli("network_interfaces", {}, raw_line=raw_line)
        if cmd == "firewall":
            return self._run_skill_for_cli("firewall_status", {}, raw_line=raw_line)
        if cmd == "ssh":
            return self._run_skill_for_cli("ssh_status", {}, raw_line=raw_line)
        if cmd == "samba":
            return self._run_skill_for_cli("samba_status", {}, raw_line=raw_line)
        if cmd == "auditd":
            return self._run_skill_for_cli("auditd_status", {}, raw_line=raw_line)
        if cmd == "models":
            return self._run_skill_for_cli("ollama_models", {}, raw_line=raw_line)
        if cmd == "services":
            return self._run_skill_for_cli("service_status", {}, raw_line=raw_line)
        if cmd == "advice":
            return self._run_skill_for_cli("sentinel_advice", {}, raw_line=raw_line)
        if cmd == "ledger":
            return self._run_skill_for_cli("verify_ledger", {}, raw_line=raw_line)
        if cmd == "gaps":
            return self._run_skill_for_cli("inspect_knowledge_gaps", {}, raw_line=raw_line)
        if cmd == "drills":
            return self._run_skill_for_cli("run_gemma_drills", {}, raw_line=raw_line)
        if cmd == "webscan":
            return self._run_skill_for_cli("webshield_scan", {}, raw_line=raw_line)

        if cmd == "doctor":
            sub = args[0].lower() if args else "check"
            if sub in ("fix", "--fix", "repair"):
                return self._run_skill_for_cli("post_install_doctor_fix", {}, raw_line=raw_line)
            return self._run_skill_for_cli("doctor_check", {}, raw_line=raw_line)

        if cmd == "usb":
            sub = args[0].lower() if args else "list"
            if sub == "list":
                return self._run_skill_for_cli("usb_devices", {}, raw_line=raw_line)
            if sub == "allow" and len(args) >= 2:
                return self._run_skill_for_cli("usbguard_allow_device", {"device_id": args[1]}, raw_line=raw_line)
            if sub == "block" and len(args) >= 2:
                return self._run_skill_for_cli("usbguard_block_device", {"device_id": args[1]}, raw_line=raw_line)
            return {"ok": False, "reply": "Usage: usb [list|allow <device_id>|block <device_id>]", "output": ""}

        if cmd == "scan":
            path = args[0] if args else "/tmp"
            return self._run_skill_for_cli("clam_scan_path", {"path": path}, raw_line=raw_line)

        if cmd == "service":
            sub = args[0].lower() if args else "status"
            if sub == "status":
                return self._run_skill_for_cli("service_status", {}, raw_line=raw_line)
            if sub in ("restart", "unmask") and len(args) >= 2:
                from .ai_router import normalize_service_unit_token

                if args[1].strip().lower() == "all.service":
                    svc = "all"
                else:
                    svc = normalize_service_unit_token(args[1], role=role)
                return self._run_skill_for_cli("restart_sentinel_service", {"service": svc}, raw_line=raw_line)
            if sub == "pause":
                return self._run_skill_for_cli("pause_monitoring", {}, raw_line=raw_line)
            if sub == "resume":
                return self._run_skill_for_cli("resume_monitoring", {}, raw_line=raw_line)
            return {"ok": False, "reply": "Usage: service <status|restart <unit>|pause|resume>", "output": ""}

        if cmd == "sentinel":
            sub = args[0].lower() if args else "status"
            if sub == "status":
                return self._run_skill_for_cli("sentinel_status", {}, raw_line=raw_line)
            if sub == "advice":
                return self._run_skill_for_cli("sentinel_advice", {}, raw_line=raw_line)
            if sub == "escalate":
                idx = args[1] if len(args) >= 2 else "0"
                return self._run_skill_for_cli("escalate_advice", {"index": idx}, raw_line=raw_line)
            if sub in ("apply", "apply-advice"):
                idx = args[1] if len(args) >= 2 else "0"
                return self._run_skill_for_cli("apply_advice", {"index": idx}, raw_line=raw_line)
            if sub in ("test-alert", "test"):
                return self._run_skill_for_cli("test_alert", {}, raw_line=raw_line)
            return {"ok": False, "reply": "Usage: sentinel <status|advice|escalate <idx>|apply <idx>|test-alert>", "output": ""}

        if cmd == "webshield":
            sub = args[0].lower() if args else "scan"
            if sub == "scan":
                return self._run_skill_for_cli("webshield_scan", {}, raw_line=raw_line)
            if sub == "baseline":
                return self._run_skill_for_cli("webshield_baseline", {}, raw_line=raw_line)
            return {"ok": False, "reply": "Usage: webshield <scan|baseline>", "output": ""}

        if cmd == "ai":
            sub = args[0].lower() if args else "status"
            if sub in ("status", "providers", "cloud"):
                eng = self.rt.ai_router.engine_status()
                return {"ok": True, "reply": f"AI Engine: {eng['provider']}", "output": json.dumps(eng, indent=2)}
            if sub == "engine" and len(args) >= 2:
                eng = self.rt.ai_router.configure_engine(provider=args[1])
                self.rt.audit.append("ai_engine_configured", {"provider": eng["provider"], "via": "unity_cli"})
                return {"ok": True, "reply": f"Switched AI engine to '{eng['provider']}'.", "output": json.dumps(eng, indent=2)}
            if sub == "gaps":
                return self._run_skill_for_cli("inspect_knowledge_gaps", {}, raw_line=raw_line)
            if sub == "drills":
                return self._run_skill_for_cli("run_gemma_drills", {}, raw_line=raw_line)
            if sub == "rebuild":
                return self._run_skill_for_cli("rebuild_gemma_models", {}, raw_line=raw_line)
            if sub in ("escalate-gaps", "train"):
                return self._run_skill_for_cli("escalate_gaps_cloud", {}, raw_line=raw_line)
            return {"ok": False, "reply": "Usage: ai <status|engine <provider>|gaps|drills|rebuild|escalate-gaps>", "output": ""}

        if cmd == "fleet":
            sub = args[0].lower() if args else "status"
            if sub == "status":
                return self._run_skill_for_cli("hive_fleet_status", {}, raw_line=raw_line)
            if sub in ("alerts", "incidents", "correlations"):
                al = self.rt.hive_bus.get_fleet_snapshot().get("correlation_alerts") or []
                lines = [f"Analyzed Fleet Correlation Incidents ({len(al)}):"]
                for a in al[:15]:
                    lines.append(
                        f"  [{str(a.get('verdict') or a.get('severity') or 'info').upper()}] {a.get('timestamp') or ''} "
                        f"({a.get('nodes') or 'fleet'}) {a.get('classification') or a.get('alert_type')}\n"
                        f"    Explanation: {a.get('explanation') or a.get('summary')}"
                    )
                    if a.get("recommended_actions"):
                        lines.append(f"    Recommended: {' | '.join(a['recommended_actions'])}")
                if not al:
                    lines.append("  (no correlation alerts recorded)")
                return {"ok": True, "intent": "fleet_alerts", "reply": f"{len(al)} analyzed correlation incident(s).", "output": "\n".join(lines)}
            if sub == "query" and len(args) >= 2:
                return self._run_skill_for_cli("node_query_status", {"node_id": args[1]}, raw_line=raw_line)
            if sub == "message" and len(args) >= 3:
                relayed = self.rt.hive_bus.relay_peer_message(
                    from_node=f"{role}-cli",
                    to_node=args[1],
                    message=" ".join(args[2:]),
                )
                return {
                    "ok": True,
                    "intent": "fleet_message",
                    "reply": f"Relayed message to {relayed['message']['to']} via Host Hub.",
                    "output": json.dumps(relayed, indent=2),
                    "fleet_result": relayed,
                }
            if sub == "dispatch" and len(args) >= 3:
                return self._run_skill_for_cli("dispatch_node_command", {"node_id": args[1], "cmd": args[2]}, raw_line=raw_line)
            if sub in ("revoke", "remove", "delete") and len(args) >= 2:
                return self._run_skill_for_cli("revoke_hive_node", {"node_id": args[1]}, raw_line=raw_line)
            return {"ok": False, "reply": "Usage: fleet <status|query <node>|revoke <node>|message <node> <text>|dispatch <node|*> <cmd>>", "output": ""}

        if cmd == "pair":
            sub = args[0].lower() if args else ("generate" if role == "host" else "discover")
            if sub in ("generate", "new", "issue"):
                return self._run_skill_for_cli("generate_pair_code", {}, raw_line=raw_line)
            if sub == "discover":
                return self._run_skill_for_cli("discover_host", {}, raw_line=raw_line)
            if sub == "redeem" and len(args) >= 2:
                return self._run_skill_for_cli("pair_with_host", {"pair_code": args[1]}, raw_line=raw_line)
            if sub.upper().startswith("FRIT-"):
                return self._run_skill_for_cli("pair_with_host", {"pair_code": sub.upper()}, raw_line=raw_line)
            return {"ok": False, "reply": "Usage: pair <generate|discover|redeem <FRIT-XXXX-XXXX-XXXX>>", "output": ""}

        if cmd == "bashcraft":
            from sentinel_modules.bashcraft import execute_bashcraft_tool, list_bashcraft_tools
            sub = args[0].lower() if args else "list"
            if sub == "list":
                tools = list_bashcraft_tools()
                lines = ["BashCraft Governed Toolset:"] + [
                    f"  - {t['id']} [{t['category']} | {t['risk']}]: {t['desc']}" for t in tools
                ]
                lines.append("  - tunnel <node_id> [user] [--ttl N] [--reason ...] [IT Carrier | privileged]: Open specialized pop-up CMD tunnel (remote kernel + :send Host->Node transfer + local CLI + AI)")
                lines.append("  - send <node_id|session_id> <local_path> [remote_dest] [-r] [IT Carrier | privileged]: One-way Host -> Node file transfer over existing SSH tunnel (Node -> Host forbidden)")
                lines.append("  - remote <node_id> [user] [--ttl N] [--cmd \"...\"] [IT Carrier | privileged]: Open pop-up tunnel or run one-shot key-only LAN SSH recovery command")
                lines.append("  - suggest <node_id> [AI & Triage | read_only]: Generate live telemetry-aware suggested next steps for a node")
                lines.append("  - sessions / revoke <session_id> [IT Carrier | control]: Manage active remote admin intervention leases")
                return {"ok": True, "reply": f"{len(tools)} BashCraft tools + Remote Admin Tunnel available.", "output": "\n".join(lines)}
            if sub in ("suggest", "next", "triage") and len(args) >= 2:
                return self._run_skill_for_cli("suggest_node_next_steps", {"node_id": args[1]}, raw_line=raw_line)
            if sub == "run" and len(args) >= 2:
                tid = args[1]
                res = execute_bashcraft_tool(tid, reason="Unity CLI bashcraft run", allow_privileged=False)
                if res.get("approval_required"):
                    return self._run_skill_for_cli("bashcraft_exec", {"cmd": tid, "reason": res.get("reason", tid)}, raw_line=raw_line)
                return {
                    "ok": bool(res.get("ok")),
                    "reply": f"BashCraft `{tid}` completed (rc={res.get('returncode', '?')})." if res.get("ok") else str(res.get("error") or "Failed"),
                    "output": str(res.get("output") or res.get("error") or ""),
                }
            if sub in ("get", "pull", "download", "fetch", "recv"):
                return {
                    "ok": False,
                    "reply": (
                        f"[BLOCKED] Strictly one-way policy: `bashcraft {sub}` is forbidden. "
                        "BashCraft Tunnel only permits Host -> Node file transfers (`bashcraft send <node_id> <local_path> [remote_dest]`)."
                    ),
                    "output": "",
                }
            if sub in ("send", "put", "upload"):
                if len(args) < 3:
                    return {
                        "ok": False,
                        "reply": "Usage: bashcraft send <node_id|session_id> <local_path> [remote_dest] [-r] [--resume] [--user <usr>]",
                        "output": "",
                    }
                target_tok = args[1]
                params: Dict[str, Any] = {}
                if target_tok.startswith("rem-"):
                    params["session_id"] = target_tok
                else:
                    params["node_id"] = target_tok
                pos_paths: List[str] = []
                idx = 2
                while idx < len(args):
                    tok = args[idx]
                    if tok in ("-r", "--recursive"):
                        params["recursive"] = True
                        idx += 1
                    elif tok in ("--resume", "--partial"):
                        params["resume"] = True
                        idx += 1
                    elif tok in ("--to", "--dest") and idx + 1 < len(args):
                        params["remote_dest"] = args[idx + 1]
                        idx += 2
                    elif tok in ("--user", "-u") and idx + 1 < len(args):
                        params["ssh_user"] = args[idx + 1]
                        idx += 2
                    elif tok in ("--host", "-H") and idx + 1 < len(args):
                        params["host_target"] = args[idx + 1]
                        idx += 2
                    elif tok == "--reason" and idx + 1 < len(args):
                        params["reason"] = args[idx + 1]
                        idx += 2
                    else:
                        pos_paths.append(tok)
                        idx += 1
                if not pos_paths:
                    return {"ok": False, "reply": "Missing local Host path for `bashcraft send`.", "output": ""}
                params["local_path"] = pos_paths[0]
                if len(pos_paths) >= 2 and "remote_dest" not in params:
                    params["remote_dest"] = pos_paths[1]
                return self._run_skill_for_cli("bashcraft_send_file", params, raw_line=raw_line)
            if sub in ("remote", "ssh", "terminal", "tunnel") and len(args) >= 2:
                node_id = args[1]
                params: Dict[str, Any] = {"node_id": node_id}
                idx = 2
                extra_reason: List[str] = []
                while idx < len(args):
                    tok = args[idx]
                    if tok in ("--user", "-u") and idx + 1 < len(args):
                        params["ssh_user"] = args[idx + 1]
                        idx += 2
                    elif tok in ("--host", "-H") and idx + 1 < len(args):
                        params["host_target"] = args[idx + 1]
                        idx += 2
                    elif tok in ("--port", "-p") and idx + 1 < len(args):
                        params["ssh_port"] = int(args[idx + 1])
                        idx += 2
                    elif tok == "--ttl" and idx + 1 < len(args):
                        params["ttl_minutes"] = int(args[idx + 1])
                        idx += 2
                    elif tok == "--cmd" and idx + 1 < len(args):
                        params["remote_cmd"] = args[idx + 1]
                        idx += 2
                    elif tok == "--reason" and idx + 1 < len(args):
                        extra_reason.append(args[idx + 1])
                        idx += 2
                    elif idx == 2 and not tok.startswith("-") and "ssh_user" not in params:
                        params["ssh_user"] = tok
                        idx += 1
                    else:
                        extra_reason.append(tok)
                        idx += 1
                if extra_reason:
                    params["reason"] = " ".join(extra_reason)
                return self._run_skill_for_cli("bashcraft_remote_terminal", params, raw_line=raw_line)
            if sub == "sessions":
                try:
                    from bashcraft.remote_admin import RemoteAdminManager
                    include_all = "--all" in args[1:]
                    sessions = RemoteAdminManager().list_sessions(include_closed=include_all)
                    lines = ["BashCraft Remote Admin Sessions:"] + [
                        f"  - {s['session_id']} [{s['status']}] {s['ssh_user']}@{s['host_target']} ({s['node_id']}, {s.get('remaining_seconds', 0)}s left) — {s['reason']}"
                        for s in sessions
                    ]
                    if not sessions:
                        lines.append("  (none)")
                    return {"ok": True, "reply": f"{len(sessions)} BashCraft remote session(s).", "output": "\n".join(lines)}
                except Exception as exc:
                    return {"ok": False, "reply": f"Failed to list BashCraft sessions: {exc}", "output": ""}
            if sub == "revoke" and len(args) >= 2:
                try:
                    from bashcraft.remote_admin import RemoteAdminManager
                    lease = RemoteAdminManager().revoke_session(args[1], revoked_by="unity_cli", reason="Revoked from Unity CLI")
                    self.rt.audit.append("bashcraft_remote_revoked", {"session_id": lease.session_id, "node_id": lease.node_id})
                    return {"ok": True, "reply": f"Revoked remote admin session `{lease.session_id}` ({lease.node_id}).", "output": json.dumps(lease.to_dict(), indent=2)}
                except Exception as exc:
                    return {"ok": False, "reply": f"Failed to revoke session: {exc}", "output": ""}
            return {"ok": False, "reply": "Usage: bashcraft <list|run <tool_id>|tunnel <node>|send <node> <local> [remote]|remote <node>|sessions|revoke <id>>", "output": ""}

        if cmd == "sniper":
            if role != "host":
                return {"ok": False, "reply": "Remote Sniper Fleet Coordinator is a Host-only capability.", "output": ""}
            sub = args[0].lower() if args else "status"
            models = (self.rt.ai_router.list_available_ollama_models() or {}).get("installed_models") or []
            if sub in ("status", "profile"):
                prof = self.rt.sniper.profile_status(models)
                return {
                    "ok": True,
                    "intent": "sniper_status",
                    "reply": f"Sniper active profile: {prof['active_profile']} ({prof['execution_count']} recorded execution(s)).",
                    "output": json.dumps(prof, indent=2),
                    "suggested_commands": ["sniper ops", "sniper plan * probe", "sniper exec * probe", "ui preset sniper_ops"],
                }
            if sub in ("ops", "operations", "list"):
                from .sniper_engine import SNIPER_OPERATION_SPECS

                lines = ["Allowlisted Remote Sniper Operations (`fritshield_sniper_v1`):"]
                for op_id, sp in SNIPER_OPERATION_SPECS.items():
                    gate = "APPROVAL" if sp["requires_approval"] else "AUTO-RO "
                    lines.append(f"  {op_id:24} [{sp['risk_tier']:10} | {gate} | {sp['transport']:18}] {sp['title']}")
                return {"ok": True, "intent": "sniper_ops", "reply": f"{len(SNIPER_OPERATION_SPECS)} Sniper operations registered.", "output": "\n".join(lines)}
            if sub == "history":
                lim = int(args[1]) if len(args) >= 2 and args[1].isdigit() else 12
                execs = self.rt.sniper.list_executions(lim)
                return {
                    "ok": True,
                    "intent": "sniper_history",
                    "reply": f"Showing {len(execs)} recent Sniper execution(s).",
                    "output": json.dumps(execs, indent=2),
                }
            if sub in ("alerts", "incidents"):
                al = self.rt.hive_bus.get_fleet_snapshot().get("correlation_alerts") or []
                return {
                    "ok": True,
                    "intent": "sniper_alerts",
                    "reply": f"{len(al)} Sniper-analyzed fleet correlation incident(s).",
                    "output": json.dumps(al[:15], indent=2),
                }
            if sub in ("comms", "dialogue", "receipts"):
                snap = self.rt.hive_bus.get_fleet_snapshot()
                comms = snap.get("sniper_comms") or []
                pending_apr = snap.get("pending_sniper_approvals") or []
                return {
                    "ok": True,
                    "intent": "sniper_comms",
                    "reply": f"{len(comms)} Node <-> Host Sniper dialogue receipt(s), {len(pending_apr)} operator-queued.",
                    "output": json.dumps({"sniper_comms": comms[:20], "pending_sniper_approvals": pending_apr}, indent=2),
                }
            if sub in ("authority", "policy"):
                from sentinel_modules.bashcraft import AUTHORITY_TIERS, OPERATOR_ONLY_ACTIONS, list_bashcraft_tools

                return {
                    "ok": True,
                    "intent": "sniper_authority",
                    "reply": "Host AI Extended Tactical Autonomy & BashCraft self-approval matrix.",
                    "output": json.dumps(
                        {
                            "authority_tiers": list(AUTHORITY_TIERS),
                            "operator_only_actions": sorted(OPERATOR_ONLY_ACTIONS),
                            "bashcraft_tools": list_bashcraft_tools(),
                        },
                        indent=2,
                    ),
                }
            if sub == "confirm" and len(args) >= 2:
                return self.rt.sniper.execute("confirm", target_node="*", confirm_id=args[1], use_llm=bool(self.rt.ai_router.use_ollama))
            if sub == "plan":
                if len(args) < 3:
                    return {"ok": False, "reply": "Usage: sniper plan <node_id|*> <instruction>", "output": ""}
                plan_obj = self.rt.sniper.execute(
                    " ".join(args[2:]),
                    target_node=args[1],
                    use_llm=bool(self.rt.ai_router.use_ollama),
                    dry_run=True,
                )
                return plan_obj
            if sub == "probe":
                tnode = args[1] if len(args) >= 2 else "*"
                return self.rt.sniper.execute("sniper_telemetry_probe", target_node=tnode, confirm_id=confirm_id, use_llm=False)
            if sub in ("exec", "run"):
                if len(args) < 3:
                    return {"ok": False, "reply": "Usage: sniper exec <node_id|*> <instruction>", "output": ""}
                return self.rt.sniper.execute(
                    " ".join(args[2:]),
                    target_node=args[1],
                    confirm_id=confirm_id,
                    use_llm=bool(self.rt.ai_router.use_ollama),
                )
            # Convenience shorthand: `sniper <node_id|*> <instruction...>`
            if len(args) >= 2:
                return self.rt.sniper.execute(
                    " ".join(args[1:]),
                    target_node=args[0],
                    confirm_id=confirm_id,
                    use_llm=bool(self.rt.ai_router.use_ollama),
                )
            return {
                "ok": False,
                "reply": "Usage: sniper <status|profile|ops|plan <node|*> <cmd>|exec <node|*> <cmd>|confirm <id>|history>",
                "output": "",
            }

        if cmd == "node":
            if role != "host":
                return {"ok": False, "reply": "Fleet `node` lifecycle management is a Host-only capability. Use `updates` on workstations.", "output": ""}
            sub = args[0].lower() if args else "list"
            snap = self.rt.hive_bus.get_fleet_snapshot()
            nodes = [n for n in (snap.get("nodes") or []) if n.get("kind", "node") == "node"]
            if sub in ("list", "ls", "rollbacks"):
                lines = [f"Paired Workstation Nodes ({len(nodes)}):"]
                for n in nodes:
                    lkg = n.get("previous_version") or ("ready" if n.get("rollback_available") else "none")
                    lines.append(
                        f"  - {n['node_id']:28} ver={str(n.get('version') or '?'):10} LKG={str(lkg):10} "
                        f"gate={str(n.get('health_gate_status') or 'untested'):11} posture={n.get('posture', 'NORMAL')}"
                    )
                if not nodes:
                    lines.append("  (no paired workstations)")
                return {
                    "ok": True,
                    "intent": "node_list",
                    "reply": f"{len(nodes)} paired workstation node(s).",
                    "output": "\n".join(lines),
                    "suggested_commands": ["node probe *", "node update *", "ui preset fleet_updates_rollback"],
                }
            if sub == "status":
                if len(args) >= 2:
                    q = self.rt.hive_bus.query_node(args[1])
                    return {
                        "ok": bool(q.get("ok")),
                        "intent": "node_status",
                        "reply": f"Status for `{args[1]}`." if q.get("ok") else str(q.get("error")),
                        "output": json.dumps(q, indent=2),
                    }
                return {"ok": True, "intent": "node_rollbacks", "reply": "Fleet rollback & version matrix.", "output": json.dumps(snap.get("rollbacks", []), indent=2)}
            if sub in ("probe", "health-gate", "check"):
                tnode = args[1] if len(args) >= 2 else "*"
                return self.rt.sniper.execute("sniper_telemetry_probe", target_node=tnode, confirm_id=confirm_id, use_llm=False)
            if sub in ("update", "upgrade"):
                tnode = args[1] if len(args) >= 2 else "*"
                return self.rt.sniper.execute("node_update", target_node=tnode, confirm_id=confirm_id, use_llm=False)
            if sub in ("rollback", "revert"):
                tnode = args[1] if len(args) >= 2 else "*"
                return self.rt.sniper.execute("node_rollback", target_node=tnode, confirm_id=confirm_id, use_llm=False)
            if sub == "confirm" and len(args) >= 2:
                return self.rt.sniper.execute("confirm", target_node="*", confirm_id=args[1], use_llm=False)
            return {
                "ok": False,
                "reply": "Usage: node <list|status [node]|probe [node|*]|update [node|*]|rollback [node|*]|confirm <id>>",
                "output": "",
            }

        if cmd == "remote":
            if len(args) < 2:
                return {"ok": False, "reply": "Usage: remote <node_id|*> <command or plain English>", "output": ""}
            return self.execute_remote(args[0], " ".join(args[1:]), confirm_id=confirm_id)

        if cmd == "c2":
            if not args:
                return {"ok": False, "reply": "Usage: c2 <attest|posture <LEVEL>|rotate|purge> [node|*]", "output": ""}
            sub = args[0].lower()
            if sub == "attest":
                node = args[1] if len(args) >= 2 else "*"
                return self._run_skill_for_cli("c2_attest_node", {"node_id": node}, raw_line=raw_line)
            if sub == "posture":
                if len(args) < 2:
                    return {"ok": False, "reply": f"Usage: c2 posture <{'|'.join(ALLOWED_POSTURES)}> [node|*]", "output": ""}
                posture = args[1].upper()
                node = args[2] if len(args) >= 3 else "*"
                return self._run_skill_for_cli("c2_set_posture", {"node_id": node, "posture": posture}, raw_line=raw_line)
            if sub.upper() in ALLOWED_POSTURES:
                node = args[1] if len(args) >= 2 else "*"
                return self._run_skill_for_cli("c2_set_posture", {"node_id": node, "posture": sub.upper()}, raw_line=raw_line)
            if sub == "rotate":
                node = args[1] if len(args) >= 2 else ""
                return self._run_skill_for_cli("c2_rotate_keys", {"node_id": node}, raw_line=raw_line)
            if sub == "purge":
                node = args[1] if len(args) >= 2 else "*"
                return self._run_skill_for_cli("c2_purge_context", {"node_id": node}, raw_line=raw_line)
            return {"ok": False, "reply": "Usage: c2 <attest|posture <LEVEL>|rotate|purge> [node|*]", "output": ""}

        if cmd == "updates":
            sub = args[0].lower() if args else "status"
            if sub == "pull":
                return self._run_skill_for_cli("pull_suite_updates", {}, raw_line=raw_line)
            if sub in ("rollback-status", "lkg"):
                return self._run_skill_for_cli("rollback_status", {}, raw_line=raw_line)
            if sub == "rollback":
                return self._run_skill_for_cli("rollback_suite_updates", {}, raw_line=raw_line)
            return self._run_skill_for_cli("updater_status", {}, raw_line=raw_line)

        if cmd == "audit":
            sub = args[0].lower() if args else "verify"
            if sub == "verify":
                ver = self.rt.audit.verify()
                return {"ok": bool(ver.get("valid")), "reply": f"SHA-256 ledger {'INTACT' if ver.get('valid') else 'BROKEN'} ({ver.get('entries')} entries).", "output": json.dumps(ver, indent=2)}
            if sub == "tail":
                n = int(args[1]) if len(args) >= 2 and args[1].isdigit() else 12
                rows = self.rt.audit.recent(n)
                lines = [f"#{r['seq']:3d}  {r['event_type']:24}  {str(r.get('entry_hash', ''))[:12]}  {json.dumps(r.get('detail', {}))}" for r in rows]
                return {"ok": True, "reply": f"Latest {len(rows)} audit ledger entries.", "output": "\n".join(lines) or "(no entries)"}
            if sub == "search" and len(args) >= 2:
                term = " ".join(args[1:]).lower()
                rows = self.rt.audit.recent(200)
                hits = [r for r in rows if term in json.dumps(r).lower()]
                lines = [f"#{r['seq']:3d}  {r['event_type']:24}  {json.dumps(r.get('detail', {}))}" for r in hits[:25]]
                return {"ok": True, "reply": f"Found {len(hits)} audit entry match(es) for '{term}'.", "output": "\n".join(lines) or "(no matches)"}
            return {"ok": False, "reply": "Usage: audit <verify|tail [n]|search <term>>", "output": ""}

        if cmd == "pipeline":
            sub = args[0].lower() if args else "status"
            if sub == "status":
                pipe = self.rt.orchestrator.get_pipeline()
                lines = [f"Pipeline: {pipe['package_name']} ({pipe['completed_stages']}/{pipe['total_stages']} = {pipe['percent']}%)"]
                for s in pipe["stages"]:
                    mark = "[DONE]" if s["status"] == "completed" else "[    ]"
                    lines.append(f"  {mark} Stage {s['stage']}: {s['title']}")
                return {"ok": True, "reply": f"Deployment pipeline {pipe['percent']}% complete.", "output": "\n".join(lines)}
            if sub == "next":
                res = self.rt.orchestrator.run_next_stage()
                self.rt.audit.append("pipeline_stage_executed", {"role": role, "stage": res.get("executed_stage"), "via": "unity_cli"})
                st = res.get("executed_stage")
                return {
                    "ok": True,
                    "reply": f"Completed Stage {st['stage']}: {st['title']}" if st else "All pipeline stages already completed.",
                    "output": json.dumps(res, indent=2),
                }
            if sub == "run-all":
                ran = []
                while True:
                    res = self.rt.orchestrator.run_next_stage()
                    if not res.get("executed_stage"):
                        break
                    ran.append(res["executed_stage"]["title"])
                self.rt.audit.append("pipeline_run_all", {"role": role, "count": len(ran), "via": "unity_cli"})
                return {"ok": True, "reply": f"Executed {len(ran)} remaining pipeline stage(s).", "output": "\n".join(f"[DONE] {t}" for t in ran) or "All stages already complete."}
            if sub == "reset":
                pipe = self.rt.orchestrator.reset_pipeline()
                return {"ok": True, "reply": f"Reset {pipe['package_name']} sandbox pipeline.", "output": f"0/{pipe['total_stages']} stages ready."}
            return {"ok": False, "reply": "Usage: pipeline <status|next|run-all|reset>", "output": ""}

        if cmd == "role":
            if not args:
                return {"ok": True, "reply": f"Active role: {role.upper()} (sandbox={self.rt.sandbox_mode})", "output": f"package=fritshield-unity-{role}"}
            target = args[0].lower()
            st = self.rt.set_role(target)
            return {
                "ok": True,
                "intent": "role_switched",
                "reply": f"Switched sandbox edition to {st['package_name']}.",
                "output": f"Loaded {len(st['skills'])} role-scoped skills and reset blueprint to '{st['blueprint']['name']}'.",
            }

        if cmd in ("ui", "genui", "layout"):
            return self._handle_ui_command(args, raw_line=raw_line)

        if cmd in ("runbook", "playbooks", "playbook"):
            return self._handle_runbook_command(args)

        # Fallback: try natural-language routing via AI Router so admins can type anything in CLI too!
        ai_res = self.rt.ai_router.handle_request(raw_line, current_blueprint=self.rt.active_blueprint)
        if ai_res.get("blueprint") and ai_res.get("intent") in ("genui", "guide_help"):
            self.rt.apply_blueprint(ai_res["blueprint"], source="cli_ai_fallback")
        out = ""
        if isinstance(ai_res.get("execution"), dict):
            out = str(ai_res["execution"].get("output") or "")
        elif ai_res.get("output"):
            out = str(ai_res.get("output") or "")
        elif ai_res.get("approval"):
            apr = ai_res["approval"]
            out = f"[APPROVAL REQUIRED] {apr['approval_id']} -> {apr['command_preview']}\nType `approve {apr['approval_id']}` to execute."
        elif ai_res.get("fleet_result"):
            out = json.dumps(ai_res["fleet_result"], indent=2)
        fb_res: Dict[str, Any] = {
            "ok": bool(ai_res.get("ok", True)),
            "provider": ai_res.get("provider", "unity_cli"),
            "intent": ai_res.get("intent", "chat"),
            "reply": str(ai_res.get("reply") or ai_res.get("error") or ""),
            "output": out,
            "approval": ai_res.get("approval"),
            "blueprint": ai_res.get("blueprint"),
        }
        if isinstance(ai_res.get("suggested_actions"), list) and ai_res["suggested_actions"]:
            fb_res["suggested_actions"] = list(ai_res["suggested_actions"])[:6]
        return fb_res

    def _handle_ui_command(self, args: List[str], *, raw_line: str) -> Dict[str, Any]:
        role = self.rt.executor.role
        allowed_ids = {s["id"] for s in self.rt.executor.list_skills()}
        sub = args[0].lower() if args else "status"

        if sub == "status":
            bp = self.rt.active_blueprint
            lines = [f"Workspace: {bp.get('name')} ({len(bp.get('widgets') or [])} panels)", f"Description: {bp.get('description')}", ""]
            for w in bp.get("widgets") or []:
                extra = f" [{len(w.get('components') or [])} components]" if w.get("type") == "composed" else ""
                lines.append(f"  - {w['id']:3}  span={w['col_span']:2d}  ({w['type']}){extra}  {w['title']}")
            return {"ok": True, "reply": f"Active GenUI workspace: '{bp.get('name')}'.", "output": "\n".join(lines)}

        if sub == "presets":
            lines = [f"  {k:20} - {v['name']}: {v['description']}" for k, v in DEFAULT_GENUI_PRESETS.items()]
            return {"ok": True, "reply": f"{len(DEFAULT_GENUI_PRESETS)} built-in presets.", "output": "\n".join(lines)}

        if sub == "preset":
            name = args[1] if len(args) >= 2 else "command_center"
            if name not in DEFAULT_GENUI_PRESETS:
                return {"ok": False, "reply": f"Unknown preset '{name}'.", "output": f"Presets: {', '.join(DEFAULT_GENUI_PRESETS)}"}
            bp = validate_genui_blueprint(DEFAULT_GENUI_PRESETS[name], allowed_skill_ids=allowed_ids)
            self.rt.apply_blueprint(bp, source="cli_preset")
            return {"ok": True, "intent": "genui", "reply": f"Switched HUD to preset '{bp['name']}'.", "output": f"Loaded {len(bp['widgets'])} panel(s).", "blueprint": bp}

        if sub in ("build", "generate", "compose", "create"):
            prompt = " ".join(args[1:]).strip()
            if not prompt:
                return {"ok": False, "reply": "Usage: ui build <describe the interactive UI you want>", "output": ""}
            bp = synthesize_genui_blueprint(
                prompt,
                role=role,
                fleet_snapshot=self.rt.hive_bus.get_fleet_snapshot(),
                skills=self.rt.executor.list_skills(),
                current_blueprint=self.rt.active_blueprint,
            )
            self.rt.apply_blueprint(bp, source="cli_genui_build")
            summary = "\n".join(f"  + [{w['type']}] {w['title']} (col_span={w['col_span']})" for w in bp["widgets"])
            return {
                "ok": True,
                "intent": "genui",
                "reply": f"Synthesized custom workspace '{bp['name']}' with {len(bp['widgets'])} interactive panel(s).",
                "output": summary,
                "blueprint": bp,
            }

        if sub == "refine":
            instr = " ".join(args[1:]).strip()
            if not instr:
                return {"ok": False, "reply": "Usage: ui refine <add/remove/resize/rename instruction>", "output": ""}
            refined = refine_blueprint_conversationally(
                self.rt.active_blueprint,
                instr,
                role=role,
                allowed_skill_ids=allowed_ids,
            )
            if refined is None:
                return {"ok": False, "reply": "Could not match a refinement action. Try e.g. `ui refine add a chart of fleet attestation` or `ui refine add audit table`.", "output": ""}
            self.rt.apply_blueprint(refined, source="cli_genui_refine")
            return {"ok": True, "intent": "genui", "reply": f"Refined workspace -> '{refined['name']}' ({len(refined['widgets'])} panels).", "output": "", "blueprint": refined}

        if sub == "undo":
            bp = self.rt.undo_blueprint()
            if bp is None:
                return {"ok": False, "reply": "Nothing to undo.", "output": ""}
            return {"ok": True, "intent": "genui", "reply": f"Reverted workspace to '{bp['name']}'.", "output": "", "blueprint": bp}

        if sub == "redo":
            bp = self.rt.redo_blueprint()
            if bp is None:
                return {"ok": False, "reply": "Nothing to redo.", "output": ""}
            return {"ok": True, "intent": "genui", "reply": f"Restored workspace to '{bp['name']}'.", "output": "", "blueprint": bp}

        if sub == "save":
            name = " ".join(args[1:]).strip()
            if not name:
                return {"ok": False, "reply": "Usage: ui save <workspace name>", "output": ""}
            saved = self.rt.workspaces.save_workspace(name, self.rt.active_blueprint, role=role, allowed_skill_ids=allowed_ids)
            return {"ok": True, "reply": f"Saved custom workspace '{saved['name']}' (id={saved['id']}).", "output": json.dumps(saved, indent=2)}

        if sub == "saved":
            items = self.rt.workspaces.list_workspaces()
            if not items:
                return {"ok": True, "reply": "No saved custom workspaces yet.", "output": "Use `ui save <name>` to save the current generated layout."}
            lines = [f"  {w['id']:24}  [{w['role'].upper():4}]  {w['widget_count']} panels  {w['name']}" for w in items]
            return {"ok": True, "reply": f"{len(items)} saved workspace(s).", "output": "\n".join(lines)}

        if sub == "load" and len(args) >= 2:
            rec = self.rt.workspaces.get_workspace(args[1])
            if not rec:
                return {"ok": False, "reply": f"Saved workspace '{args[1]}' not found.", "output": ""}
            bp = validate_genui_blueprint(rec["blueprint"], allowed_skill_ids=allowed_ids)
            self.rt.apply_blueprint(bp, source="cli_genui_load")
            return {"ok": True, "intent": "genui", "reply": f"Loaded saved workspace '{rec['name']}'.", "output": "", "blueprint": bp}

        if sub == "export":
            return {"ok": True, "reply": "Active GenUI v2 Blueprint JSON:", "output": json.dumps(self.rt.active_blueprint, indent=2)}

        # Shortcut: `layout fleet_c2`
        if sub in DEFAULT_GENUI_PRESETS:
            bp = validate_genui_blueprint(DEFAULT_GENUI_PRESETS[sub], allowed_skill_ids=allowed_ids)
            self.rt.apply_blueprint(bp, source="cli_preset")
            return {"ok": True, "intent": "genui", "reply": f"Switched HUD to preset '{bp['name']}'.", "output": "", "blueprint": bp}

        return {"ok": False, "reply": "Usage: ui <status|presets|preset <name>|build <prompt>|refine <change>|undo|redo|save <name>|load <id>|saved|export>", "output": ""}

    def _handle_runbook_command(self, args: List[str]) -> Dict[str, Any]:
        role = self.rt.executor.role
        allowed_ids = {s["id"] for s in self.rt.executor.list_skills()}
        available = {k: v for k, v in ADMIN_RUNBOOKS.items() if v["role"] in ("shared", role)}

        if not args or args[0].lower() == "list":
            lines = [f"  {rid:22} ({len(rb['steps'])} steps) - {rb['title']}: {rb['description']}" for rid, rb in available.items()]
            return {
                "ok": True,
                "reply": f"{len(available)} operational runbook(s) available in {role.upper()} mode.",
                "output": "\n".join(lines),
                "suggested_commands": [f"runbook {rid} --spawn-ui" for rid in list(available.keys())[:3]],
            }

        rid = args[0].lower()
        rb = available.get(rid)
        if not rb:
            return {"ok": False, "reply": f"Runbook '{rid}' not found for {role.upper()} role.", "output": f"Available: {', '.join(sorted(available))}"}

        spawn_ui = "--spawn-ui" in args or "--ui" in args
        lines = [f"RUNBOOK: {rb['title']}", rb["description"], ""]
        stepper_steps = []
        for idx, st in enumerate(rb["steps"], start=1):
            sid = st["skill_id"]
            if sid not in allowed_ids and role == "node" and sid == "generate_pair_code":
                sid = "discover_host"
            if sid not in allowed_ids:
                continue
            lines.append(f"  {st['title']}")
            lines.append(f"    CLI: `{st['command']}`  |  Skill: `{sid}`")
            stepper_steps.append(
                {
                    "title": st["title"],
                    "detail": f"CLI equivalent: `{st['command']}`",
                    "action": {"type": "skill", "label": "Run Step", "tone": "emerald" if idx == 1 else "cyan", "skill_id": sid, "params": st.get("params") or {}},
                }
            )

        res: Dict[str, Any] = {
            "ok": True,
            "reply": f"Loaded runbook '{rb['title']}' ({len(stepper_steps)} steps).",
            "output": "\n".join(lines),
            "suggested_commands": [f"runbook {rid} --spawn-ui"] if not spawn_ui else [],
        }
        if spawn_ui and stepper_steps:
            bp = validate_genui_blueprint(
                {
                    "name": f"Runbook: {rb['title']}",
                    "description": rb["description"],
                    "widgets": [
                        {
                            "type": "composed",
                            "title": rb["title"],
                            "col_span": 8,
                            "components": [
                                {"kind": "callout", "tone": "cyan", "title": "Interactive Runbook Workspace", "text": rb["description"]},
                                {"kind": "stepper", "steps": stepper_steps},
                            ],
                        },
                        {
                            "type": "composed",
                            "title": "Live Audit & CLI Runner",
                            "col_span": 4,
                            "components": [
                                {"kind": "log_stream", "source": "audit_recent", "limit": 8, "title": "SHA-256 Audit Stream"},
                                {"kind": "cli_snippet", "title": "Runbook Commands", "commands": [{"label": s["command"], "command": s["command"]} for s in rb["steps"][:4]]},
                            ],
                        },
                    ],
                },
                allowed_skill_ids=allowed_ids,
            )
            self.rt.apply_blueprint(bp, source=f"runbook:{rid}")
            res["intent"] = "genui"
            res["blueprint"] = bp
            res["reply"] = f"Spawned interactive GenUI workspace for runbook '{rb['title']}'."
        return res

    def _render_man_page(self, target: str) -> Dict[str, Any]:
        key = target.strip().lstrip("/").lower()
        # 1. Knowledge topic
        if key in PROGRAM_KNOWLEDGE:
            t = PROGRAM_KNOWLEDGE[key]
            lines = [
                f"UNITY MANUAL — {t['title'].upper()} ({key})",
                "=" * 64,
                f"SUMMARY: {t['summary']}",
                "",
                t["details"],
                "",
                f"CLI EXAMPLES : {', '.join(t.get('commands') or ['(none)'])}",
                f"RELATED SKILLS: {', '.join(t.get('skills') or ['(none)'])}",
            ]
            return {"ok": True, "reply": f"Manual page for topic '{key}'.", "output": "\n".join(lines), "suggested_commands": t.get("commands", [])[:3]}

        # 2. Governed Skill
        all_skills = {s["id"]: s for s in self.rt.executor.list_skills()}
        if key in all_skills:
            s = all_skills[key]
            examples_str = ", ".join(s["examples"]) if s["examples"] else f"run {s['id']}"
            lines = [
                f"SKILL MANUAL — {s['id']}",
                "=" * 64,
                f"TITLE       : {s['title']}",
                f"CATEGORY    : {s['category']}",
                f"ROLE SCOPE  : {s['role'].upper()} (available in current {self.rt.executor.role.upper()} edition)",
                f"RISK TIER   : {s['risk'].upper()} ({'AUTO-RUN' if s['risk'] == 'read_only' else '1-CLICK APPROVAL REQUIRED'})",
                f"ROOT/PKEXEC : {'YES' if s['requires_root'] else 'NO'}",
                "",
                f"DESCRIPTION : {s['description']}",
                f"PARAMETERS  : {json.dumps(s['params_schema']) if s['params_schema'] else '(none)'}",
                f"EXAMPLES    : {examples_str}",
                f"CLI INVOKE  : run {s['id']}" + ("" if not s["params_schema"] else " " + " ".join(f"{k}=<val>" for k in s["params_schema"])),
            ]
            return {"ok": True, "reply": f"Manual page for skill '{s['id']}'.", "output": "\n".join(lines), "suggested_commands": [f"run {s['id']}"]}

        # 3. Built-in CLI Command
        if key in COMMAND_SPEC:
            c = COMMAND_SPEC[key]
            lines = [
                f"CLI COMMAND — {key}",
                "=" * 64,
                f"CATEGORY : {c['category']}",
                f"SYNOPSIS : {c['synopsis']}",
                f"SUMMARY  : {c['desc']}",
                "",
                "PIPING   : Supports safe in-process filters: `| grep [-i|-v] <pat>`, `| head [n]`, `| tail [n]`, `| count`, `| keys`.",
            ]
            return {"ok": True, "reply": f"Manual page for command '{key}'.", "output": "\n".join(lines)}

        # 4. Runbook
        if key in ADMIN_RUNBOOKS:
            return self._handle_runbook_command([key])

        return {
            "ok": False,
            "reply": f"No manual entry for '{target}'.",
            "output": f"Try `apropos {target}`, `topics`, `skills`, or `help`.",
        }

    def answer_program_question(self, question: str) -> Dict[str, Any]:
        """Answer operator questions with live runtime awareness + built-in program knowledge."""
        low = question.lower()
        role = self.rt.executor.role
        st = self.rt.get_state()

        # Live-state introspection questions
        if any(w in low for w in ("which node", "what node", "paired node", "online node", "fleet")):
            nodes = st["fleet"]["nodes"]
            lines = [f"Host '{st['fleet']['host']}' (posture={st['fleet']['host_posture']}) has {len(nodes)} paired node(s):"]
            for n in nodes:
                lines.append(f"  - {n['node_id']}: Tier {n['hardware_tier']}, posture={n['posture']}, attestation={n['attestation_score']}%, ai={n['ai_mode']}")
            return {"ok": True, "reply": f"Live fleet summary ({len(nodes)} nodes).", "output": "\n".join(lines), "suggested_commands": ["fleet status", "ui build fleet war room"]}

        if any(w in low for w in ("what service", "which service", "restart")):
            svcs = ALLOWED_RESTART_SERVICES_HOST if role == "host" else ALLOWED_RESTART_SERVICES_NODE
            return {
                "ok": True,
                "reply": f"{len(svcs)} systemd service(s) are allowlisted for restart in {role.upper()} edition.",
                "output": "\n".join(f"  - {u}" for u in svcs) + "\n\nRun `service restart <unit>` or `ui build service manager`.",
                "suggested_commands": ["service status", "ui build service manager"],
            }

        if any(w in low for w in ("require root", "privileged", "approval", "what needs approval")):
            priv = [s for s in st["skills"] if s["requires_approval"]]
            lines = [f"{len(priv)} of {len(st['skills'])} skills in {role.upper()} mode require 1-click Approval Cards:"]
            for s in priv:
                lines.append(f"  - {s['id']:26} [{s['risk']:10}] {'(pkexec)' if s['requires_root'] else ''} {s['title']}")
            return {"ok": True, "reply": f"{len(priv)} skills require approval.", "output": "\n".join(lines), "suggested_commands": ["approvals", "explain guardrails"]}

        if any(w in low for w in ("custom ui", "genui", "generate ui", "build a ui", "dashboard", "primitive", "component")):
            t = PROGRAM_KNOWLEDGE["genui"]
            return {
                "ok": True,
                "reply": t["summary"],
                "output": t["details"] + f"\n\nAvailable composable primitives ({len(ALLOWED_COMPONENT_KINDS)}): {', '.join(sorted(ALLOWED_COMPONENT_KINDS))}",
                "suggested_commands": t["commands"],
            }

        # Consult the live User's Guide for symbol/acronym definitions or HUD training questions
        from .guide_engine import build_guide_ai_response, is_user_guide_help_request, lookup_guide_term

        if lookup_guide_term(question) is not None or is_user_guide_help_request(question):
            allowed_ids = {s["id"] for s in st["skills"]}
            g_ans = build_guide_ai_response(question, role=role, allowed_skill_ids=allowed_ids, provider="unity_cli_guide")
            return {
                "ok": True,
                "intent": "guide_help",
                "reply": g_ans["reply"],
                "output": g_ans.get("output") or "",
                "suggested_commands": [f"guide pin {g_ans.get('guide_section', 'visual_tour')}", "guide"],
                "suggested_actions": g_ans.get("suggested_actions") or [],
            }

        # Match best knowledge topic by keyword overlap
        best_tid = None
        best_score = 0
        words = set(re.findall(r"[a-z0-9_-]{3,}", low))
        for tid, t in PROGRAM_KNOWLEDGE.items():
            hay = (tid + " " + t["title"] + " " + t["summary"] + " " + t["details"]).lower()
            score = sum(2 if w == tid else (1 if w in hay else 0) for w in words)
            if score > best_score:
                best_score = score
                best_tid = tid

        if best_tid and best_score > 0:
            return self._render_man_page(best_tid)

        return {
            "ok": True,
            "reply": "Here is a quick overview of FritShield Unity program knowledge.",
            "output": (
                f"Active edition: fritshield-unity-{role} ({len(st['skills'])} skills, {st['fleet']['node_count']} nodes, "
                f"{len(st['approvals'])} pending approvals).\n"
                f"Ask about any topic ({', '.join(sorted(PROGRAM_KNOWLEDGE))}), search with `apropos <word>`, "
                "or run `ui build <what you want>` to synthesize a custom interactive HUD workspace."
            ),
            "suggested_commands": ["topics", "skills", "help", "ui build admin cockpit"],
        }

    def complete(self, partial: str) -> Dict[str, Any]:
        """Context-aware tab autocomplete returning rich suggestions for the HUD CLI dropdown."""
        raw = str(partial or "")
        leading_slash = raw.startswith("/")
        body = raw[1:] if leading_slash else raw
        ends_space = body.endswith(" ")
        parts = body.strip().split()
        role = self.rt.executor.role

        candidates: List[Dict[str, str]] = []

        def add(value: str, desc: str, kind: str = "cmd") -> None:
            candidates.append({"value": value, "desc": desc, "kind": kind})

        # 1. Completing top-level command
        if not parts or (len(parts) == 1 and not ends_space):
            prefix = parts[0].lower() if parts else ""
            for cname, spec in sorted(COMMAND_SPEC.items()):
                if cname.startswith(prefix):
                    val = f"/{cname}" if leading_slash else cname
                    add(val, spec["desc"], spec["category"])
            return {"ok": True, "prefix": prefix, "replace_token": raw, "suggestions": candidates[:16]}

        cmd = parts[0].lower()
        arg_idx = len(parts) - 1 if ends_space else len(parts) - 2
        cur = "" if ends_space else parts[-1]
        cur_low = cur.lower()

        # 2. Subcommand & dynamic runtime value completion
        sub_map: Dict[str, List[Tuple[str, str]]] = {
            "inspect": [(k, f"Inspect {k}") for k in ("state", "telemetry", "journal", "advice", "fleet", "rollbacks", "sniper", "skills", "approvals", "pipeline", "blueprint", "audit", "ai", "services", "env")],
            "logs": [(u, f"Tail journald for {u}") for u in (ALLOWED_RESTART_SERVICES_HOST if role == "host" else ALLOWED_RESTART_SERVICES_NODE)],
            "journal": [(u, f"Tail journald for {u}") for u in (ALLOWED_RESTART_SERVICES_HOST if role == "host" else ALLOWED_RESTART_SERVICES_NODE)],
            "doctor": [("check", "Non-destructive health check"), ("fix", "Auto-fix all (Host pkexec)")],
            "usb": [("list", "List connected USB devices"), ("allow", "Allow USB device ID"), ("block", "Block USB device ID")],
            "service": [("status", "Inspect managed units"), ("restart", "Restart allowlisted service"), ("pause", "Pause monitoring (Game Mode)"), ("resume", "Resume monitoring")],
            "sentinel": [("status", "Sentinel daemon status"), ("advice", "Pending AI advice queue"), ("escalate", "Escalate advice to Cloud"), ("apply", "Apply approved advice"), ("test-alert", "Send off-box test alert")],
            "webshield": [("scan", "Scan configured SFTP webroots"), ("baseline", "Accept clean SHA-256 baseline")],
            "ai": [("status", "Show AI engine config"), ("engine", "Switch active AI engine"), ("gaps", "Inspect knowledge gaps"), ("drills", "Run 24 Gemma drills"), ("rebuild", "Rebuild Gemma Modelfiles"), ("escalate-gaps", "Escalate gaps to Cloud")],
            "fleet": [("status", "Show Host Hive fleet snapshot"), ("query", "Query specific paired node"), ("revoke", "Revoke paired node token & evict"), ("message", "Relay message via Host Hub"), ("dispatch", "Dispatch signed node command")],
            "sniper": [("status", "Show Sniper AI profile & status"), ("ops", "List allowlisted Sniper operations"), ("plan", "Dry-run Sniper schema plan & diff"), ("exec", "Execute governed Remote Sniper command"), ("probe", "Read-only Sniper telemetry & rollback probe"), ("history", "Show recent Sniper execution timeline"), ("confirm", "Confirm pending Sniper operation")],
            "node": [("list", "List paired nodes, versions & LKG snapshots"), ("status", "Inspect single node or rollback matrix"), ("probe", "Probe node health & rollback status"), ("update", "Snapshot LKG + pull verified update + health gate"), ("rollback", "Ed25519-signed rollback to cached LKG snapshot"), ("confirm", "Confirm pending node update/rollback")],
            "bashcraft": [("list", "List governed BashCraft diagnostic tools"), ("run", "Run a governed BashCraft diagnostic tool"), ("tunnel", "Open specialized pop-up CMD remote tunnel to a node"), ("send", "Send local Host file/folder to a node (Host -> Node ONLY)"), ("remote", "Open remote tunnel or run one-shot SSH recovery command"), ("suggest", "AI-suggested next steps for a paired node"), ("sessions", "List active BashCraft remote tunnel leases"), ("revoke", "Revoke & close an active remote tunnel session")],
            "pair": [("generate", "Issue Host 10m pairing key"), ("discover", "Auto-discover Host on LAN"), ("redeem", "Redeem FRIT-XXXX-XXXX-XXXX key")],
            "c2": [("attest", "Ed25519 integrity attestation"), ("posture", "Enforce NORMAL|ELEVATED|CONTAINMENT"), ("rotate", "Rotate node credentials"), ("purge", "Purge node local AI context")],
            "updates": [("status", "Auto-updater status"), ("pull", "Trigger pull-only update check"), ("rollback-status", "Inspect cached LKG snapshot & health gate"), ("rollback", "Rollback local suite to LKG snapshot")],
            "audit": [("verify", "Verify SHA-256 hash chain"), ("tail", "Show latest ledger entries"), ("search", "Search audit ledger")],
            "pipeline": [("status", "Pipeline progress"), ("next", "Run next setup stage"), ("run-all", "Run all remaining stages"), ("reset", "Reset sandbox pipeline")],
            "ui": [("status", "Show active workspace"), ("presets", "List built-in presets"), ("preset", "Switch to preset"), ("build", "Synthesize custom GenUI workspace"), ("refine", "Modify current layout"), ("undo", "Undo layout"), ("redo", "Redo layout"), ("save", "Save custom workspace"), ("load", "Load saved workspace"), ("saved", "List saved workspaces"), ("export", "Export Blueprint JSON")],
            "guide": [
                ("pin", "Manifest a User Guide section right into the live GenUI grid"),
                ("search", "Search across sections, symbols, and acronyms in the User Guide"),
                ("mental_model", "Section 1: What the Unity HUD Is (Mental Model & Editions)"),
                ("launch_auth", "Section 2: Launching, Session Auth & Access"),
                ("visual_tour", "Section 3: Visual Tour of Every Bar, Button & 9 Presets"),
                ("genui", "Section 4: Mastering Adaptive GenUI v2"),
                ("cli_console", "Section 5: Program-Aware CLI Dropdown Console"),
                ("ai_sniper", "Section 6: 6 AI Engines, Sniper & 3-Class IT Atlas"),
                ("fleet_ops", "Section 7: Fleet, C2, Rollback, BashCraft & MobileMan"),
                ("symbols", "Section 8: Symbols, Colors & Keyboard Shortcuts"),
                ("acronyms", "Section 9: Complete Acronym & Glossary Reference (A-Z)"),
                ("guardrails_faq", "Section 10: Safety Guardrails, Approvals & FAQ"),
            ],
            "role": [("host", "Switch sandbox to Host Edition"), ("node", "Switch sandbox to Node Edition")],
        }

        if arg_idx == 0:
            if cmd in sub_map:
                for val, desc in sub_map[cmd]:
                    if val.startswith(cur_low):
                        add(val, desc, "subcmd")
            elif cmd in ("run", "skill"):
                for sk in self.rt.executor.list_skills():
                    if sk["id"].startswith(cur_low):
                        add(sk["id"], f"[{sk['risk']}] {sk['title']}", "skill")
            elif cmd in ("man", "explain"):
                for tid, t in sorted(PROGRAM_KNOWLEDGE.items()):
                    if tid.startswith(cur_low):
                        add(tid, t["title"], "topic")
                for sk in self.rt.executor.list_skills():
                    if sk["id"].startswith(cur_low):
                        add(sk["id"], sk["title"], "skill")
                for cname, spec in sorted(COMMAND_SPEC.items()):
                    if cname.startswith(cur_low):
                        add(cname, spec["desc"], "cmd")
            elif cmd in ("approve", "reject"):
                if "all".startswith(cur_low):
                    add("all", "Decide all pending approvals", "action")
                for apr in self.rt.executor.list_approvals():
                    if apr["approval_id"].lower().startswith(cur_low):
                        add(apr["approval_id"], apr["title"], "approval")
            elif cmd == "scan":
                for p in ALLOWED_SCAN_ROOTS:
                    if p.startswith(cur):
                        add(p, "Allowlisted ClamAV scan root", "path")
            elif cmd == "runbook":
                if "list".startswith(cur_low):
                    add("list", "List available runbooks", "subcmd")
                for rid, rb in ADMIN_RUNBOOKS.items():
                    if rb["role"] in ("shared", role) and rid.startswith(cur_low):
                        add(rid, rb["title"], "runbook")
        else:
            sub = parts[1].lower()
            nodes = [n["node_id"] for n in self.rt.hive_bus.get_fleet_snapshot().get("nodes", [])]
            if cmd == "guide" and sub in ("pin", "manifest", "dock") and arg_idx == 1:
                from .guide_engine import SECTION_META

                for num in sorted(SECTION_META):
                    meta = SECTION_META[num]
                    if meta["id"].startswith(cur_low):
                        add(meta["id"], f"Pin Section {num}: {meta['short_title']}", "guide")
            elif cmd == "service" and sub == "restart":
                svcs = ALLOWED_RESTART_SERVICES_HOST if role == "host" else ALLOWED_RESTART_SERVICES_NODE
                for u in svcs:
                    if u.startswith(cur_low):
                        add(u, "Allowlisted systemd unit", "service")
            elif cmd == "ai" and sub == "engine":
                for prov in ("deterministic", "local_ollama", "cloud_gemini", "cloud_claude", "cloud_openai", "hybrid_auto"):
                    if prov.startswith(cur_low):
                        add(prov, "AI planning engine", "provider")
            elif cmd == "c2" and sub == "posture" and arg_idx == 1:
                for p in ALLOWED_POSTURES:
                    if p.lower().startswith(cur_low):
                        add(p, "Fleet security posture", "posture")
            elif (
                (cmd == "c2" and sub in ("attest", "rotate", "purge"))
                or (cmd == "c2" and sub == "posture" and arg_idx == 2)
                or (cmd == "fleet" and sub in ("query", "revoke", "message", "dispatch") and arg_idx == 1)
                or (cmd == "bashcraft" and sub in ("tunnel", "remote", "ssh", "terminal", "suggest", "send") and arg_idx == 1)
                or (cmd == "sniper" and sub in ("plan", "exec", "run", "probe") and arg_idx == 1)
                or (cmd == "node" and sub in ("status", "probe", "update", "rollback") and arg_idx == 1)
            ):
                if "*".startswith(cur) and sub not in ("rotate", "query", "revoke", "tunnel", "remote", "ssh", "terminal", "suggest", "send", "status"):
                    add("*", "All paired nodes (BROADCAST)", "node")
                for nid in nodes:
                    if nid.lower().startswith(cur_low):
                        add(nid, "Paired workstation", "node")
            elif cmd == "sniper" and sub in ("plan", "exec", "run") and arg_idx == 2:
                from .sniper_engine import SNIPER_OPERATION_SPECS

                for op_id, sp in SNIPER_OPERATION_SPECS.items():
                    if op_id != "abstain" and op_id.startswith(cur_low):
                        add(op_id, sp["title"], "sniper")
            elif cmd == "bashcraft" and sub == "run" and arg_idx == 1:
                try:
                    from sentinel_modules.bashcraft import list_bashcraft_tools
                    for t in list_bashcraft_tools():
                        if t["id"].startswith(cur_low):
                            add(t["id"], f"[{t['risk']}] {t['desc']}", "bashcraft")
                except Exception:
                    pass
            elif cmd == "bashcraft" and sub == "revoke" and arg_idx == 1:
                for sess in self.rt._list_bashcraft_remote_sessions():
                    sid = str(sess.get("session_id") or "")
                    if sid.lower().startswith(cur_low):
                        add(sid, f"{sess.get('node_id')} ({sess.get('status')})", "session")
            elif cmd == "fleet" and sub == "dispatch" and arg_idx == 2:
                for act in ALLOWED_NODE_C2_ACTIONS:
                    if act.startswith(cur_low):
                        add(act, "Allowlisted node C2 action", "action")
            elif cmd == "ui" and sub == "preset":
                for pname, pval in DEFAULT_GENUI_PRESETS.items():
                    if pname.startswith(cur_low):
                        add(pname, pval["name"], "preset")
            elif cmd == "ui" and sub == "load":
                for ws in self.rt.workspaces.list_workspaces():
                    if ws["id"].startswith(cur_low):
                        add(ws["id"], ws["name"], "workspace")
            elif cmd == "runbook":
                if "--spawn-ui".startswith(cur_low):
                    add("--spawn-ui", "Generate an interactive stepper UI for this runbook", "flag")

        return {"ok": True, "prefix": cur, "replace_token": cur, "suggestions": candidates[:16]}
