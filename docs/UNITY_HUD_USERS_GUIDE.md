# FritShield Unity HUD — User's Guide

**Your Centralized Control Center for FritShield AI (Free Deployment)**

> **Quick Access Inside the HUD:** Click **`? Guide`** in the top bar at any time for an instant on-screen legend of symbols, acronyms, and shortcuts, or open the CLI Dropdown (**`Ctrl+\``**) and run `guide`, `topics`, `man <topic>`, or `ask <question>`.

---

## Table of Contents

1. [What the Unity HUD Is (Mental Model)](#1-what-the-unity-hud-is-mental-model)
2. [Launching, Session Auth & Everyday Access](#2-launching-session-auth--everyday-access)
3. [Visual Tour of the HUD — Every Bar, Button & Panel](#3-visual-tour-of-the-hud--every-bar-button--panel)
   - [3.1 Top Navigation & Control Bar](#31-top-navigation--control-bar)
   - [3.2 Live Telemetry Vitals Bar](#32-live-telemetry-vitals-bar)
   - [3.3 Operator Approval Required Banner (Gold)](#33-operator-approval-required-banner-gold)
   - [3.4 Active BashCraft Remote Tunnels Banner (Emerald)](#34-active-bashcraft-remote-tunnels-banner-emerald)
   - [3.5 GenUI v2 Studio & Dynamic 12-Column Grid](#35-genui-v2-studio--dynamic-12-column-grid)
   - [3.6 All 9 Built-In Presets Explained](#36-all-9-built-in-presets-explained)
   - [3.7 Unity Command Stage & Live Activity Transcript](#37-unity-command-stage--live-activity-transcript)
   - [3.8 Fleet AI Chat Room & System Broadcasts](#38-fleet-ai-chat-room--system-broadcasts)
   - [3.9 Self-Ordering Deployment Pipeline](#39-self-ordering-deployment-pipeline)
   - [3.10 Governed CLI Skillset Catalog](#310-governed-cli-skillset-catalog)
4. [Mastering Adaptive GenUI v2 (Reshaping the Interface on Command)](#4-mastering-adaptive-genui-v2-reshaping-the-interface-on-command)
   - [4.1 Generate vs. Refine, Undo/Redo, Saving & Resizing](#41-generate-vs-refine-undoredo-saving--resizing)
   - [4.2 UI Prompts vs. Operational Commands in the GenUI Bar](#42-ui-prompts-vs-operational-commands-in-the-genui-bar)
   - [4.3 The 16 Composable Primitives & 16 Domain Widgets](#43-the-16-composable-primitives--16-domain-widgets)
   - [4.4 GenUI Prompt Recipe Book](#44-genui-prompt-recipe-book)
   - [4.5 Safe Live Blueprint JSON Editing](#45-safe-live-blueprint-json-editing)
5. [Program-Aware CLI Dropdown Console (`Ctrl+\``)](#5-program-aware-cli-dropdown-console-ctrl)
   - [5.1 Navigation, Sizing & Safe In-Process Pipes](#51-navigation-sizing--safe-in-process-pipes)
   - [5.2 Built-In Knowledge, Manuals & Interactive Runbooks](#52-built-in-knowledge-manuals--interactive-runbooks)
   - [5.3 CLI Command Reference](#53-cli-command-reference)
6. [AI Engines, FritShield Sniper & the 3-Class IT Command Atlas](#6-ai-engines-fritshield-sniper--the-3-class-it-command-atlas)
   - [6.1 Choosing Your AI Engine (All 6 Modes)](#61-choosing-your-ai-engine-all-6-modes)
   - [6.2 FritShield Sniper AI (Local Precision Planner)](#62-fritshield-sniper-ai-local-precision-planner)
   - [6.3 The 3-Class IT Command Atlas](#63-the-3-class-it-command-atlas)
7. [Fleet Control, C2, Updates/Rollback, BashCraft Tunnels & MobileMan](#7-fleet-control-c2-updatesrollback-bashcraft-tunnels--mobileman)
   - [7.1 Hub-and-Spoke Fleet & Hardware Tiers (Tier 0–3)](#71-hub-and-spoke-fleet--hardware-tiers-tier-03)
   - [7.2 Security Postures & Attestation Score](#72-security-postures--attestation-score)
   - [7.3 Pairing Workstations (Zero-CLI Ed25519)](#73-pairing-workstations-zero-cli-ed25519)
   - [7.4 Remote Updates, LKG Snapshots, Health Gate & 1-Click Rollback](#74-remote-updates-lkg-snapshots-health-gate--1-click-rollback)
   - [7.5 BashCraft Ephemeral Pop-Up Remote Tunnel & One-Way File Drop](#75-bashcraft-ephemeral-pop-up-remote-tunnel--one-way-file-drop)
   - [7.6 MobileMan Phone Companion (LAN Direct & Optional WAN Read-Only)](#76-mobileman-phone-companion-lan-direct--optional-wan-read-only)
8. [Visual Symbols, Badges, Color Semantics & Keyboard Shortcuts](#8-visual-symbols-badges-color-semantics--keyboard-shortcuts)
   - [8.1 Symbols & Glyphs Decoder](#81-symbols--glyphs-decoder)
   - [8.2 Status Pill & Color Meanings](#82-status-pill--color-meanings)
   - [8.3 Keyboard Shortcuts](#83-keyboard-shortcuts)
9. [Complete Acronym & Glossary Reference (A–Z)](#9-complete-acronym--glossary-reference-az)
10. [Safety Guardrails, Troubleshooting & FAQ](#10-safety-guardrails-troubleshooting--faq)

---

## 1. What the Unity HUD Is (Mental Model)

The **FritShield Unity HUD** (**H**eads-**U**p **D**isplay) is the centralized control plane for your entire FritShield AI system. Instead of memorizing terminal scripts, switching between monitoring tools, or editing config files by hand, the HUD gives you **four coordinated surfaces** in one local-only desktop window (`http://127.0.0.1:8797/`):

1. **Adaptive GenUI v2 Workspace** — A live 12-column dashboard that can reshape itself on command into a war room, live system monitor, service manager, onboarding wizard, or custom tabbed cockpit using 16 declarative, XSS-safe UI primitives.
2. **Unity Command Stage** — A plain-English + `/slash` command bar that runs read-only diagnostics immediately, stages risky actions as 1-click Approval Cards, and suggests clickable next steps.
3. **Program-Aware CLI Dropdown (`Ctrl+\``)** — A slide-down governed command console with `Tab` autocomplete, built-in `man` pages, interactive runbooks, and safe output pipes (`| grep`, `| head`, `| tail`, `| count`, `| keys`).
4. **Fleet AI Chat Room & System Broadcasts** — A unified, tamper-evident communication room combining human operators, Host/Node AIs (`@host`, `@all`, `@<node_id>`), and live `journald` system alerts.

### Four Core Security Invariants You Can Count On

- **Strictly Loopback (`127.0.0.1:8797`)**: The HUD never listens on your LAN or the public internet. Only your local desktop session can connect.
- **Role-Isolated Editions (Host vs. Node)**:
  - **`HOST EDITION`** (`fritshield-unity-host`): Manages the full Host security stack, Fleet Hub (`:8790`/`:8791`), Ed25519 C2 commands, AI Advice triage, USBGuard allow/block, WebShield SFTP monitoring, MobileMan WAN registration, and BashCraft remote tunnels.
  - **`NODE EDITION`** (`fritshield-unity-node`): Exposes only workstation-safe controls (`discover_host`, `pair_with_host`, local health/diagnostics, allowlisted node service restarts, ClamAV `/tmp` scans, pull-only updates). Host-only C2 controls **never** appear on workstations.
- **Zero-Shell Guardrail + Tiered 1-Click Approvals**: Every button, GenUI form, CLI command, and AI model — whether Deterministic, Local Sniper, or Cloud BYOK — passes through the exact same `shell=False` allowlist. Read-only checks run immediately; mutating or privileged changes pause in a gold **Operator Approval Required** card showing the exact command preview before anything runs.
- **Pull-Only End-User Boundary**: End-user installations can only **pull** verified updates. Publishing or remote push actions are structurally blocked everywhere in the HUD.

### Sandbox Mode vs. Live Mode

Check the subtitle beneath the top-left logo:

| Mode | Shown As | What Happens When You Approve a Change |
|---|---|---|
| **Live Mode** (default when installed via `.deb` or `install-unity-hud.sh`) | `LIVE MODE` | Executes real allowlisted system commands (prompting for your desktop password via `pkexec` when root privileges are required). Role switching is locked to your installed package. |
| **Sandbox Mode** (when launched manually without `--live`) | `SANDBOX MODE` | Read-only checks run normally, while approved mutating/privileged actions **dry-run safely** against virtual sandbox nodes (`laptop-tier0-sandbox`, `workstation-tier2-sandbox`) without changing live daemons or files. Enables the top-bar **Host Package / Node Package** preview switcher. |

---

## 2. Launching, Session Auth & Everyday Access

### How to Open the HUD

- **Desktop / App Menu**: Double-click the **FritShield Unity HUD** icon on your Desktop or launch it from your Application Menu.
- **Terminal Launcher**: Run `fritshield-unity-ui`.
- **Legacy Bookmark Redirect**: Any bookmark to legacy port `http://127.0.0.1:8787/` automatically redirects to `http://127.0.0.1:8797/`.

### Why You Should Launch via the Icon or `fritshield-unity-ui`

For security, the Unity HUD authenticates your browser using a **zero-argv `POST /auth/bootstrap`** handshake:

1. `fritshield-unity-ui` reads your user-private `0600` session token (`~/.local/state/fritshield-unity/session.token`) and exchanges it over loopback for a **single-use 15-second bootstrap ticket**.
2. It opens a private `0600` local form that `POST`s the ticket to `/auth/bootstrap`, which sets an `HttpOnly; SameSite=Strict` session cookie (`fritshield_unity_session`) and redirects cleanly to `/`.
3. Neither your session token nor the bootstrap ticket ever appears in browser URLs, bookmarks, history, or process command lines (`/proc/<pid>/cmdline`).

> **Tip:** If you manually type `http://127.0.0.1:8797/` into a fresh browser window without that cookie, the HUD will display an **Authentication Required** banner reminding you to open it via the Desktop icon or `fritshield-unity-ui`.

### Service & Lifecycle Commands

```bash
# Check the background loopback HUD service
systemctl --user status fritshield-unity-hud.service --no-pager

# Restart the HUD service if needed
systemctl --user restart fritshield-unity-hud.service

# Preview an independent HUD uninstall without touching core security daemons
./scripts/uninstall-unity-hud.sh --dry-run

# Re-install or re-enable the Unity HUD at any time
./scripts/install-unity-hud.sh
```

---

## 3. Visual Tour of the HUD — Every Bar, Button & Panel

### 3.1 Top Navigation & Control Bar

Reading left to right across the sticky top header:

| Element | Meaning & What It Does |
|---|---|
| **`●` (Glowing Green Dot)** | Local loopback HUD server is active and connected on `127.0.0.1:8797`. |
| **`EXPERIMENTAL`** *(gold pill)* | Indicates the active GenUI v2 adaptive interface branch of FritShield Unity. |
| **`HOST EDITION`** *(green)* or **`NODE EDITION`** *(cyan)* | Confirms which role-scoped capability set is active. Host-only tools never load in Node Edition. |
| **`LIVE MODE`** or **`SANDBOX MODE`** *(subtitle right)* | Shows whether approved mutations act on your live system or simulate safely in sandbox dry-run mode. |
| **`Command Deck` / `Fleet Comms & Logs [N]`** | Switches between the main workspace (**Command Deck**) and a full-height dedicated view of the **Fleet AI Chat Room & System Broadcasts**. The pill `[N]` shows the count of detected `[ALERT]` / `[WARN]` / `[ERROR]` / `[CRITICAL]` events (turns **red** when `> 0`, muted gray when `0`). |
| **`>_ CLI Console Ctrl+\` ▾`** | Toggles the slide-down **Program-Aware CLI Dropdown Console**. The triangle points down (`▾`) when closed and up (`▴`) when open. |
| **`Host Package` / `Node Package`** *(Sandbox only)* | Lets you preview both editions side-by-side in Sandbox Mode. Automatically hidden in Live Mode. |
| **`AI Engine:` dropdown** | Live-switches your planning & GenUI synthesis backend between 6 engines (see [Section 6.1](#61-choosing-your-ai-engine-all-6-modes)). |
| **`Model: <name> ⚙`** | Opens the **Choose Your AI Model & Third-Party "AS IS" Disclosure** modal to pick a local model tag, enter an optional BYOK cloud key (Gemini, Claude, or OpenAI), or inspect local Sniper runtime status. Shows `Off (0MB)` in Deterministic mode. |
| **`{ } Blueprint JSON`** | Opens the **GenUI v2 Blueprint JSON Inspector & Live Editor** to inspect, format, or hand-edit the active dashboard layout safely. |
| **`? Guide`** | Opens the built-in **HUD Quick Reference & Legend** modal (Symbols, Acronyms, GenUI Prompts, Shortcuts, Guardrails) or jumps straight into the docked **Interactive Coach**. |
| **Sticky `Guide & Coach` + `Pin to Grid`** *(bottom-right dock)* | Always-available floating helper that adapts to your active view, preset, pending approval, or tunnel. Click **Guide & Coach** (`Shift+?`) to open the docked slide-over User's Guide drawer (live search + hands-on *Try It Live* buttons + inline *Ask AI Coach*), or click **Pin to Grid** to manifest the matching section directly into your active GenUI workspace. |
| **`Ledger: INTACT (N)`** *(cyan pill)* | Displays real-time cryptographic verification of the SHA-256 hash-chained `unity_audit.jsonl` audit log and total logged events (`N`). Changes to **`TAMPERED`** if any hash link fails verification. |

---

### 3.2 Live Telemetry Vitals Bar

Directly below the top bar, this strip updates every **2.5 seconds** while the HUD tab is open (automatically backing off to **60-second idle sampling** when no browser is polling, to save CPU/battery):

| Readout | What It Measures |
|---|---|
| **`CPU`** | Live total CPU utilization `%` and package temperature `(°C)` when Linux thermal sensors are present. |
| **`RAM`** | Live system memory utilization `%` and active usage in megabytes `(MB)`. |
| **`DISK`** | Root filesystem (`/`) used percentage. |
| **`GPU`** *(auto-hidden if no NVIDIA GPU)* | NVIDIA GPU utilization `%` and core temperature `(°C)` queried via `nvidia-smi`. |
| **`NET`** | Live non-loopback network throughput: **`↓`** = download/receive (`RX KB/s`), **`↑`** = upload/transmit (`TX KB/s`). |
| **`SNIPER AI`** | Loopback local AI runtime status (`127.0.0.1:11434`): **`ONLINE (N)`** *(emerald)* shows how many local models are installed and ready; **`OFFLINE`** *(muted)* means Ollama is stopped or not installed (Deterministic mode still works at 0 MB). |
| **`BRIDGE`** | **`LIVE`** *(emerald)* means the read-only host telemetry bridge (`/run/sentinel-console-bridge/snapshot.json`) is streaming live Sentinel Healer status, pending AI Advice, and Vault/Ledger data; **`STANDALONE`** *(cyan)* means the HUD is running self-contained without the Host bridge snapshot. |
| **`Live Monitor UI`** button | 1-click shortcut that generates a real-time **Live System & Security Monitor** GenUI workspace with rolling 2-minute CPU/RAM SVG sparklines, top processes, live systemd unit states, and filtered journald logs. |

---

### 3.3 Operator Approval Required Banner (Gold)

Hidden when empty, this gold-bordered banner **automatically pops to the top** whenever a **mutating** or **privileged** skill is queued (by you, by a GenUI form, by the CLI, or by any AI engine):

- **Risk Badge**:
  - `MUTATING` — Modifies state in user/local scope (e.g., ClamAV scan, running drills, accepting WebShield baseline).
  - `PRIVILEGED • PKEXEC` — Requires administrator elevation; clicking **Approve & Run** triggers your Linux desktop **`pkexec`** password dialog.
  - `POP-UP CMD TUNNEL • PKEXEC` — Opens a standalone ephemeral BashCraft terminal window tunnelled to a paired workstation via key-only LAN SSH.
  - `ONE-SHOT LAN SSH • PKEXEC` — Runs a single audited command over key-only LAN SSH and returns the output.
- **Exact Command Preview**: The gold monospace box displays the exact `argv` command list that will run (`shell=False`, no hidden shell code).
- **Single-Use & 5-Minute TTL**: Each approval token (`apr-...`) expires after **300 seconds** and can only be decided once. Click **`Approve & Run`** (or **`Approve & Launch Pop-Up Window`**) to execute, or **`Reject`** to cancel and log the rejection to the SHA-256 audit ledger.

---

### 3.4 Active BashCraft Remote Tunnels Banner (Emerald)

Surfaces automatically whenever one or more ephemeral BashCraft SSH tunnel leases are active:

- Shows the target **`node_id`**, lease ID (`rem-...`), live countdown badge (**`14m 32s left`**), SSH target (`alice@192.0.2.25:22`), local tunnel **`PID`**, and operational reason.
- **`Node War Room`**: Generates a focused GenUI war room for that workstation.
- **`Revoke & Close Window`**: Immediately revokes the lease, tears down the SSH ControlMaster socket, closes the pop-up terminal window, and logs the revocation to the audit ledger.

---

### 3.5 GenUI v2 Studio & Dynamic 12-Column Grid

This is the adaptive heart of the HUD:

- **Header Controls**:
  - **`← Undo`** / **`Redo →`**: Step backward or forward through up to 25 layout changes.
  - **`Save View`**: Persists the current generated workspace to `~/.local/state/fritshield-unity/saved_workspaces.json` under any name you choose.
  - **`Saved Views (N)`** dropdown + **`×`** button: Reload or delete any previously saved custom workspace.
- **Composer Bar**:
  - **`Generate New UI`** vs. **`Refine Current`** toggle: Choose whether to build a brand-new layout from scratch or incrementally add/remove/resize/rename panels in your active layout.
  - **Target Node Selector** (`Local (Host)`, `* (All Nodes)`, or any paired workstation): Scopes generated war rooms or dispatches operational commands to the selected target.
  - **Prompt Box + `Synthesize UI`**: Describe the UI you want in plain English — or type an operational request (see [Section 4.2](#42-ui-prompts-vs-operational-commands-in-the-genui-bar)).
- **Inspiration Chips (`Generate:`)**: One-click prompt examples tailored to your role and live fleet.
- **Preset Bar (`Presets:`)**: Instant switching across all 9 curated workspaces.
- **Rationale & Follow-Ups Bar**: When a custom layout is synthesized, this cyan bar explains *why* those panels were composed and offers clickable **`+ ...`** refinement chips to extend it further.
- **Per-Panel Controls** *(top-right corner of every widget card)*:
  - Type badge: **`GENUI`** *(blue)* for dynamically composed primitive cards, or the domain widget ID *(muted)* for built-in cards.
  - **`4`** / **`6`** / **`12`**: Instantly resize the panel width on the 12-column grid (`4` = 1/3 width, `6` = half width, `12` = full width).
  - **`×`**: Remove the panel from the current workspace (disabled if only 1 panel remains).

---

### 3.6 All 9 Built-In Presets Explained

| Preset Button | Best Used For | Key Panels Included |
|---|---|---|
| **`Command Center`** *(Host default)* | Everyday single-pane overview of your Host and fleet. | Security Posture, Live Telemetry, Policy/Pause & AI Engine, Hub-and-Spoke Fleet (with Quick File Drop), AI Advice Triage Queue, Post-Install Doctor, SHA-256 Skill Audit Trail, System Reporting Log, AI Advisory Log, and Fleet Correlation & Sniper Incident Explanations. |
| **`Incident Response`** | Active threat triage, containment, and forensic verification. | Host Ed25519 C2 Console, AI Advice Triage Queue, ClamAV & Quarantine Manager, Golden-Master Vault & FIM, USBGuard Device Matrix, and Forensic Audit Chain. |
| **`Fleet & C2`** | Multi-workstation fleet health, signed C2 directives, and daemons. | Paired Workstations & Hub Relay, Host Ed25519 C2 Console, Managed Security Daemons, and Pull-Only 15m Auto-Updater. |
| **`Sniper AI Ops`** | Precision remote workstation planning, dry-run diffs, and delegated execution over Hive. | Remote Sniper AI Command & Planner form, Dry-Run Plan Preview form, Before/After Plan Diff, Quick Sniper CLI shortcuts, Multi-Node Sniper Target Matrix, and Live Sniper / Hive Task Execution Timeline. |
| **`Updates & Rollback`** | Fleet-wide version auditing, LKG snapshots, health gates, and 1-click rollback. | Fleet Update & Rollback KPI Strip & Action Bar, Workstation Version & LKG Snapshot Matrix, Fleet Version Diff (Active vs. Cached LKG), Targeted Update/Rollback Launcher, Searchable Rollback Inventory Table, and Task Timeline. |
| **`BashCraft & Remote`** | Ephemeral pop-up SSH tunnels, drag-and-drop Host → Node file transfers, and IT diagnostics. | Ephemeral Pop-Up Remote Tunnel Launcher form, Paired Nodes Table (War Room / Tunnel / AI Steps), Drag & Drop File/Folder Transfer box, BashCraft CLI shortcuts, and Active Remote Tunnel Leases table. |
| **`MobileMan & Reach`** *(Host only)* | Pairing Android/mobile phones over LAN HTTPS (`:8791`) or optional single-tenant WAN Read-Only relay. | Relay & Reach Policy config (`LAN Only` vs. `LAN + WAN Read-Only`), Host Ed25519 Public Key copy, Register Phone & Generate WAN QR form, Registered WAN Devices list (with Revoke), Fleet Map, and Audit Trail. |
| **`AI & WebShield`** *(Host only)* | Self-improving local AI drills, knowledge gaps, and SFTP website monitoring. | Self-Improving AI & 24 Drills, WebShield SFTP Monitor, AI Engine & Alerting Policy, and Vault & Forensic Ledger. |
| **`Minimal Tier-0`** *(Node default)* | Lightweight workstation dashboard for low-RAM/dual-core laptops (`Tier 0`). | Node Attestation, 15m Pull-Only Updater, Pause & AI Engine, Host Hub Connection & Pairing, ClamAV Quick Scan, and Recent Actions. |

---

### 3.7 Unity Command Stage & Live Activity Transcript

Think of the **Command Stage** as your conversational command deck:

- **Target Selector**: Run on `Local (Host)`, broadcast to `* (All Nodes)`, or target a specific paired workstation.
- **Slash Autocomplete**: Type `/` (e.g., `/doctor`, `/fleet`, `/scan`, `/c2`, `/craft`) to pop open a live command picker.
- **Plain English**: Type natural requests such as `run malware scan on /tmp`, `check what is eating space in /var/log`, `generate pairing key`, or `suggest next steps for workstation-01`.
- **Quick Chips**: One-click common shortcuts tailored to Host or Node edition.
- **Activity Transcript**: Displays every executed action with:
  - Input command + **`provider • intent`** badge (e.g. `deterministic_router • skill_executed`, `local_ollama:fritshield-sniper • genui`, `cli_in_ui • approval_required`).
  - Inline scannable **SVG QR Code** and clickable pairing URL when issuing MobileMan pairing codes.
  - Scrollable command output.
  - **`Suggested Next Steps`** row of clickable buttons automatically tailored to what just happened (e.g., opening a Node War Room or Pop-Up Tunnel after querying a node).
- **`>_ Open CLI Dropdown`** / **`Clear Stage`**: Jump to the full CLI console or clear the Stage transcript (audit ledger history is never erased).

---

### 3.8 Fleet AI Chat Room & System Broadcasts

A shared, tamper-evident communication bus for humans, Host/Node AIs, and system events (also viewable full-screen via the top-bar **`Fleet Comms & Logs`** tab):

- **Mode Badge**:
  - **`LIVE MESH`** *(emerald)*: Connected to the live Host Hive chat broker (`/hive/v1/chat/local/*`).
  - **`SANDBOX ROOM`** *(cyan)*: Local sandbox message stream.
- **Participant Pills**: Lists online/offline humans (`cyan`), AIs (`emerald`), and offline peers (`muted`).
- **Search & 4 Filter Buttons**:
  - **`All Events`**: Everything combined in chronological order (up to the latest 1,000 deduplicated events).
  - **`Chat Only`**: Human and AI messages only.
  - **`System & Nodes`**: Local `journald` security service logs and node broadcasts only.
  - **`Alerts Only`**: Filters exclusively to `[ALERT]`, `[WARN]`, `[WARNING]`, `[CRITICAL]`, `[ERROR]`, and `[HIGH]` entries.
- **Message Border Colors**:
  - **Sky Blue left stripe**: Human operator message.
  - **Emerald Green left stripe**: AI agent response (Host or Node AI).
  - **Gold left stripe**: Informational system/service event.
  - **Red left stripe**: Alert, warning, error, or critical security event.
- **Quick `@mention` Chips**: Click `@host`, `@all`, or `@<node_id>` to address a specific AI directly in the Fleet Chat Room.

---

### 3.9 Self-Ordering Deployment Pipeline

Visualizes the dependency-ordered verification stages for your package edition:

- **Host Edition (6 Stages)**:
  1. Network, IPv4/DNS & Pre-Flight Hygiene
  2. Managed SSH Bastion & Lockout-Safe USBGuard
  3. Local AI Runtime & Security-Specialized Models
  4. Core Host Defenses & Fritnet Hub (`:8790`)
  5. FritShield Unity HUD & Read-Only Bridge
  6. Post-Install Verification Gate & Baseline Seal
- **Node Edition (5 Stages)**:
  1. 64-Bit Hardware Tier Profiler
  2. Hardened Account, Lightweight Auditd & ClamAV CLI
  3. Workstation Edge Agent & 15m Auto-Updater
  4. FritShield Unity Node HUD (Zero-CLI)
  5. 1-Click Host Auto-Discovery & Ed25519 Pairing

Use **`Run Next Stage`** to advance step-by-step or **`Reset Sandbox Pipeline`** when testing in Sandbox Mode.

---

### 3.10 Governed CLI Skillset Catalog

At the bottom of the Command Deck sits the searchable catalog of every role-scoped governed skill available to your installation:

- **Search Box**: Filter live by skill name, ID, category (`Diagnostics`, `Security`, `Network`, `Hardware`, `Fleet`, `Fleet C2`, `AI & Triage`, `Updates`, `WebShield`, `IT Carrier`, `Policy`, `Forensics`), or risk tier.
- **Badges**:
  - **`AUTO READ-ONLY`** *(cyan)*: Safe diagnostic — clicking **`Run on Stage`** executes immediately.
  - **`1-CLICK APPROVAL`** *(gold)*: Mutating or privileged — clicking **`Request Approval`** stages a gold Approval Card at the top of the HUD.
- **`man` button**: Opens the CLI Dropdown directly to that skill's manual page showing its exact parameters, role scope, `pkexec` requirement, and CLI invocation syntax.

---

## 4. Mastering Adaptive GenUI v2 (Reshaping the Interface on Command)

Because FritShield Unity uses a **declarative, composable Generative UI engine (GenUI v2)**, the dashboard is not static — you can build specialized views on the fly, tweak them conversationally, save your favorites, and roll back any layout edit safely.

### 4.1 Generate vs. Refine, Undo/Redo, Saving & Resizing

| Goal | How to Do It |
|---|---|
| **Build a brand-new workspace** | Select **`Generate New UI`**, describe what you need (e.g., `build an all-in-one tabbed admin cockpit`), and click **`Synthesize UI`**. |
| **Add, remove, resize, or rename panels without wiping your view** | Switch to **`Refine Current`** and type e.g. `add a chart of fleet attestation`, `add a searchable audit table`, `add a drag and drop file transfer box`, `remove usbguard`, `make audit table full width`, or `rename workspace to Morning SOC`. |
| **Resize any single card manually** | Click **`4`** (1/3 width), **`6`** (half width), or **`12`** (full width) in that panel's header. |
| **Remove a card** | Click **`×`** in that panel's header (always keeps at least 1 panel). |
| **Undo / Redo** | Click **`← Undo`** or **`Redo →`** (stores up to 25 snapshots) — or run `ui undo` / `ui redo` in the CLI. |
| **Save & reuse a custom layout** | Click **`Save View`**, give it a name, and pick it anytime from **`Saved Views (N)`**. Delete with the red **`×`** next to the dropdown. |

### 4.2 UI Prompts vs. Operational Commands in the GenUI Bar

The GenUI Studio composer bar is **intent-aware**:

- **Pure UI requests** (mentioning layout/dashboard/cockpit/war room/wizard/monitor/charts/tables/forms/tabs with build/create/add/remove/resize) **synthesize or refine the visual workspace**.
- **Operational commands** typed into the GenUI bar (for example, selecting `workstation-01` in the target dropdown and typing `restart all services` or `scan /tmp`) **route automatically through the governed command / Sniper / Approval pipeline** rather than replacing your layout.

### 4.3 The 16 Composable Primitives & 16 Domain Widgets

Every GenUI workspace is assembled exclusively from **16 XSS-safe composable primitives** (zero raw HTML/JavaScript injection, strict Content Security Policy) and **16 built-in domain widgets**:

#### 16 Composable Primitives (`type: "composed"`)

| Primitive (`kind`) | What It Renders |
|---|---|
| `kpi_strip` | Live-bound metric tiles (e.g., CPU %, Host Posture, Paired Nodes, Pending Approvals). |
| `bar_meter` | Horizontal utilization/progress bars (CPU, RAM, Disk, Attestation). |
| `mini_chart` | Pure-SVG `sparkline`, `bar`, `horizontal_bar`, and `donut` charts (CPU/RAM/GPU 2-minute trends, fleet attestation, skills by risk/category). |
| `data_table` | Live searchable tables (`fleet.nodes`, `fleet.rollbacks`, `fleet.recent_tasks`, `sniper.executions`, `remote_sessions`, `skills`, `audit_recent`, `telemetry.top_processes`, `telemetry.services`, `telemetry.live_advice`, etc.) with per-row clickable actions. |
| `action_form` | Dynamic interactive forms with dynamic dropdowns (`$fleet_nodes`, `$ssh_fleet_nodes`, `$allowed_services`, `$allowed_scan_roots`, `$postures`, `$sniper_operations`, etc.) bound strictly to governed skills or CLI templates. |
| `action_bar` | Row of governed buttons triggering skills, CLI commands, presets, or follow-up GenUI prompts. |
| `kv_list` | Key-value status and policy rows with optional status pills. |
| `callout` | Color-coded operator guidance, warning, or incident callout banners. |
| `stepper` | Numbered interactive runbook steps where every step has a 1-click executable button. |
| `tabs` | Nested multi-tab container inside a single panel (up to 5 tabs). |
| `log_stream` | Live tail of SHA-256 audit entries, filtered `journald` events, Hub messages, Sniper executions, or CLI history. |
| `cli_snippet` | Embedded clickable CLI shortcut pills plus a miniature inline CLI input box. |
| `file_drop` | Host-only drag-and-drop / browse box for one-way Host → Node SSH file and folder transfers (zero-copy for local `file://` drops, resumable `rsync --partial`). |
| `diff_view` | Side-by-side color-highlighted comparison (`Before / Baseline` vs. `After / Target`) for Sniper plan previews and Fleet LKG version diffs. |
| `exec_timeline` | Live execution lifecycle cards showing transport, status pills, command previews, and multi-step progress badges. |
| `target_matrix` | Multi-node workstation card grid with online status, active version, cached LKG, health gate, posture/tier, and 1-click Sniper/Update/Rollback controls. |

#### 16 Built-In Domain Widgets

`security_posture`, `system_gauges`, `advice_queue`, `c2_command_panel`, `doctor_workbench`, `policy_control_center`, `usbguard_matrix`, `vault_fim_explorer`, `quarantine_manager`, `webshield_panel`, `knowledge_trainer_studio`, `fleet_map`, `service_matrix`, `updater_card`, `skill_audit_log`, `mobileman_reach`.

### 4.4 GenUI Prompt Recipe Book

Try any of these prompts directly in the GenUI Studio bar (or via `ui build <prompt>` in the CLI):

- **Single-node Incident War Room**: `build a containment war room for workstation-01`
- **Live System & Journal Monitor**: `build a live system monitor with CPU, RAM sparklines & journal`
- **All-in-One Tabbed Admin Cockpit**: `build an all-in-one tabbed admin cockpit`
- **Governed Service Manager**: `build a service manager with restart form`
- **Workstation Onboarding Wizard**: `build an interactive workstation onboarding wizard`
- **Network + Malware + Analytics Station**: `build a network, firewall, and malware triage station with charts`
- **USBGuard + Audit Forensics**: `build a usbguard and forensic audit explorer with searchable table`
- **BashCraft Tunnel & File Drop**: `open bashcraft remote tunnel cockpit`
- **Conversational Refinements** *(select `Refine Current`)*:
  - `add a chart of fleet attestation`
  - `add a searchable audit log table`
  - `add a service restart form`
  - `add a drag and drop file transfer box`
  - `add a quick cli runner`
  - `make audit table full width`
  - `rename workspace to Fleet Watch`

### 4.5 Safe Live Blueprint JSON Editing

Click **`{ } Blueprint JSON`** in the top bar to inspect or edit the exact declarative JSON driving the current HUD grid:

- Click **`Format JSON`** to pretty-print and check syntax.
- Click **`Validate & Apply Blueprint`** to run your edits through `validate_genui_blueprint()`. Any forbidden script tag, XSS vector, unallowlisted skill ID, or Pull-Only violation is rejected cleanly before rendering.

---

## 5. Program-Aware CLI Dropdown Console (`Ctrl+\``)

For administrators who love keyboard speed without leaving the HUD (or risking raw root shell typos), press **`Ctrl+\``** or click **`>_ CLI Console`** in the top bar.

### 5.1 Navigation, Sizing & Safe In-Process Pipes

- **Drawer Sizes**: Toggle **`Normal`** (290 px), **`Tall`** (480 px), or **`Full Stage`** (full viewport height).
- **Target Node Selector**: Run locally (`Target: Local`), across all nodes (`Target: * (All Nodes)`), or directly against a single paired workstation. Hub-routed commands (`sniper`, `node`, `remote`, `fleet`, `c2`, `bashcraft`, `ui`, `approve`, `reject`, `approvals`, `runbook`) automatically route through the Host Hub even if another target is selected.
- **Autocomplete (`Tab`)**: Suggests commands, subcommands, role skills, paired node names, allowlisted services, pending approval IDs, presets, saved workspaces, and knowledge topics.
- **Safe In-Process Output Pipes**: Filter any command output without invoking a shell:
  - `| grep [-i] [-v] <pattern>` — Match lines (`-i` case-insensitive, `-v` invert match).
  - `| head [n]` / `| tail [n]` — First or last `n` lines (default 10, max 200).
  - `| count` (or `| wc`) — Print `lines=… words=… chars=…`.
  - `| keys` — Extract sorted JSON keys from JSON output.
  - *Examples*: `skills | grep -i host | count`, `logs 40 | grep -i warn | head 10`, `inspect state | keys`.
- **Zero-Shell Guardrail**: Raw shell escapes (`$(...)`, `` `...` ``, `&&`, `; rm `, `sudo `, `/bin/sh`, `bash -c`) are statically blocked with a helpful explanation.

### 5.2 Built-In Knowledge, Manuals & Interactive Runbooks

The CLI carries its own live-aware documentation engine:

- `guide` / `man guide` — Quick-reference HUD symbols, acronyms, and workflow summary.
- `topics` — List all built-in architecture & subsystem topics.
- `explain <topic>` / `man <command|skill_id|topic>` — Open the full manual page (e.g., `man c2`, `man genui`, `man sniper`, `man rollback`, `man clam_scan_path`).
- `ask <question>` — Live-aware Q&A (e.g., `ask which nodes are online?`, `ask what services can I restart?`, `ask what needs approval?`).
- `apropos <keyword>` — Search across all commands, skills, topics, and runbooks at once.
- `runbook list` — View guided multi-step operational runbooks (`daily-health`, `incident-containment`, `onboard-node`, `usb-audit`, `ai-retrain`, `web-integrity`, `sniper-triage`, `fleet-update-rollback`).
- `runbook <name> --spawn-ui` — Automatically generates an interactive **GenUI Stepper Workspace** for that runbook!

### 5.3 CLI Command Reference

*(Leading `/` is optional — `doctor` and `/doctor` work identically.)*

| Category | Commands | What They Do |
|---|---|---|
| **Knowledge & System** | `help [cmd]`, `guide`, `man <x>`, `explain <topic>`, `ask <q>`, `apropos <kw>`, `topics`, `whoami`, `env`, `version`, `history [n]`, `clear`, `inspect <state\|telemetry\|journal\|advice\|fleet\|rollbacks\|sniper\|skills\|approvals\|pipeline\|blueprint\|audit\|ai\|services\|env>` | Look up documentation, inspect live structured runtime state, or review CLI history. |
| **Skills & Approvals** | `skills [--category C] [--risk R] [--search Q]`, `skill <id>`, `run <id> [k=v]`, `approvals`, `approve <id\|all>`, `reject <id\|all>` | Browse and run role-scoped skills, and approve or reject queued Approval Cards from the keyboard. |
| **Live Diagnostics** | `status`, `vitals` / `top`, `logs [unit] [n]` / `journal`, `health`, `disk`, `network`, `firewall`, `ssh`, `samba`, `usb [list\|allow <id>\|block <id>]`, `auditd`, `models`, `doctor [check\|fix]` | Live system telemetry, filtered journald logs, perimeter checks, USBGuard, and Post-Install Doctor. |
| **Services & Host** | `service <status\|restart <unit\|all>\|pause\|resume>`, `sentinel <status\|advice\|escalate <idx>\|apply <idx>\|test-alert>`, `scan [/tmp\|/var/tmp\|/home]`, `webshield <scan\|baseline>` | Manage allowlisted systemd units, Game Mode pause/resume, Sentinel Healer AI Advice, ClamAV, and WebShield. |
| **AI & Sniper** | `ai <status\|engine <provider>\|gaps\|drills\|rebuild\|escalate-gaps>`, `sniper <status\|profile\|ops\|plan <node\|*> <cmd>\|exec <node\|*> <cmd>\|probe [node\|*]\|confirm <id>\|history\|alerts\|comms\|authority>` | Switch AI engines, run 24-scenario drills, and plan/execute schema-strict Remote Sniper operations. |
| **Fleet, Pairing & C2** | `fleet <status\|alerts\|query <node>\|revoke <node>\|message <node> <text>\|dispatch <node\|*> <cmd>>`, `pair <generate\|discover\|redeem <CODE>>`, `c2 <attest\|posture <LEVEL>\|rotate\|purge> [node\|*]`, `remote <node\|*> <cmd>` | Manage Hub-and-Spoke nodes, Ed25519 pairing, signed C2 posture/attestation/key-rotation, and remote dispatch. |
| **Updates & Rollback** | `updates <status\|pull\|rollback-status\|rollback>`, `node <list\|status [node]\|probe [node\|*]\|update [node\|*]\|rollback [node\|*]\|confirm <id>>` | Check pull-only auto-updater, inspect cached LKG snapshots, and trigger verified remote updates or Ed25519 rollbacks. |
| **BashCraft Carrier** | `bashcraft <list\|run <tool_id>\|tunnel <node> [user] [--ttl N]\|send <node> <local> [remote] [-r] [--resume]\|remote <node> [--cmd "..."]\|suggest <node>\|sessions\|revoke <id>>` | Run zero-shell IT diagnostics, launch ephemeral pop-up SSH tunnels, send Host → Node files, and manage active tunnel leases. |
| **GenUI & Forensics** | `ui <status\|presets\|preset <name>\|build <prompt>\|refine <change>\|undo\|redo\|save <name>\|load <id>\|saved\|export>`, `audit <verify\|tail [n]\|search <term>>`, `pipeline <status\|next\|run-all\|reset>`, `runbook [list\|<name> [--spawn-ui]]`, `role [host\|node]` | Control GenUI layouts, verify/search the SHA-256 audit ledger, step through deployment pipelines, and spawn runbooks. |

---

## 6. AI Engines, FritShield Sniper & the 3-Class IT Command Atlas

### 6.1 Choosing Your AI Engine (All 6 Modes)

Switch engines anytime in the top-bar **`AI Engine:`** picker or click **`Model: ... ⚙`**. Every engine obeys the exact same security allowlists and 1-click Approval Cards — no AI can bypass guardrails.

| Engine Option | Cost / RAM | Where It Runs | Best For |
|---|---|---|---|
| **Deterministic** (`deterministic`) | **$0 / 0 MB RAM** | 100% local rule engine (no LLM) | Instant zero-overhead command routing, GenUI synthesis, and ultra-low-RAM machines. |
| **FritShield Sniper (Local $0)** (`local_ollama`) | **$0 / ~400 MB–1.0 GB** | Loopback `127.0.0.1:11434` (private) | Recommended default AI: runs `fritshield-sniper` (Host) or `fritshield-sniper-node` (Node), or any custom local Ollama model you select (`qwen2.5:0.5b`, `qwen2.5:1.5b`, `gemma4-fast`, `gemma4-smart`, etc.). |
| **Cloud AI (BYOK Gemini)** (`cloud_gemini`) | Your API key | Google AI Studio (`gemini-flash-lite-latest`) | Optional cloud GenUI synthesis & complex reasoning using your own key. |
| **Cloud AI (BYOK Claude)** (`cloud_claude`) | Your API key | Anthropic API (`claude-sonnet-4-5`) | Optional cloud GenUI synthesis & reasoning using your own Anthropic key. |
| **Cloud AI (BYOK OpenAI GPT)** (`cloud_openai`) | Your API key | OpenAI API (`gpt-4.1-mini`) | Optional cloud GenUI synthesis & reasoning using your own OpenAI key. |
| **Hybrid Auto** (`hybrid_auto`) | **$0 first**, optional cloud fallback | Sniper Local → configured BYOK Cloud → Deterministic | Best of both worlds: stays private & free locally, escalating only if local planning is unavailable. |

#### Managing BYOK Keys Safely

- Click **`Model: ... ⚙`** in the top bar → select vendor (`Google Gemini`, `Anthropic Claude`, or `OpenAI GPT`) → paste your key → **`Save AI Choice`**.
- Keys are stored locally in a **`0600` write-only vault** (only a short fingerprint is ever shown back; raw keys are never echoed to the UI or audit ledger). Click **`Clear Key`** anytime to remove a vendor's key.
- **Third-Party "AS IS" Notice**: Ollama, Qwen, Gemma, Gemini, Claude, OpenAI, and any custom models you choose are independent third-party software governed by their own upstream licenses and provided strictly "AS IS".

---

### 6.2 FritShield Sniper AI (Local Precision Planner)

**FritShield Sniper** is built around **precision over chatter**:

- **Compact Footprints**: `fritshield-sniper-node` (`qwen2.5:0.5b`, ~400 MB) for workstations and `fritshield-sniper` (`qwen2.5:1.5b`, ~1.0 GB) for the Host Hub.
- **Schema-Strict Planning (`fritshield_sniper_v1`)**: Translates plain English into allowlisted remote operations (`sniper_telemetry_probe`, `endpoint_check`, `hash_lookup`, `log_triage`, `attest_integrity`, `clam_scan`, `node_update`, `node_rollback`, `reapply_tier`, `enforce_posture`, `quarantine_node`, `purge_context`, `restart_services`, `bashcraft_tool`, `craft_command`) with a computed **Before / After Diff Preview**.
- **Safe Abstention**: Instead of guessing or hallucinating dangerous commands, Sniper explicitly emits `operation="abstain"` on off-topic, ambiguous, or policy-violating instructions.
- **Transport Priority**:
  1. **Ed25519 Hive C2** (`hive_c2`) and **HMAC-signed Hive Delegated Tasks** (`hive_task`) first — works across 100% of paired nodes with zero SSH dependency.
  2. **BashCraft Key-Only LAN SSH Fallback** (`bashcraft_ssh_fallback`) for single-node systemd service recovery when needed.

---

### 6.3 The 3-Class IT Command Atlas

IT administrators shouldn't have to leave the HUD just to check disk mounts, DNS resolvers, boot times, or listening sockets. When you ask a plain-English IT question on the Stage or run `/craft <request>`, FritShield classifies it across **3 classes**:

1. **`SPECIALIZED`** — FritShield-native security & fleet diagnostics (Hive, Sniper, Vault, EDR, C2).
2. **`HYBRID`** — Combined FritShield + Linux operational diagnostics (e.g., `auditd`, `ufw`, `ollama ps`, `/tmp` executable audits).
3. **`LINUX`** — Standard Ubuntu/Debian sysadmin commands (`lsblk`, `findmnt`, `resolvectl`, `ip route`, `ss -tulnp`, `systemd-analyze`, `dmesg`, `journalctl`, `apt list --upgradable`, `nvidia-smi`, etc.).

**How Safety Is Preserved**:
- Verified **read-only** commands (`mutating=False`) auto-run immediately and show the command, class badge, and flag explanations.
- **Mutating, privileged, or custom AI-crafted** commands **never auto-run** — they stage a gold **1-Click Approval Card** with the exact command preview, flag breakdown, and a rollback plan for your review.
- Non-IT trivia or creative-writing requests are politely declined by the Sniper Scope Guard so the HUD stays focused on IT & security operations.

---

## 7. Fleet Control, C2, Updates/Rollback, BashCraft Tunnels & MobileMan

### 7.1 Hub-and-Spoke Fleet & Hardware Tiers (Tier 0–3)

All paired workstations communicate strictly with your **Host Hub** (`:8790` / `:8791`) using per-node `0600` HMAC tokens and verify Host directives against the pinned **Host Ed25519 public key** (`/etc/fritshield/host_pubkey.ed25519`). Workstations auto-profile their hardware into four tiers:

| Tier | Typical Hardware | Default Local AI Behavior |
|---|---|---|
| **Tier 0** | `< 3.5 GB RAM` or 1–2 weak cores | `deterministic_only` (0 MB local AI — heavy AI delegated to Host Hub). |
| **Tier 1** | `4–6 GB RAM` laptops | `fritshield-sniper-node` / `qwen2.5:0.5b` (~400 MB). |
| **Tier 2** | `7–15 GB RAM`, 4+ CPU cores | `fritshield-sniper` / `qwen2.5:1.5b` (~1.0 GB). |
| **Tier 3** | Discrete GPU (`>= 4 GB VRAM`) or `16 GB+ RAM` | `gemma4-fast` (`gemma4-smart` on `>= 8 GB VRAM`) — full optional local vision & deep reasoning. |

> **Note on Resource Protection (`workstation_throttled`)**: If a paired workstation's CPU is heavily busy (>80%), low-priority delegated tasks (`priority >= 5`) may return `rejected (workstation_throttled)` so FritShield never lags a user's active desktop session. High-priority security & rollback directives bypass idle throttling.

---

### 7.2 Security Postures & Attestation Score

- **`NORMAL`** *(emerald)*: Standard continuous monitoring and baseline defense.
- **`ELEVATED`** *(gold)*: Heightened scrutiny — tighter alert sensitivity and prioritized integrity/malware checks.
- **`CONTAINMENT`** *(red)*: Incident lockdown posture — restricts workstation egress/mutation and locks AI context in audit mode while preserving Host C2 recovery reachability.
- **Attestation Score (`0–100%`)**: Reflects verified binary/unit integrity, active `auditd` watch rules, and valid Ed25519 C2 pin (`100` = fully attested and clean; `< 85` triggers high-priority recommendations in **AI Steps**).

---

### 7.3 Pairing Workstations (Zero-CLI Ed25519)

1. **On the Host HUD**: Click **`Generate Pairing Key`** in the Fleet widget (or run `pair generate` in the CLI) and approve the gold card. You receive a single-use, 10-minute code formatted as **`FRIT-XXXX-XXXX-XXXX`** plus your Host Hub LAN endpoint.
2. **On the Workstation Node HUD**: Paste the code into the **`Pair With Host`** box (or run `pair redeem FRIT-XXXX-XXXX-XXXX` in the Node CLI) and approve.
3. The workstation pins the Host's Ed25519 public key, saves its `0600` HMAC token, restarts `fritnet-client-ai.service`, and appears online in your Host HUD.

To remove a retired or compromised workstation at any time, run `fleet revoke <node_id>` or use the **Revoke Node** control in a Node War Room.

---

### 7.4 Remote Updates, LKG Snapshots, Health Gate & 1-Click Rollback

Switch to the **`Updates & Rollback`** preset (or use `node list` / `node update <node|*>` / `node rollback <node|*>`):

1. **Pre-Upgrade LKG Snapshot**: Before upgrading any workstation, `suite_updater` caches a **Last-Known-Good (LKG)** `.deb` and git commit snapshot in `/var/cache/fritshield-rollback/`.
2. **Post-Update Health Gate**: Immediately after updating, the node verifies Python module imports and `systemd` service continuity.
3. **Automatic Self-Rollback**: If the health gate fails, the workstation automatically restores its LKG snapshot on the spot and reports `health_gate_status: rolled_back`.
4. **1-Click Remote Ed25519 Rollback**: From the Host HUD, click **`Rollback LKG`** on any node card (or `node rollback <node_id>`). Unsigned rollback triggers are cryptographically rejected fail-closed.

---

### 7.5 BashCraft Ephemeral Pop-Up Remote Tunnel & One-Way File Drop

When automated triage isn't enough and you need hands-on access to a paired Linux workstation, open the **`BashCraft & Remote`** preset or click **`Pop-Up Tunnel`** on any workstation in the Fleet widget:

- **How It Works**: Staging a tunnel creates a gold Approval Card showing the exact target (`alice@192.0.2.25:22`) and lease TTL (`1–60` minutes, default `15m`). Approving prompts for **`pkexec`** and opens a standalone terminal window over **key-only LAN SSH** with every command recorded to the SHA-256 audit ledger.
- **Built-In Tunnel Commands (Inside the Pop-Up Window)**:

| Group | Command | Purpose |
|---|---|---|
| **Remote Execution** | `<any command>` | Run command on the remote workstation (audited). |
| | `:shell` / `:ssh` | Drop into a full interactive remote PTY shell (`exit` returns to tunnel). |
| | `:sudo <cmd>` | Run a privileged remote command with interactive PTY. |
| | `:kernel` / `:services` / `:audit` / `:net` / `:clam` / `:triage` | Instant remote diagnostic presets (also enrich `:ai` context). |
| **One-Way Transfer** | `:send [-r] [--resume] <local_path> [remote_dest]` | Send a Host file, folder, or multi-GB archive over the existing SSH tunnel (`:put` / `:upload` aliases; no wall-clock timeout). **Reverse `:get` / `:pull` / `:download` is strictly blocked.** |
| | `:lcd` / `:lpwd` / `:lls` | Change, print, or list your local Host directory for transfers. |
| **Local Host Tools** | `:local <cmd>` (or `!<cmd>`) | Run a local Host CLI command without leaving the tunnel window. |
| | `:unity <cmd>` / `:bc [tool]` | Run a local FritShield Unity CLI command or BashCraft tool. |
| | `:carrier [launch\|agy\|opencode]` | Inspect, switch, or launch your local AI carrier. |
| **AI Co-Pilot & Lease** | `:ai <question>` / `:run <n>` | Ask local AI using live tunnel + node context, then run numbered suggestion `#n`. |
| | `:user <usr>` / `:reconnect` / `:status` / `:history` | Switch SSH user, reconnect ControlMaster socket, inspect remaining TTL, or view history. |
| | `:revoke` / `:exit` | Immediately tear down the tunnel and revoke/close the lease. |

- **Drag & Drop File Transfer (Host → Node Only)**:
  - Available in **Command Center** (bottom of the Fleet card), **BashCraft & Remote**, and any **Node War Room**.
  - Drag a file or folder from your Linux file manager onto the dashed **`⇧`** dropzone (uses zero-copy local path resolution when available, or streams up to 2 GiB via browser staging; for multi-GB disk images, paste the local Host path directly).
  - Check **`Resumable multi-GB transfer`** (`rsync --partial`, no wall-clock timeout) for large backups.
  - Protected files (keys, `.env`, internal scripts) and mobile PWA devices are automatically excluded, and reverse **Node → Host** pulls are strictly forbidden.

---

### 7.6 MobileMan Phone Companion (LAN Direct & Optional WAN Read-Only)

Open the **`MobileMan & Reach`** preset (Host Edition only) to pair and manage phones:

- **LAN Direct Pairing (`:8791` HTTPS)**: Click **`Pair MobileMan Phone`** (or **`Generate LAN Pair QR`**) to generate a scannable SVG QR code. Mobile devices sign every request with a hardware-isolated WebCrypto Ed25519 / ECDSA P-256 keypair stored in IndexedDB and hold either:
  - `mobile_operator`: View fleet, chat, and issue 2-step confirmed commands.
  - `mobile_viewer`: Read-only telemetry, chat, and alerts.
- **Optional WAN Read-Only (`zone=wan`)**:
  1. Switch Reach Mode to **`LAN + WAN Read-Only (Single-Tenant HTTPS Relay)`**, enter your self-hosted HTTPS relay URL (and optional VAPID public key for generic wake-up notifications), and click **`Save Reach Config`**.
  2. Enter a Device ID (e.g., `phone-01`) and Friendly Label, then click **`Register Phone & Generate WAN QR`** to issue a one-time per-phone HMAC credential (saved `0600` on Host) and scan the QR code.
  3. Click **`Revoke`** next to any registered device to revoke its WAN access immediately.

---

## 8. Visual Symbols, Badges, Color Semantics & Keyboard Shortcuts

### 8.1 Symbols & Glyphs Decoder

| Symbol / Glyph | Where You See It | Exact Meaning |
|---|---|---|
| **`●`** *(glowing emerald circle)* | Top-left brand header | Loopback HUD server (`127.0.0.1:8797`) is live and responsive. |
| **`>_`** | Topbar & Stage buttons | Opens the **Program-Aware CLI Dropdown Console**. |
| **`▾`** / **`▴`** | CLI Console button | Dropdown drawer closed (`▾`) vs. open (`▴`). |
| **`⚙`** | `Model: <name> ⚙` button | Opens AI Model Selection, BYOK Key Vault & Third-Party Disclosure settings modal. |
| **`{ }`** | `{ } Blueprint JSON` button | Opens the live GenUI v2 Blueprint JSON Inspector & Editor. |
| **`?`** | `? Guide` button | Opens the in-HUD Quick Reference & Legend modal. |
| **`↓`** / **`↑`** | Live Vitals Bar `NET` | Network Receive/Download (`↓` RX) and Transmit/Upload (`↑` TX) in KB/s. |
| **`←`** / **`→`** | GenUI Studio header | Undo (`← Undo`) and Redo (`Redo →`) workspace layout changes. |
| **`4` / `6` / `12`** | Top-right of every GenUI card | Grid column width on the 12-column layout: `4` = 1/3 width, `6` = half width, `12` = full width. |
| **`×`** | Panel headers & Saved Views | Remove a panel from the active layout or delete a saved workspace. |
| **`⇧`** | File Drop card | Drag-and-drop target for one-way Host → Node SSH file/folder transfers. |
| **`*`** | Target selectors, CLI, C2 | Broadcast wildcard meaning **All Paired Nodes**. |
| **`@host` / `@all` / `@<node>`** | Fleet AI Chat Room | Direct mention routing a chat message to the Host AI, all online AIs, or a specific workstation AI. |
| **`/`** *(leading slash)* | Command Stage & CLI | Invokes a slash command (`/doctor`, `/fleet`, `/scan`, `/craft`, `/ui`) and triggers live slash autocomplete on the Stage. |
| **`\|`** *(vertical pipe)* | CLI Dropdown Console | Safe in-process output filter (`grep`, `head`, `tail`, `count`, `keys`) — never invokes a shell. |
| **`:`** *(leading colon)* | BashCraft Pop-Up Tunnel | Tunnel control or diagnostic directive (`:kernel`, `:services`, `:send`, `:sudo`, `:ai`, `:revoke`). |
| **`#N`** | Audit Ledger & Advice Queue | Sequential entry number (`#seq` in SHA-256 ledger, or 1-based pending advice index). |
| **`--`** | Vitals / Ledger / Tables | Value not yet sampled, not applicable, or waiting for connection. |

### 8.2 Status Pill & Color Meanings

| Color | Semantic Meaning Across the HUD | Examples |
|---|---|---|
| **Emerald (Green)** | Healthy, active, verified, safe positive action, or Host Edition | `HOST EDITION`, `ONLINE`, `LIVE`, `LIVE MESH`, `NORMAL`, `INTACT`, `Approve & Run`, `Active Tunnel` |
| **Cyan / Sky Blue** | Informational, Node Edition, read-only diagnostic, or GenUI control | `NODE EDITION`, `AUTO READ-ONLY`, `GENUI`, `STANDALONE`, `Ledger: INTACT`, `Human Chat` |
| **Gold (Amber)** | Caution, pending human review, elevated state, or privileged action | `EXPERIMENTAL`, `1-CLICK APPROVAL`, `ELEVATED`, `MUTATING`, `PKEXEC`, `WARN`, `Rollback LKG` |
| **Red** | Critical alert, failure, lockdown, revocation, or destructive cancellation | `CONTAINMENT`, `TAMPERED`, `OFFLINE/FAILED/MASKED`, `ALERT`, `Reject`, `Revoke` |
| **Muted Gray** | Inactive, zero alerts, offline, or neutral metadata | `0` alerts, `OFFLINE`, `SANDBOX`, legacy widget type tag |

### 8.3 Keyboard Shortcuts

| Shortcut | Context | Action |
|---|---|---|
| **`Ctrl+\``** *(Control + backtick)* | Anywhere in the HUD | Toggle the slide-down Program-Aware CLI Dropdown Console open/closed. |
| **`Shift+?`** *(Question mark)* | Anywhere (outside text inputs) | Toggle the docked **Interactive Guide & Coach Drawer** to the section matching your active workspace. |
| **`Tab`** | CLI Console input | Trigger or accept live context-aware autocomplete. |
| **`↑` / `↓`** | CLI Console input | Cycle through autocomplete suggestions (when open) or previous command history. |
| **`Ctrl+L`** | CLI Console input | Clear the CLI terminal display. |
| **`Esc`** | CLI Console / Stage autocomplete / Modals | Dismiss suggestions, close the CLI dropdown, or close an open modal. |
| **`Enter` / `Space`** | File Dropzone (when focused) | Open the file picker to select files for Host → Node transfer. |

---

## 9. Complete Acronym & Glossary Reference (A–Z)

| Term / Acronym | Expansion & Plain-English Meaning in FritShield Unity |
|---|---|
| **AI** | **Artificial Intelligence** — Local (FritShield Sniper / Ollama) or optional BYOK cloud models used for security triage, IT command crafting, and GenUI layout synthesis. |
| **APT** | **Advanced Package Tool** — Ubuntu/Debian's package manager used to install signed `fritshield-unity*.deb` packages. |
| **ARGV** | **Argument Vector** — Explicit list of program + arguments executed with `shell=False` so shell injection (`;`, `&&`, `` ` ``) is structurally impossible. |
| **AutoHeal** | FritShield's deterministic self-healing engine (`self_healer.py`) with service watchdogs, circuit breakers, and Golden-Master rollback. |
| **BashCraft** | FritShield's governed IT-carrier layer providing zero-shell diagnostics, the 3-Class IT Command Atlas, and ephemeral key-only LAN SSH pop-up tunnels. |
| **BRIDGE** | Read-only Host telemetry snapshot (`/run/sentinel-console-bridge/snapshot.json`) feeding live Sentinel Healer status, AI Advice, and Vault state into the HUD (`LIVE` vs. `STANDALONE`). |
| **BYOK** | **Bring Your Own Key** — Optional cloud AI mode where you supply your own Gemini, Claude, or OpenAI API key stored locally in a `0600` write-only vault. |
| **C2** | **Command & Control** — Host-to-Workstation administrative directives cryptographically signed with the Host's **Ed25519** private key (`ENFORCE_POSTURE`, `ATTEST_INTEGRITY`, `ROTATE_NODE_KEYS`, `PURGE_LOCAL_CONTEXT`, `UPDATE_NODE`, `ROLLBACK_NODE`, `QUARANTINE_NODE`). |
| **CA** | **Certificate Authority** — Local FritShield TLS CA used on port `:8791` for authenticated HTTPS between Host, Workstations, and MobileMan phones. |
| **CLI** | **Command-Line Interface** — Text command console built directly into the HUD (`Ctrl+\``) so you never need a raw terminal. |
| **CSP** | **Content Security Policy** — Browser security header blocking inline scripts and untrusted origins (`script-src 'self'; frame-ancestors 'none'`). |
| **CSRF** | **Cross-Site Request Forgery** — Attack blocked by loopback binding, Host/Origin validation, `SameSite=Strict` cookies, and `X-Unity-Token`. |
| **Ed25519** | Modern high-speed elliptic-curve digital signature scheme used to sign and verify all Host C2 directives, rollbacks, and workstation pairing pins. |
| **EDR** | **Endpoint Detection & Response** — Real-time kernel syscall (`auditd`) and filesystem (`inotify`) monitoring (`KernelShield EDR`). |
| **ELF** | **Executable and Linkable Format** — Standard Linux compiled binary format monitored in temp paths (`/tmp`, `/var/tmp`, `/dev/shm`). |
| **FIM** | **File Integrity Monitoring** — SHA-256 hash verification of critical config and persistence files against the Golden-Master Vault. |
| **Fritnet Hive** | Hub-and-Spoke multi-machine network connecting Host (`:8790`/`:8791`) and paired Workstation Nodes (`fritnet-client-ai`) + MobileMan phones. |
| **Game Mode** | The **Pause Monitoring** / **Resume Monitoring** toggle that temporarily pauses monitoring daemons during heavy gaming or workloads without uninstalling or altering boot configuration. |
| **GBNF** | **GGML Backus-Naur Form** — Formal grammar rules used by local Sniper runtimes to mathematically constrain LLM output to valid `fritshield_sniper_v1` JSON. |
| **GenUI** | **Generative User Interface** — Declarative JSON UI runtime (GenUI v2) that builds interactive panels, charts, forms, tables, and tabs on command with zero XSS risk. |
| **Golden-Master Vault** | Root-protected (`0600`) backup repository (`/var/lib/sentinel-healer/vault/`) of verified system config files used to auto-restore tampered configs. |
| **HID** | **Human Interface Device** — USB keyboards and mice snapshotted automatically before USBGuard enforcement so you never lock yourself out. |
| **HMAC** | **Hash-based Message Authentication Code** (HMAC-SHA256) — Per-node and per-phone shared secret authentication for Hive tasks and WAN requests. |
| **HUD** | **Heads-Up Display** — The FritShield Unity control center (`http://127.0.0.1:8797/`). |
| **IPC** | **Inter-Process Communication** — Local communication channels between system components (e.g., Unix sockets, shared `/dev/shm` files). |
| **JSON / JSONL** | **JavaScript Object Notation / JSON Lines** — Structured data formats used for GenUI blueprints and append-only audit ledgers (`unity_audit.jsonl`). |
| **KernelShield** | FritShield's kernel-level EDR engine combining Linux `auditd` syscall watches and pure-Python `inotify` real-time alerting. |
| **Knowledgebank** | Versioned collection of modular Linux security `SKILL.md` playbooks and 24-scenario grading drills baked into local AI models. |
| **KPI** | **Key Performance Indicator** — High-level metric tiles shown at the top of GenUI workspaces (`kpi_strip`). |
| **LAN** | **Local Area Network** — Your private local home or office network (never exposed to the public internet by default). |
| **LKG** | **Last-Known-Good** — Cached pre-upgrade `.deb` archive and git commit snapshot stored in `/var/cache/fritshield-rollback/` for automatic or 1-click rollback. |
| **LLM** | **Large Language Model** — Local or cloud AI model (e.g., `fritshield-sniper`, `qwen2.5`, `gemma4-fast`). |
| **LoRA** | **Low-Rank Adaptation** — Lightweight local fine-tuning method used by optional offline Sniper continual training. |
| **mDNS** | **Multicast DNS** (`.local` hostnames) — Zero-config LAN discovery letting Nodes locate the Host Hub or SSH targets like `workstation-01.local`. |
| **MobileMan** | FritShield's companion mobile PWA served from your Host over HTTPS (`:8791`) for LAN control and optional WAN Read-Only monitoring. |
| **PKEXEC** | **PolicyKit Execute** — Linux desktop graphical privilege-elevation prompt used instead of raw terminal `sudo` whenever a human-approved action requires root access. |
| **PTY** | **Pseudo-Terminal** — Interactive terminal session (used by `:shell` and `:sudo` inside a BashCraft Remote Tunnel). |
| **Pull-Only Boundary** | Security rule ensuring end-user installations can only pull signed updates and can never push, publish, or tamper with upstream repositories. |
| **PWA** | **Progressive Web App** — Installable mobile web app format used by MobileMan (zero internet dependency on LAN). |
| **QR** | **Quick Response Code** — Scannable 2D SVG barcode rendered directly in the HUD for 1-scan MobileMan phone pairing. |
| **RBAC** | **Role-Based Access Control** — Strict separation of permissions (`host` vs. `node`; `mobile_operator` vs. `mobile_viewer`). |
| **RX / TX** | **Receive / Transmit** — Network download (`↓` RX) and upload (`↑` TX) throughput shown in the Live Vitals Bar. |
| **SFT** | **Supervised Fine-Tuning** — Local training dataset generation from privacy-scrubbed HUD chat digests. |
| **SFTP** | **SSH File Transfer Protocol** — Encrypted file access used by WebShield to verify remote website roots without full shell access. |
| **SHA-256** | 256-bit cryptographic hash algorithm linking every audit ledger entry (`prev_hash` → `entry_hash`) and verifying file/vault integrity. |
| **Sniper** | FritShield's compact, strictly scoped local AI planner (`fritshield-sniper` / `fritshield-sniper-node`) that favors schema-valid precision and safe abstention over chatter. |
| **SSH** | **Secure Shell** — Key-only LAN remote protocol used by BashCraft ephemeral pop-up tunnels and one-way Host → Node file transfers. |
| **SVG** | **Scalable Vector Graphics** — Crisp pure-vector charts (sparklines, bars, donuts) and QR codes rendered safely inside the HUD. |
| **TTL** | **Time To Live** — Automatic expiration timer (e.g., 5 minutes for Approval Cards, 10 minutes for Pairing Keys, 1–60 minutes for BashCraft Tunnel leases). |
| **UFW** | **Uncomplicated Firewall** — Ubuntu/Debian default-deny host firewall monitored and verified by FritShield. |
| **USBGuard** | Linux USB peripheral authorization framework preventing rogue USB devices while protecting existing keyboard/mouse HIDs. |
| **VAPID** | **Voluntary Application Server Identification** — Optional Web Push key enabling generic wake-up notifications on MobileMan WAN phones. |
| **VRAM** | **Video RAM** — Dedicated GPU memory used for accelerated local AI inference on Tier-3 systems. |
| **WAL** | **Write-Ahead Logging** — Resilient SQLite journal mode used by workstation telemetry outboxes and C2 replay-protection nonce ledgers. |
| **WAN** | **Wide Area Network** — Off-LAN internet access (strictly opt-in and **Read-Only** for MobileMan via a single-tenant HTTPS relay). |
| **War Room** | A GenUI workspace synthesized for one specific paired workstation, combining live KPIs, AI Next Steps, a BashCraft Pop-Up Tunnel form, Drag-and-Drop File Transfer, and signed C2 directives. |
| **WebShield** | Host-only SFTP website integrity monitor (`website-sentinel-agent`) checking remote webroots against SHA-256 baselines. |
| **XSS** | **Cross-Site Scripting** — Web injection attack prevented structurally by GenUI v2's declarative JSON primitives and strict CSP headers. |

---

## 10. Safety Guardrails, Troubleshooting & FAQ

### Why did my request show a Gold Approval Card or ask for my desktop password (`pkexec`)?
Any action that modifies services, firewall/USBGuard rules, fleet posture, pairing credentials, updates/rollbacks, or remote SSH tunnels is classified as **`mutating`** or **`privileged`**. FritShield never lets an AI model or background process mutate your system silently — it shows you the exact command preview and waits for your explicit click (and `pkexec` password when root is needed).

### Why did the HUD say a command was blocked?
FritShield enforces five non-negotiable guardrails:
1. **Zero-Shell Guardrail**: Raw shell metacharacters (`$(...)`, `` ` ``, `&&`, `sudo `) are blocked in the CLI Console. Use built-in governed commands or `/craft <intent>` instead.
2. **Pull-Only Security Boundary**: Maintainer push/mirror/release actions and sensitive key/secret files are blocked in end-user installations.
3. **One-Way Tunnel Policy**: BashCraft tunnels strictly allow **Host → Node** transfers (`:send`). Reverse **Node → Host** pulls (`:get` / `:pull` / `:download`) are always blocked to protect the Host from a potentially compromised workstation.
4. **Role Isolation**: Host-only controls (C2, pairing key issuance, USBGuard mutations, WebShield, MobileMan WAN) are rejected on Node Edition.
5. **Sniper Scope Guard**: Off-topic trivia or creative-writing requests are declined so the local AI stays fast and focused on IT and cybersecurity.

### I opened `http://127.0.0.1:8797/` directly in a browser and got an Authentication Required notice. Why?
Because the HUD does not embed session tokens in plain HTML or URLs. Launch the HUD from your **Desktop icon** or run `fritshield-unity-ui` in a terminal so the automatic zero-argv `POST /auth/bootstrap` flow mints your private `HttpOnly` session cookie.

### Why does the Vitals Bar say `SNIPER AI: OFFLINE` or `BRIDGE: STANDALONE`?
- **`SNIPER AI: OFFLINE`**: Local Ollama (`127.0.0.1:11434`) is not running or not installed. Everything in the HUD continues working cleanly in **Deterministic ($0 / 0 MB)** mode, or start Ollama (`systemctl status ollama.service`) / open **`Model: ... ⚙`** to check installed models.
- **`BRIDGE: STANDALONE`**: The read-only Host telemetry snapshot (`/run/sentinel-console-bridge/snapshot.json`) isn't currently populated (normal on Workstation Nodes or if the Host bridge timer isn't active). Live CPU, RAM, Disk, Network, GPU, systemd services, and journald logs still stream directly from Unity's built-in telemetry collector.

### What should I do if the top-right pill says `Ledger: TAMPERED`?
Run `audit verify` in the CLI Console (`Ctrl+\``) to see the exact sequence number where the SHA-256 chain broke, inspect `audit tail 25`, and verify file permissions under `~/.local/state/fritshield-unity/` (or run `verify_ledger` on the Host to cross-check the Host Forensic Ledger).

### Why did a delegated node task return `rejected (workstation_throttled)`?
The target workstation's CPU utilization was above its idle protection threshold (>80%) when a routine delegated task arrived. Wait a moment for the workstation's load to settle and retry — or use high-priority C2/rollback directives when an urgent intervention is needed.

---

*For complete architecture details, installation options, and legal disclosures, see [README.md](../README.md), [LEGAL.md](../LEGAL.md), and [SECURITY.md](../SECURITY.md).*  
*Support & Contact: `fritbjorn@fritbjornlabs.com` | [https://fritbjornlabs.com](https://fritbjornlabs.com)*
