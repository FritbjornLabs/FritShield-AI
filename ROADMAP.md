# FritShield AI (Sentinel Stack) — Roadmap & Future Planning

This document tracks planned architectural explorations and future upgrades for **FritShield AI** (formerly Sentinel Stack), **FritShield HUD** (formerly Sentinel Console), and the broader Fritbjörn Labs suite.

---

## 1. General Self-Aware Admin & Autonomous Host-Control Agent
**Status:** Planned (Architecture & Safety Review)  
**Builds on:** `agent_hands.py` (`--telegram-admin` / `hands-tg`), `sentinel-healer`, `sentinel_modules`, `website-sentinel-agent`, and `sentinel-console`.

### Vision
Expand upon the Telegram Channel Admin architecture to build a **general-purpose, self-aware admin agent** that understands Sentinel Stack's own architecture, configuration, and live health—capable of intelligently managing itself and taking controlled, auditable operational control of the host computer (CLI, systemd services, security posture, and desktop GUI).

### Core Pillars to Examine
1. **Self-Knowledge & Introspection**
   - Structured awareness of Sentinel Stack's own components (`sentinel-healer`, `sentinel_modules`, `website-sentinel-agent`, `sentinel-console`, local Ollama models, `sentinel_config.json`, 3-layer sync status, and forensic ledger).
   - Ability to inspect, diagnose, and reason about its own state, drift, performance, and errors.
2. **Generalized Admin Engine (Beyond Telegram)**
   - Generalize the persistent watch, scheduling, and desktop-automation loop from `--telegram-admin` into a modular multi-task admin engine.
   - Support scheduled operations, reactive incident workflows, desktop GUI automation via `agent_hands.py`, and multi-channel operator communication.
3. **Host Computer Control & Governance Guardrails**
   - **Local-first AI ($0.00):** Prioritize local Ollama (`gemma4-fast` / `gemma4-smart`) for continuous availability, with fail-safe cloud escalation reserved for genuine ambiguity or high-severity security events.
   - **Tiered Autonomy:** Clear separation between autonomous observation/triage/containment and high-impact or irreversible system changes requiring explicit operator approval.
   - **Full Auditability & Kill-Switches:** Tamper-evident SHA-256 forensic ledger entries for every autonomous host action, combined with hard emergency stops (desktop corner failsafe, instant pause/disable switch, and operator-lockout prevention).
4. **Intelligent Self-Management & Safe Self-Improvement**
   - Controlled tuning of allowlists, rules, and monitoring thresholds.
   - Automated regression testing and 3-layer sync verification before promoting self-proposed changes, with clean rollback paths.

---

## 2. Suite Companion Note — MindHive Optional Drive Video/Audio Sync
**Status:** Future Upgrade (`mindhive-web`)

- Text and forensic briefing exports to Google Docs and Google Drive remain the lightweight default.
- Future upgrade under consideration: optional resumable Google Drive uploads for local IndexedDB video and audio recordings into a dedicated `MindHive/` Drive folder (with progress tracking and manual/Wi-Fi controls).

---

## 3. Custom Security-Specialized Local LM ("Sniper" Model)
**Status:** Future Exploration (Design & Base-Model Vetting — Not Active Yet)  
**Builds on:** `knowledgebank/`, `knowledge_gaps.jsonl`, `scripts/train_gemma_from_gaps.py`, `fritnet_host_hive.py` (`ollama_vs_deterministic_agreement`), and local Ollama (`Modelfile.gemma4-fast` / `Modelfile.gemma4-smart`).

### Vision
Maintain our own narrowly focused, security-hardened local language model family tuned specifically for Linux host defense, network security, ClamAV/EDR triage, and FritShield JSON schemas—operating like a **precision sniper rather than a general-purpose machine gun**. Baking domain rules and schema discipline directly into compact model weights reduces prompt bloat, speeds up local inference, and eliminates small-model contradictions (e.g., low-tier workstation models disagreeing with deterministic guardrails).

### Key Design & Safety Pillars
1. **Strict Base-Model Vetting (Do Not Inherit a Faulty Upstream Model)**
   - Before choosing any base checkpoint (e.g., Gemma, Qwen, or another open-weight base), run a formal candidate bake-off against our security drills and deterministic baseline.
   - Verify license compatibility, upstream provenance/weights integrity (SHA-256 / official safetensors), strict JSON adherence, prompt-injection resistance (`<UNTRUSTED_SYSTEM_LOGS>` / `<UNTRUSTED_REMOTE_DATA>`), and **safe abstention behavior** (refusing to guess when uncertain rather than hallucinating destructive commands).
2. **Curated Training Dataset from Verified Telemetry & Knowledge Gaps**
   - Build a clean, secret-redacted, versioned dataset from `knowledgebank/drills/`, vetted `knowledge_gaps.jsonl` resolutions, real false-positive vs. true-positive triage cases, and workstation contradiction logs.
   - Enforce human/automated dataset review before any training run so poisoned logs or bad verdicts can never enter training data.
3. **Lightweight LoRA / QLoRA Fine-Tuning & GGUF Packaging**
   - Train modular LoRA/QLoRA adapters (reproducible runs on modest or on-demand GPU compute) and export quantized **GGUF** artifacts for local Ollama deployment.
   - Maintain a two-tier family: a Host coordinator checkpoint (replacing/augmenting `gemma4-fast` / `gemma4-smart`) and a compact workstation sibling for low-RAM/CPU nodes.
4. **Hard Promotion Gates & Shadow-Mode Rollout**
   - Every candidate checkpoint must pass 100% of `linux_triage_drills.json`, zero validator-blocked hallucinations, zero unsafe command emissions, and a minimum `ollama_vs_deterministic_agreement` threshold.
   - Run new checkpoints in shadow/comparison mode before promoting them to active triage, with pinned previous GGUF versions for instant rollback.

---

## 4. FritShield Unity — Unified Self-Ordering All-in-One Installation
**Status:** Future Exploration (Packaging & Turnkey Architecture — Not Active Yet)  
**Builds on:** `install.sh`, `bootstrap.sh`, `scripts/post-install-check.sh`, `fritshield-net`, `sentinel-console`, and Section 3 (Custom Local LM).

### Vision
Create **FritShield Unity**—a single, unified orchestrator and package that eliminates fragmented modular multi-step installations so a fresh Linux machine (or disaster-recovery rebuild) **unfolds the entire FritShield suite automatically in the exact proper dependency order** on its own, ending with a clean self-verified baseline.

### Ordered Self-Unfolding Deployment Pipeline
1. **Stage 1 — Network, IPv4/DNS & Pre-Flight Hygiene**
   - Validate connectivity, guard against broken ISP IPv6 routes / link-local IPv6 DNS stalls, verify repository ownership, and resolve target user/home context cleanly whether invoked interactively or via `pkexec`.
2. **Stage 2 — Managed SSH Bastion & Lockout-Safe USBGuard**
   - Install and harden `openssh-server` (key-only auth, LAN-scoped UFW rules, golden-master vaulting of `/etc/ssh/sshd_config`).
   - Install `usbguard` with mandatory **lockout-safe bootstrap** (snapshot currently attached keyboard, mouse, and internal hubs without brittle `via-port` rules before enabling enforcement, synced with `sentinel_config.json`).
3. **Stage 3 — Local AI Runtime & Custom Security LM (Section 3)**
   - Provision the local AI runtime (Ollama + GPU driver awareness) and deploy our vetted, security-specialized local models (`gemma4-fast` / `gemma4-smart` or custom fine-tuned GGUF checkpoints).
4. **Stage 4 — Core FritShield Host Suite & Defenses**
   - Install and wire up `sentinel-healer.service`, Kernel EDR (`auditd` + `inotify`), ClamAV (`clamav-daemon` + `freshclam`), FritNet Host Hive (`:8790` + Ed25519 C2 keys + peer tokens), `fritshield-updater.service`, and `website-sentinel.timer`.
5. **Stage 5 — FritShield HUD & Read-Only Root Bridge**
   - Install `sentinel-console.service` (`127.0.0.1:8787`, `NoNewPrivileges=false` so `pkexec` Command Deck controls work out of the box) and `sentinel-console-bridge.timer`.
6. **Stage 6 — Automated Post-Install Verification Gate & Baseline Seal**
   - Automatically run `scripts/post-install-check.sh` as the final stage (batching any remaining fixes into a single `pkexec` prompt if needed), lock in the Golden-Master Vault SHA-256 baseline, and verify `ALL IN SYNC` across Local, Live System, Website Mirror, and GitHub.

---

## 5. Retired / Archived Projects
- **`fritshield-vpn` (`FritbjornLabs/FritShield-VPN`):** **Retired / Archived (Read-Only on GitHub as of December 15, 2026).** No longer actively maintained or bundled in the FritShield suite; LAN/mDNS auto-discovery and `fritshield-net` handle local network security without requiring a separate VPN package.

---

## 6. BashCraft Expansions
- **Integrated Remote Terminal & Admin Intervention:** *(Implemented — BashCraft v0.2.0 + FritShield Unity)*
  - Enables an authenticated Host operator (from FritShield Unity HUD, Unity CLI `bashcraft remote <node>`, or BashCraft CLI `bashcraft remote <node>`) to open an ephemeral, time-boxed (1–60m) key-only LAN SSH terminal or run an audited recovery command to a paired node when AI/automated recovery fails, eliminating the need to physically walk to the machine.
  - **Guardrails:** Strictly human-operator approved (never AI-autonomous), gated behind top-bar Unity Approval + `pkexec` password prompt, restricted to key-only LAN/mDNS SSH (`PubkeyAuthentication=yes`, `PasswordAuthentication=no`), auto-resolving node `peer_ip` from the live Hive snapshot, revocable anytime, and logged to a SHA-256 hash-chained audit ledger (`remote_admin_ledger.jsonl` + Unity audit).
