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
