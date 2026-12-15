# Persistent Host <-> Workstation AI Collaboration & `FritShield-HUD` Architecture

## Overview

Fritnet's Two-Tier Native AI Hive connects edge workstations (`fritnet-client-ai`) with the central Host Hive (`fritnet-host-hive`) over an authenticated LAN/VPN transport (`fritnet_transport.py`), surfacing structured peer intelligence and ClamAV results to the local-only `FritShield-HUD` (`sentinel-console`).

This architecture rests on **five pillars**:

---

## Pillar 1: 1:1 `knowledgebank/` Mirroring (Host <-> Workstations)

- **Canonical Source of Truth**: `~/sentinel-stack/knowledgebank/`.
- **Workstation Skill Definitions**: Compact Markdown skills with YAML-like frontmatter under `knowledgebank/workstation_skills/<skill_id>/SKILL.md` across four shared domains (`WORKSTATION_SKILL_IDS`):
  1. `telemetry_triage` (`TT-01..TT-04`): Noise filtering (`apt`, `dpkg`, `clamav`, `__pycache__`), temp-dir normalization, and `ai_report` JSON schema rules.
  2. `threat_indicators` (`TI-01..TI-05`): High-entropy ELF binaries (`>= 7.2`), unsigned temp scripts (`/tmp`, `/var/tmp`, `/dev/shm`), `memfd:` execution, suspicious hashes, anomalous outbound C2 sockets, auth failure spikes, and USB peripheral deltas.
  3. `service_health` (`SH-01..SH-03`): Defensive daemon monitoring (`ufw`, `auditd`, `ollama`, `tailscaled`, `clamav-freshclam`, `fritshield-updater`), DNS resolver integrity, and version drift.
  4. `containment_criteria` (`CC-01..CC-04`): `NORMAL` / `ELEVATED` / `CONTAINMENT` transitions, read-only audit lock, 5-command C2 allowlist, and `clam_scan` vs `ENFORCE_POSTURE` escalation boundaries.
- **1:1 Deployment**:
  - `install.sh` copies `knowledgebank/` to `/opt/sentinel-healer/knowledgebank/` on the Host.
  - `install-client.sh` mirrors `knowledgebank/` to `/opt/sentinel-healer/knowledgebank/` on workstations.
  - `updater/suite_updater.py` (`_default_reconciler`) syncs `knowledgebank/` alongside `sentinel_modules`, `client`, and `updater` with safe read-only permissions (`0755` directories, `0644` files) so unprivileged service accounts can read the mirrored `SKILL.md` packs without symlink traversal.

---

## Pillar 2: Tier-Aware Prompt Budgeting

Workstations vary from constrained 2-core laptops (`Tier 1`) to multi-core/GPU nodes (`Tier 2`/`Tier 3`) and deterministic containment fallback (`Tier 0`):

- **Token Estimator (`estimate_token_count`)**: Deterministic stdlib token budget estimator (`max(1, ceil(max(len(text)/4.0, len(words)*1.35)))`).
- **Tier-1 (`qwen2.5:0.5b`, `num_ctx: 1024`)**:
  - `build_workstation_skill_block(tier=1)` synthesizes a compact digest from `tier1_digest` frontmatter strictly capped at `<= 250` tokens (`<= 900` chars).
  - Telemetry is wrapped via `wrap_untrusted_logs(..., max_chars=900)` with `escalated_events[:8]`, `software_version`, and compact `sec_telemetry` (`posture_state`, `exposed_ports_count`, `auth_failures_5m`, `new_usb_devices`, `last_clam_status`).
  - Fits system prompt + telemetry + JSON output inside `num_ctx=1024` without context-window truncation.
- **Tier-2 (`gemma4-fast`, `num_ctx: 2048`) & Tier-3 / Host (`gemma4-smart`, `num_ctx: 8192`)**:
  - Receive full `SKILL.md` rules (`max_chars=6000` for Tier-2, `12000` for Tier-3/Host) and `max_chars=2400` telemetry windows using identical rule IDs (`TT-*`, `TI-*`, `SH-*`, `CC-*`).
- **Tier-0 (`deterministic_only`) & Containment (`audit_lock=True`)**:
  - Skips Ollama and deterministically synthesizes `ai_report` via `_synthesize_deterministic_ai_report()` with matching `SKILL.md` rule IDs and findings.
- **Partial-JSON Resilience**: If Ollama returns partial JSON (e.g., `attestation_score`, `risk_level`, `summary`), `FritnetClientAI.prepare_connection_handshake()` preserves `inference_mode="ollama"` and backfills missing `skill_refs`, `findings`, and `peer_questions` from deterministic synthesis.

---

## Pillar 3: Extensible Signed `ai_report` & `host_ai_advisory` Protocol

### Workstation -> Host: `ai_report` inside `client_telemetry_digest`

- Normalized via `normalize_ai_report()` and validated via `validate_ai_report()` (`ALLOWED_RISK_LEVELS`, `MAX_AI_FINDINGS=20`, `MAX_PEER_QUESTIONS=8`, `MAX_SKILL_REFS=32`).
- Extensible dict schema: core fields (`risk_level`, `summary`, `skill_refs`, `findings`, `peer_questions`) are strictly validated while allowing forward-compatible extension keys (`inference_mode`, `model`, `confidence`).
- Secrets are redacted via `redact_secrets_in_obj()` before signing with per-node HMAC-SHA256 (`sign_hive_payload()`).

### Host -> Workstation: `host_ai_advisory`

- Constructed by `build_host_ai_advisory()` and validated by `validate_host_ai_advisory()`.
- **Dual Cryptographic Envelope**:
  - **HMAC-SHA256 (`signature`)**: Per-node `0600` token authentication for Hive transport.
  - **Ed25519 (`ed25519_signature`)**: Domain-separated with `CANONICAL_DOMAIN_AI_ADVISORY = b"FRITSHIELD_AI_ADVISORY_V1\x00"` using `HostC2Signer.sign_ai_advisory()` over aligned canonical JSON (`exclude_keys=("signature", "ed25519_signature")`, `allow_nan=False`, `ensure_ascii=False`, `sort_keys=True`, `separators=(",", ":")`).
- **Fail-Closed Client Verification (`verify_host_ai_advisory` & `FritnetClientAI.apply_host_ai_advisory`)**:
  - Enforces schema validation, `expected_node_id` and `expected_digest_id` binding, `epoch` freshness/clock-skew bounds, dual-token HMAC verification, and Ed25519 verification against pinned `host_pubkey.ed25519` (preventing signature-stripping downgrade attacks whenever `c2_verifier` is configured, `ed25519_signature` is present, or `recommended_c2_action` is non-null).
  - Rejected advisories are never trusted and are logged to the tamper-evident `OutboxStore` hash chain as `INVALID_HOST_AI_ADVISORY`.
- **Strict Command Allowlists**:
  - `recommended_tasks` entries MUST belong to `ALLOWED_TASK_TYPES`.
  - `recommended_c2_action` MUST be `None` or strictly in `ALLOWED_C2_ACTIONS` (`ENFORCE_POSTURE`, `QUARANTINE_NODE`, `ATTEST_INTEGRITY`, `ROTATE_NODE_KEYS`, `PURGE_LOCAL_CONTEXT`), and any C2 state transition is still issued as a separate Ed25519-signed `C2DirectiveEnvelope` through `issue_c2_directive()` -> `/hive/v1/c2/poll` -> `WorkstationC2Verifier` -> `C2CommandDispatcher`.

---

## Pillar 4: Cross-Peer Correlation & Host AI (`gemma4-smart`) Orchestration

- **Thread-Safe State & Non-Blocking Inference**: `FritnetHostHive` protects shared state (`nodes`, `tasks`, `ai_advisories`, `peer_clam_results`, `last_advisories_by_node`, `_indicator_to_nodes`) with `self._state_lock = threading.RLock()`, and **never** holds `_state_lock` across `ai_evaluator` or loopback Ollama HTTP calls (`host_ai_timeout_sec` clamped to `1.0..60.0`s, default `15.0`s, guarded by non-blocking `_host_ollama_lock`).
- **Cross-Peer Correlation**: `ingest_client_digest()` correlates `sha256`, `remote_ip`, and `ai_report.findings[].indicator` (`_indicator_to_nodes` emitting `cross_node_ai_indicator_correlation` alerts), as well as high/critical risk levels and non-baseline `skill_refs` across connected peers.
- **Red-Flag Ordering & Cooldown**: `auto_clam_on_redflag` runs **before** `evaluate_peer_ai_report()`, updating `_last_node_clam_epoch[nid]` (120s cooldown) so AI recommendations never suppress or duplicate red-flag ClamAV scans.
- **Targeted Rejection Preservation**: `submit_task_result()` records terminal `status="rejected"` without stripping `assigned_to` or re-queuing for `clam_scan`, `containment_audit_lock`, or targeted tasks.

---

## Pillar 5: Running Activity Report Stream & `FritShield-HUD` Surfacing

- **Structured Stream Logging**:
  - `FritnetHiveServer` `/hive/v1/handshake` emits `[fritnet-host-hive] [HANDSHAKE] ...` and sanitized single-line `[fritnet-host-hive] [AI_REPORT] node=... risk=... verdict=... skills=... questions=... summary=...`.
  - `/hive/v1/tasks/result` (for `clam_scan`) and `fritnet_hive.py` (for host scans) emit `[fritnet-host-hive] [CLAM_RESULT] node=... status=... scanner=... infected=... quarantined=... paths=...`.
- **Zero-Touch HUD Snapshot (`hive_snapshot.json`)**:
  - `FritnetHostHive.build_hud_snapshot()` exports per-node `ai_report`, `host_ai_advisory`, and `last_clam_result`, plus top-level `ai_advisories` and `peer_clam_results` ring buffers.
  - `sentinel-console` (`FritShield-HUD`, 100% Python stdlib, strictly loopback `127.0.0.1:8787`) reads `hive_snapshot.json` and `journalctl` read-only, classifying `[AI_REPORT]` and `[CLAM_RESULT]` into `source="fritnet-hive"` / `category="hive"` events and rendering peer AI & ClamAV status in the HUD without importing `sentinel_modules` or mutating `sentinel-stack` state.
