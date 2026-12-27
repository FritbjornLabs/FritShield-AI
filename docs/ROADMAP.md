# FritShield Unity / Sentinel Stack Roadmap

> **Note:** Items listed here are specification-only proposals for future planning. They do not represent currently deployed production behavior.

---

### Roadmap Item: Hive Compute Routing & Resource Telemetry

**Objective:** Enable lightweight client nodes (e.g., dual-core `qwen2.5` nodes) to share processing load by offloading heavy AI inference tasks to the Hive Host or idle higher-tier peer nodes (e.g., `gemma4` nodes) over the local LAN (`192.168.50.0/24`), without using brittle model sharding.

**Phase 1: Heartbeat Telemetry Extension (`fritnet-client-ai.service`)**
* Extend the existing `c2_poll` heartbeat payload sent to `http://192.168.50.10:8790` with a `compute_profile` JSON object reporting: `hardware_tier`, `model_loaded`, `cpu_load_1m`, `ram_available_mb`, `gpu_vram_free_mb`, `queue_depth`, and `accepts_offload` (boolean).
* Reuse existing Hive authentication tokens; do not trigger `/hive/v1/pair`.
* Host-side (`fritnet_hive.py`) caches the latest `compute_profile` per node ID in memory with a 60-second staleness TTL and exposes it to `FritShield-HUD`.

**Phase 2: Authenticated Inference Proxy (`fritnet_hive.py` Host)**
* Add endpoint `POST /hive/v1/inference/offload` authenticated via existing Hive bearer tokens and/or Ed25519 signatures.
* Request payload includes `request_id`, `source_node_id`, `required_tier`, `task_type`, `prompt`, and `timeout_sec`.
* Routing logic: attempt execution on the Hive Host first if below CPU/queue thresholds; otherwise route to an online peer with `accepts_offload: true`, matching `hardware_tier`, and fresh telemetry.
* If no node has capacity, immediately return `HTTP 503` with `{"fallback": "local"}` so clients do not hang.
* Enforce strict structured JSON output validation before returning results.

**Phase 3: Client-Side Offload & Fallback (`fritnet-client-ai.service`)**
* Trigger offload when a task requires `gemma4`-tier reasoning or when local CPU/queue exceeds safe thresholds.
* Wrap offload calls in a strict 5–10 second timeout.
* On timeout, network error, or `HTTP 503`, fall back to local `qwen2.5` or deterministic rules and queue unresolved heavy tasks in the local SQLite outbox for retry.

**Hardening & Constraints**
* Keep Host and Hive Node roles mutually exclusive in the unified installer (client nodes must never enable `fritnet-host-hive.service`).
* Restrict `/hive/v1/inference/offload` via existing UFW rules to `192.168.50.0/24`.
* Offloaded inference must be strictly read-only analysis returning JSON; executing peers must never gain shell (`pkexec`) or command rights over the requesting node.
* Keep `c2_poll_ok: true` token persistence intact.

**Acceptance Criteria (for future implementation)**
1. `FritShield-HUD` displays live CPU, available RAM, and model tier for each connected node.
2. A test request from a client node (`qwen2.5`) is processed by the Host's `gemma4` instance without re-pairing.
3. Stopping the Host service causes client nodes to fall back cleanly to local execution within 10 seconds with no hung threads.
