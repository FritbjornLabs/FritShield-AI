# FritShield / Fritnet Control-Plane Hardening — Security Audit Summary (R4)

## 1. Threat Model & Trust Boundaries (R1, R2, R3)

### R1: Asymmetric Control-Plane Authentication & Replay Resistance
- **Trust Boundary**: Central Hive Host (`fritnet-host-hive`) → 64-bit Ubuntu Workstations (`fritnet-client-ai`) over `/hive/v1/c2/*` or local `hive_commands.db` IPC.
- **Asymmetric Separation**: Host → Workstation C2 directives (`c2_directive`), heartbeat acknowledgments (`c2_heartbeat_ack`), and quorum responses (`c2_quorum_response`) are Ed25519-signed by the Host private key (`/etc/fritshield/host_privkey.ed25519`, `0600 root:root`) and verified on workstations against a read-only pinned Host public key (`/etc/fritshield/host_pubkey.ed25519`, `0644 root:fritshield`, loaded with `O_NOFOLLOW` and `st_mode & 0o022 == 0`). Workstation → Host messages (`c2_poll_request`, `c2_ack`, `c2_quorum_request`) remain authenticated with per-node HMAC-SHA256 tokens stored at `/var/lib/fritshield/node.token` (`0600 fritshield:fritshield`, covered by `StateDirectory=fritshield` and `ReadWritePaths=/var/lib/fritshield /run/fritshield`, keeping `/etc/fritshield` read-only to `fritshield`; `install-client.sh` migrates legacy `/etc/fritshield/node.token` and `~/.config/fritshield-net/node.token` automatically), supporting active + pending dual-token grace during rotation.
- **Canonical Serialization & Replay Defense**: All signed payloads use domain-separated NUL-terminated tags (`FRITSHIELD_C2_V1`, `FRITSHIELD_HEARTBEAT_V1`, `FRITSHIELD_QUORUM_V1`, `FRITSHIELD_KEY_ROTATE_POP_V1`, `FRITSHIELD_C2_POLL_V1`, `FRITSHIELD_C2_ACK_V1`, `FRITSHIELD_QUORUM_REQ_V1`), strict Pydantic v2 models (`extra="forbid"`, strict `int`/`bool` typing, 65,536-byte cap), `±30s` clock skew / TTL checks, and atomic SQLite WAL replay protection (`/var/lib/fritshield/nonce_ledger.db`, `seen_nonces` checked via `BEGIN IMMEDIATE` only after signature verification).
- **Allowlisted Dispatch & Key Rotation**: `C2CommandDispatcher` maps exclusively to 5 pure-Python handlers (`ENFORCE_POSTURE`, `QUARANTINE_NODE`, `ATTEST_INTEGRITY`, `ROTATE_NODE_KEYS`, `PURGE_LOCAL_CONTEXT`) with zero `shell=True`, `os.system`, `eval`, or `exec`. `ATTEST_INTEGRITY` enforces symlink rejection and `realpath` containment under approved prefixes. `ROTATE_NODE_KEYS` supports X25519+HKDF-SHA256+AES-256-GCM sealed `node_hmac` rotation and PoP-verified `host_ed25519` promotion via root-owned `fritshield-key-promote`.

### R2: Collective Breach Fallback State Machine & Forensic Preservation
- **Posture State Machine (`CollectiveBreachStateMachine`)**: Persists `posture_state.json` (`0600`) and `/run/fritshield/containment.lock` (`0644`). Startup reconciliation (`reconcile_startup()`) fails closed into `CONTAINMENT` on corrupt or symlinked `posture_state.json` and re-arms kernel/AI/outbox isolation on reboot.
- **Triggers & Quorum**: Supports `NORMAL → ELEVATED → CONTAINMENT` dead-man's switch (`elevate_on_missed_heartbeat=True`, `N=3` missed heartbeats, `arm_rollback=False`), Host `BROADCAST` breach alerts, and local high-confidence triggers (`INVALID_SIGNATURE_FLOOD`, `HASH_DRIFT`, `LOCAL_PRIVESC_INDICATOR`) gated on Ed25519-signed Host `QuorumCheckResponse` (failing closed on timeout/invalid signature/stale nonce/confirmed breach). Exiting `CONTAINMENT` never occurs automatically on heartbeat resumption and requires an explicit signed Host `ENFORCE_POSTURE` directive.
- **Containment Degradation & Forensics**: Entering `CONTAINMENT` locks `FritnetClientAI` to `deterministic_only` (`audit_lock=True`, rejecting mutating tasks), suspends `agent_hands.py` at 4 checkpoints (`run_mission` entry, loop top before Telegram pre-step guard, `_execute_telegram_post()`, and pre-tool execution) via symlink-safe fail-closed `is_containment_locked()`, and switches `OutboxStore` (`WAL`, `synchronous=FULL`) to containment mode with SHA-256 `prev_hash`-chained `forensic_events`, disabling pruning and flushing `priority=1` alerts to Host `ForensicLedger` via `/hive/v1/c2/ack`.

### R3: Least-Privilege Service Isolation & `nftables` Containment
- **`table inet fritshield_lockdown`**: Strictly isolated to `table inet fritshield_lockdown` (`policy drop` on input/output, loopback allowed, `ct state established,related` scoped exclusively to Hive Host IP + deduplicated `{ssh_port, hive_port}`, lateral RFC1918/CGNAT/ULA/link-local drops, IPv6 NDP allowance, optional VPN underlay peer/port allowance, and hostless fail-closed mode). Existing `ufw`/`filter`/`nat` tables are untouched.
- **Unprivileged Execution (`fritshield` user)**: `fritnet-client-ai.service` runs as `User=fritshield`, `Group=fritshield` with `ProtectSystem=strict`, `ProtectHome=read-only`, `PrivateTmp=true`, `ReadWritePaths=/var/lib/fritshield /run/fritshield`, and `NoNewPrivileges=false` / `RestrictSUIDSGID=no` solely so `sudo -n` can invoke the two strict scalar-validated root helpers (`/usr/local/libexec/fritshield-nft-lockdown` and `/usr/local/libexec/fritshield-key-promote`) and restart `fritnet-client-ai.service`.

---

## 2. Exact `sudoers` Policy (`config/sudoers.d/fritshield-c2`)

Installed at `/etc/sudoers.d/fritshield-c2` (`0440 root:root`):

```sudoers
# FritShield C2 least-privilege sudoers rules (Ubuntu / sudo-rs compatible)
fritshield ALL=(root) NOPASSWD: /usr/local/libexec/fritshield-nft-lockdown apply *
fritshield ALL=(root) NOPASSWD: /usr/local/libexec/fritshield-nft-lockdown check *
fritshield ALL=(root) NOPASSWD: /usr/local/libexec/fritshield-nft-lockdown remove
fritshield ALL=(root) NOPASSWD: /usr/local/libexec/fritshield-nft-lockdown status
fritshield ALL=(root) NOPASSWD: /usr/local/libexec/fritshield-key-promote *
fritshield ALL=(root) NOPASSWD: /usr/bin/systemctl restart --no-block fritnet-client-ai.service
fritshield ALL=(root) NOPASSWD: /usr/bin/systemctl is-active fritnet-client-ai.service
```

- **Ubuntu `visudo-rs` note**: Ubuntu 26.04 ships `visudo-rs 0.2.13` (`sudo-rs`), which rejects legacy `Defaults:fritshield !requiretty`. Omitting `!requiretty` is compatible with `sudo-rs` non-interactive service execution and passes `/usr/sbin/visudo -cf` (`parsed OK`).
- **Helper guards**:
  - `/usr/local/libexec/fritshield-nft-lockdown` (`0755 root:root`) strictly validates scalar CLI arguments (`apply|check <host_ip_or_NONE> <ssh_port> <hive_port> [underlay_csv]`, `remove`, `status`), writes the rendered ruleset to a root-owned `0700` temp directory (`0600`, `O_NOFOLLOW`), runs `/usr/sbin/nft -c -f <tmp>` before `/usr/sbin/nft -f <tmp>`, and grants zero direct `nft` wildcard access.
  - `/usr/local/libexec/fritshield-key-promote` (`0755 root:root`) forbids `--pubkey-path` / `--pending-path` overrides whenever `SUDO_UID` or `SUDO_USER` is set, independently re-verifying the staged `propose` directive, Proof-of-Possession signature, and `commit` directive as root before atomically replacing `/etc/fritshield/host_pubkey.ed25519`.
  - No `fritshield-updater.service` restart privilege or `systemctl *` wildcard is granted.

---

## 3. Repository File Inventory (`git status --short`)

### Created Files
- `sentinel_modules/c2_protocol.py` — Ed25519/X25519/HKDF/AES-GCM cryptography, strict Pydantic v2 C2 schemas, domain-separated canonical signing, `HostC2Signer`, `WorkstationC2Verifier`, `NonceLedger`.
- `sentinel_modules/nftables_containment.py` — `NftablesContainmentManager` (`table inet fritshield_lockdown` rendering, `--dry-run`, `nft -c` pre-check, idempotent removal, online-only rollback timer).
- `sentinel_modules/breach_state_machine.py` — `CollectiveBreachStateMachine` and 5-action pure-Python `C2CommandDispatcher`.
- `scripts/fritshield-nft-lockdown` — Root-owned scalar-validated `nftables` helper.
- `scripts/fritshield-key-promote` — Root-owned `host_ed25519` key rotation verification/promotion helper.
- `config/sudoers.d/fritshield-c2` — Least-privilege `sudoers` policy for `fritshield`.
- `tests/test_c2_envelope_and_nonce.py` — Unit tests (8 tests) for C2 schemas, Ed25519/X25519 crypto, pinned pubkey checks, and SQLite nonce replay ledger.
- `tests/test_nftables_containment_and_privilege.py` — Unit tests (7 tests; 1 root-only `nft -c` conditional) for `nftables` ruleset rendering, `--dry-run`/`nft -c`, rollback separation, `fritshield-nft-lockdown` CLI validation, and `sudoers` / `visudo -cf` checks.
- `tests/test_breach_state_machine_and_outbox.py` — Unit tests (10 tests) for `OutboxStore` WAL hash-chain/tamper detection, `agent_hands` 4-point containment lock, `CollectiveBreachStateMachine` (including fail-closed `verifier=None` quorum check), `C2CommandDispatcher`, and `fritshield-key-promote` (including signed timestamp expiry enforcement).
- `tests/test_c2_integration.py` — End-to-end HTTP integration tests (8 tests) covering `FritnetHiveServer`, `FritnetHostHive`, `FritnetClientAI`, `run_client_sync_cycle`, malformed directive sanitization, `fritnet_hive.py` CLI fail-closed startup, and systemd/installer checks.
- `tests/test_c2_challenger_regressions.py` — Gate 2 challenger regression tests (5 tests) covering symlinked `containment.lock` resilience, `OutboxStore` prune hash-chain continuity, non-finite rollback timeout rejection, concurrent multi-instance `NonceLedger` race, and forged `/hive/v1/c2/quorum_check` response rejection.
- `docs/SECURITY_AUDIT_SUMMARY.md` — This R4 security audit summary.

### Modified Files
- `requirements.txt` — Added `cryptography>=42.0.0,<52.0.0`.
- `client/outbox.py` — Enabled SQLite WAL mode (`synchronous=FULL`), append-only SHA-256 hash-chained `forensic_events`, `verify_forensic_chain()`, `set_containment_mode()`, `pending_breach_alerts()`, `mark_forensic_delivered()`.
- `agent_hands.py` — Added symlink-safe fail-closed `is_containment_locked()` and 4-point suspension checks (`run_mission` entry, loop top prior to Telegram pre-step guard, `_execute_telegram_post()`, and pre-tool execution).
- `sentinel_modules/fritnet_client_ai.py` — Wired `c2_dispatcher`, `state_machine`, `outbox_store`, dual-token grace, `set_audit_lock()`, `ProtectHome=read-only` `suite_update` skip handling, and C2 poll/ack/quorum helpers.
- `sentinel_modules/fritnet_host_hive.py` — Wired `HostC2Signer`, `issue_c2_directive`, `issue_broadcast_breach_alert`, `initiate_c2_key_rotation`, `c2_directives` SQLite IPC (`enqueue_local_c2_directive`/`drain_local_c2_directives`), `handle_c2_poll`, `handle_c2_ack`, `handle_quorum_check`, dual-token grace, and HUD posture snapshot fields.
- `sentinel_modules/fritnet_transport.py` — Added `/hive/v1/c2/poll`, `/hive/v1/c2/ack`, and `/hive/v1/c2/quorum_check` HTTP endpoints and integrated C2 polling, dead-man's switch ticks, and `forensic_alerts` flush into `run_client_sync_cycle()`.
- `fritnet_hive.py` — Added `--outbox-db`, `--quarantine-dir`, `--host-pubkey`, `--nonce-db`, `--posture-state`, `--containment-lock`, `--host-ip`, `--ssh-port`, `--hive-port` to `client`; `--c2-privkey` to `host`; and `init-c2-keys` / `push-c2` CLI subcommands.
- `systemd/fritnet-client-ai.service` — Hardened client system unit running as `User=fritshield` / `Group=fritshield` with `--token-path /var/lib/fritshield/node.token`, `ProtectSystem=strict`, `ProtectHome=read-only`, `ReadWritePaths=/var/lib/fritshield /run/fritshield`, and `NoNewPrivileges=false` / `RestrictSUIDSGID=no` for scoped `sudo`.
- `systemd/fritnet-host-hive.service` — Added `/etc/fritshield` to `ReadWritePaths`.
- `install-client.sh` — Provisioned `fritshield` user/group, `/etc/fritshield`, `/var/lib/fritshield`, `/run/fritshield`, `python3-cryptography`, `/usr/local/libexec/fritshield-*`, `visudo -cf`-checked `/etc/sudoers.d/fritshield-c2`, `0600` `/var/lib/fritshield/node.token` (migrating legacy `/etc/fritshield/node.token` and `~/.config/fritshield-net/node.token`), and hardened `fritnet-client-ai.service`.
- `install.sh` — Added `python3-cryptography` package installation and `/etc/fritshield` host provisioning (`0750`, `root:fritshield` when group exists).

---

## 4. Manual Verification Commands

```bash
# 1. Full automated test suite & static security gate (non-destructive)
/opt/sentinel-healer/venv/bin/python3 -m unittest tests/test_c2_envelope_and_nonce.py tests/test_breach_state_machine_and_outbox.py tests/test_nftables_containment_and_privilege.py tests/test_c2_integration.py tests/test_c2_challenger_regressions.py tests/test_security_audit_f01_f05.py -v
./scripts/pre_deploy_sec_scan.sh .

# 2. Validate sudoers policy syntax (non-destructive)
/usr/sbin/visudo -cf /path/to/sentinel-stack/config/sudoers.d/fritshield-c2

# 3. Validate nftables lockdown ruleset syntax (requires root / CAP_NET_ADMIN)
pkexec /path/to/sentinel-stack/scripts/fritshield-nft-lockdown check 192.0.2.10 22 8790

# 4. Dry-run C2 CLI validation (temporary directory)
/usr/bin/python3 /path/to/sentinel-stack/fritnet_hive.py init-c2-keys --privkey /tmp/test_priv.ed25519 --pubkey /tmp/test_pub.ed25519
/usr/bin/python3 /path/to/sentinel-stack/fritnet_hive.py push-c2 --node BROADCAST --action ENFORCE_POSTURE --params '{"posture":"ELEVATED","reason":"dry-run check"}' --c2-privkey /tmp/test_priv.ed25519 --dry-run

# 5. Verify systemd unit syntax
systemd-analyze verify /path/to/sentinel-stack/systemd/fritnet-client-ai.service /path/to/sentinel-stack/systemd/fritnet-host-hive.service
```

---

## 5. Untouched Boundaries Confirmation

- **Live host OS state**: `/etc/sudoers.d/*`, live kernel `nftables` tables, and `/etc/systemd/system/*` were **not** modified during implementation or testing.
- **Sibling repository**: `/path/to/sentinel-console` remained completely untouched (`git status --short` clean).
- **Out-of-scope components**: 32-bit legacy paths and existing SFTP/HTTP update mechanisms (`updater/suite_updater.py`, `scripts/mirror_sftp.py`, `website-sentinel-agent/`) were not modified.

---

## 6. R5 Security Hardening & Public Repo Hygiene

- **Verified Workstation Bootstrap & Ollama Verification**:
  - Removed `curl ... | sudo bash` instructions from `/workstation` and `/workstation/install.sh`; added Ed25519-signed `/workstation/install.sh.sig`; verified `fritshield-unity-node.deb` SHA-256 against the signed `/workstation/version` manifest (and pinned APT keyring SHA-256).
  - Removed `curl https://ollama.com/install.sh | sh` from `install-client.sh` and `deb_builder/build_debs.py`, replacing it with checksum-verified pinned tarball installation (`OLLAMA_VERSION` + `OLLAMA_TGZ_SHA256`).
  - Added `config/ollama_model_digests.json` and `sentinel_modules/ollama_verify.py` (`verify_ollama_model_digest()`) to verify Ollama `/api/tags` digests fail-closed.
- **Node Pairing, Rate Limiting & HMAC Replay Protection**:
  - Enforced TLS for non-loopback `/hive/v1/pair` requests (`403 tls_required_for_pairing`), added per-IP sliding-window rate limits (`429`) on `/hive/v1/pair` and failed HMAC attempts with `ForensicLedger` logging.
  - Added automatic `nonce` + `signed_at` injection in `sign_hive_payload()` and enforced timestamp skew + replay-nonce rejection (`_verify_hive_replay_and_skew()`) on `/hive/v1/handshake`, `/hive/v1/sniper/comm`, `/hive/v1/cloud_escalate`, `/hive/v1/tasks/poll`, and `/hive/v1/tasks/result`.
  - Restricted `cloud_escalate` routing (`prefer_cloud`, `cloud_provider`, `cloud_model`) to Host policy, added per-node quotas, and enforced secret redaction + audit logging on cloud egress.
- **Sniper Trust Boundaries**:
  - Removed single-node LLM `learned_skill_rule` activation from `handle_sniper_comm()`. Blocked broad/security-critical patterns from `benign_noise` suppression; required `>=2` independent corroborating nodes + explicit operator approval (`approve_learned_skill_rule()`) with TTL expiry and revocation (`revoke_learned_skill_rule()`).
  - Required explicit human operator approval for `ENFORCE_POSTURE(CONTAINMENT)` and `QUARANTINE_NODE` (never auto-approved from node-self-reported `awareness_snapshot`), preserving safe interim `ELEVATED` posture.
  - Strengthened runtime system prompts in `sniper_engine.py` and `fritnet_host_hive.py` with no-hallucination, strict-JSON, allowlist, and untrusted-input fencing guardrails.
- **Service Hardening, Updater, HUD, `agent_hands.py`, & Secret Isolation**:
  - Added `systemd/ollama-hardening.conf` and hardened `systemd/fritshield-updater.service` (`ProtectSystem=strict`, `ProtectHome=yes`, `PrivateDevices=yes`, `RestrictAddressFamilies`, resource caps, `OLLAMA_HOST=127.0.0.1:11434`).
  - Made `updater/suite_updater.py` fail-closed by default (`require_verified_updates=True`, no env-var bypass) and tightened `self_healer.py` defaults (`auto_apply_config_rules=False`, `default_max_risk="low"`).
  - Required auth on all Unity HUD `/api/v1/*` GET endpoints, removed unauthenticated token injection into `GET /`, and added `HttpOnly; SameSite=Strict` session cookie bootstrap.
  - Replaced `agent_hands.py` `run_bash` `shell=True` with strict argv allowlist (`shell=False`), metacharacter rejection, and child environment secret scrubbing.
  - Decoupled `cloud_providers.py` and `knowledge_trainer.py` from `website-sentinel-agent/.env`, enforced `redact_secrets()` before Gemini calls in `website-sentinel-agent/sentinel_agent.py`, narrowed UFW SSH rules and `auth_guard.trusted_cidrs`, and scrubbed personal/lab references across public repos.

---

## 7. R6 Security Audit Remediation, Live Re-Validation & Static Security Gate

Completed full remediation and live end-to-end verification (verified clean at commit `6aeb5d2`, zero open High/Medium findings) for security assessment findings **F-01 through F-05** and hardening items **L-01 through L-04**, plus deterministic local static analysis gating:

- **F-01 (Mandatory Fail-Closed Hive Task HMAC Verification)**:
  - `FritnetClientAI.execute_delegated_task()` now fails closed whenever candidate tokens exist: missing, malformed, or invalid signatures are rejected (`missing_signature` / `invalid_signature`), alongside target-node binding (`wrong_target_node`) and task replay detection (`task_replay_detected`).
  - Added custom Semgrep guard in `scripts/.semgrep.yml` to prevent reintroducing optional signature checks (`if ... task.get("signature") ...`).
- **F-02 (TLS + Pinned Host CA + Ed25519 End-to-End Workstation LAN Bootstrap)**:
  - Added public `HostC2Signer.sign_bootstrap_script()` (`FRITSHIELD_BOOTSTRAP_SCRIPT_V1\0`) and fixed `/workstation/install.sh.sig` to return HTTP `200` with domain-separated Ed25519 signatures over exact rendered script bytes on both HTTP `:8790` and HTTPS `:8791`.
  - Added `GET /workstation/host-ca.pem` (and `/workstation/ca.pem`) with `X-CA-SHA256` header plus `GET /workstation/host_pubkey.ed25519`, updated `/workstation` instructions with out-of-band CA SHA-256 verification before TLS download, populated raw `host_pubkey_b64` in `get_c2_pubkey_info()`, aligned embedded `PYVERIFY` to `FRITSHIELD_LAN_UPDATE_V1\0` + `ed25519_signature`, and removed silent fallback on missing CA, missing `cryptography`, or TLS fetch error when a local `.deb` is staged.
- **F-03 (AI Advisor Prompt-Injection Defense & Autonomous Guardrails)**:
  - Recursively sanitized and wrapped every anomaly field (`description`, `component`, `metadata` including `process_name`, `cmdline`, `exe_path`, `raw_ss`) inside `<UNTRUSTED_SYSTEM_LOGS>`, expanded lexical patterns in `sentinel_modules/security_utils.py` to detect embedded shell/code calls (`system(...)`, `popen(...)`, `eval(...)`, `subprocess.*`, `curl|sh`) and JSON schema smuggling, and suppressed autonomous execution whenever any injection pattern fires.
  - Enforced strict positive allowlist `AUTONOMOUS_ALLOWED_CONFIG_RULES` (`local_sentinel.process_guard.blocked_listening_ports` only) and blocked unattended autonomous execution of high-impact binaries (`ip`, `chmod`, `journalctl`, `apt-get`, `apt`), queueing them for human operator review. Confirmed safe-by-default disabled autonomous flags (`auto_execute_advice`, `auto_execute_low_risk_advice`, `auto_apply_config_rules` all `false`).
- **F-04 (Zero-Argv Unity HUD Authentication)**:
  - Eliminated session tokens and single-use bootstrap tickets from browser `/proc/<pid>/cmdline`: added `POST /auth/bootstrap` in `fritshield_unity/hud_server.py` (15-second atomic single-use ticket exchange issuing `HttpOnly; SameSite=Strict` cookie with `Host` and `Origin` validation) launched via a user-private `0600` auto-POST `hud_bootstrap.html` inside `0700` state dir (`scripts/install-unity-hud.sh` and `deb_builder/build_debs.py`).
- **F-05 & L-01..L-04 (Root-Only Hive Token, Authenticated Local Metadata, Operator CLI & `agent_hands` Hardening)**:
  - Removed group-`adm` sharing of `/run/sentinel-healer/hive_chat.token` (enforced `0600 root:root`), required token authentication on `/hive/v1/local/mobile_info` (`401` unauthenticated), blocked `bashcraft_exec` on `/hive/v1/chat/local/command` (`403`), and enforced strict per-binary argument allowlisting (`_validate_operator_cli_args()`).
  - Hardened `bootstrap.sh` to require pinned SHA-256 for non-interactive vendor installs and updated `deb_builder/build_apt_repo.py` to remove `curl | sudo bash` and pin APT keyring SHA-256.
  - Added secret-path & `/proc/*/cmdline` denylists, read-only argument locks for `ip` and `ollama`, optional `PolicyApprovalService` evaluation (`FRITSHIELD_POLICY_DB`), and outside-root file-read restrictions under `AGENT_AUTO_APPROVE_BASH=1` in `agent_hands.py`.
  - Replaced wildcard `systemctl status *` in `scripts/fritshield-deploy-client.sh` with explicit allowlisted unit names.
- **Deterministic Local Static Security Gate (`scripts/pre_deploy_sec_scan.sh` + `.githooks/pre-push`)**:
  - Added fail-closed local SAST & secret scanning running **Bandit** (`scripts/bandit.yaml`), **Semgrep** (`p/default` + `scripts/.semgrep.yml`), and **Trivy** (`vuln,misconfig,secret`, `HIGH,CRITICAL`), excluded from production `.deb` builds and enforced automatically via `.githooks/pre-push`. Regression suite verified in `tests/test_security_audit_f01_f05.py`.
