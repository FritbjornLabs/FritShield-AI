---
name: sentinel-stack
description: >-
  Portable AI operator and contributor runbook for Sentinel Stack. Use when
  modifying self_healer.py, sentinel_modules, agent_hands.py, website-sentinel-agent,
  auditd/systemd configs, running tests, checking local vs live vs remote sync
  drift, deploying updates to a Linux host, or mirroring commits to a remote git repo.
---

# Sentinel Stack — Portable AI & Contributor Runbook

**Sentinel Stack** is an open-source, local-first Linux security, self-healing, Kernel EDR, and hybrid AI operations stack. This skill is intentionally portable and contains **no secrets, credentials, or host-specific private paths**.

## Architecture Map (Repo Root)

- `self_healer.py` → installed to `/usr/local/bin/sentinel-healer` (with venv shebang rewritten by `install.sh`).
- `sentinel_modules/` → installed to `/opt/sentinel-healer/sentinel_modules/`:
  - `kernel_edr.py` — Linux `auditd` incremental syscall parser + real-time pure-Python `inotify` watcher.
  - `alerting.py` — Off-box alerts (Telegram, HMAC-SHA256 Webhook, ntfy, RFC 5424 Syslog).
  - `ledger.py` — SHA-256 hash-chained forensic ledger (`/var/lib/sentinel-healer/forensic_ledger.jsonl`).
  - `network_sentinel.py` — Mounted SMB/NFS share integrity, timestomp, permission, and ClamAV guard.
  - `security_utils.py` — Remediation command validator, prompt-injection log framing, nested config updates.
- `agent_hands.py` → installed to `/opt/sentinel-healer/agent_hands.py` (wrapped by `/usr/local/bin/agent-hands`).
- `auditd/99-sentinel-edr.rules` → deployed to `/etc/audit/rules.d/99-sentinel-edr.rules`.
- `systemd/sentinel-healer.service` → deployed to `/etc/systemd/system/sentinel-healer.service`.
- `config/sentinel_config.example.json` → reference schema; live config lives at `/etc/sentinel-healer/sentinel_config.json` (gitignored, preserved non-destructively on upgrades).
- `website-sentinel-agent/` → SFTP-native multi-root web integrity scanner (v3.2) with user systemd unit/timer templates. Local credentials live in untracked `website-sentinel-agent/.env` (`0600`).
- `tests/test_sentinel_stack.py` → Automated unit & integration test suite.
- `scripts/` → Resumable sync & release automation (`sync-status.sh`, `release.sh`, `mirror_sftp.py`).

## Safety & Governance Guardrails

1. **Human-in-the-loop escalations**: Never execute `sentinel-healer escalate` or `sentinel-healer apply-advice` without explicit user approval.
2. **Root commands on desktop Linux**: Prefer `pkexec <full-binary-path>` (e.g. `pkexec /usr/local/bin/sentinel-healer status` or `pkexec "$(pwd)/install.sh"`) so GUI password prompts work cleanly; on headless servers use `sudo`.
3. **Model policy**: `agent_hands.py` defaults to local Ollama (`gemma4-fast`) with unlimited steps (`--max-steps 0`), supports `--provider ollama|auto|gemini`, and keeps its Gemini backend locked to `gemini-3.1-flash-lite` unless explicitly instructed otherwise.
4. **Zero-secret repository discipline**:
   - Never commit `.env`, `sentinel_config.json`, `state.json`, `pending_advice.json`, baselines, private keys, or host-specific credentials/internal hosting paths.
   - Keep `REMOTE_GIT_REPO_PATH`, `REMOTE_GIT_HTTPS_URL`, SFTP credentials, and API keys strictly in untracked `.env` files (`chmod 600`).
5. **`AGENTS.md` single source of truth**: `install.sh` copies the repository's `AGENTS.md` to `~/AGENTS.md`, so always edit `AGENTS.md` inside the repository.

## Standard Resumable Workflow

All scripts are **idempotent and resumable**. If any step is interrupted or fails, fix the issue and re-run that step (or re-run `./scripts/release.sh`) safely.

### 1. Check 3-Layer Sync Status (Read-Only, No Root Required)
Compares **Local Git Repo** vs. **Live Installed System** vs. **Remote Git Mirror**:
```bash
./scripts/sync-status.sh
```

### 2. Run Automated Unit Tests
```bash
./scripts/release.sh --test-only
```

### 3. Commit Changes
Commit tracked changes before deploying or mirroring so the live system and remote mirror correspond to a real commit:
```bash
git status
git add <files>
git commit -m "Describe change clearly"
```

### 4. Deploy Locally & Optionally Mirror Remotely
```bash
# Full resumable pipeline (tests -> clean-tree & privacy check -> local install -> remote mirror -> verify):
./scripts/release.sh

# Or run / resume individual stages:
./scripts/release.sh --install-only             # Deploy repo to this host only
./scripts/release.sh --mirror-only              # Mirror committed repo via SFTP (requires .env)
./scripts/release.sh --mirror-only --dry-run    # Preview SFTP mirror changes without writing
```

### 5. Mirror to Secondary GitHub Remote (Optional)
If a secondary `github` remote or local `mirror-to-github` helper is configured alongside your primary origin, sync commits there so all public mirrors remain at exact commit parity:
```bash
mirror-to-github
# Or directly per repository:
# git push github --all && git push github --tags
```

### 6. Update Public Website Product Descriptions & Refresh Website Sentinel Baseline (Final Step)
When a release introduces user-facing features, capabilities, or version updates and a public product site is managed via `website-sentinel-agent`:
1. Update the public product overview and landing pages (`sentinel-stack.html` and `index.html`) over SFTP using `website-sentinel-agent` credentials (never echoing `.env` secrets) and verify the updated pages live over HTTPS.
2. Refresh the Website Sentinel integrity baseline and run a verification scan so intentional site updates stay in sync with monitoring:
```bash
cd website-sentinel-agent
set -a && . ./.env && set +a
./venv/bin/python ./sentinel_agent.py --baseline
./venv/bin/python ./sentinel_agent.py --scan
```

## Definition of Done

Before considering a Sentinel Stack code change complete:
1. `./scripts/release.sh --test-only` passes cleanly.
2. `./scripts/sync-status.sh` reports `RESULT: ALL IN SYNC` (or, for contributors without push access to the upstream mirror, local repo + live system checks are all `[OK]` with a clean git working tree).
3. If a secondary GitHub mirror (`github` remote / `mirror-to-github`) is configured, run `mirror-to-github`.
4. For user-facing feature changes when a product website is managed alongside the repo, sync the website product descriptions and refresh the `website-sentinel-agent` baseline as the final step.
