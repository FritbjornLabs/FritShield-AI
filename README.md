# Sentinel Stack

**Sentinel Stack** is a local-first, AI-driven Linux security, self-healing, and autonomous operations stack developed by **Fritbjörn Labs**.

It combines deterministic host defense, automated configuration rollback, active malware containment, remote website integrity orchestration, cost-capped hybrid AI diagnostics (local Ollama + optional Google Gemini cloud escalation), an AI operator console (`OpenCode`), and vision-guided desktop automation (`agent-hands`) into a single modular platform.

While Sentinel Stack already delivers broad autonomous endpoint and perimeter protection today, its architecture is intentionally modular so it can expand well beyond its current scope—into network-share/NAS protection, multi-host fleet supervision, automated incident response playbooks, SIEM ingestion, and specialized autonomous agent workflows.

---

## Table of Contents

1. [System Requirements](#system-requirements)
   - [Operating System & Kernel](#operating-system--kernel)
   - [Hardware Tiers (CPU, RAM, GPU, Storage)](#hardware-tiers-cpu-ram-gpu-storage)
   - [Software & Runtime Dependencies](#software--runtime-dependencies)
   - [Network, Ports & Firewall Prerequisites](#network-ports--firewall-prerequisites)
   - [Privileges, Credentials & Display Requirements](#privileges-credentials--display-requirements)
2. [Architecture & Current Capabilities](#architecture--current-capabilities)
3. [Repository Layout](#repository-layout)
4. [Quickstart Installation](#quickstart-installation)
5. [Configuration Reference](#configuration-reference)
6. [Operator CLI & Daily Operations](#operator-cli--daily-operations)
7. [Safety Model & Cost Protection](#safety-model--cost-protection)
8. [Extensibility & Platform Roadmap](#extensibility--platform-roadmap)
9. [Troubleshooting](#troubleshooting)

---

## System Requirements

### Operating System & Kernel

| Requirement | Supported / Verified | Notes |
|---|---|---|
| **Primary OS** | **Ubuntu 24.04 LTS (Noble Numbat)** | Primary reference and production target. |
| **Compatible OS** | Debian 12+ / Ubuntu 22.04+ derivatives | Requires `systemd`, `apt`, `ufw`, `iproute2`, and Linux `/proc` filesystem. |
| **Architecture** | `x86_64` (amd64) or `arm64` (aarch64) | Ollama, Python 3, ClamAV, and OpenCode support both architectures. |
| **Kernel** | Linux 6.x+ | Required for `sysctl` hardening, `/proc/<pid>/exe` inspection, and `ip -j link`. |
| **Init System** | `systemd` (`systemctl`, `journalctl`) | Used for daemon supervision, service watchdogs, and structured journald logging. |

### Hardware Tiers (CPU, RAM, GPU, Storage)

Hardware sizing depends primarily on **ClamAV's resident signature database** (~1.2–1.5 GB RAM when `clamd` is active) and which **local Ollama Gemma 4 models** you run.

| Resource | Minimum (Lightweight / Fast Local AI) | Recommended (Full Hybrid Stack) | Production / Multi-Purpose Expansion |
|---|---|---|---|
| **CPU** | 4 cores (`x86_64` or `arm64`) | 4+ cores / 8+ threads (e.g., Intel Core i7 / Ryzen 5+) | 8+ cores / 16+ threads for concurrent scans, NAS hashing, and agent workloads |
| **System RAM** | **8 GB** (runs `gemma4:e2b` / `gemma4-fast` only; `bootstrap.sh` skips `gemma4:e4b` below 14 GB RAM) | **16–24 GB** (runs `clamd` + `gemma4:e4b` / `gemma4-smart` + `gemma4-fast` comfortably) | **32 GB+** for 64k-context local reasoning, multi-agent OpenCode sessions, and future security engines |
| **GPU / VRAM** | Optional (CPU-only Ollama inference supported) | Entry GPU **2–4 GB VRAM** (NVIDIA CUDA / AMD ROCm) for partial offload, or **8–12 GB VRAM** for full GPU offload of `gemma4:e4b` | **12–24 GB VRAM** (NVIDIA CUDA / AMD ROCm) for fast 32k–64k context inference and future local vision models |
| **Disk Space** | **20 GB** free SSD space | **35–50 GB** free SSD space | **100 GB+** SSD/NVMe for forensic quarantine, vault history, SIEM logs, and extra models |

#### Disk Space Breakdown (Full Hybrid Install)

- **Ollama Models**: ~11.2 GB (`gemma4:e2b` ~4.6 GB + `gemma4:e4b` ~6.6 GB)
- **ClamAV Virus Signatures**: ~400–600 MB (`/var/lib/clamav`)
- **Python Virtualenv & Tooling** (`/opt/sentinel-healer/venv`, OpenCode CLI): ~500 MB
- **Vault, Quarantine, Forensics & Logs** (`/var/lib/sentinel-healer`, journald): 2–10+ GB recommended headroom (note: `system_health.max_disk_percent` triggers automated hygiene at 85% root disk utilization)

### Software & Runtime Dependencies

#### Core System Packages (Installed via `install.sh` / `apt`)

- `python3` (**Python 3.10+**, verified on **Python 3.12.3**)
- `python3-venv` (creates isolated `/opt/sentinel-healer/venv`)
- `python3-pydantic` (system Pydantic fallback)
- `ufw` (Uncomplicated Firewall — default-deny enforcement and optional port blocking)
- `clamav`, `clamav-daemon`, `clamav-freshclam` (`clamdscan` high-speed daemon scanning, `clamscan` fallback, automated signature updates)
- `iproute2` (`ip -j link`, `ss -tulnp` for interface and listening-port audits)
- `usbutils` (`lsusb` for USB VID:PID auditing)
- `libnotify-bin` (`notify-send` desktop alerts on cloud escalations)
- `curl`, `sudo`, `systemd`

#### Optional System Packages (Feature-Specific)

- **USB Peripheral Enforcement**: `usbguard` — *install and generate an initial policy (`sudo usbguard generate-policy > /etc/usbguard/rules.conf`) BEFORE enabling `usbguard.service`, or you risk locking out local USB keyboards/mice on reboot.*
- **Desktop GUI Automation (`agent-hands`)**: `python3-tk`, `python3-dev`, `scrot`, `xclip` (required by PyAutoGUI/Pillow screenshots on X11).
- **Network / NAS Share Sentinel (planned/configurable target)**: `cifs-utils` (SMB) or `nfs-common` (NFS).

#### Python Virtualenv Dependencies (`/opt/sentinel-healer/venv`)

Installed automatically by `install.sh`:
- `google-genai` (Google AI Studio / Gemini API client for cloud escalation & `agent-hands`)
- `pydantic` (strict structured JSON schema validation for AI Advisor responses)
- `pyautogui` and `pillow` (ROI screen capture, settle detection, keyboard/mouse automation for `agent-hands`)
- *(Optional for standalone Website Sentinel bridge)*: `paramiko` (SSH/SFTP transport in the Website Sentinel venv)

#### Local AI & Operator Console Runtimes (`bootstrap.sh`)

- **Ollama** (`ollama.service`, listening on `http://127.0.0.1:11434`)
  - Base models: `gemma4:e2b` (all hosts) and `gemma4:e4b` (hosts with >= 14 GB RAM)
  - Custom profiles built from `ollama/Modelfile.*`:
    - `gemma4-fast` (from `gemma4:e2b`, `num_ctx 16384`, `temperature 0.2`) — default for interactive `brain` / OpenCode
    - `gemma4-smart` (from `gemma4:e4b`, `num_ctx 16384`, `temperature 0.2`) — default for autonomous `sentinel-healer` AI Advisor
- **OpenCode CLI** (`~/.opencode/bin/opencode`, verified on v2.4.1) — local/hybrid interactive AI operator console (`brain`, `cloudbrain`, `webbrain`).

### Network, Ports & Firewall Prerequisites

| Direction | Endpoint / Port | Purpose | Required? |
|---|---|---|---|
| **Localhost** | `127.0.0.1:11434` (TCP) | Ollama local LLM API for AI Advisor & OpenCode | Yes (for local AI) |
| **Outbound** | `443/TCP` (HTTPS) | APT updates, Ollama model pulls, ClamAV `freshclam` updates, OpenCode install | Yes (setup & updates) |
| **Outbound** | `generativelanguage.googleapis.com:443` | Optional Gemini Flash-Lite cloud escalation & `agent-hands` | Optional (cloud features only) |
| **Outbound** | `22/TCP` (SSH/SFTP) | Optional Website Sentinel remote server integrity & forensic hunts | Optional |
| **Mesh / LAN** | `tailscale0` (`41641/UDP`), RFC1918 & `100.64.0.0/10` | Supported out-of-the-box via `allowed_subnets` and `allowed_interfaces` | Optional |

### Privileges, Credentials & Display Requirements

- **Root / `sudo` Privileges**: Required for `install.sh`, `sentinel-healer.service`, active remediation (`systemctl`, `ufw`, `sysctl`, `ip link`, `kill`), and protected state directories:
  - `/var/lib/sentinel-healer/` (`0700`, root-owned: Golden-Master Vault, quarantine, state, pending advice)
  - `/etc/sentinel-healer/.env` (`0600`, root-owned: optional API secrets)
- **API Keys (Optional)**:
  - `GEMINI_API_KEY` in `/etc/sentinel-healer/.env` is **not required** for local deterministic defense or local Ollama AI Advisor (`$0.00` offline operation).
  - Required only if you enable Gemini cloud fallback, run `sudo sentinel-healer escalate`, run `agent-hands`, or run Website Sentinel Gemini hunts.
- **Display Session (Only for `agent-hands`)**:
  - **Headless servers**: `sentinel-healer`, Ollama, and OpenCode CLI run fully headless with no display server.
  - **Desktop automation (`agent-hands`)**: Requires an active **X11** desktop session (`DISPLAY`, `XAUTHORITY`). PyAutoGUI screen capture and cursor injection operate natively on X11 (Wayland sessions may restrict synthetic input/capture). Configure target monitor region via `ROI_X`, `ROI_Y`, `ROI_W`, `ROI_H`.

---

## Architecture & Current Capabilities

```
┌────────────────────────────────────────────────────────────────────────────┐
│                             SENTINEL STACK                                 │
├─────────────────────────────────┬──────────────────────────────────────────┤
│  1. Local System Sentinel       │  2. Hybrid AI Advisor (Cost-Capped)      │
│     (self_healer.py daemon)     │     - Tier 1: Local Ollama gemma4-smart  │
│     - Systemd Watchdog +        │       ($0.00, structured Pydantic JSON)  │
│       Circuit Breaker           │     - Tier 2: Gemini Flash-Lite fallback │
│     - Golden-Master Vault &     │       (severity + confidence + daily cap)│
│       SHA-256 File Integrity    │     - Human-in-the-loop approval queue   │
│     - ClamAV Malware Defense    │       (/var/lib/sentinel-healer/         │
│     - Process & Port Guard      │        pending_advice.json)              │
│     - UFW, Interfaces & Sysctl  ├──────────────────────────────────────────┤
│     - USB / USBGuard Audit      │  3. Remote Website Sentinel Bridge       │
│     - Disk Hygiene Automation   │     - Pre-flight DNS & path validation   │
│                                 │     - Redacted .env injection & retries  │
├─────────────────────────────────┴──────────────────────────────────────────┤
│  4. Autonomous Desktop Hands         5. Local AI Operator Console          │
│     (agent_hands.py / agent-hands)      (OpenCode + Ollama Modelfiles)     │
│     - Gemini 3.1 Flash-Lite Vision      - brain / cloudbrain / webbrain    │
│     - ROI Capture + Settle Detect       - AGENTS.md safety guardrails      │
└────────────────────────────────────────────────────────────────────────────┘
```

### What Sentinel Stack Does Today

1. **Self-Healing Systemd Service Watchdog & Circuit Breaker**
   - Continuously verifies critical services (`ssh.service`, `ufw.service`, `clamav-daemon.service`, `clamav-freshclam.service`, and any user-configured units).
   - Tracks restart history in `/var/lib/sentinel-healer/state.json` with a **3-restarts-per-15-minute circuit breaker** to prevent restart storms.
   - If a restarted unit still fails, automatically restores its mapped configuration file from the Golden-Master Vault (`file_service_map`) and retries once.

2. **Golden-Master Config Vault & SHA-256 File Integrity Monitoring**
   - Snapshots verified configurations (`/etc/ssh/sshd_config`, `/etc/crontab`, `/etc/sudoers`, `/etc/hosts`, etc.) into `/var/lib/sentinel-healer/vault/` with strict `0600` permissions and records SHA-256 baselines.
   - On tampering or deletion, isolates the modified file into `/var/lib/sentinel-healer/quarantine/` with a timestamp, restores the clean vaulted copy, and restarts the mapped service.

3. **Active Malware Defense (ClamAV)**
   - Uses high-speed daemon scanning (`clamdscan --fdpass --multiscan --infected`) with automatic fallback to `clamscan` only if `clamd` is unreachable.
   - Monitors ClamAV signature freshness (`stale_db_threshold_days`, default `7`) and runs `freshclam` updates when stale or missing.
   - Scans high-risk execution directories (`/tmp`, `/var/tmp`, `/dev/shm`) and quarantines detected malware.

4. **Process & Listening-Port Guard**
   - Audits `/proc/<pid>/exe` for rogue binaries executing out of `/tmp`, `/dev/shm`, or `/var/tmp` (even unlinked `'(deleted)'` binaries), hashes them for forensics, terminates them (`SIGTERM`), and quarantines the executable.
   - Detects sustained high-CPU (`>= 90%`) or high-memory (`>= 80%`) processes outside `allowed_processes`.
   - Parses `ss -tulnp` with process attribution, honoring loopback (`allow_loopback_ports`), private/mesh subnets (`allow_local_subnet_ports` / `allowed_subnets`, including RFC1918 and Tailscale CGNAT `100.64.0.0/10`), ephemeral UDP ports for allowed processes, and `allowed_listening_ports`. Optionally auto-blocks unauthorized ports via UFW when `remediation.enable_ufw_auto_block` is `true`.

5. **Network Perimeter & Kernel Hardening**
   - Ensures `ufw` is active and default incoming policy is `deny`.
   - Audits active network interfaces via `ip -j link show` against `network_perimeter.allowed_interfaces`, flagging unauthorized interfaces (and escalating suspicious prefixes like `usb*`, `enx*`, `bnep*`, `tun*`, `tap*` to `CRITICAL`).
   - Enforces live kernel hardening `sysctl` parameters (`net.ipv4.conf.all.rp_filter=1`, `net.ipv4.tcp_syncookies=1`, `net.ipv4.conf.all.accept_redirects=0`, extensible via config).

6. **Peripheral & USBGuard Auditing**
   - Audits attached USB hardware (`lsusb`) against `allowed_usb_ids` (VID:PID).
   - When `peripherals.audit_usbguard` is enabled, monitors `usbguard.service` and reports blocked devices (`usbguard list-devices --blocked`).

7. **Preventive Disk & System Hygiene**
   - Monitors root `/` filesystem utilization; when exceeding `max_disk_percent` (default `85%`), runs `journalctl --vacuum-time=7d` and `apt-get clean`.

8. **Hybrid Local-First AI Advisor (`AIAdvisorEngine`)**
   - Invoked **only** when deterministic remediation leaves unresolved anomalies (zero tokens spent on healthy or auto-healed cycles).
   - Fetches targeted `journalctl` context (capped at 4,000 chars) and queries local Ollama (`gemma4-smart`) at **$0.00** using strict Pydantic JSON schema enforcement.
   - Supports optional, severity-gated, confidence-gated, daily-capped cloud fallback to Google Gemini (`gemini-3.1-flash-lite`) with desktop alerts (`notify-send`) and 6-hour per-anomaly cooldowns.
   - Queues structured diagnoses, diagnostic commands, remediation commands, and config rule suggestions in `pending_advice.json` for explicit operator review.

9. **Remote Website Sentinel Bridge (`WebsiteSentinelBridge`)**
   - Orchestrates an external Website Sentinel agent (`--scan`, `--hunt`, `--audit-file`) via subprocess with pre-flight path/permission/DNS checks, redacted `.env` credential injection, timeouts, and exponential backoff retries.

10. **Autonomous Desktop Hands (`agent-hands`) & OpenCode Console**
    - `agent_hands.py` provides vision-guided GUI + bash automation locked to `gemini-3.1-flash-lite`, with ROI cropping, frame-settle detection, rolling history trimming, and PyAutoGUI corner failsafe.
    - `opencode/opencode.json` configures local Ollama profiles (`gemma4-fast`, `gemma4-smart`) with tool calling enabled and `AGENTS.md` workspace guardrails.

---

## Repository Layout

```text
sentinel-stack/
├── README.md                           # Architecture, system requirements & operations guide
├── AGENTS.md                           # AI agent safety & governance rules
├── bootstrap.sh                        # Installs Ollama, OpenCode CLI, Gemma 4 models & custom profiles
├── install.sh                          # Installs system deps, systemd service, venv, CLI wrappers & configs
├── self_healer.py                      # Unified Local/Remote Sentinel Daemon & AI Advisor CLI
├── agent_hands.py                      # Vision-guided autonomous desktop hands (gemini-3.1-flash-lite)
├── config/
│   └── sentinel_config.example.json    # Portable reference configuration (no secrets)
├── ollama/
│   ├── Modelfile.gemma4-fast           # Local fast profile (gemma4:e2b, 16k ctx)
│   └── Modelfile.gemma4-smart          # Local deep advisor profile (gemma4:e4b, 16k ctx)
├── opencode/
│   └── opencode.json                   # Local-first OpenCode configuration (Ollama + tool permissions)
└── systemd/
    └── sentinel-healer.service         # Systemd daemon unit file
```

---

## Quickstart Installation

### 1. Clone the Repository

```bash
git clone https://fritbjornlabs.com/repos/sentinel-stack.git
cd sentinel-stack
```

### 2. Bootstrap Local AI & OpenCode (Non-Root User)

Installs Ollama, OpenCode CLI, pulls Gemma 4 (`gemma4:e2b`, plus `gemma4:e4b` when RAM >= 14 GB), and builds the `gemma4-fast` and `gemma4-smart` Ollama profiles:

```bash
./bootstrap.sh
```

### 3. Install the Sentinel Stack System Daemon & Tooling (Root / Sudo)

Installs APT dependencies, `/usr/local/bin/sentinel-healer`, `/opt/sentinel-healer/venv`, `/usr/local/bin/agent-hands`, `/etc/sentinel-healer/sentinel_config.json` (auto-detecting your default network interface and Tailscale if active), initializes the Golden-Master baseline, configures OpenCode & shell aliases, and starts `sentinel-healer.service`:

```bash
sudo ./install.sh
```

### 4. Configure Optional Secrets & Policy

If you plan to use **Gemini cloud escalation** or **`agent-hands`**, add your Google AI Studio API key to `/etc/sentinel-healer/.env` (mode `0600`):

```bash
sudo nano /etc/sentinel-healer/.env
# GEMINI_API_KEY=your_api_key_here
```

Review `/etc/sentinel-healer/sentinel_config.json` to customize watched files, allowed processes/ports, interfaces, USB allowlists, or `website_sentinel` paths, then restart the service:

```bash
sudo systemctl restart sentinel-healer.service
```

### 5. Verify Deployment

```bash
sudo sentinel-healer status
systemctl status sentinel-healer.service --no-pager
ollama list
```

---

## Configuration Reference

Live configuration lives at `/etc/sentinel-healer/sentinel_config.json` (template in [config/sentinel_config.example.json](config/sentinel_config.example.json)).

| Section | Key Settings | Description |
|---|---|---|
| `global` | `interval_seconds`, `vault_dir`, `quarantine_dir`, `state_file`, `baseline_storage_path` | Daemon scan cadence (default `300s`) and protected `/var/lib/sentinel-healer` paths. |
| `local_sentinel` | `enabled`, `critical_services`, `malware_protection`, `file_integrity`, `process_guard`, `system_health`, `network_perimeter`, `peripherals`, `remediation` | Full local host defense policy, thresholds, allowlists, and remediation toggles (`enable_ufw_auto_block` defaults to `false` for safety). |
| `website_sentinel` | `enabled`, `working_dir`, `python_bin`, `script_path`, `env_file`, `args`, `timeout_seconds`, `max_retries` | Optional subprocess bridge to a standalone remote Website Sentinel installation. Disabled (`false`) by default. |
| `network_sentinel` | `enabled`, `targets`, `suspicious_extensions`, `deep_hash_interval_cycles` | Configuration schema reserved for SMB/NFS network-drive & NAS monitoring expansion. Disabled (`false`) by default. |
| `ai_advisor` | `enabled`, `provider` (`ollama_first` \| `ollama_only` \| `gemini_only`), `ollama_model`, `cloud_fallback_enabled`, `model`, `min_local_confidence`, `auto_escalate_min_severity`, `cooldown_seconds_per_anomaly`, `max_calls_per_day`, `auto_execute_low_risk_advice` | Hybrid AI triage routing, local confidence floor (`0.65`), severity threshold (`high`), 6-hour cooldown, and hard daily cloud call cap (`10`). |

> **Low-RAM Hosts (< 14 GB RAM):** Set `"ollama_model": "gemma4-fast"` under `ai_advisor` in `/etc/sentinel-healer/sentinel_config.json`.
>
> **Strict $0.00 / Air-Gapped Mode:** Set `"provider": "ollama_only"` and `"cloud_fallback_enabled": false` under `ai_advisor`.

---

## Operator CLI & Daily Operations

### Sentinel Healer Subcommands

```bash
# Check daemon health, last scan status, local/cloud AI usage, vault count & pending advice ($0.00)
sudo sentinel-healer status
sudo sentinel-healer status --json

# Review queued AI Advisor diagnoses and suggested remediation commands ($0.00)
sudo sentinel-healer advice
sudo sentinel-healer advice --json

# Run an immediate one-shot audit (safe dry-run by default)
sudo sentinel-healer scan
sudo sentinel-healer scan --json

# Run an immediate one-shot scan WITH active remediation
sudo sentinel-healer scan --enforce

# Snapshot a critical config file into the Golden-Master Vault (0600)
sudo sentinel-healer vault-backup /etc/ssh/sshd_config

# Rebuild SHA-256 baseline & Golden-Master Vault after authorized system config changes
sudo sentinel-healer --config /etc/sentinel-healer/sentinel_config.json --init-baseline

# Human-approved cloud escalation or advice application (always review 'advice' first!)
sudo sentinel-healer escalate <index>
sudo sentinel-healer apply-advice <index>
```

### Live Telemetry & Logs

```bash
# Follow structured daemon logs in real time
journalctl -u sentinel-healer.service -f

# Machine-readable JSON one-shot audit for SIEM / scripting
sudo sentinel-healer --mode local --dry-run --json
```

### Interactive AI Operator Aliases (added to `~/.bashrc`)

```bash
brain        # OpenCode using local Ollama gemma4-fast ($0.00)
cloudbrain   # OpenCode using Gemini 3.1 Flash-Lite Preview
webbrain     # OpenCode Web UI
hands        # Launch autonomous desktop hands (agent-hands)
```

For `agent-hands`, override target display region or model if needed:

```bash
ROI_X=0 ROI_Y=0 ROI_W=1920 ROI_H=1080 agent-hands
```

> **Failsafe:** Slamming the mouse cursor into any screen corner immediately aborts `agent-hands` (`pyautogui.FAILSAFE = True`).

---

## Safety Model & Cost Protection

Sentinel Stack is designed around **defense-in-depth safety controls**:

- **Audit-Only Default (`--dry-run`)**: Running `self_healer.py` manually never mutates the system unless `--enforce` is explicitly passed.
- **Human-in-the-Loop AI Actions**: `auto_execute_low_risk_advice` is `false` by default. AI diagnoses are queued to `pending_advice.json`; escalating to cloud (`escalate`) or applying advice (`apply-advice`) requires explicit operator approval and automatically backs up `sentinel_config.json` to the Golden-Master Vault first.
- **Service Circuit Breakers**: Stops restarting flapping units after 3 attempts within 15 minutes to avoid cascading failures.
- **Zero-Cost Local Priority**: Healthy scans consume zero LLM tokens. Unresolved anomalies hit local Ollama (`$0.00`) first; cloud escalation is gated by severity, confidence, 6-hour per-anomaly cooldowns, and a hard daily budget.
- **Zero-Secret Repository Discipline**: `.env`, `sentinel_config.json`, `state.json`, `pending_advice.json`, and backup files are excluded via `.gitignore`.

---

## Extensibility & Platform Roadmap

Sentinel Stack is built as a long-term AI security agent foundation. Beyond current local endpoint defense, remote website scanning, and desktop hands, the architecture is structured to grow into:

- **Network & NAS Share Sentinel Engine**: Activating the `network_sentinel` config schema for mounted SMB/NFS integrity hashing, suspicious extension detection, world-writable/permission-lock auditing, and ClamAV scanning of shared storage.
- **Multi-Host / Mesh Fleet Defense**: Extending Sentinel agents across Tailscale/LAN nodes with centralized status aggregation and coordinated remediation.
- **SIEM & Alerting Integrations**: Streaming `--json` structured telemetry and journald priority logs into external SIEMs, webhooks, or mobile incident dashboards.
- **Pluggable OpenCode Security Skills & Tools**: Adding specialized local/hybrid diagnostic tools, forensic playbooks, log hunters, and automated compliance checks accessible through `brain` / `webbrain`.
- **Policy-as-Code & Drift Hardening**: Expanded CIS/Linux benchmark checks, container/Docker runtime guards, and automated threat-intel feed integration.

---

## Troubleshooting

- **ClamAV warnings on `/tmp` sockets (`Not supported file type`)**: Normal when `clamdscan` encounters X11/D-Bus/Chrome Unix domain sockets in `/tmp`. Sentinel detects that `clamd` is healthy via `--ping` and logs a non-fatal warning without falling back to slow `clamscan`.
- **Tailscale or LAN ports flagged as unauthorized**: Ensure `process_guard.allow_local_subnet_ports` is `true`, `100.64.0.0/10` is in `allowed_subnets`, `"tailscaled"` is in `allowed_processes`, `41641` is in `allowed_listening_ports`, and `"tailscale0"` is in `network_perimeter.allowed_interfaces`.
- **After editing a watched file (`/etc/ssh/sshd_config`, `/etc/hosts`, etc.)**: Immediately re-run `sudo sentinel-healer --config /etc/sentinel-healer/sentinel_config.json --init-baseline` so the daemon does not treat your authorized edit as tampering and revert it from the Golden-Master Vault.
- **Ollama unreachable (`127.0.0.1:11434`)**: Verify `systemctl status ollama.service` and confirm models exist with `ollama list`. Re-run `./bootstrap.sh` if `gemma4-fast` or `gemma4-smart` is missing.
- **Upgrading an existing installation**: Pull the latest git commits and re-run `sudo ./install.sh` (your existing `/etc/sentinel-healer/sentinel_config.json` and `/etc/sentinel-healer/.env` are preserved).
