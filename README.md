# FritShield AI *(formerly Sentinel Stack)*

**FritShield AI** is a free, open-source, local-first **self-healing Linux AI antivirus, KernelShield EDR, and autonomous security platform** developed by **Fritbjörn Labs** — built for Ubuntu 24.04 LTS & Debian 12+ hosts.

> **Official Product Page:** [https://fritbjornlabs.com/fritshield.html](https://fritbjornlabs.com/fritshield.html)  
> **FritShield Unity HUD User's Guide:** [docs/UNITY_HUD_USERS_GUIDE.md](docs/UNITY_HUD_USERS_GUIDE.md) *(HUD layout, symbols, acronyms, GenUI v2 recipes, CLI dropdown & safety guardrails)*  
> **Live Telemetry Companion:** [FritShield HUD](https://fritbjornlabs.com/fritshield-hud.html) (`sentinel-console`)  
> *Note: Existing `sentinel-stack` git URLs, `sentinel-healer` CLI/systemd service, and installed paths remain unchanged for 100% seamless backward compatibility.*

It combines the **AutoHeal Engine** (deterministic host defense, Golden-Master configuration rollback, and active ClamAV malware containment), **KernelShield EDR** (real-time `auditd` + `inotify` + optional `fanotify` pre-exec gate), **WebShield Agent** (SFTP multi-root website integrity orchestration), the **Fritnet Two-Tier Native AI Hive** (64-bit hardware-adaptive Tier-1 `FritnetClientAI` with `qwen2.5:0.5b`/`1.5b` optimization on laptops/CPU workstations, SQLite WAL hash-chained outbox, deterministic fallback, and Host-proxied Cloud AI escalation + Tier-2 `FritnetHostHive` orchestrator with Ed25519-signed C2, mandatory HMAC-SHA256 task & replay verification, cross-node correlation, Host-controlled ClamAV orchestration, and TLS + Ed25519-verified LAN/APT `.deb` deployment), **FritShield Unity HUD** (`127.0.0.1:8797` zero-argv `POST /auth/bootstrap` GenUI operator console with **Sniper Local AI** & the **3-Class IT Command Atlas** — 49 `specialized`, `hybrid`, and `linux` commands with auto-run safe diagnostics, 1-click Approval Cards, and privacy-scrubbed daily chat-digest LoRA continual training), **Knowledgebank v2.2.0** (9 Host skills + 4 workstation `SKILL.md` packs), **Suite Auto-Update Daemon** (`fritshield-updater.service`), cost-capped hybrid AI diagnostics (`$0.00` local Ollama Gemma 4 & Sniper profiles + optional BYOK cloud escalation), an AI operator console (`OpenCode`), and policy-gated vision desktop automation (`agent-hands`) into a single modular platform.

While Sentinel Stack already delivers broad autonomous endpoint and perimeter protection today, its architecture is intentionally modular so it can expand well beyond its current scope—into network-share/NAS protection, multi-host fleet supervision, automated incident response playbooks, SIEM ingestion, and specialized autonomous agent workflows.

---

## Third-Party Non-Affiliation, "AS IS" AI & Unrestricted User Choice Disclosure

Fritbjörn Labs and MindHive Systems are independent projects and are **not** affiliated with, endorsed by, sponsored by, or officially associated with **Google** (including **Gemini**, **Gemma**, and **Antigravity**), **Alibaba Cloud / Qwen**, **Ollama**, **Meta**, **Microsoft**, **Mistral**, any **CLI** tools or vendors, or any other third-party entity, software project, model, or service.

- **Third-Party AI Provided Strictly "AS IS":** Any default or recommended AI runtimes and model weights (such as lightweight workstation defaults `qwen2.5:0.5b` / `qwen2.5:1.5b`, Host/GPU profiles `gemma4-fast` / `gemma4-smart`, or optional BYOK cloud models) are **independent third-party software** governed exclusively by their respective upstream licenses and provided **"AS IS"** without warranty of any kind.
- **100% User Choice (Bring Your Own AI or Run Zero-AI):** You are never locked into a default model. Override or swap models anytime via `--model <any-ollama-tag>`, `sudo fritshield-workstation-setup --model <tag>`, the in-HUD **Model ⚙** selector, BYOK cloud credentials, or disable local AI completely via `--no-ai` (`--tier 0` / Deterministic 0 MB mode).

All third-party trademarks, trade names, and logos belong to their respective owners. References to third-party tools, models, or services describe compatibility or user-configured integrations only and do not imply any partnership, sponsorship, or warranty by those third parties.

If you download, clone, build, or run this repository, you do so at your own risk and are responsible for complying with all applicable third-party licenses, terms, and local laws. This software is provided **"AS IS"**, without warranties or conditions of any kind, either express or implied.

For the complete **Master Legal Notice, Apache-2.0 License, Public Source & Privacy Policy, Security Policy, and Product-Specific Risk Disclosures**, see [LEGAL.md](LEGAL.md), [LICENSE](LICENSE), [NOTICE](NOTICE), [SECURITY.md](SECURITY.md), [https://fritbjornlabs.com/license.html](https://fritbjornlabs.com/license.html), and [https://fritbjornlabs.com/privacy.html](https://fritbjornlabs.com/privacy.html).  
**Contact:** `fritbjorn@fritbjornlabs.com` | Website Support Chat ([https://fritbjornlabs.com](https://fritbjornlabs.com)) | Telegram ([@fritbjorn_labs](https://t.me/fritbjorn_labs))

---

## Table of Contents

0. [Third-Party Non-Affiliation & Disclaimer](#third-party-non-affiliation--disclaimer)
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
- `auditd` (Linux kernel syscall auditing — deployed with `/etc/audit/rules.d/99-sentinel-edr.rules` for real-time `execve`, persistence, identity, kernel-module, and `ptrace` EDR telemetry)
- `ufw` (Uncomplicated Firewall — default-deny enforcement and optional port/IP blocking)
- `clamav`, `clamav-daemon`, `clamav-freshclam` (`clamdscan` high-speed daemon scanning, `clamscan` fallback, automated signature updates)
- `iproute2` (`ip -j link`, `ss -tulnp` for interface and listening-port audits)
- `usbutils` (`lsusb` for USB VID:PID auditing)
- `libnotify-bin` (`notify-send` desktop alerts on cloud escalations)
- `curl`, `sudo`, `systemd`

#### Optional System Packages (Feature-Specific)

- **USB Peripheral Enforcement**: `usbguard` — *install and generate an initial policy (`sudo usbguard generate-policy > /etc/usbguard/rules.conf`) BEFORE enabling `usbguard.service`, or you risk locking out local USB keyboards/mice on reboot.*
- **Desktop GUI Automation (`agent-hands` & Telegram Channel Admin)**: `python3-tk`, `python3-dev`, `scrot`, `xclip`, `xdotool`, `x11-xserver-utils` (`xrandr`, `xset`) for X11 screenshot capture, primary-monitor ROI auto-detection, window focus, clipboard paste, and keep-awake.
- **Network / NAS Share Sentinel (planned/configurable target)**: `cifs-utils` (SMB) or `nfs-common` (NFS).

#### Python Virtualenv Dependencies (`/opt/sentinel-healer/venv`)

Installed automatically by `install.sh` from pinned version ranges in `requirements.txt` (and `website-sentinel-agent/requirements.txt` for the remote Website Sentinel venv):
- `google-genai` (Google AI Studio / Gemini API client for cloud escalation & `agent-hands`)
- `pydantic` (strict structured JSON schema validation for AI Advisor responses)
- `pyautogui` and `pillow` (ROI screen capture, settle detection, keyboard/mouse automation for `agent-hands`)
- *(Optional for standalone Website Sentinel bridge)*: `paramiko` (SSH/SFTP transport in `website-sentinel-agent/venv`)

#### Local AI & Operator Console Runtimes (`bootstrap.sh`)

- **Ollama** (`ollama.service`, listening on `http://127.0.0.1:11434`)
  - Base models: `gemma4:e2b` (all hosts) and `gemma4:e4b` (hosts with >= 14 GB RAM)
  - Custom profiles built from `ollama/Modelfile.*`:
    - `gemma4-fast` (from `gemma4:e2b`, `num_ctx 16384`, `temperature 0.2`) — default for interactive `brain`, `agent-hands`, and autonomous `sentinel-healer` AI Advisor (capped at `num_ctx 4096` / `num_predict 512` during daemon consultations for fast, timeout-free local inference even on 2–4 GB GPUs)
    - `gemma4-smart` (from `gemma4:e4b`, `num_ctx 16384`, `temperature 0.2`) — optional higher-capacity local profile for 8 GB+ GPUs or deep manual sessions
- **OpenCode CLI** (`~/.opencode/bin/opencode`, verified on v2.4.1) — local/hybrid interactive AI operator console (`brain`, `cloudbrain`, `webbrain`).

### Network, Ports & Firewall Prerequisites

| Direction | Endpoint / Port | Purpose | Required? |
|---|---|---|---|
| **Localhost** | `127.0.0.1:11434` (TCP) | Ollama local LLM API for AI Advisor, Sniper AI & OpenCode | Yes (for local AI) |
| **Localhost** | `127.0.0.1:8797` (TCP) | FritShield Unity HUD (loopback-only GenUI & IT Command Deck) | Optional (Desktop HUD) |
| **LAN (Host Hive)** | `8790/TCP` (CA bootstrap/LAN) & `8791/TCP` (TLS Hive/C2) | Fritnet Host Hive TLS pairing, Ed25519-signed workstation bootstrap & C2 | Optional (Multi-node Hive) |
| **Outbound** | `443/TCP` (HTTPS) | APT updates, Ollama model pulls, ClamAV `freshclam` updates, OpenCode install | Yes (setup & updates) |
| **Outbound** | `generativelanguage.googleapis.com:443` | Optional Gemini Flash-Lite cloud escalation & `agent-hands` | Optional (cloud features only) |
| **Outbound** | `22/TCP` (SSH/SFTP) | Optional Website Sentinel remote server integrity & forensic hunts | Optional |

### Privileges, Credentials & Display Requirements

- **Root / `sudo` Privileges**: Required for `install.sh`, `sentinel-healer.service`, active remediation (`systemctl`, `ufw`, `sysctl`, `ip link`, `kill`), and protected state directories:
  - `/var/lib/sentinel-healer/` (`0700`, root-owned: Golden-Master Vault, quarantine, state, pending advice)
  - `/etc/sentinel-healer/.env` (`0600`, root-owned: optional API secrets)
- **API Keys (Optional)**:
  - `GEMINI_API_KEY` in `/etc/sentinel-healer/.env` is **not required** for local deterministic defense, local Ollama AI Advisor, local `agent-hands` (`hands` / `hands-ollama`), or local Telegram channel monitoring (`hands-tg`) — all run at `$0.00` offline.
  - Required only if you enable Gemini cloud fallback, run `sudo sentinel-healer escalate`, run `agent-hands` in `--provider auto` / `--provider gemini` mode, or run Website Sentinel Gemini hunts.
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
│     (self_healer.py daemon)     │     - Tier 1: Local Ollama gemma4-fast   │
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
│     - Local Ollama ($0.00) / Auto /     - brain / cloudbrain / webbrain    │
│       Gemini 3.1 Flash-Lite Vision      - agent_hands.ts native bridge     │
│     - Primary-Monitor ROI + Settle      - AGENTS.md safety guardrails      │
│     - Telegram Channel Admin & Watch                                       │
└────────────────────────────────────────────────────────────────────────────┘
```

### What Sentinel Stack Does Today

1. **Kernel-Level EDR (`KernelEDREngine`: `auditd` + Real-Time `inotify`)**
   - `install.sh` deploys `/etc/audit/rules.d/99-sentinel-edr.rules` and loads kernel syscall rules monitoring `execve`/`execveat`, persistence paths (`/etc/ssh/sshd_config.d`, `/etc/sudoers.d`, `/etc/cron.d`, `/etc/systemd/system`, `/etc/ld.so.preload`, `/etc/pam.d`, `/root/.ssh`), identity files (`/etc/passwd`, `/etc/shadow`), kernel module loading (`init_module`/`finit_module`), and `ptrace` injection.
   - Runs a zero-dependency pure-Python Linux `inotify` watcher thread (`ctypes` `libc.so.6`) for sub-second detection of persistence modifications or ELF/script drops in `/tmp`, `/var/tmp`, and `/dev/shm` — waking the daemon immediately and firing off-box alerts in real time.
   - Incrementally parses `/var/log/audit/audit.log` (inode + offset tracking with log-rotation handling) to catch even millisecond-lived scripts, `memfd:` fileless executions, and `curl|sh` / reverse-shell cradles between sweep cycles.

2. **Off-Box Alerting & Cryptographic Forensic Ledger**
   - **Multi-channel off-box alerts (`OffBoxAlertDispatcher`)**: Native stdlib delivery to **Telegram Bot API**, **HMAC-SHA256 signed JSON Webhooks** (generic / Discord / Slack / SIEM), **ntfy.sh / self-hosted ntfy**, and **RFC 5424 Remote Syslog (UDP/TCP/TLS)** with severity gating and anti-flood deduplication. Verify anytime with `sudo sentinel-healer test-alert`.
   - **Tamper-evident forensic ledger (`ForensicLedger`)**: Appends every detected event and remediation result to `/var/lib/sentinel-healer/forensic_ledger.jsonl` with SHA-256 hash chaining (`prev_hash` -> `entry_hash`). Verify integrity anytime with `sudo sentinel-healer verify-ledger`.

3. **Self-Healing Systemd Service Watchdog & Circuit Breaker**
   - Continuously verifies critical services (`ssh.service`, `ufw.service`, `clamav-daemon.service`, `clamav-freshclam.service`, `auditd.service`, and any user-configured units).
   - Tracks restart history in `/var/lib/sentinel-healer/state.json` with a **3-restarts-per-15-minute circuit breaker** to prevent restart storms.
   - If a restarted unit still fails, automatically restores its mapped configuration file from the Golden-Master Vault (`file_service_map`) and retries once.

4. **Expanded Golden-Master Config Vault & SHA-256 File Integrity Monitoring**
   - Snapshots verified configurations AND expanded persistence globs (`/etc/ssh/sshd_config.d/*.conf`, `/etc/sudoers.d/*`, `/etc/cron.d/*`, `/var/spool/cron/crontabs/*`, `/etc/ld.so.preload`, `/root/.ssh/authorized_keys`, `/home/*/.ssh/authorized_keys`, `/etc/systemd/system/*.service`) into `/var/lib/sentinel-healer/vault/` (`0600`).
   - Detects both tampering/deletion of baselined files AND newly dropped unbaselined persistence files (`UNAUTHORIZED_PERSISTENCE_FILE_CREATED`).

5. **Active Malware Defense (ClamAV) & Hardened Quarantine**
   - Uses high-speed daemon scanning (`clamdscan --fdpass --multiscan --infected`) with automatic fallback to `clamscan` only if `clamd` is unreachable.
   - Monitors ClamAV signature freshness (`stale_db_threshold_days`, default `7`) and runs `freshclam` updates when stale or missing.
   - Scans high-risk execution directories (`/tmp`, `/var/tmp`, `/dev/shm`), quarantines infected files, and strips all permissions (`chmod 000`).

6. **Process, Fileless Execution, SSH Brute-Force & Listening-Port Guard**
   - Audits `/proc/<pid>/exe` and `/proc/<pid>/cmdline` for compiled binaries AND interpreted scripts (`python3 /tmp/x.py`, `bash /dev/shm/drop.sh`) running out of temp paths, plus fileless `memfd:` processes. Captures a `/proc` forensic snapshot (`forensics_dir`), terminates with `SIGTERM` escalating to `SIGKILL` (`-9`) if stubborn, and quarantines temp payloads with `chmod 000`.
   - Uses a **sustained consecutive-cycle streak** (`high_resource_consecutive_cycles: 3`, `auto_kill_high_resource_processes: false` by default) to avoid false-positive kills during legitimate builds or CPU spikes.
   - **SSH Brute-Force Guard (`auth_guard`)**: Audits `sshd` journal entries over a sliding 15-minute window, flags external IPs exceeding `max_failed_attempts` (respecting RFC1918 LAN and `trusted_cidrs`), and optionally inserts UFW deny rules.
   - Parses `ss -tulnp` with process attribution (`exe_path`, `cmdline`), honoring loopback, private/mesh subnets, ephemeral UDP ports, `allowed_listening_ports`, and UFW-verified `blocked_listening_ports`.

7. **Network Perimeter, Peripheral & Network Share Sentinel**
   - Enforces `ufw` default-deny, audits active network interfaces via `ip -j link show`, enforces kernel hardening `sysctl` parameters, audits USB devices / `usbguard`, and automates root disk hygiene (`max_disk_percent: 85%`).
   - **Network & NAS Share Sentinel (`NetworkSentinelEngine`)**: Non-blocking bounded `stat` checks for mounted SMB/NFS shares, fast mtime/size baselines + periodic SHA-256 deep hashing (catches timestomped tampering), suspicious extension/permission audits, and ClamAV scanning of new or modified files.

8. **Hardened Hybrid Local-First AI Advisor (`AIAdvisorEngine`) & Knowledgebank v2.2.0**
   - Invoked **only** when deterministic remediation leaves unresolved anomalies (zero tokens spent on healthy or auto-healed cycles).
   - Recursively sanitizes and wraps **all** untrusted telemetry (both `journalctl` excerpts and every anomaly field such as `description`, `process_name`, `cmdline`, `exe_path`, and `raw_ss`) inside `<UNTRUSTED_SYSTEM_LOGS>` prompt-injection delimiters via `scan_and_sanitize_prompt_injection()` (including embedded shell-code and JSON schema smuggling detection), immediately suppressing autonomous execution whenever injection patterns are detected.
   - Queries local Ollama (`fritshield-sniper` / `gemma4-fast`, backed by **Knowledgebank v2.2.0** with 9 modular Host skills + 4 workstation `SKILL.md` packs, `num_ctx 4096`, `num_predict 512`, `timeout_seconds 180`) at **$0.00** using strict Pydantic JSON schema enforcement, with optional severity/confidence/daily-capped cloud fallback (`cloud_escalation_cooldown_seconds: 3600`).
   - **Safe-by-Default Advisory Queue (`auto_execute_advice: false`, `auto_execute_low_risk_advice: false`, `auto_apply_config_rules: false`, `auto_execute_max_risk: "low"`)**: Unresolved diagnoses are queued to `/var/lib/sentinel-healer/pending_advice.json` for explicit human review (`pkexec /usr/local/bin/sentinel-healer advice` / `apply-advice`). Even when autonomous execution is explicitly enabled, high-impact binaries (`ip`, `chmod`, `journalctl`, `apt-get`, `apt`) are always queued for human approval and autonomous config-rule writes are strictly limited to the defensive positive allowlist (`local_sentinel.process_guard.blocked_listening_ports` only — never detection-relaxation allowlists).
   - Per-anomaly local cooldown is **optional** (`cooldown_enabled: false` by default; opt in anytime with `cooldown_enabled: true` and `cooldown_seconds_per_anomaly`), and repeated consultations refresh active `pending` advice entries in place with a `consult_count` counter while preserving applied/executed history.
   - Validates all remediation commands (`validate_remediation_command`) before `apply-advice` or autonomous execution to reject shell pipes, command chaining, firewall opening commands, and dangerous binaries, and supports dot-path nested configuration updates with automatic integer list coercion.

9. **FritShield Unity HUD, Sniper 3-Class IT Command Atlas & Continual Local Training**
   - Consolidated directly into `sentinel-stack` (`fritshield_unity/`), serving a loopback-only (`127.0.0.1:8797`) GenUI dashboard and IT Command Console authenticated via a zero-argv `POST /auth/bootstrap` single-use 15-second ticket flow (`0600` local launcher HTML → `HttpOnly; SameSite=Strict` cookie; neither session tokens nor tickets ever appear in browser `/proc/<pid>/cmdline`).
   - **Sniper 3-Class IT Command Atlas (`bashcraft_linux_commands`, 49 commands)**: Classifies operator requests into `specialized` (FritShield-native diagnostics), `hybrid` (FritShield + Linux administration), and `linux` (general Ubuntu/Debian system operations) so IT professionals never have to drop out of the HUD for routine administration while maintaining non-IT/non-security refusal guardrails. Safe read-only diagnostics auto-run directly in the HUD; mutating or custom commands render 1-click Approval Cards.
   - **Privacy-Scrubbed Daily Chat Digestion & Local LoRA Pipeline (`sentinel_modules/sniper_digest.py`, `scripts/train_sniper_local.sh`)**: Continuously digests privacy-scrubbed daily HUD interactions into SFT datasets, recompiles local Ollama Sniper/Gemma Modelfiles, and optionally fine-tunes Qwen2.5 `0.5b`/`1.5b` LoRA adapters inside an isolated out-of-repo venv (`~/.local/share/fritshield-sniper-train/.venv`) with zero PyTorch bloat in production `.deb` packages.

10. **Bundled Hardened SFTP Website Sentinel (`website-sentinel-agent/` v3.4 + Bridge)**
    - Ships a standalone SFTP-native multi-root integrity & forensic scanner (`website-sentinel-agent/sentinel_agent.py`) supporting SFTP-only (`rssh`) shared hosting and full SSH hosts with strict `known_hosts` verification, webroot path containment, zero-token clean SHA-256 baseline scans, optional local Gemma 4 / Gemini forensic hunts (`--scan`, `--hunt`, `--audit-file`), secret redaction prior to cloud egress, and a 5-minute `systemd --user` timer (`website-sentinel.timer`), plus the `WebsiteSentinelBridge` daemon orchestrator with redacted `.env` injection and retries.

11. **Policy-Gated Autonomous Desktop Hands (`agent-hands`), Telegram Channel Admin & OpenCode Console**
    - `agent_hands.py` provides unified vision-guided GUI + strict `shell=False` allowlisted bash automation with **unlimited steps by default** (`--max-steps 0`, overridable via `AGENT_MAX_STEPS`), supporting **local Ollama (`gemma4-fast`, `$0.00` default)**, **Auto hybrid mode**, and **cloud Gemini (`gemini-flash-lite-latest`)**. Hardened with secret-path / `/proc/*/cmdline` denylists, read-only argument locks for `ip`/`ollama`/`git`/`systemctl`/`ufw`, optional `PolicyApprovalService` evaluation (`FRITSHIELD_POLICY_DB`), outside-root file-read restrictions under `AGENT_AUTO_APPROVE_BASH=1`, primary-monitor ROI detection (`xrandr`), frame-settle detection, stall guardrails, containment-lock suspension, local JSONL audit logging, and PyAutoGUI corner failsafe.
    - **Built-In Telegram Channel Admin & Visual Awareness Scheduler (`sentinel_modules/telegram_admin_tool.py`)**: Launch via `hands-tg` or `agent-hands --telegram-admin` to monitor an open Telegram Desktop channel continuously using only local Ollama (`$0.00`) or hybrid `auto` mode, posting exact verbatim UTF-8/emoji/multi-line messages on repeating intervals (`--tg-every`) and/or 24h local clock times (`--tg-at`).
    - `opencode/opencode.json` and `opencode/tools/agent_hands.ts` configure local Ollama profiles (`gemma4-fast`, `gemma4-smart`) with tool calling enabled alongside `cloudbrain`, `webbrain`, and `AGENTS.md` workspace guardrails.

---

## Repository Layout

```text
sentinel-stack/
├── README.md                           # Architecture, system requirements & operations guide
├── AGENTS.md                           # AI agent safety & governance rules
├── bootstrap.sh                        # Installs Ollama, OpenCode CLI, Gemma 4 models & custom profiles
├── install.sh                          # Installs system deps, auditd rules, modules, systemd service & configs
├── requirements.txt                    # Pinned Python dependency ranges for /opt/sentinel-healer/venv
├── self_healer.py                      # Unified Local/EDR/Remote Sentinel Daemon & AI Advisor CLI
├── agent_hands.py                      # Local-first desktop hands (Ollama Gemma 4 / Auto / Gemini) + Telegram Admin
├── sentinel_modules/                   # Modular core security & automation engines
│   ├── kernel_edr.py                   # Real-time pure-Python inotify + kernel auditd syscall parser
│   ├── alerting.py                     # Off-box alerting (Telegram, HMAC Webhook, ntfy, RFC 5424 Syslog)
│   ├── ledger.py                       # Cryptographic SHA-256 hash-chained forensic ledger
│   ├── network_sentinel.py             # Mounted SMB/NFS share integrity, permissions & malware scanner
│   ├── security_utils.py               # Command validator, prompt-injection framing & nested config helper
│   └── telegram_admin_tool.py          # Telegram channel visual awareness & verbatim scheduled posting engine
├── auditd/
│   └── 99-sentinel-edr.rules           # Kernel-level execve, persistence, identity, kmod & ptrace rules
├── config/
│   └── sentinel_config.example.json    # Portable reference configuration (no secrets)
├── ollama/
│   ├── Modelfile.gemma4-fast           # Local fast profile (gemma4:e2b, 16k ctx)
│   └── Modelfile.gemma4-smart          # Local deep advisor profile (gemma4:e4b, 16k ctx)
├── opencode/
│   ├── opencode.json                   # Local-first OpenCode configuration (Ollama + tool permissions)
│   └── tools/agent_hands.ts            # OpenCode native tool bridge to /usr/local/bin/agent-hands
├── deb_builder/
│   ├── build_debs.py                   # Builds fritshield-unity, fritshield-unity-host & fritshield-unity-node .debs
│   └── build_apt_repo.py               # Builds static HTTPS APT repo (Packages.gz, Release & install-workstation.sh)
├── knowledgebank/                      # Knowledgebank v2.2.0 (9 Host skills, drills & 4 workstation SKILL.md packs)
├── fritshield_sniper/                  # Sniper AI dataset builder & isolated local LoRA training helpers
├── fritshield_unity/                   # Loopback (127.0.0.1:8797) Zero-CLI Unity HUD, IT Command Chat & GenUI engine
├── docs/
│   ├── UNITY_HUD_USERS_GUIDE.md        # Complete FritShield Unity HUD User's Guide (symbols, acronyms, GenUI & CLI)
│   ├── SECURITY_AUDIT_SUMMARY.md       # R1–R6 security audit trail & verification summary
│   ├── HOST_PEER_AI_ARCHITECTURE.md    # Host <-> Workstation AI collaboration architecture
│   └── MOBILEMAN_API.md                # MobileMan HTTPS (:8791) companion API contract
├── scripts/
│   ├── install-unity-hud.sh            # Self-service Unity HUD installer (zero-argv POST /auth/bootstrap launcher)
│   ├── uninstall-unity-hud.sh          # Self-service Unity HUD uninstaller (--dry-run, --purge, opt-out & verification)
│   ├── post-install-check.sh           # Read-only Host Post-Install Doctor & single-pkexec auto-fixer
│   ├── train_gemma_from_gaps.py        # Automated knowledge-gap trainer & Ollama profile rebuilder
│   ├── train_sniper_local.sh           # Local Sniper SFT dataset + Ollama rebuild + isolated LoRA pipeline
│   ├── pre_deploy_sec_scan.sh          # Deterministic static security gate (Bandit + Semgrep + Trivy; dev-only)
│   └── sync-status.sh                  # Read-only 3-layer drift check (Repo vs Live PC vs Remote)
├── systemd/
│   ├── sentinel-healer.service         # Hardened Host daemon unit file
│   ├── fritnet-host-hive.service       # Hardened Host Hive orchestrator unit (:8790/:8791)
│   ├── fritnet-client-ai.service       # Unprivileged workstation client unit (User=fritshield)
│   ├── fritshield-updater.service      # Fail-closed 15-minute Suite Auto-Updater unit
│   └── ollama-hardening.conf           # Systemd drop-in sandbox for ollama.service
├── website-sentinel-agent/             # Hardened SFTP-native multi-root Website Sentinel (v3.4) + user timer
└── tests/                              # Automated unit, security-audit (F-01..F-05/L-01..L-04) & integration tests
```

---

## Quickstart Installation

### Option A — Client Workstation Node (Zero Git Clone / Lightweight AI via APT or LAN)

Client workstations and laptops do **not** need to clone the full `sentinel-stack` repository into `$HOME` or install Host-only daemons (`sentinel-healer`, `clamav-daemon`, Host Hive `:8790`). Deploy the role-locked `fritshield-unity-node` package directly from the official HTTPS APT repository or from your local Host Hive over LAN:

```bash
# 1a. Verified LAN bootstrap from your local Host Hive (TLS :8791 + pinned Host CA + Ed25519 signature)
# Open http://<host-lan-ip>:8790/workstation (or check your Host HUD) for the out-of-band CA SHA-256 & C2 pubkey:
sudo install -d -m 0755 /etc/fritshield
curl -fsSL http://<host-lan-ip>:8790/workstation/host-ca.pem -o /tmp/host-ca.pem
echo "<HOST_CA_SHA256>  /tmp/host-ca.pem" | sha256sum -c -
sudo install -m 0644 /tmp/host-ca.pem /etc/fritshield/host-ca.pem
curl -fsSL --cacert /etc/fritshield/host-ca.pem https://<host-lan-ip>:8791/workstation/install.sh -o /tmp/fritshield-install.sh
curl -fsSL --cacert /etc/fritshield/host-ca.pem https://<host-lan-ip>:8791/workstation/install.sh.sig -o /tmp/fritshield-install.sh.sig
# Verify Ed25519 signature (exact command shown on the Host /workstation page), then run:
sudo bash /tmp/fritshield-install.sh --pair FRIT-XXXX-XXXX-XXXX

# 1b. Or download & inspect the public HTTPS APT installer (pins APT keyring SHA-256; never pipe curl to sudo bash)
curl -fsSL https://fritbjornlabs.com/apt/install-workstation.sh -o /tmp/install-workstation.sh
less /tmp/install-workstation.sh
sudo bash /tmp/install-workstation.sh --pair FRIT-XXXX-XXXX-XXXX

# 1c. Or direct 1-file .deb install
curl -fLO https://fritbjornlabs.com/apt/fritshield-unity-node_latest_amd64.deb
sudo apt install ./fritshield-unity-node_latest_amd64.deb
sudo fritshield-workstation-setup --pair FRIT-XXXX-XXXX-XXXX
```

#### Workstation Lightweight Default AI Matrix & User Model Override

| Workstation Hardware | Auto-Selected Default AI | Footprint | Override / Disable Anytime |
|---|---|---|---|
| **< 3.5 GB RAM or 1 core** | Tier 0: `deterministic_only` (Host-delegated AI) | **0 MB** local AI | `sudo fritshield-workstation-setup --no-ai` |
| **4–6 GB RAM laptops** | Tier 1: `qwen2.5:0.5b` (3rd-party, Apache-2.0) | **~400 MB** | `sudo fritshield-workstation-setup --model <any-tag>` |
| **Standard CPU PCs (4+ cores, 7–15 GB RAM)** | Tier 2: `qwen2.5:1.5b` (3rd-party, Apache-2.0) | **~1.0 GB** | `sudo fritshield-workstation-setup --model <any-tag>` |
| **Discrete GPU (>= 4 GB VRAM) or 16 GB+ RAM** | Tier 3: `gemma4-fast` (`gemma4-smart` on >= 8 GB VRAM) | **~3.3–6.6 GB** | Or switch models live in the Unity HUD **Model ⚙** dialog |

---

### Option B — Host Hub / Full Source Deployment (`sentinel-stack`)

#### 1. Clone the Repository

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

Installs APT dependencies, `/usr/local/bin/sentinel-healer`, `/opt/sentinel-healer/venv`, `/usr/local/bin/agent-hands`, `/etc/sentinel-healer/sentinel_config.json` (auto-detecting your default network interface), initializes the Golden-Master baseline, configures OpenCode & shell aliases, and starts `sentinel-healer.service`:

```bash
sudo ./install.sh
```

### 4. Configure Optional Secrets & Policy

If you plan to use **Gemini cloud escalation** or **`agent-hands` in cloud/hybrid mode**, add your Google AI Studio API key to `/etc/sentinel-healer/.env` (mode `0600`):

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
| `global` | `interval_seconds`, `vault_dir`, `quarantine_dir`, `forensics_dir`, `state_file`, `baseline_storage_path`, `forensic_ledger_path` | Daemon scan cadence (default `300s`) and protected `/var/lib/sentinel-healer` paths including the hash-chained forensic ledger. |
| `local_sentinel` | `enabled`, `critical_services`, `malware_protection`, `file_integrity` (`watched_globs`), `process_guard` (`high_resource_consecutive_cycles`, `auto_kill_high_resource_processes`), `auth_guard`, `system_health`, `network_perimeter`, `peripherals`, `remediation` (`max_remediations_per_cycle`, `allowed_service_restarts`, `enable_ufw_auto_block`) | Full local host defense policy, SSH brute-force thresholds, expanded FIM globs, allowlists, blast-radius cap (`10`), and remediation toggles (`enable_ufw_auto_block` defaults to `false`). |
| `kernel_edr` | `enabled`, `realtime_inotify`, `audit_log_path`, `rules_file`, `watched_persistence_paths`, `watched_temp_paths` | Out-of-the-box kernel-level `auditd` syscall parser + real-time pure-Python Linux `inotify` watcher. Enabled (`true`) by default. |
| `alerting` | `enabled`, `min_severity`, `cooldown_seconds`, `telegram`, `webhook` (with HMAC-SHA256), `ntfy`, `remote_syslog` | Off-box real-time alerting with automatic secret redaction. Credentials can be supplied via `/etc/sentinel-healer/.env` (`TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, `ALERT_WEBHOOK_URL`, `ALERT_WEBHOOK_SECRET`, `NTFY_URL`, `SYSLOG_HOST`). |
| `website_sentinel` | `enabled`, `working_dir`, `python_bin`, `script_path`, `env_file`, `args`, `timeout_seconds`, `max_retries`, `sftp_outage_threshold`, `sftp_outage_cooldown_seconds` | Optional subprocess bridge to a standalone remote Website Sentinel installation with SFTP outage circuit-breaker settings. Disabled (`false`) by default. |
| `network_sentinel` | `enabled`, `targets` (`require_mount`, `protocol`), `suspicious_extensions`, `deep_hash_interval_cycles`, `max_files_per_scan`, `max_walk_depth`, `stale_mount_cooldown_seconds`, `malware_scan_new_or_modified` | Mounted SMB/NFS/GVFS network-drive & NAS integrity, mount verification, depth/file caps, stale-mount cooldowns, timestomp, permission, and ClamAV guard. Disabled (`false`) by default until target mounts are configured. |
| `ai_advisor` | `enabled`, `provider` (`ollama_first` \| `ollama_only` \| `gemini_only`), `ollama_model`, `ollama_circuit_breaker_threshold`, `ollama_circuit_breaker_cooldown_seconds`, `cloud_fallback_enabled`, `model`, `fallback_model`, `min_local_confidence`, `auto_escalate_min_severity`, `cooldown_enabled`, `cooldown_seconds_per_anomaly`, `max_calls_per_day`, `auto_execute_advice`, `auto_execute_max_risk`, `auto_apply_config_rules`, `auto_execute_low_risk_advice` | Hardened hybrid AI triage routing with prompt-injection delimiters, command validation, Ollama circuit breaker, local confidence floor (`0.65`), severity threshold (`high`), optional per-anomaly cooldown (`cooldown_enabled: false` by default; `21600s` when enabled), safe default `auto_execute_advice: false` / `auto_execute_max_risk: "low"` / `auto_apply_config_rules: false`, and hard daily cloud call cap (`10`). |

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

# Test off-box alerting across all configured channels (Telegram / Webhook / ntfy / Syslog)
sudo sentinel-healer test-alert

# Verify cryptographic SHA-256 integrity of the forensic event ledger
sudo sentinel-healer verify-ledger

# Human-approved cloud escalation or advice application (always review 'advice' first!)
sudo sentinel-healer escalate <index>
sudo sentinel-healer apply-advice <index>
```

### FritShield Unity HUD Lifecycle, User's Guide, Uninstallation & Artifact Separation

> **Start Here:** See the **[FritShield Unity HUD User's Guide](docs/UNITY_HUD_USERS_GUIDE.md)** for a complete tour of every HUD bar, symbol, color badge, acronym, adaptive GenUI v2 prompt, CLI dropdown command, Sniper planner workflow, BashCraft pop-up tunnel, and MobileMan companion option — or click **`? Guide`** inside the HUD top bar (or run `guide` in `Ctrl+\`` CLI).

FritShield Unity HUD (`127.0.0.1:8797`) can be removed or re-installed independently on any Host or Workstation without disabling `fritshield-updater.service` or affecting core security daemons (`sentinel-healer`, `fritnet-host-hive`, `fritnet-client-ai`, `sentinel-console`).

```bash
# Preview every service, file, symlink, plugin hook, and directory that would be removed (zero changes)
./scripts/uninstall-unity-hud.sh --dry-run

# Cleanly uninstall Unity HUD runtime & write persistent updater opt-out (/etc/fritshield-unity/disabled)
./scripts/uninstall-unity-hud.sh

# Uninstall Unity HUD AND purge user config/audit/webapp state
./scripts/uninstall-unity-hud.sh --purge

# Explicitly re-install Unity HUD (automatically clears /etc/fritshield-unity/disabled opt-out)
./scripts/install-unity-hud.sh

# Build & manage standalone fritshield-unity Debian package via apt/dpkg
python3 deb_builder/build_debs.py --role unity
sudo apt install ./dist/fritshield-unity_0.4.0_amd64.deb
sudo apt remove fritshield-unity      # or: sudo apt purge fritshield-unity
```

#### Installed Runtime Artifacts vs. Local Source Checkouts

| Category | Paths | Uninstall Behavior |
|---|---|---|
| **Installed System Runtime** | `/opt/sentinel-healer/fritshield_unity/` | Removed by `uninstall-unity-hud.sh` (single `sudo`/`pkexec` prompt) or `apt remove fritshield-unity`. |
| **Updater Opt-Out & Role State** | `/etc/fritshield-unity/disabled`, `/etc/fritshield-unity/role.conf`, `/etc/fritnet/updater.conf` (`unity_auto_upgrade: false`) | Written on uninstall/`apt remove` so `fritshield-updater.service` stays active for other suite components without reinstalling Unity; cleared automatically by `install-unity-hud.sh` or `apt install`. |
| **User Service, Launchers, Shortcuts & Icons** | `~/.config/systemd/user/fritshield-unity-hud.service`, `~/.local/bin/fritshield-unity-*`, `~/.local/share/applications/fritshield-unity.desktop`, `~/Desktop/fritshield-unity.desktop`, `~/.local/share/icons/hicolor/*/apps/fritshield-unity.*` | Stopped, disabled, and removed on uninstall (restoring `sentinel-console.desktop` if redirected). |
| **Plugin / Carrier Hooks & Routes** | `~/.config/fritshield-unity/{plugins,carriers,hooks,mobileman*}`, BashCraft/OpenCode/Antigravity Unity carrier symlinks & stale `:8797` MobileMan route keys | Removed/pruned cleanly so no dangling symlinks or stale MobileMan routing entries remain (preserving Antigravity `agy`, OpenCode, and BashCraft audit ledgers). |
| **User Config & Audit State** | `~/.config/fritshield-unity`, `~/.local/state/fritshield-unity`, `~/.local/state/fritshield-unity-sandbox` | Preserved by default; deleted only when `--purge` (or `apt purge fritshield-unity`) is passed. |
| **Local Source Checkouts** | `~/sentinel-stack` (`~/sentinel-stack/fritshield_unity`), `~/fritshield-unity`, `~/bashcraft` | **Strictly protected — NEVER modified or deleted.** `uninstall-unity-hud.sh` checks `git status` and warns if uncommitted work is present while leaving all source checkouts untouched. |

### Automated Test Suite & Static Security Gate

```bash
# Full automated test suite
/opt/sentinel-healer/venv/bin/python3 -m unittest discover -s tests -v

# Deterministic local static security gate (Bandit + Semgrep + custom rules + Trivy)
./scripts/pre_deploy_sec_scan.sh .

# Sniper AI continual local training (3-Class Atlas + scrubbed HUD chat digest + Ollama rebuild + optional LoRA)
./scripts/train_sniper_local.sh --skip-lora            # Fast SFT dataset + Ollama profile refresh
./scripts/train_sniper_local.sh --size 0.5b --epochs 3 # Full isolated CPU LoRA fine-tune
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
brain         # OpenCode minimal interactive console using local Ollama gemma4-fast ($0.00)
cloudbrain    # OpenCode minimal interactive console using Gemini Flash-Lite Latest
webbrain      # Print one-time browser pairing link for OpenCode Web UI (opencode pair)
oc            # Full OpenCode TUI (defaults to local Ollama gemma4-fast)
hands         # Autonomous desktop hands using local Ollama (gemma4-fast, $0.00, unlimited steps)
hands-ollama  # Explicit local Ollama desktop hands (gemma4-fast, $0.00, unlimited steps)
hands-auto    # Hybrid desktop hands (Ollama local first, auto-escalates to Gemini if stuck)
hands-gemini  # Cloud Gemini Vision desktop hands (gemini-flash-lite-latest, unlimited steps)
hands-tg      # Local Ollama ($0.00) Telegram channel monitor & scheduled verbatim poster
```

For `agent-hands`, override target display/monitor, Ollama model, or step cap — or launch Telegram Channel Admin non-interactively:

```bash
# Override display region or Ollama model
ROI_X=0 ROI_Y=0 ROI_W=1920 ROI_H=1080 hands-ollama --model gemma4-smart --max-steps 50

# Interactive Telegram channel admin & continuous visual monitor (100% local Gemma 4, $0.00)
hands-tg

# Non-interactive Telegram channel monitor with repeating interval and/or 24h clock times
agent-hands --provider ollama --tg-message "Channel update!" --tg-every 30m --tg-at 09:00,21:00
```

> **Failsafe:** Slamming the mouse cursor into any screen corner immediately aborts `agent-hands` (`pyautogui.FAILSAFE = True`).

---

## Safety Model & Cost Protection

Sentinel Stack is designed around **defense-in-depth safety controls**:

- **Audit-Only Default (`--dry-run`)**: Running `self_healer.py` manually never mutates the system unless `--enforce` is explicitly passed.
- **Human-in-the-Loop AI Actions**: `auto_execute_advice`, `auto_apply_config_rules`, and `auto_execute_low_risk_advice` are all `false` by default in `config/sentinel_config.example.json` (with `auto_execute_max_risk: "low"`). AI diagnoses are queued to `pending_advice.json`; escalating to cloud (`escalate`) or applying advice (`apply-advice`) requires explicit operator approval and automatically backs up `sentinel_config.json` to the Golden-Master Vault first.
- **Service Circuit Breakers**: Stops restarting flapping units after 3 attempts within 15 minutes to avoid cascading failures.
- **Zero-Cost Local Priority**: Healthy scans consume zero LLM tokens. Unresolved anomalies hit local Ollama (`$0.00`) first; cloud escalation is gated by severity, confidence, optional per-anomaly cooldowns (`cooldown_enabled`), and a hard daily budget.
- **Zero-Trust Control Plane & Verified Bootstrap**: All delegated Hive tasks enforce fail-closed HMAC-SHA256 verification, target-node binding, and nonce replay checks; Host→Workstation C2 uses Ed25519 signatures with SQLite WAL nonce ledgers; LAN workstation bootstrap uses pinned Host TLS CA (`X-CA-SHA256`) + Ed25519-signed `install.sh.sig` and `.deb` manifests; Unity HUD authenticates via zero-argv `POST /auth/bootstrap` single-use tickets; and local Hive chat tokens are strictly `0600 root:root`.
- **Deterministic Static Security Gate**: Version-controlled `./scripts/pre_deploy_sec_scan.sh` (Bandit + Semgrep `p/default` + custom rules in `scripts/.semgrep.yml` + Trivy `vuln,misconfig,secret`) enforced automatically via `.githooks/pre-push` (dev tooling excluded from production `.deb` packages). See [docs/SECURITY_AUDIT_SUMMARY.md](docs/SECURITY_AUDIT_SUMMARY.md) for the complete R1–R6 audit trail.
- **Secret Redaction & Zero-Secret Repository Discipline**: `redact_secrets` strips API keys, bot tokens, Authorization headers, PEM private keys, and credential assignments from off-box alerts and tamper-evident `ForensicLedger` entries before writing/dispatching, while `.env`, `sentinel_config.json`, `state.json`, `pending_advice.json`, and backup files are excluded via `.gitignore`.

---

## Extensibility & Platform Roadmap

Sentinel Stack is built as a long-term AI security agent foundation. Beyond current local endpoint defense, remote website scanning, and desktop hands, the architecture is structured to grow into:

- **Network & NAS Share Sentinel Engine**: Activating the `network_sentinel` config schema for mounted SMB/NFS integrity hashing, suspicious extension detection, world-writable/permission-lock auditing, and ClamAV scanning of shared storage.
- **Multi-Host / LAN Fleet Compute Offload**: Extending Fritnet LAN nodes with authenticated read-only inference offload routing (see [docs/ROADMAP.md](docs/ROADMAP.md)) alongside centralized status aggregation and coordinated remediation.
- **SIEM & Alerting Integrations**: Streaming `--json` structured telemetry and journald priority logs into external SIEMs, webhooks, or mobile incident dashboards.
- **Pluggable OpenCode Security Skills & Tools**: Adding specialized local/hybrid diagnostic tools, forensic playbooks, log hunters, and automated compliance checks accessible through `brain` / `webbrain`.
- **Policy-as-Code & Drift Hardening**: Expanded CIS/Linux benchmark checks, container/Docker runtime guards, and automated threat-intel feed integration.

---

## Troubleshooting

- **ClamAV warnings on `/tmp` sockets (`Not supported file type`)**: Normal when `clamdscan` encounters X11/D-Bus/Chrome Unix domain sockets in `/tmp`. Sentinel detects that `clamd` is healthy via `--ping` and logs a non-fatal warning without falling back to slow `clamscan`.
- **LAN or Host Hive ports flagged as unauthorized**: Ensure `process_guard.allow_local_subnet_ports` is `true`, your LAN CIDR is listed in `allowed_subnets`, and expected Hive ports (`8790`, `8791`) or interfaces are listed in `allowed_listening_ports` / `network_perimeter.allowed_interfaces`.
- **After editing a watched file (`/etc/ssh/sshd_config`, `/etc/hosts`, etc.)**: Immediately re-run `sudo sentinel-healer --config /etc/sentinel-healer/sentinel_config.json --init-baseline` so the daemon does not treat your authorized edit as tampering and revert it from the Golden-Master Vault.
- **Ollama unreachable (`127.0.0.1:11434`)**: Verify `systemctl status ollama.service` and confirm models exist with `ollama list`. Re-run `./bootstrap.sh` if `gemma4-fast` or `gemma4-smart` is missing.
- **Upgrading an existing installation**: Pull the latest git commits and re-run `sudo ./install.sh` (your existing `/etc/sentinel-healer/sentinel_config.json` and `/etc/sentinel-healer/.env` are preserved).
