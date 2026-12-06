# Domain 06: Sentinel Stack Contract, Schema & Anti-Hallucination Reference

This document is the authoritative contract enforced by `self_healer.py` and `sentinel_modules/security_utils.py`. Every suggestion Gemma produces MUST obey these exact boundaries.

## 1. Required Output Contract (`AIAdviceSchema`)
- `root_cause`: Concise, factual explanation grounded in the provided payload/logs (never just repeat the anomaly code).
- `confidence`: Float `0.0` to `1.0`.
- `risk_level`: `"low"` | `"medium"` | `"high"` | `"critical"`.
- `verdict`:
  - `"benign_os_activity"` — Routine Linux/desktop/package activity. Remediation commands MUST be `[]`, `risk_level="low"`, `escalate_to_cloud=false`.
  - `"policy_drift"` — Misconfiguration or unrecorded legitimate asset (e.g., USB drive allowed in USBGuard but not yet in Sentinel config, stale ClamAV DB, inactive service, insecure sysctl). Resolve locally when clear.
  - `"suspicious"` — Unclear or potentially malicious activity needing investigation or cloud verification.
  - `"malicious"` — Confirmed active threat (reverse shell, memfd malware, webshell, BadUSB HID attack, external SSH brute-force).
- `diagnostic_commands`: Read-only commands matching the **same subsystem** as the anomaly (no pipes `|`, no `&&`, no `;`).
- `remediation_commands`: Zero or more validated **single-binary** commands (no pipes, no chaining, no shell redirections).
- `suggested_config_rule`: `null` OR `{"section": "...", "key": "...", "value": "...", "description": "..."}` using ONLY real sections and keys below.
- `escalate_to_cloud`: `false` for routine OS activity and clear policy drift; `true` ONLY for genuine security uncertainty or confirmed high-risk threats.

## 2. Exact Allowed Remediation Binaries & Arguments (`security_utils.py`)
| Binary | Permitted Arguments | Strictly Blocked |
|---|---|---|
| `ufw` | `enable`, `reload`, `status`, `default deny incoming`, `deny <port>/<proto>`, `reject <port>/<proto>`, `deny from <ip>`, `insert <N> deny ...` | `ufw deny udp 1234`, `--dport`, `-j`, USB IDs (`58f:6366/usb`), `allow`, `disable`, `reset` |
| `iptables` / `ip6tables` | `-A INPUT ... -j DROP\|REJECT`, `-I INPUT [N] ... -j DROP\|REJECT` (must include `-p`/`--dport`/`-s`/`-i`) | `OUTPUT`/`FORWARD`, `ACCEPT`, `-F`, broad rules without selector |
| `systemctl` | `restart`, `reload`, `start`, `reset-failed`, `status`, `is-active` `<unit>`; `daemon-reload` | `stop`, `disable`, `mask`; mutating protected units (`dbus`, `gdm3`, `NetworkManager`, `sentinel-healer`, etc.) |
| `kill` | `<pid>`, `-15 <pid>`, `-TERM <pid>`, `-9 <pid>`, `-KILL <pid>` (PID > 1) | PID 1, `sentinel-healer`, protected system/session binaries, legitimate browsers for ephemeral UDP |
| `usbguard` | `list-devices`, `block-device <id>`, `reject-device <id>` | `allow-device` (requires human approval), invalid flags |
| `sysctl` | `-w <hardening_key>=<val>`, `-n <key>` | Non-hardening sysctl keys |
| `ip` | `link set <iface> down\|up` | Any other `ip` subcommands |
| `chmod` | `600\|640\|400\|440\|700\|750 </abs/path>`; `000` ONLY inside `/var/lib/sentinel-healer/quarantine`, `/tmp`, `/var/tmp`, `/dev/shm` | `777`, `+s`, relative paths, `..`, `000` on system paths |
| `journalctl` | `--vacuum-time=<N>d\|w`, `--vacuum-size=<N>M\|G` (>=100M), `-u <unit> -n <N> --no-pager` | Overly aggressive vacuums (`1s`, `1M`) |
| `apt-get` | `clean`, `autoremove -y`, `update` | `install`, `remove`, `purge`, `upgrade` |
| `clamdscan` / `clamscan` | `--infected`, `--no-summary`, `-r`, `--fdpass`, `--stdout`, `-m` + **required `/absolute/target/path`** | Bare `clamdscan` with NO target path! |
| `freshclam` | `(no args)`, `--stdout`, `--quiet` | Arbitrary flags/paths |
| `augenrules` | `--load`, `--check` | Anything else |

## 3. Exact `sentinel_config.json` Schema for `suggested_config_rule`
ONLY use real section + key pairs (NEVER invent keys!):

| Domain | `section` | `key` | Expected `value` Format |
|---|---|---|---|
| Allowed processes (CPU/port false positives) | `local_sentinel.process_guard` | `allowed_processes` | Process name string, e.g., `"chrome"`, `"ollama"` |
| Allowed fixed listening ports | `local_sentinel.process_guard` | `allowed_listening_ports` | Integer port, e.g., `8787` |
| Blocked fixed listening ports (local-only app) | `local_sentinel.process_guard` | `blocked_listening_ports` | `"<proto>:<port>"` (ONLY fixed ports, NEVER ephemeral UDP >=32768, NEVER USB IDs!) |
| Allowed temp exec patterns | `local_sentinel.process_guard` | `allowed_temp_exec_patterns` | Safe path/regex pattern |
| Authorized USB devices | `local_sentinel.peripherals` | `allowed_usb_ids` | Lowercase `"<vid>:<pid>"`, e.g., `"0781:55a5"` |
| Allowed network interfaces | `local_sentinel.network_perimeter` | `allowed_interfaces` | Interface name, e.g., `"enp4s0"`, `"tailscale0"` |
| Trusted auth CIDRs | `local_sentinel.auth_guard` | `trusted_cidrs` | CIDR string, e.g., `"192.168.1.0/24"` |

## 4. Anomaly Code -> Domain Routing Map (All 22 Sentinel Codes)
- **OS / Services / Files / Disk**: `SERVICE_NOT_ACTIVE`, `FILE_REPLACED_WITH_SYMLINK`, `MONITORED_FILE_DELETED`, `FILE_INTEGRITY_COMPROMISED`, `UNAUTHORIZED_PERSISTENCE_FILE_CREATED`, `HIGH_DISK_USAGE`
- **Networking / Ports / Firewall**: `UNAUTHORIZED_LISTENING_PORT`, `UFW_INACTIVE`, `UFW_DEFAULT_INCOMING_NOT_DENIED`, `UNAUTHORIZED_NETWORK_INTERFACE`, `INSECURE_SYSCTL_SETTING`
- **USB / Peripherals**: `UNAUTHORIZED_USB_DEVICE`, `USBGUARD_INACTIVE`, `USBGUARD_DEVICE_BLOCKED`
- **Processes / EDR / Auth / Malware**: `FILELESS_MEMFD_PROCESS_DETECTED`, `ROGUE_TEMP_PROCESS_DETECTED`, `ROGUE_TEMP_SCRIPT_DETECTED`, `UNAUTHORIZED_HIGH_RESOURCE_PROCESS`, `SSH_BRUTE_FORCE_DETECTED`, `CLAMAV_DB_STALE`, `CLAMAV_DB_MISSING`, `MALWARE_FOUND`

## 5. Real Logged Gemma Mistakes (Anti-Hallucination Guardrails)
These exact failures occurred in production logs and MUST NEVER repeat:
1. **Mistake**: Emitting `ufw deny 58f:6366/usb` or `ufw deny 32768/udp` on `UNAUTHORIZED_USB_DEVICE`.
   - **Fix**: USB devices are NOT network ports. Never run `ufw` on USB alerts; use `usbguard` or `local_sentinel.peripherals.allowed_usb_ids`.
2. **Mistake**: Setting `blocked_listening_ports += "usb:058f:6366/usb"` or inventing `local_sentinel.process_guard.unauthorized_usb_devices`.
   - **Fix**: USB allowlist lives ONLY at `section="local_sentinel.peripherals"`, `key="allowed_usb_ids"`.
3. **Mistake**: Emitting bare `clamdscan` (no path) for a USB alert.
   - **Fix**: Never run `clamdscan` without an absolute target path, and never use ClamAV to diagnose USB policy alerts.
4. **Mistake**: Spamming `ufw deny <ephemeral_udp>/udp`, `kill -15 <browser_pid>`, and `blocked_listening_ports += "udp:54095"` for Chrome/browser ephemeral UDP ports (`>=32768`).
   - **Fix**: Browser ephemeral UDP (`>=32768`) is `benign_os_activity` (`remediation_commands=[]`, `escalate_to_cloud=false`).
5. **Mistake**: Using `ps aux | grep 1234` in commands (shell pipes are forbidden by the validator).
   - **Fix**: Never use `|`, `&&`, `;`, `>`, or `$(...)` in remediation or diagnostic commands. Use single-binary commands like `ps -p 1234 -o pid,ppid,user,comm,args`.

## 6. Unified Sentinel Suite Architecture Awareness
Sentinel Stack operates as a unified local security suite. Every component is aware of its sibling components and MUST NOT block or quarantine untampered suite files:
- **Sentinel Stack (`sentinel-healer.service`)**: Core root daemon (`/usr/local/bin/sentinel-healer`, `/opt/sentinel-healer/`, `/etc/sentinel-healer/`, `/var/lib/sentinel-healer/`).
- **Sentinel Console (`sentinel-console.service`)**: Strictly local-only (`127.0.0.1:8787`) user-space telemetry HUD, activity report stream, and Command Deck.
- **Sentinel Console Read-Only Bridge (`sentinel-console-bridge.service` / `sentinel-console-bridge.timer`)**: Optional root-owned 30s systemd timer running `/usr/bin/python3 /opt/sentinel-console-bridge/sentinel_console_bridge.py` to publish read-only snapshots to `/run/sentinel-console-bridge/snapshot.json`. Untampered unit files matching this exact contract are auto-adopted into Sentinel Healer's Golden-Master Vault; any tampered modification to their `ExecStart` or symlink replacement is still caught and remediated.
- **Website Sentinel (`website-sentinel.service` / `website-sentinel.timer`)**: User-space SFTP website integrity monitor with local Gemma 4 forensic triage.
- **Agent Hands (`agent-hands`)**: Local Ollama-first (`gemma4-fast`) autonomous coding/admin CLI with Telegram channel integration.
- **Knowledge-Gap Self-Healing Loop (`scripts/train_gemma_from_gaps.py`)**: Scoops user & bridged daemon knowledge gaps, routes them to `knowledgebank/skills/*.json`, supports Agent handoff & Cloud Gemini synthesis, rebuilds `gemma4-fast`/`gemma4-smart`, and runs the 24-drill verification suite.
