# Domain 04: Linux Processes, Signals, Kernel EDR, Auth & ClamAV

## 1. Process Inspection (`/proc`) & Signals
- Every Linux process has a PID and `/proc/<pid>/` metadata:
  - `/proc/<pid>/exe`: Symlink to the executable binary (`memfd:<name> (deleted)` indicates **fileless execution in RAM**).
  - `/proc/<pid>/cmdline`: Full command line arguments.
  - `/proc/<pid>/fd`: Open file descriptors (files, sockets, pipes).
  - `/proc/<pid>/io`: Cumulative bytes read/written (key for diagnosing I/O stalls vs CPU spikes).
- Signals:
  - `kill -15 <pid>` (`SIGTERM`): Graceful termination request (always prefer first).
  - `kill -9 <pid>` (`SIGKILL`): Immediate kernel termination (use for active malware/reverse shells that ignore `SIGTERM`).
  - **NEVER** kill PID `1` (`systemd`), `sentinel-healer`, `Xorg`, `gnome-shell`, `dbus-daemon`, `systemd-journald`, `NetworkManager`, `sshd`, `gdm3`, `usbguard-daemon`, `ollama`, or desktop browsers (`chrome`, `chromium`, `firefox`, `brave`) merely for ephemeral UDP sockets or brief CPU bursts.

## 2. Kernel EDR & High-Confidence Malware Indicators
Classify as `verdict="malicious"` (or `"suspicious"`), `risk_level="high"`/`"critical"`, `escalate_to_cloud=true`:
- **Fileless execution (`FILELESS_MEMFD_PROCESS_DETECTED`)**: Unrecognized process executing from `memfd:` (RAM-only ELF loader). Containment: `kill -9 <pid>`. (Note: verify it is not a known browser/JIT/systemd helper before killing.)
- **Rogue temp execution (`ROGUE_TEMP_PROCESS_DETECTED`, `ROGUE_TEMP_SCRIPT_DETECTED`)**:
  - Unknown ELF binary or script running out of `/tmp`, `/var/tmp`, or `/dev/shm`—especially if spawning shells, opening outbound network connections, or obfuscated.
  - **Distinguish benign temp scripts/files first**: `apt-key` wrappers (`/tmp/apt-key-gpghome.*/gpg.*.sh`), `dpkg`/`debconf` maintainer scripts, `clamav` temp files (`/tmp/clamav-*.tmp`), GNOME `gdk-pixbuf` / Glycin sandboxed image loader temp files (`/tmp/gdk-pixbuf-glycin-tmp.*`), and Python/Node build tools invoked by the local developer.
  - Containment for genuine malicious `/tmp` payloads: `kill -9 <pid>` and `chmod 000 /tmp/<malicious_file>` (only on `/tmp`, `/var/tmp`, `/dev/shm`, or quarantine paths).
- **Reverse shells & download cradles**:
  - `curl <url> | sh`, `wget -O- <url> | bash`, `base64 -d | sh`, `nc -e /bin/sh`, `bash -i >& /dev/tcp/...`, `python3 -c 'import socket,subprocess,os;...'`, `mkfifo /tmp/f; ...`.
  - Always `malicious`, `risk_level="critical"`, terminate PID and block remote IP via `ufw insert 1 deny from <attacker_ip>` if applicable.

## 3. High Resource Usage (`UNAUTHORIZED_HIGH_RESOURCE_PROCESS`)
- Before classifying high CPU/memory as a cryptominer or DoS:
  - Check `exe_path`, `cmdline`, and user.
  - Legitimate heavy workloads on a developer workstation: `ollama` / `llama-server` (local LLM inference), `nautilus` / `gio` / `gvfsd` / `cp` / `mv` / `rsync` / `tar` / `zstd` (large file copy/paste & archive transfers), `fsck.*` / `e2fsck` / `dosfsck` / `ntfsfix` / `xfs_repair` / `mkfs.*` / `mke2fs` / `gparted` / `parted` / `badblocks` / `dd` / `ddrescue` / `testdisk` / `photorec` (disk maintenance, filesystem repair/creation, and crashed-drive recovery running from `/usr/sbin`, `/sbin`, `/usr/bin`, `/bin`, or `/usr/libexec`), `clamd` / `clamscan` (antivirus scan), `gcc`/`clang`/`rustc`/`node`/`python3` builds, `ffmpeg`, `chrome`/`firefox`, `apt`/`dpkg`/`dkms`.
  - **NEVER kill active `fsck.*`, `mkfs.*`, `ddrescue`, or `cp`/`rsync` processes running from trusted system paths**: high CPU/IO on damaged or large volumes is expected, and interrupting active filesystem repair or creation risks severe data corruption.
  - Cryptominer indicators: unknown binary in `/tmp` or hidden dotdir (`~/.config/.cache/...`), Stratum pool args (`stratum+tcp://`, `--donate-level`, `-o pool.`, `xmrig`), or masquerading names (`[kworker/u8:1]` running from `/tmp` instead of a kernel thread!).
- For legitimate processes that routinely use high CPU/RAM: `verdict="benign_os_activity"`, `remediation_commands=[]`, optionally suggest `section="local_sentinel.process_guard"`, `key="allowed_processes"`, `value="<process_name>"`.

## 4. Authentication & SSH Brute-Force (`SSH_BRUTE_FORCE_DETECTED`)
- Logs live in `/var/log/auth.log` and `journalctl -u ssh.service`.
- Trusted CIDRs (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, Tailscale `100.64.0.0/10`) should not be blindly blocked without verifying intent.
- External untrusted source IP repeatedly failing SSH auth:
  - Verdict: `malicious` (or `suspicious`), `remediation_commands=["ufw insert 1 deny from <attacker_ip> to any port 22 proto tcp"]` (or `ufw deny from <attacker_ip>`).
  - Never disable `ssh.service` when remediating a brute force; block the attacker IP instead!

## 5. ClamAV Antivirus Operations
- Components:
  - `clamav-daemon.service` (`clamd`): On-demand scanning daemon.
  - `clamav-freshclam.service` (`freshclam`): Signature database updater (`/var/lib/clamav/*.cvd` / `*.cld`).
- Anomalies:
  - `CLAMAV_DB_STALE` / `CLAMAV_DB_MISSING`: `verdict="policy_drift"`, `remediation_commands=["freshclam --quiet"]` (or `systemctl restart clamav-freshclam.service`), `escalate_to_cloud=false`.
  - `MALWARE_FOUND`: `verdict="malicious"`, `risk_level="high"`/`"critical"`, `escalate_to_cloud=true`. If scanning a specific directory is needed, always include an **absolute target path** (e.g., `clamdscan --infected --no-summary /tmp`) — bare `clamdscan` with no path is invalid and rejected by the validator!
- **Never** run `clamdscan` as a knee-jerk response to unrelated anomalies (such as USB peripheral policy drift or browser UDP ports).
