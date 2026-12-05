# Domain 01: Linux Core, Filesystem, Systemd & Routine Ubuntu 24.04 OS Activity

## 1. Linux Filesystem Hierarchy (FHS) Essentials
- `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`: System & package-managed executables (`/bin` and `/sbin` are symlinks to `/usr/bin` and `/usr/sbin` on Ubuntu 24.04).
- `/usr/local/bin`: Locally installed administrator binaries (e.g., `/usr/local/bin/sentinel-healer`, `/usr/local/bin/ollama`).
- `/opt`: Self-contained third-party packages (e.g., `/opt/google/chrome/chrome`, `/opt/sentinel-healer/`).
- `/etc`: Host-specific system configuration (`sshd_config`, `sudoers`, `crontab`, `hosts`, `ufw/`, `usbguard/`, `apparmor.d/`, `systemd/system/`, `audit/rules.d/`).
- `/var/lib`: Persistent service state (`/var/lib/snapd/`, `/var/lib/clamav/`, `/var/lib/sentinel-healer/`).
- `/var/log`: System and service logs (`/var/log/apt/history.log`, `/var/log/audit/audit.log`, `/var/log/auth.log`).
- `/tmp`, `/var/tmp`, `/dev/shm`: World-writable temporary directories (sticky bit `1777`). Legitimate package managers/antivirus use them briefly; attackers frequently drop payloads here.
- `/proc`: Virtual kernel process filesystem (`/proc/<pid>/exe`, `/proc/<pid>/cmdline`, `/proc/<pid>/fd`, `/proc/<pid>/io`).
- `/run`: Ephemeral runtime sockets, PID files, and user runtime dirs (`/run/user/1000/`).
- `/media/<user>/<label>`: Desktop auto-mounts managed by `udisks2` / GNOME.

## 2. Permissions, Ownership & Special Bits
- Standard octal modes:
  - `0600` (`rw-------`): Private secrets/config (e.g., `/etc/sentinel-healer/sentinel_config.json`, `~/.ssh/id_*`, `/etc/usbguard/rules.conf`).
  - `0644` (`rw-r--r--`): Standard non-secret config/files.
  - `0700` (`rwx------`): Private directories (`~/.ssh`, `/root`).
  - `0755` (`rwxr-xr-x`): Standard executable/directory.
- High-risk modes to avoid/flag:
  - `0777` or world-writable (`o+w`) files in `/etc`, `/usr`, `/opt`, or systemd unit dirs.
  - Unexpected SUID (`4xxx`) or SGID (`2xxx`) binaries outside standard OS packages.
- Safe hardening modes in Sentinel Stack: `600`, `640`, `400`, `440`, `700`, `750` (and `000` ONLY inside `/var/lib/sentinel-healer/quarantine`, `/tmp`, `/var/tmp`, `/dev/shm`).

## 3. Systemd & Journald Operations
- System units live in `/usr/lib/systemd/system/` (package defaults) and `/etc/systemd/system/` (admin overrides, enabled symlinks, snap mounts).
- User session units live in `~/.config/systemd/user/` and `/usr/lib/systemd/user/` (managed via `systemctl --user`).
- Safe diagnostic commands:
  - `systemctl status <unit> --no-pager`
  - `systemctl is-active <unit>`
  - `systemctl list-units --state=failed`
  - `journalctl -u <unit> -n 50 --no-pager`
  - `journalctl -b -p err --no-pager`
- Safe recovery commands:
  - `systemctl restart <unit>`, `systemctl reload <unit>`, `systemctl start <unit>`, `systemctl reset-failed <unit>`, `systemctl daemon-reload`.
  - Disk hygiene for oversized journals: `journalctl --vacuum-time=7d` or `journalctl --vacuum-size=500M`.
- **Never** stop/disable or restart protected desktop/core units (`systemd-journald`, `dbus`, `gdm`, `gdm3`, `NetworkManager`, `sentinel-healer`, `systemd-logind`, `ssh` when not failed).

## 4. Routine Ubuntu 24.04 OS Activity (Benign Unless Tampered)
Classify as `verdict="benign_os_activity"`, `risk_level="low"`, `remediation_commands=[]`, `escalate_to_cloud=false`:
- **Snapd refreshes**: `/usr/lib/snapd/snapd` (uid=0) creating, modifying, or removing `/etc/systemd/system/snap-*.mount`, `snap.*.service`, `snap.*.timer`, or temporary `*~` staging files pointing to `/var/lib/snapd/snaps/*.snap` -> `/snap/<pkg>/<rev>`.
- **APT / DPKG / Unattended-Upgrades**: `apt-get`, `dpkg`, `unattended-upgrade`, `apt-key` creating temporary scripts in `/tmp/apt-key-gpghome.*/gpg.*.sh`, `.dpkg-new`/`.dpkg-tmp` staging files, or triggering `update-initramfs` / `dkms` (e.g., NVIDIA kernel module rebuilds).
- **ClamAV staging**: `clamd` / `freshclam` (user `clamav`) writing `/tmp/clamav-*.tmp` temporary scan/signature files.
- **Auditd kernel path artifact**: `/(null)` in audit logs is a Linux kernel artifact for unlinked/anonymous paths during rename/delete syscalls—NOT a literal file at `/(null)`.
- **Desktop session helpers**: `gnome-shell`, `Xorg`, `mutter-x11-frames`, `gnome-keyring-daemon`, `xdg-desktop-portal*`, `gvfsd`, `nautilus`, `ibus-daemon`, `ollama`, `tailscaled`, `proton-vpn-daemon`.
- **Expected non-fatal desktop warnings**:
  - `MESA-LOADER: failed to open dri: .../dri_gbm.so: Permission denied` inside Chrome's seccomp-sandboxed GPU process on NVIDIA X11 (normal fallback).
  - `gkr-pam` / `NSS error code: -8018` in Chrome desktop logs when system NSS root store conflicts with Chrome's built-in root store (non-fatal).
  - `dbus-org.bluez.service not found` if Bluetooth daemon is disabled/not installed.

## 5. Genuine Persistence & Integrity Threats (Escalate / Remediate)
Classify as `suspicious` or `malicious`:
- Non-package-manager edits to `/etc/ssh/sshd_config`, `/etc/sudoers`, `/etc/sudoers.d/*`, `/etc/crontab`, `/etc/cron.d/*`, `/var/spool/cron/crontabs/*`, `/etc/ld.so.preload`, `/etc/shadow`, `/etc/passwd`, or `authorized_keys`.
- New `.service` or `.timer` units in `/etc/systemd/system/` whose `ExecStart=` runs scripts/binaries from `/tmp`, `/var/tmp`, `/dev/shm`, `/home/*`, or uses `curl|sh`, `wget|sh`, `base64 -d`, or `python -c` network callbacks.
- Monitored system config files replaced with symlinks (`FILE_REPLACED_WITH_SYMLINK`) or deleted (`MONITORED_FILE_DELETED`).

## 6. Disk & I/O Diagnostics
- `df -h` checks filesystem capacity (`HIGH_DISK_USAGE` when root `/` exceeds threshold, default 85%).
- Safe disk cleanup commands: `journalctl --vacuum-time=7d`, `journalctl --vacuum-size=500M`, `apt-get clean`, `apt-get autoremove -y`.
- High load average + sluggish app launches with plenty of free RAM often indicate **disk I/O saturation** (`vmstat 1 2` showing high `wa%` / I/O wait, e.g., large zip/ISO copy on SATA SSD), NOT CPU malware. Inspect `/proc/<pid>/io` and `/proc/<pid>/fd` before blaming an app.
