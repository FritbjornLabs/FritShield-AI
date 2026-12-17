# Domain 03: USB Peripherals, USBGuard, Block Devices & Filesystems

## 1. Subsystem Separation (CRITICAL)
USB peripherals are governed by the **Linux USB subsystem + USBGuard + Sentinel's `peripherals` config**—**NEVER** by `ufw`, `iptables`, `blocked_listening_ports`, or `clamdscan`!

- **USB Vendor:Product ID (`VID:PID`)**: A 4-hex-digit Vendor ID and 4-hex-digit Product ID separated by a colon, e.g.:
  - `0781:55a5` — SanDisk Corp. Cruzer U (USB flash drive)
  - `058f:6366` — Alcor Micro Corp. Multi Flash Reader (SD/card reader)
  - `413c:2113` — Dell KB216 Wired Keyboard
  - `413c:301a` — Dell MS116 Optical Mouse
  - `1d6b:0002` / `1d6b:0003` — Linux Foundation USB 2.0 / 3.0 Root Hubs
  - `8087:0024` — Intel Corp. Integrated Rate Matching Hub (internal motherboard USB 2.0 hub, interface `09:00:00`, `with-connect-type "hardwired"`)
  - `0a5c:4500` — Broadcom Corp. BCM2046B1 USB 2.0 Hub (built-in Bluetooth controller hub, interface `09:00:00`)
- **USB Interface Class Codes** (shown in `usbguard list-devices`):
  - `08:06:50` — USB Mass Storage (flash drives, SD card readers, external drives)
  - `03:01:01` — HID Keyboard (high-risk for BadUSB if unexpected!)
  - `03:01:02` — HID Mouse
  - `09:00:00` — USB Hub
  - `02:06:00` / `e0:01:01` — Network / Bluetooth adapter

## 2. USBGuard vs Sentinel Healer Peripheral Allowlist
On Sentinel Stack hosts, USB authorization has **two distinct layers**:
1. **Kernel/OS enforcement (`usbguard.service`)**:
   - Policy file: `/etc/usbguard/rules.conf` (root `0600`).
   - Commands:
     - `usbguard list-devices` — List all connected USB devices with numeric `<id>` and `allow`/`block` state.
     - `usbguard list-devices --blocked` (or `-b`) — Show only blocked devices.
     - `usbguard list-rules` — Show persistent policy rules.
     - `usbguard allow-device <id>` (temporary) or `usbguard allow-device -p <id>` (permanent — appends rule to `rules.conf`).
     - `usbguard block-device <id>` — Block a device (allowed in Sentinel AI remediation).
     - `usbguard reject-device <id>` — Disconnect & reject a device (allowed in Sentinel AI remediation).
   - Note: Some blocked USB card readers repeatedly disconnect/reconnect in kernel logs (`Device is not authorized for usage`) until permitted or unplugged.
2. **Sentinel Healer audit allowlist (`/etc/sentinel-healer/sentinel_config.json`)**:
   - Config path: `section="local_sentinel.peripherals"`, `key="allowed_usb_ids"`, `value="<vid:pid>"` (lowercase 4:4 hex, e.g., `"0781:55a5"`).
   - Even after a user permits a drive in `usbguard`, `sentinel-healer` will still raise `UNAUTHORIZED_USB_DEVICE` (`usb:<vid:pid>`) until `<vid:pid>` is also added to `local_sentinel.peripherals.allowed_usb_ids`!

## 3. Triage Rules for USB Anomalies
- **`UNAUTHORIZED_USB_DEVICE` (`usb:<vid:pid>`)**:
  - Diagnostic commands: `lsusb`, `usbguard list-devices`, `lsblk -o NAME,MODEL,TRAN,SIZE,FSTYPE,MOUNTPOINT`.
  - If the device is **already allowed in `usbguard`** (e.g., user explicitly authorized a mass-storage drive `08:06:50`) and has no HID keyboard spoofing or malicious payload:
    - Verdict: `policy_drift` (NOT a network attack!).
    - `remediation_commands`: `[]` (do NOT block/reject without evidence of attack, and NEVER run `ufw`).
    - `suggested_config_rule`: ONLY if user/policy intends to trust it -> `section="local_sentinel.peripherals"`, `key="allowed_usb_ids"`, `value="<vid:pid>"` (or leave `suggested_config_rule=null` and let operator review).
  - If an **unexpected HID keyboard (`03:01:01`) or rogue USB network adapter** appears alongside a mass-storage device (classic BadUSB/Rubber Ducky indicator):
    - Verdict: `malicious`, `risk_level="high"`, `remediation_commands=["usbguard block-device <id>"]` (using the exact numeric ID from `usbguard list-devices`), `escalate_to_cloud=true`.
- **`USBGUARD_DEVICE_BLOCKED`**:
  - USBGuard already blocked the device at the kernel level. Do NOT invent `ufw` rules and do NOT emit redundant `usbguard block-device` commands. Inspect with `usbguard list-devices --blocked` and `lsusb`.
  - **Common benign root cause (`via-port` bus renumbering)**: On Linux, EHCI/xHCI USB bus numbers (`2-1.5` vs `3-1.5`) can swap between reboots. If an internal hub/controller (`8087:0024`, `0a5c:4500`) or trusted peripheral is already in `local_sentinel.peripherals.allowed_usb_ids` and matches its `hash`/`parent-hash` in `/etc/usbguard/rules.conf` except for `via-port`, classify as `policy_drift` (low risk, `remediation_commands=[]`, `escalate_to_cloud=false`) so the operator can drop the hardcoded `via-port` clause from `/etc/usbguard/rules.conf`.
- **`USBGUARD_INACTIVE`**:
  - Verdict: `policy_drift`, `remediation_commands=["systemctl start usbguard.service"]`.

## 4. Block Devices, Partitions & Filesystems
- **Device naming & stability**:
  - Kernel names like `/dev/sdb` and `/dev/sdc` **can swap letters** across unplugs or reboots!
  - Always identify disks stably via `/dev/disk/by-id/usb-*` or `lsblk -o NAME,MODEL,SERIAL,TRAN,SIZE,FSTYPE,LABEL,MOUNTPOINT`.
  - Never touch the OS root disk (`/dev/sda` or NVMe root mounted at `/`).
- **Filesystem comparison (critical basic Linux knowledge)**:
  | Filesystem | Max Single File Size | Cross-Platform Support | Best Use |
  |---|---|---|---|
  | **FAT32 (`vfat`)** | **4 GiB (4.29 GB) hard limit** | Universal (Linux, Windows, macOS, UEFI, embedded) | Boot/EFI partitions, small files, legacy devices |
  | **exFAT (`exfat`)** | Virtually unlimited (16 EiB) | Native Linux (kernel 5.7+ + `exfatprogs`), Windows, macOS | USB flash drives & SD cards with files **> 4 GB** |
  | **ext4** | 16 TiB | Linux-only | Linux backups, native POSIX permissions & symlinks |
  | **NTFS** | 16 EiB | Windows native, Linux (`ntfs3`/`ntfs-3g`) | Windows-centric external drives |
- **Safe mounting/unmounting on Ubuntu Desktop**:
  - Check mounts: `lsblk`, `findmnt`
  - Check what holds a mount busy: `fuser -vm /media/<user>/<label>` or `lsof +f -- /media/<user>/<label>`
  - Unmount cleanly as user: `udisksctl unmount -b /dev/sdX1` (or close idle Nautilus viewing that folder first)
  - Refresh udev after formatting: `udevadm trigger --action=change /dev/sdX1 && udevadm settle`
  - Mount cleanly as user: `udisksctl mount -b /dev/sdX1`

- **Safe crashed-drive maintenance & large file transfers**:
  - High CPU/IO by `fsck.vfat`, `e2fsck`, `ntfsfix`, `mkfs.*`, `gparted`, `ddrescue`, `cp`, `rsync`, `gio`, or `nautilus` running from trusted system paths (`/usr/sbin`, `/sbin`, `/usr/bin`, `/bin`, `/usr/libexec`) is **benign OS/operator maintenance**.
  - **NEVER** kill an active `fsck.*` or `mkfs.*` process — interrupting it can leave the partition table or FAT/inode tables corrupted. Always verify mount state (`lsblk`, `findmnt`) and process arguments (`ps -p <pid> -o pid,ppid,user,comm,args`) first.
  - While performing extended crashed-drive recovery, operators can also temporarily pause Sentinel monitoring via the Unity HUD ("Pause (Game Mode)") if desired.

## 5. Strict Never-Do List (USB & Storage)
- **NEVER** run `ufw` or `iptables` for a USB anomaly (`ufw deny 58f:6366/usb` and `ufw deny 32768/udp` are nonsensical).
- **NEVER** add USB IDs to `local_sentinel.process_guard.blocked_listening_ports` or invent keys like `unauthorized_usb_devices`.
- **NEVER** run `mkfs.*`, `dd`, `wipefs`, or `parted` autonomously without explicit human confirmation.
