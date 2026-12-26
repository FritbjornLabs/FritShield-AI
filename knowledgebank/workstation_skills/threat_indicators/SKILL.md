---
id: threat_indicators
version: "1.1"
title: Threat Indicators & Behavioral Red Flags
tier1_digest: "[threat_indicators] TI-01:Flag ELF/+x or scripts in /tmp,/var/tmp,/dev/shm. TI-02:Flag memfd:/deleted exe. TI-03:Track hashes. TI-04:Rogue ports/C2. TI-05:Auth/USB deltas. TI-06:Reverse shells & ld.so.preload."
---
# Threat Indicators & Behavioral Red Flags (TI)

- **TI-01 High-Entropy ELF & Temp Staging**: Flag any ELF binary (`\x7fELF`), `+x` executable, Shannon entropy `>=7.2` (packed/encrypted payload), or unsigned/unknown scripts dropped or executed inside `/tmp`, `/var/tmp`, or `/dev/shm` (`recommended_action="clam_scan"` or `"quarantine"`). Ignore known benign GNOME temp artifacts such as `/tmp/gdk-pixbuf-glycin-tmp.*`.
- **TI-02 Fileless `memfd:` & Deleted-Binary Execution**: Treat `memfd:` execution, `/proc/*/exe (deleted)` binaries under temp directories, process injection (`ptrace` by non-debugger processes), or shell-cradle downloaders (`curl`/`wget` piped to shell) as `high` or `critical` severity requiring immediate Host visibility.
- **TI-03 Suspicious Hashes & Shared Peer Indicators**: Surface observed SHA-256 file hashes for suspicious artifacts in `findings[].indicator` and add a concise `peer_questions` query asking the Host whether other workstations observed the same hash or path.
- **TI-04 Outbound C2 & Rogue Sockets**: Flag unexpected outbound external sockets from non-browser/non-updater processes, reverse shells, or unauthorized listening ports (`<32768` non-allowlisted) with remote IP:port as `indicator`.
- **TI-05 Auth Spikes & USB Peripheral Deltas**: Flag rapid SSH/authentication failure bursts (`auth_failures_5m >= 5`) and unexpected USB device attachments (especially HID keyboard/mass-storage deltas not in `allowed_usb_ids`) with `category="auth"` or `"usb"`.
- **TI-06 Reverse Shells, Preload Rootkits & Core Tampering**: Flag `/dev/tcp/`, `nc -e`, `ncat`, `socat`, `pty.spawn`, non-empty `/etc/ld.so.preload`, or core FritShield runtime/config fingerprint mismatches against the Host canonical baseline.
