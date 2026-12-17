---
id: threat_indicators
version: "1.0"
title: Threat Indicators & Behavioral Red Flags
tier1_digest: "[threat_indicators] TI-01:Flag ELF entropy>=7.2 or /tmp,/var/tmp,/dev/shm scripts. TI-02:Flag memfd: exec. TI-03:Track suspicious hashes. TI-04:Flag C2 sockets. TI-05:Flag auth spikes & USB deltas."
---
# Threat Indicators & Behavioral Red Flags (TI)

- **TI-01 High-Entropy ELF & Temp Staging**: Flag any ELF binary with Shannon entropy `>=7.2` (packed/encrypted payload) or unsigned/unknown scripts and executables dropped or executed inside `/tmp`, `/var/tmp`, or `/dev/shm` (`recommended_action="clam_scan"` or `"quarantine"`). Ignore known benign GNOME temp artifacts such as `/tmp/gdk-pixbuf-glycin-tmp.*`.
- **TI-02 Fileless `memfd:` Execution**: Treat `memfd:` execution, process injection (`ptrace` by non-debugger processes), or shell-cradle downloaders (`curl`/`wget` piped to shell) as `high` or `critical` severity requiring immediate Host visibility.
- **TI-03 Suspicious Hashes & Shared Peer Indicators**: Surface observed SHA-256 file hashes for suspicious artifacts in `findings[].indicator` and add a concise `peer_questions` query asking the Host whether other workstations observed the same hash or path.
- **TI-04 Outbound C2 & Rogue Sockets**: Flag unexpected outbound external sockets from non-browser/non-updater processes, reverse shells, or unauthorized listening ports (`<32768` non-allowlisted) with remote IP:port as `indicator`.
- **TI-05 Auth Spikes & USB Peripheral Deltas**: Flag rapid SSH/authentication failure bursts (`auth_failures_5m >= 5`) and unexpected USB device attachments (especially HID keyboard/mass-storage deltas not in `allowed_usb_ids`) with `category="auth"` or `"usb"`.
