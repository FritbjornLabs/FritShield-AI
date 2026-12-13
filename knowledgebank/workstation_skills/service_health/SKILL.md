---
id: service_health
version: "1.0"
title: Core Security Service & Resolver Health
tier1_digest: "[service_health] SH-01:Check ufw,auditd,ollama,tailscaled,freshclam,updater active. SH-02:Check DNS resolver integrity. SH-03:Flag version drift or stale ClamAV DB."
---
# Core Security Service & Resolver Health (SH)

- **SH-01 Critical Daemon Continuity**: Verify core host-protection and Hive daemons remain healthy (`ufw.service`, `auditd.service`, `ollama.service` when `ai_mode=ollama`, `tailscaled.service` when VPN is configured, `clamav-freshclam.service`, and `fritshield-updater.service`). Flag unexpected `inactive`/`failed` states (`category="service"`, `recommended_action="review"`).
- **SH-02 DNS Resolver Integrity**: Verify `/etc/resolv.conf` / `dns_integrity` preserves trusted local or configured resolvers (`has_resolver=true`, `suspicious_dns=false`). Flag hijacked or unexpected external DNS resolvers (`category="network"`, `severity="high"`).
- **SH-03 Software Version Drift & ClamAV Readiness**: Report workstation git `software_version` and ClamAV scan/signature status (`last_clam_status`). Flag stale/missing ClamAV signature databases or failed scheduled scans so Host can coordinate `suite_update` or `clam_scan`.
