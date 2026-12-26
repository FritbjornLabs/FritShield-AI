---
id: service_health
version: "1.0"
title: Core Security Service & Resolver Health
tier1_digest: "[service_health] SH-01:Check ufw,auditd,ollama,freshclam,updater active. SH-02:Check DNS resolver. SH-03:Verify code_tree_fingerprint vs Host (benign update vs tampering)."
---
# Core Security Service & Resolver Health (SH)

- **SH-01 Critical Daemon Continuity**: Verify core host-protection and Hive daemons remain healthy (`ufw.service`, `auditd.service`, `ollama.service` when `ai_mode=ollama`, `clamav-freshclam.service`, and `fritshield-updater.service`). Flag unexpected `inactive`/`failed` states (`category="service"`, `recommended_action="review"`).
- **SH-02 DNS Resolver Integrity**: Verify `/etc/resolv.conf` / `dns_integrity` preserves trusted local or configured resolvers (`has_resolver=true`, `suspicious_dns=false`). Flag hijacked or unexpected external DNS resolvers (`category="network"`, `severity="high"`).
- **SH-03 Software Version, Canonical Code Fingerprint & Rollback Readiness**: Report workstation `software_version`, `hive_script_fingerprint`, `code_tree_fingerprint`, `config_fingerprint`, `rollback_status`, and `last_clam_status`. When fingerprints change to match a verified Host update/rollback with a healthy health gate, treat as benign lifecycle change; when core files or configs drift without matching a verified Host release, escalate immediately as tampering.
