"""
Modular security & autonomous operations engines for Sentinel Stack:
- ledger: Tamper-evident SHA-256 hash-chained forensic event ledger
- alerting: Multi-channel off-box alerting (Telegram, HMAC Webhook, ntfy, RFC 5424 Syslog)
- kernel_edr: Kernel-level auditd telemetry + real-time pure-Python inotify watcher
- network_sentinel: SMB/NFS mounted share integrity & malware defense
- security_utils: Command validation, prompt-injection framing, nested config updates
- triage_skill: Packaged Linux & web-forensics knowledge base for local Ollama/Gemma triage
- telegram_admin_tool: Telegram channel visual awareness & verbatim scheduled posting for agent-hands
"""

__all__ = [
    "ForensicLedger",
    "OffBoxAlertDispatcher",
    "KernelEDREngine",
    "NetworkSentinelEngine",
    "validate_remediation_command",
    "wrap_untrusted_logs",
    "set_nested_config_value",
    "privileged_cmd",
    "build_local_advisor_skill_block",
    "build_web_forensic_skill_block",
]
