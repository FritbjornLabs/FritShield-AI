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

from .security_utils import (
    is_allowed_sysctl_key,
    is_loopback_ollama_url,
    parse_strict_json_object,
    privileged_cmd,
    redact_secrets,
    redact_secrets_in_obj,
    resolve_ollama_chat_url,
    scan_and_sanitize_prompt_injection,
    set_nested_config_value,
    validate_remediation_command,
    wrap_untrusted_logs,
    harden_process_memory_dumpable,
)

__all__ = [
    "ForensicLedger",
    "OffBoxAlertDispatcher",
    "KernelEDREngine",
    "NetworkSentinelEngine",
    "validate_remediation_command",
    "scan_and_sanitize_prompt_injection",
    "wrap_untrusted_logs",
    "redact_secrets",
    "redact_secrets_in_obj",
    "resolve_ollama_chat_url",
    "is_loopback_ollama_url",
    "parse_strict_json_object",
    "is_allowed_sysctl_key",
    "set_nested_config_value",
    "privileged_cmd",
    "build_local_advisor_skill_block",
    "build_web_forensic_skill_block",
    "harden_process_memory_dumpable",
    "FritnetClientAI",
    "FritnetHostHive",
    "FritnetHiveServer",
    "discover_hive_host",
    "configure_local_hive_network",
    "run_client_sync_cycle",
    "HIVE_SCHEMA_VERSION",
]
