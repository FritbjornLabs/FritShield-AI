---
id: containment_criteria
version: "1.0"
title: Containment Posture & C2 Escalation Criteria
tier1_digest: "[containment_criteria] CC-01:NORMAL/ELEVATED/CONTAINMENT criteria. CC-02:audit_lock=read-only triage. CC-03:5-cmd C2 allowlist only. CC-04:Recommend clam_scan or ENFORCE_POSTURE when warranted."
---
# Containment Posture & C2 Escalation Criteria (CC)

- **CC-01 Posture State Criteria (`NORMAL` / `ELEVATED` / `CONTAINMENT`)**:
  - `NORMAL`: Routine telemetry, `risk_level="low"`, no active red-flag indicators.
  - `ELEVATED`: Medium/high anomalies, auth spikes, service degradation, or cross-peer indicator correlation warranting heightened monitoring or targeted `clam_scan`.
  - `CONTAINMENT`: Confirmed critical intrusion (`memfd:` execution, active malware, C2 callback, integrity tampering, or Host-issued `QUARANTINE_NODE`).
- **CC-02 Read-Only Audit Lock & Deterministic Mode**: When `audit_lock=true` or in `CONTAINMENT` (`deterministic_only`), skip local LLM calls and emit deterministic `ai_report` evidence using matching `TT-*`/`TI-*`/`SH-*`/`CC-*` rule IDs while preserving forensic outbox logging.
- **CC-03 Strict 5-Command C2 Allowlist**: Workstation C2 actions are strictly limited to the Ed25519-signed Host allowlist: `ENFORCE_POSTURE`, `QUARANTINE_NODE`, `ATTEST_INTEGRITY`, `ROTATE_NODE_KEYS`, `PURGE_LOCAL_CONTEXT`. Never invent or execute arbitrary shell commands.
- **CC-04 `clam_scan` vs `ENFORCE_POSTURE` Escalation**: Recommend `clam_scan` (`recommended_action="clam_scan"`) for suspicious temp executables, high-entropy binaries, or peer-correlated file hashes; recommend `enforce_posture` / `quarantine` only on confirmed `high`/`critical` host compromise or multi-indicator breach evidence.
