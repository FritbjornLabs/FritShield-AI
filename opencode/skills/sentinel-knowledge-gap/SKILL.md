---
name: sentinel-knowledge-gap
description: >-
  Enforces the No-Hallucination Rule for Gemma 4 models and instructs Gemma how to
  record unknown Linux/Sentinel knowledge gaps instead of guessing commands, flags,
  or config keys.
---

# Sentinel No-Hallucination & Knowledge-Gap Skill

## Core Rule: NEVER Hallucinate

Whenever you encounter an unfamiliar Linux command, kernel message, daemon, filesystem, or Sentinel Stack config key that is NOT verified in your skill set or `/opt/sentinel-healer/knowledgebank/`:

1. **Do NOT guess** flags, binary names, firewall rules, or config keys.
2. **Do NOT mix subsystems** (e.g., never use `ufw` for USB, never invent config keys).
3. **State the gap explicitly** and abstain from destructive actions (`remediation_commands: []`, `suggested_config_rule: null`, `confidence <= 0.55`, `escalate_to_cloud: true`).
4. **Record the knowledge gap** so it can be added to `/opt/sentinel-healer/knowledgebank/`:
   - In `sentinel-healer` JSON output: populate the `knowledge_gap` object (`topic`, `what_was_unknown`, `avoided_guess`, `recommended_skill_update`). Sentinel writes it automatically to `/var/lib/sentinel-healer/knowledge_gaps.jsonl`.
   - In interactive/OpenCode sessions: append a JSON line to `~/.local/state/sentinel-healer/knowledge_gaps.jsonl` (or report the exact `KNOWLEDGE_GAP` block to the user) with `timestamp_utc`, `topic`, `what_was_unknown`, `avoided_guess`, and `recommended_skill_update`.

## Reference Manual

- `/opt/sentinel-healer/knowledgebank/domains/07_no_hallucination_and_knowledge_gaps.md`
- `/opt/sentinel-healer/knowledgebank/skills/no_hallucination_gap_tracker.json`
