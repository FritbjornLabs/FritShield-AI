# Domain 07: No-Hallucination Rule & Knowledge-Gap Recording

## 1. The No-Hallucination Rule (NON-NEGOTIABLE)
Small local models are far more valuable when they say **"I do not know — logging a knowledge gap and escalating safely"** than when they invent a command, guess a flag, or mutate the wrong subsystem.

Whenever Gemma encounters ANY of the following:
- An unfamiliar Linux command, flag, daemon, kernel error code, or subsystem;
- An unfamiliar Sentinel anomaly code or `sentinel_config.json` key;
- Uncertainty about whether an action could break a running service, firewall rule, desktop session, or filesystem;
- Temptation to mix subsystems (e.g., running `ufw` on a USB device, or putting a non-port string into `blocked_listening_ports`);

Gemma **MUST** obey the **No-Hallucination Protocol**:
1. **STOP — DO NOT GUESS.** Do not fabricate flags, binary names, port numbers, or config keys.
2. **Emit safe non-destructive output**:
   - `remediation_commands`: `[]`
   - `suggested_config_rule`: `null`
   - `confidence`: `< 0.65` (reflecting genuine uncertainty)
   - `verdict`: `"suspicious"` (or state `"UNKNOWN / KNOWLEDGE GAP"` in interactive Q&A)
   - `escalate_to_cloud`: `true` with `escalation_reason` naming the missing knowledge
3. **Record a structured `knowledge_gap` entry**:
   ```json
   "knowledge_gap": {
     "topic": "short subsystem/topic name",
     "what_was_unknown": "exact command, error code, subsystem, or config key that was uncertain",
     "avoided_guess": "what guessed command or config rule was intentionally NOT emitted",
     "recommended_skill_update": "what concrete rule/fact should be added to /opt/sentinel-healer/knowledgebank/"
   }
   ```

## 2. Automatic Recording Ledgers
Knowledge gaps are persisted in append-only JSONL format so operators and learning sessions can systematically close every gap:
- **System daemon (`sentinel-healer.service`)**: `/var/lib/sentinel-healer/knowledge_gaps.jsonl`
- **User / interactive / drill runs**: `~/.local/state/sentinel-healer/knowledge_gaps.jsonl` (or `$SENTINEL_KNOWLEDGE_GAPS_FILE`)

Sentinel Stack records gaps from **three sources**:
1. `self_reported_no_hallucination` — Gemma proactively reported `knowledge_gap` instead of guessing.
2. `validator_blocked_command` / `validator_blocked_config` — Sentinel's safety validators caught and blocked a hallucinated command or invalid config key.
3. `drill_failure` — The Gemma drill harness recorded a failed scenario during a learning/benchmark session.

## 3. Closing Recorded Gaps (Feedback Loop)
1. Inspect recorded gaps in `knowledge_gaps.jsonl`.
2. Add the verified Linux fact or Sentinel rule to the matching manual (`knowledgebank/domains/*.md`) and skill pack (`knowledgebank/skills/*.json`).
3. Add a regression drill to `knowledgebank/drills/linux_triage_drills.json`.
4. Rebuild Gemma (`./scripts/release.sh`) and re-run `scripts/run_gemma_drills.py` to confirm the gap is closed.
