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

## 3. Closing Recorded Gaps (Automated & Agent Self-Healing Feedback Loop)
1. **Automatic threshold escalation**: Whenever unique unresolved gaps in `knowledge_gaps.jsonl` reach `ai_advisor.knowledge_gap_escalate_threshold` (default `3`), `sentinel-healer` automatically writes a structured handoff packet to `/var/lib/sentinel-healer/knowledge_gap_escalation.json` and logs a self-healing notice.
2. **Scoop & escalate gaps** via `scripts/train_gemma_from_gaps.py`:
   - Inspect unique gaps routed by target skill: `python3 scripts/train_gemma_from_gaps.py`
   - Escalate to an Admin Agent / Antigravity / OpenCode (`$0.00`): `python3 scripts/train_gemma_from_gaps.py --escalate agent`
   - Escalate to Cloud Gemini (`gemini-3.1-flash-lite`) with strict command/config validation: `python3 scripts/train_gemma_from_gaps.py --escalate cloud` (add `--apply --rebuild-ollama --run-drills --archive-gaps` once ready to promote).
3. **Verify & deploy**:
   - Recompile Modelfiles (`python3 scripts/build_gemma_modelfiles.py`), run drills (`python3 scripts/run_gemma_drills.py`), and sync all layers (`./scripts/release.sh && ~/.local/bin/mirror-to-github`).
