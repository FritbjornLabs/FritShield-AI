# Sentinel Stack Workspace Rules
- Canonical repository: `/home/someone/sentinel-stack` (remote mirror: `https://fritbjornlabs.com/repos/sentinel-stack.git`).
- Local sentinel daemon checks: `pkexec /usr/local/bin/sentinel-healer status` and `pkexec /usr/local/bin/sentinel-healer advice`.
- Never execute `sentinel-healer escalate` or `sentinel-healer apply-advice` without explicit user approval in chat.
- `agent_hands.py` defaults to local Ollama (`gemma4-fast`) with unlimited steps (`--max-steps 0`), supports `--provider ollama|auto|gemini` plus built-in Telegram channel monitoring/scheduling (`--telegram-admin` / `hands-tg`), and keeps its Gemini backend locked to `gemini-3.1-flash-lite` unless instructed otherwise.
- For commands requiring root privileges, use `pkexec` (with full binary paths when outside `/usr/bin`, e.g., `pkexec /usr/local/bin/sentinel-healer ...` or `pkexec /home/someone/sentinel-stack/install.sh`) instead of `sudo` so the desktop password prompt appears. Still require explicit user approval in chat before running sensitive commands like `sentinel-healer escalate` or `sentinel-healer apply-advice`.
- Keep all three layers synchronized (Repo == Live System == `fritbjornlabs.com` mirror):
  - Check drift anytime (no password): `/home/someone/sentinel-stack/scripts/sync-status.sh`
  - Deploy & mirror (resumable): `/home/someone/sentinel-stack/scripts/release.sh` (or `--test-only`, `--install-only`, `--mirror-only`)
  - Never consider a Sentinel Stack code change complete until `sync-status.sh` reports `ALL IN SYNC`.
