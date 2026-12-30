# Sentinel Stack Workspace Rules
- Canonical repository: `~/sentinel-stack` (remote mirror: `https://fritbjornlabs.com/repos/sentinel-stack.git`).
- Local sentinel daemon checks: `pkexec /usr/local/bin/sentinel-healer status` and `pkexec /usr/local/bin/sentinel-healer advice`.
- Never execute `sentinel-healer escalate` or `sentinel-healer apply-advice` without explicit user approval in chat.
- `agent_hands.py` defaults to local Ollama (`gemma4-fast`) with unlimited steps (`--max-steps 0`), supports `--provider ollama|auto|gemini` plus built-in Telegram channel monitoring/scheduling (`--telegram-admin` / `hands-tg`), and keeps its Gemini backend locked to `gemini-flash-lite-latest` unless instructed otherwise.
- For commands requiring root privileges, use `pkexec` (with full binary paths when outside `/usr/bin`, e.g., `pkexec /usr/local/bin/sentinel-healer ...` or `pkexec ~/sentinel-stack/install.sh`) instead of `sudo` so the desktop password prompt appears. Still require explicit user approval in chat before running sensitive commands like `sentinel-healer escalate` or `sentinel-healer apply-advice`.
- **Project Security Boundary (End-User Pull-Only vs. Internal Maintainer Push):** Nothing internal to the project publishing/release process may be exposed in end-user project files or the FritShield HUD (`sentinel-console`). End users may only **pull** updates (`git pull` / `suite_updater`); pushing, mirroring, or 3-layer sync actions (`release.sh`, `sync-status.sh`, `mirror_sftp.py`, `sync-all-repos.py`, `git push`) are strictly forbidden in end-user UI/controls to prevent supply-chain or external tampering risk.
- **HUD Command Console Sync (Pre-Mirror Gate):** Whenever adding or changing any end-user/operator Sentinel Stack CLI command, script, or Host/workstation capability (never internal push/release tools), ALWAYS update `~/sentinel-console/sentinel_console/actions.py` (`detect_installed_capabilities()` + capability-gated `default_actions()` entries so the HUD auto-detects installed layers and never leaks Host-only controls onto workstations), run `sentinel-console` tests + `~/sentinel-console/install.sh`, and sync `sentinel-console` **before** final git repository mirroring (`~/scripts/sync-all-repos.py --sync`).
- **Retired / Archived & Companion Repositories:**
  - `fritshield-vpn` (`~/fritshield-vpn`, `FritbjornLabs/FritShield-VPN`) is **RETIRED / ARCHIVED (read-only on GitHub)**; do not modify, reactivate, or push to it, and do not reintroduce VPN/Tailscale/WireGuard references into active product docs.
  - FritShield Unity HUD (`fritshield_unity/`), full-stack Host/Node `.deb` builder (`deb_builder/build_debs.py`), and `scripts/install-unity-hud.sh` are consolidated directly into the canonical `~/sentinel-stack` monorepo (`~/fritshield-unity` remains as a companion sandbox/mirror; `~/sentinel-console` remains as legacy fallback HUD).
- Keep all three layers synchronized (Repo == Live System == `fritbjornlabs.com` mirror):
  - Check drift anytime (no password): `~/sentinel-stack/scripts/sync-status.sh`
  - Deploy & mirror (resumable): `~/sentinel-stack/scripts/release.sh` (or `--test-only`, `--install-only`, `--mirror-only`)
  - 3-way multi-repo parity (Local == Bare Mirror == `fritbjornlabs.com` == GitHub): `~/scripts/sync-all-repos.py --status` / `--sync`
  - **GitHub Protected `main`:** `FritbjornLabs/FritShield-AI` enforces security checks and manual PR approval on `main`, so direct pushes to `github/main` via `sync-all-repos.py --sync` will fail. Push to a feature branch (`git push github HEAD:refs/heads/feat/<name>`) so the user can review and merge the PR on GitHub.
  - Never consider a Sentinel Stack code change complete until `sync-status.sh` reports `ALL IN SYNC`.

## Privacy & Public Repo Hygiene
- Never commit personal IPs, WAN IPs, LAN subnets, internal hostnames, personal usernames, `/home/<user>` paths, or unapproved emails into code, comments, tests, fixtures, docs, examples, or commit messages.
- Use only RFC 5737 documentation addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and generic placeholders (`node-01`, `workstation-01`, `alice`, `/home/user`).
- Use only `fritbjorn@fritbjornlabs.com` as git author/committer email.
