# Website Sentinel Agent (v3.1 — SFTP-Native Multi-Root)

Standalone integrity & AI forensic scanner for remote websites and subdomains hosted on SFTP-only (`rssh`) shared hosting or full SSH servers.

## Features
- **SFTP-native scanning & hashing:** Recursively walks all configured roots over SFTP and computes SHA-256 digests without requiring remote shell access.
- **Multi-root support (`REMOTE_WEBROOTS`):** Monitor your main domain and additional subdomains/apps in a single pass.
- **Zero-token clean scans:** Gemini is only invoked if a new untracked file, modified hash, or `chmod 000/200` locked file is detected.
- **Volatile runtime exclusions:** Automatically skips `*.sqlite*`, `.git`, `node_modules`, and `__pycache__` to avoid false alarms on live databases and bare repositories.

## Quickstart
```bash
bash install_ubuntu.sh
nano .env
set -a && source .env && set +a
./venv/bin/python sentinel_agent.py --baseline
./venv/bin/python sentinel_agent.py --scan
```

## Optional 5-Minute Systemd User Timer
Update paths in `website-sentinel.service` if your clone is not in `~/sentinel-stack/website-sentinel-agent`, then enable:
```bash
mkdir -p ~/.config/systemd/user
cp website-sentinel.service website-sentinel.timer ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now website-sentinel.timer
```
