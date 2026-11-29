#!/usr/bin/env bash
set -euo pipefail
if [ "$(id -u)" -ne 0 ]; then
    echo "Run with sudo: sudo ./install.sh"
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_USER="${SUDO_USER:-$USER}"
TARGET_HOME="$(getent passwd "$TARGET_USER" | cut -d: -f6)"

apt-get update -qq
apt-get install -y -qq \
    python3 \
    python3-venv \
    python3-pydantic \
    auditd \
    ufw \
    clamav \
    clamav-daemon \
    clamav-freshclam \
    iproute2 \
    usbutils \
    libnotify-bin

install -m 755 "${SCRIPT_DIR}/self_healer.py" /usr/local/bin/sentinel-healer
mkdir -p /etc/sentinel-healer /var/lib/sentinel-healer /var/log/sentinel-healer /opt/sentinel-healer
chmod 700 /var/lib/sentinel-healer

# Install bundled modular security engines (Kernel EDR, Off-Box Alerting, Forensic Ledger, Network Sentinel)
rm -rf /opt/sentinel-healer/sentinel_modules
cp -R "${SCRIPT_DIR}/sentinel_modules" /opt/sentinel-healer/sentinel_modules
chmod -R go-w /opt/sentinel-healer/sentinel_modules

# Deploy Kernel EDR auditd rules out of the box
if [ -f "${SCRIPT_DIR}/auditd/99-sentinel-edr.rules" ] && [ -d /etc/audit/rules.d ]; then
    install -m 640 "${SCRIPT_DIR}/auditd/99-sentinel-edr.rules" /etc/audit/rules.d/99-sentinel-edr.rules
    systemctl enable auditd.service >/dev/null 2>&1 || true
    systemctl start auditd.service >/dev/null 2>&1 || true
    if command -v augenrules >/dev/null 2>&1; then
        augenrules --load >/dev/null 2>&1 || true
    fi
fi

if [ ! -f /etc/sentinel-healer/sentinel_config.json ]; then
    cp "${SCRIPT_DIR}/config/sentinel_config.example.json" /etc/sentinel-healer/sentinel_config.json
    IFACE=$(ip route show default 2>/dev/null | awk '/default/ {print $5; exit}')
    HAS_TAILSCALE=$(ip link show tailscale0 >/dev/null 2>&1 && echo "1" || echo "0")
    python3 - "$IFACE" "$HAS_TAILSCALE" << 'PY'
import json, sys
iface = sys.argv[1]
has_ts = sys.argv[2] == "1"
p = "/etc/sentinel-healer/sentinel_config.json"
with open(p, "r", encoding="utf-8") as f:
    c = json.load(f)
ifaces = ["lo"]
if iface and iface not in ifaces:
    ifaces.append(iface)
if has_ts and "tailscale0" not in ifaces:
    ifaces.append("tailscale0")
c.setdefault("local_sentinel", {}).setdefault("network_perimeter", {})["allowed_interfaces"] = ifaces
with open(p, "w", encoding="utf-8") as f:
    json.dump(c, f, indent=2)
    f.write("\n")
PY
fi

if [ ! -f /etc/sentinel-healer/.env ]; then
    cat << 'ENVFILE' > /etc/sentinel-healer/.env
# Optional: Gemini cloud fallback & agent-hands
GEMINI_API_KEY=

# Optional: Off-box alerting channels (configure any combination)
# TELEGRAM_BOT_TOKEN=
# TELEGRAM_CHAT_ID=
# ALERT_WEBHOOK_URL=
# ALERT_WEBHOOK_SECRET=
# NTFY_URL=
# NTFY_TOKEN=
# SYSLOG_HOST=
# SYSLOG_PORT=514
ENVFILE
    chmod 600 /etc/sentinel-healer/.env
fi

python3 -m venv /opt/sentinel-healer/venv
/opt/sentinel-healer/venv/bin/pip install -q --upgrade pip
/opt/sentinel-healer/venv/bin/pip install -q google-genai pyautogui pillow pydantic
install -m 755 "${SCRIPT_DIR}/agent_hands.py" /opt/sentinel-healer/agent_hands.py
sed -i '1s|^#!.*|#!/opt/sentinel-healer/venv/bin/python|' /usr/local/bin/sentinel-healer

cat << 'WRAP' > /usr/local/bin/agent-hands
#!/usr/bin/env bash
set -a
[ -f /etc/sentinel-healer/.env ] && source /etc/sentinel-healer/.env
set +a
exec /opt/sentinel-healer/venv/bin/python /opt/sentinel-healer/agent_hands.py "$@"
WRAP
chmod 755 /usr/local/bin/agent-hands

mkdir -p "${TARGET_HOME}/.config/opencode"
[ -f "${SCRIPT_DIR}/opencode/opencode.json" ] && cp "${SCRIPT_DIR}/opencode/opencode.json" "${TARGET_HOME}/.config/opencode/opencode.json"
[ -f "${SCRIPT_DIR}/AGENTS.md" ] && cp "${SCRIPT_DIR}/AGENTS.md" "${TARGET_HOME}/AGENTS.md"
chown -R "${TARGET_USER}:${TARGET_USER}" "${TARGET_HOME}/.config/opencode"
[ -f "${TARGET_HOME}/AGENTS.md" ] && chown "${TARGET_USER}:${TARGET_USER}" "${TARGET_HOME}/AGENTS.md"

BASHRC="${TARGET_HOME}/.bashrc"
if ! grep -q "sentinel-stack aliases" "$BASHRC" 2>/dev/null; then
    cat << 'ALIASES' >> "$BASHRC"

# sentinel-stack aliases
export PATH="$HOME/.opencode/bin:$PATH"
alias brain='opencode --model ollama/gemma4-fast'
alias cloudbrain='opencode --model google/gemini-3.1-flash-lite-preview'
alias webbrain='opencode web'
alias hands='agent-hands'
ALIASES
fi

if [ ! -f /var/lib/sentinel-healer/sentinel_baseline.json ]; then
    /usr/local/bin/sentinel-healer --config /etc/sentinel-healer/sentinel_config.json --init-baseline || true
fi

cp "${SCRIPT_DIR}/systemd/sentinel-healer.service" /etc/systemd/system/sentinel-healer.service
systemctl daemon-reload
systemctl enable sentinel-healer.service
systemctl restart sentinel-healer.service
echo "Install complete. Kernel EDR (auditd + inotify) is enabled."
echo "Configure off-box alerts (Telegram/Webhook/ntfy/Syslog) or GEMINI_API_KEY in /etc/sentinel-healer/.env, then test with: sudo sentinel-healer test-alert"
