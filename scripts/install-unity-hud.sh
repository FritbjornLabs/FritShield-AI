#!/usr/bin/env bash
# scripts/install-unity-hud.sh — Non-root user installer for FritShield Unity HUD (127.0.0.1:8797).
# Part of the consolidated sentinel-stack monorepo. Strictly loopback & pull-only safe.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
ROLE=""
REPLACE_CONSOLE=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --role)
            ROLE="${2:-}"
            shift 2
            ;;
        --role=*)
            ROLE="${1#*=}"
            shift
            ;;
        --replace-console)
            REPLACE_CONSOLE=1
            shift
            ;;
        *)
            shift
            ;;
    esac
done

# Auto-detect role from installed FritShield layers when not explicitly supplied
if [[ -z "${ROLE}" ]]; then
    if [[ -f /etc/fritshield-unity/role.conf ]]; then
        # shellcheck disable=SC1091
        . /etc/fritshield-unity/role.conf || true
        ROLE="${FRITSHIELD_UNITY_ROLE:-}"
    fi
fi
if [[ -z "${ROLE}" ]]; then
    if [[ -x /usr/local/bin/sentinel-healer || -f /etc/systemd/system/sentinel-healer.service ]]; then
        ROLE="host"
    elif [[ -f /etc/fritnet/client_tier.json || -f /etc/systemd/system/fritnet-client-ai.service ]]; then
        ROLE="node"
    else
        ROLE="host"
    fi
fi
if [[ "${ROLE}" != "host" && "${ROLE}" != "node" ]]; then
    echo "[ERROR] Invalid role '${ROLE}'. Expected 'host' or 'node'." >&2
    exit 1
fi

# Prefer installed /opt/sentinel-healer/fritshield_unity when present, otherwise use repo checkout
UNITY_PYTHONPATH="${REPO_DIR}"
if [[ -d /opt/sentinel-healer/fritshield_unity && -f /opt/sentinel-healer/fritshield_unity/hud_server.py ]]; then
    UNITY_PYTHONPATH="/opt/sentinel-healer"
fi

BIN_DIR="${HOME}/.local/bin"
SYSTEMD_USER_DIR="${HOME}/.config/systemd/user"
DESKTOP_DIR="${HOME}/.local/share/applications"
CONFIG_DIR="${HOME}/.config/fritshield-unity"

mkdir -p "${BIN_DIR}" "${SYSTEMD_USER_DIR}" "${DESKTOP_DIR}" "${CONFIG_DIR}"

cat > "${CONFIG_DIR}/role.conf" <<EOF
FRITSHIELD_UNITY_ROLE=${ROLE}
EOF
chmod 644 "${CONFIG_DIR}/role.conf"

# 1. CLI launcher (~/.local/bin/fritshield-unity-hud)
cat > "${BIN_DIR}/fritshield-unity-hud" <<EOF
#!/usr/bin/env bash
set -euo pipefail
ROLE="${ROLE}"
if [[ -f "${CONFIG_DIR}/role.conf" ]]; then
    # shellcheck disable=SC1091
    . "${CONFIG_DIR}/role.conf"
    ROLE="\${FRITSHIELD_UNITY_ROLE:-${ROLE}}"
fi
export PYTHONPATH="${UNITY_PYTHONPATH}\${PYTHONPATH:+:\${PYTHONPATH}}"
exec /usr/bin/python3 -m fritshield_unity.hud_server --role "\${ROLE}" --host 127.0.0.1 --port 8797 --live "\$@"
EOF
chmod 755 "${BIN_DIR}/fritshield-unity-hud"

# 2. Browser quick-opener (~/.local/bin/fritshield-unity-ui)
cat > "${BIN_DIR}/fritshield-unity-ui" <<EOF
#!/usr/bin/env bash
set -euo pipefail
URL="http://127.0.0.1:8797/"
if ! curl -fsS --max-time 2 "\${URL}api/v1/health" >/dev/null 2>&1; then
    systemctl --user start fritshield-unity-hud.service >/dev/null 2>&1 || true
    sleep 1
fi
if command -v xdg-open >/dev/null 2>&1; then
    exec xdg-open "\${URL}"
fi
echo "FritShield Unity HUD: \${URL}"
EOF
chmod 755 "${BIN_DIR}/fritshield-unity-ui"

# 3. User systemd service (strictly loopback 127.0.0.1:8797, live mode)
cat > "${SYSTEMD_USER_DIR}/fritshield-unity-hud.service" <<EOF
[Unit]
Description=FritShield Unity HUD (${ROLE^^} Edition — Loopback 127.0.0.1:8797)
After=network-online.target

[Service]
Type=simple
WorkingDirectory=${UNITY_PYTHONPATH}
Environment=PYTHONPATH=${UNITY_PYTHONPATH}
Environment=FRITSHIELD_UNITY_ROLE=${ROLE}
ExecStart=/usr/bin/python3 -m fritshield_unity.hud_server --role ${ROLE} --host 127.0.0.1 --port 8797 --live
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target
EOF
chmod 644 "${SYSTEMD_USER_DIR}/fritshield-unity-hud.service"

# 4. Desktop launcher
cat > "${DESKTOP_DIR}/fritshield-unity.desktop" <<EOF
[Desktop Entry]
Version=1.0
Type=Application
Name=FritShield Unity HUD (${ROLE^^})
GenericName=Zero-CLI Security Control Center
Comment=FritShield Unity Program-Aware CLI, Live Telemetry & Composable GenUI Control Center
Exec=${BIN_DIR}/fritshield-unity-ui
Icon=security-high
Terminal=false
Categories=System;Security;Monitor;
StartupNotify=true
EOF
chmod 644 "${DESKTOP_DIR}/fritshield-unity.desktop"

# 5. Enable & restart user service when user systemd session bus is reachable
if command -v systemctl >/dev/null 2>&1 && systemctl --user show-environment >/dev/null 2>&1; then
    systemctl --user daemon-reload || true
    if [[ "${REPLACE_CONSOLE}" -eq 1 ]]; then
        systemctl --user disable --now sentinel-console.service >/dev/null 2>&1 || true
    fi
    systemctl --user enable fritshield-unity-hud.service || true
    systemctl --user restart fritshield-unity-hud.service || true
fi

if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q "${DESKTOP_DIR}" || true
fi

echo "[OK] FritShield Unity HUD (${ROLE^^} edition) installed from monorepo (${UNITY_PYTHONPATH})."
echo "     Local URL:    http://127.0.0.1:8797/"
echo "     CLI launcher: ${BIN_DIR}/fritshield-unity-hud"
echo "     UI launcher:  ${BIN_DIR}/fritshield-unity-ui"
echo "     User unit:    systemctl --user status fritshield-unity-hud.service --no-pager"
