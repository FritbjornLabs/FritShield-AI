#!/usr/bin/env bash
# scripts/install-unity-hud.sh — Non-root user installer for FritShield Unity HUD (127.0.0.1:8797).
# Installs custom FritShield icons, standalone resizable web-app launcher, App Menu entry,
# GNOME-trusted clickable Desktop shortcut (replacing any legacy sentinel-console Desktop icon),
# and loopback user systemd service. Strictly pull-only safe.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
ROLE=""
REPLACE_CONSOLE=0
CREATE_DESKTOP_LINK=1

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
        --no-desktop)
            CREATE_DESKTOP_LINK=0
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

DATA_HOME="${XDG_DATA_HOME:-${HOME}/.local/share}"
BIN_DIR="${HOME}/.local/bin"
SYSTEMD_USER_DIR="${HOME}/.config/systemd/user"
APPS_DIR="${DATA_HOME}/applications"
ICON_BASE="${DATA_HOME}/icons/hicolor"
CONFIG_DIR="${HOME}/.config/fritshield-unity"

resolve_desktop_dir() {
    if [[ -n "${UNITY_DESKTOP_DIR:-}" ]]; then
        echo "${UNITY_DESKTOP_DIR}"
        return 0
    fi
    if command -v xdg-user-dir >/dev/null 2>&1; then
        local d
        d="$(xdg-user-dir DESKTOP 2>/dev/null || true)"
        if [[ -n "${d}" && "${d}" != "${HOME}" ]]; then
            echo "${d}"
            return 0
        fi
    fi
    echo "${HOME}/Desktop"
}

DESKTOP_DIR="$(resolve_desktop_dir)"

mkdir -p "${BIN_DIR}" "${SYSTEMD_USER_DIR}" "${APPS_DIR}" "${CONFIG_DIR}"

cat > "${CONFIG_DIR}/role.conf" <<EOF
FRITSHIELD_UNITY_ROLE=${ROLE}
EOF
chmod 644 "${CONFIG_DIR}/role.conf"

# 1. Install custom FritShield Unity icons into hicolor theme
ICON_SRC_DIR="${UNITY_PYTHONPATH}/fritshield_unity/static/icons"
if [[ ! -d "${ICON_SRC_DIR}" && -d "${REPO_DIR}/fritshield_unity/static/icons" ]]; then
    ICON_SRC_DIR="${REPO_DIR}/fritshield_unity/static/icons"
fi
ICON_PATH="security-high"
if [[ -d "${ICON_SRC_DIR}" ]]; then
    mkdir -p \
        "${ICON_BASE}/scalable/apps" \
        "${ICON_BASE}/64x64/apps" \
        "${ICON_BASE}/128x128/apps" \
        "${ICON_BASE}/192x192/apps" \
        "${ICON_BASE}/256x256/apps" \
        "${ICON_BASE}/512x512/apps"
    if [[ -f "${ICON_SRC_DIR}/fritshield-unity.svg" ]]; then
        cp "${ICON_SRC_DIR}/fritshield-unity.svg" "${ICON_BASE}/scalable/apps/fritshield-unity.svg"
    fi
    for sz in 64 128 192 256 512; do
        if [[ -f "${ICON_SRC_DIR}/icon-${sz}.png" ]]; then
            cp "${ICON_SRC_DIR}/icon-${sz}.png" "${ICON_BASE}/${sz}x${sz}/apps/fritshield-unity.png"
        fi
    done
    if [[ -f "${ICON_BASE}/512x512/apps/fritshield-unity.png" ]]; then
        ICON_PATH="${ICON_BASE}/512x512/apps/fritshield-unity.png"
    fi
fi

# 2. CLI launcher (~/.local/bin/fritshield-unity-hud)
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

# 3. Standalone resizable Web App launcher (~/.local/bin/fritshield-unity-ui)
cat > "${BIN_DIR}/fritshield-unity-ui" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
URL="${FRITSHIELD_UNITY_URL:-http://127.0.0.1:8797/}"
HEALTH_URL="${URL%/}/api/v1/health"
PROFILE_DIR="${HOME}/.local/state/fritshield-unity/webapp-profile"

is_healthy() {
    if command -v curl >/dev/null 2>&1; then
        curl -fsS --max-time 1 "${HEALTH_URL}" >/dev/null 2>&1
    else
        /usr/bin/python3 -c "import urllib.request; urllib.request.urlopen('${HEALTH_URL}', timeout=1).read()" >/dev/null 2>&1
    fi
}

if ! is_healthy; then
    if command -v systemctl >/dev/null 2>&1; then
        systemctl --user start fritshield-unity-hud.service >/dev/null 2>&1 || true
        for _ in $(seq 1 12); do
            if is_healthy; then
                break
            fi
            sleep 0.25
        done
    fi
fi

if ! is_healthy && [[ -x "${HOME}/.local/bin/fritshield-unity-hud" ]]; then
    nohup "${HOME}/.local/bin/fritshield-unity-hud" >/dev/null 2>&1 &
    for _ in $(seq 1 12); do
        if is_healthy; then
            break
        fi
        sleep 0.25
    done
fi

# Launch in standalone adjustable web-app window (Chromium/Chrome/Brave/Edge), else default browser
for browser in google-chrome google-chrome-stable chromium chromium-browser brave-browser microsoft-edge microsoft-edge-stable; do
    if command -v "${browser}" >/dev/null 2>&1; then
        mkdir -p "${PROFILE_DIR}"
        exec "${browser}" \
            --app="${URL}" \
            --user-data-dir="${PROFILE_DIR}" \
            --class=FritShieldUnity \
            --window-size=1320,860 \
            --new-window
    fi
done

if command -v xdg-open >/dev/null 2>&1; then
    exec xdg-open "${URL}"
fi
echo "FritShield Unity HUD: ${URL}"
EOF
chmod 755 "${BIN_DIR}/fritshield-unity-ui"

# 4. User systemd service (strictly loopback 127.0.0.1:8797, live mode)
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

# 5. Desktop entry writer (App Menu + clickable GNOME-trusted Desktop shortcut)
write_desktop_entry() {
    local dest="$1"
    cat > "${dest}" <<EOF
[Desktop Entry]
Version=1.0
Type=Application
Name=FritShield Unity HUD
GenericName=Zero-CLI Security Control Center (${ROLE^^})
Comment=FritShield Unity Program-Aware CLI, Live Telemetry & Composable GenUI HUD
Exec=${BIN_DIR}/fritshield-unity-ui
Icon=${ICON_PATH}
Terminal=false
Categories=System;Security;Monitor;
Keywords=fritshield;unity;sentinel;hud;cli;genui;telemetry;security;
StartupNotify=true
StartupWMClass=FritShieldUnity
EOF
    chmod 755 "${dest}"
}

write_desktop_entry "${APPS_DIR}/fritshield-unity.desktop"

# Redirect any legacy sentinel-console App Menu entry to FritShield Unity HUD GUI and hide duplicate icon
if [[ -f "${APPS_DIR}/sentinel-console.desktop" ]]; then
    cat > "${APPS_DIR}/sentinel-console.desktop" <<EOF
[Desktop Entry]
Version=1.0
Type=Application
Name=Sentinel Console (Redirects to FritShield Unity HUD)
GenericName=Zero-CLI Security Control Center (${ROLE^^})
Comment=Legacy launcher redirected to FritShield Unity HUD (http://127.0.0.1:8797/)
Exec=${BIN_DIR}/fritshield-unity-ui
Icon=${ICON_PATH}
Terminal=false
NoDisplay=true
Categories=System;Security;Monitor;
StartupNotify=true
StartupWMClass=FritShieldUnity
EOF
    chmod 755 "${APPS_DIR}/sentinel-console.desktop"
fi

DESKTOP_LINK_CREATED=0
if [[ "${CREATE_DESKTOP_LINK}" -eq 1 && -d "${DESKTOP_DIR}" ]]; then
    write_desktop_entry "${DESKTOP_DIR}/fritshield-unity.desktop"
    if command -v gio >/dev/null 2>&1; then
        gio set "${DESKTOP_DIR}/fritshield-unity.desktop" metadata::trusted true 2>/dev/null || true
    fi
    # Upgrade legacy sentinel-console Desktop shortcut cleanly so the Desktop points to Unity HUD
    if [[ -f "${DESKTOP_DIR}/sentinel-console.desktop" ]]; then
        rm -f "${DESKTOP_DIR}/sentinel-console.desktop"
    fi
    DESKTOP_LINK_CREATED=1
fi

# 6. Enable & restart user service when user systemd session bus is reachable
if command -v systemctl >/dev/null 2>&1 && systemctl --user show-environment >/dev/null 2>&1; then
    systemctl --user daemon-reload || true
    if [[ "${REPLACE_CONSOLE}" -eq 1 ]]; then
        systemctl --user disable --now sentinel-console.service >/dev/null 2>&1 || true
    fi
    systemctl --user enable fritshield-unity-hud.service || true
    systemctl --user restart fritshield-unity-hud.service || true
fi

if command -v gtk-update-icon-cache >/dev/null 2>&1 && [[ -d "${ICON_BASE}" ]]; then
    gtk-update-icon-cache -f -t "${ICON_BASE}" >/dev/null 2>&1 || true
fi
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q "${APPS_DIR}" || true
fi

echo "[OK] FritShield Unity HUD (${ROLE^^} edition) installed from monorepo (${UNITY_PYTHONPATH})."
echo "     Local URL:      http://127.0.0.1:8797/"
echo "     CLI launcher:   ${BIN_DIR}/fritshield-unity-hud"
echo "     WebApp launcher:${BIN_DIR}/fritshield-unity-ui"
if [[ "${DESKTOP_LINK_CREATED}" -eq 1 ]]; then
    echo "     Desktop icon:   ${DESKTOP_DIR}/fritshield-unity.desktop"
fi
echo "     User unit:      systemctl --user status fritshield-unity-hud.service --no-pager"
