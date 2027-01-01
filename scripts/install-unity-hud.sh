#!/usr/bin/env bash
# scripts/install-unity-hud.sh — Self-service installer for FritShield Unity HUD (127.0.0.1:8797).
# Installs custom FritShield icons, standalone resizable web-app launcher, App Menu entry,
# GNOME-trusted clickable Desktop shortcut (replacing any legacy sentinel-console Desktop icon),
# and loopback user systemd service. Clears any persistent Unity opt-out flag on explicit re-install.
# Strictly pull-only safe.
#
# Artifact Separation (Installed Runtime vs. Source Checkouts):
#   Installed Runtime Artifacts (managed by install-unity-hud.sh / uninstall-unity-hud.sh / .deb):
#     - /opt/sentinel-healer/fritshield_unity/               (system runtime copy, when /opt/sentinel-healer exists)
#     - /etc/fritshield-unity/{role.conf,disabled}           (system role & suite-updater opt-out flag)
#     - ~/.config/systemd/user/fritshield-unity-hud.service  (loopback user service)
#     - ~/.local/bin/fritshield-unity-{hud,ui}               (CLI & WebApp launchers)
#     - ~/.local/share/applications/fritshield-unity.desktop (App Menu entry)
#     - ~/Desktop/fritshield-unity.desktop                   (Desktop shortcut)
#     - ~/.local/share/icons/hicolor/*/apps/fritshield-unity.* (Hicolor theme icons)
#     - ~/.config/fritshield-unity/ & ~/.local/state/fritshield-unity* (config & runtime state)
#   Local Source Checkouts (NEVER modified or deleted by install/uninstall):
#     - ~/sentinel-stack (including ~/sentinel-stack/fritshield_unity)
#     - ~/fritshield-unity
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
ROLE=""
REPLACE_CONSOLE=0
CREATE_DESKTOP_LINK=1
NO_ROOT=0

usage() {
    cat <<'EOF'
Usage: ./scripts/install-unity-hud.sh [OPTIONS]

Installs or re-enables FritShield Unity HUD (127.0.0.1:8797) for the current user
and clears any persistent /etc/fritshield-unity/disabled opt-out flag.

Options:
  --role <host|node>   Explicitly set Unity edition (auto-detected if omitted)
  --replace-console    Stop and disable legacy sentinel-console.service
  --no-desktop         Do not create a ~/Desktop/fritshield-unity.desktop shortcut
  --no-root            Skip elevated clearing of /etc/fritshield-unity/disabled
  -h, --help           Show this help message
EOF
}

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
        --no-root)
            NO_ROOT=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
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

# Clear persistent opt-out state when explicitly re-installing Unity HUD
OPTOUT_FILE="${UNITY_OPTOUT_FILE:-/etc/fritshield-unity/disabled}"
UPDATER_CONF="${UNITY_UPDATER_CONF:-/etc/fritnet/updater.conf}"
REPOS_MANIFEST="${UNITY_REPOS_MANIFEST:-/etc/fritnet/update_repos.json}"
OPT_BASE_DIR="${UNITY_OPT_BASE_DIR:-/opt/sentinel-healer}"

updater_conf_marks_unity_disabled() {
    [[ -f "${UPDATER_CONF}" ]] || return 1
    /usr/bin/python3 - "${UPDATER_CONF}" <<'PY' >/dev/null 2>&1
import json, sys
try:
    data = json.load(open(sys.argv[1], "r", encoding="utf-8"))
except Exception:
    raise SystemExit(1)
if not isinstance(data, dict):
    raise SystemExit(1)
if data.get("unity_disabled") is True or data.get("unity_auto_upgrade") is False:
    raise SystemExit(0)
dc = [str(x).strip().lower() for x in (data.get("disabled_components") or []) if str(x).strip()]
if "fritshield-unity" in dc or "fritshield_unity" in dc:
    raise SystemExit(0)
comps = data.get("components")
if isinstance(comps, dict) and (comps.get("fritshield-unity") is False or comps.get("fritshield_unity") is False):
    raise SystemExit(0)
raise SystemExit(1)
PY
}

NEEDS_OPTOUT_CLEAR=0
if [[ -e "${OPTOUT_FILE}" ]] || updater_conf_marks_unity_disabled; then
    NEEDS_OPTOUT_CLEAR=1
fi

if [[ "${NEEDS_OPTOUT_CLEAR}" -eq 1 && "${NO_ROOT}" -eq 0 ]]; then
    OPTOUT_PARENT="$(dirname "${OPTOUT_FILE}")"
    CAN_WRITE_DIRECT=0
    if [[ "$(id -u)" -eq 0 ]]; then
        CAN_WRITE_DIRECT=1
    elif [[ -w "${OPTOUT_PARENT}" ]] && { [[ ! -f "${UPDATER_CONF}" ]] || [[ -w "${UPDATER_CONF}" ]]; }; then
        CAN_WRITE_DIRECT=1
    fi

    CLEAR_HELPER="$(mktemp /tmp/fritshield-unity-reenable.XXXXXX.sh)"
    cat > "${CLEAR_HELPER}" <<'HELPER_EOF'
#!/usr/bin/env bash
set -euo pipefail
OPTOUT_FILE="$1"
UPDATER_CONF="$2"
REPOS_MANIFEST="$3"
SRC_UNITY_DIR="$4"
OPT_BASE_DIR="$5"

rm -f "${OPTOUT_FILE}"

if [[ -f "${UPDATER_CONF}" && ! -L "${UPDATER_CONF}" ]]; then
    /usr/bin/python3 - "${UPDATER_CONF}" <<'PY'
import json, os, sys
p = sys.argv[1]
try:
    data = json.load(open(p, "r", encoding="utf-8"))
except Exception:
    data = {}
if not isinstance(data, dict):
    data = {}
data["unity_auto_upgrade"] = True
data.pop("unity_disabled", None)
if isinstance(data.get("disabled_components"), list):
    data["disabled_components"] = [
        x for x in data["disabled_components"]
        if str(x).strip().lower() not in ("fritshield-unity", "fritshield_unity")
    ]
    if not data["disabled_components"]:
        data.pop("disabled_components", None)
if isinstance(data.get("components"), dict):
    for k in ("fritshield-unity", "fritshield_unity"):
        if k in data["components"]:
            data["components"][k] = True
tmp = f"{p}.tmp.{os.getpid()}"
with open(tmp, "w", encoding="utf-8") as f:
    json.dump(data, f, indent=2)
    f.write("\n")
os.chmod(tmp, 0o644)
os.replace(tmp, p)
PY
fi

if [[ -f "${REPOS_MANIFEST}" && ! -L "${REPOS_MANIFEST}" ]]; then
    /usr/bin/python3 - "${REPOS_MANIFEST}" <<'PY'
import json, os, sys
p = sys.argv[1]
try:
    data = json.load(open(p, "r", encoding="utf-8"))
except Exception:
    raise SystemExit(0)
repos = data if isinstance(data, list) else (data.get("repos") if isinstance(data, dict) else None)
if isinstance(repos, list):
    changed = False
    for r in repos:
        if isinstance(r, dict) and r.get("name") == "sentinel-stack":
            units = list(r.get("service_units") or [])
            if "fritshield-unity-hud.service" not in units:
                units.append("fritshield-unity-hud.service")
                r["service_units"] = units
                changed = True
    if changed:
        tmp = f"{p}.tmp.{os.getpid()}"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
            f.write("\n")
        os.chmod(tmp, 0o644)
        os.replace(tmp, p)
PY
fi

if [[ -d "${OPT_BASE_DIR}" && -d "${SRC_UNITY_DIR}" && -f "${SRC_UNITY_DIR}/hud_server.py" ]]; then
    rm -rf "${OPT_BASE_DIR}/fritshield_unity"
    cp -r "${SRC_UNITY_DIR}" "${OPT_BASE_DIR}/fritshield_unity"
    find "${OPT_BASE_DIR}/fritshield_unity" -name '__pycache__' -exec rm -rf {} + 2>/dev/null || true
    chmod -R a+rX "${OPT_BASE_DIR}/fritshield_unity"
fi
HELPER_EOF
    chmod 700 "${CLEAR_HELPER}"

    if [[ "${CAN_WRITE_DIRECT}" -eq 1 ]]; then
        /bin/bash "${CLEAR_HELPER}" "${OPTOUT_FILE}" "${UPDATER_CONF}" "${REPOS_MANIFEST}" "${REPO_DIR}/fritshield_unity" "${OPT_BASE_DIR}"
    elif [[ -t 0 ]] && command -v sudo >/dev/null 2>&1; then
        echo "[INFO] Clearing FritShield Unity opt-out flag (${OPTOUT_FILE}) via sudo..."
        sudo /bin/bash "${CLEAR_HELPER}" "${OPTOUT_FILE}" "${UPDATER_CONF}" "${REPOS_MANIFEST}" "${REPO_DIR}/fritshield_unity" "${OPT_BASE_DIR}"
    elif command -v pkexec >/dev/null 2>&1; then
        echo "[INFO] Clearing FritShield Unity opt-out flag (${OPTOUT_FILE}) via pkexec..."
        pkexec /bin/bash "${CLEAR_HELPER}" "${OPTOUT_FILE}" "${UPDATER_CONF}" "${REPOS_MANIFEST}" "${REPO_DIR}/fritshield_unity" "${OPT_BASE_DIR}"
    elif command -v sudo >/dev/null 2>&1; then
        sudo /bin/bash "${CLEAR_HELPER}" "${OPTOUT_FILE}" "${UPDATER_CONF}" "${REPOS_MANIFEST}" "${REPO_DIR}/fritshield_unity" "${OPT_BASE_DIR}"
    else
        rm -f "${CLEAR_HELPER}"
        echo "[WARN] Could not elevate to clear ${OPTOUT_FILE}; remove it manually as root to re-enable auto-updates." >&2
    fi
    rm -f "${CLEAR_HELPER}"
    if [[ ! -e "${OPTOUT_FILE}" ]]; then
        echo "[OK] Cleared FritShield Unity opt-out state (${OPTOUT_FILE})."
    fi
fi

# Prefer installed /opt/sentinel-healer/fritshield_unity when present, otherwise use repo checkout
UNITY_PYTHONPATH="${REPO_DIR}"
if [[ -d "${OPT_BASE_DIR}/fritshield_unity" && -f "${OPT_BASE_DIR}/fritshield_unity/hud_server.py" ]]; then
    UNITY_PYTHONPATH="${OPT_BASE_DIR}"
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

# Clean up dangling legacy sentinel-console symlinks when ~/sentinel-console is absent
for stale_lnk in "${BIN_DIR}/sentinel-console-app" "${BIN_DIR}/sentinel-console-ui"; do
    if [[ -L "${stale_lnk}" && ! -e "${stale_lnk}" ]]; then
        rm -f "${stale_lnk}"
    fi
done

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
HEALTH_URL="${URL%/}/api/health"
TOKEN_FILE="${HOME}/.local/state/fritshield-unity/session.token"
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

LAUNCH_URL="${URL}"
if [[ -f "${TOKEN_FILE}" && ! -L "${TOKEN_FILE}" ]]; then
    # Exchange the 0600 session token over loopback POST for a single-use 15s bootstrap ticket
    # and write a 0600 auto-POST launcher HTML in the 0700 state dir so NEITHER the session token
    # NOR the bootstrap ticket ever enters curl or browser argv (/proc/<pid>/cmdline).
    BOOT_HTML="$(/usr/bin/python3 - "${TOKEN_FILE}" "${URL%/}" <<'PYTICKET' 2>/dev/null || true
import html, json, os, sys, urllib.request
tok_file, base_url = sys.argv[1], sys.argv[2]
tok = open(tok_file, "r", encoding="utf-8").read().strip()
if not tok:
    raise SystemExit(0)
req = urllib.request.Request(
    f"{base_url}/api/v1/auth/bootstrap-ticket",
    data=b"{}",
    headers={"Content-Type": "application/json", "X-Unity-Token": tok},
    method="POST",
)
with urllib.request.urlopen(req, timeout=2) as resp:
    data = json.loads(resp.read().decode("utf-8"))
ticket = str(data.get("ticket") or "").strip()
if not data.get("ok") or not ticket:
    raise SystemExit(0)
state_dir = os.path.dirname(os.path.abspath(tok_file))
os.makedirs(state_dir, mode=0o700, exist_ok=True)
try:
    os.chmod(state_dir, 0o700)
except OSError:
    pass
boot_path = os.path.join(state_dir, "hud_bootstrap.html")
tmp_path = boot_path + ".tmp"
doc = (
    "<!doctype html><meta charset=utf-8>"
    f"<form id=f method=POST action='{html.escape(base_url)}/auth/bootstrap'>"
    f"<input type=hidden name=ticket value='{html.escape(ticket)}'></form>"
    "<script>document.getElementById('f').submit();</script>"
)
fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as fh:
    fh.write(doc)
os.chmod(tmp_path, 0o600)
os.replace(tmp_path, boot_path)
print(boot_path)
PYTICKET
)"
    if [[ -n "${BOOT_HTML}" && -f "${BOOT_HTML}" ]]; then
        LAUNCH_URL="file://${BOOT_HTML}"
    fi
fi

# Launch in standalone adjustable web-app window (Chromium/Chrome/Brave/Edge), else default browser
for browser in google-chrome google-chrome-stable chromium chromium-browser brave-browser microsoft-edge microsoft-edge-stable; do
    if command -v "${browser}" >/dev/null 2>&1; then
        mkdir -p "${PROFILE_DIR}"
        exec "${browser}" \
            --app="${LAUNCH_URL}" \
            --user-data-dir="${PROFILE_DIR}" \
            --class=FritShieldUnity \
            --window-size=1320,860 \
            --new-window
    fi
done

if command -v xdg-open >/dev/null 2>&1; then
    exec xdg-open "${LAUNCH_URL}"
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
