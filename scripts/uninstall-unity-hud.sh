#!/usr/bin/env bash
# scripts/uninstall-unity-hud.sh — Self-service uninstaller for FritShield Unity HUD.
#
# Cleanly stops, disables, and removes the user systemd service, launchers, desktop
# shortcuts, icons, registered Unity plugins / BashCraft CLI carrier hooks (OpenCode CLI
# & Antigravity CLI symlinks/configs) / stale MobileMan routing entries, removes
# /opt/sentinel-healer/fritshield_unity, and writes the persistent opt-out flag
# (/etc/fritshield-unity/disabled) in a single elevated prompt so fritshield-updater.service
# remains active for the rest of the suite without silently reinstalling Unity.
#
# Artifact Separation (Installed Runtime vs. Source Checkouts):
#   Installed Runtime Artifacts (removed by this script):
#     - /opt/sentinel-healer/fritshield_unity/                 (system runtime copy)
#     - ~/.config/systemd/user/fritshield-unity-hud.service    (user systemd unit + .wants link)
#     - ~/.local/bin/fritshield-unity-*                        (CLI & WebApp launchers)
#     - ~/.local/share/applications/fritshield-unity*.desktop  (App Menu entry + Console redirect shim)
#     - ~/Desktop/fritshield-unity*.desktop                    (Desktop shortcut)
#     - ~/.local/share/icons/hicolor/*/apps/fritshield-unity.* (Hicolor theme icons)
#     - Registered Unity plugin/carrier hooks & MobileMan Unity route files
#   User Config & Audit State (removed ONLY when --purge is passed):
#     - ~/.config/fritshield-unity
#     - ~/.local/state/fritshield-unity
#     - ~/.local/state/fritshield-unity-sandbox
#   Persistent Opt-Out State (created by this script; cleared by install-unity-hud.sh):
#     - /etc/fritshield-unity/disabled (+ unity_auto_upgrade=false in /etc/fritnet/updater.conf)
#   Local Source Checkouts (STRICTLY PROTECTED — NEVER modified or deleted):
#     - ~/fritshield-unity
#     - ~/sentinel-stack (including ~/sentinel-stack/fritshield_unity)
#     - ~/bashcraft
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CANDIDATE_REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

DRY_RUN=0
PURGE=0
NO_ROOT=0
PREFER_PKEXEC=0

usage() {
    cat <<'EOF'
Usage: ./scripts/uninstall-unity-hud.sh [OPTIONS]

Cleanly removes FritShield Unity HUD runtime artifacts from this client or workstation
and records a persistent opt-out flag so fritshield-updater.service does not reinstall it.

Options:
  -n, --dry-run      Preview every service, file, symlink, plugin hook, and directory
                     that would be removed or updated without making any changes
  --purge            Also delete ~/.config/fritshield-unity, ~/.local/state/fritshield-unity,
                     and ~/.local/state/fritshield-unity-sandbox
  --use-pkexec       Prefer desktop pkexec prompt instead of sudo for the single root step
  --no-root          Skip root /opt removal and /etc opt-out write (user-space cleanup only)
  -h, --help         Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -n|--dry-run)
            DRY_RUN=1
            shift
            ;;
        --purge)
            PURGE=1
            shift
            ;;
        --use-pkexec)
            PREFER_PKEXEC=1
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
            echo "[ERROR] Unknown option: $1 (run with --help for usage)" >&2
            exit 2
            ;;
    esac
done

DATA_HOME="${XDG_DATA_HOME:-${HOME}/.local/share}"
BIN_DIR="${HOME}/.local/bin"
SYSTEMD_USER_DIR="${HOME}/.config/systemd/user"
APPS_DIR="${DATA_HOME}/applications"
ICON_BASE="${DATA_HOME}/icons/hicolor"
CONFIG_DIR="${HOME}/.config/fritshield-unity"
STATE_DIR="${HOME}/.local/state/fritshield-unity"
SANDBOX_STATE_DIR="${HOME}/.local/state/fritshield-unity-sandbox"

OPT_BASE_DIR="${UNITY_OPT_BASE_DIR:-/opt/sentinel-healer}"
OPT_UNITY_DIR="${OPT_BASE_DIR}/fritshield_unity"
OPTOUT_FILE="${UNITY_OPTOUT_FILE:-/etc/fritshield-unity/disabled}"
UPDATER_CONF="${UNITY_UPDATER_CONF:-/etc/fritnet/updater.conf}"
REPOS_MANIFEST="${UNITY_REPOS_MANIFEST:-/etc/fritnet/update_repos.json}"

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

MANIFEST_ACTIONS=()
PRESERVED_PATHS=()
SOURCE_WARNINGS=0

record_action() {
    MANIFEST_ACTIONS+=("$1")
    if [[ "${DRY_RUN}" -eq 1 ]]; then
        printf "  [DRY-RUN] %s\n" "$1"
    else
        printf "  [REMOVED] %s\n" "$1"
    fi
}

record_update() {
    MANIFEST_ACTIONS+=("$1")
    if [[ "${DRY_RUN}" -eq 1 ]]; then
        printf "  [DRY-RUN] %s\n" "$1"
    else
        printf "  [UPDATED] %s\n" "$1"
    fi
}

record_info() {
    printf "  [INFO]    %s\n" "$1"
}

# ------------------------------------------------------------------------------
# Source Checkout Guard (Section 5: never touch source directories)
# ------------------------------------------------------------------------------
PROTECTED_SOURCE_DIRS=()
for src_cand in "${HOME}/fritshield-unity" "${HOME}/sentinel-stack" "${HOME}/bashcraft"; do
    rp="$(realpath -m "${src_cand}" 2>/dev/null || echo "${src_cand}")"
    PROTECTED_SOURCE_DIRS+=("${rp}")
done
if [[ -d "${CANDIDATE_REPO_DIR}/.git" ]]; then
    rp_repo="$(realpath -m "${CANDIDATE_REPO_DIR}" 2>/dev/null || echo "${CANDIDATE_REPO_DIR}")"
    already_listed=0
    for existing in "${PROTECTED_SOURCE_DIRS[@]}"; do
        if [[ "${existing}" == "${rp_repo}" ]]; then
            already_listed=1
            break
        fi
    done
    if [[ "${already_listed}" -eq 0 ]]; then
        PROTECTED_SOURCE_DIRS+=("${rp_repo}")
    fi
fi

assert_not_source_path() {
    local target="$1"
    # Resolve parent directory rather than following a symlink into a source repo,
    # so removing a symlink in ~/.local/bin that points into a repo only unlinks the symlink!
    local parent_real base_name check_real
    parent_real="$(realpath -m "$(dirname "${target}")" 2>/dev/null || dirname "${target}")"
    base_name="$(basename "${target}")"
    check_real="${parent_real}/${base_name}"
    for pdir in "${PROTECTED_SOURCE_DIRS[@]}"; do
        if [[ -n "${pdir}" && ( "${check_real}" == "${pdir}" || "${check_real}" == "${pdir}/"* ) ]]; then
            echo "[GUARD] Refusing to modify or delete protected source checkout path: ${target} (inside ${pdir})" >&2
            exit 3
        fi
    done
}

safe_remove_path() {
    local target="$1"
    local label="${2:-$1}"
    if [[ ! -e "${target}" && ! -L "${target}" ]]; then
        return 0
    fi
    assert_not_source_path "${target}"
    if [[ -L "${target}" ]]; then
        record_action "Symlink: ${label}"
        [[ "${DRY_RUN}" -eq 1 ]] || rm -f "${target}"
    elif [[ -d "${target}" ]]; then
        record_action "Directory: ${label}"
        [[ "${DRY_RUN}" -eq 1 ]] || rm -rf "${target}"
    else
        record_action "File: ${label}"
        [[ "${DRY_RUN}" -eq 1 ]] || rm -f "${target}"
    fi
}

echo "================================================================"
echo "  FritShield Unity HUD — Self-Service Uninstaller"
if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "  Mode: DRY-RUN PREVIEW (no changes will be made; purge=${PURGE})"
else
    echo "  Mode: LIVE UNINSTALL (purge=${PURGE})"
fi
echo "================================================================"

# ------------------------------------------------------------------------------
# 0. Inspect & Guard Local Source Checkouts
# ------------------------------------------------------------------------------
echo ""
echo "[1/6] Source Checkout Protection Guard"
FOUND_SOURCE=0
for sdir in "${PROTECTED_SOURCE_DIRS[@]}"; do
    if [[ -d "${sdir}" ]]; then
        FOUND_SOURCE=1
        PRESERVED_PATHS+=("${sdir} (source checkout)")
        if [[ -d "${sdir}/.git" ]] && command -v git >/dev/null 2>&1; then
            dirty_out="$(git -c "safe.directory=${sdir}" -C "${sdir}" status --porcelain 2>/dev/null || true)"
            if [[ -n "${dirty_out}" ]]; then
                dirty_cnt="$(printf "%s\n" "${dirty_out}" | wc -l | tr -d ' ')"
                SOURCE_WARNINGS=$((SOURCE_WARNINGS + 1))
                printf "  [WARN]    Uncommitted changes detected in source checkout %s (%s path(s)).\n" "${sdir}" "${dirty_cnt}"
                printf "            Guard active: source directories are NEVER modified or deleted by uninstall.\n"
            else
                printf "  [SAFE]    Source checkout clean & protected (untouched): %s\n" "${sdir}"
            fi
        else
            printf "  [SAFE]    Source directory protected (untouched): %s\n" "${sdir}"
        fi
    fi
done
if [[ "${FOUND_SOURCE}" -eq 0 ]]; then
    record_info "No local source checkouts detected under ${HOME}."
fi

# ------------------------------------------------------------------------------
# 1. Stop, Disable & Remove User Systemd Service + Running Processes
# ------------------------------------------------------------------------------
echo ""
echo "[2/6] User Systemd Service & Running Processes"
USER_BUS_OK=0
if command -v systemctl >/dev/null 2>&1 && systemctl --user show-environment >/dev/null 2>&1; then
    USER_BUS_OK=1
fi

UNIT_FILE="${SYSTEMD_USER_DIR}/fritshield-unity-hud.service"
UNIT_WANTS="${SYSTEMD_USER_DIR}/default.target.wants/fritshield-unity-hud.service"

SERVICE_WAS_ACTIVE=0
SERVICE_WAS_ENABLED=0
if [[ "${USER_BUS_OK}" -eq 1 ]]; then
    systemctl --user is-active --quiet fritshield-unity-hud.service 2>/dev/null && SERVICE_WAS_ACTIVE=1 || true
    systemctl --user is-enabled --quiet fritshield-unity-hud.service 2>/dev/null && SERVICE_WAS_ENABLED=1 || true
fi

if [[ "${SERVICE_WAS_ACTIVE}" -eq 1 || "${SERVICE_WAS_ENABLED}" -eq 1 || -e "${UNIT_FILE}" || -L "${UNIT_WANTS}" ]]; then
    if [[ "${USER_BUS_OK}" -eq 1 && ( "${SERVICE_WAS_ACTIVE}" -eq 1 || "${SERVICE_WAS_ENABLED}" -eq 1 ) ]]; then
        record_update "Stop & disable user systemd unit: fritshield-unity-hud.service"
        if [[ "${DRY_RUN}" -eq 0 ]]; then
            systemctl --user stop fritshield-unity-hud.service >/dev/null 2>&1 || true
            systemctl --user disable fritshield-unity-hud.service >/dev/null 2>&1 || true
        fi
    fi
    safe_remove_path "${UNIT_WANTS}" "${UNIT_WANTS}"
    safe_remove_path "${UNIT_FILE}" "${UNIT_FILE}"
    if [[ "${USER_BUS_OK}" -eq 1 ]]; then
        record_update "Reload user systemd daemon: systemctl --user daemon-reload"
        if [[ "${DRY_RUN}" -eq 0 ]]; then
            systemctl --user daemon-reload >/dev/null 2>&1 || true
            systemctl --user reset-failed fritshield-unity-hud.service >/dev/null 2>&1 || true
        fi
    fi
else
    record_info "fritshield-unity-hud.service is not installed or active."
fi

# Check for any stray user-owned Unity HUD server processes outside systemd
RUNNING_UNITY_PIDS="$(pgrep -u "$(id -u)" -f 'fritshield_unity\.hud_server' 2>/dev/null || true)"
if [[ -n "${RUNNING_UNITY_PIDS}" ]]; then
    PID_LIST="$(echo "${RUNNING_UNITY_PIDS}" | tr '\n' ' ' | sed 's/ $//')"
    record_update "Terminate running fritshield_unity.hud_server process(es): PID ${PID_LIST}"
    if [[ "${DRY_RUN}" -eq 0 ]]; then
        for upid in ${RUNNING_UNITY_PIDS}; do
            [[ "${upid}" != "$$" ]] && kill -TERM "${upid}" 2>/dev/null || true
        done
        for _ in 1 2 3 4 5 6; do
            pgrep -u "$(id -u)" -f 'fritshield_unity\.hud_server' >/dev/null 2>&1 || break
            sleep 0.2
        done
        STILL_PIDS="$(pgrep -u "$(id -u)" -f 'fritshield_unity\.hud_server' 2>/dev/null || true)"
        for upid in ${STILL_PIDS}; do
            [[ "${upid}" != "$$" ]] && kill -KILL "${upid}" 2>/dev/null || true
        done
    fi
fi

# ------------------------------------------------------------------------------
# 2. Remove Launchers, Desktop Entries & Hicolor Icons
# ------------------------------------------------------------------------------
echo ""
echo "[3/6] Launchers, Desktop Entries & Icons"
LAUNCHER_HIT=0
shopt -s nullglob
for lpath in "${BIN_DIR}"/fritshield-unity-*; do
    LAUNCHER_HIT=1
    safe_remove_path "${lpath}" "${lpath}"
done
for dpath in "${APPS_DIR}"/fritshield-unity.desktop "${APPS_DIR}"/fritshield-unity-*.desktop; do
    LAUNCHER_HIT=1
    safe_remove_path "${dpath}" "${dpath}"
done
if [[ -d "${DESKTOP_DIR}" ]]; then
    for dpath in "${DESKTOP_DIR}"/fritshield-unity.desktop "${DESKTOP_DIR}"/fritshield-unity-*.desktop; do
        LAUNCHER_HIT=1
        safe_remove_path "${dpath}" "${dpath}"
    done
fi
for ipath in "${ICON_BASE}"/*/apps/fritshield-unity.*; do
    LAUNCHER_HIT=1
    safe_remove_path "${ipath}" "${ipath}"
done
shopt -u nullglob

# Clean up or restore legacy sentinel-console.desktop if it was rewritten into a Unity redirect shim
LEGACY_CONSOLE_DESKTOP="${APPS_DIR}/sentinel-console.desktop"
if [[ -f "${LEGACY_CONSOLE_DESKTOP}" ]] && grep -q 'fritshield-unity-ui' "${LEGACY_CONSOLE_DESKTOP}" 2>/dev/null; then
    LAUNCHER_HIT=1
    if [[ -x "${HOME}/sentinel-console/scripts/launch-console.sh" ]]; then
        record_update "Restore ${LEGACY_CONSOLE_DESKTOP} to Sentinel Console launcher (removing fritshield-unity-ui redirect)"
        if [[ "${DRY_RUN}" -eq 0 ]]; then
            CONSOLE_ICON="${ICON_BASE}/512x512/apps/sentinel-console.png"
            [[ -f "${CONSOLE_ICON}" ]] || CONSOLE_ICON="utilities-system-monitor"
            cat > "${LEGACY_CONSOLE_DESKTOP}" <<EOF
[Desktop Entry]
Version=1.0
Type=Application
Name=Sentinel Console
GenericName=Local Telemetry HUD
Comment=Local-Only Live Telemetry HUD & Terminal Command Deck for Sentinel Stack
Exec=${HOME}/sentinel-console/scripts/launch-console.sh --app
Terminal=false
Categories=System;Monitor;Security;
Keywords=sentinel;telemetry;hud;monitor;security;dashboard;webapp;
Icon=${CONSOLE_ICON}
StartupNotify=true
StartupWMClass=SentinelConsole
EOF
            chmod 755 "${LEGACY_CONSOLE_DESKTOP}"
        fi
    else
        safe_remove_path "${LEGACY_CONSOLE_DESKTOP}" "${LEGACY_CONSOLE_DESKTOP} (Unity redirect shim)"
    fi
fi

if [[ "${LAUNCHER_HIT}" -eq 0 ]]; then
    record_info "No user launchers, desktop shortcuts, or Unity icons present."
elif [[ "${DRY_RUN}" -eq 0 ]]; then
    if command -v gtk-update-icon-cache >/dev/null 2>&1 && [[ -d "${ICON_BASE}" ]]; then
        gtk-update-icon-cache -f -t "${ICON_BASE}" >/dev/null 2>&1 || true
    fi
    if command -v update-desktop-database >/dev/null 2>&1 && [[ -d "${APPS_DIR}" ]]; then
        update-desktop-database -q "${APPS_DIR}" 2>/dev/null || true
    fi
fi

# ------------------------------------------------------------------------------
# 3. Clean Up Registered Unity Plugins, BashCraft CLI Carrier Hooks & MobileMan Routes
# ------------------------------------------------------------------------------
echo ""
echo "[4/6] Unity Plugins, BashCraft CLI Carrier Hooks (OpenCode / Antigravity) & MobileMan Routes"
PLUGIN_CLEAN_COUNT=0

# 3a. Direct Unity plugin/carrier/hook/MobileMan directories & files
shopt -s nullglob
for phook in \
    "${CONFIG_DIR}/plugins" \
    "${CONFIG_DIR}/carriers" \
    "${CONFIG_DIR}/hooks" \
    "${CONFIG_DIR}"/mobileman* \
    "${DATA_HOME}/fritshield-unity" \
    "${HOME}/.config/bashcraft"/unity* \
    "${HOME}/.config/bashcraft"/*unity* \
    "${HOME}/.config/bashcraft/plugins"/*unity* \
    "${HOME}/.config/bashcraft/carriers"/*unity* \
    "${DATA_HOME}/bashcraft"/unity* \
    "${DATA_HOME}/bashcraft"/*unity* \
    "${DATA_HOME}/bashcraft/plugins"/*unity* \
    "${DATA_HOME}/bashcraft/carriers"/*unity* \
    "${HOME}/.config/fritshield-net"/mobileman*unity* \
    "${HOME}/.config/opencode/tools"/*unity* \
    "${HOME}/.config/opencode/skills"/*unity* \
    "${HOME}/.config/opencode/plugins"/*unity* \
    "${HOME}/.config/antigravity"/*unity*
do
    if [[ -e "${phook}" || -L "${phook}" ]]; then
        PLUGIN_CLEAN_COUNT=$((PLUGIN_CLEAN_COUNT + 1))
        safe_remove_path "${phook}" "${phook} (Unity plugin/carrier hook)"
    fi
done
shopt -u nullglob

# 3b. Scan carrier/CLI integration directories for symlinks pointing to fritshield_unity / fritshield-unity
#     (prevents dangling symlinks in BashCraft, OpenCode CLI, Antigravity CLI, or ~/.local/bin)
for link_dir in \
    "${BIN_DIR}" \
    "${CONFIG_DIR}" \
    "${HOME}/.config/bashcraft" \
    "${DATA_HOME}/bashcraft" \
    "${HOME}/.config/opencode" \
    "${HOME}/.config/antigravity" \
    "${HOME}/.config/fritshield-net"
do
    [[ -d "${link_dir}" ]] || continue
    while IFS= read -r -d '' sym; do
        sym_target="$(readlink "${sym}" 2>/dev/null || true)"
        if [[ "${sym_target}" == *"fritshield_unity"* || "${sym_target}" == *"fritshield-unity"* ]]; then
            PLUGIN_CLEAN_COUNT=$((PLUGIN_CLEAN_COUNT + 1))
            safe_remove_path "${sym}" "${sym} -> ${sym_target} (Unity carrier symlink)"
        elif [[ ! -e "${sym}" && ( "${sym}" == *"bashcraft"* || "${sym}" == *"unity"* || "${link_dir}" == *"bashcraft"* || "${link_dir}" == *"fritshield-unity"* ) ]]; then
            PLUGIN_CLEAN_COUNT=$((PLUGIN_CLEAN_COUNT + 1))
            safe_remove_path "${sym}" "${sym} -> ${sym_target} (dangling carrier symlink)"
        fi
    done < <(find "${link_dir}" -maxdepth 3 -type l -print0 2>/dev/null || true)
done

# 3c. Prune stale Unity / 127.0.0.1:8797 / MobileMan->Unity routing keys from BashCraft JSON configs
#     while preserving OpenCode CLI, Antigravity CLI (agy), and BashCraft remote-admin ledger intact
for bc_cfg in \
    "${HOME}/.config/bashcraft/config.json" \
    "${HOME}/.config/bashcraft/carrier.json" \
    "${HOME}/.config/bashcraft/routes.json" \
    "${HOME}/.config/bashcraft/mobileman_routes.json"
do
    if [[ -f "${bc_cfg}" && ! -L "${bc_cfg}" ]]; then
        NEEDS_PRUNE="$(/usr/bin/python3 - "${bc_cfg}" <<'PY' 2>/dev/null || true
import json, sys
p = sys.argv[1]
try:
    data = json.load(open(p, "r", encoding="utf-8"))
except Exception:
    raise SystemExit(0)
if not isinstance(data, dict):
    raise SystemExit(0)
stale_keys = [
    k for k, v in data.items()
    if "unity" in str(k).lower()
    or (isinstance(v, str) and ("8797" in v or "fritshield_unity" in v or "fritshield-unity" in v))
]
if isinstance(data.get("mobileman_routes"), dict):
    mm_stale = [
        k for k, v in data["mobileman_routes"].items()
        if "unity" in str(k).lower() or "8797" in json.dumps(v)
    ]
    if mm_stale:
        stale_keys.append("mobileman_routes")
if stale_keys:
    print(",".join(stale_keys))
PY
)"
        if [[ -n "${NEEDS_PRUNE}" ]]; then
            PLUGIN_CLEAN_COUNT=$((PLUGIN_CLEAN_COUNT + 1))
            record_update "Prune stale Unity/MobileMan carrier routing keys (${NEEDS_PRUNE}) in ${bc_cfg}"
            if [[ "${DRY_RUN}" -eq 0 ]]; then
                /usr/bin/python3 - "${bc_cfg}" <<'PY'
import json, os, sys
p = sys.argv[1]
data = json.load(open(p, "r", encoding="utf-8"))
for k in list(data.keys()):
    v = data[k]
    if "unity" in str(k).lower() or (isinstance(v, str) and ("8797" in v or "fritshield_unity" in v or "fritshield-unity" in v)):
        data.pop(k, None)
if isinstance(data.get("mobileman_routes"), dict):
    for mk in list(data["mobileman_routes"].keys()):
        if "unity" in str(mk).lower() or "8797" in json.dumps(data["mobileman_routes"][mk]):
            data["mobileman_routes"].pop(mk, None)
    if not data["mobileman_routes"]:
        data.pop("mobileman_routes", None)
tmp = f"{p}.tmp.{os.getpid()}"
with open(tmp, "w", encoding="utf-8") as f:
    json.dump(data, f, indent=2)
    f.write("\n")
os.replace(tmp, p)
PY
            fi
        fi
    fi
done

if [[ "${PLUGIN_CLEAN_COUNT}" -eq 0 ]]; then
    record_info "BashCraft CLI carrier (Antigravity CLI / OpenCode CLI) & MobileMan routes verified clean (0 dangling symlinks or stale Unity hooks)."
fi

# ------------------------------------------------------------------------------
# 4. User Config & State Directories (--purge vs. default preserve)
# ------------------------------------------------------------------------------
echo ""
echo "[5/6] User Config, State & Root System Cleanup / Persistent Opt-Out"
for state_cand in "${CONFIG_DIR}" "${STATE_DIR}" "${SANDBOX_STATE_DIR}"; do
    if [[ -e "${state_cand}" || -L "${state_cand}" ]]; then
        if [[ "${PURGE}" -eq 1 ]]; then
            safe_remove_path "${state_cand}" "${state_cand} (--purge)"
        else
            PRESERVED_PATHS+=("${state_cand} (pass --purge to delete)")
            record_info "Preserving user state/config: ${state_cand} (use --purge to remove)"
        fi
    fi
done

# ------------------------------------------------------------------------------
# 5. Single Elevated Root Call: Remove /opt/sentinel-healer/fritshield_unity & Set Opt-Out
# ------------------------------------------------------------------------------
if [[ "${NO_ROOT}" -eq 1 ]]; then
    record_info "Skipping root /opt removal and /etc opt-out write (--no-root)."
else
    if [[ -e "${OPT_UNITY_DIR}" || -L "${OPT_UNITY_DIR}" ]]; then
        record_action "System runtime directory: ${OPT_UNITY_DIR}"
    else
        record_info "${OPT_UNITY_DIR} is already absent."
    fi
    for sys_route in /etc/fritshield-unity/mobileman_routes.json /run/sentinel-healer/unity_hud_route.json; do
        if [[ -e "${sys_route}" || -L "${sys_route}" ]]; then
            record_action "Stale system MobileMan/Unity route file: ${sys_route}"
        fi
    done
    record_update "Write persistent updater opt-out flag: ${OPTOUT_FILE}"
    if [[ -f "${UPDATER_CONF}" ]]; then
        record_update "Set unity_auto_upgrade=false in ${UPDATER_CONF} (keeping suite updater active)"
    fi
    if [[ -f "${REPOS_MANIFEST}" ]]; then
        record_update "Remove fritshield-unity-hud.service from ${REPOS_MANIFEST}"
    fi

    if [[ "${DRY_RUN}" -eq 0 ]]; then
        OPTOUT_PARENT="$(dirname "${OPTOUT_FILE}")"
        OPT_PARENT="$(dirname "${OPT_UNITY_DIR}")"
        CAN_WRITE_DIRECT=0
        if [[ "$(id -u)" -eq 0 ]]; then
            CAN_WRITE_DIRECT=1
        elif { [[ -w "${OPTOUT_PARENT}" ]] || [[ ! -e "${OPTOUT_PARENT}" && -w "$(dirname "${OPTOUT_PARENT}")" ]]; } \
             && { [[ ! -e "${OPT_UNITY_DIR}" ]] || [[ -w "${OPT_PARENT}" ]]; } \
             && { [[ ! -f "${UPDATER_CONF}" ]] || [[ -w "${UPDATER_CONF}" ]]; } \
             && { [[ ! -f "${REPOS_MANIFEST}" ]] || [[ -w "${REPOS_MANIFEST}" ]]; }; then
            CAN_WRITE_DIRECT=1
        fi

        ROOT_HELPER="$(mktemp /tmp/fritshield-unity-uninstall.XXXXXX.sh)"
        trap 'rm -f "${ROOT_HELPER}"' EXIT
        cat > "${ROOT_HELPER}" <<'ROOT_EOF'
#!/usr/bin/env bash
set -euo pipefail
OPT_UNITY_DIR="$1"
OPTOUT_FILE="$2"
UPDATER_CONF="$3"
REPOS_MANIFEST="$4"
UNINSTALLED_BY="$5"
PURGE_FLAG="$6"

if [[ -e "${OPT_UNITY_DIR}" || -L "${OPT_UNITY_DIR}" ]]; then
    rm -rf "${OPT_UNITY_DIR}"
fi

rm -f /etc/fritshield-unity/mobileman_routes.json /run/sentinel-healer/unity_hud_route.json 2>/dev/null || true

OPTOUT_DIR="$(dirname "${OPTOUT_FILE}")"
mkdir -p "${OPTOUT_DIR}"
chmod 755 "${OPTOUT_DIR}"
/usr/bin/python3 - "${OPTOUT_FILE}" "${UNINSTALLED_BY}" "${PURGE_FLAG}" <<'PY'
import json, os, sys, time
path, user, purge = sys.argv[1], sys.argv[2], sys.argv[3] == "1"
payload = {
    "disabled": True,
    "component": "fritshield-unity",
    "uninstalled_by": user,
    "uninstalled_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "purge": purge,
    "reenable_hint": "Run scripts/install-unity-hud.sh to clear opt-out and reinstall.",
}
tmp = f"{path}.tmp.{os.getpid()}"
with open(tmp, "w", encoding="utf-8") as f:
    json.dump(payload, f, indent=2)
    f.write("\n")
os.chmod(tmp, 0o644)
os.replace(tmp, path)
PY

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
data.setdefault("auto_update", True)
data.setdefault("poll_interval_sec", 900)
data["unity_auto_upgrade"] = False
dc = [str(x).strip().lower() for x in (data.get("disabled_components") or []) if str(x).strip()]
if "fritshield-unity" not in dc:
    dc.append("fritshield-unity")
data["disabled_components"] = dc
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
if isinstance(data, list):
    cleaned = []
    for r in data:
        if not isinstance(r, dict) or r.get("name") == "fritshield-unity":
            continue
        r = dict(r)
        r["service_units"] = [u for u in (r.get("service_units") or []) if u != "fritshield-unity-hud.service"]
        cleaned.append(r)
    tmp = f"{p}.tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cleaned, f, indent=2)
        f.write("\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, p)
PY
fi
ROOT_EOF
        chmod 700 "${ROOT_HELPER}"
        INVOKING_USER="$(id -un)"

        if [[ "${CAN_WRITE_DIRECT}" -eq 1 ]]; then
            /bin/bash "${ROOT_HELPER}" "${OPT_UNITY_DIR}" "${OPTOUT_FILE}" "${UPDATER_CONF}" "${REPOS_MANIFEST}" "${INVOKING_USER}" "${PURGE}"
        elif [[ "${PREFER_PKEXEC}" -eq 1 ]] && command -v pkexec >/dev/null 2>&1; then
            echo "  [AUTH]    Requesting single pkexec elevation to remove ${OPT_UNITY_DIR} and write ${OPTOUT_FILE}..."
            pkexec /bin/bash "${ROOT_HELPER}" "${OPT_UNITY_DIR}" "${OPTOUT_FILE}" "${UPDATER_CONF}" "${REPOS_MANIFEST}" "${INVOKING_USER}" "${PURGE}"
        elif [[ -t 0 ]] && command -v sudo >/dev/null 2>&1; then
            echo "  [AUTH]    Requesting single sudo elevation to remove ${OPT_UNITY_DIR} and write ${OPTOUT_FILE}..."
            sudo /bin/bash "${ROOT_HELPER}" "${OPT_UNITY_DIR}" "${OPTOUT_FILE}" "${UPDATER_CONF}" "${REPOS_MANIFEST}" "${INVOKING_USER}" "${PURGE}"
        elif command -v pkexec >/dev/null 2>&1; then
            echo "  [AUTH]    Requesting single pkexec elevation to remove ${OPT_UNITY_DIR} and write ${OPTOUT_FILE}..."
            pkexec /bin/bash "${ROOT_HELPER}" "${OPT_UNITY_DIR}" "${OPTOUT_FILE}" "${UPDATER_CONF}" "${REPOS_MANIFEST}" "${INVOKING_USER}" "${PURGE}"
        elif command -v sudo >/dev/null 2>&1; then
            sudo /bin/bash "${ROOT_HELPER}" "${OPT_UNITY_DIR}" "${OPTOUT_FILE}" "${UPDATER_CONF}" "${REPOS_MANIFEST}" "${INVOKING_USER}" "${PURGE}"
        else
            echo "[ERROR] Neither sudo nor pkexec is available for root cleanup." >&2
            exit 1
        fi
        rm -f "${ROOT_HELPER}"
        trap - EXIT
    fi
fi

# ------------------------------------------------------------------------------
# 6. Manifest & Post-Uninstall Verification Summary (Section 4)
# ------------------------------------------------------------------------------
echo ""
echo "[6/6] Manifest & Verification Summary"
echo "----------------------------------------------------------------"
if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "  Planned actions previewed : ${#MANIFEST_ACTIONS[@]}"
    echo "  Protected/preserved paths : ${#PRESERVED_PATHS[@]}"
    echo "  Source dirty warnings     : ${SOURCE_WARNINGS}"
    echo ""
    echo "  Post-Uninstall Checks (Dry-Run Preview — current live state unchanged):"
    printf "    - Would verify %s is removed\n" "${OPT_UNITY_DIR}"
    printf "    - Would verify fritshield-unity-hud.service is stopped & removed\n"
    printf "    - Would verify 0 fritshield-unity processes remain running\n"
    printf "    - Would verify fritshield-updater.service recognizes %s and stays active\n" "${OPTOUT_FILE}"
    echo "----------------------------------------------------------------"
    echo "[DRY-RUN COMPLETE] Zero files, services, or configs were modified."
    exit 0
fi

echo "  Completed actions         : ${#MANIFEST_ACTIONS[@]}"
echo "  Protected/preserved paths : ${#PRESERVED_PATHS[@]}"
for p_item in "${PRESERVED_PATHS[@]}"; do
    printf "    * %s\n" "${p_item}"
done
echo ""
echo "  Post-Uninstall Verification:"

VERIFY_FAILS=0
v_pass() { printf "    [PASS] %s\n" "$1"; }
v_info() { printf "    [INFO] %s\n" "$1"; }
v_fail() { printf "    [FAIL] %s\n" "$1"; VERIFY_FAILS=$((VERIFY_FAILS + 1)); }

# Check 1: /opt/sentinel-healer/fritshield_unity is gone
if [[ "${NO_ROOT}" -eq 1 ]]; then
    v_info "${OPT_UNITY_DIR}: skipped (--no-root)"
elif [[ ! -e "${OPT_UNITY_DIR}" && ! -L "${OPT_UNITY_DIR}" ]]; then
    v_pass "${OPT_UNITY_DIR} is gone"
else
    v_fail "${OPT_UNITY_DIR} still exists"
fi

# Check 2: fritshield-unity-hud.service is stopped/removed
UNIT_STILL_ACTIVE=0
if [[ "${USER_BUS_OK}" -eq 1 ]] && systemctl --user is-active --quiet fritshield-unity-hud.service 2>/dev/null; then
    UNIT_STILL_ACTIVE=1
fi
if [[ "${UNIT_STILL_ACTIVE}" -eq 0 && ! -e "${UNIT_FILE}" && ! -L "${UNIT_WANTS}" ]]; then
    v_pass "fritshield-unity-hud.service is stopped and unit file is removed"
else
    v_fail "fritshield-unity-hud.service is still active or unit file remains (${UNIT_FILE})"
fi

# Check 3: No fritshield-unity processes are still running
REMAINING_PIDS="$(pgrep -u "$(id -u)" -f 'fritshield_unity\.hud_server' 2>/dev/null || true)"
if [[ -z "${REMAINING_PIDS}" ]]; then
    v_pass "No fritshield-unity processes are running"
else
    v_fail "fritshield-unity process(es) still running: $(echo "${REMAINING_PIDS}" | tr '\n' ' ')"
fi

# Check 4: fritshield-updater.service recognizes the opt-out flag & remains active
if [[ "${NO_ROOT}" -eq 1 ]]; then
    v_info "fritshield-updater.service opt-out check: skipped (--no-root)"
else
    UPDATER_PY_DIR=""
    if [[ -f "${OPT_BASE_DIR}/updater/suite_updater.py" ]]; then
        UPDATER_PY_DIR="${OPT_BASE_DIR}"
    elif [[ -f "${CANDIDATE_REPO_DIR}/updater/suite_updater.py" ]]; then
        UPDATER_PY_DIR="${CANDIDATE_REPO_DIR}"
    fi

    OPTOUT_RECOGNIZED=0
    OPTOUT_REASON=""
    if [[ -f "${OPTOUT_FILE}" ]]; then
        if [[ -n "${UPDATER_PY_DIR}" ]]; then
            OPTOUT_CHECK_OUT="$(PYTHONPATH="${UPDATER_PY_DIR}" /usr/bin/python3 - "${OPTOUT_FILE}" "${UPDATER_CONF}" <<'PY' 2>/dev/null || true
import sys
from updater.suite_updater import is_unity_opted_out, load_updater_config
flag_path, conf_path = sys.argv[1], sys.argv[2]
cfg = load_updater_config(conf_path)
opted, reason = is_unity_opted_out(cfg, optout_flag_path=flag_path)
print(f"{1 if opted else 0}|{reason}")
PY
)"
            if [[ "${OPTOUT_CHECK_OUT%%|*}" == "1" ]]; then
                OPTOUT_RECOGNIZED=1
                OPTOUT_REASON="${OPTOUT_CHECK_OUT#*|}"
            fi
        else
            OPTOUT_RECOGNIZED=1
            OPTOUT_REASON="flag:${OPTOUT_FILE}"
        fi
    fi

    UPDATER_STATE="not-installed"
    if command -v systemctl >/dev/null 2>&1; then
        if systemctl is-active --quiet fritshield-updater.service 2>/dev/null; then
            UPDATER_STATE="active"
        elif systemctl list-unit-files fritshield-updater.service 2>/dev/null | grep -q '^fritshield-updater\.service'; then
            UPDATER_STATE="inactive"
        fi
    fi

    if [[ "${OPTOUT_RECOGNIZED}" -eq 1 ]]; then
        v_pass "fritshield-updater.service recognizes opt-out (${OPTOUT_REASON}); service state=${UPDATER_STATE}"
    else
        v_fail "fritshield-updater.service did not recognize opt-out flag at ${OPTOUT_FILE}"
    fi
fi

echo "----------------------------------------------------------------"
if [[ "${VERIFY_FAILS}" -eq 0 ]]; then
    echo "[OK] FritShield Unity HUD has been cleanly uninstalled."
    echo "     Re-install anytime with: ${SCRIPT_DIR}/install-unity-hud.sh"
    exit 0
else
    echo "[ERROR] Uninstall completed with ${VERIFY_FAILS} verification failure(s)." >&2
    exit 1
fi
