#!/usr/bin/env bash
# ==============================================================================
# post-install-check.sh — FritShield Host Post-Install Doctor & pkexec Auto-Fixer
#
# Runs read-only checks for every known post-install & runtime gotcha:
#   1. HUD systemd --user NoNewPrivs=1 breaking pkexec ("must be setuid root")
#   2. Broken IPv6 default route / IPv6 DNS stalling Ollama, pip, SFTP, & DNS
#   3. Root-owned .git/ files left behind by older updater runs
#   4. FritNet Hive (:8790) health & LAN-scoped UFW rules
#   5. Core Host services (sentinel-healer, fritnet-host-hive, fritshield-updater,
#      auditd, clamav-daemon, clamav-freshclam, ollama, ssh, usbguard) + HUD bridge
#   6. User timers/services (fritshield-unity-hud.service / sentinel-console.service, website-sentinel.timer)
#   7. Sudoers hygiene & orphaned apt repo sources (tailscale.list)
#   8. GPU driver activation (nouveau vs nvidia reboot check), Ollama gemma4-fast,
#      & 3-layer sync-status.sh parity
#
# Usage:
#   ./scripts/post-install-check.sh           # Read-only check (no password)
#   ./scripts/post-install-check.sh --fix     # Fix detected issues (single pkexec prompt for root fixes)
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
if [ "$(id -u)" -eq 0 ]; then
    if [ -n "${SUDO_USER:-}" ]; then
        CURRENT_USER="$SUDO_USER"
    elif [ -n "${PKEXEC_UID:-}" ]; then
        CURRENT_USER="$(getent passwd "$PKEXEC_UID" 2>/dev/null | cut -d: -f1 || echo root)"
    else
        CURRENT_USER="$(stat -c '%U' "$REPO_DIR" 2>/dev/null || echo root)"
    fi
else
    CURRENT_USER="$(id -un)"
fi
CURRENT_GROUP="$(id -gn "$CURRENT_USER" 2>/dev/null || id -gn)"
TARGET_UID="$(id -u "$CURRENT_USER" 2>/dev/null || id -u)"
TARGET_HOME="$(getent passwd "$CURRENT_USER" 2>/dev/null | cut -d: -f6 || echo "$HOME")"
CONSOLE_DIR="${TARGET_HOME}/sentinel-console"

run_as_target_user() {
    if [ "$(id -u)" -eq 0 ] && [ "$CURRENT_USER" != "root" ]; then
        runuser -u "$CURRENT_USER" -- env \
            HOME="$TARGET_HOME" \
            XDG_RUNTIME_DIR="/run/user/${TARGET_UID}" \
            DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/${TARGET_UID}/bus" \
            "$@"
    else
        "$@"
    fi
}

DO_FIX=0
for arg in "$@"; do
    case "$arg" in
        --fix|--apply) DO_FIX=1 ;;
        --check)       DO_FIX=0 ;;
        -h|--help)
            sed -n '2,20p' "$0" | sed 's/^# \?//'
            exit 0
            ;;
        *)
            echo "Unknown option: $arg (use --check, --fix, or --help)" >&2
            exit 2
            ;;
    esac
done

PASS_COUNT=0
WARN_COUNT=0
FAIL_COUNT=0
USER_FIXES=()
ROOT_FIXES=()

ok()   { PASS_COUNT=$((PASS_COUNT + 1)); printf "  [OK]   %s\n" "$1"; }
warn() { WARN_COUNT=$((WARN_COUNT + 1)); printf "  [WARN] %s\n" "$1"; }
fail() { FAIL_COUNT=$((FAIL_COUNT + 1)); printf "  [FAIL] %s\n" "$1"; }

echo "================================================================"
echo "  FritShield Host Post-Install Check"
echo "  Mode: $([ "$DO_FIX" -eq 1 ] && echo 'CHECK + AUTO-FIX (pkexec)' || echo 'READ-ONLY CHECK')"
echo "================================================================"

# ------------------------------------------------------------------
# 1. HUD pkexec / NoNewPrivs check (Unity HUD or legacy sentinel-console)
# ------------------------------------------------------------------
echo ""
echo "[1/8] FritShield HUD (Unity / sentinel-console) & pkexec capability"
UNITY_UNIT="${TARGET_HOME}/.config/systemd/user/fritshield-unity-hud.service"
HUD_UNIT="${TARGET_HOME}/.config/systemd/user/sentinel-console.service"

if [ -f "$UNITY_UNIT" ] || run_as_target_user systemctl --user is-active --quiet fritshield-unity-hud.service 2>/dev/null; then
    UNITY_PID="$(pgrep -u "$CURRENT_USER" -f 'fritshield_unity\.hud_server' | head -n 1 || true)"
    UNITY_NNP=""
    if [ -n "$UNITY_PID" ] && [ -r "/proc/${UNITY_PID}/status" ]; then
        UNITY_NNP="$(awk '/^NoNewPrivs:/ {print $2}' "/proc/${UNITY_PID}/status" 2>/dev/null || true)"
    fi
    if [ -f "$UNITY_UNIT" ] && (grep -qE '^\s*(ProtectSystem|PrivateTmp|SystemCallFilter|RestrictNamespaces|LockPersonality)=' "$UNITY_UNIT" || [ "$UNITY_NNP" = "1" ]); then
        fail "fritshield-unity-hud.service has NoNewPrivs=1 (blocks pkexec HUD buttons with 'must be setuid root')"
        USER_FIXES+=("reinstall_unity_hud")
    elif ! run_as_target_user systemctl --user is-active --quiet fritshield-unity-hud.service 2>/dev/null; then
        fail "fritshield-unity-hud.service is not active"
        USER_FIXES+=("reinstall_unity_hud")
    else
        ok "fritshield-unity-hud.service active (PID=${UNITY_PID:-?}, NoNewPrivs=${UNITY_NNP:-0})"
    fi
else
    HUD_PID="$(pgrep -u "$CURRENT_USER" -f 'python3 -m sentinel_console' | head -n 1 || true)"
    HUD_NNP=""
    if [ -n "$HUD_PID" ] && [ -r "/proc/${HUD_PID}/status" ]; then
        HUD_NNP="$(awk '/^NoNewPrivs:/ {print $2}' "/proc/${HUD_PID}/status" 2>/dev/null || true)"
    fi

    if [ ! -f "$HUD_UNIT" ]; then
        if [ -f /etc/fritshield-unity/disabled ]; then
            ok "fritshield-unity-hud.service opted out (/etc/fritshield-unity/disabled)"
        elif [ -x "${SCRIPT_DIR}/install-unity-hud.sh" ]; then
            fail "fritshield-unity-hud.service not installed"
            USER_FIXES+=("reinstall_unity_hud")
        elif [ -x "${CONSOLE_DIR}/install.sh" ]; then
            fail "sentinel-console.service not installed"
            USER_FIXES+=("reinstall_hud")
        else
            warn "No FritShield HUD installer found"
        fi
    elif grep -qE '^\s*(ProtectSystem|PrivateTmp|SystemCallFilter|RestrictNamespaces|LockPersonality)=' "$HUD_UNIT" || [ "$HUD_NNP" = "1" ]; then
        fail "sentinel-console.service has NoNewPrivs=1 (blocks pkexec HUD buttons with 'must be setuid root')"
        USER_FIXES+=("reinstall_hud")
    elif ! run_as_target_user systemctl --user is-active --quiet sentinel-console.service 2>/dev/null; then
        fail "sentinel-console.service is not active"
        USER_FIXES+=("reinstall_hud")
    else
        ok "sentinel-console.service active (PID=${HUD_PID:-?}, NoNewPrivs=${HUD_NNP:-0})"
    fi
fi

# ------------------------------------------------------------------
# 2. Broken IPv6 / IPv4 DNS check
# ------------------------------------------------------------------
echo ""
echo "[2/8] Network IPv4/IPv6 & DNS health"
DEF_IFACE="$(ip -4 route show default 2>/dev/null | awk '/default/ {print $5; exit}' || true)"
LAN_CIDR="$(ip -4 -o addr show dev "${DEF_IFACE:-lo}" 2>/dev/null | awk '{print $4; exit}' || true)"
LAN_SUBNET=""
if [ -n "$LAN_CIDR" ]; then
    LAN_SUBNET="$(python3 -c 'import ipaddress,sys; print(ipaddress.ip_interface(sys.argv[1]).network)' "$LAN_CIDR" 2>/dev/null || true)"
fi

IPV6_BROKEN=0
if [ -n "$DEF_IFACE" ]; then
    HAS_V6_ROUTE="$(ip -6 route show default dev "$DEF_IFACE" 2>/dev/null || true)"
    V6_DNS="$(resolvectl status "$DEF_IFACE" 2>/dev/null | awk '/Current DNS Server:/ {print $4}' || true)"
    if [ -n "$HAS_V6_ROUTE" ]; then
        if ! curl -6 -sS --max-time 3 -o /dev/null https://cloudflare.com 2>/dev/null; then
            IPV6_BROKEN=1
            fail "Broken IPv6 default route on ${DEF_IFACE} (causes Ollama/pip/SFTP/DNS timeouts)"
            ROOT_FIXES+=("fix_ipv6:${DEF_IFACE}")
        else
            ok "IPv6 route on ${DEF_IFACE} is reachable"
        fi
    else
        ok "No broken IPv6 default route on ${DEF_IFACE}"
    fi
    if [[ "$V6_DNS" == fe80::* ]] && [ "$IPV6_BROKEN" -eq 0 ]; then
        fail "DNS switched to link-local IPv6 (${V6_DNS}) on ${DEF_IFACE}"
        ROOT_FIXES+=("fix_ipv6:${DEF_IFACE}")
    fi
else
    warn "Could not detect default IPv4 interface"
fi

# ------------------------------------------------------------------
# 3. Root-owned .git/ files in user repositories
# ------------------------------------------------------------------
echo ""
echo "[3/8] Git repository ownership (root-owned .git guard)"
ROOT_GIT_REPOS=()
for rdir in "${TARGET_HOME}/sentinel-stack" "${TARGET_HOME}/sentinel-console" "${TARGET_HOME}/fritshield-net" "${TARGET_HOME}/mindhive" "${TARGET_HOME}/fritchat"; do
    if [ -d "${rdir}/.git" ]; then
        BAD_COUNT="$(find "${rdir}/.git" -uid 0 -print -quit 2>/dev/null | wc -l)"
        if [ "$BAD_COUNT" -gt 0 ]; then
            ROOT_GIT_REPOS+=("$rdir")
        fi
    fi
done
if [ "${#ROOT_GIT_REPOS[@]}" -gt 0 ]; then
    fail "Root-owned .git files detected in: ${ROOT_GIT_REPOS[*]}"
    for rdir in "${ROOT_GIT_REPOS[@]}"; do
        ROOT_FIXES+=("chown_repo:${rdir}")
    done
else
    ok "No root-owned .git files in user repositories"
fi

# ------------------------------------------------------------------
# 4. FritNet Host Hive (:8790) & UFW LAN rules
# ------------------------------------------------------------------
echo ""
echo "[4/8] FritNet Host Hive (:8790) & UFW firewall"
if systemctl is-active --quiet fritnet-host-hive.service 2>/dev/null; then
    if curl -4 -fsS --max-time 3 http://127.0.0.1:8790/hive/v1/discover >/dev/null 2>&1; then
        ok "fritnet-host-hive.service active & /hive/v1/discover responsive"
    else
        fail "fritnet-host-hive.service active but /hive/v1/discover timed out or failed"
        ROOT_FIXES+=("restart_hive")
    fi
else
    fail "fritnet-host-hive.service is not active"
    ROOT_FIXES+=("restart_hive")
fi

if ! systemctl is-active --quiet ufw.service 2>/dev/null; then
    fail "ufw.service is not active"
    ROOT_FIXES+=("ensure_ufw:${LAN_SUBNET:-}")
else
    ok "ufw.service is active"
fi

# ------------------------------------------------------------------
# 5. Core system services & HUD root bridge
# ------------------------------------------------------------------
echo ""
echo "[5/8] Core Host services, SSH, ClamAV, & HUD root bridge"
for svc in sentinel-healer.service fritshield-updater.service auditd.service clamav-daemon.service clamav-freshclam.service ollama.service; do
    if systemctl is-active --quiet "$svc" 2>/dev/null; then
        ok "${svc}: active"
    else
        fail "${svc}: NOT active"
        ROOT_FIXES+=("start_service:${svc}")
    fi
done

if command -v ollama >/dev/null 2>&1; then
    OLLAMA_NEED_RELOAD="$(systemctl show -p NeedDaemonReload --value ollama.service 2>/dev/null || echo no)"
    if [ "$OLLAMA_NEED_RELOAD" = "yes" ]; then
        fail "ollama.service unit/drop-in changed on disk (NeedDaemonReload=yes)"
        ROOT_FIXES+=("start_service:ollama.service")
    fi
    if ! systemctl is-enabled --quiet ollama.service 2>/dev/null; then
        fail "ollama.service is NOT enabled"
        ROOT_FIXES+=("start_service:ollama.service")
    fi
    if curl -sf --max-time 3 http://127.0.0.1:11434/api/tags >/dev/null 2>&1; then
        ok "Ollama API: http://127.0.0.1:11434/api/tags reachable"
    else
        fail "Ollama API: http://127.0.0.1:11434/api/tags unreachable"
        ROOT_FIXES+=("start_service:ollama.service")
    fi
fi

if systemctl list-unit-files ssh.service 2>/dev/null | grep -q '^ssh\.service'; then
    if systemctl is-active --quiet ssh.service 2>/dev/null; then
        ok "ssh.service: active"
    else
        fail "ssh.service: installed but NOT active"
        ROOT_FIXES+=("start_service:ssh.service")
    fi
else
    fail "openssh-server (ssh.service) is not installed"
    ROOT_FIXES+=("install_ssh:${LAN_SUBNET:-}")
fi

if systemctl list-unit-files usbguard.service 2>/dev/null | grep -q '^usbguard\.service'; then
    if systemctl is-active --quiet usbguard.service 2>/dev/null; then
        ok "usbguard.service: active"
    else
        fail "usbguard.service: installed but NOT active"
        ROOT_FIXES+=("start_service:usbguard.service")
    fi
else
    fail "usbguard.service is not installed (triggers recurring USBGUARD_INACTIVE alerts in sentinel-healer)"
    ROOT_FIXES+=("install_usbguard")
fi

if systemctl is-active --quiet sentinel-console-bridge.timer 2>/dev/null && [ -s /run/sentinel-console-bridge/snapshot.json ]; then
    ok "sentinel-console-bridge.timer active & snapshot present"
elif [ -x "${CONSOLE_DIR}/install-bridge.sh" ]; then
    fail "sentinel-console-bridge.timer inactive or snapshot missing"
    ROOT_FIXES+=("install_bridge")
else
    warn "sentinel-console-bridge not installed (optional)"
fi

# ------------------------------------------------------------------
# 6. User timers (website-sentinel.timer)
# ------------------------------------------------------------------
echo ""
echo "[6/8] User timers (Website Sentinel)"
if run_as_target_user systemctl --user is-active --quiet website-sentinel.timer 2>/dev/null; then
    ok "website-sentinel.timer: active"
elif [ -f "${REPO_DIR}/website-sentinel-agent/website-sentinel.timer" ]; then
    fail "website-sentinel.timer: NOT active"
    USER_FIXES+=("enable_website_timer")
else
    warn "website-sentinel.timer unit missing from repo"
fi

# ------------------------------------------------------------------
# 7. Sudoers & APT source hygiene
# ------------------------------------------------------------------
echo ""
echo "[7/8] Sudoers & APT repository hygiene"
if [ -f /etc/sudoers.d/fritshield-audit ]; then
    if [ -r /etc/sudoers.d/fritshield-audit ] && grep -qE 'NOWPASSWD|systmctl' /etc/sudoers.d/fritshield-audit 2>/dev/null; then
        fail "/etc/sudoers.d/fritshield-audit contains typos (NOWPASSWD / systmctl)"
        ROOT_FIXES+=("fix_sudoers_typo")
    else
        ok "/etc/sudoers.d/fritshield-audit present"
    fi
else
    ok "No stale /etc/sudoers.d/fritshield-audit typos"
fi

if [ -f /etc/apt/sources.list.d/tailscale.list ] && ! command -v tailscale >/dev/null 2>&1; then
    fail "Orphaned /etc/apt/sources.list.d/tailscale.list left after Tailscale removal (causes apt NO_PUBKEY warning)"
    ROOT_FIXES+=("clean_tailscale_apt")
else
    ok "No orphaned Tailscale APT source files"
fi

# ------------------------------------------------------------------
# 8. GPU driver activation, Ollama gemma4-fast, & 3-layer sync-status
# ------------------------------------------------------------------
echo ""
echo "[8/8] GPU driver activation, Local Ollama model, & 3-layer sync parity"
if lsmod 2>/dev/null | grep -q '^nouveau\b' && dpkg-query -W -f='${Status}' libnvidia-compute 2>/dev/null | grep -q 'install ok installed'; then
    warn "NVIDIA driver is installed but kernel is still running nouveau — reboot to activate GPU acceleration (cuts Ollama latency & stops modprobe EDR noise)"
else
    ok "No pending nouveau -> NVIDIA driver reboot detected"
fi
if command -v ollama >/dev/null 2>&1; then
    if ollama show gemma4-fast --system 2>/dev/null | grep -q 'NO-HALLUCINATION'; then
        ok "Ollama gemma4-fast packaged with Sentinel skill set"
    elif ollama list 2>/dev/null | awk '{print $1}' | grep -q '^gemma4:e2b'; then
        fail "gemma4:e2b is pulled but gemma4-fast is missing/stale"
        USER_FIXES+=("build_gemma4_fast")
    else
        warn "gemma4-fast not built yet (pull gemma4:e2b first)"
    fi
else
    warn "ollama CLI not found"
fi

if [ -x "${SCRIPT_DIR}/sync-status.sh" ]; then
    if run_as_target_user "${SCRIPT_DIR}/sync-status.sh" >/dev/null 2>&1; then
        ok "sync-status.sh reports ALL IN SYNC"
    else
        warn "sync-status.sh detected drift (run ./scripts/sync-status.sh for details)"
    fi
fi

# ------------------------------------------------------------------
# Summary & Auto-Fix Dispatch
# ------------------------------------------------------------------
echo ""
echo "----------------------------------------------------------------"
echo "SUMMARY: ${PASS_COUNT} passed, ${WARN_COUNT} warnings, ${FAIL_COUNT} failed"
echo "         User fixes queued: ${#USER_FIXES[@]} | Root (pkexec) fixes queued: ${#ROOT_FIXES[@]}"
echo "----------------------------------------------------------------"

if [ "$FAIL_COUNT" -eq 0 ]; then
    echo "RESULT: ALL POST-INSTALL CHECKS PASSED"
    exit 0
fi

if [ "$DO_FIX" -eq 0 ]; then
    echo "Run with --fix to repair automatically (uses a single pkexec prompt if root fixes are needed):"
    echo "  ${0} --fix"
    exit 1
fi

# Apply non-root user fixes first
for fix in "${USER_FIXES[@]}"; do
    case "$fix" in
        reinstall_unity_hud)
            echo "==> [User Fix] Reinstalling FritShield Unity HUD (NoNewPrivs=false)..."
            run_as_target_user "${SCRIPT_DIR}/install-unity-hud.sh"
            ;;
        reinstall_hud)
            echo "==> [User Fix] Reinstalling sentinel-console HUD (NoNewPrivs=false)..."
            run_as_target_user "${CONSOLE_DIR}/install.sh"
            ;;
        enable_website_timer)
            echo "==> [User Fix] Enabling website-sentinel.timer..."
            run_as_target_user mkdir -p "${TARGET_HOME}/.config/systemd/user"
            run_as_target_user cp "${REPO_DIR}/website-sentinel-agent/website-sentinel.service" "${TARGET_HOME}/.config/systemd/user/"
            run_as_target_user cp "${REPO_DIR}/website-sentinel-agent/website-sentinel.timer" "${TARGET_HOME}/.config/systemd/user/"
            run_as_target_user systemctl --user daemon-reload
            run_as_target_user systemctl --user enable --now website-sentinel.timer
            ;;
        build_gemma4_fast)
            echo "==> [User Fix] Building gemma4-fast from Modelfile..."
            run_as_target_user ollama create gemma4-fast -f "${REPO_DIR}/ollama/Modelfile.gemma4-fast"
            ;;
    esac
done

# Apply all root fixes in ONE single pkexec password prompt
if [ "${#ROOT_FIXES[@]}" -gt 0 ]; then
    echo "==> [Root Fix] Requesting single pkexec authorization for ${#ROOT_FIXES[@]} fix(es)..."
    TMP_FIX_SCRIPT="$(mktemp /tmp/fritshield-post-fix.XXXXXX.sh)"
    trap 'rm -f "$TMP_FIX_SCRIPT"' EXIT
    {
        echo '#!/usr/bin/env bash'
        echo 'set -euo pipefail'
        echo 'systemctl stop sentinel-healer.service 2>/dev/null || true'
        for fix in "${ROOT_FIXES[@]}"; do
            action="${fix%%:*}"
            arg="${fix#*:}"
            case "$action" in
                fix_ipv6)
                    cat <<EOF
if ! grep -qE '^precedence ::ffff:0:0/96[[:space:]]+100' /etc/gai.conf; then
    printf '\n# Prefer IPv4 over broken ISP IPv6\nprecedence ::ffff:0:0/96  100\n' >> /etc/gai.conf
fi
cat > /etc/sysctl.d/98-disable-broken-ipv6.conf <<'SYSCTL'
net.ipv6.conf.${arg}.disable_ipv6 = 1
SYSCTL
chmod 644 /etc/sysctl.d/98-disable-broken-ipv6.conf
sysctl -w "net.ipv6.conf.${arg}.disable_ipv6=1" || true
GW_DNS="\$(ip -4 route show default dev "${arg}" 2>/dev/null | awk '{print \$3; exit}' || true)"
DNS_LIST="\${GW_DNS:+\$GW_DNS }1.1.1.1 8.8.8.8"
CON_NAME="\$(nmcli -t -f NAME,DEVICE con show --active 2>/dev/null | awk -F: '\$2=="${arg}"{print \$1; exit}' || true)"
if [ -n "\$CON_NAME" ]; then
    nmcli con modify "\$CON_NAME" ipv6.method disabled ipv4.dns "\$DNS_LIST" || true
fi
resolvectl dns "${arg}" \$DNS_LIST || true
resolvectl flush-caches || true
systemctl restart ollama.service 2>/dev/null || true
EOF
                    ;;
                chown_repo)
                    printf 'chown -R %q:%q %q\n' "$CURRENT_USER" "$CURRENT_GROUP" "$arg"
                    ;;
                restart_hive)
                    echo 'systemctl unmask fritnet-host-hive.service 2>/dev/null || true'
                    echo 'systemctl daemon-reload || true'
                    echo 'systemctl enable --now fritnet-host-hive.service'
                    echo 'systemctl restart fritnet-host-hive.service'
                    ;;
                ensure_ufw)
                    printf 'ufw allow in from %q to any port 8790 proto tcp comment "FritNet Hive LAN" || true\n' "$arg"
                    echo 'ufw --force enable || true'
                    ;;
                start_service)
                    printf 'if [ -L "/etc/systemd/system/%s" ] && [ "$(readlink "/etc/systemd/system/%s" 2>/dev/null || true)" = "/dev/null" ]; then rm -f "/etc/systemd/system/%s"; fi\n' "$arg" "$arg" "$arg"
                    printf 'systemctl unmask %q 2>/dev/null || true\n' "$arg"
                    echo 'systemctl daemon-reload || true'
                    printf 'systemctl reset-failed %q 2>/dev/null || true\n' "$arg"
                    printf 'systemctl enable --now %q || true\n' "$arg"
                    ;;
                install_ssh)
                    echo 'apt-get update -qq && apt-get install -y -qq openssh-server'
                    echo 'systemctl enable --now ssh.service'
                    printf 'ufw allow in from %q to any port 22 proto tcp comment "FritNet SSH LAN" || true\n' "$arg"
                    ;;
                install_usbguard)
                    cat <<'EOF'
apt-get update -qq && apt-get install -y -qq usbguard
# Lockout-safe bootstrap: allow all currently attached USB keyboards/mice/hubs and strip brittle via-port attributes
usbguard generate-policy | sed -E 's/ via-port "[^"]*"//g' > /etc/usbguard/rules.conf
chmod 600 /etc/usbguard/rules.conf
systemctl enable --now usbguard.service
EOF
                    ;;
                clean_tailscale_apt)
                    echo 'rm -f /etc/apt/sources.list.d/tailscale.list /usr/share/keyrings/tailscale-archive-keyring.gpg'
                    ;;
                install_bridge)
                    printf '%q\n' "${CONSOLE_DIR}/install-bridge.sh"
                    ;;
                fix_sudoers_typo)
                    echo 'sed -i -e "s/NOWPASSWD/NOPASSWD/g" -e "s/systmctl/systemctl/g" /etc/sudoers.d/fritshield-audit'
                    echo 'visudo -cf /etc/sudoers.d/fritshield-audit'
                    ;;
            esac
        done
        echo '/usr/local/bin/sentinel-healer --config /etc/sentinel-healer/sentinel_config.json --init-baseline || true'
        echo 'systemctl start sentinel-healer.service'
    } > "$TMP_FIX_SCRIPT"
    chmod 700 "$TMP_FIX_SCRIPT"
    if [ "$(id -u)" -eq 0 ]; then
        /bin/bash "$TMP_FIX_SCRIPT"
    else
        pkexec /bin/bash "$TMP_FIX_SCRIPT"
    fi
fi

echo ""
echo "==> Re-running post-install check to confirm clean state..."
exec "$0" --check
