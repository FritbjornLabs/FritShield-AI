#!/usr/bin/env bash
set -euo pipefail
if [ "$(id -u)" -ne 0 ]; then
    echo "Run as root: pkexec $(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/install.sh (or sudo ./install.sh)"
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -n "${SUDO_USER:-}" ]; then
    TARGET_USER="$SUDO_USER"
elif [ -n "${PKEXEC_UID:-}" ]; then
    TARGET_USER="$(id -nu "$PKEXEC_UID" 2>/dev/null || stat -c '%U' "${SCRIPT_DIR}" 2>/dev/null || echo "${USER:-root}")"
else
    TARGET_USER="$(stat -c '%U' "${SCRIPT_DIR}" 2>/dev/null || echo "${USER:-root}")"
fi
TARGET_HOME="$(getent passwd "$TARGET_USER" | cut -d: -f6)"

# Stop running daemon before modifying watched binaries/rules/units so FIM/inotify cannot race the upgrade
if systemctl is-active --quiet sentinel-healer.service 2>/dev/null; then
    systemctl stop sentinel-healer.service || true
fi

_REQ_PKGS=(
    python3
    python3-venv
    python3-pydantic
    python3-cryptography
    auditd
    ufw
    clamav
    clamav-daemon
    clamav-freshclam
    iproute2
    usbutils
    libnotify-bin
)
_NEED_APT=0
for _pkg in "${_REQ_PKGS[@]}"; do
    if ! dpkg -s "$_pkg" >/dev/null 2>&1; then
        _NEED_APT=1
        break
    fi
done
if [ "$_NEED_APT" -eq 1 ]; then
    apt-get -o DPkg::Lock::Timeout=30 update -qq
    apt-get -o DPkg::Lock::Timeout=30 install -y -qq "${_REQ_PKGS[@]}"
fi

install -m 755 "${SCRIPT_DIR}/self_healer.py" /usr/local/bin/sentinel-healer
mkdir -p /etc/sentinel-healer /var/lib/sentinel-healer /var/log/sentinel-healer /opt/sentinel-healer /var/lib/fritshield /etc/fritshield
chmod 700 /var/lib/sentinel-healer /var/lib/fritshield

# Install bundled modular security & automation engines (Kernel EDR, Off-Box Alerting, Forensic Ledger, Network Sentinel, Telegram Channel Admin, Triage Skill Loader)
rm -rf /opt/sentinel-healer/sentinel_modules
cp -R "${SCRIPT_DIR}/sentinel_modules" /opt/sentinel-healer/sentinel_modules
python3 -m compileall -q /opt/sentinel-healer/sentinel_modules >/dev/null 2>&1 || true
chown -R root:root /opt/sentinel-healer/sentinel_modules
chmod -R go-w,a+rX /opt/sentinel-healer/sentinel_modules
for sub_pkg in client updater fritshield_sniper fritshield_unity; do
    if [ -d "${SCRIPT_DIR}/${sub_pkg}" ]; then
        rm -rf "/opt/sentinel-healer/${sub_pkg}"
        cp -R "${SCRIPT_DIR}/${sub_pkg}" "/opt/sentinel-healer/${sub_pkg}"
        chown -R root:root "/opt/sentinel-healer/${sub_pkg}"
        chmod -R go-w,a+rX "/opt/sentinel-healer/${sub_pkg}"
    fi
done

# Install canonical Gemma Linux Knowledgebank & Ollama Modelfiles (readable by both root sentinel-healer and non-root Gemma/OpenCode/agent-hands sessions)
if [ -d "${SCRIPT_DIR}/knowledgebank" ]; then
    rm -rf /opt/sentinel-healer/knowledgebank
    cp -R "${SCRIPT_DIR}/knowledgebank" /opt/sentinel-healer/knowledgebank
    chown -R root:root /opt/sentinel-healer/knowledgebank
    chmod -R go-w,a+rX /opt/sentinel-healer/knowledgebank
    find /opt/sentinel-healer/knowledgebank -type d -exec chmod 755 {} +
    find /opt/sentinel-healer/knowledgebank -type f -exec chmod 644 {} +
fi
if [ -d "${SCRIPT_DIR}/ollama" ]; then
    rm -rf /opt/sentinel-healer/ollama
    cp -R "${SCRIPT_DIR}/ollama" /opt/sentinel-healer/ollama
    chown -R root:root /opt/sentinel-healer/ollama
    chmod -R go-w,a+rX /opt/sentinel-healer/ollama
fi
if [ -f "${SCRIPT_DIR}/docs/UNITY_HUD_USERS_GUIDE.md" ]; then
    mkdir -p /opt/sentinel-healer/docs
    install -m 644 -o root -g root "${SCRIPT_DIR}/docs/UNITY_HUD_USERS_GUIDE.md" /opt/sentinel-healer/docs/UNITY_HUD_USERS_GUIDE.md
fi
chmod 750 /etc/sentinel-healer

# Deploy Kernel EDR auditd rules out of the box
if [ -f "${SCRIPT_DIR}/auditd/99-sentinel-edr.rules" ] && [ -d /etc/audit/rules.d ]; then
    install -m 640 "${SCRIPT_DIR}/auditd/99-sentinel-edr.rules" /etc/audit/rules.d/99-sentinel-edr.rules
    systemctl enable auditd.service >/dev/null 2>&1 || true
    systemctl start auditd.service >/dev/null 2>&1 || true
    if command -v augenrules >/dev/null 2>&1; then
        augenrules --load >/dev/null 2>&1 || true
    fi
    if command -v auditctl >/dev/null 2>&1 && auditctl -l 2>/dev/null | grep -q "sentinel_"; then
        systemctl reset-failed audit-rules.service >/dev/null 2>&1 || true
    fi
fi

# Allow freshclam to hot-reload clamd signature updates without manual daemon restarts
if [ -f /etc/clamav/clamd.conf ] && grep -Eq '^[[:space:]]*EnableReloadCommand[[:space:]]+false\b' /etc/clamav/clamd.conf; then
    sed -i -E 's/^[[:space:]]*EnableReloadCommand[[:space:]]+false\b/EnableReloadCommand true/' /etc/clamav/clamd.conf
    systemctl restart clamav-daemon.service >/dev/null 2>&1 || true
fi

if [ ! -f /etc/sentinel-healer/sentinel_config.json ]; then
    install -m 600 "${SCRIPT_DIR}/config/sentinel_config.example.json" /etc/sentinel-healer/sentinel_config.json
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
    chmod 600 /etc/sentinel-healer/sentinel_config.json
else
    # Non-destructive upgrade migration: preserve all existing user customizations while adding missing v2 defaults
    install -m 600 /etc/sentinel-healer/sentinel_config.json /etc/sentinel-healer/sentinel_config.json.pre-upgrade.bak
    python3 - "${SCRIPT_DIR}/config/sentinel_config.example.json" /etc/sentinel-healer/sentinel_config.json << 'PY'
import json, os, sys

example_path, live_path = sys.argv[1], sys.argv[2]
with open(example_path, "r", encoding="utf-8") as f:
    ex = json.load(f)
with open(live_path, "r", encoding="utf-8") as f:
    live = json.load(f)

def deep_fill(dst, src):
    changed = False
    for k, v in src.items():
        if k not in dst:
            dst[k] = v
            changed = True
        elif isinstance(v, dict) and isinstance(dst[k], dict):
            if deep_fill(dst[k], v):
                changed = True
    return changed

changed = deep_fill(live, ex)

ls = live.setdefault("local_sentinel", {})
for list_key in ("critical_services", "monitored_services"):
    if isinstance(ls.get(list_key), list) and "auditd.service" not in ls[list_key]:
        ls[list_key].append("auditd.service")
        changed = True
remed = ls.setdefault("remediation", {})
if isinstance(remed.get("allowed_service_restarts"), list) and "auditd.service" not in remed["allowed_service_restarts"]:
    remed["allowed_service_restarts"].append("auditd.service")
    changed = True
pg = ls.setdefault("process_guard", {})
if isinstance(pg.get("allowed_processes"), list):
    for _proc in (
        "auditd",
        "chrome",
        "chromium",
        "chromium-browse",
        "firefox",
        "firefox-esr",
        "brave",
        "apt",
        "apt-get",
        "dpkg",
        "gnome-shell",
        "localsearch-3",
        "mkinitramfs",
        "nautilus",
        "snapd",
        "tracker-miner-fs-3",
        "unattended-upgr",
        "update-initramf",
        "usbguard-daemon",
    ):
        if _proc not in pg["allowed_processes"]:
            pg["allowed_processes"].append(_proc)
            changed = True
if "blocked_listening_ports" not in pg:
    pg["blocked_listening_ports"] = []
    changed = True
if isinstance(pg.get("allowed_listening_ports"), list) and 8790 not in pg["allowed_listening_ports"]:
    pg["allowed_listening_ports"].append(8790)
    changed = True

# Upgrade AI Advisor timeout, context budget, & low-resource Sniper default
ai_cfg = live.setdefault("ai_advisor", {})
if int(ai_cfg.get("timeout_seconds", 0) or 0) < 180:
    ai_cfg["timeout_seconds"] = 180
    changed = True
if ai_cfg.get("ollama_model") in (None, "", "gemma4-fast", "gemma4-smart"):
    ai_cfg["ollama_model"] = "fritshield-sniper"
    ai_cfg["ollama_num_ctx"] = 4096
    changed = True
    print("Note: Switched ai_advisor.ollama_model to low-resource default fritshield-sniper (num_ctx=4096).")
elif ai_cfg.get("ollama_model") not in ("fritshield-sniper", "fritshield-sniper-node") and int(ai_cfg.get("ollama_num_ctx", 0) or 0) < 16384:
    ai_cfg["ollama_num_ctx"] = 16384
    changed = True

# Prevent false stale-mount alerts if network_sentinel only points to the unmounted example placeholder
ns = live.get("network_sentinel", {})
targets = ns.get("targets", [])
if ns.get("enabled") and len(targets) == 1 and targets[0].get("mount_point") == "/mnt/nas_primary" and not os.path.isdir("/mnt/nas_primary"):
    ns["enabled"] = False
    changed = True
    print("Note: Disabled network_sentinel (example mount /mnt/nas_primary does not exist). Re-enable after mounting a real share.")

if changed:
    with open(live_path, "w", encoding="utf-8") as f:
        json.dump(live, f, indent=2)
        f.write("\n")
    print("Merged missing v2.0 defaults into /etc/sentinel-healer/sentinel_config.json (backup saved to .pre-upgrade.bak).")
PY
    chmod 600 /etc/sentinel-healer/sentinel_config.json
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

PY_MM="$(python3 -c 'import sys; print(f"python{sys.version_info.major}.{sys.version_info.minor}")')"
if [ -d /opt/sentinel-healer/venv ]; then
    if [ ! -d "/opt/sentinel-healer/venv/lib/${PY_MM}/site-packages" ] || ! /opt/sentinel-healer/venv/bin/python -m pip --version >/dev/null 2>&1; then
        echo "Detected stale /opt/sentinel-healer/venv for ${PY_MM}; rebuilding cleanly..."
        rm -rf /opt/sentinel-healer/venv
    fi
fi
python3 -m venv /opt/sentinel-healer/venv
/opt/sentinel-healer/venv/bin/python -m pip install -q --upgrade pip
/opt/sentinel-healer/venv/bin/python -m pip install -q -r "${SCRIPT_DIR}/requirements.txt"
/opt/sentinel-healer/venv/bin/python -m compileall -q /opt/sentinel-healer/sentinel_modules >/dev/null 2>&1 || true
chown -R root:root /opt/sentinel-healer/sentinel_modules
chmod -R go-w,a+rX /opt/sentinel-healer/sentinel_modules
for sub_pkg in client updater fritshield_sniper fritshield_unity; do
    if [ -d "${SCRIPT_DIR}/${sub_pkg}" ]; then
        rm -rf "/opt/sentinel-healer/${sub_pkg}"
        cp -R "${SCRIPT_DIR}/${sub_pkg}" "/opt/sentinel-healer/${sub_pkg}"
        chown -R root:root "/opt/sentinel-healer/${sub_pkg}"
        chmod -R go-w,a+rX "/opt/sentinel-healer/${sub_pkg}"
    fi
done

# Keep website-sentinel-agent venv aligned with the active OS Python version when present
WS_VENV="${SCRIPT_DIR}/website-sentinel-agent/venv"
if [ -d "${SCRIPT_DIR}/website-sentinel-agent" ] && [ -d "$WS_VENV" ]; then
    if [ ! -d "${WS_VENV}/lib/${PY_MM}/site-packages" ] || ! "${WS_VENV}/bin/python" -c "import paramiko, google.genai" >/dev/null 2>&1; then
        echo "Detected stale website-sentinel-agent/venv for ${PY_MM}; rebuilding cleanly..."
        rm -rf "$WS_VENV"
        python3 -m venv "$WS_VENV"
        "${WS_VENV}/bin/python" -m pip install -q --upgrade pip
        "${WS_VENV}/bin/python" -m pip install -q -r "${SCRIPT_DIR}/website-sentinel-agent/requirements.txt"
        if [ "$TARGET_USER" != "root" ]; then
            chown -R "${TARGET_USER}:${TARGET_USER}" "$WS_VENV"
        fi
    fi
fi
install -m 755 "${SCRIPT_DIR}/agent_hands.py" /opt/sentinel-healer/agent_hands.py
sed -i '1s|^#!.*|#!/opt/sentinel-healer/venv/bin/python|' /usr/local/bin/sentinel-healer

cat << 'WRAP' > /usr/local/bin/agent-hands
#!/usr/bin/env bash
set -a
[ -r /etc/sentinel-healer/.env ] && source /etc/sentinel-healer/.env
[ -r "${HOME}/.config/sentinel-hands/.env" ] && source "${HOME}/.config/sentinel-hands/.env"
set +a
exec /opt/sentinel-healer/venv/bin/python /opt/sentinel-healer/agent_hands.py "$@"
WRAP
chmod 755 /usr/local/bin/agent-hands

mkdir -p "${TARGET_HOME}/.config/opencode/tools" "${TARGET_HOME}/.config/opencode/skills"
[ -f "${SCRIPT_DIR}/opencode/opencode.json" ] && cp "${SCRIPT_DIR}/opencode/opencode.json" "${TARGET_HOME}/.config/opencode/opencode.json"
[ -f "${SCRIPT_DIR}/opencode/tools/agent_hands.ts" ] && cp "${SCRIPT_DIR}/opencode/tools/agent_hands.ts" "${TARGET_HOME}/.config/opencode/tools/agent_hands.ts"
if [ -d "${SCRIPT_DIR}/opencode/skills" ]; then
    for skill_dir in "${SCRIPT_DIR}/opencode/skills"/*; do
        [ -d "$skill_dir" ] || continue
        skill_name="$(basename "$skill_dir")"
        rm -rf "${TARGET_HOME}/.config/opencode/skills/${skill_name}"
        cp -R "$skill_dir" "${TARGET_HOME}/.config/opencode/skills/${skill_name}"
    done
fi
if [ -f "${SCRIPT_DIR}/AGENTS.md" ]; then
    [ -f "${TARGET_HOME}/AGENTS.md" ] && cp "${TARGET_HOME}/AGENTS.md" "${TARGET_HOME}/AGENTS.md.bak"
    cp "${SCRIPT_DIR}/AGENTS.md" "${TARGET_HOME}/AGENTS.md"
fi
chown -R "${TARGET_USER}:${TARGET_USER}" "${TARGET_HOME}/.config/opencode"
[ -f "${TARGET_HOME}/AGENTS.md" ] && chown "${TARGET_USER}:${TARGET_USER}" "${TARGET_HOME}/AGENTS.md"

# Ensure ollama.service is reloaded, enabled, running, and reachable on 127.0.0.1:11434,
# then rebuild installed Ollama Gemma distribution profiles so they embed updated system rules.
if command -v ollama >/dev/null 2>&1 && (
    [ -f /etc/systemd/system/ollama.service ] ||
    [ -f /usr/lib/systemd/system/ollama.service ] ||
    [ -f /lib/systemd/system/ollama.service ]
); then
    if [ -f "${SCRIPT_DIR}/systemd/ollama-hardening.conf" ]; then
        mkdir -p /etc/systemd/system/ollama.service.d
        install -m 644 "${SCRIPT_DIR}/systemd/ollama-hardening.conf" /etc/systemd/system/ollama.service.d/99-fritshield-hardening.conf
    fi
    systemctl daemon-reload
    if [ "$(systemctl is-enabled ollama.service 2>/dev/null || true)" != "masked" ]; then
        systemctl reset-failed ollama.service >/dev/null 2>&1 || true
        systemctl enable --now ollama.service || true
    fi
    HOST_OLLAMA_OK=0
    for _try in 1 2 3 4 5; do
        if systemctl is-active --quiet ollama.service && curl -sf --max-time 3 http://127.0.0.1:11434/api/tags >/dev/null 2>&1; then
            HOST_OLLAMA_OK=1
            break
        fi
        sleep 1
    done
    if [ "$HOST_OLLAMA_OK" -eq 1 ]; then
        echo "[OK] Ollama health check passed (ollama.service active, http://127.0.0.1:11434/api/tags reachable)."
    else
        echo "[WARN] Ollama health check failed: enabled=$(systemctl is-enabled ollama.service 2>/dev/null || echo disabled), active=$(systemctl is-active ollama.service 2>/dev/null || echo inactive), http://127.0.0.1:11434/api/tags unreachable." >&2
    fi
fi
if command -v ollama >/dev/null 2>&1 && [ -d /opt/sentinel-healer/ollama ]; then
    INSTALLED_OLLAMA_MODELS="$(ollama list 2>/dev/null | awk 'NR>1 {print $1}' || true)"
    if printf "%s\n" "$INSTALLED_OLLAMA_MODELS" | grep -qx "qwen2.5:1.5b"; then
        echo "Updating Ollama distribution profile: fritshield-sniper (qwen2.5:1.5b)..."
        ollama create fritshield-sniper -f /opt/sentinel-healer/ollama/Modelfile.fritshield-sniper >/dev/null 2>&1 || echo "Note: Could not rebuild fritshield-sniper (is ollama.service running?)."
    fi
    if printf "%s\n" "$INSTALLED_OLLAMA_MODELS" | grep -qx "qwen2.5:0.5b"; then
        echo "Updating Ollama distribution profile: fritshield-sniper-node (qwen2.5:0.5b)..."
        ollama create fritshield-sniper-node -f /opt/sentinel-healer/ollama/Modelfile.fritshield-sniper-node >/dev/null 2>&1 || echo "Note: Could not rebuild fritshield-sniper-node (is ollama.service running?)."
    fi
    if printf "%s\n" "$INSTALLED_OLLAMA_MODELS" | grep -qx "gemma4:e2b"; then
        echo "Updating Ollama distribution profile: gemma4-fast..."
        ollama create gemma4-fast -f /opt/sentinel-healer/ollama/Modelfile.gemma4-fast >/dev/null 2>&1 || echo "Note: Could not rebuild gemma4-fast (is ollama.service running?)."
    fi
    if printf "%s\n" "$INSTALLED_OLLAMA_MODELS" | grep -qx "gemma4:e4b"; then
        echo "Updating Ollama distribution profile: gemma4-smart..."
        ollama create gemma4-smart -f /opt/sentinel-healer/ollama/Modelfile.gemma4-smart >/dev/null 2>&1 || echo "Note: Could not rebuild gemma4-smart (is ollama.service running?)."
    fi
fi

BASHRC="${TARGET_HOME}/.bashrc"
if ! grep -q "sentinel-stack aliases" "$BASHRC" 2>/dev/null; then
    cat << 'ALIASES' >> "$BASHRC"

# sentinel-stack aliases
export PATH="$HOME/.opencode/bin:$PATH"
alias brain='opencode mini --model ollama/gemma4-fast'
alias cloudbrain='opencode mini --model google/gemini-flash-lite-latest'
alias webbrain='opencode pair'
alias hands='agent-hands --provider ollama'
alias hands-ollama='agent-hands --provider ollama'
alias hands-auto='agent-hands --provider auto'
alias hands-gemini='agent-hands --provider gemini'
alias hands-tg='agent-hands --provider ollama --telegram-admin'
alias oc='opencode'
ALIASES
    chown "${TARGET_USER}:${TARGET_USER}" "$BASHRC"
else
    BASHRC_CHANGED=0
    if grep -qE "alias (brain='opencode --model |cloudbrain='opencode --model |webbrain='opencode web'|hands='agent-hands'$)" "$BASHRC" 2>/dev/null; then
        sed -i \
            -e "s|^alias brain='opencode --model ollama/gemma4-fast'$|alias brain='opencode mini --model ollama/gemma4-fast'|" \
            -e "s|^alias cloudbrain='opencode --model google/gemini-3.1-flash-lite-preview'$|alias cloudbrain='opencode mini --model google/gemini-flash-lite-latest'|" \
            -e "s|^alias webbrain='opencode web'$|alias webbrain='opencode pair'|" \
            -e "s|^alias hands='agent-hands'$|alias hands='agent-hands --provider ollama'|" \
            "$BASHRC"
        BASHRC_CHANGED=1
    fi
    for pair in \
        "hands-ollama|agent-hands --provider ollama" \
        "hands-auto|agent-hands --provider auto" \
        "hands-gemini|agent-hands --provider gemini" \
        "hands-tg|agent-hands --provider ollama --telegram-admin"
    do
        a_name="${pair%%|*}"
        a_cmd="${pair#*|}"
        if ! grep -q "^alias ${a_name}=" "$BASHRC" 2>/dev/null; then
            printf "alias %s='%s'\n" "$a_name" "$a_cmd" >> "$BASHRC"
            BASHRC_CHANGED=1
        fi
    done
    [ "$BASHRC_CHANGED" -eq 1 ] && chown "${TARGET_USER}:${TARGET_USER}" "$BASHRC"
fi

# Ensure monitored critical OS security services are enabled at boot so fresh reboots don't trip false alarms
for _svc in ufw.service clamav-freshclam.service; do
    if systemctl list-unit-files "${_svc}" 2>/dev/null | grep -q "^${_svc}"; then
        systemctl enable "${_svc}" >/dev/null 2>&1 || true
    fi
done

# Persist configured kernel hardening sysctls across reboots
if [ -f /etc/sentinel-healer/sentinel_config.json ] && [ -d /etc/sysctl.d ]; then
    python3 - << 'PY' || true
import json, os, re
with open("/etc/sentinel-healer/sentinel_config.json", "r", encoding="utf-8") as f:
    cfg = json.load(f)
sysctls = cfg.get("local_sentinel", {}).get("network_perimeter", {}).get("hardening_sysctls", {})
if isinstance(sysctls, dict) and sysctls:
    lines = ["# Managed by Sentinel Stack — persisted kernel hardening sysctls"]
    for k, v in sorted(sysctls.items()):
        ks, vs = str(k).strip(), str(v).strip()
        if re.fullmatch(r"^[a-z0-9_.-]+$", ks) and re.fullmatch(r"^[0-9a-zA-Z_., -]+$", vs):
            lines.append(f"{ks} = {vs}")
    out_path = "/etc/sysctl.d/99-sentinel-hardening.conf"
    with open(out_path, "w", encoding="utf-8") as out_f:
        out_f.write("\n".join(lines) + "\n")
    os.chmod(out_path, 0o644)
PY
    sysctl --system >/dev/null 2>&1 || true
fi

# Pause active sentinel-healer during protected persistence/unit updates and baseline refresh
# so real-time inotify does not raise spurious self-upgrade alerts.
if systemctl is-active --quiet sentinel-healer.service 2>/dev/null; then
    systemctl stop sentinel-healer.service || true
fi

# Prune broken legacy website-sentinel-agent cron entries from root's crontab (replaced by
# website-sentinel.timer) BEFORE refreshing the FIM baseline/Golden-Master Vault.
if command -v crontab >/dev/null 2>&1; then
    python3 - << 'PY' || true
import re, subprocess

res = subprocess.run(["crontab", "-l"], capture_output=True, text=True)
if res.returncode != 0 or not res.stdout:
    raise SystemExit(0)

legacy_re = re.compile(
    r"(?:/path/to/your/venv/bin/python|Downloads/Sentinel[_ ]Agent/website-sentinel-agent/sentinel_agent\.py)"
)
kept = []
removed = 0
for line in res.stdout.splitlines(keepends=True):
    stripped = line.lstrip()
    if stripped and not stripped.startswith("#") and "sentinel_agent.py" in line and legacy_re.search(line):
        removed += 1
        continue
    kept.append(line)

if removed:
    new_tab = "".join(kept)
    if new_tab and not new_tab.endswith("\n"):
        new_tab += "\n"
    subprocess.run(["crontab", "-"], input=new_tab, text=True, check=True)
    print(f"Pruned {removed} stale legacy website-sentinel cron entry(ies) from root crontab.")
PY
fi

# Install hardened systemd units BEFORE refreshing baseline/vault so FIM vaults the new units instead of reverting them
install -m 755 "${SCRIPT_DIR}/fritnet_hive.py" /opt/sentinel-healer/fritnet_hive.py
UNITY_OPTED_OUT=0
if [ -f /etc/fritshield-unity/disabled ]; then
    UNITY_OPTED_OUT=1
fi
if [ "$UNITY_OPTED_OUT" -eq 0 ] && [ -d "${SCRIPT_DIR}/fritshield_unity" ]; then
    rm -rf /opt/sentinel-healer/fritshield_unity
    cp -r "${SCRIPT_DIR}/fritshield_unity" /opt/sentinel-healer/fritshield_unity
    find /opt/sentinel-healer/fritshield_unity -name '__pycache__' -exec rm -rf {} + 2>/dev/null || true
    chmod -R a+rX /opt/sentinel-healer/fritshield_unity
fi
if [ -d "${SCRIPT_DIR}/mobileman" ]; then
    rm -rf /opt/sentinel-healer/mobileman
    cp -r "${SCRIPT_DIR}/mobileman" /opt/sentinel-healer/mobileman
    chmod -R go-w,a+rX /opt/sentinel-healer/mobileman
fi
mkdir -p /opt/sentinel-healer/scripts /opt/sentinel-healer/packages
for op_script in install-unity-hud.sh uninstall-unity-hud.sh post-install-check.sh build_gemma_modelfiles.py run_gemma_drills.py train_gemma_from_gaps.py; do
    if [ -f "${SCRIPT_DIR}/scripts/${op_script}" ]; then
        install -m 755 "${SCRIPT_DIR}/scripts/${op_script}" "/opt/sentinel-healer/scripts/${op_script}"
    fi
done
# Stage git-stamped Workstation Node .deb and read-only bare git mirror so Host Hive (:8790) serves direct LAN updates
if command -v dpkg-deb >/dev/null 2>&1 && [ -f "${SCRIPT_DIR}/deb_builder/build_debs.py" ]; then
    NODE_STAGE_TMP="$(mktemp -d /tmp/fritshield-node-deb.XXXXXX)"
    if python3 "${SCRIPT_DIR}/deb_builder/build_debs.py" --role node --git-stamp --out-dir "$NODE_STAGE_TMP" >/dev/null 2>&1; then
        for built_node_deb in "${NODE_STAGE_TMP}"/fritshield-unity-node_*_amd64.deb; do
            if [ -f "$built_node_deb" ]; then
                install -m 644 "$built_node_deb" /opt/sentinel-healer/packages/fritshield-unity-node_latest_amd64.deb
                break
            fi
        done
    fi
    rm -rf "$NODE_STAGE_TMP"
fi
git -c "safe.directory=${SCRIPT_DIR}" -C "${SCRIPT_DIR}" rev-parse --short HEAD > /opt/sentinel-healer/VERSION 2>/dev/null || echo "unknown" > /opt/sentinel-healer/VERSION
git -c "safe.directory=${SCRIPT_DIR}" -C "${SCRIPT_DIR}" rev-parse HEAD > /opt/sentinel-healer/GIT_COMMIT_FULL 2>/dev/null || cp /opt/sentinel-healer/VERSION /opt/sentinel-healer/GIT_COMMIT_FULL
chmod 644 /opt/sentinel-healer/VERSION /opt/sentinel-healer/GIT_COMMIT_FULL
if command -v git >/dev/null 2>&1 && [ -d "${SCRIPT_DIR}/.git" ]; then
    mkdir -p /opt/sentinel-healer/git-mirror
    rm -rf /opt/sentinel-healer/git-mirror/sentinel-stack.git.tmp
    if git -c "safe.directory=${SCRIPT_DIR}" clone --bare --quiet "${SCRIPT_DIR}" /opt/sentinel-healer/git-mirror/sentinel-stack.git.tmp 2>/dev/null; then
        git --git-dir=/opt/sentinel-healer/git-mirror/sentinel-stack.git.tmp repack -a -d -q 2>/dev/null || true
        git --git-dir=/opt/sentinel-healer/git-mirror/sentinel-stack.git.tmp update-server-info 2>/dev/null || true
        chmod -R go-w,a+rX /opt/sentinel-healer/git-mirror/sentinel-stack.git.tmp
        rm -rf /opt/sentinel-healer/git-mirror/sentinel-stack.git
        mv /opt/sentinel-healer/git-mirror/sentinel-stack.git.tmp /opt/sentinel-healer/git-mirror/sentinel-stack.git
    fi
fi
mkdir -p /etc/sentinel-healer/hive_tokens /etc/sentinel-healer/mobile_devices /etc/sentinel-healer/tls /etc/fritshield
chmod 700 /etc/sentinel-healer/hive_tokens /etc/sentinel-healer/mobile_devices /etc/sentinel-healer/tls
chmod 750 /etc/fritshield
if getent group fritshield >/dev/null 2>&1; then
    chown root:fritshield /etc/fritshield
fi
# One-time legacy Hive token migration (prevent re-importing revoked tokens on subsequent installs/updates)
LEGACY_HIVE_TOKEN_DIR="${TARGET_HOME}/.config/fritshield-net/hive_tokens"
LEGACY_HIVE_MIGRATED_MARKER="/etc/sentinel-healer/hive_tokens/.legacy_migrated"
if [ ! -f "${LEGACY_HIVE_MIGRATED_MARKER}" ]; then
    HAS_ACTIVE_HIVE_TOKENS=0
    for active_tok in /etc/sentinel-healer/hive_tokens/*.token; do
        if [ -f "$active_tok" ]; then
            HAS_ACTIVE_HIVE_TOKENS=1
            break
        fi
    done
    if [ "$HAS_ACTIVE_HIVE_TOKENS" -eq 0 ] && [ -d "${LEGACY_HIVE_TOKEN_DIR}" ] && [ ! -L "${LEGACY_HIVE_TOKEN_DIR}" ]; then
        for tok_file in "${LEGACY_HIVE_TOKEN_DIR}"/*.token; do
            [ -f "$tok_file" ] && [ ! -L "$tok_file" ] || continue
            tok_base="$(basename "$tok_file")"
            if [ ! -f "/etc/sentinel-healer/hive_tokens/${tok_base}" ]; then
                install -m 600 "$tok_file" "/etc/sentinel-healer/hive_tokens/${tok_base}"
            fi
        done
    fi
    install -m 600 /dev/null "${LEGACY_HIVE_MIGRATED_MARKER}"
fi
# End one-time legacy Hive token migration
# Write /etc/fritnet/update_repos.json and updater.conf for Host fritshield-updater.service
mkdir -p /etc/fritnet
python3 - "$TARGET_HOME" << 'PY'
import json, os, sys
home = sys.argv[1]
repos = []
console_unit = os.path.join(home, ".config", "systemd", "user", "sentinel-console.service")
console_units = ["sentinel-console.service"] if os.path.isfile(console_unit) else []
stack_units = ["sentinel-healer.service", "fritnet-host-hive.service"]
if not os.path.isfile("/etc/fritshield-unity/disabled"):
    stack_units.append("fritshield-unity-hud.service")
specs = [
    ("sentinel-stack", os.path.join(home, "sentinel-stack"), stack_units),
    ("sentinel-console", os.path.join(home, "sentinel-console"), console_units),
    ("fritshield-net", os.path.join(home, "fritshield-net"), []),
]
for name, path, units in specs:
    if os.path.isdir(os.path.join(path, ".git")):
        repos.append({"name": name, "local_path": path, "remote_name": "origin", "branch": "main", "service_units": units})
manifest_path = "/etc/fritnet/update_repos.json"
if not repos and os.path.isfile(manifest_path):
    try:
        existing = json.load(open(manifest_path, "r", encoding="utf-8"))
        if isinstance(existing, list) and existing:
            repos = existing
    except Exception:
        pass
with open(manifest_path, "w", encoding="utf-8") as f:
    json.dump(repos, f, indent=2)
    f.write("\n")
os.chmod(manifest_path, 0o644)
if not os.path.exists("/etc/fritnet/updater.conf"):
    with open("/etc/fritnet/updater.conf", "w", encoding="utf-8") as f:
        json.dump({"auto_update": True, "poll_interval_sec": 900}, f, indent=2)
        f.write("\n")
    os.chmod("/etc/fritnet/updater.conf", 0o644)
PY

for _mask_unit in sentinel-healer.service fritnet-host-hive.service fritshield-updater.service; do
    if [ -L "/etc/systemd/system/${_mask_unit}" ]; then
        rm -f "/etc/systemd/system/${_mask_unit}"
    fi
done
systemctl unmask sentinel-healer.service fritnet-host-hive.service fritshield-updater.service >/dev/null 2>&1 || true
install -m 644 "${SCRIPT_DIR}/systemd/sentinel-healer.service" /etc/systemd/system/sentinel-healer.service
install -m 644 "${SCRIPT_DIR}/systemd/fritnet-host-hive.service" /etc/systemd/system/fritnet-host-hive.service
install -m 644 "${SCRIPT_DIR}/systemd/fritshield-updater.service" /etc/systemd/system/fritshield-updater.service
if [ -f "${SCRIPT_DIR}/systemd/ollama-hardening.conf" ]; then
    install -d -m 755 /etc/systemd/system/ollama.service.d
    install -m 644 "${SCRIPT_DIR}/systemd/ollama-hardening.conf" /etc/systemd/system/ollama.service.d/99-fritshield-hardening.conf
fi
systemctl daemon-reload

# Initialize or refresh SHA-256 baseline & Golden-Master Vault so newly installed units & watched globs are vaulted cleanly
/usr/local/bin/sentinel-healer --config /etc/sentinel-healer/sentinel_config.json --init-baseline || true

systemctl enable sentinel-healer.service
systemctl reset-failed sentinel-healer.service >/dev/null 2>&1 || true
systemctl restart sentinel-healer.service

IS_CLIENT_NODE=0
if [ -f /etc/systemd/system/fritnet-client-ai.service ] || [ -f /usr/lib/systemd/system/fritnet-client-ai.service ] || systemctl is-enabled --quiet fritnet-client-ai.service 2>/dev/null || systemctl is-active --quiet fritnet-client-ai.service 2>/dev/null; then
    IS_CLIENT_NODE=1
fi

if [ "$IS_CLIENT_NODE" -eq 1 ]; then
    echo "[INFO] Tier-1 client node detected (fritnet-client-ai.service present); disabling Host Hive service."
    systemctl stop fritnet-host-hive.service >/dev/null 2>&1 || true
    systemctl disable fritnet-host-hive.service >/dev/null 2>&1 || true
    UNITY_ROLE="node"
else
    systemctl enable fritnet-host-hive.service
    systemctl reset-failed fritnet-host-hive.service >/dev/null 2>&1 || true
    systemctl restart fritnet-host-hive.service
    UNITY_ROLE="host"
fi

systemctl enable fritshield-updater.service
systemctl reset-failed fritshield-updater.service >/dev/null 2>&1 || true
if [ "${FRITSHIELD_UPDATER_NO_SELF_RESTART:-0}" != "1" ]; then
    systemctl restart fritshield-updater.service
fi
if [ "$UNITY_OPTED_OUT" -eq 1 ]; then
    echo "[INFO] FritShield Unity opt-out active (/etc/fritshield-unity/disabled); skipping Unity HUD deployment. Run scripts/install-unity-hud.sh to re-enable."
elif [ -n "${TARGET_USER:-}" ] && [ "${TARGET_USER}" != "root" ] && [ -x /opt/sentinel-healer/scripts/install-unity-hud.sh ]; then
    TARGET_UID="$(id -u "${TARGET_USER}" 2>/dev/null || true)"
    if [ -n "${TARGET_UID}" ]; then
        su - "${TARGET_USER}" -c "XDG_RUNTIME_DIR=/run/user/${TARGET_UID} DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/${TARGET_UID}/bus bash /opt/sentinel-healer/scripts/install-unity-hud.sh --role ${UNITY_ROLE}" || true
    fi
fi
echo "Install complete. Kernel EDR (auditd + inotify) is enabled."
echo "Configure off-box alerts (Telegram/Webhook/ntfy/Syslog) or GEMINI_API_KEY in /etc/sentinel-healer/.env, then test with: sudo sentinel-healer test-alert"
