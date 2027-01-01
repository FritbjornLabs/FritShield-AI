#!/usr/bin/env bash
# install-client.sh — Zero-touch 64-bit Fritnet Workstation Client installer.
set -euo pipefail

ARCH="$(uname -m)"
case "$ARCH" in
    x86_64|amd64|aarch64|arm64) ;;
    *)
        echo "[ERROR] Unsupported architecture '${ARCH}'. Fritnet requires 64-bit x86_64/amd64 or aarch64/arm64." >&2
        exit 1
        ;;
esac

if [ "$(id -u)" -ne 0 ]; then
    echo "Run as root: pkexec $(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/install-client.sh [options]" >&2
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

TIER_ARG=""
NO_AI_ARG=0
MODEL_ARG=""
HOST_ARG=""
PAIR_CODE=""
HOST_PUBKEY_FILE=""
HOST_PUBKEY_B64=""
TOKEN_FILE="/var/lib/fritshield/node.token"
LEGACY_ETC_TOKEN_FILE="/etc/fritshield/node.token"
LEGACY_TOKEN_FILE="${TARGET_HOME}/.config/fritshield-net/node.token"

while [ "$#" -gt 0 ]; do
    case "$1" in
        --tier) TIER_ARG="${2:-}"; shift 2 ;;
        --no-ai|--deterministic) NO_AI_ARG=1; TIER_ARG="0"; shift ;;
        --model) MODEL_ARG="${2:-}"; shift 2 ;;
        --model=*) MODEL_ARG="${1#*=}"; shift ;;
        --host) HOST_ARG="${2:-}"; shift 2 ;;
        --pair) PAIR_CODE="${2:-}"; shift 2 ;;
        --host-pubkey-file) HOST_PUBKEY_FILE="${2:-}"; shift 2 ;;
        --host-pubkey-b64) HOST_PUBKEY_B64="${2:-}"; shift 2 ;;
        --token-file) TOKEN_FILE="${2:-}"; shift 2 ;;
        -h|--help)
            echo "Usage: $0 [--tier 0|1|2|3] [--model MODEL | --no-ai] [--host HOST_URL] [--pair CODE] [--host-pubkey-file PATH | --host-pubkey-b64 B64] [--token-file PATH]"
            echo ""
            echo "Default Lightweight Workstation AI Selection (auto-profiled, 100% user-overridable):"
            echo "  * 4-6 GB RAM laptops     -> qwen2.5:0.5b (~400 MB)"
            echo "  * Standard CPU PCs       -> qwen2.5:1.5b (~1.0 GB)"
            echo "  * GPU / 16 GB+ RAM PCs   -> gemma4-fast (or gemma4-smart on >=8 GB VRAM)"
            echo "  * Custom user AI choice  -> pass --model <any-ollama-tag> or --no-ai (0 MB local AI)"
            echo ""
            echo "Third-Party AI Notice: Ollama, Qwen, Gemma, Gemini, and any user-selected AI models"
            echo "are independent third-party software provided strictly 'AS IS' under their upstream licenses."
            exit 0
            ;;
        *)
            echo "[ERROR] Unknown argument: $1" >&2
            exit 1
            ;;
    esac
done

cat <<'DISCLOSURE'
================================================================================
  FritShield Workstation Node Installer — Lightweight AI & Third-Party Notice
--------------------------------------------------------------------------------
  * Auto-Tiered Lightweight AI: Workstations install compact, fast local AI
    by default (qwen2.5:0.5b ~400 MB on 4-6 GB laptops, qwen2.5:1.5b ~1 GB on
    standard CPU PCs, gemma4-fast only when discrete GPU or 16 GB+ RAM exists).
  * 100% User Choice: Override anytime with --model <any-model> or --no-ai.
  * Third-Party "AS IS" Disclosure: Ollama, Qwen, Gemma, Gemini, and other AI
    models are independent 3rd-party software provided strictly "AS IS" under
    their respective upstream licenses without warranty or vendor affiliation.
================================================================================
DISCLOSURE

mkdir -p /etc/fritnet /etc/fritshield /opt/sentinel-healer /var/lib/sentinel-healer /var/lib/fritshield /var/lib/fritshield/quarantine /run/fritshield

# Provision unprivileged fritshield service user and group
if ! getent group fritshield >/dev/null 2>&1; then
    groupadd --system fritshield
fi
if ! id -u fritshield >/dev/null 2>&1; then
    useradd --system --gid fritshield --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin fritshield
fi

chown root:fritshield /etc/fritshield
chmod 750 /etc/fritshield
chown -R fritshield:fritshield /var/lib/fritshield
chmod 700 /var/lib/fritshield /var/lib/fritshield/quarantine
chown fritshield:fritshield /run/fritshield
chmod 755 /run/fritshield

# Ensure Python crypto + schema + desktop notification + auditd dependencies for system /usr/bin/python3
NEED_PKGS=()
if ! python3 -c "import cryptography, pydantic" >/dev/null 2>&1; then
    NEED_PKGS+=(python3-cryptography python3-pydantic)
fi
if ! command -v notify-send >/dev/null 2>&1; then
    NEED_PKGS+=(libnotify-bin)
fi
if ! command -v auditd >/dev/null 2>&1; then
    NEED_PKGS+=(auditd)
fi
if ! command -v sshd >/dev/null 2>&1; then
    NEED_PKGS+=(openssh-server)
fi
if [ "${#NEED_PKGS[@]}" -gt 0 ]; then
    echo "[install-client] Installing ${NEED_PKGS[*]}..."
    DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${NEED_PKGS[@]}" || echo "[WARN] Could not install ${NEED_PKGS[*]} automatically."
fi

# Ensure remote CLI interactive PTY sessions (sudo, agy, :tty, :shell) work over LAN SSH
if [ -d /etc/ssh/sshd_config.d ]; then
    cat > /etc/ssh/sshd_config.d/60-fritshield-remote-tty.conf <<'EOF'
# FritShield Workstation Remote CLI & Interactive PTY Readiness
# Ensures interactive TTY prompts (sudo, agy, :tty, :shell) work during LAN SSH sessions.
PermitTTY yes
PubkeyAuthentication yes
EOF
    chmod 644 /etc/ssh/sshd_config.d/60-fritshield-remote-tty.conf
    if ! command -v sshd >/dev/null 2>&1 || sshd -t >/dev/null 2>&1; then
        if systemctl list-unit-files ssh.service >/dev/null 2>&1; then
            systemctl enable --now ssh.service >/dev/null 2>&1 || true
            systemctl reload-or-restart ssh.service >/dev/null 2>&1 || true
        elif systemctl list-unit-files sshd.service >/dev/null 2>&1; then
            systemctl enable --now sshd.service >/dev/null 2>&1 || true
            systemctl reload-or-restart sshd.service >/dev/null 2>&1 || true
        fi
    fi
fi
if command -v ufw >/dev/null 2>&1; then
    ufw default deny incoming >/dev/null 2>&1 || true
    SSH_SUBNET="${FRITSHIELD_SSH_SUBNET:-$(ip -4 route show scope link 2>/dev/null | awk '!/linkdown/{print $1; exit}' || true)}"
    if [ -n "$SSH_SUBNET" ] && ufw status 2>/dev/null | grep -qi "Status: active"; then
        ufw allow in from "$SSH_SUBNET" to any port 22 proto tcp comment "FritShield Management Subnet SSH" >/dev/null 2>&1 || true
    fi
fi

# Install root-owned C2 privilege-separated helpers and scoped sudoers policy
install -d -m 755 -o root -g root /usr/local/libexec
install -m 755 -o root -g root "${SCRIPT_DIR}/scripts/fritshield-nft-lockdown" /usr/local/libexec/fritshield-nft-lockdown
install -m 755 -o root -g root "${SCRIPT_DIR}/scripts/fritshield-key-promote" /usr/local/libexec/fritshield-key-promote
install -m 440 -o root -g root "${SCRIPT_DIR}/config/sudoers.d/fritshield-c2" /etc/sudoers.d/fritshield-c2
if command -v visudo >/dev/null 2>&1; then
    if ! visudo -cf /etc/sudoers.d/fritshield-c2 >/dev/null 2>&1; then
        echo "[ERROR] Invalid sudoers syntax in /etc/sudoers.d/fritshield-c2" >&2
        rm -f /etc/sudoers.d/fritshield-c2
        exit 1
    fi
fi

# Copy runtime modules to /opt/sentinel-healer
cp "${SCRIPT_DIR}/fritnet_hive.py" /opt/sentinel-healer/fritnet_hive.py
chmod 755 /opt/sentinel-healer/fritnet_hive.py
git -c "safe.directory=${SCRIPT_DIR}" -C "${SCRIPT_DIR}" rev-parse --short HEAD > /opt/sentinel-healer/VERSION 2>/dev/null || echo "unknown" > /opt/sentinel-healer/VERSION
chmod 644 /opt/sentinel-healer/VERSION
for dir_name in sentinel_modules client updater knowledgebank ollama; do
    if [ -d "${SCRIPT_DIR}/${dir_name}" ]; then
        rm -rf "/opt/sentinel-healer/${dir_name}"
        cp -R "${SCRIPT_DIR}/${dir_name}" "/opt/sentinel-healer/${dir_name}"
        chown -R root:root "/opt/sentinel-healer/${dir_name}"
        chmod -R go-w,a+rX "/opt/sentinel-healer/${dir_name}"
    fi
done
if [ -d /opt/sentinel-healer/knowledgebank ]; then
    find /opt/sentinel-healer/knowledgebank -type d -exec chmod 755 {} +
    find /opt/sentinel-healer/knowledgebank -type f -exec chmod 644 {} +
fi
if [ -f "${SCRIPT_DIR}/docs/UNITY_HUD_USERS_GUIDE.md" ]; then
    mkdir -p /opt/sentinel-healer/docs
    install -m 644 -o root -g root "${SCRIPT_DIR}/docs/UNITY_HUD_USERS_GUIDE.md" /opt/sentinel-healer/docs/UNITY_HUD_USERS_GUIDE.md
fi

# Deploy lightweight workstation auditd watch rules and ensure auditd.service is active
if [ -d /etc/audit/rules.d ]; then
    cat > /etc/audit/rules.d/99-fritshield-client.rules <<'EOF'
# FritShield Workstation Kernel Audit Rules (low-overhead watch rules)
-b 4096
-w /etc/passwd -p wa -k fritshield_identity
-w /etc/shadow -p wa -k fritshield_identity
-w /etc/sudoers -p wa -k fritshield_persistence
-w /etc/sudoers.d/ -p wa -k fritshield_persistence
-w /etc/systemd/system/ -p wa -k fritshield_persistence
-w /etc/fritshield/ -p wa -k fritshield_selfdefense
-w /opt/sentinel-healer/sentinel_modules/ -p wa -k fritshield_selfdefense
-w /etc/audit/rules.d/ -p wa -k fritshield_selfdefense
EOF
    chmod 640 /etc/audit/rules.d/99-fritshield-client.rules
    systemctl enable auditd.service >/dev/null 2>&1 || true
    systemctl start auditd.service >/dev/null 2>&1 || true
    if command -v augenrules >/dev/null 2>&1; then
        augenrules --load >/dev/null 2>&1 || true
    fi
fi

# Run 64-bit Hardware Profiler
PROF_ARGS=(--write-config --apply-systemd)
[ "$NO_AI_ARG" -eq 1 ] && PROF_ARGS+=(--no-ai)
[ -n "$TIER_ARG" ] && [ "$NO_AI_ARG" -eq 0 ] && PROF_ARGS+=(--tier "$TIER_ARG")
[ -n "$MODEL_ARG" ] && [ "$NO_AI_ARG" -eq 0 ] && PROF_ARGS+=(--model "$MODEL_ARG")
python3 /opt/sentinel-healer/client/hardware_profiler.py "${PROF_ARGS[@]}"
if [ -f /etc/fritnet/client_tier.json ]; then
    chown root:fritshield /etc/fritnet/client_tier.json
    chmod 644 /etc/fritnet/client_tier.json
fi

AI_MODE="$(python3 -c 'import json; print(json.load(open("/etc/fritnet/client_tier.json")).get("ai_mode", "deterministic_only"))')"
TIER_NUM="$(python3 -c 'import json; print(json.load(open("/etc/fritnet/client_tier.json")).get("tier", 0))')"
MODEL_NAME="$(python3 -c 'import json; print(json.load(open("/etc/fritnet/client_tier.json")).get("model") or "")')"
CPU_QUOTA="$(python3 -c 'import json; print(json.load(open("/etc/fritnet/client_tier.json")).get("cpu_quota", "25%"))')"
NICE_VAL="$(python3 -c 'import json; print(json.load(open("/etc/fritnet/client_tier.json")).get("nice", 10))')"
if [ "${TIER_NUM:-0}" -le 1 ] 2>/dev/null; then
    MEM_HIGH="128M"
    MEM_MAX="192M"
    CLIENT_INTERVAL="90"
else
    MEM_HIGH="256M"
    MEM_MAX="384M"
    CLIENT_INTERVAL="90"
fi

# Ensure ClamAV CLI + freshclam signatures are installed on every workstation,
# while keeping clamav-daemon disabled/idle (0 MB RAM) on Tier 0/1/2 laptops
# until the Host pushes an on-demand or idle-scheduled scan.
if ! command -v clamscan >/dev/null 2>&1; then
    echo "[install-client] Installing clamav & clamav-freshclam..."
    DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq clamav clamav-freshclam || echo "[WARN] Could not install clamav automatically."
fi
systemctl enable --now clamav-freshclam.service >/dev/null 2>&1 || true
if [ "${TIER_NUM:-0}" -le 2 ] 2>/dev/null; then
    systemctl disable --now clamav-daemon.service >/dev/null 2>&1 || true
    echo "[install-client] Tier ${TIER_NUM}: clamav-daemon kept idle (0 MB RAM); Host-pushed scans will use one-shot clamscan."
fi

# Optional explicit Host C2 Ed25519 public key pinning during onboarding
if [ -n "$HOST_PUBKEY_FILE" ] && [ -f "$HOST_PUBKEY_FILE" ] && [ ! -L "$HOST_PUBKEY_FILE" ]; then
    install -m 644 -o root -g fritshield "$HOST_PUBKEY_FILE" /etc/fritshield/host_pubkey.ed25519
elif [ -n "$HOST_PUBKEY_B64" ]; then
    python3 - "$HOST_PUBKEY_B64" << 'PY'
import base64, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives import serialization
raw = base64.b64decode(sys.argv[1].strip())
pub = Ed25519PublicKey.from_public_bytes(raw)
pem = pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
with open("/etc/fritshield/host_pubkey.ed25519", "wb") as f:
    f.write(pem)
PY
    chown root:fritshield /etc/fritshield/host_pubkey.ed25519
    chmod 644 /etc/fritshield/host_pubkey.ed25519
fi

# Optional single-use pairing during install (writes /var/lib/fritshield/node.token + pins host_pubkey.ed25519)
if [ -n "$PAIR_CODE" ]; then
    PAIR_CMD=(/usr/bin/python3 /opt/sentinel-healer/fritnet_hive.py client --once --pair "$PAIR_CODE" --token-path "$TOKEN_FILE" --host-pubkey /etc/fritshield/host_pubkey.ed25519)
    [ -n "$HOST_ARG" ] && PAIR_CMD+=(--host "$HOST_ARG")
    "${PAIR_CMD[@]}" || echo "[WARN] Initial pairing failed; run pkexec /opt/sentinel-healer/fritnet_hive.py client --once --pair <CODE> --token-path ${TOKEN_FILE} later."
fi

# Migrate legacy node token if needed and enforce 0600 fritshield:fritshield on token file
if [ "$TOKEN_FILE" = "/var/lib/fritshield/node.token" ] && [ ! -e "$TOKEN_FILE" ]; then
    if [ -f "$LEGACY_ETC_TOKEN_FILE" ] && [ ! -L "$LEGACY_ETC_TOKEN_FILE" ]; then
        install -m 600 -o fritshield -g fritshield "$LEGACY_ETC_TOKEN_FILE" "$TOKEN_FILE"
    elif [ -f "$LEGACY_TOKEN_FILE" ] && [ ! -L "$LEGACY_TOKEN_FILE" ]; then
        install -m 600 -o fritshield -g fritshield "$LEGACY_TOKEN_FILE" "$TOKEN_FILE"
    fi
fi
if [ -f "$TOKEN_FILE" ] && [ ! -L "$TOKEN_FILE" ]; then
    chown fritshield:fritshield "$TOKEN_FILE"
    chmod 600 "$TOKEN_FILE"
fi
# Re-enforce fritshield ownership on /var/lib/fritshield after optional root --pair run
# (pairing initializes nonce_ledger.db, posture_state.json, last_host.json, etc.)
chown -R fritshield:fritshield /var/lib/fritshield
chmod 700 /var/lib/fritshield /var/lib/fritshield/quarantine
chown fritshield:fritshield /run/fritshield
if [ -f /etc/fritshield/host_pubkey.ed25519 ] && [ ! -L /etc/fritshield/host_pubkey.ed25519 ]; then
    chown root:fritshield /etc/fritshield/host_pubkey.ed25519
    chmod 644 /etc/fritshield/host_pubkey.ed25519
fi

# Install/configure Ollama when ai_mode == ollama using a checksum-verified pinned release tarball
# (never `curl ... | sh`), and ensure ollama.service is reloaded, enabled, running, and reachable on 127.0.0.1:11434.
if [ "$AI_MODE" = "ollama" ]; then
    if ! command -v ollama >/dev/null 2>&1; then
        OLLAMA_VERSION="${OLLAMA_VERSION:-0.6.8}"
        OLLAMA_TGZ_SHA256="${OLLAMA_TGZ_SHA256:-}"
        OLLAMA_TARBALL_PATH="${OLLAMA_TARBALL_PATH:-}"
        if [ -z "$OLLAMA_TGZ_SHA256" ]; then
            echo "[install-client] [WARN] Refusing unverified Ollama install: set OLLAMA_TGZ_SHA256 (pinned SHA-256 for ollama-linux-amd64.tgz v${OLLAMA_VERSION}) or pre-install ollama from a signed repo." >&2
            echo "[install-client] Continuing in deterministic_only fallback mode until Ollama is verified." >&2
        else
            TMP_OLLAMA_TGZ="$(mktemp /tmp/ollama-linux-amd64.XXXXXX.tgz)"
            trap 'rm -f "$TMP_OLLAMA_TGZ"' RETURN 2>/dev/null || true
            if [ -n "$OLLAMA_TARBALL_PATH" ] && [ -f "$OLLAMA_TARBALL_PATH" ]; then
                cp "$OLLAMA_TARBALL_PATH" "$TMP_OLLAMA_TGZ"
            else
                echo "[install-client] Downloading pinned Ollama v${OLLAMA_VERSION} tarball..."
                curl -fsSL "https://github.com/ollama/ollama/releases/download/v${OLLAMA_VERSION}/ollama-linux-amd64.tgz" -o "$TMP_OLLAMA_TGZ"
            fi
            ACTUAL_SHA="$(sha256sum "$TMP_OLLAMA_TGZ" | awk '{print $1}')"
            if [ "$ACTUAL_SHA" != "$OLLAMA_TGZ_SHA256" ]; then
                rm -f "$TMP_OLLAMA_TGZ"
                echo "[install-client] [ERROR] Ollama tarball SHA-256 mismatch! Expected ${OLLAMA_TGZ_SHA256}, got ${ACTUAL_SHA}. Aborting install." >&2
                exit 1
            fi
            tar -C /usr/local -xzf "$TMP_OLLAMA_TGZ"
            rm -f "$TMP_OLLAMA_TGZ"
            echo "[install-client] Verified and installed Ollama v${OLLAMA_VERSION} into /usr/local."
        fi
    fi
else
    echo "[install-client] Tier 0 (deterministic_only + Host-delegated AI): skipping automatic Ollama download/model pull."
fi

OLLAMA_UNIT_PRESENT=0
for _u in /etc/systemd/system/ollama.service /usr/lib/systemd/system/ollama.service /lib/systemd/system/ollama.service; do
    if [ -f "$_u" ]; then
        OLLAMA_UNIT_PRESENT=1
        break
    fi
done

if command -v ollama >/dev/null 2>&1 && [ "$OLLAMA_UNIT_PRESENT" -eq 1 ]; then
    systemctl daemon-reload
    OLLAMA_EN_STATE="$(systemctl is-enabled ollama.service 2>/dev/null || true)"
    if [ "$OLLAMA_EN_STATE" != "masked" ]; then
        systemctl reset-failed ollama.service >/dev/null 2>&1 || true
        systemctl enable --now ollama.service || true
    fi
    if [ "$AI_MODE" = "ollama" ] && [ -n "$MODEL_NAME" ]; then
        if [ "$MODEL_NAME" = "gemma4-fast" ] && [ -f /opt/sentinel-healer/ollama/Modelfile.gemma4-fast ]; then
            echo "[install-client] Building custom model gemma4-fast from gemma4:e2b..."
            (ollama pull gemma4:e2b && ollama create gemma4-fast -f /opt/sentinel-healer/ollama/Modelfile.gemma4-fast) || echo "[WARN] Failed to build gemma4-fast; client will auto-fallback to deterministic_only if needed."
        elif [ "$MODEL_NAME" = "gemma4-smart" ] && [ -f /opt/sentinel-healer/ollama/Modelfile.gemma4-smart ]; then
            echo "[install-client] Building custom model gemma4-smart from gemma4:e4b..."
            (ollama pull gemma4:e4b && ollama create gemma4-smart -f /opt/sentinel-healer/ollama/Modelfile.gemma4-smart) || echo "[WARN] Failed to build gemma4-smart; client will auto-fallback to deterministic_only if needed."
        else
            echo "[install-client] Pulling tier-matched model: ${MODEL_NAME}"
            ollama pull "$MODEL_NAME" || echo "[WARN] Failed to pull ${MODEL_NAME}; client will auto-fallback to deterministic_only if needed."
        fi
    fi

    # Post-deployment Ollama health check (service active + loopback /api/tags)
    OLLAMA_HEALTH_OK=0
    for _try in 1 2 3 4 5; do
        if systemctl is-active --quiet ollama.service && curl -sf --max-time 3 http://127.0.0.1:11434/api/tags >/dev/null 2>&1; then
            OLLAMA_HEALTH_OK=1
            break
        fi
        sleep 1
    done
    if [ "$OLLAMA_HEALTH_OK" -eq 1 ]; then
        echo "[OK] Ollama health check passed (ollama.service active, http://127.0.0.1:11434/api/tags reachable)."
    else
        OLLAMA_EN_NOW="$(systemctl is-enabled ollama.service 2>/dev/null || echo disabled)"
        OLLAMA_ACT_NOW="$(systemctl is-active ollama.service 2>/dev/null || echo inactive)"
        echo "[WARN] Ollama health check failed after deployment: enabled=${OLLAMA_EN_NOW}, active=${OLLAMA_ACT_NOW}, endpoint=http://127.0.0.1:11434/api/tags unreachable." >&2
    fi
elif [ "$AI_MODE" = "ollama" ]; then
    echo "[WARN] Ollama health check failed: ai_mode=ollama but ollama binary or ollama.service unit is missing." >&2
fi

# Install hardened tier-matched fritnet-client-ai.service (system unit running as fritshield)
HOST_FLAG=""
[ -n "$HOST_ARG" ] && HOST_FLAG="--host ${HOST_ARG} "
# Unlink any prior /dev/null mask symlink BEFORE writing the unit file (cat > would otherwise follow the symlink into /dev/null)
if [ -L /etc/systemd/system/fritnet-client-ai.service ]; then
    rm -f /etc/systemd/system/fritnet-client-ai.service
fi
if [ -L /etc/systemd/system/fritshield-updater.service ]; then
    rm -f /etc/systemd/system/fritshield-updater.service
fi
systemctl unmask fritnet-client-ai.service fritshield-updater.service >/dev/null 2>&1 || true
cat > /etc/systemd/system/fritnet-client-ai.service <<EOF
[Unit]
Description=Fritnet Adaptive Client Edge Sentinel & C2 Agent
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=300
StartLimitBurst=10

[Service]
Type=simple
User=fritshield
Group=fritshield
ExecStart=/usr/bin/python3 /opt/sentinel-healer/fritnet_hive.py client ${HOST_FLAG}--interval ${CLIENT_INTERVAL} --token-path ${TOKEN_FILE} --outbox-db /var/lib/fritshield/outbox.db --quarantine-dir /var/lib/fritshield/quarantine --host-pubkey /etc/fritshield/host_pubkey.ed25519 --nonce-db /var/lib/fritshield/nonce_ledger.db --posture-state /var/lib/fritshield/posture_state.json
Restart=always
RestartSec=10
Nice=${NICE_VAL}
CPUQuota=${CPU_QUOTA}
MemoryHigh=${MEM_HIGH}
MemoryMax=${MEM_MAX}
RuntimeDirectory=fritshield
RuntimeDirectoryMode=0755
StateDirectory=fritshield
StateDirectoryMode=0700
NoNewPrivileges=false
RestrictSUIDSGID=no
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=true
ReadWritePaths=/var/lib/fritshield /run/fritshield /etc/fritshield
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
SystemCallArchitectures=native
StandardOutput=journal
StandardError=journal
SyslogIdentifier=fritnet-client-ai

[Install]
WantedBy=multi-user.target
EOF
chmod 644 /etc/systemd/system/fritnet-client-ai.service

# Disable any legacy user-level fritnet-client-ai.service to prevent duplicate client daemons
USER_UNIT_FILE="${TARGET_HOME}/.config/systemd/user/fritnet-client-ai.service"
if [ -f "$USER_UNIT_FILE" ] || [ -L "${TARGET_HOME}/.config/systemd/user/default.target.wants/fritnet-client-ai.service" ]; then
    su - "$TARGET_USER" -c "systemctl --user disable --now fritnet-client-ai.service >/dev/null 2>&1 || true" || true
    rm -f "$USER_UNIT_FILE" "${TARGET_HOME}/.config/systemd/user/default.target.wants/fritnet-client-ai.service"
fi

# Write /etc/fritnet/update_repos.json and updater.conf for fritshield-updater.service
python3 - "$TARGET_HOME" << 'PY'
import json, os, sys
home = sys.argv[1]
repos = []
console_unit = os.path.join(home, ".config", "systemd", "user", "sentinel-console.service")
console_units = ["sentinel-console.service"] if os.path.isfile(console_unit) else []
stack_units = ["fritnet-client-ai.service"]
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
mkdir -p /opt/sentinel-healer/scripts
for unity_sc in install-unity-hud.sh uninstall-unity-hud.sh; do
    if [ -f "${SCRIPT_DIR}/scripts/${unity_sc}" ]; then
        install -m 755 "${SCRIPT_DIR}/scripts/${unity_sc}" "/opt/sentinel-healer/scripts/${unity_sc}"
    fi
done
if [ "$UNITY_OPTED_OUT" -eq 1 ]; then
    echo "[INFO] FritShield Unity opt-out active (/etc/fritshield-unity/disabled); skipping Unity HUD deployment. Run scripts/install-unity-hud.sh to re-enable."
elif [ -n "${TARGET_USER:-}" ] && [ "${TARGET_USER}" != "root" ] && [ -x /opt/sentinel-healer/scripts/install-unity-hud.sh ]; then
    TARGET_UID="$(id -u "${TARGET_USER}" 2>/dev/null || true)"
    if [ -n "${TARGET_UID}" ]; then
        su - "${TARGET_USER}" -c "XDG_RUNTIME_DIR=/run/user/${TARGET_UID} DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/${TARGET_UID}/bus bash /opt/sentinel-healer/scripts/install-unity-hud.sh --role node" || true
    fi
fi

# Install fritshield-updater.service if present
if [ -f "${SCRIPT_DIR}/systemd/fritshield-updater.service" ]; then
    install -m 644 "${SCRIPT_DIR}/systemd/fritshield-updater.service" /etc/systemd/system/fritshield-updater.service
fi
if [ -f "${SCRIPT_DIR}/systemd/ollama-hardening.conf" ]; then
    install -d -m 755 /etc/systemd/system/ollama.service.d
    install -m 644 "${SCRIPT_DIR}/systemd/ollama-hardening.conf" /etc/systemd/system/ollama.service.d/99-fritshield-hardening.conf
fi

systemctl daemon-reload
systemctl unmask fritnet-client-ai.service fritshield-updater.service >/dev/null 2>&1 || true
systemctl enable fritnet-client-ai.service
systemctl reset-failed fritnet-client-ai.service >/dev/null 2>&1 || true
systemctl restart fritnet-client-ai.service
if [ -f /etc/systemd/system/fritshield-updater.service ] || [ -f /usr/lib/systemd/system/fritshield-updater.service ]; then
    systemctl enable fritshield-updater.service
    systemctl reset-failed fritshield-updater.service >/dev/null 2>&1 || true
    if [ "${FRITSHIELD_UPDATER_NO_SELF_RESTART:-0}" != "1" ]; then
        systemctl restart fritshield-updater.service
    fi
fi

echo "[OK] Fritnet 64-bit workstation client installed (mode=${AI_MODE}, model=${MODEL_NAME:-none}, CPUQuota=${CPU_QUOTA})."
