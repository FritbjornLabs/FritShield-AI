#!/usr/bin/env bash
set -euo pipefail

# sync-status.sh - Read-only 3-layer drift checker for Sentinel Stack:
#   1. Local Git Repository (~/sentinel-stack)
#   2. Live Installed System (/usr/local/bin, /opt/sentinel-healer, systemd)
#   3. Remote Git Mirror (https://fritbjornlabs.com/repos/sentinel-stack.git)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REMOTE_HTTPS_URL="${SENTINEL_REMOTE_HTTPS:-https://fritbjornlabs.com/repos/sentinel-stack.git}"

DRIFT=0
NEED_COMMIT=0
NEED_INSTALL=0
NEED_MIRROR=0

ok()   { printf "  [OK]   %s\n" "$1"; }
warn() { printf "  [WARN] %s\n" "$1"; }
fail() { printf "  [DIFF] %s\n" "$1"; DRIFT=1; }

echo "================================================================"
echo "  Sentinel Stack Sync Status"
echo "  Repo: ${REPO_DIR}"
echo "================================================================"

# ------------------------------------------------------------------
# 1. Local Git Repository
# ------------------------------------------------------------------
echo ""
echo "[1/3] Local Git Repository"
BRANCH="$(git -C "$REPO_DIR" rev-parse --abbrev-ref HEAD 2>/dev/null || echo "UNKNOWN")"
LOCAL_HEAD="$(git -C "$REPO_DIR" rev-parse HEAD 2>/dev/null || echo "")"
LOCAL_SHORT="$(git -C "$REPO_DIR" rev-parse --short HEAD 2>/dev/null || echo "UNKNOWN")"
LOCAL_SUBJ="$(git -C "$REPO_DIR" log -1 --format="%s (%ad)" --date=short 2>/dev/null || echo "")"

ok "Branch: ${BRANCH} @ ${LOCAL_SHORT} — ${LOCAL_SUBJ}"

PORCELAIN="$(git -C "$REPO_DIR" status --porcelain 2>/dev/null || true)"
if [ -z "$PORCELAIN" ]; then
    ok "Working tree is clean"
else
    fail "Working tree has uncommitted changes:"
    printf "%s\n" "$PORCELAIN" | sed 's/^/         /'
    NEED_COMMIT=1
fi

# ------------------------------------------------------------------
# 2. Live Installed System
# ------------------------------------------------------------------
echo ""
echo "[2/3] Live System Installation"

check_file_match() {
    local label="$1"
    local src="$2"
    local dst="$3"
    local ignore_shebang="${4:-0}"

    if [ ! -f "$dst" ]; then
        fail "${label}: missing at ${dst}"
        NEED_INSTALL=1
        return
    fi

    if [ "$ignore_shebang" = "1" ]; then
        if diff -q <(tail -n +2 "$src") <(tail -n +2 "$dst") >/dev/null 2>&1; then
            ok "${label}: matches repo"
        else
            fail "${label}: differs from repo (${dst})"
            NEED_INSTALL=1
        fi
    else
        if diff -q "$src" "$dst" >/dev/null 2>&1; then
            ok "${label}: matches repo"
        else
            fail "${label}: differs from repo (${dst})"
            NEED_INSTALL=1
        fi
    fi
}

check_file_match "sentinel-healer binary" "${REPO_DIR}/self_healer.py" "/usr/local/bin/sentinel-healer" 1
check_file_match "agent_hands.py"         "${REPO_DIR}/agent_hands.py" "/opt/sentinel-healer/agent_hands.py" 0
check_file_match "fritnet_hive.py"        "${REPO_DIR}/fritnet_hive.py" "/opt/sentinel-healer/fritnet_hive.py" 0
check_file_match "agent_hands.ts bridge"  "${REPO_DIR}/opencode/tools/agent_hands.ts" "${HOME}/.config/opencode/tools/agent_hands.ts" 0
check_file_match "systemd unit"           "${REPO_DIR}/systemd/sentinel-healer.service" "/etc/systemd/system/sentinel-healer.service" 0
check_file_match "hive systemd unit"      "${REPO_DIR}/systemd/fritnet-host-hive.service" "/etc/systemd/system/fritnet-host-hive.service" 0
check_file_match "AGENTS.md"              "${REPO_DIR}/AGENTS.md" "${HOME}/AGENTS.md" 0

if [ -d /opt/sentinel-healer/sentinel_modules ]; then
    if diff -rq --exclude=__pycache__ "${REPO_DIR}/sentinel_modules" /opt/sentinel-healer/sentinel_modules >/dev/null 2>&1; then
        ok "sentinel_modules/: matches repo"
    else
        fail "sentinel_modules/: differs from repo (/opt/sentinel-healer/sentinel_modules)"
        NEED_INSTALL=1
    fi
else
    fail "sentinel_modules/: missing at /opt/sentinel-healer/sentinel_modules"
    NEED_INSTALL=1
fi

if [ -d /opt/sentinel-healer/fritshield_unity ]; then
    if diff -rq --exclude=__pycache__ "${REPO_DIR}/fritshield_unity" /opt/sentinel-healer/fritshield_unity >/dev/null 2>&1; then
        ok "fritshield_unity/: matches repo"
    else
        fail "fritshield_unity/: differs from repo (/opt/sentinel-healer/fritshield_unity)"
        NEED_INSTALL=1
    fi
elif [ -f /etc/fritshield-unity/disabled ]; then
    ok "fritshield_unity/: opted out (/etc/fritshield-unity/disabled)"
else
    fail "fritshield_unity/: missing at /opt/sentinel-healer/fritshield_unity"
    NEED_INSTALL=1
fi

if [ -d /opt/sentinel-healer/knowledgebank ]; then
    if diff -rq "${REPO_DIR}/knowledgebank" /opt/sentinel-healer/knowledgebank >/dev/null 2>&1; then
        ok "knowledgebank/: matches repo"
    else
        fail "knowledgebank/: differs from repo (/opt/sentinel-healer/knowledgebank)"
        NEED_INSTALL=1
    fi
else
    fail "knowledgebank/: missing at /opt/sentinel-healer/knowledgebank"
    NEED_INSTALL=1
fi

if [ -d /opt/sentinel-healer/ollama ]; then
    if diff -rq "${REPO_DIR}/ollama" /opt/sentinel-healer/ollama >/dev/null 2>&1; then
        ok "ollama/ Modelfiles: matches repo"
    else
        fail "ollama/ Modelfiles: differs from repo (/opt/sentinel-healer/ollama)"
        NEED_INSTALL=1
    fi
else
    fail "ollama/ Modelfiles: missing at /opt/sentinel-healer/ollama"
    NEED_INSTALL=1
fi

check_file_match "OpenCode knowledgebank skill" \
    "${REPO_DIR}/opencode/skills/sentinel-linux-knowledgebank/SKILL.md" \
    "${HOME}/.config/opencode/skills/sentinel-linux-knowledgebank/SKILL.md" 0
check_file_match "OpenCode knowledge-gap skill" \
    "${REPO_DIR}/opencode/skills/sentinel-knowledge-gap/SKILL.md" \
    "${HOME}/.config/opencode/skills/sentinel-knowledge-gap/SKILL.md" 0

if command -v ollama >/dev/null 2>&1; then
    MF_FAST="$(ollama show gemma4-fast --modelfile 2>/dev/null || true)"
    if [[ "$MF_FAST" == *"/opt/sentinel-healer/knowledgebank"* && "$MF_FAST" == *"NO-HALLUCINATION"* ]]; then
        ok "Ollama gemma4-fast: packaged with full skill set + No-Hallucination rule"
    else
        fail "Ollama gemma4-fast: missing packaged skill set or No-Hallucination rule in SYSTEM prompt"
        NEED_INSTALL=1
    fi
    if ollama list 2>/dev/null | awk 'NR>1 {print $1}' | grep -qE "^gemma4-smart(:latest)?$"; then
        MF_SMART="$(ollama show gemma4-smart --modelfile 2>/dev/null || true)"
        if [[ "$MF_SMART" == *"/opt/sentinel-healer/knowledgebank"* && "$MF_SMART" == *"NO-HALLUCINATION"* ]]; then
            ok "Ollama gemma4-smart: packaged with full skill set + No-Hallucination rule"
        else
            fail "Ollama gemma4-smart: missing packaged skill set or No-Hallucination rule in SYSTEM prompt"
            NEED_INSTALL=1
        fi
    fi
fi

if [ -x /opt/sentinel-healer/venv/bin/python ] && /opt/sentinel-healer/venv/bin/python -c "import pydantic, google.genai" >/dev/null 2>&1; then
    ok "sentinel-healer venv: healthy (pydantic + google.genai available)"
else
    fail "sentinel-healer venv: broken or stale for current Python (run ./scripts/release.sh --install-only)"
    NEED_INSTALL=1
fi

if [ -x "${REPO_DIR}/website-sentinel-agent/venv/bin/python" ] && "${REPO_DIR}/website-sentinel-agent/venv/bin/python" -c "import paramiko, google.genai" >/dev/null 2>&1; then
    ok "website-sentinel-agent venv: healthy (paramiko + google.genai available)"
else
    fail "website-sentinel-agent venv: broken or stale for current Python (run ./scripts/release.sh --install-only)"
    NEED_INSTALL=1
fi

if systemctl is-active --quiet sentinel-healer.service 2>/dev/null; then
    ok "sentinel-healer.service: active (running)"
else
    fail "sentinel-healer.service: NOT active"
    NEED_INSTALL=1
fi

if systemctl --user is-active --quiet website-sentinel.timer 2>/dev/null; then
    WS_EXEC="$(systemctl --user show -p ExecStart --value website-sentinel.service 2>/dev/null || true)"
    if printf "%s" "$WS_EXEC" | grep -q "sentinel-stack/website-sentinel-agent"; then
        ok "website-sentinel.timer: active (points to sentinel-stack)"
    else
        warn "website-sentinel.timer: active, but ExecStart points elsewhere: ${WS_EXEC}"
    fi
else
    warn "website-sentinel.timer: not active"
fi

# ------------------------------------------------------------------
# 3. Remote Git Mirror (fritbjornlabs.com)
# ------------------------------------------------------------------
echo ""
echo "[3/3] Remote Git Mirror (${REMOTE_HTTPS_URL})"

REMOTE_LINE="$(timeout 15 git ls-remote "$REMOTE_HTTPS_URL" "refs/heads/${BRANCH}" 2>/dev/null || true)"
REMOTE_HEAD="$(printf "%s" "$REMOTE_LINE" | awk '{print $1}')"

if [ -z "$REMOTE_HEAD" ]; then
    fail "Could not read remote refs/heads/${BRANCH} (network issue or missing remote ref)"
    NEED_MIRROR=1
elif [ "$REMOTE_HEAD" = "$LOCAL_HEAD" ]; then
    ok "Remote refs/heads/${BRANCH} matches local HEAD (${LOCAL_SHORT})"
else
    REMOTE_SHORT="${REMOTE_HEAD:0:7}"
    fail "Remote is at ${REMOTE_SHORT}, local HEAD is at ${LOCAL_SHORT}"
    NEED_MIRROR=1
fi

# ------------------------------------------------------------------
# Summary & Next Action
# ------------------------------------------------------------------
echo ""
echo "----------------------------------------------------------------"
if [ "$DRIFT" -eq 0 ]; then
    echo "RESULT: ALL IN SYNC (Repo == Live System == fritbjornlabs.com)"
else
    echo "RESULT: DRIFT DETECTED — Suggested next step(s):"
    [ "$NEED_COMMIT"  -eq 1 ] && echo "  1. Commit your changes in ${REPO_DIR}"
    [ "$NEED_INSTALL" -eq 1 ] && echo "  2. Deploy locally:  ./scripts/release.sh --install-only"
    [ "$NEED_MIRROR"  -eq 1 ] && echo "  3. Mirror remotely: ./scripts/release.sh --mirror-only"
    echo "  (Or run everything in order: ./scripts/release.sh)"
fi
echo "----------------------------------------------------------------"

exit "$DRIFT"
