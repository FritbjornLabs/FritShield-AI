#!/usr/bin/env bash
set -euo pipefail

# release.sh - Resumable test -> local install -> remote mirror -> verify workflow.
#
# Usage:
#   ./scripts/release.sh                 # Full pipeline: test -> install -> mirror -> verify
#   ./scripts/release.sh --status        # Read-only 3-layer sync status
#   ./scripts/release.sh --test-only     # Run unit tests only
#   ./scripts/release.sh --install-only  # Deploy local repo to this PC via pkexec
#   ./scripts/release.sh --mirror-only   # Mirror committed git repo to fritbjornlabs.com
#   ./scripts/release.sh --dry-run       # Dry-run mirror step (no remote writes)
#
# Every step is idempotent: if any step fails, fix the issue and re-run that step
# or re-run ./scripts/release.sh safely from the top.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

MODE="all"
ALLOW_DIRTY=0
DRY_RUN=0

for arg in "$@"; do
    case "$arg" in
        --status)       MODE="status" ;;
        --test-only)    MODE="test" ;;
        --install-only) MODE="install" ;;
        --mirror-only)  MODE="mirror" ;;
        --allow-dirty)  ALLOW_DIRTY=1 ;;
        --dry-run)      DRY_RUN=1 ;;
        -h|--help)
            sed -n '4,15p' "$0" | sed 's/^# \?//'
            exit 0
            ;;
        *)
            echo "Unknown option: $arg (use --help)" >&2
            exit 2
            ;;
    esac
done

run_tests() {
    echo ""
    echo "==> [Step 1] Running unit tests..."
    local py_bin=""
    for candidate in \
        "/opt/sentinel-healer/venv/bin/python" \
        "${REPO_DIR}/website-sentinel-agent/venv/bin/python" \
        "python3"
    do
        if command -v "$candidate" >/dev/null 2>&1 || [ -x "$candidate" ]; then
            if "$candidate" -c "import pydantic, google.genai" >/dev/null 2>&1; then
                py_bin="$candidate"
                break
            fi
        fi
    done
    if [ -z "$py_bin" ]; then
        py_bin="/opt/sentinel-healer/venv/bin/python"
        [ -x "$py_bin" ] || py_bin="python3"
    fi
    (cd "$REPO_DIR" && "$py_bin" -m unittest discover -s tests -v)
}

check_clean_tree() {
    if [ "$ALLOW_DIRTY" -eq 1 ]; then
        return 0
    fi
    if [ -n "$(git -C "$REPO_DIR" status --porcelain)" ]; then
        echo ""
        echo "[BLOCKED] Working tree in ${REPO_DIR} has uncommitted changes." >&2
        echo "          Commit your changes first so Local Install and Remote Mirror match a real git commit." >&2
        echo "          (Or pass --allow-dirty if intentionally testing uncommitted edits.)" >&2
        git -C "$REPO_DIR" status --short >&2
        exit 1
    fi
}

check_privacy_hygiene() {
    echo ""
    echo "==> [Privacy Check] Scanning tracked git files for accidental secrets or private host paths..."
    local failed=0

    # 1. Ensure no .env files (other than *.env.example) are tracked
    local tracked_envs
    tracked_envs="$(git -C "$REPO_DIR" ls-files | grep -E '(^|/)\.env($|\.)' | grep -v '\.env\.example$' || true)"
    if [ -n "$tracked_envs" ]; then
        echo "[BLOCKED] Sensitive .env file(s) are tracked by git:" >&2
        printf "          %s\n" "$tracked_envs" >&2
        failed=1
    fi

    # 2. Scan tracked files for private keys, real API keys/passwords, or internal webhost paths
    local secret_hits
    secret_hits="$(git -C "$REPO_DIR" grep -nI -E \
        'BEGIN (RSA |OPENSSH |EC |DSA )?PRIVATE KEY|AIza[0-9A-Za-z_-]{20,}|AQ\.[A-Za-z0-9_-]{20,}|HOST_PASSWORD=[^[:space:]"'"'"']+|TELEGRAM_BOT_TOKEN=[0-9]+:[A-Za-z0-9_-]+|webspace-host\.com|clickandbuilds|/home/someone/' \
        -- ':!scripts/release.sh' ':!AGENTS.md' ':!tests/test_hardening.py' ':!docs/SECURITY_AUDIT_SUMMARY.md' || true)"
    if [ -n "$secret_hits" ]; then
        echo "[BLOCKED] Potential secret or private host detail found in tracked files:" >&2
        printf "%s\n" "$secret_hits" | sed 's/^/          /' >&2
        failed=1
    fi

    if [ "$failed" -ne 0 ]; then
        echo "          Remove the sensitive data before mirroring to a public repository." >&2
        exit 1
    fi
    echo "    [OK] No secrets or private hosting paths detected in tracked files."
}

run_install() {
    echo ""
    echo "==> [Step 2] Deploying to this machine via pkexec..."
    if ! pkexec "${REPO_DIR}/install.sh"; then
        echo ""
        echo "[FAILED] Local install did not complete." >&2
        echo "         Resume anytime with: ./scripts/release.sh --install-only" >&2
        exit 1
    fi
}

run_mirror() {
    echo ""
    echo "==> [Step 3] Mirroring git repository to fritbjornlabs.com..."
    local py_bin="${REPO_DIR}/website-sentinel-agent/venv/bin/python"
    [ -x "$py_bin" ] || py_bin="python3"
    local extra_args=()
    [ "$DRY_RUN" -eq 1 ] && extra_args+=(--dry-run)
    if ! "$py_bin" "${SCRIPT_DIR}/mirror_sftp.py" "${extra_args[@]}"; then
        echo ""
        echo "[FAILED] Remote SFTP mirror did not complete." >&2
        echo "         Safe to retry anytime: ./scripts/release.sh --mirror-only" >&2
        exit 1
    fi
}

run_status() {
    echo ""
    echo "==> [Step 4] Verifying 3-layer sync status..."
    "${SCRIPT_DIR}/sync-status.sh"
}

case "$MODE" in
    status)
        "${SCRIPT_DIR}/sync-status.sh"
        ;;
    test)
        run_tests
        ;;
    install)
        run_tests
        run_install
        run_status || true
        ;;
    mirror)
        check_clean_tree
        check_privacy_hygiene
        run_mirror
        if [ "$DRY_RUN" -eq 0 ]; then
            run_status
        fi
        ;;
    all)
        run_tests
        check_clean_tree
        check_privacy_hygiene
        run_install
        run_mirror
        if [ "$DRY_RUN" -eq 0 ]; then
            run_status
        fi
        ;;
esac
