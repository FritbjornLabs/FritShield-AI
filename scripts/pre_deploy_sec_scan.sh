#!/usr/bin/env bash
# pre_deploy_sec_scan.sh — Local deterministic security gate for agy / OpenCode
# Dev-only tooling: requires bandit, semgrep, trivy installed on the dev box
# (pipx / system packages). Never shipped in deb_builder/ packages.
set -uo pipefail

TARGET="${1:-.}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FAILED=0

echo "=== Security Scan Target: $TARGET ==="

# 1. Bandit (Python AST security checks: Medium/High severity, Medium/High confidence)
if command -v bandit >/dev/null 2>&1; then
  echo "--- [1/3] Bandit ---"
  if ! bandit -r "$TARGET" -ll -ii \
    -x "*/.git/*,*/.venv/*,*/venv/*,*/__pycache__/*,*/node_modules/*"; then
    FAILED=1
  fi
else
  echo "[!] bandit not installed — failing closed"
  FAILED=1
fi

# 2. Semgrep (multi-language SAST, telemetry off; explicit registry pack (auto needs metrics); custom rules via .semgrep.yml)
if command -v semgrep >/dev/null 2>&1; then
  echo "--- [2/3] Semgrep ---"
  SEMGREP_ARGS=(--config p/default --metrics=off --error --severity ERROR
    --exclude ".git" --exclude ".venv" --exclude "venv" --exclude "node_modules")
  [[ -f "$SCRIPT_DIR/.semgrep.yml" ]] && SEMGREP_ARGS+=(--config "$SCRIPT_DIR/.semgrep.yml")
  [[ -f "$TARGET/.semgrep.yml" ]] && SEMGREP_ARGS+=(--config "$TARGET/.semgrep.yml")
  if ! semgrep scan "${SEMGREP_ARGS[@]}" "$TARGET"; then
    FAILED=1
  fi
else
  echo "[!] semgrep not installed — failing closed"
  FAILED=1
fi

# 3. Trivy (dependencies, misconfigs, and leaked secrets: High/Critical only)
if command -v trivy >/dev/null 2>&1; then
  echo "--- [3/3] Trivy ---"
  if ! trivy fs --scanners vuln,misconfig,secret \
    --severity HIGH,CRITICAL --exit-code 1 \
    --skip-dirs ".git,.venv,venv,node_modules,__pycache__" "$TARGET"; then
    FAILED=1
  fi
else
  echo "[!] trivy not installed — failing closed"
  FAILED=1
fi

if [[ "$FAILED" -ne 0 ]]; then
  echo "=== FAILED: Fix flagged findings above and re-run ==="
  exit 1
fi

echo "=== PASSED: All 3 local security scanners clean ==="
