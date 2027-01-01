#!/usr/bin/env bash
# Enable the version-controlled git hooks in .githooks/ for this clone (dev-only).
set -euo pipefail
REPO_ROOT="$(git rev-parse --show-toplevel)"
chmod +x "$REPO_ROOT"/.githooks/*
git -C "$REPO_ROOT" config --local core.hooksPath .githooks
echo "Enabled .githooks/ (pre-commit delegates to global privacy guard; pre-push runs scripts/pre_deploy_sec_scan.sh)."
