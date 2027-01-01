---
name: predeploy
description: >-
  Run the repo's static security gate (Bandit, Semgrep, Trivy) before reporting
  a task complete, committing, pushing, or running deb_builder/.
---

# Predeploy Skill

The scanners (Bandit, Semgrep, Trivy) are installed globally on the dev box
(pipx / system packages). The wrapper and any custom rules live in the repo
under `scripts/` and are never packaged by `deb_builder/`.

## Mandatory Static Security Gate
Before reporting a task complete, committing, pushing, or running `deb_builder/`:
1. Run `./scripts/pre_deploy_sec_scan.sh .` from the repo root.
2. If it exits non-zero, inspect every finding reported by Bandit, Semgrep, and Trivy.
3. Fix each real vulnerability in code (do not silence rules with `# nosec`, `nosemgrep`, or `.trivyignore` without explicit user approval explaining why the finding is a false positive).
4. Re-run until it exits `0`, and include the final pass summary in your completion report.

## Git hook
`scripts/install-githooks.sh` enables `.githooks/` for a clone (`core.hooksPath`). The
`pre-push` hook chains to the global privacy guard, then runs the same gate and blocks
the push on failure. Never bypass it (`--no-verify`) without explicit user approval.
