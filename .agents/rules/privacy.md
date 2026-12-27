---
trigger: always_on
description: "Never introduce personal, local, or internal network information into repository files."
---

# Privacy hard rule
- Never write personal IPs, WAN IPs, LAN subnets, internal hostnames, usernames, home paths, or unapproved emails into code, comments, tests, fixtures, docs, examples, or commit messages.
- Use only RFC 5737 documentation addresses: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24; and placeholders such as node-01, workstation-01, alice, `/home/user`.
- Never copy values from existing files, git history, terminal output, configs, or logs. Read runtime values from environment variables and provide safe placeholders.
- Never bypass git hooks (`--no-verify`) or edit hook files without explicit operator approval.
- Before finishing, inspect `git diff` and run the privacy check. If a real value was added, replace it and report it.
