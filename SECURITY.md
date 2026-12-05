# Security Policy & Coordinated Vulnerability Disclosure

Fritbjörn Labs / MindHive Systems takes the security of our open-source projects (`MindHive Web & PWA`, `Sentinel Stack`, and `Sentinel Console`) seriously.

## Reporting a Vulnerability Privately

If you discover a security vulnerability, please **do not** open a public GitHub issue or publish exploit details before giving us an opportunity to investigate and patch it.

Instead, report vulnerabilities privately through our official security contact:

- **Primary Security Email:** `fritbjorn@fritbjornlabs.com` (include `[SECURITY]` in the subject line)
- **Alternative Direct Channels:** Website Support Chat Bubble ([https://fritbjornlabs.com](https://fritbjornlabs.com)) or Telegram ([@fritbjorn_labs](https://t.me/fritbjorn_labs))

Please include:
1. Affected repository / component and version or commit SHA;
2. Clear reproduction steps or proof-of-concept (tested strictly on your own local or isolated test environment);
3. Expected security impact and any suggested remediation.

We aim to acknowledge good-faith security reports within **72 hours** and provide status updates as fixes are developed and mirrored to `fritbjornlabs.com/repos/` and GitHub.

## Good-Faith Research Safe Harbor & Scope Rules

We welcome responsible, good-faith security research conducted on **your own local installations, forks, or isolated test environments** of our open-source repositories.

**Strict Out-of-Scope & Prohibited Actions:**
- Do **not** perform active vulnerability scanning, brute-forcing, denial-of-service (DoS/DDoS), phishing, social engineering, or unauthorized access attempts against live `fritbjornlabs.com` hosting infrastructure, `chat.fritbjornlabs.com`, third-party cloud services (Google AI Studio, Firebase, Telegram, GitHub), or any system you do not own or hold explicit written permission to test.
- Do **not** access, modify, or exfiltrate other users' data.

If you conduct security research in good faith within these boundaries and report findings privately to `fritbjorn@fritbjornlabs.com`, Fritbjörn Labs will not pursue legal action against you for that research.

## Third-Party Vulnerabilities

Vulnerabilities in upstream third-party projects, models, or system utilities (such as Ollama, Google Gemini/Firebase, ClamAV, `auditd`, Ubuntu/Debian packages, OpenCode, or npm packages) should be reported directly to their respective maintainers. See [LEGAL.md](LEGAL.md) for our complete Third-Party Non-Affiliation & Disclaimer notice.
