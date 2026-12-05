# Gemma Linux Knowledgebank (Sentinel Stack Skill Base)

This directory is the canonical, versioned **Linux Operations, Security & Sentinel Stack Knowledgebank** for local Ollama Gemma models (`gemma4-fast` / `gemma4-smart`).

## Why a Modular Domain-Routed Knowledgebank?

Local models running on edge hardware (e.g., `gemma4-fast` (`gemma4:e2b`) with `num_ctx=4096` in `sentinel-healer`) fail in predictable ways when given either too little Linux knowledge or one giant monolithic prompt:

1. **Cross-subsystem hallucinations**: Seeing port numbers (like `>=32768`) in a generic prompt caused Gemma to emit `ufw deny 32768/udp` and `ufw deny 58f:6366/usb` for **USB peripheral** alerts.
2. **Invented config keys**: Without an explicit per-domain config contract, Gemma wrote bogus values like `blocked_listening_ports += 'usb:058f:6366/usb'` or invented `unauthorized_usb_devices`.
3. **Ephemeral port / routine OS false positives**: Killing or firewall-spamming browsers for ephemeral UDP sockets (`>=32768`), or flagging `snapd` / `apt` / `clamav` staging files as attacks.
4. **Wrong diagnostic tools**: Running `clamdscan` to inspect a USB drive instead of `lsusb` / `usbguard list-devices` / `lsblk`.

By organizing knowledge into **domain manuals**, **compact JSON skill packs**, and **graded drill scenarios**, Sentinel Stack can:

- **At runtime**: Route each anomaly or task to ONLY the relevant 1–2 compact skill packs (~350–650 tokens each) plus the shared core guardrails—maximizing accuracy while staying comfortably inside `num_ctx=4096`.
- **During learning & evaluation sessions**: Benchmark `gemma4-fast` and `gemma4-smart` against `drills/linux_triage_drills.json`, measure accuracy before/after skill injection and Modelfile updates, and export clean Q&A / few-shot examples.

## Directory Structure

```text
knowledgebank/
├── README.md                          # Architecture & usage guide
├── manifest.json                      # Domain routing table & pack index (v2.0.0)
├── domains/                           # Deep human-readable Ubuntu 24.04 & Sentinel manuals
│   ├── 01_linux_core_and_os_activity.md
│   ├── 02_networking_ufw_ports.md
│   ├── 03_usb_storage_filesystems.md
│   ├── 04_processes_security_edr.md
│   ├── 05_web_forensics.md
│   └── 06_sentinel_stack_schema_and_tools.md
├── skills/                            # Compact, prompt-budgeted JSON skill packs for runtime routing
│   ├── core_guardrails.json           # Always loaded (subsystem boundaries, JSON contract, security)
│   ├── linux_os_and_systemd.json      # systemd, snapd, apt/dpkg, AppArmor, auditd, disk hygiene
│   ├── networking_and_ports.json      # TCP/UDP, ephemeral ports, UFW, iptables, sysctl, interfaces
│   ├── usb_and_storage.json           # lsusb, USBGuard, lsblk, FAT32/exFAT/ext4, peripherals allowlist
│   ├── processes_edr_and_malware.json # /proc, signals, memfd/tmp threats, SSH brute-force, ClamAV
│   └── web_forensics.json             # Website Sentinel static vs webshell/JS-skimmer triage
└── drills/                            # Graded learning & benchmark scenarios
    └── linux_triage_drills.json       # 20 scenarios covering real Gemma failure modes & Linux basics
```

## Next Integration Steps (When Ready)

1. Wire `sentinel_modules/triage_skill.py` to load `manifest.json` + `skills/*.json` and route by `(anomaly_code, component, domain)`.
2. Build a lightweight evaluation/learning runner script (`scripts/eval_gemma_skills.py`) that quizzes `gemma4-fast` and `gemma4-smart` on `drills/linux_triage_drills.json` (baseline vs skill-loaded) and reports exact pass/fail scores.
3. Optionally tighten `ollama/Modelfile.gemma4-fast` and `ollama/Modelfile.gemma4-smart` system prompts to reinforce core subsystem boundaries.
4. Run `scripts/release.sh` and `/home/someone/.local/bin/mirror-to-github` once wired and tested.
