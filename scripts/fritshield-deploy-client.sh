#!/usr/bin/env bash
# ==============================================================================
# FritShield AI — One-Shot Client Workstation Deployment & Hardening Script
# ==============================================================================

set -euo pipefail

echo "=================================================="
echo "[+] FritShield Client Workstation Installer"
echo "=================================================="

# 1. Ensure SSH server is installed & running
if ! systemctl is-active --quiet ssh; then
    echo "[*] Installing and enabling OpenSSH server..."
    sudo apt-get update && sudo apt-get install -y openssh-server
    sudo systemctl enable --now ssh
fi

# 2. Configure UFW firewall rules for incoming management
if command -v ufw &>/dev/null; then
    echo "[*] Configuring UFW firewall..."
    sudo ufw allow 22/tcp
    sudo ufw --force enable
fi

# 3. Grant passwordless sudo for security audit commands
SUDOERS_FILE="/etc/sudoers.d/fritshield-audit"
CURRENT_USER="${SUDOERS_USER:-$USER}"

if [ ! -f "$SUDOERS_FILE" ]; then
    echo "[*] Granting least-privilege read-only audit privileges to $CURRENT_USER..."
    printf '%s ALL=(ALL) NOPASSWD: /usr/sbin/ufw status, /usr/bin/systemctl status sentinel-healer.service, /usr/bin/systemctl status fritnet-client-ai.service, /usr/bin/systemctl status fritshield-updater.service, /usr/bin/systemctl status auditd.service, /usr/bin/systemctl status ufw.service, /usr/bin/systemctl status ollama.service, /usr/bin/systemctl status clamav-freshclam.service\n' "$CURRENT_USER" | sudo tee "$SUDOERS_FILE" > /dev/null
    sudo chmod 440 "$SUDOERS_FILE"
fi

echo "=================================================="
echo "[+] FritShield Client Deployment Successful!"
echo "=================================================="
