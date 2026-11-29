#!/usr/bin/env bash
set -euo pipefail

echo "[*] Setting up Website Sentinel Agent environment..."
python3 -m venv venv
./venv/bin/pip install --upgrade pip
./venv/bin/pip install google-genai paramiko

if [ ! -f .env ]; then
    cp .env.example .env
    chmod 600 .env
    echo "[+] Created .env (chmod 600). Edit .env with your SFTP and Gemini API credentials."
fi

chmod +x sentinel_agent.py
echo "[+] Build complete! Next steps:"
echo "    1. nano .env"
echo "    2. set -a && source .env && set +a && ./venv/bin/python sentinel_agent.py --baseline"
echo "    3. set -a && source .env && set +a && ./venv/bin/python sentinel_agent.py --scan"
