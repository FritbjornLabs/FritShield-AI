#!/usr/bin/env bash
set -euo pipefail

echo "[*] Setting up Website Sentinel Agent environment..."
PY_MM="$(python3 -c 'import sys; print(f"python{sys.version_info.major}.{sys.version_info.minor}")')"
if [ -d venv ] && { [ ! -d "venv/lib/${PY_MM}/site-packages" ] || ! ./venv/bin/python -m pip --version >/dev/null 2>&1; }; then
    echo "[*] Rebuilding stale venv for ${PY_MM}..."
    rm -rf venv
fi
python3 -m venv venv
./venv/bin/python -m pip install --upgrade pip
./venv/bin/python -m pip install google-genai paramiko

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
