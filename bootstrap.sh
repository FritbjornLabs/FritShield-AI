#!/usr/bin/env bash
set -euo pipefail

if ! command -v curl >/dev/null 2>&1; then
    echo "Error: curl is required. Install it with: sudo apt-get install -y curl"
    exit 1
fi

if ! command -v ollama >/dev/null 2>&1; then
    echo "Installing Ollama..."
    curl -fsSL https://ollama.com/install.sh | sh
fi

if ! command -v opencode >/dev/null 2>&1 && [ ! -x "$HOME/.opencode/bin/opencode" ]; then
    echo "Installing OpenCode CLI..."
    curl -fsSL https://opencode.ai/install | bash
fi

RAM_GB=$(awk '/MemTotal/ {printf "%.0f", $2/1024/1024}' /proc/meminfo)
echo "Detected ${RAM_GB} GB RAM. Pulling Gemma 4 models..."
ollama pull gemma4:e2b
PULLED_SMART=0
if [ "${RAM_GB}" -ge 14 ]; then
    ollama pull gemma4:e4b
    PULLED_SMART=1
else
    echo "RAM < 14 GB: skipping gemma4:e4b (gemma4-smart). Using gemma4:e2b (gemma4-fast) only."
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
for mf in "${SCRIPT_DIR}"/ollama/Modelfile.*; do
    [ -f "$mf" ] || continue
    name="${mf##*Modelfile.}"
    if [ "${name}" = "gemma4-smart" ] && [ "${PULLED_SMART}" -eq 0 ]; then
        echo "Skipping Ollama profile '${name}' (requires gemma4:e4b / >= 14 GB RAM)."
        continue
    fi
    echo "Building Ollama profile: ${name}"
    ollama create "${name}" -f "$mf"
done
echo "Bootstrap complete."
