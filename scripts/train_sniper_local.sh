#!/usr/bin/env bash
# train_sniper_local.sh — Local Sniper AI Dataset + LoRA Fine-Tune + Ollama Rebuild Pipeline
# Keeps PyTorch/PEFT/Transformers in an isolated out-of-repo venv (~/.local/share/fritshield-sniper-train/.venv)
# and writes training artifacts to ~/.local/state/sentinel-healer/sniper_lora/ (never inside git or .deb packages).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
TRAIN_VENV="${FRITSHIELD_SNIPER_TRAIN_VENV:-${HOME}/.local/share/fritshield-sniper-train/.venv}"
STATE_DIR="${FRITSHIELD_SNIPER_STATE_DIR:-${HOME}/.local/state/sentinel-healer}"
DATASET_DIR="${STATE_DIR}/sniper_datasets"
ARTIFACT_DIR="${STATE_DIR}/sniper_lora"

SIZE="0.5b"
EPOCHS="3"
MAX_STEPS="-1"
SKIP_LORA=0
BOOTSTRAP_VENV=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --size) SIZE="$2"; shift 2 ;;
    --epochs) EPOCHS="$2"; shift 2 ;;
    --max-steps) MAX_STEPS="$2"; shift 2 ;;
    --skip-lora) SKIP_LORA=1; shift ;;
    --bootstrap-venv) BOOTSTRAP_VENV=1; shift ;;
    -h|--help)
      echo "Usage: $0 [--size 0.5b|1.5b] [--epochs N] [--max-steps N] [--bootstrap-venv] [--skip-lora]"
      exit 0
      ;;
    *)
      echo "Unknown flag: $1" >&2
      exit 2
      ;;
  esac
done

mkdir -p "$DATASET_DIR" "$ARTIFACT_DIR"
chmod 700 "$STATE_DIR" 2>/dev/null || true

echo "=== [1/4] Building Sniper SFT Dataset (3-Class Atlas + Drills + Scrubbed HUD Chat Digest) ==="
PYTHONPATH="$REPO_ROOT" python3 -m fritshield_sniper.dataset_builder \
  --mode sniper_host \
  --out "$DATASET_DIR"

echo "=== [2/4] Recompiling Modelfiles & Rebuilding Local Ollama Sniper Profiles ==="
PYTHONPATH="$REPO_ROOT" python3 "$REPO_ROOT/scripts/train_gemma_from_gaps.py" --rebuild-ollama

if [[ "$SKIP_LORA" -eq 1 ]]; then
  echo "=== [SKIP] LoRA weight fine-tune skipped (--skip-lora) ==="
  exit 0
fi

if [[ "$BOOTSTRAP_VENV" -eq 1 || ! -x "$TRAIN_VENV/bin/python3" ]]; then
  echo "=== [3/4] Bootstrapping Isolated Out-of-Repo Training Venv ($TRAIN_VENV) ==="
  mkdir -p "$(dirname "$TRAIN_VENV")"
  python3 -m venv "$TRAIN_VENV"
  "$TRAIN_VENV/bin/pip" install --upgrade pip
  "$TRAIN_VENV/bin/pip" install --index-url https://download.pytorch.org/whl/cpu torch
  "$TRAIN_VENV/bin/pip" install transformers peft datasets accelerate
fi

echo "=== [4/4] Running Local Sniper LoRA Fine-Tune (size=$SIZE, epochs=$EPOCHS, max_steps=$MAX_STEPS) ==="
PYTHONPATH="$REPO_ROOT" "$TRAIN_VENV/bin/python3" -m fritshield_sniper.train_lora \
  --size "$SIZE" \
  --dataset "$DATASET_DIR/sniper_train.jsonl" \
  --out "$ARTIFACT_DIR/$SIZE" \
  --epochs "$EPOCHS" \
  --max-steps "$MAX_STEPS" \
  --cpu
