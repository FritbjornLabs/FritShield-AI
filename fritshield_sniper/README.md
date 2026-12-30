# FritShield Sniper AI (`fritshield_sniper`)

A **small, strictly scoped, low-resource custom LLM package** for FritShield.
It only knows what FritShield currently does (auto-discovered from `SNIPER_OPERATION_SPECS`,
`SkillExecutor`, and `knowledgebank/`) and immediately abstains on general chat, trivia,
arbitrary shell commands, or Pull-Only boundary violations.

## Footprint & Tiers

| Profile | Base Weights | RAM Footprint | Context (`num_ctx`) | Role |
|---|---|---:|---:|---|
| `fritshield-sniper-node` | `qwen2.5:0.5b` (Q4_K_M GGUF) | ~400 MB | 2048 | Ultra-low-resource Node / Default lightweight |
| `fritshield-sniper` | `qwen2.5:1.5b` (Q4_K_M GGUF) | ~1.0 GB | 4096 | Host & Fleet Coordinator default |
| `gemma4-fast` *(optional)* | `gemma4:e2b` | ~4–5 GB | 16384 | Vision fallback (`agent_hands.py`) & deep reasoning |

## Stripped-Down Dual Runtime (No Ollama Lock-In)

`fritshield_sniper/runtime.py` supports three strictly loopback (`127.0.0.1`) backends:

1. **Standalone `llama.cpp` (`llama-server` on `127.0.0.1:8081`)** — Zero Ollama daemon overhead. Loads a single `.gguf` file with **strict GBNF grammar enforcement** (`fritshield_sniper/grammars/fritshield_sniper_v1.gbnf`) so token sampling mathematically guarantees valid FritShield JSON and allowlisted operations.
2. **Local Ollama (`127.0.0.1:11434`)** — Uses `fritshield-sniper` / `fritshield-sniper-node` built from the compact `ollama/Modelfile.fritshield-sniper*`.
3. **Deterministic Fallback (`$0.00 / 0 MB`)** — Instant rule-based routing when no local model server is running.

## Quick Commands

```bash
# 1. Generate compact Modelfiles & GBNF grammars
python3 scripts/build_gemma_modelfiles.py

# 2. Build curated SFT training/eval JSONL from live FritShield capabilities & drills
python3 -m fritshield_sniper.dataset_builder

# 3. Validate scope box, abstention guardrails & grammars
python3 -m fritshield_sniper.eval_sniper

# 4. Dry-run LoRA fine-tuning plan (or run on GPU/CPU to bake custom GGUF weights)
python3 -m fritshield_sniper.train_lora --size 0.5b --dry-run
```
