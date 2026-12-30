"""
FritShield Sniper AI (`fritshield_sniper`) — Ultra-Low-Resource, Strictly Scoped Local LM.

Boxes in the custom narrow-domain LLM for FritShield:
- Runs on very low resources (~400 MB on `qwen2.5:0.5b` / `fritshield-sniper-node`,
  ~1.0 GB on `qwen2.5:1.5b` / `fritshield-sniper`).
- Backend-agnostic loopback runtime: supports standalone `llama.cpp` (`llama-server`
  with direct `.gguf` + GBNF grammar enforcement, zero Ollama overhead), local `Ollama`,
  or `$0 / 0 MB` deterministic fallback.
- Strictly scoped to FritShield's real capabilities (auto-discovered from `SkillExecutor`,
  `SNIPER_OPERATION_SPECS`, and `knowledgebank/`). Refuses general chat, trivia, and
  arbitrary shell requests with safe abstention (`abstain`).
- Includes a reproducible SFT dataset builder and LoRA -> GGUF training pipeline so
  FritShield rules can be baked directly into custom quantized weights as features grow.
"""

from __future__ import annotations

SNIPER_PACKAGE_VERSION = "0.1.0"

DEFAULT_SNIPER_HOST_MODEL = "fritshield-sniper"
DEFAULT_SNIPER_NODE_MODEL = "fritshield-sniper-node"
DEFAULT_SNIPER_HOST_BASE = "qwen2.5:1.5b"
DEFAULT_SNIPER_NODE_BASE = "qwen2.5:0.5b"

DEFAULT_LLAMA_SERVER_URL = "http://127.0.0.1:8081"
DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"

__all__ = [
    "SNIPER_PACKAGE_VERSION",
    "DEFAULT_SNIPER_HOST_MODEL",
    "DEFAULT_SNIPER_NODE_MODEL",
    "DEFAULT_SNIPER_HOST_BASE",
    "DEFAULT_SNIPER_NODE_BASE",
    "DEFAULT_LLAMA_SERVER_URL",
    "DEFAULT_OLLAMA_URL",
]
