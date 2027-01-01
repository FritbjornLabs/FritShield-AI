#!/usr/bin/env python3
"""
Builds Ollama Modelfiles for the Sentinel Stack Gemma distribution package
(gemma4-fast / gemma4-smart) by baking the full modular Knowledgebank Skill Set
(including the No-Hallucination & Knowledge-Gap Skill) directly into the model's
SYSTEM prompt alongside the canonical installed Knowledgebank paths.

Run anytime knowledgebank/skills/*.json is updated:
    python3 scripts/build_gemma_modelfiles.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from fritshield_sniper.grammar import write_grammar_files
from fritshield_sniper.scope import compile_compact_sniper_prompt

KB_DIR = REPO_ROOT / "knowledgebank"
OLLAMA_DIR = REPO_ROOT / "ollama"

PROFILES = (
    ("Modelfile.gemma4-fast", "gemma4:e2b", "general", 16384, 0.2, 0.85),
    ("Modelfile.gemma4-smart", "gemma4:e4b", "general", 16384, 0.2, 0.85),
    ("Modelfile.fritshield-sniper", "qwen2.5:1.5b", "sniper_host", 4096, 0.05, 0.75),
    ("Modelfile.fritshield-sniper-node", "qwen2.5:0.5b", "sniper_node", 2048, 0.05, 0.75),
)

ALLOWED_SNIPER_OPS_DOC = (
    "sniper_telemetry_probe, endpoint_check, hash_lookup, log_triage, attest_integrity, "
    "clam_scan, node_update, node_rollback, reapply_tier, enforce_posture, "
    "quarantine_node, purge_context, restart_services, bashcraft_tool, craft_command, abstain"
)


def compile_packaged_system_prompt() -> str:
    manifest = json.loads((KB_DIR / "manifest.json").read_text(encoding="utf-8"))
    version = manifest.get("schema_version", "2.0.0")

    sections = [
        (
            f"You are Gemma, an expert Ubuntu 24.04 sysadmin, Linux/web security analyst, "
            f"and Python engineer operating the Sentinel Stack (Packaged Skill Set v{version}).\n"
            "KNOWLEDGEBANK & SKILL PATHS (INSTALLED PACKAGE):\n"
            "- Canonical installed knowledgebank: /opt/sentinel-healer/knowledgebank/ "
            "(manifest.json, domains/*.md, skills/*.json, drills/linux_triage_drills.json)\n"
            "- OpenCode skills: ~/.config/opencode/skills/sentinel-linux-knowledgebank/SKILL.md "
            "and ~/.config/opencode/skills/sentinel-knowledge-gap/SKILL.md\n"
            "- Knowledge-gap ledgers: /var/lib/sentinel-healer/knowledge_gaps.jsonl (daemon) "
            "and ~/.local/state/sentinel-healer/knowledge_gaps.jsonl (interactive/drills)\n"
            "- Git repository mirror path: <sentinel-stack-repo>/knowledgebank/\n"
            "OUTPUT FORMAT: When asked for structured Sentinel triage JSON, output valid JSON only with zero filler (leave remediation_commands as an empty JSON array with zero items when no action is needed). When asked a plain-English Linux administration question, answer concisely in plain text with verified Ubuntu/Linux facts."
        )
    ]

    for entry in manifest.get("skills", []):
        skill_path = KB_DIR / entry["file"]
        pack = json.loads(skill_path.read_text(encoding="utf-8"))
        block = str(pack.get("prompt_block", "")).strip()
        if block:
            sections.append(block)

    return "\n\n".join(sections)


def compile_sniper_system_prompt(mode: str = "sniper_host") -> str:
    """Delegates to `fritshield_sniper.scope.compile_compact_sniper_prompt` for ultra-low-resource Sniper profiles."""
    return compile_compact_sniper_prompt(mode=mode, kb_dir=KB_DIR)


def write_modelfiles() -> None:
    general_prompt = compile_packaged_system_prompt().replace('"""', '\\"\\"\\"')
    OLLAMA_DIR.mkdir(parents=True, exist_ok=True)
    for filename, base_model, mode, num_ctx, temp, top_p in PROFILES:
        if mode == "general":
            sys_prompt = general_prompt
        else:
            sys_prompt = compile_sniper_system_prompt(mode=mode).replace('"""', '\\"\\"\\"')
        content = (
            f"FROM {base_model}\n"
            f"PARAMETER num_ctx {num_ctx}\n"
            f"PARAMETER temperature {temp}\n"
            f"PARAMETER top_p {top_p}\n"
            "PARAMETER repeat_penalty 1.1\n"
            f'SYSTEM """\n{sys_prompt}\n"""\n'
        )
        out_path = OLLAMA_DIR / filename
        out_path.write_text(content, encoding="utf-8")
        print(f"Wrote {out_path} ({len(content)} chars, ~{len(sys_prompt)//4} system tokens)")
    plan_g, triage_g = write_grammar_files()
    print(f"Wrote GBNF grammars: {plan_g}, {triage_g}")


if __name__ == "__main__":
    write_modelfiles()
