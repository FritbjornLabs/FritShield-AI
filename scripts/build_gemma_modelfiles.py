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
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
KB_DIR = REPO_ROOT / "knowledgebank"
OLLAMA_DIR = REPO_ROOT / "ollama"

PROFILES = (
    ("Modelfile.gemma4-fast", "gemma4:e2b"),
    ("Modelfile.gemma4-smart", "gemma4:e4b"),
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


def write_modelfiles() -> None:
    system_prompt = compile_packaged_system_prompt().replace('"""', '\\"\\"\\"')
    OLLAMA_DIR.mkdir(parents=True, exist_ok=True)
    for filename, base_model in PROFILES:
        content = (
            f"FROM {base_model}\n"
            "PARAMETER num_ctx 16384\n"
            "PARAMETER temperature 0.2\n"
            "PARAMETER top_p 0.85\n"
            "PARAMETER repeat_penalty 1.1\n"
            f'SYSTEM """\n{system_prompt}\n"""\n'
        )
        out_path = OLLAMA_DIR / filename
        out_path.write_text(content, encoding="utf-8")
        print(f"Wrote {out_path} ({len(content)} chars, ~{len(system_prompt)//4} system tokens)")


if __name__ == "__main__":
    write_modelfiles()
