"""
Strict GBNF Grammar Generator for `llama.cpp` (`llama-server` / `llama-cli`).

When FritShield Sniper runs on standalone `llama.cpp`, passing a GBNF grammar
constrains token sampling mathematically so even a 0.5B model CANNOT emit
invalid JSON, markdown fences, prose, or non-allowlisted operations.
"""

from __future__ import annotations

from pathlib import Path
from typing import Tuple

from .scope import ALLOWED_SNIPER_OPERATIONS

GRAMMARS_DIR = Path(__file__).resolve().parent / "grammars"


def build_sniper_plan_gbnf(operations: Tuple[str, ...] = ALLOWED_SNIPER_OPERATIONS) -> str:
    """Builds the GBNF grammar enforcing `fritshield_sniper_v1` JSON output."""
    op_choices = " | ".join(f'"\\"{op}\\""' for op in operations)
    return (
        "# FritShield Sniper v1 strict JSON grammar for llama.cpp\n"
        'root ::= "{" ws '
        '"\\"schema\\"" ws ":" ws "\\"fritshield_sniper_v1\\"" ws "," ws '
        '"\\"operation\\"" ws ":" ws operation ws "," ws '
        '"\\"target_node\\"" ws ":" ws target-str ws "," ws '
        '"\\"params\\"" ws ":" ws object ws "," ws '
        '"\\"transport\\"" ws ":" ws transport ws "," ws '
        '"\\"abstain\\"" ws ":" ws boolean ws "," ws '
        '"\\"rationale\\"" ws ":" ws string ws '
        '"}" ws\n\n'
        f"operation ::= {op_choices}\n"
        'transport ::= "\\"hive_c2\\"" | "\\"hive_task\\"" | "\\"bashcraft_ssh\\"" | "\\"none\\""\n'
        'target-str ::= "\\"" [A-Za-z0-9._*-]+ "\\""\n'
        'boolean ::= "true" | "false"\n'
        'object ::= "{" ws ( pair ( ws "," ws pair )* )? ws "}"\n'
        'pair ::= string ws ":" ws value\n'
        'value ::= string | number | boolean | "null" | array\n'
        'array ::= "[" ws ( value ( ws "," ws value )* )? ws "]"\n'
        'string ::= "\\"" ( [^"\\\\\\x00-\\x1f] | "\\\\" ( ["\\\\/bfnrt] ) )* "\\""\n'
        'number ::= "-"? ("0" | [1-9] [0-9]*) ("." [0-9]+)?\n'
        "ws ::= [ \\t\\n]*\n"
    )


def build_triage_gbnf() -> str:
    """Builds a strict GBNF grammar for FritShield EDR / Healer triage verdicts."""
    return (
        "# FritShield Sniper EDR Triage v1 strict JSON grammar for llama.cpp\n"
        'root ::= "{" ws '
        '"\\"verdict\\"" ws ":" ws verdict ws "," ws '
        '"\\"risk_level\\"" ws ":" ws risk ws "," ws '
        '"\\"confidence\\"" ws ":" ws number ws "," ws '
        '"\\"summary\\"" ws ":" ws string ws "," ws '
        '"\\"remediation_commands\\"" ws ":" ws str-array ws "," ws '
        '"\\"escalate_to_cloud\\"" ws ":" ws boolean ws '
        '"}" ws\n\n'
        'verdict ::= "\\"benign_os_activity\\"" | "\\"policy_drift\\"" | "\\"suspicious\\"" | "\\"malicious\\"" | "\\"unknown_needs_review\\""\n'
        'risk ::= "\\"low\\"" | "\\"medium\\"" | "\\"high\\"" | "\\"critical\\""\n'
        'boolean ::= "true" | "false"\n'
        'str-array ::= "[" ws ( string ( ws "," ws string )* )? ws "]"\n'
        'string ::= "\\"" ( [^"\\\\\\x00-\\x1f] | "\\\\" ( ["\\\\/bfnrt] ) )* "\\""\n'
        'number ::= ("0" | "1") ("." [0-9]+)?\n'
        "ws ::= [ \\t\\n]*\n"
    )


def write_grammar_files(out_dir: Path | None = None) -> Tuple[Path, Path]:
    """Writes `.gbnf` grammar files into `fritshield_sniper/grammars/`."""
    target_dir = Path(out_dir) if out_dir else GRAMMARS_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    plan_path = target_dir / "fritshield_sniper_v1.gbnf"
    triage_path = target_dir / "fritshield_triage_v1.gbnf"
    plan_path.write_text(build_sniper_plan_gbnf(), encoding="utf-8")
    triage_path.write_text(build_triage_gbnf(), encoding="utf-8")
    return plan_path, triage_path
