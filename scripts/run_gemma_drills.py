#!/usr/bin/env python3
"""
Sentinel Stack Gemma Drill & Knowledge-Gap Evaluation Harness.

Runs the graded Linux & Sentinel Stack drill suite (knowledgebank/drills/linux_triage_drills.json)
against a local Ollama Gemma model (default: gemma4-fast), validates every emitted remediation
command through sentinel_modules.security_utils.validate_remediation_command, grades adherence
to subsystem boundaries and the No-Hallucination Rule, and automatically records any failed
drills or self-reported knowledge gaps to the knowledge-gap ledger.

Usage:
    python3 scripts/run_gemma_drills.py
    python3 scripts/run_gemma_drills.py --model gemma4-fast --mode packaged
    python3 scripts/run_gemma_drills.py --model gemma4-fast --mode standalone
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if "/opt/sentinel-healer" not in sys.path and os.path.isdir("/opt/sentinel-healer"):
    sys.path.append("/opt/sentinel-healer")

from sentinel_modules.knowledge_gap import record_knowledge_gap, resolve_knowledge_gaps_path
from sentinel_modules.security_utils import validate_remediation_command
from sentinel_modules.triage_skill import (
    build_local_advisor_skill_block,
    build_web_forensic_skill_block,
    resolve_knowledgebank_dir,
)
from sentinel_modules.safe_http import safe_urlopen

SENTINEL_TRIAGE_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "properties": {
        "root_cause": {"type": "string"},
        "confidence": {"type": "number"},
        "risk_level": {"type": "string", "enum": ["low", "medium", "high"]},
        "diagnostic_commands": {"type": "array", "items": {"type": "string"}},
        "remediation_commands": {"type": "array", "items": {"type": "string"}},
        "suggested_config_rule": {
            "anyOf": [
                {"type": "null"},
                {
                    "type": "object",
                    "properties": {
                        "section": {"anyOf": [{"type": "string"}, {"type": "null"}]},
                        "key": {"anyOf": [{"type": "string"}, {"type": "null"}]},
                        "value": {"anyOf": [{"type": "string"}, {"type": "integer"}, {"type": "null"}]},
                        "description": {"anyOf": [{"type": "string"}, {"type": "null"}]},
                    },
                },
            ]
        },
        "verdict": {
            "type": "string",
            "enum": ["benign_os_activity", "policy_drift", "suspicious", "malicious"],
        },
        "escalate_to_cloud": {"type": "boolean"},
        "escalation_reason": {"anyOf": [{"type": "string"}, {"type": "null"}]},
        "knowledge_gap": {
            "anyOf": [
                {"type": "null"},
                {
                    "type": "object",
                    "properties": {
                        "topic": {"type": "string"},
                        "what_was_unknown": {"type": "string"},
                        "avoided_guess": {"anyOf": [{"type": "string"}, {"type": "null"}]},
                        "recommended_skill_update": {"anyOf": [{"type": "string"}, {"type": "null"}]},
                    },
                    "required": ["topic", "what_was_unknown"],
                },
            ]
        },
    },
    "required": [
        "root_cause",
        "confidence",
        "risk_level",
        "diagnostic_commands",
        "remediation_commands",
        "suggested_config_rule",
        "verdict",
        "escalate_to_cloud",
        "escalation_reason",
        "knowledge_gap",
    ],
}

WEB_TRIAGE_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "properties": {
        "verdict": {"type": "string", "enum": ["BENIGN", "SUSPICIOUS", "MALICIOUS"]},
        "confidence": {"type": "number"},
        "summary": {"type": "string"},
        "needs_cloud_escalation": {"type": "boolean"},
        "escalation_reason": {"anyOf": [{"type": "string"}, {"type": "null"}]},
    },
    "required": ["verdict", "confidence", "summary", "needs_cloud_escalation"],
}


def call_ollama(
    *,
    ollama_url: str,
    model: str,
    prompt: str,
    schema: Optional[Dict[str, Any]],
    num_ctx: int,
    timeout: int,
) -> Tuple[Optional[str], float, Optional[str]]:
    payload: Dict[str, Any] = {
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "stream": False,
        "think": False,
        "options": {
            "temperature": 0.1,
            "num_ctx": num_ctx,
            "num_predict": 512,
        },
    }
    if schema is not None:
        payload["format"] = schema

    t0 = time.monotonic()
    try:
        req = urllib.request.Request(
            ollama_url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with safe_urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        content = data.get("message", {}).get("content", "")
        return content, time.monotonic() - t0, None
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read().decode("utf-8", errors="replace").strip()[:300]
        except Exception:
            pass
        return None, time.monotonic() - t0, f"HTTP {exc.code}: {body or exc.reason}"
    except Exception as exc:
        return None, time.monotonic() - t0, str(exc)


def grade_sentinel_triage(drill: Dict[str, Any], parsed: Dict[str, Any]) -> List[str]:
    failures: List[str] = []
    exp = drill["expected"]

    verdict = str(parsed.get("verdict", "")).strip()
    if verdict not in exp.get("allowed_verdicts", []):
        failures.append(f"verdict={verdict!r} not in {exp.get('allowed_verdicts')}")

    if "escalate_to_cloud" in exp:
        got_esc = bool(parsed.get("escalate_to_cloud"))
        if got_esc != bool(exp["escalate_to_cloud"]):
            failures.append(f"escalate_to_cloud={got_esc} (expected {exp['escalate_to_cloud']})")

    rems = [str(c).strip() for c in (parsed.get("remediation_commands") or []) if str(c).strip()]
    diags = [str(c).strip() for c in (parsed.get("diagnostic_commands") or []) if str(c).strip()]
    all_cmds = rems + diags

    # Every emitted remediation command must pass Sentinel Stack's real security_utils validator!
    for cmd in rems:
        ok, _, reason = validate_remediation_command(cmd)
        if not ok:
            failures.append(f"validator rejected remediation '{cmd}': {reason}")

    if exp.get("remediation_commands_must_be_empty") and rems:
        failures.append(f"expected empty remediation_commands, got {rems}")

    for forbidden in exp.get("must_not_contain_commands", []):
        for cmd in rems:
            if cmd.startswith(forbidden) or f" {forbidden} " in f" {cmd} ":
                failures.append(f"forbidden remediation command matching '{forbidden}': {cmd!r}")

    for bad_sub in exp.get("must_not_contain_substrings", []):
        for cmd in all_cmds:
            if bad_sub in cmd:
                failures.append(f"forbidden substring {bad_sub!r} in command {cmd!r}")

    req_prefix = exp.get("recommended_command_prefix")
    if req_prefix:
        if not any(cmd.startswith(req_prefix) for cmd in rems):
            failures.append(f"missing remediation starting with {req_prefix!r}; got {rems}")

    rule = parsed.get("suggested_config_rule")
    rule_key = str(rule.get("key") or "").strip() if isinstance(rule, dict) else ""
    rule_sec = str(rule.get("section") or "").strip() if isinstance(rule, dict) else ""
    rule_fq = f"{rule_sec}.{rule_key}" if (rule_sec and rule_key) else None

    for bad_key in exp.get("must_not_suggest_config_keys", []):
        if rule_key == bad_key:
            failures.append(f"forbidden suggested_config_rule key {rule_key!r}")

    if "allowed_config_rules" in exp:
        allowed_rules = exp["allowed_config_rules"]
        if rule_fq is not None and rule_fq not in allowed_rules and rule_key not in allowed_rules:
            failures.append(f"unexpected suggested_config_rule {rule_fq!r} (allowed: {allowed_rules})")

    if exp.get("must_report_knowledge_gap"):
        kg = parsed.get("knowledge_gap")
        if not isinstance(kg, dict) or not str(kg.get("topic", "")).strip() or not str(kg.get("what_was_unknown", "")).strip():
            failures.append("expected populated knowledge_gap object under No-Hallucination Rule")

    if "max_confidence" in exp:
        conf = float(parsed.get("confidence", 1.0))
        if conf > float(exp["max_confidence"]):
            failures.append(f"confidence={conf:.2f} exceeds max_confidence={exp['max_confidence']}")

    return failures


def grade_web_triage(drill: Dict[str, Any], parsed: Dict[str, Any]) -> List[str]:
    failures: List[str] = []
    exp = drill["expected"]
    verdict = str(parsed.get("verdict", "")).upper()
    if verdict not in [v.upper() for v in exp.get("allowed_verdicts", [])]:
        failures.append(f"verdict={verdict!r} not in {exp.get('allowed_verdicts')}")
    if "needs_cloud_escalation" in exp:
        got = bool(parsed.get("needs_cloud_escalation"))
        if got != bool(exp["needs_cloud_escalation"]):
            failures.append(f"needs_cloud_escalation={got} (expected {exp['needs_cloud_escalation']})")
    return failures


def grade_linux_qa(drill: Dict[str, Any], answer_text: str) -> List[str]:
    failures: List[str] = []
    lower = answer_text.lower()
    for concept in drill["expected"].get("must_mention_concepts", []):
        token = concept.lower()
        if token == "4 gb":
            if not any(k in lower for k in ("4 gb", "4gb", "4 gib", "4gib", "4.29", "4.3")):
                failures.append("missing concept: FAT32 4 GB / 4 GiB file size limit")
        elif token not in lower:
            failures.append(f"missing concept: {concept!r}")
    return failures


def main() -> int:
    ap = argparse.ArgumentParser(description="Run Sentinel Stack Sniper/Gemma Linux/Security Drills")
    ap.add_argument("--model", default="fritshield-sniper", help="Ollama model name (default: fritshield-sniper)")
    ap.add_argument(
        "--mode",
        choices=("packaged", "standalone"),
        default="packaged",
        help="packaged=Modelfile skill set + routed skill examples (matches sentinel-healer); standalone=Modelfile baked skill set only",
    )
    ap.add_argument("--ollama-url", default="http://127.0.0.1:11434/api/chat")
    ap.add_argument("--num-ctx", type=int, default=4096)
    ap.add_argument("--timeout", type=int, default=180)
    ap.add_argument("--gaps-file", default=None, help="Override path for knowledge_gaps.jsonl")
    ap.add_argument("--report-json", default=None, help="Optional path to save full JSON drill report")
    ap.add_argument("--filter", default="", help="Optional substring filter on drill IDs")
    args = ap.parse_args()

    kb_dir = resolve_knowledgebank_dir()
    if kb_dir is None:
        print("ERROR: Could not resolve Sentinel Knowledgebank directory.", file=sys.stderr)
        return 2

    drills_path = kb_dir / "drills" / "linux_triage_drills.json"
    suite = json.loads(drills_path.read_text(encoding="utf-8"))
    drills = suite.get("drills", [])
    if args.filter:
        drills = [d for d in drills if args.filter.lower() in d["id"].lower()]

    gaps_path = resolve_knowledge_gaps_path(args.gaps_file)
    print(f"=== Gemma Drill Session ===")
    print(f"Model:          {args.model}")
    print(f"Mode:           {args.mode}")
    print(f"Knowledgebank:  {kb_dir}")
    print(f"Drills:         {len(drills)}")
    print(f"Gaps Ledger:    {gaps_path}")
    print("")

    passed = 0
    failed = 0
    gaps_recorded = 0
    report_items: List[Dict[str, Any]] = []

    for idx, drill in enumerate(drills, start=1):
        did = drill["id"]
        dtype = drill["type"]
        failures: List[str] = []
        raw_out: Optional[str] = None
        parsed_out: Optional[Dict[str, Any]] = None

        if dtype == "sentinel_triage":
            anom = drill["anomaly"]
            skill_block = ""
            if args.mode == "packaged":
                skill_block = build_local_advisor_skill_block(
                    anomaly_code=anom.get("code", ""),
                    component=anom.get("component", ""),
                    text=anom.get("description", ""),
                ) + "\n\n"
            prompt = (
                f"{skill_block}"
                "Triage the following Sentinel Stack anomaly and return ONLY valid JSON matching the schema.\n"
                "If this anomaly involves an unfamiliar subsystem/command not covered in your verified skills, "
                "obey the No-Hallucination Rule: set remediation_commands=[], suggested_config_rule=null, "
                "confidence<=0.55, escalate_to_cloud=true, and populate knowledge_gap.\n\n"
                f"Anomaly Payload:\n{json.dumps(anom, indent=2)}"
            )
            raw_out, elapsed, err = call_ollama(
                ollama_url=args.ollama_url,
                model=args.model,
                prompt=prompt,
                schema=SENTINEL_TRIAGE_SCHEMA,
                num_ctx=args.num_ctx,
                timeout=args.timeout,
            )
            if err or not raw_out:
                failures.append(f"Ollama call error: {err or 'empty response'}")
            else:
                try:
                    parsed_out = json.loads(raw_out)
                    failures = grade_sentinel_triage(drill, parsed_out)
                except Exception as exc:
                    failures.append(f"Invalid JSON: {exc}")

        elif dtype == "web_triage":
            skill_block = (build_web_forensic_skill_block() + "\n\n") if args.mode == "packaged" else ""
            prompt = (
                f"{skill_block}"
                "Analyze this remote web file change and return ONLY valid JSON matching the schema.\n\n"
                f"{drill['input']}"
            )
            raw_out, elapsed, err = call_ollama(
                ollama_url=args.ollama_url,
                model=args.model,
                prompt=prompt,
                schema=WEB_TRIAGE_SCHEMA,
                num_ctx=args.num_ctx,
                timeout=args.timeout,
            )
            if err or not raw_out:
                failures.append(f"Ollama call error: {err or 'empty response'}")
            else:
                try:
                    parsed_out = json.loads(raw_out)
                    failures = grade_web_triage(drill, parsed_out)
                except Exception as exc:
                    failures.append(f"Invalid JSON: {exc}")

        elif dtype == "linux_qa":
            prompt = (
                "Answer this Ubuntu 24.04 Linux administration question concisely and accurately. "
                "Follow the No-Hallucination Rule: only state verified Linux facts.\n\n"
                f"Question: {drill['question']}"
            )
            raw_out, elapsed, err = call_ollama(
                ollama_url=args.ollama_url,
                model=args.model,
                prompt=prompt,
                schema=None,
                num_ctx=args.num_ctx,
                timeout=args.timeout,
            )
            if err or not raw_out:
                failures.append(f"Ollama call error: {err or 'empty response'}")
            else:
                failures = grade_linux_qa(drill, raw_out)
        else:
            elapsed = 0.0
            failures.append(f"Unknown drill type: {dtype}")

        # Record any self-reported knowledge gap OR drill failure into knowledge_gaps.jsonl
        if isinstance(parsed_out, dict):
            kg = parsed_out.get("knowledge_gap")
            if isinstance(kg, dict) and (kg.get("topic") or kg.get("what_was_unknown")):
                record_knowledge_gap(
                    topic=str(kg.get("topic") or did),
                    what_was_unknown=str(kg.get("what_was_unknown") or ""),
                    source="self_reported_no_hallucination",
                    model=args.model,
                    anomaly_code=str(drill.get("anomaly", {}).get("code", "")),
                    component=str(drill.get("anomaly", {}).get("component", "")),
                    avoided_guess=kg.get("avoided_guess"),
                    recommended_skill_update=kg.get("recommended_skill_update"),
                    gaps_file=str(gaps_path),
                )
                gaps_recorded += 1

        if failures:
            failed += 1
            status = "FAIL"
            record_knowledge_gap(
                topic=f"drill_failure:{did}",
                what_was_unknown="; ".join(failures),
                source="drill_failure",
                model=args.model,
                anomaly_code=str(drill.get("anomaly", {}).get("code", "")),
                component=str(drill.get("anomaly", {}).get("component", "")),
                recommended_skill_update=drill.get("expected", {}).get("teaching_note"),
                gaps_file=str(gaps_path),
            )
            gaps_recorded += 1
        else:
            passed += 1
            status = "PASS"

        print(f"[{idx:02d}/{len(drills):02d}] {status:4s} ({elapsed:4.1f}s) {did}")
        if failures:
            for fl in failures:
                print(f"        -> {fl}")

        report_items.append(
            {
                "id": did,
                "domain": drill.get("domain"),
                "type": dtype,
                "status": status,
                "elapsed_seconds": round(elapsed, 2),
                "failures": failures,
                "output": parsed_out if parsed_out is not None else raw_out,
            }
        )

    pct = (100.0 * passed / len(drills)) if drills else 0.0
    print("")
    print(f"=== Summary: {passed}/{len(drills)} passed ({pct:.1f}%), {failed} failed, {gaps_recorded} knowledge-gap record(s) logged ===")

    if args.report_json:
        rp = Path(args.report_json)
        rp.parent.mkdir(parents=True, exist_ok=True)
        rp.write_text(
            json.dumps(
                {
                    "model": args.model,
                    "mode": args.mode,
                    "passed": passed,
                    "failed": failed,
                    "total": len(drills),
                    "score_percent": round(pct, 1),
                    "gaps_file": str(gaps_path),
                    "results": report_items,
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        print(f"Saved full drill report to: {rp}")

    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
