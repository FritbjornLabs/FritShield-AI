#!/usr/bin/env python3
"""
Sentinel Stack — Gemma Knowledge-Gap Distillation & Self-Healing Trainer CLI.

Scoops recorded Gemma knowledge gaps from system & user ledgers, routes them to the
matching Knowledgebank skill packs, and supports:
  - Inspecting deduplicated gaps (`--inspect`, default)
  - Generating an escalation handoff packet for Antigravity / OpenCode / Operator (`--escalate agent`)
  - Escalating to Cloud Gemini (`gemini-flash-lite-latest`) to draft validator-checked skill patches (`--escalate cloud`)
  - Applying validated patches (`--apply`), recompiling Modelfiles, rebuilding local Ollama
    Gemma profiles (`--rebuild-ollama`), running the graded drill suite (`--run-drills`),
    and archiving closed gaps (`--archive-gaps`).

Examples:
    python3 scripts/train_gemma_from_gaps.py
    python3 scripts/train_gemma_from_gaps.py --escalate agent
    python3 scripts/train_gemma_from_gaps.py --escalate cloud
    python3 scripts/train_gemma_from_gaps.py --escalate cloud --apply --rebuild-ollama --run-drills
    python3 scripts/train_gemma_from_gaps.py --rebuild-ollama --run-drills --archive-gaps
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import List

REPO_ROOT = Path(__file__).resolve().parent.parent


def _reexec_in_sentinel_venv() -> None:
    """Re-launch under a Sentinel venv when google-genai is missing (e.g. system python3
    invoked from Sentinel Console). No-op when the SDK is importable or no venv exists."""
    if os.environ.get("SENTINEL_TRAINER_REEXEC") == "1":
        return
    try:
        import google.genai  # noqa: F401
        return
    except Exception:
        pass
    for candidate in (
        Path("/opt/sentinel-healer/venv/bin/python"),
        REPO_ROOT / "website-sentinel-agent" / "venv" / "bin" / "python",
    ):
        if candidate.is_file() and os.access(candidate, os.X_OK) and str(candidate) != sys.executable:
            os.environ["SENTINEL_TRAINER_REEXEC"] = "1"
            try:
                os.execv(str(candidate), [str(candidate), str(Path(__file__).resolve()), *sys.argv[1:]])
            except OSError:
                continue


if __name__ == "__main__":
    _reexec_in_sentinel_venv()
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if "/opt/sentinel-healer" not in sys.path and os.path.isdir("/opt/sentinel-healer"):
    sys.path.append("/opt/sentinel-healer")

from sentinel_modules.knowledge_trainer import (
    apply_validated_skill_patches,
    archive_resolved_gaps,
    build_agent_escalation_packet,
    default_gap_ledger_paths,
    read_bridge_daemon_gaps,
    scoop_knowledge_gaps,
    synthesize_cloud_skill_patches,
)
from sentinel_modules.triage_skill import resolve_knowledgebank_dir


def rebuild_ollama_profiles(repo_root: Path) -> bool:
    """Compiles Modelfiles from knowledgebank/skills/*.json and updates local Ollama Gemma profiles."""
    build_script = repo_root / "scripts" / "build_gemma_modelfiles.py"
    rc = subprocess.run([sys.executable, str(build_script)], check=False).returncode
    if rc != 0:
        print(f"[ERR] Failed to compile Ollama Modelfiles (exit {rc}).", file=sys.stderr)
        return False

    installed = ""
    try:
        res = subprocess.run(["ollama", "list"], capture_output=True, text=True, timeout=15, check=False)
        if res.returncode == 0:
            installed = res.stdout
    except Exception as exc:
        print(f"[WARN] Could not query ollama list: {exc}", file=sys.stderr)
        return False

    ok_all = True
    for profile, base_tag, mf_name in (
        ("fritshield-sniper", "qwen2.5:1.5b", "Modelfile.fritshield-sniper"),
        ("fritshield-sniper-node", "qwen2.5:0.5b", "Modelfile.fritshield-sniper-node"),
        ("gemma4-fast", "gemma4:e2b", "Modelfile.gemma4-fast"),
        ("gemma4-smart", "gemma4:e4b", "Modelfile.gemma4-smart"),
    ):
        mf_path = repo_root / "ollama" / mf_name
        if not mf_path.is_file():
            continue
        if base_tag not in installed:
            print(f"[SKIP] Base Ollama model '{base_tag}' not installed; skipping {profile}.")
            continue
        print(f"[*] Rebuilding local Ollama profile '{profile}' from {mf_path}...")
        r = subprocess.run(["ollama", "create", profile, "-f", str(mf_path)], check=False)
        if r.returncode != 0:
            print(f"[ERR] Failed to rebuild Ollama profile '{profile}' (exit {r.returncode}).", file=sys.stderr)
            ok_all = False
        else:
            print(f"[OK] Rebuilt Ollama profile '{profile}'.")
    return ok_all


def main() -> int:
    ap = argparse.ArgumentParser(description="Scoop Gemma knowledge gaps and self-heal Sentinel Knowledgebank")
    ap.add_argument("--gaps-file", action="append", default=None, help="Explicit knowledge_gaps.jsonl path (repeatable)")
    ap.add_argument("--include-benchmark-gaps", action="store_true", help="Include intentional ZFS/eBPF no-hallucination benchmark gaps")
    ap.add_argument("--escalate", choices=("none", "agent", "cloud"), default="none", help="Escalate unresolved gaps to 'agent' (handoff packet) or 'cloud' (Gemini/Claude/OpenAI)")
    ap.add_argument("--cloud-provider", choices=("gemini", "claude", "openai", "auto"), default="gemini", help="Cloud provider for --escalate cloud (default: gemini; 'auto' cascades across configured Gemini/Claude/OpenAI keys)")
    ap.add_argument("--cloud-model", default="gemini-flash-lite-latest", help="Cloud model for --escalate cloud (default: gemini-flash-lite-latest)")
    ap.add_argument("--apply", action="store_true", help="Apply validated cloud patches into knowledgebank/skills/*.json")
    ap.add_argument("--build-sniper-dataset", action="store_true", help="Rebuild Sniper SFT dataset from 3-Class Command Atlas, Drills, and daily HUD chat digest")
    ap.add_argument("--rebuild-ollama", action="store_true", help="Compile Modelfiles, refresh Sniper SFT dataset, and rebuild local Ollama Sniper & Gemma profiles")
    ap.add_argument("--run-drills", action="store_true", help="Run scripts/run_gemma_drills.py after training/rebuild")
    ap.add_argument("--drill-model", default="fritshield-sniper", help="Ollama model to evaluate with --run-drills (default: fritshield-sniper)")
    ap.add_argument("--archive-gaps", action="store_true", help="Archive processed entries into knowledge_gaps.resolved.jsonl")
    ap.add_argument("--out-dir", default=str(Path("~/.local/state/sentinel-healer").expanduser()), help="Directory for escalation/proposal outputs")
    ap.add_argument("--json", action="store_true", dest="json_output", help="Emit JSON summary to stdout")
    args = ap.parse_args()

    kb_dir = REPO_ROOT / "knowledgebank"
    if not kb_dir.is_dir():
        kb_dir = resolve_knowledgebank_dir() or kb_dir

    explicit_paths = [Path(p).expanduser() for p in args.gaps_file] if args.gaps_file else None
    ledger_paths: List[Path] = explicit_paths if explicit_paths is not None else default_gap_ledger_paths()
    bridge_path: Path | None = None
    if explicit_paths is None and Path("/var/lib/sentinel-healer/knowledge_gaps.jsonl") not in ledger_paths:
        bridge_path, _ = read_bridge_daemon_gaps()

    gaps = scoop_knowledge_gaps(
        explicit_paths,
        include_benchmark_gaps=args.include_benchmark_gaps,
        kb_dir=kb_dir,
    )

    scanned_labels = [str(p) for p in ledger_paths]
    if bridge_path is not None:
        scanned_labels.append(f"{bridge_path} (read-only daemon bridge)")

    summary = {
        "ledgers_scanned": scanned_labels,
        "unique_gaps": len(gaps),
        "gaps": gaps,
    }

    if not args.json_output:
        print("=== Sentinel Stack Gemma Knowledge-Gap Trainer ===")
        print(f"Ledgers scanned: {', '.join(scanned_labels) or '(none)'}")
        print(f"Unique gaps:     {len(gaps)}")
        for idx, g in enumerate(gaps, start=1):
            print(
                f"  [{idx:02d}] ({g['count']}x) [{g['source']}] {g['anomaly_code'] or 'N/A'} -> "
                f"skills/{g['target_skill']}.json | {g['topic']}"
            )
            fleet_bits = []
            if g.get("source_nodes"):
                fleet_bits.append(f"nodes={','.join(str(n) for n in g['source_nodes'][:6])}")
            if g.get("hardware_tiers"):
                fleet_bits.append(f"tiers={','.join(str(t) for t in g['hardware_tiers'][:4])}")
            if g.get("models"):
                fleet_bits.append(f"models={','.join(str(m) for m in g['models'][:4])}")
            if fleet_bits:
                print(f"       Fleet:   {' | '.join(fleet_bits)}")
            if g.get("what_was_unknown"):
                print(f"       Unknown: {g['what_was_unknown'][:180]}")

    out_dir = Path(args.out_dir).expanduser()
    out_dir.mkdir(parents=True, exist_ok=True)

    if args.escalate == "agent":
        packet = build_agent_escalation_packet(gaps, kb_dir=kb_dir)
        json_out = out_dir / "knowledge_gap_handoff.json"
        md_out = out_dir / "knowledge_gap_handoff.md"
        json_out.write_text(json.dumps(packet, indent=2) + "\n", encoding="utf-8")
        md_out.write_text(packet["handoff_markdown"], encoding="utf-8")
        summary["agent_handoff"] = {"json": str(json_out), "markdown": str(md_out)}
        if not args.json_output:
            print(f"\n[OK] Wrote Agent escalation handoff packet:\n  - {md_out}\n  - {json_out}")

    elif args.escalate == "cloud":
        cloud_res = synthesize_cloud_skill_patches(
            gaps,
            kb_dir,
            model=args.cloud_model,
            provider=args.cloud_provider,
        )
        proposal_path = out_dir / "cloud_skill_patch_proposal.json"
        proposal_path.write_text(json.dumps(cloud_res, indent=2) + "\n", encoding="utf-8")
        summary["cloud_synthesis"] = {
            "ok": cloud_res.get("ok"),
            "model": cloud_res.get("model"),
            "valid_count": len(cloud_res.get("valid_patches", [])),
            "rejected_count": len(cloud_res.get("rejected_patches", [])),
            "proposal_file": str(proposal_path),
            "error": cloud_res.get("error"),
        }
        if not args.json_output:
            if not cloud_res.get("ok"):
                print(f"\n[ERR] Cloud synthesis failed: {cloud_res.get('error')}", file=sys.stderr)
            else:
                print(
                    f"\n[OK] Cloud Gemini ({args.cloud_model}) drafted "
                    f"{len(cloud_res['valid_patches'])} valid patch(es), "
                    f"{len(cloud_res['rejected_patches'])} rejected -> {proposal_path}"
                )
        if args.apply and cloud_res.get("valid_patches"):
            apply_res = apply_validated_skill_patches(cloud_res["valid_patches"], kb_dir, dry_run=False)
            summary["apply_result"] = apply_res
            if not args.json_output:
                print(f"[OK] Applied {len(apply_res['applied'])} validated skill patch(es) to {kb_dir}/skills/.")

    exit_code = 0
    if args.build_sniper_dataset or args.rebuild_ollama:
        try:
            from fritshield_sniper.dataset_builder import build_datasets

            ds_out = out_dir / "sniper_datasets"
            ds_summary = build_datasets(out_dir=ds_out, mode="sniper_host")
            summary["sniper_dataset"] = ds_summary
            if not args.json_output:
                print(
                    f"[OK] Built Sniper SFT dataset ({ds_summary['total_count']} examples, "
                    f"{ds_summary['chat_digest_ingested']} from daily HUD chat) -> {ds_out}"
                )
        except Exception as exc:
            print(f"[WARN] Could not rebuild Sniper SFT dataset: {exc}", file=sys.stderr)

    if args.rebuild_ollama:
        if not rebuild_ollama_profiles(REPO_ROOT):
            exit_code = 1

    if args.run_drills:
        drills_script = REPO_ROOT / "scripts" / "run_gemma_drills.py"
        report_path = out_dir / "latest_drill_report.json"
        drill_gaps = out_dir / "latest_drill_gaps.jsonl"
        if drill_gaps.exists():
            drill_gaps.unlink()
        rc = subprocess.run(
            [
                sys.executable,
                str(drills_script),
                "--model",
                args.drill_model,
                "--mode",
                "packaged",
                "--gaps-file",
                str(drill_gaps),
                "--report-json",
                str(report_path),
            ],
            check=False,
        ).returncode
        summary["drills"] = {"exit_code": rc, "report": str(report_path)}
        if rc != 0:
            exit_code = rc

    if args.archive_gaps and ledger_paths:
        arch = archive_resolved_gaps(ledger_paths, keep_benchmark_gaps=False)
        summary["archive"] = arch
        if not args.json_output:
            print(
                f"[OK] Archived {arch['archived_count']} knowledge-gap record(s) "
                f"from {len(arch['ledgers_updated'])} ledger(s)."
            )
            if bridge_path is not None and os.geteuid() != 0:
                print(
                    "[INFO] Root daemon gaps from the bridge snapshot require root privileges to archive: "
                    f"pkexec {sys.executable} {Path(__file__).resolve()} --archive-gaps"
                )

    if args.json_output:
        print(json.dumps(summary, indent=2))

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
