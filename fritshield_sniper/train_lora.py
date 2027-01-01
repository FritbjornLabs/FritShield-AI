#!/usr/bin/env python3
"""
Reproducible LoRA / QLoRA Fine-Tune & GGUF Export Pipeline for FritShield Sniper AI.

Specializes a tiny open-weight base model (`Qwen/Qwen2.5-0.5B-Instruct` or
`Qwen/Qwen2.5-1.5B-Instruct`) exclusively on FritShield's curated dataset
(`sniper_train.jsonl`) so domain rules, JSON schemas, and out-of-scope abstention
are baked directly into compact weights (~380 MB Q4_K_M GGUF for 0.5B, ~950 MB for 1.5B).

Can run on:
- Any modest GPU (6-8 GB+ VRAM for fast QLoRA), OR
- CPU-only (slower, works with `--cpu` on 16 GB+ RAM for 0.5B).

After training + merging, export to GGUF for standalone `llama-server` (zero Ollama
overhead) or import into Ollama with `ollama create fritshield-sniper -f ...`.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List

DEFAULT_BASE_05B = "Qwen/Qwen2.5-0.5B-Instruct"
DEFAULT_BASE_15B = "Qwen/Qwen2.5-1.5B-Instruct"

# Immutable upstream Hugging Face commit hashes for supply-chain pinning
PINNED_BASE_REVISIONS: Dict[str, str] = {
    DEFAULT_BASE_05B: "7ae557604adf67be50417f59c2c2f167def9a775",
    DEFAULT_BASE_15B: "989aa7980e4cf806f80c7fef2b1adb7bc71aa306",
}


def _check_training_deps() -> List[str]:
    missing: List[str] = []
    for pkg in ("torch", "transformers", "peft", "datasets"):
        try:
            __import__(pkg)
        except ImportError:
            missing.append(pkg)
    return missing


def print_gguf_export_instructions(merged_dir: Path, tag: str) -> None:
    gguf_f16 = merged_dir.parent / f"{tag}-f16.gguf"
    gguf_q4 = merged_dir.parent / f"{tag}-q4_k_m.gguf"
    print("\n=== Next Step: Convert Merged HF Weights -> Quantized GGUF ===")
    print(f"1) Convert to F16 GGUF (using llama.cpp):")
    print(f"   python3 /path/to/llama.cpp/convert_hf_to_gguf.py {merged_dir} --outfile {gguf_f16} --outtype f16")
    print(f"2) Quantize to ultra-light Q4_K_M (~380 MB for 0.5B / ~950 MB for 1.5B):")
    print(f"   llama-quantize {gguf_f16} {gguf_q4} Q4_K_M")
    print(f"3) Run standalone with zero Ollama overhead (strict GBNF grammar):")
    print(f"   llama-server -m {gguf_q4} --host 127.0.0.1 --port 8081 -c 2048 -t 4")
    print(f"   # Or import into Ollama:")
    print(f"   #   FROM {gguf_q4} -> ollama create {tag} -f Modelfile.custom")


def run_lora_train(
    *,
    base_model: str,
    dataset_path: Path,
    out_dir: Path,
    epochs: int = 3,
    lora_r: int = 8,
    lr: float = 2e-4,
    cpu_only: bool = False,
    dry_run: bool = False,
    revision: str = "",
    max_steps: int = -1,
) -> Dict[str, Any]:
    if not dataset_path.is_file():
        from .dataset_builder import build_datasets

        build_datasets(out_dir=dataset_path.parent)
    if not dataset_path.is_file():
        raise FileNotFoundError(
            f"Dataset not found at {dataset_path}. Run `python3 -m fritshield_sniper.dataset_builder` first."
        )

    rows = [
        json.loads(line)
        for line in dataset_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    resolved_rev = (
        revision
        or os.environ.get("FRITSHIELD_SNIPER_BASE_REVISION", "")
        or PINNED_BASE_REVISIONS.get(base_model, "")
    ).strip()
    plan = {
        "base_model": base_model,
        "revision": resolved_rev,
        "dataset_path": str(dataset_path),
        "samples": len(rows),
        "epochs": epochs,
        "max_steps": max_steps,
        "lora_r": lora_r,
        "learning_rate": lr,
        "cpu_only": cpu_only,
        "out_dir": str(out_dir),
    }
    if dry_run:
        return {"status": "dry_run_ok", "plan": plan}

    revision = resolved_rev
    if not revision:
        raise RuntimeError(
            "A pinned Hugging Face revision (commit hash) is required for training. "
            "Pass --revision <commit> or set FRITSHIELD_SNIPER_BASE_REVISION."
        )

    missing = _check_training_deps()
    if missing:
        raise RuntimeError(
            "Missing optional LoRA training packages: "
            + ", ".join(missing)
            + ". Install in an isolated venv with:\n"
            "  pip install torch transformers peft datasets accelerate"
        )

    import torch
    from datasets import Dataset
    from peft import LoraConfig, get_peft_model
    from transformers import AutoModelForCausalLM, AutoTokenizer, DataCollatorForLanguageModeling, Trainer, TrainingArguments

    out_dir.mkdir(parents=True, exist_ok=True)
    tokenizer = AutoTokenizer.from_pretrained(base_model, revision=revision, trust_remote_code=False)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    dtype = torch.float32 if cpu_only else (torch.bfloat16 if torch.cuda.is_available() else torch.float32)
    model = AutoModelForCausalLM.from_pretrained(
        base_model,
        revision=revision,
        dtype=dtype,
        device_map="cpu" if cpu_only else "auto",
        trust_remote_code=False,
    )

    lora_cfg = LoraConfig(
        r=lora_r,
        lora_alpha=lora_r * 2,
        lora_dropout=0.05,
        bias="none",
        task_type="CAUSAL_LM",
        target_modules=["q_proj", "k_proj", "v_proj", "o_proj"],
    )
    model = get_peft_model(model, lora_cfg)

    def _format_row(example: Dict[str, Any]) -> Dict[str, Any]:
        text = tokenizer.apply_chat_template(
            example["messages"],
            tokenize=False,
            add_generation_prompt=False,
        )
        toks = tokenizer(text, truncation=True, max_length=1536)
        toks["labels"] = list(toks["input_ids"])
        return toks

    ds = Dataset.from_list(rows).map(_format_row, remove_columns=list(rows[0].keys()))
    train_args = TrainingArguments(
        output_dir=str(out_dir / "checkpoints"),
        num_train_epochs=epochs,
        max_steps=max_steps,
        per_device_train_batch_size=1,
        gradient_accumulation_steps=4,
        learning_rate=lr,
        logging_steps=5,
        save_strategy="no" if max_steps > 0 else "epoch",
        use_cpu=cpu_only,
        report_to="none",
    )
    trainer = Trainer(
        model=model,
        args=train_args,
        train_dataset=ds,
        data_collator=DataCollatorForLanguageModeling(tokenizer=tokenizer, mlm=False),
    )
    train_out = trainer.train()

    adapter_dir = out_dir / "lora_adapter"
    merged_dir = out_dir / "merged_hf"
    model.save_pretrained(str(adapter_dir))
    merged = model.merge_and_unload()
    merged.save_pretrained(str(merged_dir))
    tokenizer.save_pretrained(str(merged_dir))

    manifest_out = {
        "status": "trained_and_merged",
        "base_model": base_model,
        "revision": revision,
        "adapter_dir": str(adapter_dir),
        "merged_dir": str(merged_dir),
        "samples": len(rows),
        "global_step": int(getattr(train_out, "global_step", 0)),
        "training_loss": round(float(getattr(train_out, "training_loss", 0.0)), 5),
    }
    (out_dir / "training_manifest.json").write_text(json.dumps(manifest_out, indent=2) + "\n", encoding="utf-8")

    tag = "fritshield-sniper-node" if "0.5B" in base_model else "fritshield-sniper"
    print_gguf_export_instructions(merged_dir, tag)
    return manifest_out


def main() -> int:
    ap = argparse.ArgumentParser(description="LoRA fine-tune FritShield Sniper (0.5B or 1.5B) for GGUF export.")
    ap.add_argument("--size", choices=("0.5b", "1.5b"), default="0.5b", help="Base model size.")
    ap.add_argument("--base", default="", help="Optional explicit HuggingFace model ID.")
    ap.add_argument("--dataset", default=str(Path(__file__).resolve().parent / "data" / "sniper_train.jsonl"))
    ap.add_argument("--out", default=str(Path(__file__).resolve().parent / "artifacts"))
    ap.add_argument("--epochs", type=int, default=3)
    ap.add_argument("--max-steps", type=int, default=-1, help="Optional cap on optimizer steps (e.g. 20 for quick daily incremental or CPU smoke run).")
    ap.add_argument("--lora-r", type=int, default=8)
    ap.add_argument("--lr", type=float, default=2e-4)
    ap.add_argument("--revision", default="", help="Pinned HuggingFace commit hash of the base model (defaults to PINNED_BASE_REVISIONS).")
    ap.add_argument("--cpu", action="store_true", help="Force CPU-only training.")
    ap.add_argument("--dry-run", action="store_true", help="Validate dataset & print training plan without loading torch.")
    args = ap.parse_args()

    base = args.base.strip() or (DEFAULT_BASE_05B if args.size == "0.5b" else DEFAULT_BASE_15B)
    try:
        res = run_lora_train(
            base_model=base,
            dataset_path=Path(args.dataset),
            out_dir=Path(args.out),
            epochs=args.epochs,
            lora_r=args.lora_r,
            lr=args.lr,
            cpu_only=args.cpu,
            dry_run=args.dry_run,
            revision=args.revision,
            max_steps=args.max_steps,
        )
        print(json.dumps(res, indent=2))
        return 0
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
