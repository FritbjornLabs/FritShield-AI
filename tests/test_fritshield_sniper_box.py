"""
Unit tests for the boxed-in `fritshield_sniper` custom low-resource LLM package
and default AI wiring across FritShield Unity, hardware profiler, and self_healer.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from client.hardware_profiler import build_tier_profile
from fritshield_sniper import (
    DEFAULT_SNIPER_HOST_MODEL,
    DEFAULT_SNIPER_NODE_MODEL,
)
from fritshield_sniper.dataset_builder import build_datasets
from fritshield_sniper.eval_sniper import run_offline_checks
from fritshield_sniper.grammar import build_sniper_plan_gbnf, build_triage_gbnf
from fritshield_sniper.runtime import SniperRuntime, is_loopback_url
from fritshield_sniper.scope import (
    ALLOWED_SNIPER_OPERATIONS,
    build_capability_manifest,
    compile_compact_sniper_prompt,
    is_out_of_scope_request,
    validate_sniper_plan_json,
)
from fritshield_sniper.train_lora import run_lora_train
from fritshield_unity.ai_router import RECOMMENDED_MODELS, _detect_default_ollama_model
from fritshield_unity.hud_server import UnityRuntime


class TestFritShieldSniperBox(unittest.TestCase):
    def test_compact_modelfiles_use_low_resource_qwen_bases(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        host_mf = (repo_root / "ollama" / "Modelfile.fritshield-sniper").read_text(encoding="utf-8")
        node_mf = (repo_root / "ollama" / "Modelfile.fritshield-sniper-node").read_text(encoding="utf-8")
        self.assertIn("FROM qwen2.5:1.5b", host_mf)
        self.assertIn("PARAMETER num_ctx 4096", host_mf)
        self.assertIn("FROM qwen2.5:0.5b", node_mf)
        self.assertIn("PARAMETER num_ctx 2048", node_mf)
        # Compact prompt budget check (significantly smaller than legacy 20 KB prompt)
        self.assertLess(len(node_mf), 6000)
        self.assertLess(len(host_mf), 10000)

    def test_scope_box_blocks_off_topic_and_dangerous_requests(self) -> None:
        offline = run_offline_checks()
        self.assertTrue(offline["passed"], offline["failures"])

        blocked, _ = is_out_of_scope_request("write me a poem about rain")
        self.assertTrue(blocked)
        blocked_ok, _ = is_out_of_scope_request("attest integrity on node-01")
        self.assertFalse(blocked_ok)

    def test_validator_rejects_disallowed_ops_and_injection(self) -> None:
        ok, _, clean = validate_sniper_plan_json(
            {
                "operation": "attest_integrity",
                "target_node": "node-01",
                "params": {},
                "transport": "hive_c2",
                "abstain": False,
                "rationale": "Attest node-01",
            }
        )
        self.assertTrue(ok)
        self.assertEqual(clean["operation"], "attest_integrity")

        ok_bad, _, _ = validate_sniper_plan_json({"operation": "drop_table", "target_node": "node-01"})
        self.assertFalse(ok_bad)

        ok_shell, _, _ = validate_sniper_plan_json(
            {"operation": "clam_scan", "target_node": "node-01", "params": {"path": "/tmp; rm -rf /"}}
        )
        self.assertFalse(ok_shell)

    def test_gbnf_grammars_contain_all_allowlisted_operations(self) -> None:
        g = build_sniper_plan_gbnf()
        for op in ALLOWED_SNIPER_OPERATIONS:
            self.assertIn(f'\\"{op}\\"', g)
        t = build_triage_gbnf()
        self.assertIn("benign_os_activity", t)
        self.assertIn("unknown_needs_review", t)

    def test_runtime_enforces_loopback_and_supports_llama_server(self) -> None:
        self.assertTrue(is_loopback_url("http://127.0.0.1:8081/v1/chat/completions"))
        self.assertFalse(is_loopback_url("http://198.51.100.10:8081/v1/chat/completions"))

        rt = SniperRuntime(role="node", backend="llama_server")
        # Off-topic request abstains via scope_guard without touching network
        off = rt.infer_sniper_plan("what is the capital of France?", target_node="node-01")
        self.assertTrue(off["ok"])
        self.assertEqual(off["backend"], "scope_guard")
        self.assertEqual(off["plan"]["operation"], "abstain")
        self.assertTrue(off["plan"]["abstain"])

        # Mocked llama-server JSON response
        fake_resp = {
            "choices": [
                {
                    "message": {
                        "content": json.dumps(
                            {
                                "schema": "fritshield_sniper_v1",
                                "operation": "sniper_telemetry_probe",
                                "target_node": "node-01",
                                "params": {},
                                "transport": "hive_task",
                                "abstain": False,
                                "rationale": "Probe node-01",
                            }
                        )
                    }
                }
            ]
        }
        with mock.patch("fritshield_sniper.runtime._http_post_json", return_value=fake_resp):
            res = rt.infer_sniper_plan("probe telemetry on node-01", target_node="node-01")
        self.assertTrue(res["ok"])
        self.assertEqual(res["backend"], "llama_server")
        self.assertEqual(res["plan"]["operation"], "sniper_telemetry_probe")

    def test_dataset_builder_and_lora_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            summary = build_datasets(out_dir=Path(tmp), mode="sniper_node")
            self.assertGreaterEqual(summary["total_count"], 25)
            self.assertGreater(summary["train_count"], 0)
            self.assertGreater(summary["eval_count"], 0)

            dry = run_lora_train(
                base_model="Qwen/Qwen2.5-0.5B-Instruct",
                dataset_path=Path(summary["train_path"]),
                out_dir=Path(tmp) / "artifacts",
                dry_run=True,
            )
            self.assertEqual(dry["status"], "dry_run_ok")
            self.assertEqual(dry["plan"]["samples"], summary["train_count"])

    def test_sniper_is_default_ai_while_preserving_existing_models(self) -> None:
        self.assertEqual(_detect_default_ollama_model(role="host", tier_path="/nonexistent"), DEFAULT_SNIPER_HOST_MODEL)
        self.assertEqual(_detect_default_ollama_model(role="node", tier_path="/nonexistent"), DEFAULT_SNIPER_NODE_MODEL)

        rec_ids = [m["id"] for m in RECOMMENDED_MODELS]
        self.assertEqual(rec_ids[0], DEFAULT_SNIPER_NODE_MODEL)
        self.assertEqual(rec_ids[1], DEFAULT_SNIPER_HOST_MODEL)
        # All legacy/optional models remain selectable
        for legacy in ("qwen2.5:0.5b", "qwen2.5:1.5b", "gemma4-fast", "gemma4-smart"):
            self.assertIn(legacy, rec_ids)

        # Hardware profiler tiers default to Sniper profiles
        t1_low = build_tier_profile(1, arch="x86_64", cpu_cores=2, ram_gb=4.0, vram_gb=0.0)
        t2 = build_tier_profile(2, arch="x86_64", cpu_cores=4, ram_gb=8.0, vram_gb=0.0)
        t3_16g = build_tier_profile(3, arch="x86_64", cpu_cores=8, ram_gb=16.0, vram_gb=0.0)
        self.assertEqual(t1_low["model"], DEFAULT_SNIPER_NODE_MODEL)
        self.assertEqual(t2["model"], DEFAULT_SNIPER_HOST_MODEL)
        self.assertEqual(t3_16g["model"], DEFAULT_SNIPER_HOST_MODEL)

        # UnityRuntime defaults to Sniper and abstains on off-topic prompt
        with tempfile.TemporaryDirectory() as tmp:
            rt = UnityRuntime(role="host", sandbox_mode=True, state_dir=Path(tmp))
            try:
                self.assertEqual(rt.ai_router.ollama_model, DEFAULT_SNIPER_HOST_MODEL)
                plan = rt.sniper.plan("write me a poem about cats", target_node="node-01")
                self.assertFalse(plan["ok"])
                self.assertTrue(plan["abstain"])
                self.assertEqual(plan["operation"], "abstain")
            finally:
                rt.telemetry.stop()

    def test_capability_manifest_and_compact_prompt(self) -> None:
        manifest = build_capability_manifest()
        self.assertEqual(manifest["schema"], "fritshield_sniper_v1")
        self.assertIn("abstain", manifest["allowed_operations"])
        prompt = compile_compact_sniper_prompt(mode="sniper_node")
        self.assertIn("SNIPER DOCTRINE", prompt)
        self.assertIn("FritShield Sniper", prompt)

    def test_updater_unit_optional_paths_and_telemetry_chat_alert_forwarding(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        upd = (repo_root / "systemd" / "fritshield-updater.service").read_text(encoding="utf-8")
        self.assertIn("-/var/lib/fritshield", upd)

        from fritshield_unity.telemetry import UnityTelemetryCollector

        forwarded: list = []
        fake_events = [
            {"ts": 100.0, "unit": "fritshield-updater.service", "severity": "alert", "message": "status=226/NAMESPACE"},
            {"ts": 101.0, "unit": "sentinel-healer.service", "severity": "info", "message": "heartbeat ok"},
        ]
        with mock.patch("fritshield_unity.telemetry.read_recent_journal_events", return_value=fake_events), \
             mock.patch("fritshield_unity.telemetry._read_systemd_services", return_value=[]), \
             mock.patch("fritshield_unity.telemetry._read_failed_units", return_value=[]), \
             mock.patch("fritshield_unity.telemetry._read_top_processes", return_value=[]), \
             mock.patch("fritshield_unity.telemetry._probe_ollama_loopback", return_value={"reachable": False, "models": []}):
            tc = UnityTelemetryCollector(role="host", sandbox_mode=True, on_alert_event=forwarded.append)
            # Second poll within 300s must deduplicate the same alert
            tc.sample_once(include_slow=True)
        self.assertEqual(len(forwarded), 1)
        self.assertEqual(forwarded[0]["unit"], "fritshield-updater.service")


if __name__ == "__main__":
    unittest.main()
