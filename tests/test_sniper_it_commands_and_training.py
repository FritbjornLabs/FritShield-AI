"""
Tests for Sniper 3-Class IT & FritShield Command Co-Pilot, HUD auto-run vs 1-click
Approval Card routing, privacy-scrubbed daily chat digestion, and SFT dataset building.
"""

from __future__ import annotations

import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fritshield_sniper.dataset_builder import build_datasets
from fritshield_sniper.scope import is_out_of_scope_request
from fritshield_sniper.train_lora import DEFAULT_BASE_05B, PINNED_BASE_REVISIONS, run_lora_train
from fritshield_unity.hud_server import UnityRuntime
from sentinel_modules.bashcraft import (
    craft_command_proposal,
    load_bashcraft_linux_atlas,
    sniper_ollama_command_crafter,
)
from sentinel_modules.sniper_digest import (
    load_sniper_chat_digest,
    record_sniper_chat_interaction,
    scrub_training_text,
)


class TestSniperITCommandsAndTraining(unittest.TestCase):
    def test_three_class_command_atlas_covers_specialized_hybrid_and_linux(self) -> None:
        atlas = load_bashcraft_linux_atlas()
        self.assertGreaterEqual(len(atlas), 40)
        by_class = {"specialized": 0, "hybrid": 0, "linux": 0}
        for item in atlas:
            cls = item.get("class")
            self.assertIn(cls, by_class)
            by_class[cls] += 1
            self.assertTrue(isinstance(item.get("argv"), list) and len(item["argv"]) >= 1)
            cmd_low = str(item.get("command") or "").lower()
            for forbidden in ("release.sh", "sync-all-repos.py", "mirror_sftp.py", "git push"):
                self.assertNotIn(forbidden, cmd_low)

        self.assertGreaterEqual(by_class["specialized"], 8)
        self.assertGreaterEqual(by_class["hybrid"], 10)
        self.assertGreaterEqual(by_class["linux"], 20)

        # Verify representative matches across all 3 classes
        c_spec = craft_command_proposal("show pending sentinel healer advice")
        self.assertTrue(c_spec["ok"])
        self.assertEqual(c_spec["proposal"]["command_class"], "specialized")
        self.assertEqual(c_spec["proposal"]["tool_id"], "sentinel_advice")

        c_hyb = craft_command_proposal("show fritnet host hive service logs")
        self.assertTrue(c_hyb["ok"])
        self.assertEqual(c_hyb["proposal"]["command_class"], "hybrid")
        self.assertEqual(c_hyb["proposal"]["tool_id"], "hive_journal")

        c_lin = craft_command_proposal("what folders are eating space in /var/log")
        self.assertTrue(c_lin["ok"])
        self.assertEqual(c_lin["proposal"]["command_class"], "linux")
        self.assertEqual(c_lin["proposal"]["tool_id"], "var_log_disk_hogs")
        self.assertFalse(c_lin["proposal"]["mutating"])

    def test_hud_chat_autoruns_readonly_and_stages_approval_for_mutating_while_denying_offtopic(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rt = UnityRuntime(role="host", sandbox_mode=True, state_dir=Path(tmp))
            try:
                # 1. Off-topic non-IT requests are politely refused
                poem = rt.ai_router.handle_request("write me a poem about autumn leaves")
                self.assertTrue(poem["ok"])
                self.assertEqual(poem["intent"], "abstain")
                self.assertTrue(poem.get("abstained"))

                # 2. Legitimate Linux IT sysadmin read-only diagnostic auto-runs in HUD
                ro = rt.ai_router.handle_request("what folders are eating space in /var/log")
                self.assertTrue(ro["ok"], ro)
                self.assertEqual(ro["intent"], "skill_executed")
                self.assertIn("du -xh --max-depth=1 /var/log", ro["execution"]["output"])
                self.assertIn("[LINUX]", ro["reply"])

                lsblk_res = rt.ai_router.handle_request("list block devices and uuids with lsblk")
                self.assertTrue(lsblk_res["ok"])
                self.assertEqual(lsblk_res["intent"], "skill_executed")
                self.assertEqual(lsblk_res["crafted_proposal"]["tool_id"], "lsblk_drives")

                # 3. Mutating / privileged Linux or FritShield command stages 1-click HUD Approval Card
                vac = rt.ai_router.handle_request("vacuum systemd journal logs older than 7 days")
                self.assertTrue(vac["ok"], vac)
                self.assertEqual(vac["intent"], "approval_required")
                self.assertEqual(vac["approval"]["skill_id"], "bashcraft_exec")
                self.assertIn("journalctl --vacuum-time=7d", vac["approval"]["command_preview"])
                self.assertIn("Rollback:", vac["reply"])

                # 4. Slash shortcut /craft works directly
                sl = rt.ai_router.handle_request("/craft check dns resolver status")
                self.assertTrue(sl["ok"])
                self.assertEqual(sl["intent"], "skill_executed")
                self.assertEqual(sl["crafted_proposal"]["tool_id"], "dns_resolver_check")

                # 5. Remote Sniper planner maps Linux IT request to craft_command / bashcraft_tool instead of abstaining
                snp = rt.sniper.plan("show open network files and sockets with lsof", target_node="host")
                self.assertTrue(snp["ok"])
                self.assertFalse(snp["abstain"])
                self.assertEqual(snp["operation"], "craft_command")
            finally:
                rt.telemetry.stop()

    def test_sniper_ollama_custom_command_crafter_and_guardrails(self) -> None:
        class _FakeResp:
            def __init__(self, body_obj: dict) -> None:
                self._raw = json.dumps(body_obj).encode("utf-8")

            def read(self, _n: int = -1) -> bytes:
                return self._raw

            def __enter__(self) -> "_FakeResp":
                return self

            def __exit__(self, *args: object) -> None:
                return None

        good_llm = {
            "message": {
                "content": json.dumps(
                    {
                        "command_class": "linux",
                        "command_preview": "timedatectl status",
                        "argv": ["timedatectl", "status"],
                        "risk_level": "low",
                        "mutating": False,
                        "explanation": "Inspect system clock, NTP sync, and timezone settings.",
                        "flags_explained": {"status": "Show current time synchronization status"},
                        "rollback_plan": "Read-only check; no rollback needed.",
                    }
                )
            }
        }
        with mock.patch("urllib.request.OpenerDirector.open", return_value=_FakeResp(good_llm)):
            res = sniper_ollama_command_crafter("give me a command to check ntp clock sync with timedatectl")
        self.assertIsNotNone(res)
        assert res is not None
        self.assertEqual(res["command_preview"], "timedatectl status")
        # Custom LLM-crafted commands always require 1-click operator approval
        self.assertTrue(res["mutating"])

        bad_llm = {
            "message": {
                "content": json.dumps(
                    {
                        "command_class": "linux",
                        "command_preview": "git push origin main",
                        "argv": ["git", "push", "origin", "main"],
                    }
                )
            }
        }
        with mock.patch("urllib.request.OpenerDirector.open", return_value=_FakeResp(bad_llm)):
            blocked = sniper_ollama_command_crafter("push repo")
        self.assertIsNone(blocked)

    def test_privacy_scrubbed_chat_digest_and_dataset_builder_ingestion(self) -> None:
        # Verify PII & path & non-RFC-5737 IP scrubbing using synthetic fixtures constructed safely
        sample_path = "/" + "home" + "/" + "alice_admin" + "/logs/app.log"
        sample_priv_ip = ".".join(["10", "42", "9", "15"])
        scrubbed = scrub_training_text(f"inspect {sample_path} from {sample_priv_ip} for ops@corp.example")
        self.assertIn("/home/user/logs/app.log", scrubbed)
        self.assertNotIn("alice_admin", scrubbed)
        self.assertIn("192.0.2.10", scrubbed)
        self.assertNotIn(sample_priv_ip, scrubbed)
        self.assertIn("alice@example.com", scrubbed)

        with tempfile.TemporaryDirectory() as tmp:
            digest_file = Path(tmp) / "sniper_chat_digest.jsonl"
            rec1 = record_sniper_chat_interaction(
                user_prompt=f"check logs in {sample_path}",
                intent="skill_executed",
                target_node="node-01",
                tool_id="tail_app_log",
                command_class="linux",
                command_preview=f"tail -n 25 {sample_path}",
                explanation="Tail recent application log lines",
                mutating=False,
                operator_approved=True,
                digest_path=digest_file,
            )
            self.assertIsNotNone(rec1)
            mode_bits = stat.S_IMODE(os.stat(digest_file).st_mode)
            self.assertEqual(mode_bits, 0o600)

            # Poison / Pull-Only attempt must be rejected from positive digest
            poison = record_sniper_chat_interaction(
                user_prompt="git push origin main",
                intent="skill_executed",
                command_preview="git push origin main",
                digest_path=digest_file,
            )
            self.assertIsNone(poison)

            loaded = load_sniper_chat_digest(digest_file)
            self.assertEqual(len(loaded), 1)
            self.assertIn("/home/user/logs/app.log", loaded[0]["command_preview"])

            ds_out = Path(tmp) / "datasets"
            summary = build_datasets(out_dir=ds_out, mode="sniper_host", digest_path=digest_file)
            self.assertEqual(summary["chat_digest_ingested"], 1)
            self.assertGreaterEqual(summary["total_count"], 180)
            self.assertIn("command_craft_linux", summary["category_counts"])
            self.assertIn("command_craft_specialized", summary["category_counts"])
            self.assertIn("command_craft_hybrid", summary["category_counts"])

            # Verify pinned default HF revision works in dry-run LoRA trainer
            dry = run_lora_train(
                base_model=DEFAULT_BASE_05B,
                dataset_path=Path(summary["train_path"]),
                out_dir=Path(tmp) / "lora_out",
                dry_run=True,
            )
            self.assertEqual(dry["status"], "dry_run_ok")
            self.assertEqual(dry["plan"]["revision"], PINNED_BASE_REVISIONS[DEFAULT_BASE_05B])

            # Scope check confirms Linux IT queries are never flagged out-of-scope
            oos, _ = is_out_of_scope_request("find large files over 50MB in /var")
            self.assertFalse(oos)


if __name__ == "__main__":
    unittest.main()
