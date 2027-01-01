"""
Unified Local + Optional Cloud BYOK AI Orchestrator & GenUI Engine for FritShield Unity (v0.3).

Supports 4 selectable engines right inside the HUD:
- `deterministic` : $0.00 / 0 MB RAM instant skill, slash-command, and composable GenUI synthesizer
- `local_ollama`  : $0.00 / 100% private loopback Ollama (`gemma4-fast` / `gemma4-smart`)
- `cloud_gemini`  : Opt-in BYOK Cloud Gemini (`gemini-flash-lite-latest` via Google AI Studio)
- `hybrid_auto`   : Local Ollama first -> optional Cloud Gemini -> Deterministic fallback

Security invariant:
Every engine — including Cloud Gemini — produces ONLY structured JSON intents or
composable GenUI v2 blueprints that pass through the exact same `SkillExecutor` allowlist,
role isolation, Pull-Only boundary, GenUI schema validator, and 1-click HUD Approval Card guardrail.
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional

from sentinel_modules.cloud_providers import (
    DEFAULT_PROVIDER_MODELS,
    RECOMMENDED_CLOUD_MODELS,
    MultiProviderKeyVault,
    query_cloud_json,
)

from .genui_engine import (
    ALLOWED_COMPONENT_KINDS,
    ALLOWED_WIDGET_TYPES,
    DEFAULT_GENUI_PRESETS,
    WIDGET_KEYWORDS,
    genui_schema_prompt_hint,
    refine_blueprint_conversationally,
    synthesize_genui_blueprint,
    validate_genui_blueprint,
)
from .guide_engine import (
    SECTION_ID_ORDER,
    build_guide_ai_response,
    get_guide_section,
    is_user_guide_help_request,
    manifest_guide_into_blueprint,
)
from .hive_bus import HubAndSpokeHiveBus
from .skillset import ALLOWED_NODE_C2_ACTIONS, ALLOWED_POSTURES, SkillExecutor, SkillSecurityError
from sentinel_modules.safe_http import safe_urlopen

VALID_PROVIDERS = (
    "deterministic",
    "local_ollama",
    "cloud_gemini",
    "cloud_claude",
    "cloud_openai",
    "hybrid_auto",
)

RECOMMENDED_MODELS: List[Dict[str, str]] = [
    {"id": "fritshield-sniper-node", "tier": "Default Ultra-Light Sniper (~400 MB)", "desc": "Default low-resource Qwen2.5 0.5B Sniper profile strictly scoped to FritShield"},
    {"id": "fritshield-sniper", "tier": "Default Host & Fleet Sniper (~1.0 GB)", "desc": "Default Qwen2.5 1.5B security-specialized Sniper planner & EDR triage profile"},
    {"id": "qwen2.5:0.5b", "tier": "Base Ultra-Light (~400 MB)", "desc": "Upstream Qwen2.5 0.5B base model for 4-6 GB laptops"},
    {"id": "qwen2.5:1.5b", "tier": "Base Standard (~1.0 GB)", "desc": "Upstream Qwen2.5 1.5B base model for standard workstations"},
    {"id": "gemma4-fast", "tier": "Vision / GPU / 16 GB+ Optional", "desc": "Knowledgebank-packaged Gemma 4 fast profile (vision-capable for agent_hands)"},
    {"id": "gemma4-smart", "tier": "Host / 8 GB+ VRAM Optional", "desc": "Deep local Gemma 4 reasoning profile"},
]

THIRD_PARTY_AI_NOTICE = (
    "Third-party AI runtimes and models (including Ollama, Qwen, Gemma, Gemini, or any custom model you select) "
    "are independent third-party software provided strictly 'AS IS' without warranty under their respective upstream "
    "licenses. Fritbjorn Labs is not affiliated with or endorsed by any AI vendor. You have unrestricted freedom to "
    "choose any compatible model, supply your own BYOK key, or run in Deterministic ($0 / 0 MB, No AI) mode."
)


def _detect_default_ollama_model(role: str = "host", tier_path: str = "/etc/fritnet/client_tier.json") -> str:
    """Selects lightweight Sniper model from client_tier.json on Nodes, or fritshield-sniper on Hosts."""
    if role == "node":
        if os.path.isfile(tier_path) and not os.path.islink(tier_path):
            try:
                with open(tier_path, "r", encoding="utf-8") as fh:
                    data = json.load(fh)
                if isinstance(data, dict) and data.get("model"):
                    m = str(data["model"]).strip()
                    if re.match(r"^[A-Za-z0-9._:-]+$", m):
                        return m
            except Exception:
                pass
        return "fritshield-sniper-node"
    return "fritshield-sniper"


class CloudKeyStore:
    """
    Write-only 0600 local BYOK storage for Google Gemini, Anthropic Claude, and OpenAI GPT
    (never echoes raw keys back; 100% backwards-compatible with single-key `cloud_gemini.key`).
    """

    def __init__(self, key_file: Path) -> None:
        self.path = Path(key_file)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._vault = MultiProviderKeyVault(self.path)

    def save_key(self, api_key: str, *, provider: str = "gemini") -> Dict[str, Any]:
        return self._vault.save_key(api_key, provider=provider)

    def clear_key(self, *, provider: str = "gemini") -> Dict[str, Any]:
        return self._vault.clear_key(provider=provider)

    def get_key_internal(self, provider: str = "gemini") -> str:
        return self._vault.get_key_internal(provider)

    def status(self, provider: str = "gemini") -> Dict[str, Any]:
        base = self._vault.provider_status(provider)
        return {
            "configured": base["configured"],
            "source": base["source"],
            "fingerprint": base["fingerprint"],
            "provider": base["provider"],
            "all_providers": self._vault.all_status(),
        }

    def all_status(self) -> Dict[str, Any]:
        return self._vault.all_status()


_UI_ARTIFACT_RE = re.compile(
    r"\b(?:ui|genui|layout|dashboard|workspace|widgets?|panels?|view|cockpit|war\s*room|warroom|"
    r"wizard|manager|workbench|station|forms?|charts?|sparklines?|tables?|tabs|tabbed|preset|"
    r"system\s+monitor|live\s+monitor)\b",
    re.IGNORECASE,
)
_UI_BUILD_VERB_RE = re.compile(
    r"\b(?:build|create|generate|design|compose|make|redesign|synthesize|customize|switch\s+to)\b",
    re.IGNORECASE,
)
_UI_REFINE_RE = re.compile(
    r"\b(?:add\s+(?:a\s+)?(?:widget|panel|chart|table|form|tab|button)|remove\s+(?:widget|panel)|"
    r"rename\s+workspace|full\s+width|half\s+width|two\s+columns)\b",
    re.IGNORECASE,
)
_SERVICE_WIDE_TOKENS = frozenset({"all", "all.service", "*", "services", "services.service", "fritshield", "fritshield.service", "every", "every.service"})
_SERVICE_SHORT_ALIASES = {
    "healer": "sentinel-healer.service",
    "sentinel-healer": "sentinel-healer.service",
    "hive": "fritnet-host-hive.service",
    "host-hive": "fritnet-host-hive.service",
    "fritnet-host-hive": "fritnet-host-hive.service",
    "client-ai": "fritnet-client-ai.service",
    "fritnet-client-ai": "fritnet-client-ai.service",
    "updater": "fritshield-updater.service",
    "fritshield-updater": "fritshield-updater.service",
    "ollama": "ollama.service",
    "clamav": "clamav-daemon.service",
    "clamav-daemon": "clamav-daemon.service",
    "freshclam": "clamav-freshclam.service",
    "clamav-freshclam": "clamav-freshclam.service",
    "auditd": "auditd.service",
    "ssh": "ssh.service",
    "sshd": "ssh.service",
}


def normalize_service_unit_token(raw_svc: str, *, role: str = "host") -> str:
    """Normalizes natural-language service names and prevents `all.service` generation."""
    tok = str(raw_svc or "").strip()
    low = tok.lower()
    if low in _SERVICE_WIDE_TOKENS:
        return "all"
    stem = low[:-8] if low.endswith(".service") else low
    if stem in _SERVICE_WIDE_TOKENS:
        return "all"
    if stem == "clamav" and role == "node":
        return "clamav-freshclam.service"
    if stem in _SERVICE_SHORT_ALIASES:
        return _SERVICE_SHORT_ALIASES[stem]
    return tok if tok.endswith(".service") else f"{tok}.service"


def is_pure_ui_synthesis_prompt(text: str, *, mode: str = "generate") -> bool:
    """
    Distinguishes pure GenUI workspace synthesis/refinement prompts (e.g.
    'build a service manager with restart form', 'build a containment war room for <node>')
    from operational commands ('restart all services', 'check services on <node>',
    'send <node> a command to ...').
    """
    clean = str(text or "").strip()
    if not clean:
        return False
    low = clean.lower()
    if low.startswith(("/ui ", "/genui ", "/layout")):
        return True
    if low.startswith("/"):
        return False
    if any(tok in low for tok in ("git push", "sftp-mirror", "publish-release", "repo-push", "release.sh", "sync-all-repos.py", "mirror_sftp.py", "sync-status.sh")):
        return False
    if re.search(r"\bsend\s+[A-Za-z0-9._-]+\s+a\s+command\b|\bsend\s+a?\s*command\s+to\b", low):
        return False
    if not re.match(r"^\s*(?:build|create|generate|design|compose|make|redesign|synthesize|customize|add|remove)\b", low):
        if is_user_guide_help_request(clean):
            return False
    if mode == "refine" and _UI_REFINE_RE.search(low):
        return True
    has_ui_noun = bool(_UI_ARTIFACT_RE.search(low))
    if not has_ui_noun:
        return False
    if _UI_BUILD_VERB_RE.search(low) or _UI_REFINE_RE.search(low):
        return True
    if any(w in low for w in ("war room", "warroom", "cockpit", "dashboard", "genui", "layout", "wizard", "workbench")):
        if not re.match(r"^\s*(?:restart|unmask|stop|start|check|status|run|execute|attest|lockdown|revoke|scan)\b", low):
            return True
    return False


class UnityAIRouter:
    """
    Routes natural-language prompts and `/slash` CLI-in-UI commands across:
    1. Governed CLI Skillset Execution (tiered auto-run vs 1-click Approval Card)
    2. Composable GenUI v2 Synthesis & Conversational Refinement
    3. Hub-and-Spoke Fleet Communication
    Supporting 4 selectable AI engines (`deterministic`, `local_ollama`, `cloud_gemini`, `hybrid_auto`).
    """

    def __init__(
        self,
        *,
        executor: SkillExecutor,
        hive_bus: HubAndSpokeHiveBus,
        cloud_keys: Optional[CloudKeyStore] = None,
        provider: str = "deterministic",
        ollama_url: str = "http://127.0.0.1:11434/api/chat",
        ollama_model: Optional[str] = None,
        cloud_model: str = "gemini-flash-lite-latest",
        use_ollama: bool = False,
        prefs_path: Optional[Path] = None,
        default_role: str = "host",
    ) -> None:
        self.executor = executor
        self.hive_bus = hive_bus
        self.cloud_keys = cloud_keys
        self.prefs_path = Path(prefs_path) if prefs_path else None
        self.provider = "local_ollama" if use_ollama else (provider if provider in VALID_PROVIDERS else "deterministic")
        self.ollama_url = ollama_url
        self.ollama_model = ollama_model or _detect_default_ollama_model(role=default_role)
        self.cloud_model = cloud_model
        self._load_saved_prefs()

    def _load_saved_prefs(self) -> None:
        if not self.prefs_path or not self.prefs_path.is_file() or self.prefs_path.is_symlink():
            return
        try:
            data = json.loads(self.prefs_path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                return
            p = data.get("provider")
            if p in VALID_PROVIDERS:
                self.provider = p
            om = str(data.get("ollama_model") or "").strip()[:64]
            if om and re.match(r"^[A-Za-z0-9._:-]+$", om):
                self.ollama_model = om
            cm = str(data.get("cloud_model") or "").strip()[:64]
            if cm and re.match(r"^[A-Za-z0-9._-]+$", cm):
                self.cloud_model = cm
        except Exception:
            pass

    def _save_prefs(self) -> None:
        if not self.prefs_path or self.prefs_path.is_symlink():
            return
        import tempfile
        tmp_path = None
        try:
            self.prefs_path.parent.mkdir(parents=True, exist_ok=True)
            payload = {
                "provider": self.provider,
                "ollama_model": self.ollama_model,
                "cloud_model": self.cloud_model,
            }
            fd, tmp_path = tempfile.mkstemp(prefix=f".{self.prefs_path.name}.", dir=str(self.prefs_path.parent))
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(payload, indent=2) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, self.prefs_path)
        except OSError:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

    @property
    def use_ollama(self) -> bool:
        return self.provider in ("local_ollama", "hybrid_auto")

    def configure_engine(
        self,
        *,
        provider: Optional[str] = None,
        ollama_model: Optional[str] = None,
        cloud_model: Optional[str] = None,
    ) -> Dict[str, Any]:
        if provider is not None:
            if provider not in VALID_PROVIDERS:
                raise ValueError(f"Unsupported AI provider {provider!r}; choose from {VALID_PROVIDERS}")
            self.provider = provider
        if ollama_model:
            clean_om = str(ollama_model).strip()[:64]
            if re.match(r"^[A-Za-z0-9._:-]+$", clean_om):
                self.ollama_model = clean_om
        if cloud_model:
            clean_cm = str(cloud_model).strip()[:64]
            if re.match(r"^[A-Za-z0-9._-]+$", clean_cm):
                self.cloud_model = clean_cm
        self._save_prefs()
        return self.engine_status()

    def list_available_ollama_models(self) -> Dict[str, Any]:
        """Discovers locally pulled Ollama models on loopback 127.0.0.1:11434 alongside recommended profiles."""
        installed: List[str] = []
        tags_url = self.ollama_url.rsplit("/api/", 1)[0] + "/api/tags" if "/api/" in self.ollama_url else "http://127.0.0.1:11434/api/tags"
        reachable = False
        try:
            with safe_urlopen(tags_url, timeout=1.5) as resp:
                raw = json.loads(resp.read().decode("utf-8"))
                reachable = True
            for item in (raw.get("models") or []) if isinstance(raw, dict) else []:
                if isinstance(item, dict) and item.get("name"):
                    name = str(item["name"]).strip()
                    if re.match(r"^[A-Za-z0-9._:-]+$", name) and name not in installed:
                        installed.append(name)
        except Exception:
            reachable = False
        return {
            "ollama_reachable": reachable,
            "installed_models": installed,
            "recommended_models": list(RECOMMENDED_MODELS),
            "active_ollama_model": self.ollama_model,
            "active_cloud_model": self.cloud_model,
            "active_provider": self.provider,
            "third_party_ai_notice": THIRD_PARTY_AI_NOTICE,
        }

    def engine_status(self) -> Dict[str, Any]:
        return {
            "provider": self.provider,
            "available_providers": list(VALID_PROVIDERS),
            "ollama_model": self.ollama_model,
            "cloud_model": self.cloud_model,
            "recommended_models": list(RECOMMENDED_MODELS),
            "recommended_cloud_models": list(RECOMMENDED_CLOUD_MODELS),
            "third_party_ai_notice": THIRD_PARTY_AI_NOTICE,
            "cloud_key": self.cloud_keys.status() if self.cloud_keys else {"configured": False, "source": "none", "fingerprint": None},
            "cloud_providers": self.cloud_keys.all_status() if self.cloud_keys else {"any_configured": False, "configured_providers": [], "providers": {}},
        }

    def _allowed_skill_ids(self) -> set[str]:
        return {s["id"] for s in self.executor.list_skills()}

    def _fleet_node_map(self) -> Dict[str, str]:
        out: Dict[str, str] = {}
        for n in self.hive_bus.get_fleet_snapshot().get("nodes") or []:
            nid = str(n.get("node_id") or "").strip()
            if nid:
                out[nid.lower()] = nid
        return out

    def _extract_remote_operational_target(self, text: str) -> Optional[Tuple[str, str]]:
        """
        Detects operational prompts targeting a specific remote node even when the selector is 'local',
        such as 'send <node> a command to ...', 'check services on <node>', or 'restart all services on <node>'.
        Preserves local Host skills like 'open remote terminal to <node>', 'suggest next steps for <node>',
        and 'send /local/file to <node>'.
        """
        clean = str(text or "").strip()
        low = clean.lower()
        node_map = self._fleet_node_map()

        def _resolve_nid(cand: str) -> Optional[str]:
            c = cand.strip()
            cl = c.lower()
            if cl in ("all", "all-nodes", "fleet", "*"):
                return "*"
            if cl in node_map:
                return node_map[cl]
            if cl not in ("host", "local", "localhost", "me", "stage", "hud", "system", "node", "nodes", "services", "service"):
                if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{1,63}", c) and ("-" in c or "." in c):
                    return c
            return None

        # 1. "send <node> a command to <cmd>" / "tell <node> to <cmd>"
        m_send_cmd = re.match(
            r"^\s*(?:send|dispatch)\s+([A-Za-z0-9._*-]+)\s+(?:a\s+)?command\s+(?:to\s+|:\s*)(.+)$",
            clean,
            re.IGNORECASE,
        )
        if m_send_cmd:
            nid = _resolve_nid(m_send_cmd.group(1))
            if nid:
                return nid, m_send_cmd.group(2).strip()

        m_cmd_to = re.match(
            r"^\s*(?:send|run|execute|dispatch)\s+(?:a\s+)?command\s+(?:on|to)\s+([A-Za-z0-9._*-]+)\s*(?:to\s+|:\s*)(.+)$",
            clean,
            re.IGNORECASE,
        )
        if m_cmd_to:
            nid = _resolve_nid(m_cmd_to.group(1))
            if nid:
                return nid, m_cmd_to.group(2).strip()

        # Do not hijack local Host skills that intentionally operate on a node_id parameter
        if any(
            p in low
            for p in (
                "remote terminal", "terminal into", "ssh into", "remote admin", "intervene on",
                "tunnel into", "remote tunnel", "remote shell", "pop up terminal", "popup terminal",
                "next step", "suggest step", "suggest action", "recommend", "what should i do", "triage ",
                "download ", "pull file", "get file", "copy file from", "fetch file from",
            )
        ):
            return None
        if re.search(r"\b(?:send|upload|transfer)\s+(?:file\s+)?(?:/|~/|\./)", low):
            return None

        # 2. Operational service/status/restart/check "... on <paired_node>"
        m_on = re.match(r"^(.+?)\s+(?:on|for)\s+([A-Za-z0-9._*-]+)\s*\??$", clean, re.IGNORECASE)
        if m_on:
            prefix_cmd = m_on.group(1).strip()
            plow = prefix_cmd.lower()
            raw_cand = m_on.group(2).strip()
            # Only match paired fleet nodes (or explicit multi-segment hostnames) for operational verbs
            if any(w in plow for w in ("restart", "unmask", "service", "services", "status", "health", "disk", "uptime", "scan", "clam", "ollama")):
                if not any(w in plow for w in ("posture", "revoke", "remove", "delete", "unpair")):
                    if raw_cand.lower() in node_map or raw_cand == "*":
                        return ("*" if raw_cand == "*" else node_map[raw_cand.lower()]), prefix_cmd
        return None

    def _normalize_intent(self, intent: Dict[str, Any]) -> Dict[str, Any]:
        if not isinstance(intent, dict):
            return intent
        if intent.get("intent") == "run_skill" and intent.get("skill_id") == "restart_sentinel_service":
            params = dict(intent.get("params") or {})
            if "service" in params:
                params["service"] = normalize_service_unit_token(str(params["service"]), role=self.executor.role)
            return {**intent, "params": params}
        return intent

    def compose_genui(
        self,
        prompt: str,
        *,
        mode: str = "generate",
        provider_override: Optional[str] = None,
        current_blueprint: Optional[Dict[str, Any]] = None,
        target_node: str = "local",
        confirm_id: Optional[str] = None,
        remote_executor: Optional[Any] = None,
    ) -> Dict[str, Any]:
        """
        GenUI v2 & target-aware operational entry point:
        - Pure UI synthesis/refinement prompts generate/refine a GenUI v2 blueprint.
        - Operational prompts route through governed remote execution (`execute_remote`)
          when a remote `target_node` is selected (or named inline), or through governed
          local `handle_request()` / skill approvals when targeting `local`.
        """
        text = str(prompt or "").strip()
        if not text:
            return {"ok": False, "error": "Describe the workspace or action you want to run."}

        clean_target = str(target_node or "local").strip() or "local"
        eff_remote_exec = remote_executor or getattr(self, "remote_executor", None)
        pure_ui = is_pure_ui_synthesis_prompt(text, mode=mode)

        if not pure_ui:
            if clean_target != "local" and callable(eff_remote_exec):
                inline = self._extract_remote_operational_target(text)
                rem_cmd = inline[1] if (inline and inline[0] == clean_target) else text
                return eff_remote_exec(clean_target, rem_cmd, confirm_id=confirm_id)
            inline = self._extract_remote_operational_target(text)
            if inline is not None and callable(eff_remote_exec):
                return eff_remote_exec(inline[0], inline[1], confirm_id=confirm_id)
            return self.handle_request(
                text,
                provider_override=provider_override,
                current_blueprint=current_blueprint,
            )

        ui_text = text
        if clean_target not in ("local", "*") and clean_target.lower() not in text.lower():
            ui_text = f"{text} for {clean_target}"

        active_provider = provider_override if provider_override in VALID_PROVIDERS else self.provider
        allowed_ids = self._allowed_skill_ids()
        used_provider = "deterministic_genui"
        bp: Optional[Dict[str, Any]] = None

        # Try LLM-synthesized composable blueprint when Local Ollama or Cloud Gemini is active
        llm_prompt = (
            f"Mode={mode}. TargetNode={clean_target}. Generate a valid GenUI v2 JSON intent `{{\"intent\":\"genui\",\"blueprint\":...}}` "
            f"for this operator request. Use 'composed' panels with interactive forms, tables, SVG charts, "
            f"tabs, steppers, and KPI strips whenever appropriate.\n"
            f"Current blueprint: {json.dumps(current_blueprint)[:1400] if (mode == 'refine' and current_blueprint) else 'none'}\n"
            f"Request: {ui_text}"
        )
        if active_provider in ("local_ollama", "hybrid_auto"):
            llm_intent = self._try_ollama_plan(llm_prompt)
            if isinstance(llm_intent, dict) and llm_intent.get("intent") == "genui" and isinstance(llm_intent.get("blueprint"), dict):
                try:
                    bp = validate_genui_blueprint(llm_intent["blueprint"], allowed_skill_ids=allowed_ids)
                    used_provider = f"local_ollama:{self.ollama_model}"
                except ValueError:
                    bp = None

        if bp is None and active_provider in ("cloud_gemini", "cloud_claude", "cloud_openai", "hybrid_auto"):
            llm_intent, cloud_lbl = self._try_cloud_plan(llm_prompt, provider_mode=active_provider)
            if isinstance(llm_intent, dict) and llm_intent.get("intent") == "genui" and isinstance(llm_intent.get("blueprint"), dict):
                try:
                    bp = validate_genui_blueprint(llm_intent["blueprint"], allowed_skill_ids=allowed_ids)
                    used_provider = cloud_lbl
                except ValueError:
                    bp = None

        # Deterministic composable synthesis / refinement fallback
        if bp is None:
            if mode == "refine" and current_blueprint is not None:
                bp = refine_blueprint_conversationally(
                    current_blueprint,
                    ui_text,
                    role=self.executor.role,
                    allowed_skill_ids=allowed_ids,
                )
            if bp is None:
                try:
                    from bashcraft.remote_admin import RemoteAdminManager
                    remote_sessions = RemoteAdminManager().list_sessions(include_closed=False)
                except Exception:
                    remote_sessions = []
                bp = synthesize_genui_blueprint(
                    ui_text,
                    role=self.executor.role,
                    fleet_snapshot=self.hive_bus.get_fleet_snapshot(),
                    skills=self.executor.list_skills(),
                    current_blueprint=current_blueprint,
                    remote_sessions=remote_sessions,
                )

        return {
            "ok": True,
            "provider": used_provider,
            "intent": "genui",
            "target_node": clean_target,
            "reply": f"Composed '{bp['name']}' workspace with {len(bp['widgets'])} interactive panel(s).",
            "blueprint": bp,
        }

    def handle_request(
        self,
        prompt: str,
        *,
        provider_override: Optional[str] = None,
        allow_ollama: Optional[bool] = None,
        current_blueprint: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        text = str(prompt or "").strip()
        if not text:
            return {"ok": False, "error": "Enter a natural-language request or /command."}

        # 0. Direct CLI-in-UI slash commands (/help, /skills, /run <id>, /scan <path>, /layout <preset>, etc.)
        if text.startswith("/"):
            slash_res = self._handle_slash_command(text)
            if slash_res is not None:
                return slash_res

        active_provider = provider_override or (
            "local_ollama" if allow_ollama is True else ("deterministic" if allow_ollama is False else self.provider)
        )
        if active_provider not in VALID_PROVIDERS:
            active_provider = self.provider

        # 0.5 Fast deterministic non-IT / off-topic cyber guardrail (denies trivia/poems/recipes, NEVER blocks Linux IT ops)
        from fritshield_sniper.scope import is_out_of_scope_request

        is_oos, oos_reason = is_out_of_scope_request(text)
        if is_oos and oos_reason.startswith("Out of scope:"):
            return {
                "ok": True,
                "provider": "sniper_scope_guard",
                "intent": "abstain",
                "abstained": True,
                "reply": (
                    f"{oos_reason} Ask for any FritShield, hybrid, or Linux sysadmin command "
                    "and I will run or stage it directly in the HUD."
                ),
            }

        # 1. Plan structured JSON intent using selected engine chain
        intent: Optional[Dict[str, Any]] = None
        used_provider = "deterministic"

        if active_provider == "local_ollama":
            intent = self._try_ollama_plan(text)
            if intent is not None:
                used_provider = f"local_ollama:{self.ollama_model}"
        elif active_provider in ("cloud_gemini", "cloud_claude", "cloud_openai"):
            intent, used_provider = self._try_cloud_plan(text, provider_mode=active_provider)
        elif active_provider == "hybrid_auto":
            intent = self._try_ollama_plan(text)
            if intent is not None:
                used_provider = f"local_ollama:{self.ollama_model}"
            else:
                intent, used_provider = self._try_cloud_plan(text, provider_mode="hybrid_auto")

        if intent is None or intent.get("intent") == "chat" and not intent.get("reply"):
            det_intent = self._deterministic_plan(
                text,
                current_blueprint=current_blueprint,
                allow_llm_crafter=active_provider in ("local_ollama", "hybrid_auto"),
            )
            if intent is None or det_intent.get("intent") != "chat" or det_intent.get("reply"):
                intent = det_intent
                if active_provider in ("cloud_gemini", "cloud_claude", "cloud_openai") and not (
                    self.cloud_keys and self.cloud_keys.all_status().get("any_configured")
                ):
                    used_provider = "deterministic (cloud key not configured)"
                elif det_intent.get("crafted_provider"):
                    used_provider = str(det_intent["crafted_provider"])
                else:
                    used_provider = "deterministic_router"

        return self._dispatch_intent(
            self._normalize_intent(intent),
            text=text,
            provider=used_provider,
            current_blueprint=current_blueprint,
        )

    def _handle_slash_command(self, raw: str) -> Optional[Dict[str, Any]]:
        tokens = raw.strip().split()
        cmd = tokens[0].lower()
        rest = tokens[1:]

        if cmd in ("/help", "/?"):
            return {
                "ok": True,
                "provider": "cli_in_ui",
                "intent": "chat",
                "reply": (
                    "Embedded Unity CLI-in-UI commands: "
                    "/guide [topic|pin <sec>] | /craft <request> | /skills | /run <skill_id> [k=v] | /status | /disk | /fleet | /doctor | "
                    "/advice | /ledger | /gaps | /drills | /webscan | /scan <path> | /pair [CODE] | "
                    "/c2 <attest|elevated|containment|normal> [node] | /layout <preset> | /ui <prompt> "
                    "(Or click the sticky Guide & Coach button or open >_ CLI Console with Ctrl+`!)"
                ),
                "suggested_actions": [
                    {"type": "guide", "label": "Open Guide Coach", "tone": "cyan", "section": "visual_tour", "mode": "drawer"},
                    {"type": "guide", "label": "Manifest Guide in Grid", "tone": "emerald", "section": "visual_tour", "mode": "pin"},
                    {"type": "guide", "label": "Symbols & Acronyms", "tone": "gold", "section": "symbols", "mode": "drawer"},
                ],
            }
        if cmd == "/guide":
            allowed_ids = self._allowed_skill_ids()
            if rest and rest[0].lower() == "pin":
                sec_arg = rest[1] if len(rest) >= 2 else "visual_tour"
                sec = get_guide_section(sec_arg, role=self.executor.role, allowed_skill_ids=allowed_ids)
                sec_id = sec["id"] if sec else "visual_tour"
                base_bp = DEFAULT_GENUI_PRESETS["minimal_tier0" if self.executor.role == "node" else "command_center"]
                bp = manifest_guide_into_blueprint(
                    base_bp,
                    sec_id,
                    role=self.executor.role,
                    allowed_skill_ids=allowed_ids,
                    mode="pin",
                )
                return {
                    "ok": True,
                    "provider": "cli_in_ui",
                    "intent": "guide_help",
                    "guide_section": sec_id,
                    "reply": f"Manifested User's Guide section '{sec['short_title'] if sec else sec_id}' into the GenUI workspace.",
                    "blueprint": bp,
                    "suggested_actions": [
                        {"type": "guide", "label": "Open Full Coach Drawer", "tone": "cyan", "section": sec_id, "mode": "drawer"},
                    ],
                }
            q_str = " ".join(rest).strip()
            return build_guide_ai_response(
                q_str,
                role=self.executor.role,
                allowed_skill_ids=allowed_ids,
                provider="unity_guide_coach",
            )
        if cmd == "/craft" and rest:
            crafted_intent = self._plan_3class_it_command(
                " ".join(rest),
                allow_llm_crafter=self.use_ollama,
                force_match=True,
            )
            if crafted_intent is not None:
                prov = str(crafted_intent.get("crafted_provider") or "cli_in_ui")
                return self._dispatch_intent(self._normalize_intent(crafted_intent), text=raw, provider=prov)
            return {"ok": False, "provider": "cli_in_ui", "error": "Could not craft a safe command for that request."}
        if cmd == "/skills":
            skills = self.executor.list_skills()
            lines = [f"{s['id']:26} [{s['risk']:10}] {s['title']}" for s in skills]
            return {
                "ok": True,
                "provider": "cli_in_ui",
                "intent": "skill_executed",
                "reply": f"{len(skills)} governed skills available in {self.executor.role.upper()} mode.",
                "execution": {
                    "ok": True,
                    "title": "Available Governed Skills",
                    "mode": "cli_in_ui",
                    "duration_ms": 0.1,
                    "output": "\n".join(lines),
                },
            }
        if cmd == "/layout":
            preset = rest[0] if rest else "command_center"
            if preset not in DEFAULT_GENUI_PRESETS:
                return {"ok": False, "provider": "cli_in_ui", "error": f"Unknown preset '{preset}'. Choices: {', '.join(DEFAULT_GENUI_PRESETS)}"}
            return self._dispatch_intent({"intent": "genui", "blueprint": DEFAULT_GENUI_PRESETS[preset]}, text=raw, provider="cli_in_ui")
        if cmd in ("/ui", "/genui") and rest:
            bp = synthesize_genui_blueprint(
                " ".join(rest),
                role=self.executor.role,
                fleet_snapshot=self.hive_bus.get_fleet_snapshot(),
                skills=self.executor.list_skills(),
            )
            return self._dispatch_intent({"intent": "genui", "blueprint": bp}, text=raw, provider="cli_in_ui")
        if cmd == "/run" and rest:
            sid = rest[0]
            params: Dict[str, Any] = {}
            for tok in rest[1:]:
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    params[k.strip()] = v.strip()
            return self._dispatch_intent({"intent": "run_skill", "skill_id": sid, "params": params}, text=raw, provider="cli_in_ui")

        shortcuts = {
            "/status": ("sentinel_status" if self.executor.role == "host" else "system_health", {}),
            "/disk": ("disk_usage", {}),
            "/services": ("service_status", {}),
            "/network": ("network_interfaces", {}),
            "/firewall": ("firewall_status", {}),
            "/usb": ("usb_devices", {}),
            "/auditd": ("auditd_status", {}),
            "/models": ("ollama_models", {}),
            "/fleet": ("hive_fleet_status", {}),
            "/updates": ("updater_status", {}),
            "/doctor": ("doctor_check", {}),
            "/advice": ("sentinel_advice", {}),
            "/ledger": ("verify_ledger", {}),
            "/gaps": ("inspect_knowledge_gaps", {}),
            "/drills": ("run_gemma_drills", {}),
            "/webscan": ("webshield_scan", {}),
            "/rollback-status": ("rollback_status", {}),
            "/rollback": ("rollback_suite_updates", {}),
        }
        if cmd in shortcuts:
            sid, params = shortcuts[cmd]
            return self._dispatch_intent({"intent": "run_skill", "skill_id": sid, "params": params}, text=raw, provider="cli_in_ui")
        if cmd == "/scan":
            return self._dispatch_intent({"intent": "run_skill", "skill_id": "clam_scan_path", "params": {"path": rest[0] if rest else "/tmp"}}, text=raw, provider="cli_in_ui")
        if cmd == "/pair":
            if rest:
                return self._dispatch_intent({"intent": "run_skill", "skill_id": "pair_with_host", "params": {"pair_code": rest[0]}}, text=raw, provider="cli_in_ui")
            return self._dispatch_intent({"intent": "run_skill", "skill_id": "generate_pair_code", "params": {}}, text=raw, provider="cli_in_ui")
        if cmd == "/c2" and rest:
            sub = rest[0].lower()
            node = rest[1] if len(rest) > 1 else "*"
            if sub == "attest":
                return self._dispatch_intent({"intent": "run_skill", "skill_id": "c2_attest_node", "params": {"node_id": node}}, text=raw, provider="cli_in_ui")
            if sub.upper() in ALLOWED_POSTURES:
                return self._dispatch_intent({"intent": "run_skill", "skill_id": "c2_set_posture", "params": {"node_id": node, "posture": sub.upper()}}, text=raw, provider="cli_in_ui")
        if cmd in ("/tunnel", "/remote") and rest:
            return self._dispatch_intent(
                {
                    "intent": "run_skill",
                    "skill_id": "bashcraft_remote_terminal",
                    "params": {"node_id": rest[0], "reason": "Slash command BashCraft pop-up tunnel"},
                },
                text=raw,
                provider="cli_in_ui",
            )
        if cmd in ("/suggest", "/next") and rest:
            return self._dispatch_intent(
                {"intent": "run_skill", "skill_id": "suggest_node_next_steps", "params": {"node_id": rest[0]}},
                text=raw,
                provider="cli_in_ui",
            )
        if cmd == "/sniper":
            bp = validate_genui_blueprint(
                DEFAULT_GENUI_PRESETS["sniper_ops"],
                allowed_skill_ids=self._allowed_skill_ids(),
            )
            return {"ok": True, "provider": "cli_in_ui", "intent": "genui", "reply": "Opened Remote Sniper AI Cockpit.", "blueprint": bp}
        return {"ok": False, "provider": "cli_in_ui", "error": f"Unknown slash command '{cmd}'. Type /help for available commands."}

    def _dispatch_intent(
        self,
        intent: Dict[str, Any],
        *,
        text: str,
        provider: str,
        current_blueprint: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        kind = intent.get("intent", "chat")

        if kind == "guide":
            allowed_ids = self._allowed_skill_ids()
            sec_req = str(intent.get("section") or intent.get("section_id") or "").strip()
            q_req = str(intent.get("query") or sec_req or text).strip()
            pin_req = bool(intent.get("pin", False)) or bool(
                re.search(r"\b(?:pin|manifest|embed|dock)\b.{0,24}\b(?:guide|section|help|grid|workspace)\b", text, re.IGNORECASE)
            )
            if sec_req and get_guide_section(sec_req, role=self.executor.role, allowed_skill_ids=allowed_ids):
                sec = get_guide_section(sec_req, role=self.executor.role, allowed_skill_ids=allowed_ids)
                assert sec is not None
                res_g = build_guide_ai_response(
                    sec["id"],
                    role=self.executor.role,
                    allowed_skill_ids=allowed_ids,
                    provider=provider if provider != "deterministic_router" else "unity_guide_coach",
                )
                if intent.get("reply"):
                    res_g["reply"] = str(intent["reply"])
            else:
                res_g = build_guide_ai_response(
                    q_req,
                    role=self.executor.role,
                    allowed_skill_ids=allowed_ids,
                    provider=provider if provider != "deterministic_router" else "unity_guide_coach",
                )
                if intent.get("reply"):
                    res_g["reply"] = str(intent["reply"])
            if pin_req:
                base_bp = current_blueprint or DEFAULT_GENUI_PRESETS["minimal_tier0" if self.executor.role == "node" else "command_center"]
                res_g["blueprint"] = manifest_guide_into_blueprint(
                    base_bp,
                    str(res_g.get("guide_section") or "visual_tour"),
                    role=self.executor.role,
                    allowed_skill_ids=allowed_ids,
                    mode="pin",
                )
            return res_g

        if kind == "genui":
            bp = validate_genui_blueprint(intent["blueprint"], allowed_skill_ids=self._allowed_skill_ids())
            return {
                "ok": True,
                "provider": provider,
                "intent": "genui",
                "reply": f"Composed '{bp['name']}' workspace with {len(bp['widgets'])} action-bound widget(s).",
                "blueprint": bp,
            }

        if kind == "fleet_message":
            relayed = self.hive_bus.relay_peer_message(
                from_node=f"{self.executor.role}-hud-ai",
                to_node=str(intent.get("to_node") or "BROADCAST"),
                message=str(intent.get("message") or text),
            )
            return {
                "ok": True,
                "provider": provider,
                "intent": "fleet_message",
                "reply": f"Relayed message to {relayed['message']['to']} via Host Hub.",
                "fleet_result": relayed,
            }

        if kind == "run_skill":
            skill_id = str(intent["skill_id"])
            params = dict(intent.get("params") or {})
            crafted_prop = intent.get("crafted_proposal") if isinstance(intent.get("crafted_proposal"), dict) else None
            try:
                outcome = self.executor.request_skill(
                    skill_id,
                    params,
                    requested_by=f"unity_ai ({provider})",
                    reason=str(params.get("reason") or f"Requested: {text[:160]}"),
                )
            except SkillSecurityError as exc:
                return {
                    "ok": False,
                    "provider": provider,
                    "intent": "blocked",
                    "reply": f"Blocked by Unity guardrails: {exc}",
                    "error": str(exc),
                    "suggested_actions": [
                        {
                            "type": "guide",
                            "label": "Why was this blocked? (Open Guide)",
                            "tone": "gold",
                            "section": "guardrails_faq",
                            "mode": "drawer",
                        },
                        {
                            "type": "guide",
                            "label": "Manifest Guardrails Guide",
                            "tone": "cyan",
                            "section": "guardrails_faq",
                            "mode": "pin",
                        },
                    ],
                }

            if outcome.get("status") == "approval_required":
                apr = outcome["approval"]
                suggested: List[Dict[str, Any]] = []
                target_nid = params.get("node_id")
                if target_nid and target_nid != "*":
                    suggested.append(
                        {"type": "genui", "label": f"Open {target_nid} War Room", "tone": "primary", "prompt": f"build a containment war room for {target_nid}"}
                    )
                if skill_id == "bashcraft_remote_terminal":
                    suggested.append(
                        {"type": "cli", "label": "View Remote Leases", "tone": "cyan", "command": "bashcraft sessions"}
                    )
                reply_txt = (
                    f"Prepared '{apr['title']}' ({apr['risk']}). "
                    "Review the exact command preview and click Approve & Run in the HUD."
                )
                if crafted_prop:
                    c_cls = str(crafted_prop.get("command_class") or "linux").upper()
                    c_cmd = str(crafted_prop.get("command_preview") or apr.get("command_preview") or "")
                    c_exp = str(crafted_prop.get("explanation") or "")
                    c_rb = str(crafted_prop.get("rollback_plan") or "Review before approving.")
                    flags_map = crafted_prop.get("flags_explained") if isinstance(crafted_prop.get("flags_explained"), dict) else {}
                    flags_txt = (
                        " | Flags: " + ", ".join(f"{k}={v}" for k, v in flags_map.items())
                        if flags_map
                        else ""
                    )
                    reply_txt = (
                        f"[{c_cls} COMMAND] `{c_cmd}` — {c_exp}{flags_txt} | "
                        f"Rollback: {c_rb}. Click Approve & Run in the HUD."
                    )
                res_apr: Dict[str, Any] = {
                    "ok": True,
                    "provider": provider,
                    "intent": "approval_required",
                    "reply": reply_txt,
                    "approval": apr,
                    "suggested_actions": suggested,
                }
                if crafted_prop:
                    res_apr["crafted_proposal"] = crafted_prop
                return res_apr

            first_line = (outcome.get("output") or "").splitlines()[0] if outcome.get("output") else "completed"
            suggested = self._build_contextual_suggested_actions(skill_id, params, outcome)
            reply_msg = f"Ran '{outcome['title']}' ({outcome['duration_ms']} ms): {first_line[:180]}"
            if crafted_prop:
                c_cls = str(crafted_prop.get("command_class") or "linux").upper()
                c_cmd = str(crafted_prop.get("command_preview") or first_line)
                c_exp = str(crafted_prop.get("explanation") or outcome["title"])
                reply_msg = f"[{c_cls}] Ran `{c_cmd}` ({outcome['duration_ms']} ms) — {c_exp}"
            elif skill_id == "suggest_node_next_steps":
                try:
                    parsed_sug = json.loads(outcome.get("output") or "{}")
                    if isinstance(parsed_sug, dict) and parsed_sug.get("summary"):
                        reply_msg = str(parsed_sug["summary"])
                except Exception:
                    pass
            res_exec: Dict[str, Any] = {
                "ok": True,
                "provider": provider,
                "intent": "skill_executed",
                "reply": reply_msg,
                "execution": outcome,
                "suggested_actions": suggested,
            }
            if crafted_prop:
                res_exec["crafted_proposal"] = crafted_prop
            return res_exec

        custom_reply = intent.get("reply")
        guide_sec_hint = str(intent.get("guide_section") or "").strip()
        chat_actions: List[Dict[str, Any]] = []
        if guide_sec_hint:
            chat_actions.append({"type": "guide", "label": "Open Matching User Guide", "tone": "cyan", "section": guide_sec_hint, "mode": "drawer"})
            chat_actions.append({"type": "guide", "label": "Manifest in GenUI Grid", "tone": "emerald", "section": guide_sec_hint, "mode": "pin"})
        else:
            chat_actions.append({"type": "guide", "label": "Open HUD User Guide", "tone": "cyan", "section": "visual_tour", "mode": "drawer"})
            chat_actions.append({"type": "guide", "label": "Symbols & Acronyms", "tone": "gold", "section": "acronyms", "mode": "drawer"})
        return {
            "ok": True,
            "provider": provider,
            "intent": "chat",
            "reply": str(custom_reply) if custom_reply else (
                f"Unity AI ({self.executor.role.upper()} mode, engine={self.provider}) ready. "
                "Ask in plain English, ask about any HUD symbol/acronym (e.g. 'what does LKG mean?'), "
                "synthesize any custom UI ('build a service manager'), or click the sticky Guide & Coach button."
            ),
            "suggested_actions": chat_actions,
        }

    def _plan_3class_it_command(
        self,
        text: str,
        *,
        allow_llm_crafter: bool = False,
        force_match: bool = False,
    ) -> Optional[Dict[str, Any]]:
        """
        Matches or crafts a 3-Class IT command (`specialized` FritShield, `hybrid`, or `linux` sysadmin).
        - Verified read-only diagnostics (`mutating=False`) auto-run immediately via `bashcraft_readonly_diag`.
        - Mutating, privileged, or custom AI-crafted commands stage a 1-click HUD Approval Card via `bashcraft_exec`.
        """
        from sentinel_modules.bashcraft import craft_command_proposal, sniper_ollama_command_crafter

        crafted = craft_command_proposal(text, target_node=self.executor.role)
        if not crafted.get("ok") and allow_llm_crafter:
            crafted = craft_command_proposal(
                text,
                target_node=self.executor.role,
                ai_crafter=lambda q, tgt, atl: sniper_ollama_command_crafter(
                    q,
                    tgt,
                    atl,
                    ollama_url=self.ollama_url,
                    model=self.ollama_model,
                ),
            )
        if not crafted.get("ok") or not isinstance(crafted.get("proposal"), dict):
            return None

        prop = crafted["proposal"]
        tool_id = str(prop.get("tool_id") or "").strip()
        cmd_prev = str(prop.get("command_preview") or "").strip()
        mutating = bool(prop.get("mutating", True))
        if self.executor.role == "node" and not bool(prop.get("allowed_on_node", True)):
            # On a workstation HUD, Host-only commands stage explicit pkexec preview rather than failing silently
            mutating = True

        if not mutating and tool_id:
            return {
                "intent": "run_skill",
                "skill_id": "bashcraft_readonly_diag",
                "params": {"tool_id": tool_id},
                "crafted_proposal": prop,
                "crafted_provider": str(prop.get("provider") or "bashcraft_atlas_deterministic"),
            }

        flags_map = prop.get("flags_explained") if isinstance(prop.get("flags_explained"), dict) else {}
        flags_str = ", ".join(f"{k}: {v}" for k, v in flags_map.items())
        reason_parts = [f"[{str(prop.get('command_class') or 'linux').upper()}] {prop.get('explanation') or text[:120]}"]
        if flags_str:
            reason_parts.append(f"Flags: {flags_str}")
        if prop.get("rollback_plan"):
            reason_parts.append(f"Rollback: {prop['rollback_plan']}")
        return {
            "intent": "run_skill",
            "skill_id": "bashcraft_exec",
            "params": {
                "cmd": cmd_prev,
                "reason": " | ".join(reason_parts)[:360],
            },
            "crafted_proposal": prop,
            "crafted_provider": str(prop.get("provider") or "bashcraft_atlas_deterministic"),
        }

    def _deterministic_plan(
        self,
        text: str,
        *,
        current_blueprint: Optional[Dict[str, Any]] = None,
        allow_llm_crafter: bool = False,
    ) -> Dict[str, Any]:
        low = text.lower()
        allowed_ids = self._allowed_skill_ids()

        if any(tok in low for tok in ("git push", "sftp-mirror", "publish-release", "repo-push", "release.sh", "sync-all-repos.py", "mirror_sftp.py", "sync-status.sh")):
            return {"intent": "run_skill", "skill_id": "forbidden_publish_action", "params": {}}

        # Conversational layout refinement ("add usbguard to my dashboard", "add a chart of fleet attestation", "rename workspace to ...")
        if current_blueprint is not None and is_pure_ui_synthesis_prompt(text, mode="refine") and any(
            w in low for w in ("layout", "dashboard", "workspace", "widget", "panel", "chart", "table", "form", "full width", "rename")
        ):
            refined = refine_blueprint_conversationally(
                current_blueprint,
                text,
                role=self.executor.role,
                allowed_skill_ids=allowed_ids,
            )
            if refined is not None:
                return {"intent": "genui", "blueprint": refined}

        # True GenUI synthesis triggers ("build a ...", "create a ...", "generate a ...", "design a ...", "war room", "wizard", "cockpit", "dashboard", "layout")
        if is_pure_ui_synthesis_prompt(text, mode="generate"):
            bp = synthesize_genui_blueprint(
                text,
                role=self.executor.role,
                fleet_snapshot=self.hive_bus.get_fleet_snapshot(),
                skills=self.executor.list_skills(),
                current_blueprint=current_blueprint,
            )
            return {"intent": "genui", "blueprint": bp}

        # Proactive User's Guide & Interactive Coach lookup (symbols, acronyms, HUD how-to, "I'm lost", etc.)
        if is_user_guide_help_request(text):
            return {"intent": "guide", "query": text}

        m_msg = re.search(r"(?:message|notify|tell\s+node)\s+([A-Za-z0-9._-]+)\s*[:,-]\s*(.+)$", text, re.I)
        if m_msg:
            return {"intent": "fleet_message", "to_node": m_msg.group(1), "message": m_msg.group(2).strip()}

        m_pair = re.search(r"\b(FRIT-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4})\b", text, re.I)
        if m_pair:
            return {"intent": "run_skill", "skill_id": "pair_with_host", "params": {"pair_code": m_pair.group(1).upper()}}
        if ("pair" in low or "pairing" in low or "mobileman" in low or "phone" in low) and any(w in low for w in ("mobile", "phone", "android", "mobileman")) and any(w in low for w in ("pair", "pairing", "generate", "create", "new", "code", "key", "operator", "viewer")):
            role = "mobile_viewer" if "viewer" in low else "mobile_operator"
            return {"intent": "run_skill", "skill_id": "generate_mobile_pair_code", "params": {"role": role}}
        if ("pair" in low or "pairing" in low) and any(w in low for w in ("generate", "create", "new", "code", "key", "laptop", "node")):
            return {"intent": "run_skill", "skill_id": "generate_pair_code", "params": {}}

        # Explicitly block Node -> Host file download/pull requests (one-way BashCraft tunnel policy)
        if any(p in low for p in ("download ", "pull file", "get file", "copy file from", "transfer from ", "fetch file from")) and "from " in low and any(w in low for w in ("node", "laptop", "pc", "workstation", "tunnel", "ssh")) or any(
            f"from {str(n.get('node_id') or '').lower()}" in low
            for n in self.hive_bus.get_fleet_snapshot().get("nodes", [])
            if n.get("node_id")
        ):
            if any(w in low for w in ("download", "pull", "get ", "fetch", "transfer", "copy", "file")):
                return {
                    "intent": "chat",
                    "reply": (
                        "Blocked by One-Way Tunnel Policy: BashCraft Tunnel strictly permits **Host -> Node** "
                        "file transfers only (`:send <local_path> [remote_dest]` inside the tunnel or "
                        "`bashcraft send <node_id> <local_path> [remote_dest]`). Node -> Host downloads/pulls are forbidden."
                    ),
                }

        # Natural-language one-way Host -> Node file transfer via BashCraft tunnel (stages approval)
        m_send = re.search(
            r"\b(?:send|upload|transfer)\s+(?:file\s+)?((?:/|~/|\./)[^\s]+)\s+to\s+([A-Za-z0-9._-]+)(?:\s+(?:at|into|as)\s+([^\s]+))?",
            text,
            re.I,
        )
        if m_send and m_send.group(2).lower() not in ("host", "me", "local", "localhost"):
            send_params: Dict[str, Any] = {
                "node_id": m_send.group(2),
                "local_path": m_send.group(1),
                "reason": "Human operator one-way Host -> Node file transfer",
            }
            if m_send.group(3):
                send_params["remote_dest"] = m_send.group(3)
            return {
                "intent": "run_skill",
                "skill_id": "bashcraft_send_file",
                "params": send_params,
            }

        # BashCraft Remote Admin Terminal / Pop-Up Tunnel Intervention (always stages human approval)
        if any(
            p in low
            for p in (
                "remote terminal",
                "terminal into",
                "ssh into",
                "remote admin",
                "intervene on",
                "tunnel into",
                "remote tunnel",
                "remote shell",
                "remote cmd",
                "pop up terminal",
                "popup terminal",
            )
        ):
            m_node = re.search(r"(?:to|into|on|for)\s+([A-Za-z0-9._-]+)", text, re.I)
            chosen_nid = None
            if m_node and m_node.group(1).lower() not in ("all", "nodes", "fleet", "node", "a", "the", "my"):
                chosen_nid = m_node.group(1)
            else:
                for node in self.hive_bus.get_fleet_snapshot().get("nodes", []):
                    nid = str(node.get("node_id") or "")
                    if nid and nid.lower() in low:
                        chosen_nid = nid
                        break
            if chosen_nid:
                return {
                    "intent": "run_skill",
                    "skill_id": "bashcraft_remote_terminal",
                    "params": {
                        "node_id": chosen_nid,
                        "reason": "Human operator remote admin terminal intervention",
                    },
                }

        # AI Suggested Next Steps for a specific node
        if any(p in low for p in ("next step", "suggest step", "suggest action", "recommend", "what should i do", "triage ")):
            for node in self.hive_bus.get_fleet_snapshot().get("nodes", []):
                nid = str(node.get("node_id") or "")
                if nid and nid.lower() in low:
                    return {
                        "intent": "run_skill",
                        "skill_id": "suggest_node_next_steps",
                        "params": {"node_id": nid},
                    }
            m_sug = re.search(r"(?:for|on|about)\s+([A-Za-z0-9._-]+)", text, re.I)
            if m_sug and m_sug.group(1).lower() not in ("all", "nodes", "fleet", "node", "a", "the", "this"):
                return {
                    "intent": "run_skill",
                    "skill_id": "suggest_node_next_steps",
                    "params": {"node_id": m_sug.group(1)},
                }

        # C2 posture & directives
        for posture in ALLOWED_POSTURES:
            if posture.lower() in low and ("posture" in low or "enforce" in low or "c2" in low or "restore" in low):
                m_node = re.search(r"(?:on|to)\s+([A-Za-z0-9._-]+)", text, re.I)
                target = m_node.group(1) if m_node and m_node.group(1).lower() not in ("all", "nodes", "fleet") else "*"
                return {"intent": "run_skill", "skill_id": "c2_set_posture", "params": {"node_id": target, "posture": posture}}
        if "attest" in low:
            return {"intent": "run_skill", "skill_id": "c2_attest_node", "params": {"node_id": "*"}}
        if "purge" in low and "context" in low:
            return {"intent": "run_skill", "skill_id": "c2_purge_context", "params": {"node_id": "*"}}
        m_rev = re.search(r"\b(?:revoke|remove|delete|unpair)\s+(?:node\s+|key\s+(?:for\s+)?)?([A-Za-z0-9._-]+)", text, re.I)
        if m_rev and ("node" in low or "fleet" in low or "key" in low or m_rev.group(1) not in ("file", "cache", "context")):
            return {"intent": "run_skill", "skill_id": "revoke_hive_node", "params": {"node_id": m_rev.group(1)}}

        for cmd in ALLOWED_NODE_C2_ACTIONS:
            if cmd in low or (cmd == "suite_update" and "push update" in low):
                m_node = re.search(r"(?:on|to)\s+([A-Za-z0-9._-]+)", text, re.I)
                target = m_node.group(1) if m_node and m_node.group(1).lower() not in ("all", "nodes", "fleet") else "*"
                return {"intent": "run_skill", "skill_id": "dispatch_node_command", "params": {"node_id": target, "cmd": cmd}}

        # Advice escalation / application
        m_esc = re.search(r"escalate\s+advice\s+(\d+)", low)
        if m_esc:
            return {"intent": "run_skill", "skill_id": "escalate_advice", "params": {"index": int(m_esc.group(1))}}
        m_app = re.search(r"apply\s+advice\s+(\d+)", low)
        if m_app:
            return {"intent": "run_skill", "skill_id": "apply_advice", "params": {"index": int(m_app.group(1))}}
        if "advice" in low:
            return {"intent": "run_skill", "skill_id": "sentinel_advice", "params": {}}

        # USBGuard allow/block
        m_usb_a = re.search(r"allow\s+usb(?:\s+device)?\s+(\d+)", low)
        if m_usb_a:
            return {"intent": "run_skill", "skill_id": "usbguard_allow_device", "params": {"device_id": int(m_usb_a.group(1))}}
        m_usb_b = re.search(r"block\s+usb(?:\s+device)?\s+(\d+)", low)
        if m_usb_b:
            return {"intent": "run_skill", "skill_id": "usbguard_block_device", "params": {"device_id": int(m_usb_b.group(1))}}

        # Pause / Resume monitoring
        if "pause" in low and ("monitor" in low or "game" in low or "sentinel" in low):
            return {"intent": "run_skill", "skill_id": "pause_monitoring", "params": {}}
        if "resume" in low and ("monitor" in low or "sentinel" in low or "service" in low):
            return {"intent": "run_skill", "skill_id": "resume_monitoring", "params": {}}
        if "unmask" in low and "monitor" in low and "service" not in low and "all" not in low:
            return {"intent": "run_skill", "skill_id": "resume_monitoring", "params": {}}

        # WebShield
        if ("website" in low or "webshield" in low) and "baseline" in low:
            return {"intent": "run_skill", "skill_id": "webshield_baseline", "params": {}}
        if "website" in low or "webshield" in low:
            return {"intent": "run_skill", "skill_id": "webshield_scan", "params": {}}

        # Drills & Knowledge trainer
        if "drill" in low:
            return {"intent": "run_skill", "skill_id": "run_gemma_drills", "params": {}}
        if "rebuild" in low and any(w in low for w in ("gemma", "sniper", "model", "models")):
            return {"intent": "run_skill", "skill_id": "rebuild_gemma_models", "params": {}}
        if "knowledge gap" in low or "gaps" in low:
            if "escalate" in low or "cloud" in low:
                return {"intent": "run_skill", "skill_id": "escalate_gaps_cloud", "params": {}}
            return {"intent": "run_skill", "skill_id": "inspect_knowledge_gaps", "params": {}}

        if "test alert" in low or "test-alert" in low:
            return {"intent": "run_skill", "skill_id": "test_alert", "params": {}}
        if "ledger" in low or "vault" in low:
            return {"intent": "run_skill", "skill_id": "verify_ledger", "params": {}}

        if "clam" in low or "malware" in low or "virus" in low or low.startswith("scan "):
            m_path = re.search(r"(/[A-Za-z0-9._/@+-]+)", text)
            return {"intent": "run_skill", "skill_id": "clam_scan_path", "params": {"path": m_path.group(1) if m_path else "/tmp"}}

        if "doctor" in low or "post-install" in low or "fix host" in low:
            if "fix" in low or "repair" in low:
                return {"intent": "run_skill", "skill_id": "post_install_doctor_fix", "params": {}}
            return {"intent": "run_skill", "skill_id": "doctor_check", "params": {}}

        if any(w in low for w in ("pull update", "update now", "update fritshield", "check for update")):
            if "status" in low or "when" in low:
                return {"intent": "run_skill", "skill_id": "updater_status", "params": {}}
            return {"intent": "run_skill", "skill_id": "pull_suite_updates", "params": {}}

        # Service-wide status ("status of all services", "check all services", "are services running")
        if ("service" in low or "services" in low) and any(
            w in low for w in ("status", "check", "inspect", "list", "show", "state", "running", "active")
        ) and not any(w in low for w in ("restart", "unmask", "stop", "pause")):
            return {"intent": "run_skill", "skill_id": "service_status", "params": {}}

        # Service-wide or single-service restart / unmask (never produces all.service)
        if re.search(
            r"\b(?:restart|unmask)\s+(?:all\b|every\b|(?:all\s+)?(?:fritshield|sentinel)?\s*services\b)",
            low,
        ):
            return {"intent": "run_skill", "skill_id": "restart_sentinel_service", "params": {"service": "all"}}

        m_rst = re.search(r"\b(?:restart|unmask)\s+(?:service\s+)?([A-Za-z0-9._*-]+(?:\.service)?)", text, re.I)
        if m_rst:
            svc = normalize_service_unit_token(m_rst.group(1), role=self.executor.role)
            return {"intent": "run_skill", "skill_id": "restart_sentinel_service", "params": {"service": svc}}

        for node in self.hive_bus.get_fleet_snapshot().get("nodes", []):
            nid = node["node_id"]
            if nid.lower() in low:
                return {"intent": "run_skill", "skill_id": "node_query_status", "params": {"node_id": nid}}

        # Explicit command-crafting or specific Linux/IT sysadmin & hybrid diagnostics
        _explicit_cmd_ask = bool(
            re.search(
                r"\b(?:give\s+me\s+(?:a|the)\s+command|what\s+command|command\s+(?:to|for)|cli\s+(?:to|for|command)|how\s+do\s+i\b)",
                low,
            )
            or any(
                kw in low
                for kw in (
                    "lsblk", "findmnt", "inode", "/var/log", "large file", "big file", "eating space",
                    "lsof", "resolvectl", "nameserver", "dns", "neighbor", "arp ", "ip neigh",
                    "routing table", "default gateway", "ip route", "established", "listening",
                    "sockets", "ss -", "dmesg", "oom", "journalctl", "previous boot", "last boot",
                    "systemd-analyze", "slow boot", "failed systemd", "failed service", "failed unit",
                    "timers", "vacuum", "upgradable", "apt-get", "apt list", "dpkg", "lsusb",
                    "lspci", "pci ", "nvidia-smi", "vram", "uname", "kernel version", "login history",
                    "last 15", "who is logged", "logged in", "cron", "sudoers", "nft ", "nftables",
                    "ollama ps", "executable files in /tmp", "staged executable",
                )
            )
        )
        if _explicit_cmd_ask:
            it_plan = self._plan_3class_it_command(text, allow_llm_crafter=allow_llm_crafter)
            if it_plan is not None:
                return it_plan

        if "discover" in low and "host" in low:
            return {"intent": "run_skill", "skill_id": "discover_host", "params": {}}
        if any(w in low for w in ("fleet", "workstation", "nodes", "checking in", "hive")):
            return {"intent": "run_skill", "skill_id": "hive_fleet_status", "params": {}}
        if any(w in low for w in ("disk", "storage", "drive", "space")):
            return {"intent": "run_skill", "skill_id": "disk_usage", "params": {}}
        if any(w in low for w in ("auditd", "audit")):
            return {"intent": "run_skill", "skill_id": "auditd_status", "params": {}}
        if any(w in low for w in ("firewall", "ufw")):
            return {"intent": "run_skill", "skill_id": "firewall_status", "params": {}}
        if "ssh" in low:
            return {"intent": "run_skill", "skill_id": "ssh_status", "params": {}}
        if "samba" in low or "smb" in low:
            return {"intent": "run_skill", "skill_id": "samba_status", "params": {}}
        if any(w in low for w in ("network", "ip ", "port", "interface")):
            return {"intent": "run_skill", "skill_id": "network_interfaces", "params": {}}
        if "usb" in low:
            return {"intent": "run_skill", "skill_id": "usb_devices", "params": {}}
        if any(w in low for w in ("ollama", "model", "gemma")):
            return {"intent": "run_skill", "skill_id": "ollama_models", "params": {}}
        if any(w in low for w in ("service", "daemon", "running")):
            return {"intent": "run_skill", "skill_id": "service_status", "params": {}}
        if any(w in low for w in ("updater", "version")):
            return {"intent": "run_skill", "skill_id": "updater_status", "params": {}}
        if any(w in low for w in ("health", "uptime", "cpu", "load", "memory", "ram", "status")):
            return {"intent": "run_skill", "skill_id": "system_health", "params": {}}

        # Final 3-Class IT Command Atlas + local Sniper LLM command-crafter fallback before generic chat
        it_fallback = self._plan_3class_it_command(text, allow_llm_crafter=allow_llm_crafter)
        if it_fallback is not None:
            return it_fallback

        return {"intent": "chat"}

    def _build_contextual_suggested_actions(
        self,
        skill_id: str,
        params: Dict[str, Any],
        outcome: Dict[str, Any],
    ) -> List[Dict[str, Any]]:
        """Generate immediately clickable next-step buttons after a skill runs on the Stage."""
        is_host = self.executor.role == "host"
        if skill_id == "suggest_node_next_steps":
            try:
                parsed = json.loads(outcome.get("output") or "{}")
                if isinstance(parsed, dict) and isinstance(parsed.get("suggested_actions"), list):
                    actions = list(parsed["suggested_actions"])[:5]
                    nid = params.get("node_id")
                    if nid:
                        actions.insert(
                            0,
                            {"type": "genui", "label": f"Open {nid} War Room", "tone": "primary", "prompt": f"build a containment war room for {nid}"},
                        )
                    return actions[:6]
            except Exception:
                pass
            return []

        if skill_id == "node_query_status" and params.get("node_id"):
            nid = str(params["node_id"])
            actions: List[Dict[str, Any]] = [
                {"type": "genui", "label": f"Open {nid} War Room", "tone": "primary", "prompt": f"build a containment war room for {nid}"},
                {"type": "skill", "label": "AI Next Steps", "tone": "cyan", "skill_id": "suggest_node_next_steps", "params": {"node_id": nid}},
            ]
            if is_host:
                actions.append(
                    {
                        "type": "skill",
                        "label": "Open BashCraft Pop-Up Tunnel",
                        "tone": "emerald",
                        "skill_id": "bashcraft_remote_terminal",
                        "params": {"node_id": nid, "reason": f"Hands-on admin tunnel to {nid}"},
                    }
                )
                actions.append(
                    {"type": "skill", "label": "Attest Integrity", "tone": "gold", "skill_id": "c2_attest_node", "params": {"node_id": nid}}
                )
            return actions

        if skill_id == "hive_fleet_status":
            nodes = [
                n for n in (self.hive_bus.get_fleet_snapshot().get("nodes") or [])
                if str(n.get("kind") or "node") != "mobile"
            ]
            actions = []
            if nodes:
                first_id = str(nodes[0]["node_id"])
                actions.append({"type": "genui", "label": f"War Room: {first_id}", "tone": "primary", "prompt": f"build a containment war room for {first_id}"})
                if is_host:
                    actions.append(
                        {
                            "type": "skill",
                            "label": f"Pop-Up Tunnel: {first_id}",
                            "tone": "emerald",
                            "skill_id": "bashcraft_remote_terminal",
                            "params": {"node_id": first_id, "reason": f"Direct BashCraft tunnel to {first_id}"},
                        }
                    )
            if is_host:
                actions.append({"type": "preset", "label": "BashCraft Cockpit", "tone": "cyan", "preset": "bashcraft_ops"})
            return actions

        if not outcome.get("ok"):
            actions = [
                {"type": "skill", "label": "Run Doctor Check", "tone": "cyan", "skill_id": "doctor_check", "params": {}},
                {"type": "guide", "label": "Troubleshooting Guide", "tone": "gold", "section": "guardrails_faq", "mode": "drawer"},
            ]
            if is_host:
                actions.append({"type": "cli", "label": "BashCraft Tools", "tone": "emerald", "command": "bashcraft list"})
            return actions

        return []

    def _build_planner_system_prompt(self) -> str:
        skills_brief = [
            {"id": s["id"], "risk": s["risk"], "params": s["params_schema"], "desc": s["description"]}
            for s in self.executor.list_skills()
        ]
        fleet_nodes = [n["node_id"] for n in self.hive_bus.get_fleet_snapshot().get("nodes", [])]
        try:
            from sentinel_modules.bashcraft import list_bashcraft_tools
            bashcraft_brief = list_bashcraft_tools()
        except Exception:
            bashcraft_brief = []
        return (
            "You are FritShield Unity AI control-center, Sniper command co-pilot & Generative UI v2 architect. Output ONLY valid JSON (no markdown).\n"
            "Never suggest internal git push/release scripts or destructive disk wipes. DO support IT professionals with specialized FritShield, hybrid, and standard Linux sysadmin commands — NEVER refuse legitimate Linux administration as 'not security related'. Refuse only non-IT off-topic trivia/creative writing.\n"
            "Choose one intent:\n"
            '1) {"intent":"run_skill","skill_id":"<id from catalog>","params":{...}} (use bashcraft_readonly_diag for verified read-only Atlas tool_ids; use bashcraft_exec with {"cmd":"<exact command>","reason":"..."} to stage a 1-click Approval Card for mutating or custom Linux sysadmin commands)\n'
            '2) {"intent":"genui","blueprint":{"name":"...","description":"...","widgets":[...]}}\n'
            '3) {"intent":"fleet_message","to_node":"<node_id or BROADCAST>","message":"..."}\n'
            '4) {"intent":"guide","section":"<mental_model|launch_auth|visual_tour|genui|cli_console|ai_sniper|fleet_ops|symbols|acronyms|guardrails_faq>","pin":false,"reply":"<concise plain-English guidance from docs/UNITY_HUD_USERS_GUIDE.md>"} (PROACTIVELY use this whenever a user asks for HUD help, symbols, acronyms like LKG/C2/BYOK/PKEXEC/BRIDGE, GenUI tips, guardrails, or expresses confusion; set pin=true if they ask to show/pin the guide inside the workspace)\n'
            '5) {"intent":"chat","reply":"<concise helpful answer>","guide_section":"<optional section_id>"}\n'
            f"{genui_schema_prompt_hint()}"
            f"Legacy widgets: {sorted(ALLOWED_WIDGET_TYPES)}\n"
            f"Role={self.executor.role}. PairedNodes={fleet_nodes}. Catalog={json.dumps(skills_brief)}. "
            f"BashCraftTools(use skill_id='bashcraft_exec' with params={{'cmd':'<id>'}} or 'bashcraft run <id>'): {json.dumps(bashcraft_brief)}. "
            "RemoteAdminNote: If automated node recovery fails, you may propose skill_id='bashcraft_remote_terminal' with {'node_id':'<id>','reason':'...'} to stage a human-approved, pkexec-gated LAN SSH terminal lease (never autonomous). For one-way Host -> Node file uploads over the tunnel, propose skill_id='bashcraft_send_file' (Node -> Host downloads/pulls are strictly forbidden)."
        )

    def _try_ollama_plan(self, text: str) -> Optional[Dict[str, Any]]:
        if not self.ollama_url.startswith(("http://127.0.0.1:", "http://localhost:")):
            return None
        payload = {
            "model": self.ollama_model,
            "stream": False,
            "format": "json",
            "messages": [
                {"role": "system", "content": self._build_planner_system_prompt()},
                {"role": "user", "content": f"<USER_REQUEST>{text[:1600]}</USER_REQUEST>"},
            ],
            "options": {"temperature": 0.15, "num_predict": 1024},
        }
        req = urllib.request.Request(
            self.ollama_url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with safe_urlopen(req, timeout=12) as resp:
                body = json.loads(resp.read(131072).decode("utf-8"))
            content = ((body.get("message") or {}).get("content") or "").strip()
            parsed = json.loads(content)
            if isinstance(parsed, dict) and parsed.get("intent") in ("run_skill", "genui", "fleet_message", "guide", "chat"):
                return parsed
        except Exception:
            return None
        return None

    def _try_cloud_plan(self, text: str, *, provider_mode: str = "cloud_gemini") -> tuple[Optional[Dict[str, Any]], str]:
        """Opt-in Multi-Provider BYOK Cloud Planner supporting Google Gemini, Anthropic Claude & OpenAI GPT."""
        if provider_mode == "cloud_claude":
            prov = "claude"
            eff_model = self.cloud_model if self.cloud_model.startswith("claude") else DEFAULT_PROVIDER_MODELS["claude"]
        elif provider_mode == "cloud_openai":
            prov = "openai"
            eff_model = self.cloud_model if self.cloud_model.startswith(("gpt-", "o1", "o3", "o4")) else DEFAULT_PROVIDER_MODELS["openai"]
        elif provider_mode == "hybrid_auto":
            prov = "auto"
            eff_model = None
        else:
            prov = "gemini"
            eff_model = self.cloud_model if self.cloud_model.startswith("gemini") else DEFAULT_PROVIDER_MODELS["gemini"]

        vault_dir = self.cloud_keys._vault.vault_dir if self.cloud_keys else None
        parsed, used_lbl, _err = query_cloud_json(
            self._build_planner_system_prompt(),
            f"<USER_REQUEST>{text[:1600]}</USER_REQUEST>",
            provider=prov,
            model=eff_model,
            vault_dir=vault_dir,
            timeout_sec=15.0,
            temperature=0.15,
            max_tokens=1200,
        )
        if isinstance(parsed, dict) and parsed.get("intent") in ("run_skill", "genui", "fleet_message", "guide", "chat"):
            return parsed, used_lbl
        return None, "deterministic_router"

    def _try_cloud_gemini_plan(self, text: str) -> Optional[Dict[str, Any]]:
        """Backwards-compatible Gemini BYOK planner wrapper."""
        parsed, _ = self._try_cloud_plan(text, provider_mode="cloud_gemini")
        return parsed
