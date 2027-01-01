"""
Stripped-Down Dual-Backend Local Runtime for FritShield Sniper AI.

Supports three strictly loopback (`127.0.0.1` / `localhost`) execution modes:
1. `llama_server` : Direct standalone `llama.cpp` `llama-server` loading a compact
   `.gguf` file (`fritshield-sniper-0.5b-q4_k_m.gguf` ~380 MB) with native GBNF
   grammar enforcement — zero Ollama daemon required.
2. `ollama`       : Loopback Ollama (`http://127.0.0.1:11434/api/chat`) running
   `fritshield-sniper` / `fritshield-sniper-node` (or any configured local tag).
3. `deterministic`: `$0.00 / 0 MB` instant rule-based fallback.

Security invariants:
- Strictly loopback-only URLs (rejects non-loopback hosts fail-closed).
- Runs `is_out_of_scope_request()` BEFORE calling any LLM so off-topic or
  dangerous instructions abstain in <1 ms with zero inference cost.
- Runs `validate_sniper_plan_json()` AFTER LLM inference so malformed or
  hallucinated operations are rejected fail-closed.
"""

from __future__ import annotations

import json
import os
import shutil
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Optional

from . import (
    DEFAULT_LLAMA_SERVER_URL,
    DEFAULT_OLLAMA_URL,
    DEFAULT_SNIPER_HOST_MODEL,
    DEFAULT_SNIPER_NODE_MODEL,
)
from .grammar import build_sniper_plan_gbnf
from .scope import (
    compile_compact_sniper_prompt,
    is_out_of_scope_request,
    validate_sniper_plan_json,
)
from sentinel_modules.safe_http import safe_urlopen

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def is_loopback_url(url: str) -> bool:
    """Returns True only if the URL points strictly to a local loopback host."""
    try:
        parsed = urllib.parse.urlparse(str(url or "").strip())
        if parsed.scheme not in ("http", "https"):
            return False
        host = (parsed.hostname or "").strip().lower()
        return host in _LOOPBACK_HOSTS
    except Exception:
        return False


def _http_get_json(url: str, timeout: float = 1.5) -> Optional[Dict[str, Any]]:
    if not is_loopback_url(url):
        return None
    try:
        req = urllib.request.Request(url, method="GET")
        with safe_urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="ignore")
            data = json.loads(raw) if raw.strip() else {}
            return data if isinstance(data, dict) else {"raw": data}
    except Exception:
        return None


def _http_post_json(url: str, payload: Dict[str, Any], timeout: float = 20.0) -> Dict[str, Any]:
    if not is_loopback_url(url):
        raise ValueError(f"Refusing non-loopback Sniper runtime URL: {url!r}")
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with safe_urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="ignore")
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("Sniper backend returned non-object JSON")
        return data


class SniperRuntime:
    """
    Lightweight loopback client for FritShield Sniper AI.
    Prefers standalone `llama.cpp` (`llama-server`) when reachable, then loopback
    `Ollama`, and cleanly reports `deterministic` when neither daemon is running.
    """

    def __init__(
        self,
        *,
        role: str = "host",
        backend: str = "auto",  # auto | llama_server | ollama | deterministic
        llama_server_url: Optional[str] = None,
        ollama_url: Optional[str] = None,
        ollama_model: Optional[str] = None,
        timeout_sec: float = 45.0,
    ) -> None:
        self.role = role if role in ("host", "node") else "host"
        self.backend = backend if backend in ("auto", "llama_server", "ollama", "deterministic") else "auto"
        self.llama_server_url = (
            llama_server_url
            or os.environ.get("FRITSHIELD_LLAMA_SERVER_URL")
            or DEFAULT_LLAMA_SERVER_URL
        ).rstrip("/")
        self.ollama_url = (
            ollama_url
            or os.environ.get("OLLAMA_URL")
            or DEFAULT_OLLAMA_URL
        ).rstrip("/")
        default_model = DEFAULT_SNIPER_NODE_MODEL if self.role == "node" else DEFAULT_SNIPER_HOST_MODEL
        self.ollama_model = (ollama_model or default_model).strip()
        self.timeout_sec = max(2.0, float(timeout_sec))

    def detect_status(self) -> Dict[str, Any]:
        """Probes loopback llama-server and Ollama without failing."""
        llama_health = _http_get_json(f"{self.llama_server_url}/health", timeout=1.0)
        llama_up = bool(llama_health is not None and llama_health.get("status", "ok") in ("ok", "no slot available"))

        ollama_tags = _http_get_json(f"{self.ollama_url}/api/tags", timeout=1.0)
        ollama_models = []
        if isinstance(ollama_tags, dict) and isinstance(ollama_tags.get("models"), list):
            ollama_models = [str(m.get("name") or "") for m in ollama_tags["models"] if isinstance(m, dict)]
        ollama_up = ollama_tags is not None

        if self.backend == "llama_server":
            active = "llama_server" if llama_up else "deterministic"
        elif self.backend == "ollama":
            active = "ollama" if ollama_up else "deterministic"
        elif self.backend == "deterministic":
            active = "deterministic"
        else:
            if llama_up:
                active = "llama_server"
            elif ollama_up:
                active = "ollama"
            else:
                active = "deterministic"

        return {
            "role": self.role,
            "configured_backend": self.backend,
            "active_backend": active,
            "llama_server_url": self.llama_server_url,
            "llama_server_reachable": llama_up,
            "llama_server_binary": shutil.which("llama-server") or "",
            "ollama_url": self.ollama_url,
            "ollama_reachable": ollama_up,
            "ollama_model": self.ollama_model,
            "ollama_models": ollama_models,
            "sniper_installed_in_ollama": any(
                m == self.ollama_model or m.startswith(f"{self.ollama_model}:")
                for m in ollama_models
            ),
        }

    def infer_sniper_plan(
        self,
        instruction: str,
        *,
        target_node: str = "*",
        model_override: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Queries the lightest available local Sniper backend to produce a strictly
        validated `fritshield_sniper_v1` JSON plan.

        Returns `{"ok": bool, "backend": str, "plan": dict, "error": str}`.
        """
        out_of_scope, reason = is_out_of_scope_request(instruction)
        if out_of_scope:
            return {
                "ok": True,
                "backend": "scope_guard",
                "plan": {
                    "schema": "fritshield_sniper_v1",
                    "operation": "abstain",
                    "target_node": target_node or "*",
                    "params": {},
                    "transport": "none",
                    "abstain": True,
                    "rationale": reason,
                },
                "error": "",
            }

        mode = "sniper_host" if self.role == "host" else "sniper_node"
        system_prompt = compile_compact_sniper_prompt(mode=mode)
        user_prompt = (
            f"Target node hint: {target_node or '*'}\n"
            f"Instruction: {instruction}\n"
            "Return ONLY a single fritshield_sniper_v1 JSON object."
        )

        order = (
            ["llama_server", "ollama"]
            if self.backend == "auto"
            else ([self.backend] if self.backend in ("llama_server", "ollama") else [])
        )

        last_err = "no_local_llm_backend_available"
        for engine in order:
            try:
                if engine == "llama_server":
                    raw_text = self._call_llama_server(system_prompt, user_prompt)
                else:
                    raw_text = self._call_ollama(
                        system_prompt,
                        user_prompt,
                        model=model_override or self.ollama_model,
                    )
                parsed = json.loads(raw_text)
                ok, msg, sanitized = validate_sniper_plan_json(parsed)
                if ok:
                    return {
                        "ok": True,
                        "backend": engine,
                        "plan": sanitized,
                        "error": "",
                    }
                last_err = f"{engine}_validation_failed: {msg}"
            except Exception as exc:
                last_err = f"{engine}_error: {exc}"

        return {"ok": False, "backend": "deterministic", "plan": {}, "error": last_err}

    def _call_llama_server(self, system_prompt: str, user_prompt: str) -> str:
        payload = {
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": 0.05,
            "top_p": 0.75,
            "max_tokens": 256,
            "grammar": build_sniper_plan_gbnf(),
            "stream": False,
        }
        data = _http_post_json(
            f"{self.llama_server_url}/v1/chat/completions",
            payload,
            timeout=self.timeout_sec,
        )
        choices = data.get("choices") or []
        if not choices or not isinstance(choices[0], dict):
            raise ValueError("Empty choices from llama-server")
        msg = choices[0].get("message") or {}
        content = str(msg.get("content") or "").strip()
        if not content:
            raise ValueError("Empty content from llama-server")
        return content

    def _call_ollama(self, system_prompt: str, user_prompt: str, *, model: str) -> str:
        # When invoking our packaged Sniper Modelfiles, the SYSTEM prompt is already baked in;
        # avoid sending a redundant 1,700-token system prompt that doubles CPU prompt-eval time.
        is_packaged_sniper = model.startswith("fritshield-sniper")
        messages = (
            [{"role": "user", "content": user_prompt}]
            if is_packaged_sniper
            else [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ]
        )
        payload = {
            "model": model,
            "stream": False,
            "format": "json",
            "options": {
                "temperature": 0.05,
                "top_p": 0.75,
                "num_predict": 256,
            },
            "messages": messages,
        }
        data = _http_post_json(
            f"{self.ollama_url}/api/chat",
            payload,
            timeout=self.timeout_sec,
        )
        msg = data.get("message") or {}
        content = str(msg.get("content") or "").strip()
        if not content:
            raise ValueError("Empty content from Ollama")
        return content
