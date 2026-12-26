"""
Multi-Provider BYOK Cloud AI Escalation & Vault (Google Gemini, Anthropic Claude, OpenAI GPT).

Design invariants:
- Pure Python stdlib HTTPS (`urllib.request`) — zero external pip dependencies required.
- Write-only `0600` local key vault (`O_NOFOLLOW`, rejects symlinks, never echoes raw keys).
- Mandatory secret redaction (`redact_secrets`) before every outbound HTTPS payload.
- Strict JSON object extraction (`parse_strict_json_object`) so untrusted model prose can
  never bypass Sentinel Stack or FritShield Unity schema validators.
- Note: `agent_hands.py` maintains its own `gemini-flash-lite-latest` lock per workspace policy;
  this module powers Host Hive AI escalation, Knowledge-Gap Trainer synthesis, and Unity BYOK routing.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .security_utils import parse_strict_json_object, redact_secrets

SUPPORTED_CLOUD_PROVIDERS: Tuple[str, ...] = ("gemini", "claude", "openai")

DEFAULT_PROVIDER_MODELS: Dict[str, str] = {
    "gemini": "gemini-flash-lite-latest",
    "claude": "claude-sonnet-4-5",
    "openai": "gpt-4.1-mini",
}

RECOMMENDED_CLOUD_MODELS: List[Dict[str, str]] = [
    {"provider": "gemini", "id": "gemini-flash-lite-latest", "desc": "Google Gemini Flash-Lite (fast, low-cost security triage default)"},
    {"provider": "gemini", "id": "gemini-2.5-flash", "desc": "Google Gemini 2.5 Flash (balanced multi-domain forensic analysis)"},
    {"provider": "gemini", "id": "gemini-2.5-pro", "desc": "Google Gemini 2.5 Pro (deep cross-fleet & Knowledgebank synthesis)"},
    {"provider": "claude", "id": "claude-sonnet-4-5", "desc": "Anthropic Claude Sonnet 4.5 (high-precision code, EDR & policy reasoning)"},
    {"provider": "claude", "id": "claude-haiku-4-5", "desc": "Anthropic Claude Haiku 4.5 (fast low-latency anomaly & gap classification)"},
    {"provider": "claude", "id": "claude-opus-4-5", "desc": "Anthropic Claude Opus 4.5 (deepest incident forensics & skill distillation)"},
    {"provider": "openai", "id": "gpt-4.1-mini", "desc": "OpenAI GPT-4.1 Mini (fast structured JSON cyber-defense triage)"},
    {"provider": "openai", "id": "gpt-4.1", "desc": "OpenAI GPT-4.1 (high-accuracy incident correlation & patch synthesis)"},
    {"provider": "openai", "id": "gpt-4o-mini", "desc": "OpenAI GPT-4o Mini (lightweight structured JSON fallback)"},
]

_PROVIDER_ENV_VARS: Dict[str, Tuple[str, ...]] = {
    "gemini": ("FRITSHIELD_UNITY_GEMINI_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY"),
    "claude": ("FRITSHIELD_UNITY_CLAUDE_API_KEY", "ANTHROPIC_API_KEY", "CLAUDE_API_KEY"),
    "openai": ("FRITSHIELD_UNITY_OPENAI_API_KEY", "OPENAI_API_KEY"),
}


def infer_provider_from_model(model: Optional[str], fallback: str = "gemini") -> str:
    """Infers `'gemini'`, `'claude'`, or `'openai'` from a model identifier."""
    m = str(model or "").strip().lower()
    if m.startswith("claude"):
        return "claude"
    if m.startswith(("gpt-", "o1", "o3", "o4", "chatgpt-")):
        return "openai"
    if m.startswith("gemini"):
        return "gemini"
    return fallback if fallback in SUPPORTED_CLOUD_PROVIDERS else "gemini"


def _read_dotenv_keys(env_files: Optional[Sequence[Path | str]] = None) -> Dict[str, str]:
    if env_files is not None:
        candidates = [Path(p).expanduser() for p in env_files]
    else:
        repo_root = Path(__file__).resolve().parent.parent
        candidates = [
            Path("/etc/sentinel-healer/.env"),
            repo_root / "website-sentinel-agent" / ".env",
            Path("~/sentinel-stack/website-sentinel-agent/.env").expanduser(),
        ]
    found: Dict[str, str] = {}
    seen: set[str] = set()
    for path in candidates:
        pstr = str(path)
        if pstr in seen:
            continue
        seen.add(pstr)
        try:
            if path.is_symlink() or not (path.is_file() and os.access(path, os.R_OK)):
                continue
            for raw_line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                if line.startswith("export "):
                    line = line[7:].strip()
                k, v = line.split("=", 1)
                k_clean = k.strip()
                v_clean = v.strip().strip('"').strip("'").strip()
                if k_clean and v_clean and k_clean not in found:
                    found[k_clean] = v_clean
        except OSError:
            continue
    return found


class MultiProviderKeyVault:
    """
    Write-only `0600` local BYOK key vault for Google Gemini, Anthropic Claude, and OpenAI GPT.
    Maintains full backwards-compatibility with single-file `cloud_gemini.key`.
    """

    def __init__(self, vault_dir_or_gemini_file: Path) -> None:
        target = Path(vault_dir_or_gemini_file)
        if target.suffix == ".key":
            self.vault_dir = target.parent
            self._gemini_path = target
        else:
            self.vault_dir = target
            self._gemini_path = target / "cloud_gemini.key"
        self.vault_dir.mkdir(parents=True, exist_ok=True)

    def path_for(self, provider: str) -> Path:
        p = str(provider or "gemini").strip().lower()
        if p not in SUPPORTED_CLOUD_PROVIDERS:
            raise ValueError(f"Unsupported cloud provider {provider!r}; expected {SUPPORTED_CLOUD_PROVIDERS}")
        if p == "gemini":
            return self._gemini_path
        return self.vault_dir / f"cloud_{p}.key"

    def save_key(self, api_key: str, *, provider: str = "gemini") -> Dict[str, Any]:
        p = str(provider or "gemini").strip().lower()
        path = self.path_for(p)
        clean = str(api_key or "").strip()
        if len(clean) < 16 or any(ch.isspace() for ch in clean):
            raise ValueError("Cloud API key appears invalid (must be >=16 non-whitespace characters).")
        if path.is_symlink():
            raise ValueError(f"Refusing symlink cloud key path: {path}")
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(path), flags, 0o600)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(clean + "\n")
        except Exception:
            raise
        return self.provider_status(p)

    def clear_key(self, *, provider: str = "gemini") -> Dict[str, Any]:
        p = str(provider or "gemini").strip().lower()
        path = self.path_for(p)
        if path.exists() and not path.is_symlink():
            path.unlink()
        return self.provider_status(p)

    def get_key_internal(
        self,
        provider: str = "gemini",
        *,
        env_files: Optional[Sequence[Path | str]] = None,
    ) -> str:
        p = str(provider or "gemini").strip().lower()
        path = self.path_for(p)
        if path.is_file() and not path.is_symlink():
            try:
                file_key = path.read_text(encoding="utf-8").strip()
                if file_key:
                    return file_key
            except OSError:
                pass
        for env_name in _PROVIDER_ENV_VARS.get(p, ()):
            val = os.environ.get(env_name, "").strip()
            if val:
                return val
        dotenv_map = _read_dotenv_keys(env_files=env_files)
        for env_name in _PROVIDER_ENV_VARS.get(p, ()):
            if dotenv_map.get(env_name):
                return dotenv_map[env_name]
        return ""

    def provider_status(self, provider: str = "gemini") -> Dict[str, Any]:
        p = str(provider or "gemini").strip().lower()
        path = self.path_for(p)
        key = self.get_key_internal(p)
        source = "none"
        if path.is_file() and not path.is_symlink():
            try:
                if path.read_text(encoding="utf-8").strip():
                    source = "local_0600_vault"
            except OSError:
                pass
        if source == "none" and key:
            source = "environment"
        return {
            "provider": p,
            "configured": bool(key),
            "source": source,
            "default_model": DEFAULT_PROVIDER_MODELS[p],
            "fingerprint": f"****{key[-4:]}" if len(key) >= 8 else None,
        }

    def all_status(self) -> Dict[str, Any]:
        providers = {p: self.provider_status(p) for p in SUPPORTED_CLOUD_PROVIDERS}
        configured_list = [p for p, st in providers.items() if st["configured"]]
        return {
            "any_configured": bool(configured_list),
            "configured_providers": configured_list,
            "providers": providers,
            "recommended_cloud_models": list(RECOMMENDED_CLOUD_MODELS),
        }


def resolve_provider_api_key(
    provider: str,
    *,
    explicit_key: Optional[str] = None,
    vault_dir: Optional[Path | str] = None,
    env_files: Optional[Sequence[Path | str]] = None,
) -> str:
    """Resolves an API key for `gemini`, `claude`, or `openai` without leaking secrets."""
    p = str(provider or "gemini").strip().lower()
    if p not in SUPPORTED_CLOUD_PROVIDERS:
        return ""
    if explicit_key and str(explicit_key).strip():
        return str(explicit_key).strip()
    candidate_dirs: List[Path] = []
    if vault_dir is not None:
        candidate_dirs.append(Path(vault_dir).expanduser())
    candidate_dirs.extend([
        Path("/etc/sentinel-healer"),
        Path("~/.local/state/fritshield-unity").expanduser(),
        Path("~/.local/state/fritshield-unity-sandbox").expanduser(),
    ])
    for vdir in candidate_dirs:
        try:
            if vdir.is_dir() and not vdir.is_symlink():
                vault = MultiProviderKeyVault(vdir)
                k = vault.get_key_internal(p, env_files=env_files)
                if k:
                    return k
        except OSError:
            continue
    for env_name in _PROVIDER_ENV_VARS.get(p, ()):
        val = os.environ.get(env_name, "").strip()
        if val:
            return val
    dotenv_map = _read_dotenv_keys(env_files=env_files)
    for env_name in _PROVIDER_ENV_VARS.get(p, ()):
        if dotenv_map.get(env_name):
            return dotenv_map[env_name]
    return ""


def _default_https_post(url: str, headers: Dict[str, str], body: Dict[str, Any], timeout_sec: float) -> Dict[str, Any]:
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=max(2.0, float(timeout_sec))) as resp:
        raw = resp.read(262144).decode("utf-8", errors="replace")
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        raise ValueError("Cloud API response body was not a JSON object")
    return parsed


def query_cloud_json(
    system_prompt: str,
    user_prompt: str,
    *,
    provider: str = "auto",
    model: Optional[str] = None,
    api_key: Optional[str] = None,
    vault_dir: Optional[Path | str] = None,
    env_files: Optional[Sequence[Path | str]] = None,
    timeout_sec: float = 18.0,
    temperature: float = 0.1,
    max_tokens: int = 1200,
    http_requester: Optional[Callable[[str, Dict[str, str], Dict[str, Any], float], Dict[str, Any]]] = None,
) -> Tuple[Optional[Dict[str, Any]], str, str]:
    """
    Queries Google Gemini, Anthropic Claude, or OpenAI GPT for a strict JSON response.
    When `provider='auto'`, cascades across all configured cloud providers in priority order.
    Returns `(parsed_json_or_None, provider_model_tag, redacted_error_or_empty)`.
    """
    clean_sys = redact_secrets(str(system_prompt or "").strip())
    clean_usr = redact_secrets(str(user_prompt or "").strip())
    post_fn = http_requester or _default_https_post

    req_prov = str(provider or "auto").strip().lower()
    if req_prov == "cloud_gemini":
        req_prov = "gemini"
    elif req_prov == "cloud_claude":
        req_prov = "claude"
    elif req_prov == "cloud_openai":
        req_prov = "openai"
    elif req_prov == "cloud_auto":
        req_prov = "auto"

    if req_prov == "auto":
        if model:
            inferred = infer_provider_from_model(model, fallback="gemini")
            order = [inferred, *[p for p in SUPPORTED_CLOUD_PROVIDERS if p != inferred]]
        else:
            order = list(SUPPORTED_CLOUD_PROVIDERS)
    elif req_prov in SUPPORTED_CLOUD_PROVIDERS:
        order = [req_prov]
    else:
        return None, "none", f"Unsupported cloud provider: {provider!r}"

    errors: List[str] = []
    for prov in order:
        key = resolve_provider_api_key(
            prov,
            explicit_key=api_key if len(order) == 1 else None,
            vault_dir=vault_dir,
            env_files=env_files,
        )
        if not key:
            errors.append(f"{prov}:unconfigured")
            continue

        eff_model = (
            model
            if (model and (len(order) == 1 or infer_provider_from_model(model, prov) == prov))
            else DEFAULT_PROVIDER_MODELS[prov]
        )
        try:
            raw_text = ""
            if prov == "gemini":
                url = f"https://generativelanguage.googleapis.com/v1beta/models/{eff_model}:generateContent"
                headers = {"Content-Type": "application/json", "x-goog-api-key": key}
                body: Dict[str, Any] = {
                    "systemInstruction": {"parts": [{"text": clean_sys}]},
                    "contents": [{"role": "user", "parts": [{"text": clean_usr}]}],
                    "generationConfig": {
                        "temperature": float(temperature),
                        "responseMimeType": "application/json",
                        "maxOutputTokens": int(max_tokens),
                    },
                }
                resp = post_fn(url, headers, body, timeout_sec)
                cands = resp.get("candidates") or []
                if cands and isinstance(cands[0], dict):
                    parts = ((cands[0].get("content") or {}).get("parts")) or []
                    raw_text = "".join(str(p.get("text") or "") for p in parts if isinstance(p, dict)).strip()

            elif prov == "claude":
                url = "https://api.anthropic.com/v1/messages"
                headers = {
                    "Content-Type": "application/json",
                    "x-api-key": key,
                    "anthropic-version": "2023-06-01",
                }
                body = {
                    "model": eff_model,
                    "max_tokens": int(max_tokens),
                    "temperature": float(temperature),
                    "system": clean_sys + "\nRespond ONLY with a single valid JSON object (no markdown fences).",
                    "messages": [{"role": "user", "content": clean_usr}],
                }
                resp = post_fn(url, headers, body, timeout_sec)
                blocks = resp.get("content") or []
                raw_text = "".join(
                    str(b.get("text") or "")
                    for b in blocks
                    if isinstance(b, dict) and b.get("type") in ("text", None)
                ).strip()

            elif prov == "openai":
                url = "https://api.openai.com/v1/chat/completions"
                headers = {
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {key}",
                }
                body = {
                    "model": eff_model,
                    "temperature": float(temperature),
                    "max_tokens": int(max_tokens),
                    "response_format": {"type": "json_object"},
                    "messages": [
                        {"role": "system", "content": clean_sys + "\nRespond ONLY with valid JSON."},
                        {"role": "user", "content": clean_usr},
                    ],
                }
                resp = post_fn(url, headers, body, timeout_sec)
                choices = resp.get("choices") or []
                if choices and isinstance(choices[0], dict):
                    raw_text = str(((choices[0].get("message") or {}).get("content")) or "").strip()

            parsed = parse_strict_json_object(raw_text)
            if isinstance(parsed, dict):
                return parsed, f"cloud_{prov}:{eff_model}", ""
            errors.append(f"{prov}:invalid_json_output")
        except Exception as exc:
            safe_err = redact_secrets(f"{type(exc).__name__}: {exc}", extra_secrets=[key])
            errors.append(f"{prov}:{safe_err[:160]}")

    return None, "none", "; ".join(errors) or "no_cloud_provider_configured"
