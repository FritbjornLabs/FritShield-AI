"""
Fail-closed Ollama model digest verification against a pinned manifest.

Queries local Ollama `/api/tags` (127.0.0.1:11434) and verifies that the target
model's SHA-256 digest matches `config/ollama_model_digests.json`.
"""
from __future__ import annotations

import json
import os
import urllib.request
from pathlib import Path
from typing import Any, Dict, Optional, Tuple
from .safe_http import safe_urlopen

DEFAULT_MANIFEST_PATH = Path(__file__).resolve().parent.parent / "config" / "ollama_model_digests.json"
DEFAULT_OLLAMA_BASE_URL = "http://127.0.0.1:11434"


def load_model_digest_manifest(manifest_path: Optional[Path] = None) -> Dict[str, Any]:
    path = Path(manifest_path) if manifest_path is not None else DEFAULT_MANIFEST_PATH
    if path.is_symlink() or not path.is_file():
        return {"require_pin_for_all_models": False, "models": {}}
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Ollama model digest manifest must be a JSON object")
    return raw


def fetch_ollama_tags(base_url: str = DEFAULT_OLLAMA_BASE_URL, timeout: float = 3.0) -> Dict[str, str]:
    """Fetches `{model_name: digest}` from local Ollama `/api/tags`."""
    url = f"{base_url.rstrip('/')}/api/tags"
    req = urllib.request.Request(url, method="GET")
    with safe_urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    result: Dict[str, str] = {}
    for item in data.get("models", []) if isinstance(data, dict) else []:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        digest = str(item.get("digest") or "").strip().lower()
        if name and digest:
            result[name] = digest
            if name.endswith(":latest"):
                result[name[: -len(":latest")]] = digest
    return result


def verify_ollama_model_digest(
    model_name: str,
    *,
    manifest_path: Optional[Path] = None,
    tags_map: Optional[Dict[str, str]] = None,
    base_url: str = DEFAULT_OLLAMA_BASE_URL,
    strict_require_pin: Optional[bool] = None,
) -> Tuple[bool, str]:
    """
    Verifies `model_name` digest from Ollama `/api/tags` against the pinned manifest.
    Fails closed whenever:
    - The model has a non-empty pinned digest in the manifest and `/api/tags` is missing
      the model or returns a different digest.
    - `strict_require_pin=True` (or manifest `require_pin_for_all_models=true`) and no
      pinned digest exists for `model_name`.
    """
    m_clean = str(model_name or "").strip()
    if not m_clean:
        return False, "empty_model_name"
    try:
        manifest = load_model_digest_manifest(manifest_path)
    except Exception as exc:
        return False, f"manifest_load_error:{exc}"

    models_cfg = manifest.get("models") if isinstance(manifest.get("models"), dict) else {}
    require_all = (
        bool(strict_require_pin)
        if strict_require_pin is not None
        else bool(manifest.get("require_pin_for_all_models", False))
    )

    entry = models_cfg.get(m_clean) or models_cfg.get(f"{m_clean}:latest")
    expected_digest = ""
    if isinstance(entry, dict):
        expected_digest = str(entry.get("digest") or "").strip().lower()
    elif isinstance(entry, str):
        expected_digest = entry.strip().lower()

    if not expected_digest:
        if require_all:
            return False, f"model_digest_not_pinned:{m_clean}"
        return True, "unpinned_allowed"

    try:
        observed_map = tags_map if tags_map is not None else fetch_ollama_tags(base_url=base_url)
    except Exception as exc:
        return False, f"ollama_tags_unreachable:{exc}"

    observed = (observed_map.get(m_clean) or observed_map.get(f"{m_clean}:latest") or "").strip().lower()
    if not observed:
        return False, f"model_not_found_in_ollama:{m_clean}"

    # Normalize optional 'sha256:' prefix
    exp_norm = expected_digest[7:] if expected_digest.startswith("sha256:") else expected_digest
    obs_norm = observed[7:] if observed.startswith("sha256:") else observed
    if exp_norm != obs_norm:
        return False, f"model_digest_mismatch:{m_clean}:expected={exp_norm[:16]}:got={obs_norm[:16]}"
    return True, "digest_verified"
