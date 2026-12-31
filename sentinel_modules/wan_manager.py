"""
FritShield MobileMan Capabilities & WAN Reach Manager (Host-only).

Manages:
- Host Ed25519 identity keypair for signing WAN Read-Only responses.
- Relay Reach settings (`relay_url`, `vapid_public_key`, `reach_mode`, `enabled`).
- Per-device WAN Read-Only HMAC registrations (`wan_devices.json`, 0600) + metadata.
- Scannable MobileMan WAN provisioning URLs & SVG QR codes for the GenUI HUD.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import time
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

_DEVICE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
ALLOWED_REACH_MODES = frozenset({"lan_only", "lan_and_wan_readonly"})
DEFAULT_WAN_CAPABILITIES = ("wan_status", "wan_nodes", "wan_events", "wan_push_wakeup")


def default_wan_state_dir() -> Path:
    env_dir = os.environ.get("FRITSHIELD_WAN_STATE_DIR", "").strip()
    if env_dir:
        return Path(env_dir)
    sys_dir = Path("/var/lib/sentinel-healer")
    if os.geteuid() == 0 or (sys_dir.exists() and os.access(sys_dir, os.W_OK)):
        return sys_dir
    return Path.home() / ".local" / "state" / "fritshield-unity" / "wan"


def _write_json_0600(path: Path, data: Any) -> None:
    import tempfile
    if path.is_symlink():
        raise ValueError(f"Refusing symlink path: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = (json.dumps(data, indent=2, sort_keys=True) + "\n").encode("utf-8")
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except Exception:
        try:
            if os.path.exists(tmp):
                os.unlink(tmp)
        except OSError:
            pass
        raise


def _read_json(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


class MobileManWanManager:
    """Host-side manager for MobileMan WAN Reach config and per-device registrations."""

    def __init__(self, state_dir: Optional[Path] = None) -> None:
        self.state_dir = Path(state_dir) if state_dir is not None else default_wan_state_dir()
        self.key_path = self.state_dir / "wan_host_ed25519.key"
        self.config_path = self.state_dir / "wan_config.json"
        self.devices_path = self.state_dir / "wan_devices.json"
        self.meta_path = self.state_dir / "wan_devices_meta.json"

    def _ensure_host_key(self) -> Ed25519PrivateKey:
        if self.key_path.exists():
            return serialization.load_pem_private_key(self.key_path.read_bytes(), password=None)
        priv = Ed25519PrivateKey.generate()
        pem = priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        self.key_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(self.key_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(pem)
        return priv

    def host_identity(self) -> Dict[str, str]:
        priv = self._ensure_host_key()
        pub_raw = priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return {
            "host_public_key_b64": base64.b64encode(pub_raw).decode("ascii"),
            "host_fingerprint": hashlib.sha256(pub_raw).hexdigest(),
        }

    def get_config(self) -> Dict[str, Any]:
        cfg = _read_json(self.config_path, {})
        if not isinstance(cfg, dict):
            cfg = {}
        reach_mode = str(cfg.get("reach_mode") or "lan_only")
        if reach_mode not in ALLOWED_REACH_MODES:
            reach_mode = "lan_only"
        return {
            "relay_url": str(cfg.get("relay_url") or ""),
            "vapid_public_key": str(cfg.get("vapid_public_key") or ""),
            "reach_mode": reach_mode,
            "enabled": bool(cfg.get("enabled", False)),
            "updated_at": str(cfg.get("updated_at") or ""),
        }

    def update_config(
        self,
        *,
        relay_url: Optional[str] = None,
        vapid_public_key: Optional[str] = None,
        reach_mode: Optional[str] = None,
        enabled: Optional[bool] = None,
    ) -> Dict[str, Any]:
        cur = self.get_config()
        if relay_url is not None:
            clean_url = str(relay_url).strip().rstrip("/")
            if clean_url and not clean_url.startswith("https://"):
                raise ValueError("relay_url must start with https:// (publicly trusted TLS required).")
            if len(clean_url) > 256:
                raise ValueError("relay_url is too long.")
            cur["relay_url"] = clean_url
        if vapid_public_key is not None:
            clean_vapid = str(vapid_public_key).strip()
            if len(clean_vapid) > 256:
                raise ValueError("vapid_public_key is too long.")
            cur["vapid_public_key"] = clean_vapid
        if reach_mode is not None:
            rm = str(reach_mode).strip()
            if rm not in ALLOWED_REACH_MODES:
                raise ValueError(f"Invalid reach_mode {rm!r}; expected one of {sorted(ALLOWED_REACH_MODES)}")
            cur["reach_mode"] = rm
        if enabled is not None:
            cur["enabled"] = bool(enabled)
        if cur["reach_mode"] == "lan_and_wan_readonly" and not cur["relay_url"]:
            raise ValueError("Set an https:// relay_url before enabling lan_and_wan_readonly reach.")
        cur["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        _write_json_0600(self.config_path, cur)
        return cur

    def list_devices(self) -> List[Dict[str, Any]]:
        """Returns registered WAN devices WITHOUT exposing HMAC keys."""
        keys = _read_json(self.devices_path, {})
        meta = _read_json(self.meta_path, {})
        if not isinstance(keys, dict):
            keys = {}
        if not isinstance(meta, dict):
            meta = {}
        out: List[Dict[str, Any]] = []
        for did in sorted(keys.keys()):
            if not isinstance(keys.get(did), str) or not keys[did]:
                continue
            m = meta.get(did) if isinstance(meta.get(did), dict) else {}
            out.append({
                "device_id": did,
                "label": str(m.get("label") or did)[:64],
                "zone": "wan_read_only",
                "capabilities": list(m.get("capabilities") or DEFAULT_WAN_CAPABILITIES),
                "created_at": str(m.get("created_at") or ""),
            })
        return out

    def build_provision_url(
        self,
        *,
        app_base_url: str,
        device_id: str,
        device_hmac_key: Optional[str] = None,
    ) -> str:
        cfg = self.get_config()
        ident = self.host_identity()
        params: Dict[str, str] = {
            "tab": "wan",
            "wan_device": device_id,
            "wan_pubkey": ident["host_public_key_b64"],
        }
        if cfg["relay_url"]:
            params["wan_relay"] = cfg["relay_url"]
        if cfg["vapid_public_key"]:
            params["wan_vapid"] = cfg["vapid_public_key"]
        if device_hmac_key:
            params["wan_key"] = device_hmac_key
        frag = urllib.parse.urlencode(params)
        base = app_base_url.rstrip("/")
        return f"{base}/app/#{frag}"

    def register_device(
        self,
        *,
        device_id: str,
        label: str = "",
        include_key_in_qr: bool = False,
        app_base_url: str = "https://192.0.2.10:8791",
    ) -> Dict[str, Any]:
        did = str(device_id or "").strip()
        if not _DEVICE_ID_RE.match(did):
            raise ValueError("device_id must be 1-64 characters [A-Za-z0-9._-].")
        clean_label = str(label or did).strip()[:64] or did

        keys = _read_json(self.devices_path, {})
        if not isinstance(keys, dict):
            keys = {}
        meta = _read_json(self.meta_path, {})
        if not isinstance(meta, dict):
            meta = {}

        device_hmac_key = secrets.token_urlsafe(32)
        keys[did] = device_hmac_key
        meta[did] = {
            "label": clean_label,
            "zone": "wan_read_only",
            "capabilities": list(DEFAULT_WAN_CAPABILITIES),
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        _write_json_0600(self.devices_path, keys)
        _write_json_0600(self.meta_path, meta)

        ident = self.host_identity()
        cfg = self.get_config()
        provision_url = self.build_provision_url(
            app_base_url=app_base_url,
            device_id=did,
            device_hmac_key=device_hmac_key if include_key_in_qr else None,
        )
        qr_svg = ""
        try:
            from sentinel_modules.qr_code import render_svg_qr
            qr_svg = render_svg_qr(provision_url)
        except Exception:
            qr_svg = ""

        return {
            "ok": True,
            "device_id": did,
            "label": clean_label,
            "zone": "wan_read_only",
            "capabilities": list(DEFAULT_WAN_CAPABILITIES),
            "device_hmac_key": device_hmac_key,
            "relay_url": cfg["relay_url"],
            "vapid_public_key": cfg["vapid_public_key"],
            "host_public_key_b64": ident["host_public_key_b64"],
            "host_fingerprint": ident["host_fingerprint"],
            "include_key_in_qr": bool(include_key_in_qr),
            "provision_url": provision_url,
            "qr_svg": qr_svg,
        }

    def revoke_device(self, device_id: str) -> Dict[str, Any]:
        did = str(device_id or "").strip()
        if not _DEVICE_ID_RE.match(did):
            raise ValueError("Invalid device_id.")
        keys = _read_json(self.devices_path, {})
        meta = _read_json(self.meta_path, {})
        removed = False
        if isinstance(keys, dict) and did in keys:
            keys.pop(did, None)
            _write_json_0600(self.devices_path, keys)
            removed = True
        if isinstance(meta, dict) and did in meta:
            meta.pop(did, None)
            _write_json_0600(self.meta_path, meta)
        return {"ok": True, "device_id": did, "revoked": removed}

    def get_state(self) -> Dict[str, Any]:
        ident = self.host_identity()
        cfg = self.get_config()
        return {
            "ok": True,
            "state_dir": str(self.state_dir),
            "devices_file": str(self.devices_path),
            "host_public_key_b64": ident["host_public_key_b64"],
            "host_fingerprint": ident["host_fingerprint"],
            "config": cfg,
            "devices": self.list_devices(),
            "zone_capabilities": list(DEFAULT_WAN_CAPABILITIES),
        }
