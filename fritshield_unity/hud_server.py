"""
Strictly Loopback Zero-CLI Unity HUD HTTP Server (v0.3).

The HUD is the central stage, full-fledged program-aware CLI dropdown, and true Composable
Generative UI (GenUI v2) runtime:
- 4 selectable AI engines: Deterministic, Local Ollama, Cloud Gemini (BYOK 0600), Hybrid Auto
- Top-bar Program-Aware CLI Dropdown (`/api/v1/cli/exec`, `/api/v1/cli/complete`, `/api/v1/cli/knowledge`)
  with tab completion, pipes, man pages, live Q&A, approval triage, and runbooks
- True Composable GenUI v2 Synthesizer (`/api/v1/genui/compose`, undo/redo, saved workspaces, raw JSON editor)
- 1-click Approval Cards for mutating/privileged skills
- Strictly loopback binding, ephemeral `X-Unity-Token` CSRF defense, pull-only boundary
"""

from __future__ import annotations

import argparse
import copy
import hmac
import json
import os
import posixpath
import re
import secrets
import shutil
import threading
import time
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, BinaryIO, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, unquote, urlparse

from . import __version__
from .ai_router import (
    DEFAULT_GENUI_PRESETS,
    CloudKeyStore,
    UnityAIRouter,
    validate_genui_blueprint,
)
from .cli_engine import UnityCLIEngine
from .genui_engine import ALLOWED_COMPONENT_KINDS, WorkspaceStore
from .guide_engine import (
    get_guide_section,
    list_guide_sections,
    load_user_guide_index,
    manifest_guide_into_blueprint,
    recommend_section_for_state,
    search_user_guide,
)
from .hive_bus import HubAndSpokeHiveBus
from .orchestrator import UnityOrchestrator
from .telemetry import UnityTelemetryCollector
from .skillset import (
    ALLOWED_NODE_C2_ACTIONS,
    ALLOWED_POSTURES,
    ALLOWED_RESTART_SERVICES_HOST,
    ALLOWED_RESTART_SERVICES_NODE,
    ALLOWED_SCAN_ROOTS,
    SkillExecutor,
    SkillSecurityError,
    UnityAuditLedger,
)
from .sniper_engine import ALLOWED_SNIPER_OPERATIONS, SNIPER_OPERATION_SPECS, SniperEngine

ALLOWED_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
STATIC_DIR = Path(__file__).resolve().parent / "static"
MAX_DROP_UPLOAD_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB per browser-streamed file (file:// drops have 0-copy unlimited size)
DROP_STAGING_RETENTION_SEC = 86400.0
FORBIDDEN_DROP_BASENAMES = {
    "release.sh",
    "sync-status.sh",
    "mirror_sftp.py",
    "sync-all-repos.py",
    "publish.sh",
    ".env",
    ".env.local",
    "id_ed25519",
    "id_rsa",
    "git_admin_ed25519",
    "authorized_keys",
    "cloud_gemini.key",
    "host_c2_ed25519.key",
}


def _sanitize_drop_relpath(raw_name: str) -> str:
    """Validate and sanitize a dropped filename or relative folder path."""
    cleaned = unquote(str(raw_name or "")).replace("\\", "/").strip().strip("/")
    if not cleaned:
        raise SkillSecurityError("Dropped filename cannot be empty.")
    if len(cleaned) > 512 or any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise SkillSecurityError("Dropped filename contains invalid control characters or is too long.")
    parts: List[str] = []
    for seg in cleaned.split("/"):
        seg = seg.strip()
        if not seg or seg == ".":
            continue
        if seg == ".." or seg.startswith("-"):
            raise SkillSecurityError(f"Unsafe dropped filename segment: {seg!r}")
        if seg.lower() in FORBIDDEN_DROP_BASENAMES:
            raise SkillSecurityError(
                f"Blocked by Pull-Only Security Boundary: refusing transfer of protected file {seg!r}."
            )
        parts.append(seg)
    if not parts:
        raise SkillSecurityError("Dropped filename resolved to empty path.")
    return "/".join(parts)


def _validate_local_drop_path(candidate: Path) -> Path:
    """Validate a local Host file/directory path for one-way Host -> Node transfer."""
    raw_str = str(candidate).strip()
    if not raw_str:
        raise SkillSecurityError("Local file path is required.")
    expanded = Path(raw_str).expanduser()
    try:
        from bashcraft.remote_admin import RemoteAdminError, validate_local_transfer_source

        try:
            return validate_local_transfer_source(expanded)
        except RemoteAdminError as exc:
            raise SkillSecurityError(str(exc)) from exc
    except ImportError:
        pass

    if expanded.is_symlink():
        raise SkillSecurityError("Refusing to transfer symbolic links.")
    resolved = expanded.resolve()
    if not resolved.exists():
        raise SkillSecurityError(f"Local path does not exist: {raw_str}")
    if not (resolved.is_file() or resolved.is_dir()):
        raise SkillSecurityError(f"Local path must be a regular file or directory: {raw_str}")
    if resolved.name.lower() in FORBIDDEN_DROP_BASENAMES:
        raise SkillSecurityError(
            f"Blocked by Pull-Only Security Boundary: refusing transfer of protected file {resolved.name!r}."
        )
    return resolved


class UnityRuntime:
    """In-process state container powering the FritShield Unity HUD."""

    def __init__(
        self,
        *,
        role: str = "host",
        state_dir: Path | None = None,
        sandbox_mode: bool = True,
        provider: str = "deterministic",
        use_ollama: bool = False,
        ollama_model: Optional[str] = None,
        cloud_model: str = "gemini-flash-lite-latest",
    ) -> None:
        self.sandbox_mode = bool(sandbox_mode)
        self.state_dir = Path(
            state_dir or (Path.home() / ".local" / "state" / "fritshield-unity-sandbox")
        )
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.token = secrets.token_hex(32)
        self._bootstrap_tickets: Dict[str, float] = {}
        self._cookie_sessions: set[str] = set()
        from sentinel_modules.policy_service import (
            DEFAULT_SAFE_MODE_LOCK,
            PolicyApprovalService,
        )
        self.policy_service = PolicyApprovalService(
            str(self.state_dir / "policy_decisions.db"),
            profile="recommend_only",
            safe_mode_lock_path=(
                str(self.state_dir / "safe_mode.lock") if self.sandbox_mode else DEFAULT_SAFE_MODE_LOCK
            ),
        )
        from sentinel_modules.wan_manager import MobileManWanManager
        self.wan_manager = MobileManWanManager(
            state_dir=(self.state_dir / "wan") if self.sandbox_mode else None
        )
        self.audit = UnityAuditLedger(self.state_dir / "unity_audit.jsonl")
        self.cloud_keys = CloudKeyStore(self.state_dir / "cloud_gemini.key")
        self.workspaces = WorkspaceStore(self.state_dir / "saved_workspaces.json")
        self.hive_bus = HubAndSpokeHiveBus(sandbox_mode=self.sandbox_mode)
        self.orchestrator = UnityOrchestrator(role=role, sandbox_mode=self.sandbox_mode)
        self.telemetry = UnityTelemetryCollector(
            role=role,
            sandbox_mode=self.sandbox_mode,
            on_alert_event=self._forward_system_alert_to_chat,
        )
        self.executor = SkillExecutor(
            role=role,
            audit_ledger=self.audit,
            sandbox_mode=self.sandbox_mode,
            hive_bus=self.hive_bus,
        )
        self.ai_router = UnityAIRouter(
            executor=self.executor,
            hive_bus=self.hive_bus,
            cloud_keys=self.cloud_keys,
            provider=provider,
            ollama_model=ollama_model,
            cloud_model=cloud_model,
            use_ollama=use_ollama,
            prefs_path=self.state_dir / "ai_engine_prefs.json",
            default_role=role,
        )
        self._lock = threading.RLock()
        self.active_blueprint: Dict[str, Any] = copy.deepcopy(
            DEFAULT_GENUI_PRESETS["minimal_tier0" if role == "node" else "command_center"]
        )
        self._undo_stack: List[Dict[str, Any]] = []
        self._redo_stack: List[Dict[str, Any]] = []
        self.sniper = SniperEngine(
            hive_bus=self.hive_bus,
            executor=self.executor,
            audit=self.audit,
            ollama_url=self.ai_router.ollama_url,
        )
        self.cli_engine = UnityCLIEngine(self)
        self.ai_router.remote_executor = self.cli_engine.execute_remote
        self.stage_transcript: List[Dict[str, Any]] = [
            {
                "id": "boot-0",
                "ts_epoch": round(time.time(), 3),
                "input": "system:boot",
                "provider": "unity_hud",
                "intent": "chat",
                "reply": (
                    f"FritShield Unity {__version__} Stage online ({role.upper()} package, "
                    f"sandbox={self.sandbox_mode}). Compose custom UIs in the GenUI Studio or open the top-bar CLI Console dropdown (Ctrl+`)."
                ),
                "output": "",
            }
        ]
        self.audit.append("unity_hud_started", {"role": role, "sandbox_mode": self.sandbox_mode, "version": __version__})

    def issue_bootstrap_ticket(self, ttl_sec: float = 30.0) -> Tuple[str, int]:
        """Issues a short-lived, single-use browser bootstrap ticket so `self.token` never enters browser argv."""
        now = time.time()
        ttl = max(5, min(60, int(ttl_sec)))
        ticket = secrets.token_hex(32)
        with self._lock:
            expired = [k for k, exp in self._bootstrap_tickets.items() if exp <= now]
            for k in expired:
                self._bootstrap_tickets.pop(k, None)
            if len(self._bootstrap_tickets) >= 32:
                oldest = sorted(self._bootstrap_tickets.items(), key=lambda kv: kv[1])[:8]
                for k, _ in oldest:
                    self._bootstrap_tickets.pop(k, None)
            self._bootstrap_tickets[ticket] = now + ttl
        return ticket, ttl

    def consume_bootstrap_ticket(self, ticket: str) -> Optional[str]:
        """Atomically consumes a single-use bootstrap ticket and mints an isolated HttpOnly session cookie."""
        cand = str(ticket or "").strip()
        if not cand:
            return None
        now = time.time()
        with self._lock:
            exp = self._bootstrap_tickets.pop(cand, None)
            if exp is None or exp <= now:
                return None
            cookie_val = secrets.token_hex(32)
            if len(self._cookie_sessions) >= 64:
                self._cookie_sessions.pop()
            self._cookie_sessions.add(cookie_val)
            return cookie_val

    def verify_session_cookie(self, cookie_val: str) -> bool:
        cand = str(cookie_val or "").strip()
        if not cand:
            return False
        if hmac.compare_digest(cand, self.token):
            return True
        with self._lock:
            return any(hmac.compare_digest(cand, s) for s in self._cookie_sessions)

    def apply_blueprint(self, blueprint: Dict[str, Any], *, source: str = "genui") -> Dict[str, Any]:
        allowed_ids = {s["id"] for s in self.executor.list_skills()}
        clean = validate_genui_blueprint(blueprint, allowed_skill_ids=allowed_ids)
        with self._lock:
            self._undo_stack.append(copy.deepcopy(self.active_blueprint))
            if len(self._undo_stack) > 25:
                self._undo_stack = self._undo_stack[-25:]
            self._redo_stack.clear()
            self.active_blueprint = clean
        self.audit.append("genui_blueprint_applied", {"name": clean["name"], "widgets": len(clean["widgets"]), "source": source})
        return clean

    def undo_blueprint(self) -> Optional[Dict[str, Any]]:
        with self._lock:
            if not self._undo_stack:
                return None
            self._redo_stack.append(copy.deepcopy(self.active_blueprint))
            self.active_blueprint = self._undo_stack.pop()
            return copy.deepcopy(self.active_blueprint)

    def redo_blueprint(self) -> Optional[Dict[str, Any]]:
        with self._lock:
            if not self._redo_stack:
                return None
            self._undo_stack.append(copy.deepcopy(self.active_blueprint))
            self.active_blueprint = self._redo_stack.pop()
            return copy.deepcopy(self.active_blueprint)

    def record_stage_entry(self, *, user_input: str, res: Dict[str, Any]) -> None:
        raw_out = ""
        if isinstance(res.get("execution"), dict):
            raw_out = str(res["execution"].get("output") or "")
        elif res.get("output"):
            raw_out = str(res.get("output") or "")
        elif res.get("fleet_result"):
            raw_out = json.dumps(res["fleet_result"], indent=2)
        entry = {
            "id": f"st-{secrets.token_hex(4)}",
            "ts_epoch": round(time.time(), 3),
            "input": user_input[:240],
            "provider": str(res.get("provider") or res.get("mode") or "unity"),
            "intent": str(res.get("intent") or res.get("status") or "info"),
            "ok": bool(res.get("ok", True)),
            "reply": str(res.get("reply") or res.get("error") or res.get("title") or "Done"),
            "output": raw_out[:4000],
        }
        if res.get("barcode_svg"):
            entry["barcode_svg"] = str(res.get("barcode_svg"))
        elif isinstance(res.get("execution"), dict) and res["execution"].get("barcode_svg"):
            entry["barcode_svg"] = str(res["execution"].get("barcode_svg"))
        if res.get("pair_url"):
            entry["pair_url"] = str(res.get("pair_url"))
        elif isinstance(res.get("execution"), dict) and res["execution"].get("pair_url"):
            entry["pair_url"] = str(res["execution"].get("pair_url"))
        if isinstance(res.get("suggested_actions"), list) and res["suggested_actions"]:
            entry["suggested_actions"] = list(res["suggested_actions"])[:6]
        with self._lock:
            self.stage_transcript.append(entry)
            if len(self.stage_transcript) > 40:
                self.stage_transcript = self.stage_transcript[-40:]

        # Automatically digest secret-redacted HUD chat command requests & executions for local Sniper SFT training
        if not self.sandbox_mode:
            try:
                from sentinel_modules.sniper_digest import record_sniper_chat_interaction

                crafted = res.get("crafted_proposal") if isinstance(res.get("crafted_proposal"), dict) else {}
                apr = res.get("approval") if isinstance(res.get("approval"), dict) else {}
                exec_info = res.get("execution") if isinstance(res.get("execution"), dict) else {}
                record_sniper_chat_interaction(
                    user_prompt=user_input,
                    intent=entry["intent"],
                    target_node=str(res.get("target_node") or crafted.get("target_node") or "local"),
                    skill_id=str(apr.get("skill_id") or exec_info.get("skill_id") or ""),
                    tool_id=str(crafted.get("tool_id") or res.get("operation") or ""),
                    command_class=str(crafted.get("command_class") or ""),
                    command_preview=str(crafted.get("command_preview") or apr.get("command_preview") or res.get("command_preview") or ""),
                    explanation=str(crafted.get("explanation") or entry["reply"]),
                    mutating=bool(crafted.get("mutating", bool(apr))),
                    operator_approved=False,
                    abstained=bool(res.get("abstained") or res.get("abstain") or entry["intent"] in ("abstain", "sniper_abstain")),
                )
            except Exception:
                pass

    def _forward_system_alert_to_chat(self, ev: Dict[str, Any]) -> None:
        """Broadcast critical/alert System Reporting Log events into the shared Fleet Chat Room."""
        unit = str(ev.get("unit") or "system").strip()
        msg = str(ev.get("message") or "").strip()
        if not msg:
            return
        try:
            self.hive_bus.post_chat_message(
                f"[ALERT] {unit}: {msg[:220]}",
                room="fleet",
                user=f"system:{self.executor.role}",
            )
        except Exception:
            pass

    def set_role(self, role: str) -> Dict[str, Any]:
        if not self.sandbox_mode:
            raise SkillSecurityError("Role switching is only allowed in sandbox mode.")
        if role not in ("host", "node"):
            raise ValueError("role must be 'host' or 'node'")
        with self._lock:
            self.executor.set_role(role)
            self.orchestrator.set_role(role)
            self.telemetry.set_role(role)
            self._undo_stack.clear()
            self._redo_stack.clear()
            self.active_blueprint = copy.deepcopy(
                DEFAULT_GENUI_PRESETS["minimal_tier0" if role == "node" else "command_center"]
            )
        self.audit.append("sandbox_role_switched", {"role": role})
        return self.get_state()

    def get_state(self) -> Dict[str, Any]:
        with self._lock:
            role = self.executor.role
            state_obj: Dict[str, Any] = {
                "version": __version__,
                "role": role,
                "package_name": f"fritshield-unity-{role}",
                "sandbox_mode": self.sandbox_mode,
                "pull_only_boundary": True,
                "topology": "hub_and_spoke",
                "ai_engine": self.ai_router.engine_status(),
                "pipeline": self.orchestrator.get_pipeline(),
                "skills": self.executor.list_skills(),
                "approvals": self.executor.list_approvals(),
                "remote_sessions": self._list_bashcraft_remote_sessions(),
                "bashcraft_tools": self._list_bashcraft_tools(),
                "fleet": self.hive_bus.get_fleet_snapshot(),
                "messages": self.hive_bus.get_messages(),
                "chat_room": self.hive_bus.get_chat_room(room="fleet", since=0),
                "journal": self.telemetry.get_journal(limit=100),
                "updater": self.hive_bus.get_updater_status(),
                "audit_verify": self.audit.verify(),
                "audit_recent": self.audit.recent(25),
                "blueprint": self.active_blueprint,
                "presets": list(DEFAULT_GENUI_PRESETS.keys()),
                "can_undo": bool(self._undo_stack),
                "can_redo": bool(self._redo_stack),
                "saved_workspaces": self.workspaces.list_workspaces(),
                "genui_primitives": sorted(ALLOWED_COMPONENT_KINDS),
                "allowed_services": list(ALLOWED_RESTART_SERVICES_HOST if role == "host" else ALLOWED_RESTART_SERVICES_NODE),
                "allowed_scan_roots": list(ALLOWED_SCAN_ROOTS),
                "allowed_postures": list(ALLOWED_POSTURES),
                "allowed_c2_actions": list(ALLOWED_NODE_C2_ACTIONS),
                "sniper": {
                    "profile": self.sniper.profile_status(
                        (self.ai_router.list_available_ollama_models() or {}).get("installed_models") or []
                    ),
                    "operations": [
                        {"id": op_id, "title": spec["title"], "risk_tier": spec["risk_tier"], "transport": spec["transport"]}
                        for op_id, spec in SNIPER_OPERATION_SPECS.items()
                        if op_id != "abstain"
                    ],
                    "executions": self.sniper.list_executions(25),
                },
                "cli_prompt": self.cli_engine.prompt_label(),
                "cli_history": list(self.cli_engine.history[-30:]),
                "telemetry": self.telemetry.get_snapshot(),
                "stage_transcript": list(reversed(self.stage_transcript[-20:])),
            }
            state_obj["guide_context"] = recommend_section_for_state(state_obj, page="deck")
            return state_obj

    @staticmethod
    def _list_bashcraft_remote_sessions() -> List[Dict[str, Any]]:
        try:
            from bashcraft.remote_admin import RemoteAdminManager
            return RemoteAdminManager().list_sessions(include_closed=False)
        except Exception:
            return []

    @staticmethod
    def _list_bashcraft_tools() -> List[Dict[str, str]]:
        try:
            from sentinel_modules.bashcraft import list_bashcraft_tools
            return list_bashcraft_tools()
        except Exception:
            return []

    def _ensure_drop_staging_root(self) -> Path:
        root = self.state_dir / "drop_staging"
        root.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(root, 0o700)
        except OSError:
            pass
        cutoff = time.time() - DROP_STAGING_RETENTION_SEC
        for child in list(root.iterdir()):
            try:
                if child.stat().st_mtime < cutoff:
                    if child.is_dir() and not child.is_symlink():
                        shutil.rmtree(child, ignore_errors=True)
                    else:
                        child.unlink(missing_ok=True)
            except OSError:
                pass
        return root

    def resolve_drop_sources(self, *, uris: List[str], paths: List[str]) -> Dict[str, Any]:
        """Resolve local file:// URIs or local filesystem paths dropped from the Host desktop (zero-copy)."""
        if self.executor.role != "host":
            raise SkillSecurityError("Host -> Node drag-and-drop transfer is only available on the Host package.")
        candidates: List[Path] = []
        for raw_uri in uris or []:
            s = str(raw_uri or "").strip()
            if not s or s.startswith("#"):
                continue
            parsed = urlparse(s)
            if parsed.scheme == "file":
                if parsed.netloc and parsed.netloc.lower() not in ("", "localhost", "127.0.0.1"):
                    raise SkillSecurityError(f"Refusing non-local file URI host: {parsed.netloc!r}")
                candidates.append(Path(unquote(parsed.path)))
            elif not parsed.scheme and (s.startswith("/") or s.startswith("~/")):
                candidates.append(Path(s).expanduser())
        for raw_path in paths or []:
            s = str(raw_path or "").strip()
            if s:
                candidates.append(Path(s).expanduser())
        if not candidates:
            raise ValueError("No local file:// URI or Host path found in drop payload.")

        items: List[Dict[str, Any]] = []
        seen: set[str] = set()
        for cand in candidates[:32]:
            resolved = _validate_local_drop_path(cand)
            key = str(resolved)
            if key in seen:
                continue
            seen.add(key)
            size_bytes = 0
            try:
                if resolved.is_file():
                    size_bytes = resolved.stat().st_size
                elif resolved.is_dir():
                    for r_dir, _dnames, fnames in os.walk(resolved, followlinks=False):
                        for fn in fnames:
                            fp = Path(r_dir) / fn
                            if not fp.is_symlink():
                                size_bytes += fp.stat().st_size
            except OSError:
                pass
            items.append(
                {
                    "local_path": key,
                    "display_name": resolved.name,
                    "is_dir": resolved.is_dir(),
                    "size_bytes": size_bytes,
                }
            )

        primary = items[0]
        self.audit.append(
            "drop_local_path_resolved",
            {"count": len(items), "primary": primary["display_name"], "mode": "direct_local_path"},
        )
        return {
            "ok": True,
            "mode": "direct_local_path",
            "local_path": primary["local_path"],
            "display_name": primary["display_name"] if len(items) == 1 else f"{len(items)} items ({primary['display_name']}...)",
            "is_dir": primary["is_dir"] or len(items) > 1,
            "size_bytes": sum(int(i["size_bytes"]) for i in items),
            "items": items,
        }

    def stage_browser_drop_stream(
        self,
        stream: BinaryIO,
        *,
        content_length: int,
        filename: str,
        batch_id: Optional[str] = None,
        rel_path: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Stream-stage a browser File/folder drop into 0700 local Host staging so BashCraft can send it."""
        if self.executor.role != "host":
            raise SkillSecurityError("Host -> Node drag-and-drop transfer is only available on the Host package.")
        if content_length < 0 or content_length > MAX_DROP_UPLOAD_BYTES:
            raise SkillSecurityError(
                f"Browser drop exceeds {MAX_DROP_UPLOAD_BYTES // (1024 * 1024)} MiB stream limit; paste the local Host path directly for multi-GB disk images."
            )

        clean_rel = _sanitize_drop_relpath(rel_path if rel_path else filename)
        clean_batch = str(batch_id or "").strip().lower()
        if clean_batch:
            if not re.fullmatch(r"[0-9a-f]{8,32}", clean_batch):
                raise SkillSecurityError("Invalid drop batch_id.")
        else:
            clean_batch = secrets.token_hex(8)

        root = self._ensure_drop_staging_root()
        batch_dir = (root / clean_batch).resolve()
        if batch_dir.parent != root.resolve():
            raise SkillSecurityError("Invalid drop staging batch directory.")
        batch_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(batch_dir, 0o700)
        except OSError:
            pass

        dest_file = (batch_dir / clean_rel).resolve()
        if not str(dest_file).startswith(str(batch_dir) + os.sep):
            raise SkillSecurityError("Blocked path traversal in dropped relative path.")
        dest_file.parent.mkdir(parents=True, exist_ok=True)

        remaining = content_length
        written = 0
        with open(dest_file, "wb") as fh:
            while remaining > 0:
                chunk = stream.read(min(262144, remaining))
                if not chunk:
                    break
                fh.write(chunk)
                written += len(chunk)
                remaining -= len(chunk)
        try:
            os.chmod(dest_file, 0o600)
        except OSError:
            pass

        top_entries = sorted(batch_dir.iterdir(), key=lambda p: p.name)
        if len(top_entries) == 1:
            effective = _validate_local_drop_path(top_entries[0])
            display_name = effective.name
            is_dir = effective.is_dir()
        else:
            effective = _validate_local_drop_path(batch_dir)
            display_name = f"{len(top_entries)} items staged"
            is_dir = True

        total_bytes = 0
        file_count = 0
        for r_dir, _dnames, fnames in os.walk(batch_dir, followlinks=False):
            for fn in fnames:
                fp = Path(r_dir) / fn
                if not fp.is_symlink():
                    file_count += 1
                    total_bytes += fp.stat().st_size

        self.audit.append(
            "drop_file_staged",
            {
                "batch_id": clean_batch,
                "filename": posixpath.basename(clean_rel),
                "written_bytes": written,
                "file_count": file_count,
            },
        )
        return {
            "ok": True,
            "mode": "browser_staged",
            "batch_id": clean_batch,
            "local_path": str(effective),
            "staged_file": str(dest_file),
            "display_name": display_name,
            "is_dir": is_dir,
            "file_count": file_count,
            "size_bytes": total_bytes,
        }


def create_unity_server(
    *,
    host: str = "127.0.0.1",
    port: int = 8797,
    runtime: UnityRuntime | None = None,
) -> Tuple[ThreadingHTTPServer, UnityRuntime]:
    if host not in ALLOWED_LOOPBACK_HOSTS:
        raise ValueError(f"Refusing non-loopback HUD bind address: {host!r}")
    rt = runtime or UnityRuntime()

    class UnityRequestHandler(BaseHTTPRequestHandler):
        server_version = f"FritShieldUnityHUD/{__version__}"

        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.end_headers()
            self.wfile.write(body)

        def _send_file(self, path: Path, content_type: str, *, inject_token: bool = False) -> None:
            data = path.read_bytes()
            if inject_token:
                data = data.replace(b"__UNITY_TOKEN__", rt.token.encode("utf-8"))
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'",
            )
            self.end_headers()
            self.wfile.write(data)

        def _check_host_header(self) -> bool:
            raw_host = (self.headers.get("Host") or "").split(":")[0].strip("[]").lower()
            return raw_host in ALLOWED_LOOPBACK_HOSTS

        def _extract_session_cookie(self) -> str:
            raw_cookie = self.headers.get("Cookie") or ""
            for part in raw_cookie.split(";"):
                if "=" in part:
                    k, v = part.split("=", 1)
                    if k.strip() == "fritshield_unity_session":
                        return v.strip()
            return ""

        def _check_api_auth(self) -> bool:
            if not self._check_host_header():
                return False
            supplied = (self.headers.get("X-Unity-Token") or "").strip()
            if supplied and hmac.compare_digest(supplied, rt.token):
                return True
            cookie_tok = self._extract_session_cookie()
            return rt.verify_session_cookie(cookie_tok)

        def _check_mutating_auth(self) -> bool:
            if not self._check_host_header():
                return False
            origin = self.headers.get("Origin")
            if origin:
                parsed = urlparse(origin)
                if (parsed.hostname or "").lower() not in ALLOWED_LOOPBACK_HOSTS:
                    return False
            supplied = (self.headers.get("X-Unity-Token") or "").strip()
            if supplied and hmac.compare_digest(supplied, rt.token):
                return True
            cookie_tok = self._extract_session_cookie()
            return rt.verify_session_cookie(cookie_tok)

        def _read_json_body(self) -> Dict[str, Any]:
            length = int(self.headers.get("Content-Length") or "0")
            if length < 0 or length > 131072:
                raise ValueError("Request body too large.")
            if length == 0:
                return {}
            raw = self.rfile.read(length).decode("utf-8")
            obj = json.loads(raw)
            if not isinstance(obj, dict):
                raise ValueError("JSON body must be an object.")
            return obj

        def do_GET(self) -> None:
            if not self._check_host_header():
                self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "invalid_host_header"})
                return
            parsed_url = urlparse(self.path)
            path = parsed_url.path
            if path in ("/", "/index.html"):
                # Single-use bootstrap ticket exchange: consumes ?ticket=<one-time-30s> atomically,
                # mints an isolated HttpOnly SameSite=Strict session cookie, and redirects to / so
                # the long-lived HUD session token NEVER appears in browser process argv or URLs.
                qs = parse_qs(parsed_url.query or "")
                boot_ticket = (qs.get("ticket") or [""])[0].strip()
                if boot_ticket:
                    cookie_val = rt.consume_bootstrap_ticket(boot_ticket)
                    if cookie_val:
                        self.send_response(HTTPStatus.SEE_OTHER)
                        self.send_header("Location", "/")
                        self.send_header(
                            "Set-Cookie",
                            f"fritshield_unity_session={cookie_val}; HttpOnly; SameSite=Strict; Path=/",
                        )
                        self.send_header("Cache-Control", "no-store")
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                self._send_file(STATIC_DIR / "index.html", "text/html; charset=utf-8", inject_token=False)
                return
            if path == "/styles.css":
                self._send_file(STATIC_DIR / "styles.css", "text/css; charset=utf-8")
                return
            if path == "/app.js":
                self._send_file(STATIC_DIR / "app.js", "application/javascript; charset=utf-8")
                return
            if path.startswith("/api/v1/") and not self._check_api_auth():
                self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "unauthorized"})
                return
            if path in ("/api/v1/health", "/api/health"):
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "version": __version__,
                        "role": rt.executor.role,
                        "sandbox_mode": rt.sandbox_mode,
                        "ai_provider": rt.ai_router.provider,
                    },
                )
                return
            if path == "/api/v1/state":
                self._send_json(HTTPStatus.OK, rt.get_state())
                return
            if path == "/api/v1/policy/status":
                from sentinel_modules.policy_service import is_safe_mode_active
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "profile": rt.policy_service.profile,
                        "safe_mode": is_safe_mode_active(rt.policy_service.safe_mode_lock_path),
                        "pending_approvals": rt.policy_service.list_pending(),
                    },
                )
                return
            if path == "/api/v1/mobileman/wan":
                if rt.executor.role != "host":
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Host-only capability"})
                    return
                st = rt.wan_manager.get_state()
                try:
                    from sentinel_modules.mobile_tls import detect_lan_ipv4s
                    lan_ips = detect_lan_ipv4s()
                    lan_ip = lan_ips[0] if lan_ips else "192.0.2.10"
                except Exception:
                    lan_ip = "192.0.2.10"
                st["lan_app_base_url"] = f"https://{lan_ip}:8791"
                self._send_json(HTTPStatus.OK, st)
                return
            if path == "/api/v1/telemetry":
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "telemetry": rt.telemetry.get_snapshot(),
                        "remote_sessions": rt._list_bashcraft_remote_sessions(),
                    },
                )
                return
            if path == "/api/v1/bashcraft/status":
                try:
                    from bashcraft.carrier import CLICarrier
                    from sentinel_modules.bashcraft import list_bashcraft_tools

                    c = CLICarrier()
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            "active_carrier": c.active_carrier.value,
                            "carriers": c.list_carriers(),
                            "tools": list_bashcraft_tools(),
                            "remote_sessions": rt._list_bashcraft_remote_sessions(),
                        },
                    )
                except Exception as exc:
                    self._send_json(HTTPStatus.OK, {"ok": False, "error": str(exc), "remote_sessions": []})
                return
            if path.startswith("/api/v1/nodes/") and path.endswith("/suggestions"):
                parts = path.strip("/").split("/")
                nid = parts[3] if len(parts) >= 5 else ""
                from .node_advisor import build_node_suggestions

                sug = build_node_suggestions(
                    nid,
                    fleet_snapshot=rt.hive_bus.get_fleet_snapshot(),
                    remote_sessions=rt._list_bashcraft_remote_sessions(),
                    role=rt.executor.role,
                )
                self._send_json(HTTPStatus.OK, sug)
                return
            if path == "/api/v1/cli/knowledge":
                self._send_json(HTTPStatus.OK, {"ok": True, **rt.cli_engine.get_knowledge_index()})
                return
            if path == "/api/v1/guide/sections":
                qs = parse_qs(urlparse(self.path).query)
                page = ((qs.get("page") or ["deck"])[0] or "deck").strip().lower()
                allowed_ids = {s["id"] for s in rt.executor.list_skills()}
                idx = load_user_guide_index()
                rec = recommend_section_for_state(rt.get_state(), page=page)
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "source_loaded": bool(idx.get("source_path")),
                        "recommended": rec,
                        "terms_count": len(idx.get("terms") or []),
                        "sections": list_guide_sections(role=rt.executor.role, allowed_skill_ids=allowed_ids),
                    },
                )
                return
            if path == "/api/v1/guide/section":
                qs = parse_qs(urlparse(self.path).query)
                sec_id = ((qs.get("id") or ["visual_tour"])[0] or "visual_tour").strip()
                allowed_ids = {s["id"] for s in rt.executor.list_skills()}
                sec = get_guide_section(sec_id, role=rt.executor.role, allowed_skill_ids=allowed_ids)
                if sec is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Unknown guide section: {sec_id}"})
                    return
                self._send_json(HTTPStatus.OK, {"ok": True, "section": sec})
                return
            if path == "/api/v1/guide/search":
                qs = parse_qs(urlparse(self.path).query)
                q = ((qs.get("q") or [""])[0] or "").strip()
                allowed_ids = {s["id"] for s in rt.executor.list_skills()}
                res = search_user_guide(q, role=rt.executor.role, allowed_skill_ids=allowed_ids, limit=6)
                self._send_json(HTTPStatus.OK, res)
                return
            if path == "/api/v1/ai/models":
                self._send_json(HTTPStatus.OK, {"ok": True, **rt.ai_router.list_available_ollama_models()})
                return
            if path == "/api/v1/sniper/status":
                models = (rt.ai_router.list_available_ollama_models() or {}).get("installed_models") or []
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "profile": rt.sniper.profile_status(models),
                        "executions": rt.sniper.list_executions(25),
                    },
                )
                return
            if path == "/api/v1/chat/room":
                qs = parse_qs(urlparse(self.path).query)
                room = (qs.get("room") or ["fleet"])[0]
                raw_since = (qs.get("since") or ["0"])[0] or "0"
                try:
                    since = int(raw_since)
                except ValueError:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "invalid_since_param"})
                    return
                self._send_json(HTTPStatus.OK, rt.hive_bus.get_chat_room(room=room, since=since))
                return
            if path == "/api/v1/chat/history":
                qs = parse_qs(urlparse(self.path).query)
                room = (qs.get("room") or ["fleet"])[0]
                try:
                    before = int((qs.get("before") or ["0"])[0] or 0)
                    limit = int((qs.get("limit") or ["200"])[0] or 200)
                except ValueError:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "invalid_history_params"})
                    return
                self._send_json(HTTPStatus.OK, rt.hive_bus.get_chat_history(room=room, before=before, limit=limit))
                return
            if path == "/api/v1/bashcraft/atlas":
                from sentinel_modules.bashcraft import BASHCRAFT_TOOLS, load_bashcraft_linux_atlas
                atlas = load_bashcraft_linux_atlas()
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "atlas": atlas,
                        "tools": {k: {"category": v["category"], "risk": v["risk"], "authority_tier": v["authority_tier"], "desc": v["desc"]} for k, v in BASHCRAFT_TOOLS.items()},
                    },
                )
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "not_found"})

        def do_DELETE(self) -> None:
            if not self._check_mutating_auth():
                self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "unauthorized_or_bad_origin"})
                return
            path = urlparse(self.path).path
            if path == "/api/v1/ai/cloud-key":
                qs = parse_qs(urlparse(self.path).query)
                prov = ((qs.get("provider") or ["gemini"])[0] or "gemini").strip().lower()
                status = rt.cloud_keys.clear_key(provider=prov)
                rt.audit.append("cloud_key_cleared", {"role": rt.executor.role, "provider": prov})
                self._send_json(HTTPStatus.OK, {"ok": True, "cloud_key": status, "cloud_providers": rt.cloud_keys.all_status()})
                return
            if path.startswith("/api/v1/genui/workspaces/"):
                wid = path.split("/api/v1/genui/workspaces/", 1)[1].strip("/")
                deleted = rt.workspaces.delete_workspace(wid)
                self._send_json(HTTPStatus.OK if deleted else HTTPStatus.NOT_FOUND, {"ok": deleted, "id": wid})
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "not_found"})

        def do_POST(self) -> None:
            path = urlparse(self.path).path
            if path == "/auth/bootstrap":
                # Single-use POST ticket exchange from a user-private 0600 local launcher HTML form:
                # neither the session token NOR the one-time ticket ever appears in browser argv/URL.
                if not self._check_host_header():
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "invalid_host_header"})
                    return
                origin = (self.headers.get("Origin") or "").strip()
                if origin and origin != "null":
                    parsed_o = urlparse(origin)
                    if (parsed_o.hostname or "").lower() not in ALLOWED_LOOPBACK_HOSTS:
                        self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "bad_origin"})
                        return
                try:
                    clen = int(self.headers.get("Content-Length") or "0")
                except ValueError:
                    clen = -1
                if clen <= 0 or clen > 512:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "invalid_bootstrap_body"})
                    return
                raw_form = self.rfile.read(clen).decode("utf-8", errors="ignore")
                form_qs = parse_qs(raw_form)
                boot_ticket = (form_qs.get("ticket") or [""])[0].strip()
                cookie_val = rt.consume_bootstrap_ticket(boot_ticket)
                if not cookie_val:
                    self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "invalid_or_expired_ticket"})
                    return
                self.send_response(HTTPStatus.SEE_OTHER)
                self.send_header("Location", "/")
                self.send_header(
                    "Set-Cookie",
                    f"fritshield_unity_session={cookie_val}; HttpOnly; SameSite=Strict; Path=/",
                )
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return

            if not self._check_mutating_auth():
                self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "unauthorized_or_bad_origin"})
                return
            try:
                if path == "/api/v1/transfer/stage":
                    clen = int(self.headers.get("Content-Length") or "0")
                    fname = self.headers.get("X-Drop-Filename") or ""
                    batch_id = self.headers.get("X-Drop-Batch") or None
                    rel_path = self.headers.get("X-Drop-Relpath") or None
                    res = rt.stage_browser_drop_stream(
                        self.rfile,
                        content_length=clen,
                        filename=fname,
                        batch_id=batch_id,
                        rel_path=rel_path,
                    )
                    self._send_json(HTTPStatus.OK, res)
                    return

                body = self._read_json_body()
                if path == "/api/v1/transfer/resolve-drop":
                    uris = body.get("uris") if isinstance(body.get("uris"), list) else []
                    paths = body.get("paths") if isinstance(body.get("paths"), list) else []
                    res = rt.resolve_drop_sources(
                        uris=[str(u) for u in uris],
                        paths=[str(p) for p in paths],
                    )
                    self._send_json(HTTPStatus.OK, res)
                    return

                if path == "/api/v1/auth/bootstrap-ticket":
                    # Only the holder of the 0600 file-backed X-Unity-Token may mint a one-time browser ticket.
                    supplied_hdr = (self.headers.get("X-Unity-Token") or "").strip()
                    if not supplied_hdr or not hmac.compare_digest(supplied_hdr, rt.token):
                        self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "x_unity_token_required"})
                        return
                    ticket, ttl = rt.issue_bootstrap_ticket(ttl_sec=15.0)
                    self._send_json(HTTPStatus.OK, {"ok": True, "ticket": ticket, "expires_in": ttl})
                    return

                if path == "/api/v1/ai/ask":
                    prompt_str = str(body.get("prompt") or "")
                    target_node = str(body.get("target_node") or "local").strip()
                    if target_node and target_node != "local":
                        res = rt.cli_engine.execute_remote(
                            target_node,
                            prompt_str,
                            confirm_id=body.get("confirm_id"),
                        )
                        rt.record_stage_entry(user_input=f"[{target_node}] {prompt_str}", res=res)
                        self._send_json(HTTPStatus.OK if (res.get("ok") or res.get("confirm_required")) else HTTPStatus.BAD_REQUEST, res)
                        return
                    res = rt.ai_router.handle_request(
                        prompt_str,
                        provider_override=body.get("provider"),
                        allow_ollama=body.get("allow_ollama"),
                        current_blueprint=rt.active_blueprint,
                    )
                    if res.get("blueprint") and res.get("intent") in ("genui", "guide_help"):
                        rt.apply_blueprint(res["blueprint"], source="ai_ask")
                    rt.record_stage_entry(user_input=prompt_str, res=res)
                    self._send_json(HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_REQUEST, res)
                    return

                if path == "/api/v1/guide/manifest":
                    sec_id = str(body.get("section_id") or body.get("section") or "").strip()
                    mode = str(body.get("mode") or "pin").strip().lower()
                    if mode not in ("pin", "replace"):
                        mode = "pin"
                    if not sec_id:
                        rec = recommend_section_for_state(rt.get_state(), page=str(body.get("page") or "deck"))
                        sec_id = rec["section_id"]
                    allowed_ids = {s["id"] for s in rt.executor.list_skills()}
                    sec = get_guide_section(sec_id, role=rt.executor.role, allowed_skill_ids=allowed_ids)
                    if sec is None:
                        raise ValueError(f"Unknown guide section: {sec_id!r}")
                    bp = manifest_guide_into_blueprint(
                        rt.active_blueprint,
                        sec["id"],
                        role=rt.executor.role,
                        allowed_skill_ids=allowed_ids,
                        mode=mode,
                    )
                    applied = rt.apply_blueprint(bp, source=f"guide_coach:{sec['id']}")
                    rt.audit.append("guide_section_manifested", {"section_id": sec["id"], "mode": mode})
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            "section_id": sec["id"],
                            "section_title": sec["short_title"],
                            "mode": mode,
                            "reply": f"Manifested User's Guide section '{sec['short_title']}' into your live GenUI workspace.",
                            "blueprint": applied,
                        },
                    )
                    return

                if path == "/api/v1/chat/post":
                    text = str(body.get("text") or "")
                    room = str(body.get("room") or "fleet")
                    user = str(body.get("user") or "operator")
                    res = rt.hive_bus.post_chat_message(text, room=room, user=user)
                    self._send_json(HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_REQUEST, res)
                    return

                if path == "/api/v1/remote/exec":
                    target_node = str(body.get("target_node") or "*").strip()
                    cmd_str = str(body.get("command") or body.get("prompt") or "")
                    res = rt.cli_engine.execute_remote(
                        target_node,
                        cmd_str,
                        confirm_id=body.get("confirm_id"),
                    )
                    rt.record_stage_entry(user_input=f"[remote:{target_node}] {cmd_str}", res=res)
                    self._send_json(HTTPStatus.OK if (res.get("ok") or res.get("confirm_required")) else HTTPStatus.BAD_REQUEST, res)
                    return

                if path == "/api/v1/sniper/plan":
                    instruction = str(body.get("instruction") or body.get("prompt") or "")
                    target_node = str(body.get("target_node") or "*").strip()
                    use_llm = bool(body.get("use_llm", bool(rt.ai_router.use_ollama)))
                    res = rt.sniper.plan(
                        instruction,
                        target_node=target_node,
                        use_llm=use_llm,
                        ollama_model=body.get("model"),
                    )
                    self._send_json(HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_REQUEST, res)
                    return

                if path == "/api/v1/sniper/exec":
                    instruction = str(body.get("instruction") or body.get("prompt") or "")
                    target_node = str(body.get("target_node") or "*").strip()
                    use_llm = bool(body.get("use_llm", bool(rt.ai_router.use_ollama)))
                    res = rt.sniper.execute(
                        instruction,
                        target_node=target_node,
                        confirm_id=body.get("confirm_id"),
                        use_llm=use_llm,
                        ollama_model=body.get("model"),
                        dry_run=bool(body.get("dry_run", False)),
                    )
                    rt.record_stage_entry(user_input=f"[sniper:{target_node}] {instruction}", res=res)
                    http_ok = bool(res.get("ok") or res.get("confirm_required") or res.get("intent") == "approval_required")
                    self._send_json(HTTPStatus.OK if http_ok else HTTPStatus.BAD_REQUEST, res)
                    return

                # --- Program-Aware CLI Dropdown APIs ---
                if path == "/api/v1/cli/exec":
                    cmd_line = str(body.get("command") or "")
                    target_node = str(body.get("target_node") or "local").strip()
                    first_tok = (cmd_line.strip().lstrip("/").split() or [""])[0].lower()
                    is_hub_routed_cmd = first_tok in (
                        "sniper",
                        "node",
                        "remote",
                        "fleet",
                        "c2",
                        "bashcraft",
                        "ui",
                        "approve",
                        "reject",
                        "approvals",
                        "runbook",
                    )
                    if target_node and target_node != "local" and not is_hub_routed_cmd:
                        res = rt.cli_engine.execute_remote(
                            target_node,
                            cmd_line,
                            confirm_id=body.get("confirm_id"),
                        )
                        if cmd_line.strip():
                            rt.record_stage_entry(user_input=f"[{target_node}]$ {cmd_line}", res=res)
                        self._send_json(HTTPStatus.OK, res)
                        return
                    res = rt.cli_engine.execute(cmd_line, confirm_id=body.get("confirm_id"))
                    if cmd_line.strip() and res.get("intent") != "clear_cli":
                        rt.record_stage_entry(user_input=f"$ {cmd_line}", res=res)
                    self._send_json(HTTPStatus.OK, res)
                    return

                if path == "/api/v1/cli/complete":
                    partial = str(body.get("input") or "")
                    self._send_json(HTTPStatus.OK, rt.cli_engine.complete(partial))
                    return

                # --- Composable GenUI v2 APIs ---
                if path == "/api/v1/genui/compose":
                    prompt_str = str(body.get("prompt") or "")
                    mode = str(body.get("mode") or "generate").strip().lower()
                    if mode not in ("generate", "refine"):
                        mode = "generate"
                    target_node = str(body.get("target_node") or "local").strip() or "local"
                    res = rt.ai_router.compose_genui(
                        prompt_str,
                        mode=mode,
                        provider_override=body.get("provider"),
                        current_blueprint=rt.active_blueprint,
                        target_node=target_node,
                        confirm_id=body.get("confirm_id"),
                        remote_executor=rt.cli_engine.execute_remote,
                    )
                    if res.get("ok") and res.get("intent") == "genui" and res.get("blueprint"):
                        rt.apply_blueprint(res["blueprint"], source=f"genui_{mode}")
                    stage_tag = f"[genui:{mode}@{target_node}]" if target_node != "local" else f"[genui:{mode}]"
                    rt.record_stage_entry(user_input=f"{stage_tag} {prompt_str}", res=res)
                    http_ok = bool(res.get("ok") or res.get("confirm_required") or res.get("intent") == "approval_required")
                    self._send_json(HTTPStatus.OK if http_ok else HTTPStatus.BAD_REQUEST, res)
                    return

                if path == "/api/v1/genui/undo":
                    bp = rt.undo_blueprint()
                    self._send_json(HTTPStatus.OK, {"ok": bp is not None, "blueprint": bp or rt.active_blueprint})
                    return

                if path == "/api/v1/genui/redo":
                    bp = rt.redo_blueprint()
                    self._send_json(HTTPStatus.OK, {"ok": bp is not None, "blueprint": bp or rt.active_blueprint})
                    return

                if path == "/api/v1/genui/blueprint":
                    raw_bp = body.get("blueprint")
                    if not isinstance(raw_bp, dict):
                        raise ValueError("Provide a valid 'blueprint' JSON object.")
                    bp = rt.apply_blueprint(raw_bp, source="inspector_edit")
                    self._send_json(HTTPStatus.OK, {"ok": True, "blueprint": bp})
                    return

                if path == "/api/v1/genui/workspaces/save":
                    name = str(body.get("name") or "")
                    allowed_ids = {s["id"] for s in rt.executor.list_skills()}
                    saved = rt.workspaces.save_workspace(
                        name,
                        body.get("blueprint") if isinstance(body.get("blueprint"), dict) else rt.active_blueprint,
                        role=rt.executor.role,
                        allowed_skill_ids=allowed_ids,
                    )
                    rt.audit.append("genui_workspace_saved", {"id": saved["id"], "name": saved["name"]})
                    self._send_json(HTTPStatus.OK, {"ok": True, "workspace": saved})
                    return

                if path == "/api/v1/genui/workspaces/load":
                    wid = str(body.get("id") or "")
                    rec = rt.workspaces.get_workspace(wid)
                    if not rec:
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Workspace '{wid}' not found."})
                        return
                    bp = rt.apply_blueprint(rec["blueprint"], source=f"workspace:{wid}")
                    self._send_json(HTTPStatus.OK, {"ok": True, "workspace": rec, "blueprint": bp})
                    return

                if path == "/api/v1/ai/engine":
                    eng = rt.ai_router.configure_engine(
                        provider=body.get("provider"),
                        ollama_model=body.get("ollama_model"),
                        cloud_model=body.get("cloud_model"),
                    )
                    rt.audit.append("ai_engine_configured", {"provider": eng["provider"], "cloud_model": eng["cloud_model"]})
                    self._send_json(HTTPStatus.OK, {"ok": True, "ai_engine": eng})
                    return

                if path == "/api/v1/ai/cloud-key":
                    prov = str(body.get("provider") or "gemini").strip().lower()
                    status = rt.cloud_keys.save_key(str(body.get("api_key") or ""), provider=prov)
                    rt.audit.append("cloud_key_saved", {"provider": prov, "source": status["source"], "fingerprint": status["fingerprint"]})
                    self._send_json(HTTPStatus.OK, {"ok": True, "cloud_key": status, "cloud_providers": rt.cloud_keys.all_status()})
                    return

                if path == "/api/v1/stage/clear":
                    with rt._lock:
                        rt.stage_transcript.clear()
                    self._send_json(HTTPStatus.OK, {"ok": True})
                    return

                if path == "/api/v1/skills/run":
                    sid = str(body.get("skill_id") or "")
                    params = dict(body.get("params") or {})
                    res = rt.executor.request_skill(
                        sid,
                        params,
                        requested_by="hud_click",
                        reason=str(body.get("reason") or ""),
                    )
                    if isinstance(res, dict) and not res.get("suggested_actions"):
                        if res.get("status") == "executed":
                            sugs = rt.ai_router._build_contextual_suggested_actions(sid, params, res)
                            if sugs:
                                res["suggested_actions"] = sugs
                        elif res.get("status") == "approval_required" and params.get("node_id") and params.get("node_id") != "*":
                            nid = str(params["node_id"])
                            res["suggested_actions"] = [
                                {"type": "genui", "label": f"Open {nid} War Room", "tone": "primary", "prompt": f"build a containment war room for {nid}"},
                            ]
                    rt.record_stage_entry(user_input=f"/run {sid}", res=res)
                    self._send_json(HTTPStatus.OK, res)
                    return

                if path.startswith("/api/v1/nodes/") and path.endswith("/suggestions"):
                    parts = path.strip("/").split("/")
                    nid = parts[3] if len(parts) >= 5 else ""
                    from .node_advisor import build_node_suggestions

                    sug = build_node_suggestions(
                        nid,
                        fleet_snapshot=rt.hive_bus.get_fleet_snapshot(),
                        remote_sessions=rt._list_bashcraft_remote_sessions(),
                        role=rt.executor.role,
                    )
                    rt.record_stage_entry(
                        user_input=f"[advisor] next steps for {nid}",
                        res={
                            "ok": True,
                            "provider": "node_advisor",
                            "intent": "node_suggestions",
                            "reply": sug.get("summary") or f"Generated next steps for {nid}.",
                            "output": "\n".join(f"{i}. {s['title']}: {s['detail']}" for i, s in enumerate(sug.get("steps") or [], 1)),
                            "suggested_actions": sug.get("suggested_actions") or [],
                        },
                    )
                    self._send_json(HTTPStatus.OK, sug)
                    return

                if path.startswith("/api/v1/approvals/") and path.endswith(("/approve", "/reject")):
                    parts = path.strip("/").split("/")
                    approval_id = parts[3]
                    approve = parts[4] == "approve"
                    pending_map = {a["approval_id"]: a for a in rt.executor.list_approvals()}
                    pending_item = pending_map.get(approval_id) or {}
                    res = rt.executor.decide_approval(approval_id, approve=approve)
                    if approve and not rt.sandbox_mode and pending_item:
                        try:
                            from sentinel_modules.sniper_digest import record_sniper_chat_interaction

                            record_sniper_chat_interaction(
                                user_prompt=str(pending_item.get("reason") or pending_item.get("title") or ""),
                                intent="operator_approved_execution",
                                target_node=str((pending_item.get("params") or {}).get("node_id") or "local"),
                                skill_id=str(pending_item.get("skill_id") or ""),
                                command_preview=str(pending_item.get("command_preview") or ""),
                                explanation=str(pending_item.get("title") or ""),
                                mutating=True,
                                operator_approved=True,
                            )
                        except Exception:
                            pass
                    rt.record_stage_entry(
                        user_input=f"{'approve' if approve else 'reject'}:{approval_id}",
                        res=res,
                    )
                    self._send_json(HTTPStatus.OK, res)
                    return

                if path.startswith("/api/v1/bashcraft/sessions/") and path.endswith("/revoke"):
                    parts = path.strip("/").split("/")
                    session_id = parts[4]
                    from bashcraft.remote_admin import RemoteAdminManager
                    lease = RemoteAdminManager().revoke_session(
                        session_id,
                        revoked_by="hud_operator",
                        reason=str(body.get("reason") or "Revoked from Unity HUD"),
                    )
                    rt.audit.append("bashcraft_remote_revoked", {"session_id": lease.session_id, "node_id": lease.node_id})
                    self._send_json(HTTPStatus.OK, {"ok": True, "session": lease.to_dict()})
                    return

                if path == "/api/v1/mobileman/wan/config":
                    if rt.executor.role != "host":
                        self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Host-only capability"})
                        return
                    cfg = rt.wan_manager.update_config(
                        relay_url=body.get("relay_url") if "relay_url" in body else None,
                        vapid_public_key=body.get("vapid_public_key") if "vapid_public_key" in body else None,
                        reach_mode=body.get("reach_mode") if "reach_mode" in body else None,
                        enabled=body.get("enabled") if "enabled" in body else None,
                    )
                    rt.audit.append(
                        "mobileman_wan_config_updated",
                        {"reach_mode": cfg["reach_mode"], "enabled": cfg["enabled"], "has_relay": bool(cfg["relay_url"])},
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, "config": cfg})
                    return

                if path == "/api/v1/mobileman/wan/devices/register":
                    if rt.executor.role != "host":
                        self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Host-only capability"})
                        return
                    try:
                        from sentinel_modules.mobile_tls import detect_lan_ipv4s
                        lan_ips = detect_lan_ipv4s()
                        default_app_base = f"https://{lan_ips[0]}:8791" if lan_ips else "https://192.0.2.10:8791"
                    except Exception:
                        default_app_base = "https://192.0.2.10:8791"
                    app_base = str(body.get("app_base_url") or default_app_base).strip()
                    if not app_base.startswith("https://"):
                        raise ValueError("app_base_url must start with https://")
                    reg = rt.wan_manager.register_device(
                        device_id=str(body.get("device_id") or ""),
                        label=str(body.get("label") or ""),
                        include_key_in_qr=bool(body.get("include_key_in_qr", False)),
                        app_base_url=app_base,
                    )
                    rt.audit.append(
                        "mobileman_wan_device_registered",
                        {"device_id": reg["device_id"], "label": reg["label"], "zone": reg["zone"]},
                    )
                    self._send_json(HTTPStatus.OK, reg)
                    return

                if path == "/api/v1/mobileman/wan/devices/revoke":
                    if rt.executor.role != "host":
                        self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Host-only capability"})
                        return
                    res = rt.wan_manager.revoke_device(str(body.get("device_id") or ""))
                    rt.audit.append("mobileman_wan_device_revoked", {"device_id": res["device_id"], "revoked": res["revoked"]})
                    self._send_json(HTTPStatus.OK, res)
                    return

                if path == "/api/v1/genui/preset":
                    preset = str(body.get("preset") or "")
                    if preset in DEFAULT_GENUI_PRESETS:
                        bp = rt.apply_blueprint(DEFAULT_GENUI_PRESETS[preset], source=f"preset:{preset}")
                    elif isinstance(body.get("blueprint"), dict):
                        bp = rt.apply_blueprint(body["blueprint"], source="custom_blueprint")
                    else:
                        raise ValueError("Provide a valid 'preset' name or 'blueprint' object.")
                    self._send_json(HTTPStatus.OK, {"ok": True, "blueprint": bp})
                    return

                if path == "/api/v1/pipeline/next":
                    res = rt.orchestrator.run_next_stage()
                    rt.audit.append("pipeline_stage_executed", {"role": rt.executor.role, "stage": res.get("executed_stage")})
                    self._send_json(HTTPStatus.OK, res)
                    return

                if path == "/api/v1/pipeline/reset":
                    pipe = rt.orchestrator.reset_pipeline()
                    self._send_json(HTTPStatus.OK, {"ok": True, "pipeline": pipe})
                    return

                if path == "/api/v1/sandbox/role":
                    state = rt.set_role(str(body.get("role") or ""))
                    self._send_json(HTTPStatus.OK, {"ok": True, "state": state})
                    return

                if path == "/api/v1/policy/safe_mode":
                    from sentinel_modules.policy_service import disable_safe_mode, enable_safe_mode, is_safe_mode_active
                    enabled = bool(body.get("enabled", True))
                    reason = str(body.get("reason") or "hud_operator_toggle")[:200]
                    if enabled:
                        enable_safe_mode(reason, actor="hud_operator", lock_path=rt.policy_service.safe_mode_lock_path)
                    else:
                        disable_safe_mode(rt.policy_service.safe_mode_lock_path)
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            "safe_mode": is_safe_mode_active(rt.policy_service.safe_mode_lock_path),
                            "profile": rt.policy_service.profile,
                        },
                    )
                    return

                if path == "/api/v1/policy/profile":
                    new_prof = str(body.get("profile") or "").strip()
                    rt.policy_service.set_profile(new_prof, actor="hud_operator")
                    self._send_json(HTTPStatus.OK, {"ok": True, "profile": rt.policy_service.profile})
                    return

                if path == "/api/v1/bashcraft/craft":
                    from sentinel_modules.bashcraft import craft_command_proposal, sniper_ollama_command_crafter
                    intent = str(body.get("intent") or "").strip()
                    target_node = str(body.get("target_node") or "host").strip() or "host"
                    use_ai = bool(body.get("use_ai", rt.ai_router.use_ollama))
                    crafter_fn = (
                        (lambda q, tgt, atl: sniper_ollama_command_crafter(
                            q,
                            tgt,
                            atl,
                            ollama_url=rt.ai_router.ollama_url,
                            model=rt.ai_router.ollama_model,
                        ))
                        if use_ai
                        else None
                    )
                    crafted = craft_command_proposal(intent, target_node=target_node, ai_crafter=crafter_fn)
                    rt.audit.append(
                        "bashcraft_command_crafted",
                        {"target_node": target_node, "ok": crafted.get("ok"), "tool_id": (crafted.get("proposal") or {}).get("tool_id")},
                    )
                    self._send_json(HTTPStatus.OK if crafted.get("ok") else HTTPStatus.BAD_REQUEST, crafted)
                    return

                if path == "/api/v1/policy/approve":
                    aid = str(body.get("approval_id") or "").strip()
                    ok_a, msg_a, dec_a = rt.policy_service.approve(
                        aid, approver="hud_operator", approver_kind="human"
                    )
                    status_code = HTTPStatus.OK if ok_a else HTTPStatus.BAD_REQUEST
                    self._send_json(
                        status_code,
                        {"ok": ok_a, "message": msg_a, "decision": dec_a.to_dict() if dec_a else None},
                    )
                    return

                if path == "/api/v1/policy/revoke":
                    target_id = str(body.get("approval_id") or body.get("decision_id") or "").strip()
                    ok_r, msg_r = rt.policy_service.revoke(
                        target_id,
                        actor="hud_operator",
                        reason=str(body.get("reason") or "hud_operator_revoked"),
                    )
                    status_code = HTTPStatus.OK if ok_r else HTTPStatus.BAD_REQUEST
                    self._send_json(status_code, {"ok": ok_r, "message": msg_r})
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "not_found"})
            except (SkillSecurityError, ValueError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
            except Exception as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": str(exc)})

    httpd = ThreadingHTTPServer((host, port), UnityRequestHandler)
    if not rt.sandbox_mode:
        try:
            tok_dir = Path.home() / ".local" / "state" / "fritshield-unity"
            tok_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(tok_dir, 0o700)
            tok_file = tok_dir / "session.token"
            if not tok_file.is_symlink():
                fd = os.open(str(tok_file), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
                try:
                    os.write(fd, (rt.token + "\n").encode("utf-8"))
                finally:
                    os.close(fd)
        except OSError:
            pass
    return httpd, rt


def create_legacy_redirect_server(
    *,
    host: str = "127.0.0.1",
    port: int = 8787,
    target_url: str = "http://127.0.0.1:8797/",
) -> ThreadingHTTPServer:
    """
    Lightweight loopback-only HTTP redirector on legacy Sentinel Console port (:8787)
    so bookmarks, links, or browser tabs pointing to http://127.0.0.1:8787/ open the
    FritShield Unity HUD GUI automatically even when sentinel-console.service is stopped.
    """
    if host not in ALLOWED_LOOPBACK_HOSTS:
        raise ValueError(f"Refusing non-loopback legacy redirect bind address: {host!r}")
    parsed_target = urlparse(target_url)
    if parsed_target.scheme not in ("http", "https") or (parsed_target.hostname or "").lower() not in ALLOWED_LOOPBACK_HOSTS:
        raise ValueError(f"Refusing non-loopback redirect target URL: {target_url!r}")
    clean_target = target_url.rstrip("/") + "/"

    class LegacyRedirectHandler(BaseHTTPRequestHandler):
        server_version = f"FritShieldUnityRedirect/{__version__}"

        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _check_host_header(self) -> bool:
            raw_host = (self.headers.get("Host") or "").split(":")[0].strip("[]").lower()
            return raw_host in ALLOWED_LOOPBACK_HOSTS

        def _send_redirect(self, *, head_only: bool = False) -> None:
            if not self._check_host_header():
                body = b'{"ok":false,"error":"invalid_host_header"}'
                self.send_response(HTTPStatus.FORBIDDEN)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if not head_only:
                    self.wfile.write(body)
                return

            req_path = urlparse(self.path).path
            if req_path in ("/api/v1/health", "/api/health"):
                payload = json.dumps(
                    {"ok": True, "redirect_to_unity": True, "unity_url": clean_target, "local_only": True}
                ).encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                if not head_only:
                    self.wfile.write(payload)
                return

            html = (
                "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
                f"<meta http-equiv=\"refresh\" content=\"0; url={clean_target}\">"
                "<title>Redirecting to FritShield Unity HUD</title></head>"
                "<body style=\"background:#060c17;color:#e2e8f0;font-family:sans-serif;padding:2rem;\">"
                f"<p>Redirecting to <a href=\"{clean_target}\" style=\"color:#38bdf8;\">FritShield Unity HUD ({clean_target})</a>&hellip;</p>"
                "</body></html>"
            ).encode("utf-8")
            self.send_response(HTTPStatus.FOUND)
            self.send_header("Location", clean_target)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            if not head_only:
                self.wfile.write(html)

        def do_HEAD(self) -> None:
            self._send_redirect(head_only=True)

        def do_GET(self) -> None:
            self._send_redirect(head_only=False)

    class ReusableRedirectServer(ThreadingHTTPServer):
        allow_reuse_address = True
        daemon_threads = True

    return ReusableRedirectServer((host, port), LegacyRedirectHandler)


def main() -> int:
    parser = argparse.ArgumentParser(description="FritShield Unity Zero-CLI HUD Server")
    parser.add_argument("--role", choices=("host", "node"), default=os.environ.get("FRITSHIELD_UNITY_ROLE", "host"))
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8797)
    parser.add_argument("--legacy-port", type=int, default=8787, help="Loopback legacy HUD port to redirect to Unity HUD (0 to disable)")
    parser.add_argument("--no-legacy-redirect", action="store_true", help="Disable fallback legacy :8787 -> Unity HUD redirect listener")
    parser.add_argument("--live", action="store_true", help="Disable sandbox dry-run simulation for approved mutations")
    parser.add_argument(
        "--provider",
        choices=("deterministic", "local_ollama", "cloud_gemini", "cloud_claude", "cloud_openai", "hybrid_auto"),
        default="deterministic",
    )
    parser.add_argument("--use-ollama", action="store_true", help="Shortcut for --provider local_ollama")
    parser.add_argument("--ollama-model", default=None, help="Override local AI model (default: fritshield-sniper on Host, fritshield-sniper-node on Node)")
    parser.add_argument("--cloud-model", default="gemini-flash-lite-latest")
    parser.add_argument("--open-browser", action="store_true", help="Launch Unity HUD in local desktop browser")
    args = parser.parse_args()

    rt = UnityRuntime(
        role=args.role,
        sandbox_mode=not args.live,
        provider=args.provider,
        use_ollama=args.use_ollama,
        ollama_model=args.ollama_model,
        cloud_model=args.cloud_model,
    )
    httpd, _ = create_unity_server(host=args.host, port=args.port, runtime=rt)
    rt.telemetry.start()
    url = f"http://{args.host}:{httpd.server_address[1]}/"
    legacy_srv: Optional[ThreadingHTTPServer] = None
    if not args.no_legacy_redirect and args.legacy_port and args.legacy_port != httpd.server_address[1]:
        try:
            legacy_srv = create_legacy_redirect_server(
                host=args.host,
                port=args.legacy_port,
                target_url=url,
            )
            threading.Thread(
                target=legacy_srv.serve_forever,
                kwargs={"poll_interval": 0.5},
                name="unity-legacy-redirect",
                daemon=True,
            ).start()
            print(f"[fritshield-unity] Legacy HUD link http://{args.host}:{args.legacy_port}/ redirecting -> {url}", flush=True)
        except OSError:
            # Port 8787 is already bound (e.g., sentinel-console.service is active and redirects on its own)
            legacy_srv = None
    print(f"[fritshield-unity] HUD listening on {url} (role={args.role}, sandbox={not args.live}, engine={rt.ai_router.provider})", flush=True)
    if args.open_browser:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        if legacy_srv is not None:
            try:
                legacy_srv.shutdown()
                legacy_srv.server_close()
            except Exception:
                pass
        rt.telemetry.stop()
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
