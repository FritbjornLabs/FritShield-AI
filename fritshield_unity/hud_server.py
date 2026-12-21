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
import secrets
import threading
import time
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

from . import __version__
from .ai_router import (
    DEFAULT_GENUI_PRESETS,
    CloudKeyStore,
    UnityAIRouter,
    validate_genui_blueprint,
)
from .cli_engine import UnityCLIEngine
from .genui_engine import ALLOWED_COMPONENT_KINDS, WorkspaceStore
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

ALLOWED_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
STATIC_DIR = Path(__file__).resolve().parent / "static"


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
        ollama_model: str = "gemma4-fast",
        cloud_model: str = "gemini-flash-lite-latest",
    ) -> None:
        self.sandbox_mode = bool(sandbox_mode)
        self.state_dir = Path(
            state_dir or (Path.home() / ".local" / "state" / "fritshield-unity-sandbox")
        )
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.token = secrets.token_hex(32)
        self.audit = UnityAuditLedger(self.state_dir / "unity_audit.jsonl")
        self.cloud_keys = CloudKeyStore(self.state_dir / "cloud_gemini.key")
        self.workspaces = WorkspaceStore(self.state_dir / "saved_workspaces.json")
        self.hive_bus = HubAndSpokeHiveBus(sandbox_mode=self.sandbox_mode)
        self.orchestrator = UnityOrchestrator(role=role, sandbox_mode=self.sandbox_mode)
        self.telemetry = UnityTelemetryCollector(role=role, sandbox_mode=self.sandbox_mode)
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
        )
        self._lock = threading.RLock()
        self.active_blueprint: Dict[str, Any] = copy.deepcopy(
            DEFAULT_GENUI_PRESETS["minimal_tier0" if role == "node" else "command_center"]
        )
        self._undo_stack: List[Dict[str, Any]] = []
        self._redo_stack: List[Dict[str, Any]] = []
        self.cli_engine = UnityCLIEngine(self)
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
            return {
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
                "journal": self.telemetry.get_journal(limit=20),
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
                "cli_prompt": self.cli_engine.prompt_label(),
                "cli_history": list(self.cli_engine.history[-30:]),
                "telemetry": self.telemetry.get_snapshot(),
                "stage_transcript": list(reversed(self.stage_transcript[-20:])),
            }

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
        server_version = "FritShieldUnityHUD/0.3"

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

        def _check_mutating_auth(self) -> bool:
            if not self._check_host_header():
                return False
            origin = self.headers.get("Origin")
            if origin:
                parsed = urlparse(origin)
                if (parsed.hostname or "").lower() not in ALLOWED_LOOPBACK_HOSTS:
                    return False
            supplied = (self.headers.get("X-Unity-Token") or "").strip()
            return bool(supplied) and hmac.compare_digest(supplied, rt.token)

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
            path = urlparse(self.path).path
            if path in ("/", "/index.html"):
                self._send_file(STATIC_DIR / "index.html", "text/html; charset=utf-8", inject_token=True)
                return
            if path == "/styles.css":
                self._send_file(STATIC_DIR / "styles.css", "text/css; charset=utf-8")
                return
            if path == "/app.js":
                self._send_file(STATIC_DIR / "app.js", "application/javascript; charset=utf-8")
                return
            if path == "/api/v1/health":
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
            if path == "/api/v1/chat/room":
                qs = parse_qs(urlparse(self.path).query)
                room = (qs.get("room") or ["fleet"])[0]
                since = int((qs.get("since") or ["0"])[0] or 0)
                self._send_json(HTTPStatus.OK, rt.hive_bus.get_chat_room(room=room, since=since))
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "not_found"})

        def do_DELETE(self) -> None:
            if not self._check_mutating_auth():
                self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "unauthorized_or_bad_origin"})
                return
            path = urlparse(self.path).path
            if path == "/api/v1/ai/cloud-key":
                status = rt.cloud_keys.clear_key()
                rt.audit.append("cloud_key_cleared", {"role": rt.executor.role})
                self._send_json(HTTPStatus.OK, {"ok": True, "cloud_key": status})
                return
            if path.startswith("/api/v1/genui/workspaces/"):
                wid = path.split("/api/v1/genui/workspaces/", 1)[1].strip("/")
                deleted = rt.workspaces.delete_workspace(wid)
                self._send_json(HTTPStatus.OK if deleted else HTTPStatus.NOT_FOUND, {"ok": deleted, "id": wid})
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "not_found"})

        def do_POST(self) -> None:
            if not self._check_mutating_auth():
                self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "unauthorized_or_bad_origin"})
                return
            path = urlparse(self.path).path
            try:
                body = self._read_json_body()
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
                        self._send_json(HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_REQUEST, res)
                        return
                    res = rt.ai_router.handle_request(
                        prompt_str,
                        provider_override=body.get("provider"),
                        allow_ollama=body.get("allow_ollama"),
                        current_blueprint=rt.active_blueprint,
                    )
                    if res.get("intent") == "genui" and res.get("blueprint"):
                        rt.apply_blueprint(res["blueprint"], source="ai_ask")
                    rt.record_stage_entry(user_input=prompt_str, res=res)
                    self._send_json(HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_REQUEST, res)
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

                # --- Program-Aware CLI Dropdown APIs ---
                if path == "/api/v1/cli/exec":
                    cmd_line = str(body.get("command") or "")
                    target_node = str(body.get("target_node") or "local").strip()
                    if target_node and target_node != "local":
                        res = rt.cli_engine.execute_remote(
                            target_node,
                            cmd_line,
                            confirm_id=body.get("confirm_id"),
                        )
                        if cmd_line.strip():
                            rt.record_stage_entry(user_input=f"[{target_node}]$ {cmd_line}", res=res)
                        self._send_json(HTTPStatus.OK, res)
                        return
                    res = rt.cli_engine.execute(cmd_line)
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
                    res = rt.ai_router.compose_genui(
                        prompt_str,
                        mode=mode,
                        provider_override=body.get("provider"),
                        current_blueprint=rt.active_blueprint,
                    )
                    if res.get("ok") and res.get("blueprint"):
                        rt.apply_blueprint(res["blueprint"], source=f"genui_{mode}")
                    rt.record_stage_entry(user_input=f"[genui:{mode}] {prompt_str}", res=res)
                    self._send_json(HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_REQUEST, res)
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
                    status = rt.cloud_keys.save_key(str(body.get("api_key") or ""))
                    rt.audit.append("cloud_key_saved", {"source": status["source"], "fingerprint": status["fingerprint"]})
                    self._send_json(HTTPStatus.OK, {"ok": True, "cloud_key": status})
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
                    res = rt.executor.decide_approval(approval_id, approve=approve)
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

                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "not_found"})
            except (SkillSecurityError, ValueError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
            except Exception as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": str(exc)})

    httpd = ThreadingHTTPServer((host, port), UnityRequestHandler)
    return httpd, rt


def main() -> int:
    parser = argparse.ArgumentParser(description="FritShield Unity Zero-CLI HUD Server")
    parser.add_argument("--role", choices=("host", "node"), default=os.environ.get("FRITSHIELD_UNITY_ROLE", "host"))
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8797)
    parser.add_argument("--live", action="store_true", help="Disable sandbox dry-run simulation for approved mutations")
    parser.add_argument("--provider", choices=("deterministic", "local_ollama", "cloud_gemini", "hybrid_auto"), default="deterministic")
    parser.add_argument("--use-ollama", action="store_true", help="Shortcut for --provider local_ollama")
    parser.add_argument("--ollama-model", default="gemma4-fast")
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
    print(f"[fritshield-unity] HUD listening on {url} (role={args.role}, sandbox={not args.live}, engine={rt.ai_router.provider})", flush=True)
    if args.open_browser:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        rt.telemetry.stop()
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
