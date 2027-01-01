#!/usr/bin/env python3
"""
Self-Contained Debian (.deb) Package Builder for FritShield Unity (Monorepo):
  - fritshield-unity_<ver>_amd64.deb       (Standalone Unity HUD package tracking /opt/sentinel-healer/fritshield_unity,
                                            icons, launchers, desktop entry, user service, and prerm/postrm opt-out hooks)
  - fritshield-unity-host_<ver>_amd64.deb  (Full Host Daemons + Hive Hub + Knowledgebank + Unity HUD)
  - fritshield-unity-node_<ver>_amd64.deb  (Lightweight Workstation Agent + C2 Client + Unity Node HUD)

Builds real, double-clickable Ubuntu/Debian .deb archives into dist/ using `dpkg-deb`
without touching the live host filesystem. Enforces the Pull-Only End-User Security Boundary
and strict Host-vs-Node isolation before packaging.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, List

REPO_ROOT = Path(__file__).resolve().parent.parent
PKG_VERSION = "0.4.4"
ARCH = "amd64"

FORBIDDEN_PACKAGE_PATTERNS = (
    "release.sh",
    "sync-status.sh",
    "mirror_sftp.py",
    "sync-all-repos.py",
    "publish-release",
    "sftp-mirror",
    "repo-push",
    ".env",
    "id_ed25519",
    "id_rsa",
    ".key",
    ".pem",
)

HOST_ALLOWED_SCRIPTS = (
    "post-install-check.sh",
    "build_gemma_modelfiles.py",
    "run_gemma_drills.py",
    "train_gemma_from_gaps.py",
    "install-unity-hud.sh",
    "uninstall-unity-hud.sh",
)

NODE_ALLOWED_SCRIPTS = (
    "install-unity-hud.sh",
    "uninstall-unity-hud.sh",
)

UNITY_ALLOWED_SCRIPTS = (
    "install-unity-hud.sh",
    "uninstall-unity-hud.sh",
)

ICON_SIZES = (64, 128, 192, 256, 512)

ROLE_SPECS: Dict[str, Dict[str, str]] = {
    "unity": {
        "package": "fritshield-unity",
        "conflicts": "",
        "depends": "python3 (>= 3.10)",
        "summary": "FritShield Unity HUD — Standalone Zero-CLI Security Control Center & GenUI Workspace",
        "description": (
            "FritShield Unity HUD provides the loopback (127.0.0.1:8797) program-aware CLI,\n"
            " live telemetry dashboard, and composable GenUI workspace for FritShield Host\n"
            " and Workstation deployments. Supports clean apt remove/purge with persistent\n"
            " fritshield-updater opt-out handling."
        ),
        "desktop_name": "FritShield Unity HUD",
        "desktop_comment": "FritShield Unity Program-Aware CLI, Live Telemetry & Composable GenUI HUD",
    },
    "host": {
        "package": "fritshield-unity-host",
        "conflicts": "fritshield-unity-node",
        "depends": (
            "python3 (>= 3.10), python3-cryptography, python3-pydantic, "
            "auditd, ufw, clamav, clamav-daemon, clamav-freshclam, "
            "openssh-server, usbguard, libnotify-bin, polkitd | policykit-1"
        ),
        "summary": "FritShield Unity Host Edition — Full-Stack Linux Security Hub, EDR & Zero-CLI HUD",
        "description": (
            "FritShield Unity Host Edition bundles the complete Sentinel Healer daemon,\n"
            " KernelShield EDR, Ed25519 Hub-and-Spoke Host Hive (:8790), Knowledgebank v2.1,\n"
            " 15m pull-only auto-updater, and the Zero-CLI FritShield Unity HUD (:8797)."
        ),
        "desktop_name": "FritShield Unity Host HUD",
        "desktop_comment": "Launch FritShield Unity Host zero-CLI security, CLI & fleet control center",
    },
    "node": {
        "package": "fritshield-unity-node",
        "conflicts": "fritshield-unity-host",
        "depends": (
            "python3 (>= 3.10), python3-cryptography, python3-pydantic, "
            "auditd, ufw, clamav, clamav-freshclam, openssh-server, libnotify-bin, polkitd | policykit-1"
        ),
        "summary": "FritShield Unity Node Edition — Lightweight Workstation Agent & Zero-CLI HUD",
        "description": (
            "FritShield Unity Node Edition bundles the adaptive Tier 0-3 edge agent,\n"
            " lightweight auditd watch rules, Ed25519 Hub-and-Spoke C2 client, pull-only\n"
            " auto-updater, and strictly role-scoped FritShield Unity Node HUD (:8797)."
        ),
        "desktop_name": "FritShield Unity Node HUD",
        "desktop_comment": "Launch FritShield Unity Node zero-CLI workstation security HUD",
    },
}


def _write_text(path: Path, content: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    os.chmod(path, mode)


def _copy_file(src: Path, dst: Path, mode: int | None = None) -> None:
    if not src.is_file():
        return
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
    if mode is not None:
        os.chmod(dst, mode)


def _copy_tree(src: Path, dst: Path) -> None:
    if not src.is_dir():
        return
    shutil.copytree(
        src,
        dst,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo", ".env", "*.key", "*.pem",
                                       "pre_deploy_sec_scan.sh", ".semgrep.yml", "bandit.yaml",
                                       "install-githooks.sh", ".githooks", "train_sniper_local.sh",
                                       "data", "artifacts"),
    )


def _install_hicolor_icons(root: Path) -> None:
    icon_src = REPO_ROOT / "fritshield_unity" / "static" / "icons"
    icon_base = root / "usr" / "share" / "icons" / "hicolor"
    if not icon_src.is_dir():
        return
    svg_src = icon_src / "fritshield-unity.svg"
    if svg_src.is_file():
        _copy_file(svg_src, icon_base / "scalable" / "apps" / "fritshield-unity.svg", 0o644)
    for sz in ICON_SIZES:
        png_src = icon_src / f"icon-{sz}.png"
        if png_src.is_file():
            _copy_file(png_src, icon_base / f"{sz}x{sz}" / "apps" / "fritshield-unity.png", 0o644)


def _resolve_build_commit() -> str:
    try:
        res = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "rev-parse", "--short", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if res.returncode == 0 and res.stdout.strip():
            return res.stdout.strip()
    except Exception:
        pass
    return PKG_VERSION


def _build_workstation_setup_cli() -> str:
    return """#!/usr/bin/env bash
# /usr/bin/fritshield-workstation-setup — Zero-Clone Workstation AI Chooser & Hive Pairing CLI
set -euo pipefail

TIER_ARG=""
NO_AI_ARG=0
MODEL_ARG=""
HOST_ARG=""
PAIR_CODE=""
HOST_PUBKEY_FILE=""
HOST_PUBKEY_B64=""
SKIP_OLLAMA=0
STATUS_ONLY=0
TOKEN_FILE="/var/lib/fritshield/node.token"

usage() {
    cat <<'EOF'
Usage: sudo fritshield-workstation-setup [OPTIONS]

Configures lightweight local AI (or zero-AI mode) and pairs this Workstation Node
with a FritShield Host Hive — zero git clone in $HOME required.

Options:
  --model <TAG>            Choose any local Ollama model (e.g. qwen2.5:1.5b, qwen2.5:0.5b,
                           llama3.2:1b, phi4-mini, gemma4-fast)
  --no-ai                  Disable local AI completely (0 MB RAM deterministic_only + Host AI)
  --tier <0|1|2|3>         Explicitly force hardware tier
  --host <URL>             FritShield Host Hive URL (e.g. https://192.0.2.10:8790)
  --pair <CODE>            Single-use Host pairing code (e.g. FRIT-XXXX-XXXX-XXXX)
  --host-pubkey-b64 <B64>  Pin Host Ed25519 C2 public key (raw base64)
  --host-pubkey-file <P>   Pin Host Ed25519 C2 public key (PEM file)
  --skip-ollama-install    Configure tier/pairing without downloading Ollama or model weights
  --status                 Show current workstation AI tier, model, and daemon status
  -h, --help               Show this help message

Default Auto-Tiered Lightweight Workstation AI (100% User-Overridable):
  * 4-6 GB RAM laptops     -> qwen2.5:0.5b (~400 MB)
  * Standard CPU PCs       -> qwen2.5:1.5b (~1.0 GB)
  * GPU / 16 GB+ RAM PCs   -> gemma4-fast (or gemma4-smart on >=8 GB VRAM)

Third-Party AI "AS IS" Disclosure:
  Ollama, Qwen, Gemma, Gemini, and any user-selected AI models are independent
  third-party software provided strictly "AS IS" under their respective upstream
  licenses without warranty or vendor affiliation. You are free to choose any
  model or run with --no-ai.
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --tier) TIER_ARG="${2:-}"; shift 2 ;;
        --no-ai|--deterministic) NO_AI_ARG=1; TIER_ARG="0"; shift ;;
        --model) MODEL_ARG="${2:-}"; shift 2 ;;
        --model=*) MODEL_ARG="${1#*=}"; shift ;;
        --host) HOST_ARG="${2:-}"; shift 2 ;;
        --host=*) HOST_ARG="${1#*=}"; shift ;;
        --pair) PAIR_CODE="${2:-}"; shift 2 ;;
        --pair=*) PAIR_CODE="${1#*=}"; shift ;;
        --host-pubkey-file) HOST_PUBKEY_FILE="${2:-}"; shift 2 ;;
        --host-pubkey-b64) HOST_PUBKEY_B64="${2:-}"; shift 2 ;;
        --skip-ollama-install) SKIP_OLLAMA=1; shift ;;
        --status) STATUS_ONLY=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "[ERROR] Unknown option: $1 (run with --help)" >&2; exit 2 ;;
    esac
done

cat <<'BANNER'
================================================================================
  FritShield Workstation Node — Lightweight AI & Third-Party "AS IS" Notice
--------------------------------------------------------------------------------
  * Default Workstation AI: Auto-selects compact, fast local AI sized for
    client hardware (qwen2.5:0.5b ~400 MB on 4-6 GB laptops, qwen2.5:1.5b ~1 GB
    on standard CPU PCs, gemma4-fast only on GPU / 16 GB+ RAM systems).
  * Unrestricted User Choice: Switch models anytime via --model <tag>, inside
    the local HUD AI Settings, or disable local AI completely via --no-ai.
  * Third-Party Software ("AS IS"): Ollama, Qwen, Gemma, Gemini, and user-chosen
    models are independent 3rd-party software provided strictly "AS IS" under
    their upstream licenses without warranty or Fritbjorn Labs endorsement.
================================================================================
BANNER

if [ "$STATUS_ONLY" -eq 1 ]; then
    echo ""
    if [ -f /etc/fritnet/client_tier.json ]; then
        cat /etc/fritnet/client_tier.json
    else
        /usr/bin/python3 /opt/sentinel-healer/client/hardware_profiler.py
    fi
    echo ""
    systemctl status fritnet-client-ai.service fritshield-updater.service --no-pager 2>/dev/null || true
    exit 0
fi

if [ "$(id -u)" -ne 0 ]; then
    echo "[ERROR] Run as root: sudo fritshield-workstation-setup $*" >&2
    exit 1
fi

mkdir -p /etc/fritnet /etc/fritshield /var/lib/fritshield /var/lib/fritshield/quarantine /run/fritshield

PROF_ARGS=(--write-config --apply-systemd)
[ "$NO_AI_ARG" -eq 1 ] && PROF_ARGS+=(--no-ai)
[ -n "$TIER_ARG" ] && [ "$NO_AI_ARG" -eq 0 ] && PROF_ARGS+=(--tier "$TIER_ARG")
[ -n "$MODEL_ARG" ] && [ "$NO_AI_ARG" -eq 0 ] && PROF_ARGS+=(--model "$MODEL_ARG")
/usr/bin/python3 /opt/sentinel-healer/client/hardware_profiler.py "${PROF_ARGS[@]}" >/dev/null
if [ -f /etc/fritnet/client_tier.json ] && getent group fritshield >/dev/null 2>&1; then
    chown root:fritshield /etc/fritnet/client_tier.json
    chmod 644 /etc/fritnet/client_tier.json
fi

AI_MODE="$(/usr/bin/python3 -c 'import json; print(json.load(open("/etc/fritnet/client_tier.json")).get("ai_mode", "deterministic_only"))')"
TIER_NUM="$(/usr/bin/python3 -c 'import json; print(json.load(open("/etc/fritnet/client_tier.json")).get("tier", 0))')"
MODEL_NAME="$(/usr/bin/python3 -c 'import json; print(json.load(open("/etc/fritnet/client_tier.json")).get("model") or "")')"
echo "[workstation] Selected Tier ${TIER_NUM} (ai_mode=${AI_MODE}, model=${MODEL_NAME:-none})."

if [ -n "$HOST_PUBKEY_FILE" ] && [ -f "$HOST_PUBKEY_FILE" ] && [ ! -L "$HOST_PUBKEY_FILE" ]; then
    install -m 644 -o root -g fritshield "$HOST_PUBKEY_FILE" /etc/fritshield/host_pubkey.ed25519
elif [ -n "$HOST_PUBKEY_B64" ]; then
    /usr/bin/python3 - "$HOST_PUBKEY_B64" <<'PY'
import base64, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives import serialization
raw = base64.b64decode(sys.argv[1].strip())
pub = Ed25519PublicKey.from_public_bytes(raw)
pem = pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
with open("/etc/fritshield/host_pubkey.ed25519", "wb") as f:
    f.write(pem)
PY
    chown root:fritshield /etc/fritshield/host_pubkey.ed25519 2>/dev/null || true
    chmod 644 /etc/fritshield/host_pubkey.ed25519
fi

if [ -n "$PAIR_CODE" ]; then
    PAIR_CMD=(/usr/bin/python3 /opt/sentinel-healer/fritnet_hive.py client --once --pair "$PAIR_CODE" --token-path "$TOKEN_FILE" --host-pubkey /etc/fritshield/host_pubkey.ed25519)
    [ -n "$HOST_ARG" ] && PAIR_CMD+=(--host "$HOST_ARG")
    "${PAIR_CMD[@]}"
fi

if getent passwd fritshield >/dev/null 2>&1; then
    chown -R fritshield:fritshield /var/lib/fritshield /run/fritshield
    chmod 700 /var/lib/fritshield /var/lib/fritshield/quarantine
    chmod 755 /run/fritshield
fi

if [ "$AI_MODE" = "ollama" ] && [ "$SKIP_OLLAMA" -eq 0 ]; then
    if ! command -v ollama >/dev/null 2>&1; then
        OLLAMA_VERSION="${OLLAMA_VERSION:-0.6.8}"
        OLLAMA_TGZ_SHA256="${OLLAMA_TGZ_SHA256:-}"
        OLLAMA_TARBALL_PATH="${OLLAMA_TARBALL_PATH:-}"
        if [ -z "$OLLAMA_TGZ_SHA256" ]; then
            echo "[workstation] [WARN] Refusing unverified Ollama install (no curl|sh). Set OLLAMA_TGZ_SHA256 for v${OLLAMA_VERSION} or pre-install ollama." >&2
        else
            TMP_OLLAMA_TGZ="$(mktemp /tmp/ollama-linux-amd64.XXXXXX.tgz)"
            if [ -n "$OLLAMA_TARBALL_PATH" ] && [ -f "$OLLAMA_TARBALL_PATH" ]; then
                cp "$OLLAMA_TARBALL_PATH" "$TMP_OLLAMA_TGZ"
            else
                echo "[workstation] Downloading pinned Ollama v${OLLAMA_VERSION} tarball..."
                curl -fsSL "https://github.com/ollama/ollama/releases/download/v${OLLAMA_VERSION}/ollama-linux-amd64.tgz" -o "$TMP_OLLAMA_TGZ"
            fi
            ACTUAL_SHA="$(sha256sum "$TMP_OLLAMA_TGZ" | awk '{print $1}')"
            if [ "$ACTUAL_SHA" != "$OLLAMA_TGZ_SHA256" ]; then
                rm -f "$TMP_OLLAMA_TGZ"
                echo "[workstation] [ERROR] Ollama tarball SHA-256 mismatch (expected ${OLLAMA_TGZ_SHA256}, got ${ACTUAL_SHA})." >&2
                exit 1
            fi
            tar -C /usr/local -xzf "$TMP_OLLAMA_TGZ"
            rm -f "$TMP_OLLAMA_TGZ"
            echo "[workstation] Verified and installed Ollama v${OLLAMA_VERSION}."
        fi
    fi
    if command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload || true
        systemctl enable --now ollama.service >/dev/null 2>&1 || true
    fi
    if command -v ollama >/dev/null 2>&1 && [ -n "$MODEL_NAME" ]; then
        if [ "$MODEL_NAME" = "gemma4-fast" ] && [ -f /opt/sentinel-healer/ollama/Modelfile.gemma4-fast ]; then
            echo "[workstation] Pulling gemma4:e2b & building gemma4-fast..."
            (ollama pull gemma4:e2b && ollama create gemma4-fast -f /opt/sentinel-healer/ollama/Modelfile.gemma4-fast) || echo "[WARN] Could not pull gemma4-fast; client will auto-fallback cleanly."
        else
            echo "[workstation] Pulling lightweight model '${MODEL_NAME}'..."
            ollama pull "$MODEL_NAME" || echo "[WARN] Could not pull ${MODEL_NAME}; client will auto-fallback cleanly."
        fi
    fi
elif [ "$AI_MODE" != "ollama" ]; then
    echo "[workstation] Local AI disabled (0 MB RAM deterministic_only + Host-delegated AI)."
fi

if [ -n "$HOST_ARG" ]; then
    mkdir -p /etc/systemd/system/fritnet-client-ai.service.d
    cat > /etc/systemd/system/fritnet-client-ai.service.d/host.conf <<EOF
[Service]
ExecStart=
ExecStart=/usr/bin/python3 /opt/sentinel-healer/fritnet_hive.py client --host ${HOST_ARG} --interval 90 --token-path ${TOKEN_FILE} --outbox-db /var/lib/fritshield/outbox.db --quarantine-dir /var/lib/fritshield/quarantine --host-pubkey /etc/fritshield/host_pubkey.ed25519 --nonce-db /var/lib/fritshield/nonce_ledger.db --posture-state /var/lib/fritshield/posture_state.json
EOF
    chmod 644 /etc/systemd/system/fritnet-client-ai.service.d/host.conf
fi

if command -v systemctl >/dev/null 2>&1; then
    for _munit in fritnet-client-ai.service fritshield-updater.service; do
        if [ -L "/etc/systemd/system/${_munit}" ] && [ "$(readlink "/etc/systemd/system/${_munit}" 2>/dev/null || true)" = "/dev/null" ]; then
            rm -f "/etc/systemd/system/${_munit}"
        fi
    done
    systemctl unmask fritnet-client-ai.service fritshield-updater.service >/dev/null 2>&1 || true
    systemctl daemon-reload || true
    if [ "${TIER_NUM:-0}" -le 2 ] 2>/dev/null; then
        systemctl disable --now clamav-daemon.service >/dev/null 2>&1 || true
    fi
    systemctl enable --now clamav-freshclam.service >/dev/null 2>&1 || true
    systemctl enable --now auditd.service >/dev/null 2>&1 || true
    systemctl reset-failed fritnet-client-ai.service fritshield-updater.service >/dev/null 2>&1 || true
    systemctl enable --now fritnet-client-ai.service >/dev/null 2>&1 || true
    systemctl restart fritnet-client-ai.service >/dev/null 2>&1 || true
    systemctl enable --now fritshield-updater.service >/dev/null 2>&1 || true
fi

echo "[OK] Workstation Node configured (tier=${TIER_NUM}, ai_mode=${AI_MODE}, model=${MODEL_NAME:-none})."
"""


def _build_webapp_ui_launcher() -> str:
    return """#!/usr/bin/env bash
set -euo pipefail
URL="${FRITSHIELD_UNITY_URL:-http://127.0.0.1:8797/}"
HEALTH_URL="${URL%/}/api/v1/health"
TOKEN_FILE="${HOME}/.local/state/fritshield-unity/hud_session.token"
PROFILE_DIR="${HOME}/.local/state/fritshield-unity/webapp-profile"

is_healthy() {
    if command -v curl >/dev/null 2>&1; then
        curl -fsS --max-time 1 "${HEALTH_URL}" >/dev/null 2>&1
    else
        /usr/bin/python3 -c "import urllib.request; urllib.request.urlopen('${HEALTH_URL}', timeout=1).read()" >/dev/null 2>&1
    fi
}

if ! is_healthy; then
    if command -v systemctl >/dev/null 2>&1; then
        systemctl --user start fritshield-unity-hud.service >/dev/null 2>&1 || true
        for _ in $(seq 1 12); do
            is_healthy && break
            sleep 0.25
        done
    fi
fi

if ! is_healthy && [ -x /usr/bin/fritshield-unity-hud ]; then
    nohup /usr/bin/fritshield-unity-hud >/dev/null 2>&1 &
    for _ in $(seq 1 12); do
        is_healthy && break
        sleep 0.25
    done
fi

LAUNCH_URL="${URL}"
if [ -f "${TOKEN_FILE}" ] && [ ! -L "${TOKEN_FILE}" ]; then
    BOOT_HTML="$(/usr/bin/python3 - "${TOKEN_FILE}" "${URL%/}" <<'PYTICKET' 2>/dev/null || true
import html, json, os, sys, urllib.request
tok_file, base_url = sys.argv[1], sys.argv[2]
tok = open(tok_file, "r", encoding="utf-8").read().strip()
if not tok:
    raise SystemExit(0)
req = urllib.request.Request(
    f"{base_url}/api/v1/auth/bootstrap-ticket",
    data=b"{}",
    headers={"Content-Type": "application/json", "X-Unity-Token": tok},
    method="POST",
)
with urllib.request.urlopen(req, timeout=2) as resp:
    data = json.loads(resp.read().decode("utf-8"))
ticket = str(data.get("ticket") or "").strip()
if not data.get("ok") or not ticket:
    raise SystemExit(0)
state_dir = os.path.dirname(os.path.abspath(tok_file))
os.makedirs(state_dir, mode=0o700, exist_ok=True)
try:
    os.chmod(state_dir, 0o700)
except OSError:
    pass
boot_path = os.path.join(state_dir, "hud_bootstrap.html")
tmp_path = boot_path + ".tmp"
doc = (
    "<!doctype html><meta charset=utf-8>"
    f"<form id=f method=POST action='{html.escape(base_url)}/auth/bootstrap'>"
    f"<input type=hidden name=ticket value='{html.escape(ticket)}'></form>"
    "<script>document.getElementById('f').submit();</script>"
)
fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as fh:
    fh.write(doc)
os.chmod(tmp_path, 0o600)
os.replace(tmp_path, boot_path)
print(boot_path)
PYTICKET
)"
    if [ -n "${BOOT_HTML}" ] && [ -f "${BOOT_HTML}" ]; then
        LAUNCH_URL="file://${BOOT_HTML}"
    fi
fi

for browser in google-chrome google-chrome-stable chromium chromium-browser brave-browser microsoft-edge microsoft-edge-stable; do
    if command -v "${browser}" >/dev/null 2>&1; then
        mkdir -p "${PROFILE_DIR}"
        exec "${browser}" \
            --app="${LAUNCH_URL}" \
            --user-data-dir="${PROFILE_DIR}" \
            --class=FritShieldUnity \
            --window-size=1320,860 \
            --new-window
    fi
done

if command -v xdg-open >/dev/null 2>&1; then
    exec xdg-open "${LAUNCH_URL}"
fi
echo "FritShield Unity HUD: ${URL}"
"""


def _build_unity_prerm() -> str:
    return """#!/bin/sh
set -e

stop_user_unity_sessions() {
    if [ -d /run/user ] && command -v systemctl >/dev/null 2>&1; then
        for udir in /run/user/*; do
            [ -d "$udir" ] || continue
            uid="$(basename "$udir")"
            case "$uid" in
                ''|*[!0-9]*) continue ;;
            esac
            [ "$uid" -ge 1000 ] 2>/dev/null || continue
            [ -S "${udir}/bus" ] || continue
            uname="$(getent passwd "$uid" 2>/dev/null | cut -d: -f1 || true)"
            uhome="$(getent passwd "$uid" 2>/dev/null | cut -d: -f6 || true)"
            [ -n "$uname" ] || continue
            if command -v runuser >/dev/null 2>&1; then
                runuser -u "$uname" -- env \
                    HOME="${uhome:-/tmp}" \
                    XDG_RUNTIME_DIR="$udir" \
                    DBUS_SESSION_BUS_ADDRESS="unix:path=${udir}/bus" \
                    systemctl --user disable --now fritshield-unity-hud.service >/dev/null 2>&1 || true
                runuser -u "$uname" -- env \
                    HOME="${uhome:-/tmp}" \
                    XDG_RUNTIME_DIR="$udir" \
                    DBUS_SESSION_BUS_ADDRESS="unix:path=${udir}/bus" \
                    systemctl --user daemon-reload >/dev/null 2>&1 || true
            fi
        done
    fi
    if command -v pkill >/dev/null 2>&1; then
        pkill -f 'fritshield_unity\\.hud_server' >/dev/null 2>&1 || true
    fi
}

clean_per_user_runtime_overrides() {
    # Remove only per-user installed launchers/units/icons/hooks; NEVER touch source checkouts
    for uhome in /home/*; do
        [ -d "$uhome" ] || continue
        rm -f "${uhome}/.local/bin/fritshield-unity-"* 2>/dev/null || true
        rm -f "${uhome}/.config/systemd/user/fritshield-unity-hud.service" \
              "${uhome}/.config/systemd/user/default.target.wants/fritshield-unity-hud.service" 2>/dev/null || true
        rm -f "${uhome}/.local/share/applications/fritshield-unity.desktop" \
              "${uhome}/Desktop/fritshield-unity.desktop" 2>/dev/null || true
        rm -f "${uhome}/.local/share/icons/hicolor/"*/apps/fritshield-unity.* 2>/dev/null || true
        rm -rf "${uhome}/.config/fritshield-unity/plugins" \
               "${uhome}/.config/fritshield-unity/carriers" \
               "${uhome}/.config/fritshield-unity/hooks" 2>/dev/null || true
        rm -f "${uhome}/.config/fritshield-unity/mobileman"* 2>/dev/null || true
    done
}

case "$1" in
    remove|deconfigure)
        stop_user_unity_sessions
        clean_per_user_runtime_overrides
        ;;
esac

# Strip runtime bytecode before dpkg unlinks package directories so no non-empty directory warnings remain
for py_root in /opt/sentinel-healer/fritshield_unity /usr/lib/fritshield-unity; do
    if [ -d "$py_root" ]; then
        find "$py_root" -depth \\( -name '__pycache__' -o -name '*.pyc' -o -name '*.pyo' \\) -exec rm -rf {} + 2>/dev/null || true
    fi
done

exit 0
"""


def _build_unity_postrm() -> str:
    return """#!/bin/sh
set -e

write_unity_optout_state() {
    ACTION_MODE="$1"
    mkdir -p /etc/fritshield-unity
    chmod 755 /etc/fritshield-unity
    if command -v python3 >/dev/null 2>&1; then
        python3 - "$ACTION_MODE" <<'PY' || true
import json, os, sys, time
mode = sys.argv[1]
flag_path = "/etc/fritshield-unity/disabled"
payload = {
    "disabled": True,
    "component": "fritshield-unity",
    "uninstalled_via": f"apt-{mode}",
    "uninstalled_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "purge": mode == "purge",
    "reenable_hint": "Reinstall fritshield-unity .deb or run scripts/install-unity-hud.sh",
}
tmp = f"{flag_path}.tmp.{os.getpid()}"
with open(tmp, "w", encoding="utf-8") as f:
    json.dump(payload, f, indent=2)
    f.write("\n")
os.chmod(tmp, 0o644)
os.replace(tmp, flag_path)

conf_path = "/etc/fritnet/updater.conf"
if os.path.isfile(conf_path) and not os.path.islink(conf_path):
    try:
        data = json.load(open(conf_path, "r", encoding="utf-8"))
    except Exception:
        data = {}
    if isinstance(data, dict):
        data["unity_auto_upgrade"] = False
        dc = [str(x).strip().lower() for x in (data.get("disabled_components") or []) if str(x).strip()]
        if "fritshield-unity" not in dc:
            dc.append("fritshield-unity")
        data["disabled_components"] = dc
        ctmp = f"{conf_path}.tmp.{os.getpid()}"
        with open(ctmp, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
            f.write("\n")
        os.chmod(ctmp, 0o644)
        os.replace(ctmp, conf_path)

manifest_path = "/etc/fritnet/update_repos.json"
if os.path.isfile(manifest_path) and not os.path.islink(manifest_path):
    try:
        repos = json.load(open(manifest_path, "r", encoding="utf-8"))
    except Exception:
        repos = None
    if isinstance(repos, list):
        cleaned = []
        for r in repos:
            if not isinstance(r, dict) or r.get("name") == "fritshield-unity":
                continue
            r = dict(r)
            r["service_units"] = [u for u in (r.get("service_units") or []) if u != "fritshield-unity-hud.service"]
            cleaned.append(r)
        mtmp = f"{manifest_path}.tmp.{os.getpid()}"
        with open(mtmp, "w", encoding="utf-8") as f:
            json.dump(cleaned, f, indent=2)
            f.write("\n")
        os.chmod(mtmp, 0o644)
        os.replace(mtmp, manifest_path)
PY
    else
        printf '{"disabled": true, "component": "fritshield-unity"}\\n' > /etc/fritshield-unity/disabled
        chmod 644 /etc/fritshield-unity/disabled
    fi
}

reload_active_user_daemons() {
    if [ -d /run/user ] && command -v systemctl >/dev/null 2>&1 && command -v runuser >/dev/null 2>&1; then
        for udir in /run/user/*; do
            [ -d "$udir" ] || continue
            uid="$(basename "$udir")"
            case "$uid" in
                ''|*[!0-9]*) continue ;;
            esac
            [ "$uid" -ge 1000 ] 2>/dev/null || continue
            [ -S "${udir}/bus" ] || continue
            uname="$(getent passwd "$uid" 2>/dev/null | cut -d: -f1 || true)"
            uhome="$(getent passwd "$uid" 2>/dev/null | cut -d: -f6 || true)"
            [ -n "$uname" ] || continue
            runuser -u "$uname" -- env \
                HOME="${uhome:-/tmp}" \
                XDG_RUNTIME_DIR="$udir" \
                DBUS_SESSION_BUS_ADDRESS="unix:path=${udir}/bus" \
                systemctl --user daemon-reload >/dev/null 2>&1 || true
        done
    fi
}

case "$1" in
    remove)
        rm -rf /opt/sentinel-healer/fritshield_unity 2>/dev/null || true
        rm -f /etc/fritshield-unity/mobileman_routes.json /run/sentinel-healer/unity_hud_route.json 2>/dev/null || true
        write_unity_optout_state "remove"
        reload_active_user_daemons
        ;;
    purge)
        rm -rf /opt/sentinel-healer/fritshield_unity 2>/dev/null || true
        rm -f /etc/fritshield-unity/role.conf /etc/fritshield-unity/mobileman_routes.json /run/sentinel-healer/unity_hud_route.json 2>/dev/null || true
        for uhome in /home/*; do
            [ -d "$uhome" ] || continue
            rm -rf "${uhome}/.config/fritshield-unity" \
                   "${uhome}/.local/state/fritshield-unity" \
                   "${uhome}/.local/state/fritshield-unity-sandbox" 2>/dev/null || true
        done
        write_unity_optout_state "purge"
        reload_active_user_daemons
        ;;
esac

if command -v update-desktop-database >/dev/null 2>&1 && [ -d /usr/share/applications ]; then
    update-desktop-database -q /usr/share/applications 2>/dev/null || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1 && [ -d /usr/share/icons/hicolor ]; then
    gtk-update-icon-cache -f -t /usr/share/icons/hicolor >/dev/null 2>&1 || true
fi

exit 0
"""


def _assert_clean_stage(stage_dir: Path, role: str) -> None:
    """Enforce Pull-Only End-User Security Boundary, no-secrets gate, and Host-vs-Node isolation."""
    for p in stage_dir.rglob("*"):
        name_low = p.name.lower()
        for pat in FORBIDDEN_PACKAGE_PATTERNS:
            if name_low == pat or name_low.endswith(pat):
                raise RuntimeError(f"Security build gate blocked forbidden file in .deb: {p}")
        if role in ("node", "unity") and p.is_file() and name_low in (
            "sentinel-healer",
            "self_healer.py",
            "sentinel-healer.service",
            "fritnet-host-hive.service",
        ):
            raise RuntimeError(f"Role isolation gate blocked Host-only file in {role} .deb: {p}")


def build_unity_deb(out_dir: Path, version: str = PKG_VERSION) -> Path:
    """Builds the standalone `fritshield-unity_<ver>_amd64.deb` package."""
    return build_deb("unity", out_dir, version)


def build_deb(role: str, out_dir: Path, version: str = PKG_VERSION) -> Path:
    if role not in ROLE_SPECS:
        raise ValueError(f"Unsupported role: {role}")
    spec = ROLE_SPECS[role]
    pkg_name = spec["package"]
    out_dir.mkdir(parents=True, exist_ok=True)
    deb_path = out_dir / f"{pkg_name}_{version}_{ARCH}.deb"

    with tempfile.TemporaryDirectory(prefix=f"unity-deb-{role}-") as td:
        root = Path(td) / f"{pkg_name}_{version}_{ARCH}"
        debian = root / "DEBIAN"
        opt_dir = root / "opt" / "sentinel-healer"
        lib_dir = root / "usr" / "lib" / "fritshield-unity"
        bin_dir = root / "usr" / "bin"
        local_bin = root / "usr" / "local" / "bin"
        libexec_dir = root / "usr" / "local" / "libexec"
        apps_dir = root / "usr" / "share" / "applications"
        sys_unit_dir = root / "usr" / "lib" / "systemd" / "system"
        user_unit_dir = root / "usr" / "lib" / "systemd" / "user"
        etc_dir = root / "etc" / "fritshield-unity"
        sudoers_dir = root / "etc" / "sudoers.d"

        # 1. Hicolor icons, offline User's Guide + WebApp UI launcher across all Unity .deb packages
        _install_hicolor_icons(root)
        _copy_file(
            REPO_ROOT / "docs" / "UNITY_HUD_USERS_GUIDE.md",
            root / "usr" / "share" / "doc" / pkg_name / "UNITY_HUD_USERS_GUIDE.md",
            0o644,
        )
        _write_text(bin_dir / "fritshield-unity-ui", _build_webapp_ui_launcher(), 0o755)

        if role == "unity":
            # Standalone modular fritshield-unity package: tracks /opt/sentinel-healer/fritshield_unity directly
            _copy_tree(REPO_ROOT / "fritshield_unity", opt_dir / "fritshield_unity")
            for sc in UNITY_ALLOWED_SCRIPTS:
                _copy_file(REPO_ROOT / "scripts" / sc, opt_dir / "scripts" / sc, 0o755)

            launcher = """#!/usr/bin/env bash
set -euo pipefail
ROLE=""
if [ -f "${HOME}/.config/fritshield-unity/role.conf" ]; then
    # shellcheck disable=SC1091
    . "${HOME}/.config/fritshield-unity/role.conf" || true
    ROLE="${FRITSHIELD_UNITY_ROLE:-}"
fi
if [ -z "${ROLE}" ] && [ -f /etc/fritshield-unity/role.conf ]; then
    # shellcheck disable=SC1091
    . /etc/fritshield-unity/role.conf || true
    ROLE="${FRITSHIELD_UNITY_ROLE:-}"
fi
if [ -z "${ROLE}" ]; then
    if [ -x /usr/local/bin/sentinel-healer ] || [ -f /etc/systemd/system/sentinel-healer.service ]; then
        ROLE="host"
    elif [ -f /etc/fritnet/client_tier.json ] || [ -f /etc/systemd/system/fritnet-client-ai.service ]; then
        ROLE="node"
    else
        ROLE="host"
    fi
fi
export PYTHONPATH="/opt/sentinel-healer${PYTHONPATH:+:${PYTHONPATH}}"
exec /usr/bin/python3 -m fritshield_unity.hud_server --role "$ROLE" --host 127.0.0.1 --port 8797 --live "$@"
"""
            _write_text(bin_dir / "fritshield-unity-hud", launcher, 0o755)

            desktop = f"""[Desktop Entry]
Version=1.0
Type=Application
Name={spec['desktop_name']}
GenericName=Zero-CLI Security Control Center
Comment={spec['desktop_comment']}
Exec=/usr/bin/fritshield-unity-ui
Icon=fritshield-unity
Terminal=false
Categories=System;Security;Monitor;
Keywords=fritshield;unity;sentinel;hud;cli;genui;telemetry;security;
StartupNotify=true
StartupWMClass=FritShieldUnity
"""
            _write_text(apps_dir / "fritshield-unity.desktop", desktop, 0o644)

            unit = f"""[Unit]
Description={spec['desktop_name']} (Strictly Loopback 127.0.0.1:8797)
After=network-online.target

[Service]
Type=simple
WorkingDirectory=/opt/sentinel-healer
Environment=PYTHONPATH=/opt/sentinel-healer
ExecStart=/usr/bin/fritshield-unity-hud
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target
"""
            _write_text(user_unit_dir / "fritshield-unity-hud.service", unit, 0o644)

            control_lines = [
                f"Package: {pkg_name}",
                f"Version: {version}",
                "Section: admin",
                "Priority: optional",
                f"Architecture: {ARCH}",
                "Maintainer: Fritbjorn Labs <fritbjorn@fritbjornlabs.com>",
                f"Depends: {spec['depends']}",
                f"Description: {spec['summary']}",
                f" {spec['description']}",
            ]
            _write_text(debian / "control", "\n".join(control_lines) + "\n", 0o644)

            postinst = """#!/bin/sh
set -e
if [ "$1" = "configure" ]; then
    mkdir -p /etc/fritshield-unity
    chmod 755 /etc/fritshield-unity
    # Explicit package install clears any prior Unity opt-out flag
    rm -f /etc/fritshield-unity/disabled
    if [ ! -f /etc/fritshield-unity/role.conf ]; then
        ROLE="host"
        if [ ! -x /usr/local/bin/sentinel-healer ] && [ ! -f /etc/systemd/system/sentinel-healer.service ]; then
            if [ -f /etc/fritnet/client_tier.json ] || [ -f /etc/systemd/system/fritnet-client-ai.service ]; then
                ROLE="node"
            fi
        fi
        printf 'FRITSHIELD_UNITY_ROLE=%s\\n' "$ROLE" > /etc/fritshield-unity/role.conf
        chmod 644 /etc/fritshield-unity/role.conf
    fi
    if [ -f /etc/fritnet/updater.conf ] && [ ! -L /etc/fritnet/updater.conf ] && command -v python3 >/dev/null 2>&1; then
        python3 - <<'PY' || true
import json, os
p = "/etc/fritnet/updater.conf"
try:
    data = json.load(open(p, "r", encoding="utf-8"))
except Exception:
    data = None
if isinstance(data, dict):
    data["unity_auto_upgrade"] = True
    data.pop("unity_disabled", None)
    if isinstance(data.get("disabled_components"), list):
        data["disabled_components"] = [
            x for x in data["disabled_components"]
            if str(x).strip().lower() not in ("fritshield-unity", "fritshield_unity")
        ]
        if not data["disabled_components"]:
            data.pop("disabled_components", None)
    tmp = f"{p}.tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
        f.write("\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, p)
PY
    fi
    if command -v update-desktop-database >/dev/null 2>&1; then
        update-desktop-database -q /usr/share/applications 2>/dev/null || true
    fi
    if command -v gtk-update-icon-cache >/dev/null 2>&1 && [ -d /usr/share/icons/hicolor ]; then
        gtk-update-icon-cache -f -t /usr/share/icons/hicolor >/dev/null 2>&1 || true
    fi
    if [ -d /run/user ] && command -v systemctl >/dev/null 2>&1 && command -v runuser >/dev/null 2>&1; then
        for udir in /run/user/*; do
            [ -d "$udir" ] || continue
            uid="$(basename "$udir")"
            case "$uid" in
                ''|*[!0-9]*) continue ;;
            esac
            [ "$uid" -ge 1000 ] 2>/dev/null || continue
            [ -S "${udir}/bus" ] || continue
            uname="$(getent passwd "$uid" 2>/dev/null | cut -d: -f1 || true)"
            uhome="$(getent passwd "$uid" 2>/dev/null | cut -d: -f6 || true)"
            [ -n "$uname" ] || continue
            runuser -u "$uname" -- env \
                HOME="${uhome:-/tmp}" \
                XDG_RUNTIME_DIR="$udir" \
                DBUS_SESSION_BUS_ADDRESS="unix:path=${udir}/bus" \
                systemctl --user daemon-reload >/dev/null 2>&1 || true
            runuser -u "$uname" -- env \
                HOME="${uhome:-/tmp}" \
                XDG_RUNTIME_DIR="$udir" \
                DBUS_SESSION_BUS_ADDRESS="unix:path=${udir}/bus" \
                systemctl --user enable --now fritshield-unity-hud.service >/dev/null 2>&1 || true
        done
    fi
fi
exit 0
"""
            _write_text(debian / "postinst", postinst, 0o755)
            _write_text(debian / "prerm", _build_unity_prerm(), 0o755)
            _write_text(debian / "postrm", _build_unity_postrm(), 0o755)
        else:
            # Full-Stack Host / Node .deb packages
            _copy_tree(REPO_ROOT / "fritshield_unity", lib_dir / "fritshield_unity")
            _copy_tree(REPO_ROOT / "fritshield_unity", opt_dir / "fritshield_unity")
            _copy_tree(REPO_ROOT / "fritshield_sniper", lib_dir / "fritshield_sniper")
            _write_text(opt_dir / "VERSION", f"{_resolve_build_commit()}\n", 0o644)

            _copy_file(REPO_ROOT / "fritnet_hive.py", opt_dir / "fritnet_hive.py", 0o755)
            for shared_pkg in ("sentinel_modules", "client", "updater", "fritshield_sniper"):
                _copy_tree(REPO_ROOT / shared_pkg, opt_dir / shared_pkg)

            if role == "host":
                _copy_file(REPO_ROOT / "self_healer.py", local_bin / "sentinel-healer", 0o755)
                _copy_file(REPO_ROOT / "agent_hands.py", opt_dir / "agent_hands.py", 0o755)
                for host_pkg in ("knowledgebank", "ollama"):
                    _copy_tree(REPO_ROOT / host_pkg, opt_dir / host_pkg)
                for sc in HOST_ALLOWED_SCRIPTS:
                    _copy_file(REPO_ROOT / "scripts" / sc, opt_dir / "scripts" / sc, 0o755)
                for unit_name in ("sentinel-healer.service", "fritnet-host-hive.service", "fritshield-updater.service"):
                    _copy_file(REPO_ROOT / "systemd" / unit_name, sys_unit_dir / unit_name, 0o644)
            else:
                for sc in NODE_ALLOWED_SCRIPTS:
                    _copy_file(REPO_ROOT / "scripts" / sc, opt_dir / "scripts" / sc, 0o755)
                for helper in ("fritshield-nft-lockdown", "fritshield-key-promote"):
                    _copy_file(REPO_ROOT / "scripts" / helper, libexec_dir / helper, 0o755)
                _copy_file(REPO_ROOT / "ollama" / "Modelfile.fritshield-sniper-node", opt_dir / "ollama" / "Modelfile.fritshield-sniper-node", 0o644)
                _copy_file(REPO_ROOT / "ollama" / "Modelfile.fritshield-sniper", opt_dir / "ollama" / "Modelfile.fritshield-sniper", 0o644)
                _copy_file(REPO_ROOT / "ollama" / "Modelfile.gemma4-fast", opt_dir / "ollama" / "Modelfile.gemma4-fast", 0o644)
                _copy_file(REPO_ROOT / "config" / "sudoers.d" / "fritshield-c2", sudoers_dir / "fritshield-c2", 0o440)
                _write_text(
                    root / "etc" / "audit" / "rules.d" / "99-fritshield-client.rules",
                    (
                        "# FritShield Workstation Kernel Audit Rules (low-overhead watch rules)\n"
                        "-b 4096\n"
                        "-w /etc/passwd -p wa -k fritshield_identity\n"
                        "-w /etc/shadow -p wa -k fritshield_identity\n"
                        "-w /etc/sudoers -p wa -k fritshield_persistence\n"
                        "-w /etc/sudoers.d/ -p wa -k fritshield_persistence\n"
                        "-w /etc/systemd/system/ -p wa -k fritshield_persistence\n"
                        "-w /etc/fritshield/ -p wa -k fritshield_selfdefense\n"
                        "-w /opt/sentinel-healer/sentinel_modules/ -p wa -k fritshield_selfdefense\n"
                        "-w /etc/audit/rules.d/ -p wa -k fritshield_selfdefense\n"
                    ),
                    0o640,
                )
                _write_text(
                    root / "etc" / "ssh" / "sshd_config.d" / "60-fritshield-remote-tty.conf",
                    (
                        "# FritShield Workstation Remote CLI & Interactive PTY Readiness\n"
                        "# Ensures interactive TTY prompts (sudo, agy, :tty, :shell) work during LAN SSH sessions.\n"
                        "PermitTTY yes\n"
                        "PubkeyAuthentication yes\n"
                    ),
                    0o644,
                )
                _write_text(bin_dir / "fritshield-workstation-setup", _build_workstation_setup_cli(), 0o755)
                for unit_name in ("fritnet-client-ai.service", "fritshield-updater.service"):
                    _copy_file(REPO_ROOT / "systemd" / unit_name, sys_unit_dir / unit_name, 0o644)

            _write_text(etc_dir / "role.conf", f"FRITSHIELD_UNITY_ROLE={role}\n", 0o644)

            launcher = f"""#!/usr/bin/env bash
set -euo pipefail
ROLE="{role}"
if [ -f /etc/fritshield-unity/role.conf ]; then
    # shellcheck disable=SC1091
    . /etc/fritshield-unity/role.conf
    ROLE="${{FRITSHIELD_UNITY_ROLE:-{role}}}"
fi
export PYTHONPATH="/opt/sentinel-healer:/usr/lib/fritshield-unity:${{PYTHONPATH:-}}"
exec /usr/bin/python3 -m fritshield_unity.hud_server --role "$ROLE" --host 127.0.0.1 --port 8797 --live --open-browser "$@"
"""
            _write_text(bin_dir / "fritshield-unity-hud", launcher, 0o755)

            desktop = f"""[Desktop Entry]
Type=Application
Name={spec['desktop_name']}
Comment={spec['desktop_comment']}
Exec=/usr/bin/fritshield-unity-ui
Icon=fritshield-unity
Terminal=false
Categories=System;Security;Monitor;
StartupNotify=true
StartupWMClass=FritShieldUnity
"""
            _write_text(apps_dir / f"{pkg_name}.desktop", desktop, 0o644)

            unit = f"""[Unit]
Description={spec['desktop_name']} (Strictly Loopback 127.0.0.1:8797)
After=network-online.target

[Service]
Type=simple
Environment=PYTHONPATH=/opt/sentinel-healer:/usr/lib/fritshield-unity
Environment=FRITSHIELD_UNITY_ROLE={role}
ExecStart=/usr/bin/python3 -m fritshield_unity.hud_server --role {role} --host 127.0.0.1 --port 8797 --live
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target
"""
            _write_text(user_unit_dir / "fritshield-unity-hud.service", unit, 0o644)

            control = f"""Package: {pkg_name}
Version: {version}
Section: admin
Priority: optional
Architecture: {ARCH}
Maintainer: Fritbjorn Labs <fritbjorn@fritbjornlabs.com>
Depends: {spec['depends']}
Conflicts: {spec['conflicts']}
Description: {spec['summary']}
 {spec['description']}
"""
            _write_text(debian / "control", control, 0o644)
            conffiles_list = ["/etc/fritshield-unity/role.conf"]
            if role == "node":
                conffiles_list.append("/etc/audit/rules.d/99-fritshield-client.rules")
                conffiles_list.append("/etc/ssh/sshd_config.d/60-fritshield-remote-tty.conf")
            _write_text(debian / "conffiles", "\n".join(conffiles_list) + "\n", 0o644)

            node_postinst_extra = ""
            if role == "host":
                node_postinst_extra = """
    if command -v systemctl >/dev/null 2>&1; then
        for _munit in sentinel-healer.service fritnet-host-hive.service fritshield-updater.service; do
            if [ -L "/etc/systemd/system/${_munit}" ] && [ "$(readlink "/etc/systemd/system/${_munit}" 2>/dev/null || true)" = "/dev/null" ]; then
                rm -f "/etc/systemd/system/${_munit}"
            fi
        done
        systemctl unmask sentinel-healer.service fritnet-host-hive.service fritshield-updater.service >/dev/null 2>&1 || true
        systemctl daemon-reload || true
        systemctl reset-failed sentinel-healer.service fritnet-host-hive.service fritshield-updater.service >/dev/null 2>&1 || true
        systemctl enable --now sentinel-healer.service >/dev/null 2>&1 || true
        systemctl enable --now fritnet-host-hive.service >/dev/null 2>&1 || true
        systemctl enable --now fritshield-updater.service >/dev/null 2>&1 || true
    fi
"""
            elif role == "node":
                node_postinst_extra = """
    if [ ! -f /etc/fritnet/client_tier.json ] && [ -f /opt/sentinel-healer/client/hardware_profiler.py ]; then
        /usr/bin/python3 /opt/sentinel-healer/client/hardware_profiler.py --write-config --apply-systemd >/dev/null 2>&1 || true
        chown root:fritshield /etc/fritnet/client_tier.json 2>/dev/null || true
        chmod 644 /etc/fritnet/client_tier.json 2>/dev/null || true
    fi
    if command -v augenrules >/dev/null 2>&1; then
        augenrules --load >/dev/null 2>&1 || true
    fi
    if command -v systemctl >/dev/null 2>&1; then
        for _munit in fritnet-client-ai.service fritshield-updater.service; do
            if [ -L "/etc/systemd/system/${_munit}" ] && [ "$(readlink "/etc/systemd/system/${_munit}" 2>/dev/null || true)" = "/dev/null" ]; then
                rm -f "/etc/systemd/system/${_munit}"
            fi
        done
        systemctl unmask fritnet-client-ai.service fritshield-updater.service >/dev/null 2>&1 || true
        systemctl daemon-reload || true
        systemctl disable --now clamav-daemon.service >/dev/null 2>&1 || true
        systemctl enable --now clamav-freshclam.service >/dev/null 2>&1 || true
        if ! command -v sshd >/dev/null 2>&1 || sshd -t >/dev/null 2>&1; then
            if systemctl list-unit-files ssh.service >/dev/null 2>&1; then
                systemctl enable --now ssh.service >/dev/null 2>&1 || true
                systemctl reload-or-restart ssh.service >/dev/null 2>&1 || true
            elif systemctl list-unit-files sshd.service >/dev/null 2>&1; then
                systemctl enable --now sshd.service >/dev/null 2>&1 || true
                systemctl reload-or-restart sshd.service >/dev/null 2>&1 || true
            fi
        fi
        if command -v ufw >/dev/null 2>&1; then
            ufw default deny incoming >/dev/null 2>&1 || true
            SSH_SUBNET="${FRITSHIELD_SSH_SUBNET:-$(ip -4 route show scope link 2>/dev/null | awk '!/linkdown/{print $1; exit}' || true)}"
            if [ -n "$SSH_SUBNET" ] && ufw status 2>/dev/null | grep -qi "Status: active"; then
                ufw allow in from "$SSH_SUBNET" to any port 22 proto tcp comment "FritShield Management Subnet SSH" >/dev/null 2>&1 || true
            fi
        fi
        systemctl reset-failed fritnet-client-ai.service fritshield-updater.service >/dev/null 2>&1 || true
        systemctl enable --now fritnet-client-ai.service >/dev/null 2>&1 || true
        systemctl enable --now fritshield-updater.service >/dev/null 2>&1 || true
    fi
    echo "[FritShield Node] Auto-tiered lightweight workstation AI configured."
    echo "[FritShield Node] Remote CLI PTY readiness enabled (openssh-server + PermitTTY yes)."
    echo "[FritShield Node] Third-Party AI Notice: Ollama/Qwen/Gemma/Gemini models are 3rd-party software provided AS IS."
    echo "[FritShield Node] Pair & customize AI anytime: sudo fritshield-workstation-setup --pair <CODE> [--model <tag> | --no-ai]"
"""

            postinst = f"""#!/bin/sh
set -e
if [ "$1" = "configure" ]; then
    rm -f /etc/fritshield-unity/disabled
    if ! getent group fritshield >/dev/null 2>&1; then
        groupadd --system fritshield || true
    fi
    if ! id -u fritshield >/dev/null 2>&1; then
        useradd --system --gid fritshield --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin fritshield || true
    fi
    mkdir -p /etc/fritshield /etc/fritnet /var/lib/fritshield /var/lib/fritshield/quarantine /run/fritshield
    chown root:fritshield /etc/fritshield
    chmod 750 /etc/fritshield
    chown -R fritshield:fritshield /var/lib/fritshield
    chmod 700 /var/lib/fritshield /var/lib/fritshield/quarantine
    chown fritshield:fritshield /run/fritshield
    chmod 755 /run/fritshield{node_postinst_extra}
    if command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload || true
        if command -v ollama >/dev/null 2>&1 && (
            [ -f /etc/systemd/system/ollama.service ] ||
            [ -f /usr/lib/systemd/system/ollama.service ] ||
            [ -f /lib/systemd/system/ollama.service ]
        ); then
            if [ "$(systemctl is-enabled ollama.service 2>/dev/null || true)" != "masked" ]; then
                systemctl reset-failed ollama.service >/dev/null 2>&1 || true
                systemctl enable --now ollama.service || true
            fi
        fi
    fi
    if [ -d /run/user ] && command -v systemctl >/dev/null 2>&1 && command -v runuser >/dev/null 2>&1; then
        for udir in /run/user/*; do
            [ -d "$udir" ] || continue
            uid="$(basename "$udir")"
            case "$uid" in
                ''|*[!0-9]*) continue ;;
            esac
            [ "$uid" -ge 1000 ] 2>/dev/null || continue
            uname="$(getent passwd "$uid" 2>/dev/null | cut -d: -f1 || true)"
            uhome="$(getent passwd "$uid" 2>/dev/null | cut -d: -f6 || true)"
            [ -n "$uname" ] || continue
            if [ -n "$uhome" ] && [ -d "${{uhome}}/.local/bin" ]; then
                for stale_lnk in "${{uhome}}/.local/bin/sentinel-console-app" "${{uhome}}/.local/bin/sentinel-console-ui"; do
                    if [ -L "$stale_lnk" ] && [ ! -e "$stale_lnk" ]; then
                        rm -f "$stale_lnk" || true
                    fi
                done
            fi
            [ -S "${{udir}}/bus" ] || continue
            runuser -u "$uname" -- env \
                HOME="${{uhome:-/tmp}}" \
                XDG_RUNTIME_DIR="$udir" \
                DBUS_SESSION_BUS_ADDRESS="unix:path=${{udir}}/bus" \
                systemctl --user daemon-reload >/dev/null 2>&1 || true
            runuser -u "$uname" -- env \
                HOME="${{uhome:-/tmp}}" \
                XDG_RUNTIME_DIR="$udir" \
                DBUS_SESSION_BUS_ADDRESS="unix:path=${{udir}}/bus" \
                systemctl --user try-restart fritshield-unity-hud.service >/dev/null 2>&1 || true
        done
    fi
    if command -v update-desktop-database >/dev/null 2>&1; then
        update-desktop-database -q /usr/share/applications || true
    fi
    if command -v gtk-update-icon-cache >/dev/null 2>&1 && [ -d /usr/share/icons/hicolor ]; then
        gtk-update-icon-cache -f -t /usr/share/icons/hicolor >/dev/null 2>&1 || true
    fi
fi
exit 0
"""
            _write_text(debian / "postinst", postinst, 0o755)
            _write_text(debian / "prerm", _build_unity_prerm(), 0o755)
            _write_text(debian / "postrm", _build_unity_postrm(), 0o755)

        _assert_clean_stage(root, role)

        subprocess.run(
            ["dpkg-deb", "--build", "--root-owner-group", str(root), str(deb_path)],
            check=True,
            capture_output=True,
            text=True,
        )

    return deb_path


def resolve_deb_version(base_version: str = PKG_VERSION, repo_dir: Path = REPO_ROOT) -> str:
    """Computes a monotonically increasing git-stamped Debian version `<base>+<count>.g<short_sha>`."""
    try:
        cnt_res = subprocess.run(
            ["git", "-c", f"safe.directory={repo_dir}", "-C", str(repo_dir), "rev-list", "--count", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        sha_res = subprocess.run(
            ["git", "-c", f"safe.directory={repo_dir}", "-C", str(repo_dir), "rev-parse", "--short", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        cnt = (cnt_res.stdout or "").strip()
        sha = (sha_res.stdout or "").strip()
        if cnt_res.returncode == 0 and sha_res.returncode == 0 and cnt.isdigit() and sha:
            return f"{base_version}+{cnt}.g{sha}"
    except Exception:
        pass
    return base_version


def build_all(out_dir: Path, version: str = PKG_VERSION) -> List[Path]:
    return [
        build_deb("host", out_dir, version),
        build_deb("node", out_dir, version),
        build_deb("unity", out_dir, version),
    ]


def main() -> int:
    parser = argparse.ArgumentParser(description="Build FritShield Unity standalone + Host + Node .deb packages")
    parser.add_argument("--out-dir", default=str(REPO_ROOT / "dist"))
    parser.add_argument("--version", default=PKG_VERSION)
    parser.add_argument("--git-stamp", action="store_true", help="Append monotonic +<commit_count>.g<sha> to Debian version")
    parser.add_argument("--role", choices=("all", "unity", "host", "node"), default="all")
    args = parser.parse_args()

    eff_version = resolve_deb_version(args.version) if args.git_stamp else args.version
    out = Path(args.out_dir)
    built = build_all(out, eff_version) if args.role == "all" else [build_deb(args.role, out, eff_version)]
    for p in built:
        print(f"[OK] Built {p} ({p.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
