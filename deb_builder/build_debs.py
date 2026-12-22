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
PKG_VERSION = "0.4.0"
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
            "auditd, ufw, clamav, clamav-freshclam, libnotify-bin, polkitd | policykit-1"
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
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo", ".env", "*.key", "*.pem"),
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


def _build_webapp_ui_launcher() -> str:
    return """#!/usr/bin/env bash
set -euo pipefail
URL="${FRITSHIELD_UNITY_URL:-http://127.0.0.1:8797/}"
HEALTH_URL="${URL%/}/api/v1/health"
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

for browser in google-chrome google-chrome-stable chromium chromium-browser brave-browser microsoft-edge microsoft-edge-stable; do
    if command -v "${browser}" >/dev/null 2>&1; then
        mkdir -p "${PROFILE_DIR}"
        exec "${browser}" \
            --app="${URL}" \
            --user-data-dir="${PROFILE_DIR}" \
            --class=FritShieldUnity \
            --window-size=1320,860 \
            --new-window
    fi
done

if command -v xdg-open >/dev/null 2>&1; then
    exec xdg-open "${URL}"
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

        # 1. Hicolor icons + WebApp UI launcher across all Unity .deb packages
        _install_hicolor_icons(root)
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

            _copy_file(REPO_ROOT / "fritnet_hive.py", opt_dir / "fritnet_hive.py", 0o755)
            for shared_pkg in ("sentinel_modules", "client", "updater"):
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
                _copy_file(REPO_ROOT / "config" / "sudoers.d" / "fritshield-c2", sudoers_dir / "fritshield-c2", 0o440)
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
            _write_text(debian / "conffiles", "/etc/fritshield-unity/role.conf\n", 0o644)

            postinst = """#!/bin/sh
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
    chmod 755 /run/fritshield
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
    parser.add_argument("--role", choices=("all", "unity", "host", "node"), default="all")
    args = parser.parse_args()

    out = Path(args.out_dir)
    built = build_all(out, args.version) if args.role == "all" else [build_deb(args.role, out, args.version)]
    for p in built:
        print(f"[OK] Built {p} ({p.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
