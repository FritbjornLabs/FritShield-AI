#!/usr/bin/env python3
"""
Self-Contained Full-Stack Dual Debian (.deb) Package Builder for FritShield Unity (Monorepo):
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
)

NODE_ALLOWED_SCRIPTS = (
    "install-unity-hud.sh",
)

ROLE_SPECS: Dict[str, Dict[str, str]] = {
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


def _assert_clean_stage(stage_dir: Path, role: str) -> None:
    """Enforce Pull-Only End-User Security Boundary, no-secrets gate, and Host-vs-Node isolation."""
    for p in stage_dir.rglob("*"):
        name_low = p.name.lower()
        for pat in FORBIDDEN_PACKAGE_PATTERNS:
            if name_low == pat or name_low.endswith(pat):
                raise RuntimeError(f"Security build gate blocked forbidden file in .deb: {p}")
        if role == "node" and p.is_file() and name_low in (
            "sentinel-healer",
            "self_healer.py",
            "sentinel-healer.service",
            "fritnet-host-hive.service",
        ):
            raise RuntimeError(f"Role isolation gate blocked Host-only file in Node .deb: {p}")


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

        # 1. Bundle Unity HUD package (shared UI code, role-locked via /etc/fritshield-unity/role.conf)
        _copy_tree(REPO_ROOT / "fritshield_unity", lib_dir / "fritshield_unity")

        # 2. Bundle role-scoped FritShield backend modules into /opt/sentinel-healer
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

        # 3. Role config file (locks package to Host or Node)
        _write_text(etc_dir / "role.conf", f"FRITSHIELD_UNITY_ROLE={role}\n", 0o644)

        # 4. Zero-CLI launcher binary (/usr/bin/fritshield-unity-hud)
        launcher = f"""#!/usr/bin/env bash
set -euo pipefail
ROLE="{role}"
if [ -f /etc/fritshield-unity/role.conf ]; then
    # shellcheck disable=SC1091
    . /etc/fritshield-unity/role.conf
    ROLE="${{FRITSHIELD_UNITY_ROLE:-{role}}}"
fi
export PYTHONPATH="/usr/lib/fritshield-unity:${{PYTHONPATH:-}}"
exec /usr/bin/python3 -m fritshield_unity.hud_server --role "$ROLE" --host 127.0.0.1 --port 8797 --live --open-browser "$@"
"""
        _write_text(bin_dir / "fritshield-unity-hud", launcher, 0o755)

        # 5. Desktop entry (Ubuntu App Grid — zero terminal required)
        desktop = f"""[Desktop Entry]
Type=Application
Name={spec['desktop_name']}
Comment={spec['desktop_comment']}
Exec=/usr/bin/fritshield-unity-hud
Icon=security-high
Terminal=false
Categories=System;Security;Monitor;
StartupNotify=true
"""
        _write_text(apps_dir / f"{pkg_name}.desktop", desktop, 0o644)

        # 6. User systemd service for background loopback HUD
        unit = f"""[Unit]
Description={spec['desktop_name']} (Strictly Loopback 127.0.0.1:8797)
After=network-online.target

[Service]
Type=simple
Environment=PYTHONPATH=/usr/lib/fritshield-unity
Environment=FRITSHIELD_UNITY_ROLE={role}
ExecStart=/usr/bin/python3 -m fritshield_unity.hud_server --role {role} --host 127.0.0.1 --port 8797 --live
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target
"""
        _write_text(user_unit_dir / "fritshield-unity-hud.service", unit, 0o644)

        # 7. DEBIAN/control + conffiles + postinst + prerm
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
fi
exit 0
"""
        _write_text(debian / "postinst", postinst, 0o755)
        _write_text(debian / "prerm", "#!/bin/sh\nset -e\nexit 0\n", 0o755)

        _assert_clean_stage(root, role)

        subprocess.run(
            ["dpkg-deb", "--build", "--root-owner-group", str(root), str(deb_path)],
            check=True,
            capture_output=True,
            text=True,
        )

    return deb_path


def build_all(out_dir: Path, version: str = PKG_VERSION) -> List[Path]:
    return [build_deb("host", out_dir, version), build_deb("node", out_dir, version)]


def main() -> int:
    parser = argparse.ArgumentParser(description="Build self-contained FritShield Unity Host + Node .deb packages")
    parser.add_argument("--out-dir", default=str(REPO_ROOT / "dist"))
    parser.add_argument("--version", default=PKG_VERSION)
    parser.add_argument("--role", choices=("all", "host", "node"), default="all")
    args = parser.parse_args()

    out = Path(args.out_dir)
    built = build_all(out, args.version) if args.role == "all" else [build_deb(args.role, out, args.version)]
    for p in built:
        print(f"[OK] Built {p} ({p.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
