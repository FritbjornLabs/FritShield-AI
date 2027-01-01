#!/usr/bin/env python3
"""
Static Debian/Ubuntu APT Repository & Zero-Clone Workstation Installer Builder
(`deb_builder/build_apt_repo.py`).

Generates a self-contained static APT repository layout ready to host over HTTPS
(e.g. `https://fritbjornlabs.com/apt/`) or serve over LAN:
  - pool/main/f/fritshield-unity-node_<ver>_amd64.deb
  - pool/main/f/fritshield-unity_<ver>_amd64.deb
  - pool/main/f/fritshield-unity-host_<ver>_amd64.deb
  - fritshield-unity-node_latest_amd64.deb   (direct 1-file .deb download)
  - fritshield-unity_latest_amd64.deb        (direct 1-file .deb download)
  - dists/stable/main/binary-amd64/Packages  (+ Packages.gz)
  - dists/stable/Release                     (MD5Sum / SHA1 / SHA256 index)
  - dists/stable/InRelease & Release.gpg     (when GPG signing key is configured)
  - fritshield-archive-keyring.gpg           (exported public archive keyring)
  - install-workstation.sh                   (zero-git-clone APT workstation bootstrap)

Maintainer GPG Archive Signing Key Generation (run once on release signing host):
  1. Generate dedicated Ed25519 APT signing key:
       gpg --batch --passphrase '' --quick-generate-key \\
         "Fritbjorn Labs APT Signing <security@fritbjornlabs.com>" ed25519 sign 0
  2. Export binary public keyring for APT `signed-by=/etc/apt/keyrings/fritshield-archive-keyring.gpg`:
       sudo install -d -m 0755 /etc/apt/keyrings
       gpg --export "Fritbjorn Labs APT Signing" | sudo tee /etc/apt/keyrings/fritshield-archive-keyring.gpg >/dev/null
       sudo chmod 0644 /etc/apt/keyrings/fritshield-archive-keyring.gpg
  3. Build & sign static APT repository:
       FRITSHIELD_APT_GPG_KEY="Fritbjorn Labs APT Signing" python3 deb_builder/build_apt_repo.py
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional

_REPO_ROOT_INIT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT_INIT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT_INIT))

from deb_builder.build_debs import ARCH, PKG_VERSION, REPO_ROOT, build_all


def _hash_bytes(data: bytes) -> Dict[str, str]:
    # MD5/SHA1 are emitted only because the apt Release format lists them as
    # legacy checksums; integrity/authenticity relies on SHA256 + GPG signing.
    return {
        "md5": hashlib.md5(data, usedforsecurity=False).hexdigest(),
        "sha1": hashlib.sha1(data, usedforsecurity=False).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


APT_KEYRING_FILENAME = "fritshield-archive-keyring.gpg"
APT_KEYRING_PATH = f"/etc/apt/keyrings/{APT_KEYRING_FILENAME}"


def _build_install_workstation_script(apt_base_url: str, keyring_sha256: str = "") -> str:
    return f"""#!/usr/bin/env bash
# install-workstation.sh — Zero-Clone APT Workstation Node Installer for FritShield
# Installs ONLY the lightweight Workstation Node package (fritshield-unity-node) via APT
# with auto-tiered lightweight local AI (qwen2.5:0.5b / qwen2.5:1.5b) and zero git repo in $HOME.
set -euo pipefail

APT_BASE_URL="${{FRITSHIELD_APT_URL:-{apt_base_url.rstrip('/')}}}"
KEYRING_PATH="{APT_KEYRING_PATH}"
EXPECTED_KEYRING_SHA256="${{FRITSHIELD_KEYRING_SHA256:-{keyring_sha256}}}"

if [ "$(id -u)" -ne 0 ]; then
    echo "Download, inspect, and run as root:" >&2
    echo "  curl -fsSL --proto '=https' --tlsv1.2 ${{APT_BASE_URL}}/install-workstation.sh -o /tmp/install-workstation.sh" >&2
    echo "  sudo bash /tmp/install-workstation.sh [options]" >&2
    exit 1
fi

cat <<'NOTICE'
================================================================================
  FritShield Workstation Node Deployment (Zero Git Clone / Zero Host Bloat)
--------------------------------------------------------------------------------
  * Lightweight Workstation Package: Installs fritshield-unity-node via APT
    (excludes Host-only sentinel-healer, Host Hive :8790, and dev/test bloat).
  * Auto-Tiered Lightweight AI:
      - 4-6 GB RAM laptops     -> qwen2.5:0.5b (~400 MB)
      - Standard CPU PCs       -> qwen2.5:1.5b (~1.0 GB)
      - GPU / 16 GB+ RAM PCs   -> gemma4-fast
  * 100% User Choice: Pass --model <any-ollama-tag> to pick your own model, or
    pass --no-ai for 0 MB local AI (deterministic + Host-delegated AI).
  * Third-Party AI "AS IS" Disclosure: Ollama, Qwen, Gemma, Gemini, and any
    user-chosen models are independent third-party software provided strictly
    "AS IS" under their upstream licenses without warranty or affiliation.
================================================================================
NOTICE

install -d -m 0755 /etc/apt/keyrings /etc/apt/sources.list.d
if [ ! -s "${{KEYRING_PATH}}" ]; then
    TMP_KR="$(mktemp /tmp/fritshield-keyring.XXXXXX.gpg)"
    trap 'rm -f "$TMP_KR"' EXIT
    if ! curl -fsSL --proto '=https' --tlsv1.2 "${{APT_BASE_URL}}/{APT_KEYRING_FILENAME}" -o "$TMP_KR"; then
        rm -f "$TMP_KR"
        echo "[ERROR] Missing APT archive keyring ${{KEYRING_PATH}} (and ${{APT_BASE_URL}}/{APT_KEYRING_FILENAME} not yet published)." >&2
        echo "        Provision the verified FritShield archive keyring at ${{KEYRING_PATH}} before running apt-get." >&2
        exit 1
    fi
    if [ -n "${{EXPECTED_KEYRING_SHA256}}" ]; then
        GOT_KR_SHA="$(sha256sum "$TMP_KR" | awk '{{print $1}}')"
        if [ "$GOT_KR_SHA" != "${{EXPECTED_KEYRING_SHA256}}" ]; then
            rm -f "$TMP_KR"
            echo "[ERROR] APT keyring SHA-256 mismatch (expected ${{EXPECTED_KEYRING_SHA256}}, got $GOT_KR_SHA)." >&2
            exit 1
        fi
    elif [ "${{FRITSHIELD_ALLOW_UNPINNED_KEYRING:-0}}" != "1" ]; then
        rm -f "$TMP_KR"
        echo "[ERROR] Refusing unpinned APT keyring download without FRITSHIELD_KEYRING_SHA256 (or pre-provision ${{KEYRING_PATH}})." >&2
        exit 1
    fi
    mv "$TMP_KR" "${{KEYRING_PATH}}"
    chmod 0644 "${{KEYRING_PATH}}"
fi

cat > /etc/apt/sources.list.d/fritshield.list <<EOF
deb [arch=amd64 signed-by={APT_KEYRING_PATH}] ${{APT_BASE_URL}} stable main
EOF
chmod 644 /etc/apt/sources.list.d/fritshield.list

echo "[1/2] Updating APT metadata & installing fritshield-unity-node..."
DEBIAN_FRONTEND=noninteractive apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y fritshield-unity-node

echo "[2/2] Configuring lightweight Workstation AI & Host Hive pairing..."
exec /usr/bin/fritshield-workstation-setup "$@"
"""


def build_static_apt_repo(
    apt_dir: Path,
    *,
    version: str = PKG_VERSION,
    apt_base_url: str = "https://fritbjornlabs.com/apt",
    existing_debs: Optional[List[Path]] = None,
    signing_key: Optional[str] = None,
    keyring_source: Optional[Path] = None,
) -> Dict[str, Path]:
    """Builds all `.deb` packages and assembles a complete static Debian APT repository in `apt_dir`."""
    if apt_dir.exists():
        shutil.rmtree(apt_dir)
    pool_dir = apt_dir / "pool" / "main" / "f"
    bin_dir = apt_dir / "dists" / "stable" / "main" / f"binary-{ARCH}"
    pool_dir.mkdir(parents=True, exist_ok=True)
    bin_dir.mkdir(parents=True, exist_ok=True)

    debs = list(existing_debs) if existing_debs else build_all(apt_dir / "_build_tmp", version=version)
    staged_debs: Dict[str, Path] = {}
    for deb in debs:
        dst = pool_dir / deb.name
        shutil.copy2(deb, dst)
        os.chmod(dst, 0o644)
        pkg_prefix = deb.name.split("_", 1)[0]
        staged_debs[pkg_prefix] = dst
        if pkg_prefix in ("fritshield-unity-node", "fritshield-unity", "fritshield-unity-host"):
            latest_copy = apt_dir / f"{pkg_prefix}_latest_{ARCH}.deb"
            shutil.copy2(deb, latest_copy)
            os.chmod(latest_copy, 0o644)

    build_tmp = apt_dir / "_build_tmp"
    if build_tmp.exists():
        shutil.rmtree(build_tmp)

    # Generate Packages index via dpkg-scanpackages (relative to apt_dir so Filename: pool/main/f/...)
    scan_res = subprocess.run(
        ["dpkg-scanpackages", "--multiversion", "pool"],
        cwd=str(apt_dir),
        check=True,
        capture_output=True,
    )
    packages_bytes = scan_res.stdout
    packages_path = bin_dir / "Packages"
    packages_gz_path = bin_dir / "Packages.gz"
    packages_path.write_bytes(packages_bytes)
    os.chmod(packages_path, 0o644)

    with open(packages_gz_path, "wb") as raw_fh:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw_fh, mtime=0) as gz_fh:
            gz_fh.write(packages_bytes)
    os.chmod(packages_gz_path, 0o644)

    pkg_gz_bytes = packages_gz_path.read_bytes()
    rel_entries = [
        (f"main/binary-{ARCH}/Packages", len(packages_bytes), _hash_bytes(packages_bytes)),
        (f"main/binary-{ARCH}/Packages.gz", len(pkg_gz_bytes), _hash_bytes(pkg_gz_bytes)),
    ]
    date_rfc2822 = time.strftime("%a, %d %b %Y %H:%M:%S UTC", time.gmtime())
    release_lines = [
        "Origin: Fritbjorn Labs",
        "Label: FritShield Official APT Repository",
        "Suite: stable",
        "Codename: stable",
        f"Version: {version}",
        f"Date: {date_rfc2822}",
        f"Architectures: {ARCH}",
        "Components: main",
        "Description: FritShield Linux Security Suite & Lightweight Workstation Node APT Repository",
        "MD5Sum:",
        *[f" {h['md5']} {sz:16d} {rel}" for rel, sz, h in rel_entries],
        "SHA1:",
        *[f" {h['sha1']} {sz:16d} {rel}" for rel, sz, h in rel_entries],
        "SHA256:",
        *[f" {h['sha256']} {sz:16d} {rel}" for rel, sz, h in rel_entries],
    ]
    release_path = apt_dir / "dists" / "stable" / "Release"
    release_path.write_text("\n".join(release_lines) + "\n", encoding="utf-8")
    os.chmod(release_path, 0o644)

    eff_key = (signing_key or os.environ.get("FRITSHIELD_APT_GPG_KEY", "")).strip()
    keyring_out = apt_dir / APT_KEYRING_FILENAME
    release_gpg_path = apt_dir / "dists" / "stable" / "Release.gpg"
    inrelease_path = apt_dir / "dists" / "stable" / "InRelease"
    gpg_bin = shutil.which("gpg")

    if eff_key and gpg_bin:
        subprocess.run(
            [gpg_bin, "--batch", "--yes", "--local-user", eff_key, "--detach-sign", "-o", str(release_gpg_path), str(release_path)],
            check=True,
            capture_output=True,
        )
        os.chmod(release_gpg_path, 0o644)
        subprocess.run(
            [gpg_bin, "--batch", "--yes", "--local-user", eff_key, "--clearsign", "-o", str(inrelease_path), str(release_path)],
            check=True,
            capture_output=True,
        )
        os.chmod(inrelease_path, 0o644)
        exp = subprocess.run([gpg_bin, "--batch", "--export", eff_key], check=True, capture_output=True)
        if exp.stdout:
            keyring_out.write_bytes(exp.stdout)
            os.chmod(keyring_out, 0o644)
    else:
        for cand_kr in (
            keyring_source,
            Path(APT_KEYRING_PATH),
            Path("/etc/fritshield") / APT_KEYRING_FILENAME,
        ):
            if cand_kr is not None and cand_kr.is_file() and not cand_kr.is_symlink():
                shutil.copy2(cand_kr, keyring_out)
                os.chmod(keyring_out, 0o644)
                break

    kr_sha = hashlib.sha256(keyring_out.read_bytes()).hexdigest() if keyring_out.is_file() else ""
    inst_script_path = apt_dir / "install-workstation.sh"
    inst_script_path.write_text(_build_install_workstation_script(apt_base_url, keyring_sha256=kr_sha), encoding="utf-8")
    os.chmod(inst_script_path, 0o755)  # nosec B103 - packaged installer script must be world-executable (root-owned)

    result_paths: Dict[str, Path] = {
        "apt_dir": apt_dir,
        "packages": packages_path,
        "packages_gz": packages_gz_path,
        "release": release_path,
        "install_script": inst_script_path,
        **staged_debs,
    }
    if release_gpg_path.is_file():
        result_paths["release_gpg"] = release_gpg_path
    if inrelease_path.is_file():
        result_paths["inrelease"] = inrelease_path
    if keyring_out.is_file():
        result_paths["keyring"] = keyring_out
    return result_paths


def main() -> int:
    parser = argparse.ArgumentParser(description="Build static FritShield APT repository into dist/apt")
    parser.add_argument("--out-dir", default=str(REPO_ROOT / "dist" / "apt"))
    parser.add_argument("--version", default=PKG_VERSION)
    parser.add_argument("--base-url", default="https://fritbjornlabs.com/apt")
    parser.add_argument(
        "--signing-key",
        default=os.environ.get("FRITSHIELD_APT_GPG_KEY", ""),
        help="GPG key ID/fingerprint to sign Release/InRelease and export fritshield-archive-keyring.gpg",
    )
    args = parser.parse_args()

    built = build_static_apt_repo(
        Path(args.out_dir),
        version=args.version,
        apt_base_url=args.base_url,
        signing_key=args.signing_key or None,
    )
    print(f"[OK] Static APT repository built at {built['apt_dir']}")
    print(f"     Release index : {built['release']}")
    print(f"     Packages.gz   : {built['packages_gz']}")
    print(f"     Installer     : {built['install_script']}")
    if "inrelease" in built:
        print(f"     Signed index  : {built['inrelease']} (+ {built.get('keyring')})")
    else:
        print(
            f"     [NOTE] Unsigned build (set FRITSHIELD_APT_GPG_KEY or --signing-key to generate "
            f"InRelease/Release.gpg and {APT_KEYRING_FILENAME}; see module docstring for gpg keygen step)."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
