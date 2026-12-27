"""
Shared test isolation for the Sentinel Stack suite.

Imported first by every test module so that running the suite on a machine with the
live sentinel-healer daemon never:
  * drops fixture executables/ELF files into the EDR-watched temp roots (/tmp, /var/tmp,
    /dev/shm), which would raise real CRITICAL EDR_TEMP_EXECUTABLE_DROPPED alerts, or
  * appends synthetic anomalies to the real knowledge-gap ledger.
"""

from __future__ import annotations

import atexit
import os
import shutil
import tempfile
from pathlib import Path

_WATCHED_ROOTS = ("/tmp", "/var/tmp", "/dev/shm")


def _private_temp_base() -> str:
    candidates = []
    runtime = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    if runtime:
        candidates.append(Path(runtime) / "sentinel-stack-tests")
    candidates.append(Path.home() / ".cache" / "sentinel-stack-tests")
    for cand in candidates:
        try:
            resolved = cand.resolve()
            if any(str(resolved) == r or str(resolved).startswith(r + "/") for r in _WATCHED_ROOTS):
                continue
            resolved.mkdir(mode=0o700, parents=True, exist_ok=True)
            if os.access(resolved, os.W_OK | os.X_OK):
                return str(resolved)
        except OSError:
            continue
    return tempfile.gettempdir()


PRIVATE_TMP = tempfile.mkdtemp(prefix="run-", dir=_private_temp_base())
tempfile.tempdir = PRIVATE_TMP
atexit.register(shutil.rmtree, PRIVATE_TMP, ignore_errors=True)
os.environ["TMPDIR"] = PRIVATE_TMP

TEST_GAPS_FILE = os.path.join(PRIVATE_TMP, "knowledge_gaps.jsonl")
os.environ["SENTINEL_KNOWLEDGE_GAPS_FILE"] = TEST_GAPS_FILE

# Isolate temp git repos created by unit tests from the operator's global git hooks.
os.environ.setdefault("GIT_CONFIG_COUNT", "1")
os.environ.setdefault("GIT_CONFIG_KEY_0", "core.hooksPath")
os.environ.setdefault("GIT_CONFIG_VALUE_0", "/dev/null")

# Stand-ins for the EDR-watched temp roots, used by staging-path allowlist tests.
FAKE_TMP = os.path.join(PRIVATE_TMP, "tmp")
FAKE_VAR_TMP = os.path.join(PRIVATE_TMP, "var_tmp")
os.makedirs(FAKE_TMP, mode=0o1777, exist_ok=True)
os.makedirs(FAKE_VAR_TMP, mode=0o1777, exist_ok=True)


def remapped_edr_temp_patterns():
    """
    Returns a mock.patch.multiple() context that re-roots kernel_edr's staging-path
    allowlist regexes from /tmp and /var/tmp onto FAKE_TMP / FAKE_VAR_TMP, so tests can
    create real fixture files without the live sentinel-healer inotify EDR seeing them.
    """
    import re
    from unittest import mock

    from sentinel_modules import kernel_edr

    def _remap(rx):
        pat = rx.pattern
        for real, fake in (("/var/tmp/", FAKE_VAR_TMP + "/"), ("/tmp/", FAKE_TMP + "/")):
            for lead in ("^(?P<root>", "^"):
                if pat.startswith(lead + real):
                    return re.compile(lead + re.escape(fake) + pat[len(lead + real):])
        raise AssertionError(f"Unexpected kernel_edr temp pattern: {pat}")

    names = (
        "_CLAMAV_TMP_PATH_RE",
        "_APT_KEY_GPG_HELPER_RE",
        "_MKINITRAMFS_TMP_PATH_RE",
        "_VBOX_DKMS_TMP_PATH_RE",
        "_PIP_UNINSTALL_TMP_PATH_RE",
    )
    return mock.patch.multiple(kernel_edr, **{n: _remap(getattr(kernel_edr, n)) for n in names})
