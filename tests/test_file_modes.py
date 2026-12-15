"""Tracked scripts keep their executable bit.

`deploy/install.sh`, `scripts/healthcheck.sh` and the monitoring and evidence
collectors are run by path (the README's install steps, a container
`HEALTHCHECK`, a systemd `ExecStart=`). An edit that rewrites one of them as
mode 100644 breaks those callers with "Permission denied", and a diff shows the
change only as a one-line "mode change". The check reads the git index, so it
sees what a checkout will produce, not what this working tree happens to have.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]


def _index() -> list[tuple[str, str]]:
    if shutil.which("git") is None or not (ROOT / ".git").exists():
        pytest.skip("needs a git checkout")
    out = subprocess.run(
        ["git", "ls-files", "-s", "-z"], cwd=ROOT, capture_output=True, check=True
    ).stdout.decode()
    entries = []
    for item in filter(None, out.split("\0")):
        meta, path = item.split("\t", 1)
        entries.append((meta.split()[0], path))
    return entries


def test_every_tracked_script_is_executable() -> None:
    missing = []
    for mode, path in _index():
        if mode != "100644":
            continue
        with (ROOT / path).open("rb") as handle:
            if handle.read(2) == b"#!":
                missing.append(path)
    assert missing == [], f"scripts with a shebang tracked as 100644: {missing}"
