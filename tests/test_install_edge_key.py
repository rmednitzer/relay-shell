"""SC-3: install-edge.sh fetches and pins the Caddy apt key without a terminal."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "deploy" / "install-edge.sh"
BASH = shutil.which("bash")
GPG = shutil.which("gpg")

pytestmark = pytest.mark.skipif(BASH is None or GPG is None, reason="bash and gpg are required")

# A synthetic Ed25519 public key generated for this test only (uid test@example.com).
TEST_KEY = """\
-----BEGIN PGP PUBLIC KEY BLOCK-----

mDMEayEExhYJKwYBBAHaRw8BAQdAj4czpmCUDhoIZxjWvp9zxZ6TyOUg3XyLRjRO
8R7aEN60J3JlbGF5LXNoZWxsIHRlc3Qga2V5IDx0ZXN0QGV4YW1wbGUuY29tPoiQ
BBMWCgA4FiEEG4SUD/20391ZhO3GPNVqH9NTT34FAmshBMYCGwMFCwkIBwIGFQoJ
CAsCBBYCAwECHgECF4AACgkQPNVqH9NTT37HmwEAwLW6stJooaSXZ58y8IrcNKAt
CmkvRjgmBDI/OzwNmJ4BAOu3d9/wScpdJm+tobfR1dg9eTFAfO5dbOTxL/RyrXUN
=VhtC
-----END PGP PUBLIC KEY BLOCK-----
"""
TEST_FPR = "1B84940FFDB4DFDD5984EDC63CD56A1FD3534F7E"


def _key_section() -> str:
    text = SCRIPT.read_text(encoding="utf-8")
    start = text.index("# DEP-1: the Caddy repo key")
    end = text.index("\nif ! command -v caddy", start)
    return text[start:end]


def run_key_install(
    tmp_path: Path, curl_body: str | None, pinned: str | None = None
) -> tuple[subprocess.CompletedProcess[str], Path, Path]:
    """Run install_caddy_key with a fake curl, no terminal and a private TMPDIR."""
    fixture_bin = tmp_path / "bin"
    fixture_bin.mkdir()
    payload = tmp_path / "payload.asc"
    curl = fixture_bin / "curl"
    if curl_body is None:
        curl.write_text(
            "#!/bin/sh\necho 'curl: (22) The requested URL returned error' >&2\nexit 22\n"
        )
    else:
        payload.write_text(curl_body)
        curl.write_text(f'#!/bin/sh\ncat "{payload}"\n')
    curl.chmod(0o755)
    tmpdir = tmp_path / "tmp"
    tmpdir.mkdir()
    gnupghome = tmp_path / "gnupg"
    gnupghome.mkdir(mode=0o700)
    keyring = tmp_path / "keyrings" / "caddy.gpg"
    keyring.parent.mkdir()
    script = (
        "set -euo pipefail\n"
        'log()  { echo "LOG: $*"; }\n'
        'warn() { log "WARN: $*" >&2; }\n'
        'die()  { log "FATAL: $*" >&2; exit 1; }\n'
        f"{_key_section()}\n"
        f'install_caddy_key "{keyring}"\n'
    )
    env = {
        "PATH": f"{fixture_bin}{os.pathsep}{os.environ.get('PATH', '/usr/bin:/bin')}",
        "HOME": str(tmp_path),
        "TMPDIR": str(tmpdir),
        "GNUPGHOME": str(gnupghome),
    }
    if pinned is not None:
        env["RELAY_SHELL_EDGE_CADDY_GPG_FPR"] = pinned
    assert BASH is not None
    proc = subprocess.run(
        [BASH, "-c", script],
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
        start_new_session=True,  # no controlling terminal, like cloud-init or CI
    )
    return proc, keyring, tmpdir


def test_key_installs_without_a_terminal_and_cleans_up(tmp_path: Path) -> None:
    proc, keyring, tmpdir = run_key_install(tmp_path, TEST_KEY)
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert keyring.stat().st_size > 0
    assert keyring.stat().st_mode & 0o777 == 0o644
    assert f"Caddy repo key fingerprint: {TEST_FPR}" in proc.stdout
    assert "unpinned" in proc.stderr
    assert list(tmpdir.iterdir()) == [], "temp key removed"


def test_pinned_fingerprint_is_accepted_case_and_space_insensitively(tmp_path: Path) -> None:
    pinned = " ".join(TEST_FPR[i : i + 4] for i in range(0, 40, 4)).lower()
    proc, keyring, tmpdir = run_key_install(tmp_path, TEST_KEY, pinned=pinned)
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert "matches the pinned value" in proc.stdout
    assert keyring.exists()
    assert list(tmpdir.iterdir()) == []


@pytest.mark.parametrize(
    ("body", "pinned", "message"),
    [
        (TEST_KEY, "0" * 40, "fingerprint mismatch"),
        (None, None, "could not fetch or dearmor"),
        ("", None, "could not fetch or dearmor"),
        (
            "-----BEGIN PGP ARMORED FILE-----\n\nbm90IGEga2V5Cg==\n=7Tfa\n"
            "-----END PGP ARMORED FILE-----\n",
            None,
            "not a readable OpenPGP key",
        ),
    ],
)
def test_key_failures_are_reported_and_leave_no_temp_file(
    tmp_path: Path, body: str | None, pinned: str | None, message: str
) -> None:
    proc, keyring, tmpdir = run_key_install(tmp_path, body, pinned=pinned)
    assert proc.returncode != 0
    assert "FATAL:" in proc.stderr
    assert message in proc.stderr
    assert not keyring.exists()
    assert list(tmpdir.iterdir()) == [], "temp key removed on failure"
