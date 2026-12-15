from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parents[1] / "scripts" / "healthcheck.sh"


@pytest.mark.parametrize(
    ("status", "exit_code", "healthy"),
    [
        ("200", 0, True),
        ("401", 0, True),
        ("403", 0, True),
        ("404", 0, True),
        ("503", 0, True),  # liveness, not application readiness
        ("000", 7, False),  # Connection refused: curl itself emits 000.
        ("000", 28, False),  # Timeout.
        ("200", 28, False),  # Headers arrived, but the request failed later.
        ("", 7, False),
        ("000", 0, False),
        ("000000", 0, False),
        ("garbage", 0, False),
    ],
)
def test_healthcheck_transport_status(
    tmp_path: Path, status: str, exit_code: int, healthy: bool
) -> None:
    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("healthcheck requires bash")
    curl = tmp_path / "curl"
    curl.write_text(
        '#!/bin/sh\nprintf "%s" "$FAKE_CURL_STATUS"\nexit "$FAKE_CURL_EXIT"\n',
        encoding="utf-8",
    )
    curl.chmod(0o755)
    result = subprocess.run(
        [bash, str(SCRIPT)],
        env={
            **os.environ,
            "PATH": str(tmp_path) + os.pathsep + os.defpath,
            "FAKE_CURL_STATUS": status,
            "FAKE_CURL_EXIT": str(exit_code),
            "RELAY_SHELL_HTTP_HOST": "127.0.0.1",
            "RELAY_SHELL_HTTP_PORT": "18080",
        },
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert result.returncode == (0 if healthy else 1), result.stderr
    assert ("relay-shell: ok" in result.stdout) is healthy
    assert ("UNHEALTHY" in result.stdout) is not healthy


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("::1", "http://[::1]:18080"),
        ("[::1]", "http://[::1]:18080"),
        ("2001:db8::5", "http://[2001:db8::5]:18080"),
        ("127.0.0.1", "http://127.0.0.1:18080"),
        ("localhost", "http://localhost:18080"),
    ],
)
@pytest.mark.parametrize(("args", "path"), [((), "/"), (("--ready",), "/readyz")])
def test_healthcheck_brackets_ipv6_hosts(
    tmp_path: Path, host: str, expected: str, args: tuple[str, ...], path: str
) -> None:
    """SC-8: an IPv6 bind host must become a valid URL, not a curl URL error."""
    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("healthcheck requires bash")
    curl = tmp_path / "curl"
    record = tmp_path / "args"
    curl.write_text(
        f'#!/bin/sh\nprintf "%s\\n" "$@" > "{record}"\nprintf 200\n',
        encoding="utf-8",
    )
    curl.chmod(0o755)
    result = subprocess.run(
        [bash, str(SCRIPT), *args],
        env={
            **os.environ,
            "PATH": str(tmp_path) + os.pathsep + os.defpath,
            "RELAY_SHELL_HTTP_HOST": host,
            "RELAY_SHELL_HTTP_PORT": "18080",
        },
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    argv = record.read_text().splitlines()
    assert argv[-1] == expected + path
    # Brackets are literal: curl must not treat them as a glob range.
    assert "--globoff" in argv
