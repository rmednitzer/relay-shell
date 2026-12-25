"""A14-D6: install-edge.sh validates every value before it reaches the Caddyfile.

A24-D2: it also validates the Caddyfile as the account that runs Caddy, before it replaces
the live file.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "deploy" / "install-edge.sh"
BASH = shutil.which("bash")

pytestmark = pytest.mark.skipif(BASH is None, reason="bash is required")

GOOD = {
    "RELAY_SHELL_EDGE_DOMAIN": "relay.example.org",
    "RELAY_SHELL_EDGE_ACME_EMAIL": "ops@example.org",
}


def run(**overrides: str) -> subprocess.CompletedProcess[str]:
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/nonexistent"}
    env.update(GOOD)
    env.update(overrides)
    env["RELAY_SHELL_EDGE_VALIDATE_ONLY"] = "1"
    assert BASH is not None
    return subprocess.run(
        [BASH, str(SCRIPT)], env=env, capture_output=True, text=True, timeout=30, check=False
    )


def test_defaults_and_ordinary_values_pass_without_root() -> None:
    proc = run()
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert "Edge values are valid" in proc.stdout
    proc = run(
        RELAY_SHELL_EDGE_CLIENT_CIDRS=(
            "10.0.0.0/8 192.168.1.5 2001:db8::/32 ::1 :: 1:2:3:4:5:6:7:8/128 "
            "1::8 fe80::1 ::ffff:192.0.2.1 64:ff9b::192.0.2.33/96 1:2:3:4:5:6:7::"
        ),
        RELAY_SHELL_EDGE_UPSTREAM="[::1]:8080",
        RELAY_SHELL_EDGE_ACME_CA="https://acme-staging-v02.api.letsencrypt.org/directory",
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout


@pytest.mark.parametrize(
    ("var", "value"),
    [
        ("RELAY_SHELL_EDGE_DOMAIN", "rel}ay.example.org"),
        ("RELAY_SHELL_EDGE_DOMAIN", "relay.example.org }\nrespond"),
        ("RELAY_SHELL_EDGE_DOMAIN", "localhost"),
        ("RELAY_SHELL_EDGE_DOMAIN", "relay example.org"),
        ("RELAY_SHELL_EDGE_DOMAIN", "-relay.example.org"),
        ("RELAY_SHELL_EDGE_ACME_EMAIL", "ops@example.org }"),
        ("RELAY_SHELL_EDGE_ACME_EMAIL", "not-an-email"),
        ("RELAY_SHELL_EDGE_ACME_CA", "http://acme.example.org/directory"),
        ("RELAY_SHELL_EDGE_ACME_CA", "https://acme.example.org/dir ectory"),
        ("RELAY_SHELL_EDGE_ACME_CA", 'https://acme.example.org/"x'),
        ("RELAY_SHELL_EDGE_UPSTREAM", "127.0.0.1"),
        ("RELAY_SHELL_EDGE_UPSTREAM", "127.0.0.1:99999"),
        ("RELAY_SHELL_EDGE_UPSTREAM", "127.0.0.1:0"),
        ("RELAY_SHELL_EDGE_UPSTREAM", "127.0.0.1:8080 evil:1"),
        ("RELAY_SHELL_EDGE_CLIENT_CIDRS", "10.0.0.0/8 } respond"),
        ("RELAY_SHELL_EDGE_CLIENT_CIDRS", "10.0.0.0/33"),
        ("RELAY_SHELL_EDGE_CLIENT_CIDRS", "300.1.1.1"),
        ("RELAY_SHELL_EDGE_CLIENT_CIDRS", "2001:db8::/129"),
        ("RELAY_SHELL_EDGE_CLIENT_CIDRS", "not-a-network"),
        ("RELAY_SHELL_EDGE_CLIENT_CIDRS", "::::"),
        ("RELAY_SHELL_EDGE_CLIENT_CIDRS", "1::2::3/64"),
        ("RELAY_SHELL_EDGE_CLIENT_CIDRS", "12345::/64"),
        ("RELAY_SHELL_EDGE_CLIENT_CIDRS", "1:2:3:4:5:6:7:8:9"),
        ("RELAY_SHELL_EDGE_CLIENT_CIDRS", "1:2:3:4:5:6:7"),
        ("RELAY_SHELL_EDGE_CLIENT_CIDRS", ":1:2:3:4:5:6:7"),
        ("RELAY_SHELL_EDGE_CLIENT_CIDRS", "1:2:3:4:5:6:7:"),
        ("RELAY_SHELL_EDGE_CLIENT_CIDRS", "1:2:3:4:5:6:7::8"),
        ("RELAY_SHELL_EDGE_CLIENT_CIDRS", ":::1"),
        ("RELAY_SHELL_EDGE_CLIENT_CIDRS", "1.2.3.4::1"),
        ("RELAY_SHELL_EDGE_CLIENT_CIDRS", "::ffff:300.1.1.1"),
        ("RELAY_SHELL_EDGE_CLIENT_CIDRS", "gggg::1"),
        ("RELAY_SHELL_EDGE_CLIENT_CIDRS", "10.0.0.0/8\x01"),
    ],
)
def test_malformed_values_are_refused(var: str, value: str) -> None:
    proc = run(**{var: value})
    assert proc.returncode != 0
    assert var in proc.stderr


@pytest.mark.parametrize("cidr", ["0.0.0.0/0", "::/0"])
def test_open_cidr_is_accepted_but_warned_about(cidr: str) -> None:
    proc = run(RELAY_SHELL_EDGE_CLIENT_CIDRS=f"10.0.0.0/8 {cidr}")
    assert proc.returncode == 0
    assert "allows every address" in proc.stderr


@pytest.mark.skipif(os.geteuid() == 0, reason="as root the script would really install the edge")
def test_the_script_still_requires_root_after_validation() -> None:
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/nonexistent", **GOOD}
    assert BASH is not None
    proc = subprocess.run(
        [BASH, str(SCRIPT)], env=env, capture_output=True, text=True, timeout=30, check=False
    )
    assert proc.returncode != 0
    assert "must run as root" in proc.stderr


@pytest.mark.parametrize(
    "variable",
    [
        "RELAY_SHELL_EDGE_ACME_CA",
        "RELAY_SHELL_EDGE_UPSTREAM",
        "RELAY_SHELL_EDGE_CLIENT_CIDRS",
    ],
)
def test_explicit_empty_optional_value_is_rejected(variable: str) -> None:
    proc = run(**{variable: ""})
    assert proc.returncode != 0, proc.stdout + proc.stderr


def test_operator_file_rejects_array_subscript_in_key(tmp_path: Path) -> None:
    # A hostile key must never reach Bash indirect expansion.
    script = tmp_path / "install-edge.sh"
    source = SCRIPT.read_text().replace(
        'OPERATOR_ENV_FILE="/etc/relay-shell/relay-shell.env"',
        f'OPERATOR_ENV_FILE="{tmp_path}/operator.env"',
    )
    script.write_text(source)
    shutil.copyfile(SCRIPT.parent / "Caddyfile", tmp_path / "Caddyfile")
    marker = tmp_path / "executed"
    (tmp_path / "operator.env").write_text(f"RELAY_SHELL_EDGE_X[$(touch {marker})]=value\n")
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(tmp_path),
        "RELAY_SHELL_EDGE_DOMAIN": "relay.example.org",
        "RELAY_SHELL_EDGE_ACME_EMAIL": "ops@example.org",
        "RELAY_SHELL_EDGE_VALIDATE_ONLY": "1",
    }
    result = subprocess.run(
        [BASH, str(script)], env=env, capture_output=True, text=True, timeout=15, check=False
    )
    assert result.returncode != 0
    assert not marker.exists()


def test_operator_file_last_assignment_wins(tmp_path: Path) -> None:
    script = tmp_path / "install-edge.sh"
    source = SCRIPT.read_text().replace(
        'OPERATOR_ENV_FILE="/etc/relay-shell/relay-shell.env"',
        f'OPERATOR_ENV_FILE="{tmp_path}/operator.env"',
    )
    script.write_text(source)
    shutil.copyfile(SCRIPT.parent / "Caddyfile", tmp_path / "Caddyfile")
    (tmp_path / "operator.env").write_text(
        "RELAY_SHELL_EDGE_DOMAIN=invalid.example.org\n"
        "RELAY_SHELL_EDGE_DOMAIN=relay.example.org\n"
        "RELAY_SHELL_EDGE_ACME_EMAIL=ops@example.org\n"
    )
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(tmp_path),
        "RELAY_SHELL_EDGE_VALIDATE_ONLY": "1",
    }
    result = subprocess.run(
        [BASH, str(script)], env=env, capture_output=True, text=True, timeout=15, check=False
    )
    assert result.returncode == 0, result.stdout + result.stderr


_STUBS = {
    # The commands that need root or a systemd host. Each records how it was called.
    "id": '[ "$*" = -u ] && echo 0 || exec /usr/bin/id "$@"',
    "sleep": ":",
    "systemctl": (
        'echo "systemctl $*" >> "$CALLS"\n'
        '[ "$1" != list-unit-files ] || echo "caddy.service enabled enabled"'
    ),
    "getent": (
        '[ -n "$STUB_CADDY_UID" ] || exit 2\n'
        'case "$1" in\n'
        '    passwd) echo "caddy:x:$STUB_CADDY_UID:990:Caddy:/var/lib/caddy:/usr/sbin/nologin" ;;\n'
        '    group) echo "caddy:x:990:" ;;\n'
        "esac"
    ),
    "chown": 'echo "chown $*" >> "$CALLS"',
    "setsid": '[ "$1" = -w ] || exit 64\nshift\nSTUB_SESSION=own exec "$@"',
    "setpriv": (
        '[ "$2 $3" = "--regid=990 --init-groups" ] || exit 64\n'
        'STUB_ACCOUNT="${1#--reuid=}"; export STUB_ACCOUNT\nshift 3\nexec "$@"'
    ),
    # Like the real account, this one does not see what root has exported.
    "caddy": (
        '[ "$1" = validate ] || exit 0\n'
        'root="${0%/bin/caddy}"\n'
        'env > "$root/caddy-env"\ncat > "$root/caddy-input"\n'
        'echo "validate as=${STUB_ACCOUNT:-root} session=${STUB_SESSION:-root} home=$HOME'
        ' domain=$RELAY_SHELL_EDGE_DOMAIN" >> "$root/calls"\n'
        '[ ! -e "$root/invalid" ]'
    ),
}


@dataclass
class Host:
    """A directory that stands in for the root of a host with Caddy installed."""

    root: Path

    @property
    def live(self) -> Path:
        return self.root / "etc/caddy/Caddyfile"

    @property
    def access_log(self) -> Path:
        return self.root / "var/log/caddy/relay-shell-access.log"

    def install(
        self, *, uid: int | None = 990, valid: bool = True
    ) -> tuple[subprocess.CompletedProcess[str], list[str]]:
        """Run the whole installer against this host; return the result and the stub calls.

        ``uid`` is the user ID of the caddy account; ``None`` for a host without one.
        """
        calls = self.root / "calls"
        calls.write_text("")
        if not valid:
            (self.root / "invalid").touch()
        env = {
            "PATH": f"{self.root / 'bin'}{os.pathsep}{os.environ.get('PATH', '/usr/bin:/bin')}",
            "HOME": "/nonexistent",
            "CALLS": str(calls),
            "STUB_CADDY_UID": "" if uid is None else str(uid),
            "ROOT_ONLY": "synthetic value",
            **GOOD,
        }
        assert BASH is not None
        proc = subprocess.run(
            [BASH, str(self.root / "deploy/install-edge.sh")],
            env=env,
            input="typed by root\n",
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        return proc, calls.read_text().splitlines()


@pytest.fixture
def host(tmp_path: Path) -> Host:
    for sub in ("bin", "deploy", "etc/systemd/system", "var/log/caddy"):
        (tmp_path / sub).mkdir(parents=True)
    for name, body in _STUBS.items():
        stub = tmp_path / "bin" / name
        stub.write_text(f"#!/bin/sh\n{body}\n")
        stub.chmod(0o755)
    text = re.sub(r"(?<![\w.])/(etc|var)/", rf"{tmp_path}/\1/", SCRIPT.read_text())
    (tmp_path / "deploy/install-edge.sh").write_text(text)
    shutil.copyfile(SCRIPT.parent / "Caddyfile", tmp_path / "deploy/Caddyfile")
    return Host(tmp_path)


def test_the_caddyfile_is_validated_as_the_account_that_runs_caddy(host: Host) -> None:
    proc, calls = host.install()
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert calls[0] == "systemctl list-unit-files caddy.service"
    validate = "validate as=990 session=own home=/var/lib/caddy domain=relay.example.org"
    assert [c for c in calls if c.startswith("validate")] == [validate]
    assert calls.index(validate) < calls.index("systemctl restart caddy")
    assert "reverse_proxy" in host.live.read_text()
    assert not [c for c in calls if str(host.access_log) in c]  # nothing to repair


def test_the_validation_gets_neither_the_variables_nor_the_terminal_of_root(host: Host) -> None:
    proc, _ = host.install()
    assert proc.returncode == 0, proc.stderr + proc.stdout
    seen = {line.partition("=")[0] for line in (host.root / "caddy-env").read_text().splitlines()}
    assert {"RELAY_SHELL_EDGE_DOMAIN", "RELAY_SHELL_EDGE_CLIENT_CIDRS", "HOME", "PATH"} <= seen
    assert not seen & {"ROOT_ONLY", "CALLS"}
    assert (host.root / "caddy-input").read_text() == ""


def test_a_log_left_by_an_earlier_installation_is_given_to_caddy_first(host: Host) -> None:
    host.access_log.write_text("")
    proc, calls = host.install()
    assert proc.returncode == 0, proc.stderr + proc.stdout
    repair = f"chown -h caddy: {host.access_log}"
    assert repair in calls
    assert calls.index(repair) < next(i for i, c in enumerate(calls) if c.startswith("validate"))


@pytest.mark.parametrize("kind", ["of caddy", "symbolic link", "hard link", "directory"])
def test_nothing_else_in_the_place_of_the_log_changes_its_owner(host: Host, kind: str) -> None:
    other = host.root / "other"
    other.write_text("")
    uid = 990
    if kind == "of caddy":
        host.access_log.write_text("")
        uid = os.getuid()
    elif kind == "symbolic link":
        host.access_log.symlink_to(other)
    elif kind == "hard link":
        host.access_log.hardlink_to(other)
    else:
        host.access_log.mkdir()
    proc, calls = host.install(uid=uid)
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert not [c for c in calls if c.startswith("chown") and str(host.access_log) in c]


def test_a_failed_validation_keeps_the_live_file_and_the_service(host: Host) -> None:
    host.live.parent.mkdir()
    host.live.write_text("# relay-shell:install-edge:managed\nlive\n")
    proc, calls = host.install(valid=False)
    assert proc.returncode != 0
    assert "failed validation" in proc.stderr
    assert host.live.read_text() == "# relay-shell:install-edge:managed\nlive\n"
    assert [p.name for p in host.live.parent.iterdir()] == ["Caddyfile"]
    assert "systemctl restart caddy" not in calls


def test_a_host_without_a_caddy_account_still_installs(host: Host) -> None:
    host.access_log.write_text("")
    proc, calls = host.install(uid=None)
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert "validate as=root session=root home=/nonexistent domain=relay.example.org" in calls
    assert not [c for c in calls if c.startswith("chown")]
    assert host.live.exists()


def test_the_installer_and_the_caddyfile_name_the_same_access_log() -> None:
    named = re.findall(r"^\s*output file (\S+)", (SCRIPT.parent / "Caddyfile").read_text(), re.M)
    declared = re.findall(r'^ACCESS_LOG="([^"]+)"', SCRIPT.read_text(), re.M)
    assert named == declared
    assert len(declared) == 1
