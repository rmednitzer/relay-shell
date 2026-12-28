"""A14-D15: wheel contents, installer backups and the metrics temp file."""

from __future__ import annotations

import importlib.util
import ipaddress
import os
import re
import shutil
import subprocess
import tomllib
from pathlib import Path
from types import ModuleType

import pytest

from relay_shell.verifier import DEFAULT_PAIRS

ROOT = Path(__file__).resolve().parent.parent
BASH = shutil.which("bash")


def test_wheel_ships_exactly_the_verifier_templates() -> None:
    cfg = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    forced = cfg["tool"]["hatch"]["build"]["targets"]["wheel"]["force-include"]
    expected = {
        f"deploy/{p.template_rel}": f"relay_shell/_deploy/{p.template_rel}" for p in DEFAULT_PAIRS
    }
    assert forced == expected
    for source in forced:
        assert (ROOT / source).is_file(), source


def _managed_install_script(tmp_path: Path, src: Path, dst: Path) -> str:
    """The installer's backup helpers, with its recovery root and home moved under tmp_path."""
    text = (ROOT / "deploy" / "install.sh").read_text(encoding="utf-8")
    start = text.index("# Install a managed file.")
    end = text.index("# Refuse an unsupported/missing profile", start)
    return (
        'log() { echo "$*"; }\n'
        'die() { echo "FATAL: $*" >&2; exit 1; }\n'
        f'RECOVERY_ROOT="{tmp_path / "recovery"}"\n'
        f'PREFIX="{tmp_path / "prefix"}"\n'
        f"{text[start:end]}\n"
        f'install_managed 0644 "{src}" "{dst}"\n'
    )


@pytest.mark.skipif(BASH is None, reason="bash is required")
def test_install_managed_keeps_a_copy_of_a_locally_modified_file(tmp_path: Path) -> None:
    src = tmp_path / "template"
    dst = tmp_path / "etc" / "unit.conf"
    dst.parent.mkdir()
    src.write_text("shipped\n")
    (tmp_path / "recovery").mkdir(mode=0o700)
    backups = tmp_path / "recovery" / "preinstall"
    script = _managed_install_script(tmp_path, src, dst)
    assert BASH is not None

    def run() -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [BASH, "-c", script], capture_output=True, text=True, timeout=30, check=True
        )

    # Fresh install: nothing to preserve.
    out = run()
    assert dst.read_text() == "shipped\n"
    assert not backups.exists()
    assert "WARN" not in out.stdout
    # Identical file: still nothing to preserve.
    run()
    assert not backups.exists()
    # A local edit is saved before it is replaced.
    dst.write_text("locally edited\n")
    out = run()
    assert dst.read_text() == "shipped\n"
    saved = list(backups.iterdir())
    assert len(saved) == 1
    assert saved[0].read_text() == "locally edited\n"
    assert "previous copy saved" in out.stdout
    assert oct(backups.stat().st_mode & 0o777) == "0o700"
    # A second edit in the same second gets its own file; nothing is overwritten.
    dst.write_text("edited again\n")
    run()
    assert sorted(p.read_text() for p in backups.iterdir()) == [
        "edited again\n",
        "locally edited\n",
    ]
    assert not (tmp_path / "prefix").exists(), "nothing is written under the service home"


@pytest.mark.skipif(BASH is None, reason="bash is required")
def test_install_managed_refuses_a_planted_backup_symlink(tmp_path: Path) -> None:
    """SC-1: a backup location the service account could plant must never be followed."""
    src = tmp_path / "template"
    dst = tmp_path / "etc" / "unit.conf"
    dst.parent.mkdir()
    src.write_text("shipped\n")
    dst.write_text("locally edited\n")
    victim_dir = tmp_path / "victim"
    victim_dir.mkdir()
    # Even under umask 0077 the fixture must differ from the backup mode (0700).
    # Otherwise a chmod through the symlink would be invisible to this test.
    victim_dir.chmod(0o755)
    victim = victim_dir / "victim"
    victim.write_text("original\n")
    # Cover both the former service-owned location and the current recovery path.
    (tmp_path / "prefix").mkdir()
    (tmp_path / "prefix" / "preinstall-backups").symlink_to(victim_dir)
    (tmp_path / "recovery").mkdir(mode=0o700)
    (tmp_path / "recovery" / "preinstall").symlink_to(victim_dir)
    assert BASH is not None
    result = subprocess.run(
        [BASH, "-c", _managed_install_script(tmp_path, src, dst)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode != 0
    assert "symlink" in result.stderr
    assert sorted(p.name for p in victim_dir.iterdir()) == ["victim"]
    assert victim.read_text() == "original\n"
    assert oct(victim_dir.stat().st_mode & 0o777) == "0o755"
    assert dst.read_text() == "locally edited\n", "refused before replacing the file"


@pytest.mark.skipif(BASH is None, reason="bash is required")
def test_install_managed_refuses_a_backup_dir_owned_by_another_user(tmp_path: Path) -> None:
    src = tmp_path / "template"
    dst = tmp_path / "etc" / "unit.conf"
    dst.parent.mkdir()
    src.write_text("shipped\n")
    dst.write_text("locally edited\n")
    (tmp_path / "recovery" / "preinstall").mkdir(parents=True)
    fixture_bin = tmp_path / "bin"
    fixture_bin.mkdir()
    # The directory belongs to the test user; pretend the installer runs as another uid.
    fake_id = fixture_bin / "id"
    fake_id.write_text(f"#!/bin/sh\necho {os.getuid() + 1}\n")
    fake_id.chmod(0o755)
    assert BASH is not None
    result = subprocess.run(
        [BASH, "-c", _managed_install_script(tmp_path, src, dst)],
        env={**os.environ, "PATH": f"{fixture_bin}{os.pathsep}{os.environ['PATH']}"},
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode != 0
    assert "not owned by the installing user" in result.stderr
    assert list((tmp_path / "recovery" / "preinstall").iterdir()) == []
    assert dst.read_text() == "locally edited\n"


def test_installer_backups_stay_out_of_the_service_home() -> None:
    text = (ROOT / "deploy" / "install.sh").read_text(encoding="utf-8")
    assert 'BACKUP_DIR="$RECOVERY_ROOT/preinstall"' in text
    assert "preinstall-backups" not in text
    assert text.index("RECOVERY_ROOT=/var/backups/relay-shell-installer") < text.index(
        "BACKUP_DIR="
    )


def _load_metrics() -> ModuleType:
    path = ROOT / "deploy" / "monitoring" / "relay-health-metrics.py"
    spec = importlib.util.spec_from_file_location("relay_health_metrics", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_metrics_temp_file_is_not_collectable_and_is_cleaned_up(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _load_metrics()
    seen: list[str] = []
    real = module.tempfile.NamedTemporaryFile

    def spy(*args: object, **kwargs: object) -> object:
        seen.append(str(kwargs.get("suffix")))
        return real(*args, **kwargs)

    monkeypatch.setattr(module.tempfile, "NamedTemporaryFile", spy)
    monkeypatch.setattr(module, "service_active", lambda _name: 1.0)

    def refuse(_url: str) -> tuple[int, object, bytes]:
        raise OSError("offline")

    monkeypatch.setattr(module, "request", refuse)
    out = tmp_path / "relay.prom"
    anchor = tmp_path / "anchor.json"
    monkeypatch.setenv("RELAY_MONITOR_DOMAIN", "relay.example.org")
    monkeypatch.setenv("RELAY_MONITOR_TEXTFILE", str(out))
    monkeypatch.setenv("RELAY_MONITOR_AUDIT_ANCHOR", str(anchor))
    assert module.main() == 0
    assert seen == [".tmp"], "the temp file must not end in .prom (node_exporter globs *.prom)"
    assert [p.name for p in tmp_path.iterdir() if p.suffix == ".prom"] == ["relay.prom"]
    assert not [p for p in tmp_path.iterdir() if p.suffix == ".tmp"], "temp file removed"
    assert os.stat(out).st_mode & 0o777 == 0o644


@pytest.mark.parametrize("document", ["[]", '["issuer"]', "1", '"text"', "null"])
@pytest.mark.parametrize("where", ["metadata", "anchor", "readyz"])
def test_metrics_survive_json_that_is_not_an_object(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, document: str, where: str
) -> None:
    """SC-7: a JSON array or scalar is a collection error, never a crash."""
    module = _load_metrics()
    monkeypatch.setattr(module, "service_active", lambda _name: 1.0)

    def fake(url: str) -> tuple[int, object, bytes]:
        if where == "metadata" and url.endswith("/.well-known/oauth-authorization-server"):
            return 200, {}, document.encode()
        if where == "readyz" and url.endswith("/readyz"):
            return 200, {}, document.encode()
        raise OSError("offline")

    monkeypatch.setattr(module, "request", fake)
    anchor = tmp_path / "anchor.json"
    if where == "anchor":
        anchor.write_text(document, encoding="utf-8")
    out = tmp_path / "relay.prom"
    monkeypatch.setenv("RELAY_MONITOR_DOMAIN", "relay.example.org")
    monkeypatch.setenv("RELAY_MONITOR_TEXTFILE", str(out))
    monkeypatch.setenv("RELAY_MONITOR_AUDIT_ANCHOR", str(anchor))
    monkeypatch.delenv("RELAY_MONITOR_READY_URL", raising=False)
    assert module.main() == 0
    text = out.read_text(encoding="utf-8")
    assert "relay_monitor_collection_success 0.000000" in text
    assert "relay_oauth_metadata_ok 0.000000" in text
    assert "relay_audit_chain_valid 0.000000" in text
    assert "relay_app_ready 0.000000" in text


def _run_probe(
    module: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mcp_code: int
) -> str:
    monkeypatch.setattr(module, "service_active", lambda _name: 1.0)

    def fake(url: str) -> tuple[int, object, bytes]:
        if url.endswith("/mcp"):
            return mcp_code, {}, b""
        raise OSError("offline")

    monkeypatch.setattr(module, "request", fake)
    out = tmp_path / "relay.prom"
    monkeypatch.setenv("RELAY_MONITOR_DOMAIN", "relay.example.org")
    monkeypatch.setenv("RELAY_MONITOR_TEXTFILE", str(out))
    monkeypatch.setenv("RELAY_MONITOR_AUDIT_ANCHOR", str(tmp_path / "anchor.json"))
    assert module.main() == 0
    return out.read_text(encoding="utf-8")


@pytest.mark.parametrize(("code", "rejected"), [(401, 1), (403, 1), (200, 0), (500, 0)])
def test_mcp_probe_counts_the_edge_gate_403_as_a_rejection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: int, rejected: int
) -> None:
    """A14-D15: the host probes itself, so the CIDR gate answers 403 instead of the app's 401."""
    text = _run_probe(_load_metrics(), tmp_path, monkeypatch, code)
    assert f"relay_mcp_unauthenticated_rejected {float(rejected)}" in text
    assert f"relay_mcp_probe_http_status {float(code)}" in text


@pytest.mark.parametrize(("minor", "accepted"), [("3.12", True), ("3.15", False)])
def test_installer_profile_preflight_precedes_mutations(
    tmp_path: Path, minor: str, accepted: bool
) -> None:
    text = (ROOT / "deploy/install.sh").read_text()
    start = text.index("INSTALL_PYTHON=python3")
    end = text.index('log "Ensuring service account', start)
    fixture_bin = tmp_path / "bin"
    fixture_bin.mkdir()
    interpreter = fixture_bin / "python3"
    interpreter.write_text(f"#!/bin/sh\nprintf '%s\n' '{minor}'\n")
    interpreter.chmod(0o755)
    script = (
        'die() { echo "$*" >&2; exit 1; }; '
        f'PREFIX="{tmp_path / "target"}"; SRC_DIR="{ROOT}";\n' + text[start:end]
    )
    result = subprocess.run(
        ["bash", "-eu", "-c", script],
        env={**os.environ, "PATH": str(fixture_bin) + os.pathsep + os.environ["PATH"]},
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert (result.returncode == 0) == accepted
    assert not (tmp_path / "target").exists()
    if not accepted:
        assert "no qualified dependency lock" in result.stderr


@pytest.mark.parametrize("dropped", [True, False])
def test_existing_interpreter_probe_requires_service_account(tmp_path: Path, dropped: bool) -> None:
    text = (ROOT / "deploy/install.sh").read_text()
    start = text.index("INSTALL_PYTHON=python3")
    end = text.index('log "Ensuring service account', start)
    target = tmp_path / "target"
    interpreter = target / "venv/bin/python"
    interpreter.parent.mkdir(parents=True)
    interpreter.write_text('#!/bin/sh\n[ "$PROBE_DROPPED" = yes ] || exit 92\nprintf "3.12\\n"\n')
    interpreter.chmod(0o755)
    fixture_bin = tmp_path / "bin"
    fixture_bin.mkdir()
    sudo = fixture_bin / "sudo"
    sudo.write_text(
        '#!/bin/sh\n[ "$1" = -u ] && [ "$2" = relay-shell ] || exit 91\n'
        + ("export PROBE_DROPPED=yes\n" if dropped else "")
        + 'shift 2\nexec "$@"\n'
    )
    sudo.chmod(0o755)
    result = subprocess.run(
        [
            "bash",
            "-eu",
            "-c",
            "die() { exit 1; }; " + f'PREFIX="{target}"; SRC_DIR="{ROOT}";\n' + text[start:end],
        ],
        env={
            **os.environ,
            "PATH": str(fixture_bin) + os.pathsep + os.environ["PATH"],
            "PROBE_DROPPED": "no",
        },
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert (result.returncode == 0) == dropped


@pytest.mark.parametrize("bootstrap_present", [False, True])
def test_missing_bootstrap_lock_refuses_before_account_changes(
    tmp_path: Path, bootstrap_present: bool
) -> None:
    text = (ROOT / "deploy/install.sh").read_text()
    start = text.index("INSTALL_PYTHON=python3")
    end = text.index('log "Ensuring service account', start)
    source = tmp_path / "source"
    (source / "requirements").mkdir(parents=True)
    (source / "requirements/runtime-py3.14.txt").write_text("")
    (source / "requirements-build.txt").write_text("")
    if bootstrap_present:
        (source / "requirements-bootstrap.txt").write_text("pip==26.2.2\n")
    fixture_bin = tmp_path / "bin"
    fixture_bin.mkdir()
    interpreter = fixture_bin / "python3"
    interpreter.write_text("#!/bin/sh\nprintf '3.14\\n'\n")
    interpreter.chmod(0o755)
    target = tmp_path / "target"
    script = (
        'die() { echo "$*" >&2; exit 1; }; '
        f'PREFIX="{target}"; SRC_DIR="{source}";\n' + text[start:end]
    )
    result = subprocess.run(
        ["bash", "-eu", "-c", script],
        env={**os.environ, "PATH": str(fixture_bin) + os.pathsep + os.environ["PATH"]},
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert (result.returncode == 0) == bootstrap_present
    assert not target.exists()
    if not bootstrap_present:
        assert "bootstrap lock missing" in result.stderr


_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
_DOC_NETS = tuple(
    ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
)


def test_shipped_texts_carry_no_deployment_addresses() -> None:
    """Templates and docs use loopback or RFC 5737 documentation addresses only.

    A real address in ``deploy/`` or ``docs/`` would publish one deployment's topology.
    """
    roots = [ROOT / "deploy", ROOT / "docs"]
    files = [p for r in roots for p in r.rglob("*") if p.is_file()]
    files += [ROOT / n for n in ("README.md", "SECURITY.md", "NOTICE", ".env.example")]
    found = []
    for path in files:
        if "__pycache__" in path.parts or path.suffix in {".pyc", ".png", ".svg", ".ico"}:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for match in _IPV4.finditer(text):
            try:
                addr = ipaddress.ip_address(match.group())
            except ValueError:
                continue
            if addr.is_loopback or addr.is_unspecified or any(addr in n for n in _DOC_NETS):
                continue
            found.append(f"{path.relative_to(ROOT)}: {addr}")
    assert found == []


@pytest.mark.parametrize(
    ("path", "metric"),
    [
        ("/", "relay_http_redirect_ok"),
        ("/.well-known/oauth-authorization-server", "relay_oauth_metadata_ok"),
        ("/authorize", "relay_authorize_validation_ok"),
        ("/mcp", "relay_mcp_unauthenticated_rejected"),
        ("/readyz", "relay_app_ready"),
    ],
)
def test_malformed_http_reply_replaces_stale_metrics_and_recovers(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    path: str,
    metric: str,
) -> None:
    from http.client import BadStatusLine
    from unittest.mock import MagicMock
    from urllib.parse import urlsplit

    module = _load_metrics()
    monkeypatch.setattr(module, "service_active", lambda _name: 1.0)
    monkeypatch.setattr(module.socket, "create_connection", MagicMock())
    context = MagicMock()
    context.wrap_socket.return_value.__enter__.return_value.getpeercert.return_value = {
        "notAfter": "Jan  1 00:00:00 2030 GMT"
    }
    monkeypatch.setattr(module.ssl, "create_default_context", lambda: context)
    anchor = tmp_path / "anchor.json"
    anchor.write_text(
        '{"evidence_type":"relay_shell_audit_anchor","valid":true,"records":1,"latest_seq":0,'
        '"generated_at":"2026-01-01T00:00:00Z","latest_record_ts":"2026-01-01T00:00:00Z"}'
    )
    out = tmp_path / "relay.prom"
    out.write_text("stale 1\n")
    monkeypatch.setenv("RELAY_MONITOR_DOMAIN", "relay.example.org")
    monkeypatch.setenv("RELAY_MONITOR_TEXTFILE", str(out))
    monkeypatch.setenv("RELAY_MONITOR_AUDIT_ANCHOR", str(anchor))
    monkeypatch.delenv("RELAY_MONITOR_READY_URL", raising=False)
    replies = {
        "/": (308, {"Location": "https://relay.example.org/"}, b""),
        "/.well-known/oauth-authorization-server": (
            200,
            {},
            b'{"issuer":"https://relay.example.org/",'
            b'"authorization_endpoint":"https://relay.example.org/authorize",'
            b'"token_endpoint":"https://relay.example.org/token"}',
        ),
        "/authorize": (400, {}, b""),
        "/mcp": (401, {}, b""),
        "/readyz": (200, {}, b'{"ready":true}'),
    }
    seen: list[str] = []
    malformed = True

    def fake(url: str) -> tuple[int, object, bytes]:
        current = urlsplit(url).path
        seen.append(current)
        if malformed and current == path:
            raise BadStatusLine("untrusted response text")
        return replies[current]

    monkeypatch.setattr(module, "request", fake)
    assert module.main() == 0
    text = out.read_text()
    assert set(seen) == set(replies)
    assert "stale " not in text
    assert "untrusted response text" not in text + capsys.readouterr().err
    assert "relay_monitor_collection_success 0.000000" in text
    assert "relay_monitor_collection_errors 1.000000" in text
    assert f"{metric} 0.000000" in text
    malformed = False
    assert module.main() == 0
    text = out.read_text()
    assert "relay_monitor_collection_success 1.000000" in text
    assert f"{metric} 1.000000" in text
