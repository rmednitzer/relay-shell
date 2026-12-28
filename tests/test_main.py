"""End-to-end tests for the ``python -m relay_shell`` entrypoint.

Covers the process-level surface (`__main__.main`):

* ``--version``: identify the selected executable without initializing a relay.
* ``--check-config`` (B-013): validate config and build the server, no transport.
* The print-and-return-2 path for invalid configuration
  (T-001 from `docs/runbook.md` section 5.3).

Real subprocesses are used because argparse, ``get_settings`` and ``build_server``
together touch process-global state that is awkward to roll back in-process.
"""

from __future__ import annotations

import itertools
import os
import subprocess
import sys
from pathlib import Path

import pytest

from relay_shell import __version__
from relay_shell.__main__ import _build_arg_parser


def _run_main(
    args: list[str],
    *,
    env_extra: dict[str, str] | None = None,
    cwd: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    # Strip any inherited RELAY_SHELL_* so the test controls the surface.
    for key in list(env):
        if key.startswith("RELAY_SHELL_"):
            del env[key]
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, "-m", "relay_shell", *args],
        capture_output=True,
        text=True,
        env=env,
        cwd=str(cwd) if cwd else None,
        timeout=30,
    )


def test_version_does_not_initialize_the_relay(tmp_path: Path) -> None:
    audit = tmp_path / "audit.jsonl"
    proc = _run_main(
        ["--version"],
        cwd=tmp_path,
        env_extra={"RELAY_SHELL_TRANSPORT": "invalid", "RELAY_SHELL_AUDIT_PATH": str(audit)},
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout == f"relay-shell {__version__}\n"
    assert proc.stderr == ""
    assert not audit.exists()


def test_version_cannot_report_success_for_an_unrun_check(tmp_path: Path) -> None:
    audit = tmp_path / "audit.jsonl"
    proc = _run_main(
        ["--check-config", "--version"],
        cwd=tmp_path,
        env_extra={"RELAY_SHELL_AUDIT_PATH": str(audit)},
    )
    assert proc.returncode == 2
    assert "--version must be used alone" in proc.stderr
    assert proc.stdout == ""
    assert not audit.exists()


def test_check_config_succeeds_on_valid_env(tmp_path: Path) -> None:
    audit = tmp_path / "audit.jsonl"
    proc = _run_main(
        ["--check-config"],
        env_extra={
            "RELAY_SHELL_AUDIT_PATH": str(audit),
            "RELAY_SHELL_SSH_CONFIG": str(tmp_path / "no_cfg"),
            "RELAY_SHELL_POLICY_MODE": "open",
        },
    )
    assert proc.returncode == 0, proc.stderr
    # All output is on stderr (stdio transport contract).
    assert "config OK" in proc.stderr
    assert "transport=stdio" in proc.stderr
    assert "policy=open" in proc.stderr
    # The audit file was opened (--check-config is intended to *prove* this).
    assert audit.exists()


def test_check_config_rejects_invalid_transport(tmp_path: Path) -> None:
    proc = _run_main(
        ["--check-config"],
        env_extra={
            "RELAY_SHELL_AUDIT_PATH": str(tmp_path / "audit.jsonl"),
            "RELAY_SHELL_SSH_CONFIG": str(tmp_path / "no_cfg"),
            "RELAY_SHELL_TRANSPORT": "bogus",
        },
    )
    assert proc.returncode == 2
    assert "invalid configuration" in proc.stderr
    assert "transport" in proc.stderr


def test_check_config_help_lists_the_flag() -> None:
    proc = _run_main(["--help"])
    assert proc.returncode == 0
    # argparse writes --help output to stdout.
    assert "--version" in proc.stdout
    assert "--check-config" in proc.stdout
    assert "CI pipelines" in proc.stdout


def test_verify_audit_ok_then_detects_tamper(tmp_path: Path) -> None:
    """``--verify-audit`` exits 0 on an intact chain and 2 once it is edited."""
    import json

    from relay_shell.audit import AuditLogger

    audit = tmp_path / "audit.jsonl"
    log = AuditLogger(str(audit), chain=True)
    for i in range(3):
        log.record(tool="t", args={"i": i}, output="x", exit_code=0, tier=1)

    ok = _run_main(["--verify-audit", "--audit-path", str(audit)])
    assert ok.returncode == 0, ok.stderr
    assert "chain intact" in ok.stdout
    assert "verify-audit OK" in ok.stderr

    # Tamper with a record body and re-verify (machine-readable output).
    lines = [json.loads(x) for x in audit.read_text().splitlines() if x.strip()]
    lines[1]["args"]["i"] = 777
    audit.write_text("\n".join(json.dumps(r) for r in lines) + "\n")

    bad = _run_main(["--verify-audit", "--audit-path", str(audit), "--json"])
    assert bad.returncode == 2
    payload = json.loads(bad.stdout)
    assert payload["ok"] is False
    assert payload["broken_at"] == 2


def test_verify_audit_help_lists_the_flags() -> None:
    proc = _run_main(["--help"])
    assert proc.returncode == 0
    assert "--verify-audit" in proc.stdout
    assert "--audit-path" in proc.stdout
    assert "--segment" in proc.stdout


def test_verify_audit_fails_closed_on_head_truncation(tmp_path: Path) -> None:
    """Fail-closed: head-truncation fails by default; --segment accepts it.

    A non-genesis start is treated as head-truncation unless --segment asserts
    that the file is a mid-stream rotation segment.
    """
    import json

    from relay_shell.audit import AuditLogger

    audit = tmp_path / "audit.jsonl"
    log = AuditLogger(str(audit), chain=True)
    for i in range(5):
        log.record(tool="t", args={"i": i}, output="x", exit_code=0, tier=1)

    # Excise the first two records (head-truncation).
    lines = [x for x in audit.read_text().splitlines() if x.strip()]
    audit.write_text("\n".join(lines[2:]) + "\n")

    # Default is fail-closed: a non-genesis start is rejected.
    strict = _run_main(["--verify-audit", "--audit-path", str(audit), "--json"])
    assert strict.returncode == 2
    payload = json.loads(strict.stdout)
    assert payload["ok"] is False
    assert payload["anchored"] is False
    assert payload["chain_ok"] is True  # the chain itself is internally valid

    # --segment accepts a legitimately mid-stream rotation segment.
    seg = _run_main(["--verify-audit", "--audit-path", str(audit), "--segment"])
    assert seg.returncode == 0, seg.stderr


def test_verify_audit_passes_genesis_log_by_default(tmp_path: Path) -> None:
    from relay_shell.audit import AuditLogger

    audit = tmp_path / "audit.jsonl"
    log = AuditLogger(str(audit), chain=True)
    for i in range(3):
        log.record(tool="t", args={"i": i}, output="x", exit_code=0, tier=1)
    ok = _run_main(["--verify-audit", "--audit-path", str(audit)])
    assert ok.returncode == 0, ok.stderr


def test_verify_audit_fails_closed_on_missing_file(tmp_path: Path) -> None:
    # A verifier pointed at a configured log must not bless its absence.
    missing = tmp_path / "never-created.jsonl"
    proc = _run_main(["--verify-audit", "--audit-path", str(missing), "--json"])
    assert proc.returncode == 2
    import json

    payload = json.loads(proc.stdout)
    assert payload["ok"] is False
    assert payload["present"] is False


def test_verify_audit_fails_closed_on_unchained_log(tmp_path: Path) -> None:
    # An existing but unchained (chain-off) log has no chain to verify -> fail.
    from relay_shell.audit import AuditLogger

    audit = tmp_path / "audit.jsonl"
    AuditLogger(str(audit)).record(tool="t", args={}, output="x", exit_code=0, tier=0)
    proc = _run_main(["--verify-audit", "--audit-path", str(audit)])
    assert proc.returncode == 2
    assert "no chained records" in proc.stdout


def test_main_returns_two_on_invalid_config_without_check_flag(tmp_path: Path) -> None:
    """T-001 from runbook section 5.3: main() exits 2 on invalid config.

    An invalid RELAY_SHELL_TRANSPORT makes the entrypoint bail at get_settings(),
    before build_server and the transport.
    """
    proc = _run_main(
        [],
        env_extra={
            "RELAY_SHELL_AUDIT_PATH": str(tmp_path / "audit.jsonl"),
            "RELAY_SHELL_SSH_CONFIG": str(tmp_path / "no_cfg"),
            "RELAY_SHELL_TRANSPORT": "definitely-not-a-transport",
        },
    )
    assert proc.returncode == 2
    assert "invalid configuration" in proc.stderr


_MODES = (
    ("--check-config",),
    ("--verify-deploy",),
    ("--verify-audit",),
    ("--auth-list",),
    ("--auth-import-client", "https://client.example.org/app.json", "reviewed.json"),
    ("--auth-approve", "example"),
    ("--auth-reject", "example"),
)


@pytest.mark.parametrize(("first", "second"), itertools.permutations(_MODES, 2))
def test_distinct_cli_modes_conflict_in_either_order(
    first: tuple[str, ...], second: tuple[str, ...], capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as exc:
        _build_arg_parser().parse_args([*first, *second])
    assert exc.value.code == 2
    error = capsys.readouterr().err.splitlines()[-1]
    assert first[0] in error and second[0] in error


def test_conflicting_checks_exit_before_initialization(tmp_path: Path) -> None:
    audit = tmp_path / "audit.jsonl"
    proc = _run_main(
        ["--check-config", "--verify-audit", "--audit-path", str(audit)],
        cwd=tmp_path,
        env_extra={"RELAY_SHELL_AUDIT_PATH": str(audit)},
    )
    assert proc.returncode == 2
    assert "--check-config" in proc.stderr and "--verify-audit" in proc.stderr
    assert "relay_shell starting" not in proc.stderr
    assert not audit.exists()


def test_http_access_log_keeps_path_without_query(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Uvicorn's ordinary handler and its access formatter both see safe arguments."""
    import logging
    from types import SimpleNamespace

    from uvicorn.logging import AccessFormatter

    from relay_shell import __main__ as cli
    from relay_shell.config import Settings

    access = logging.getLogger("uvicorn.access")
    monkeypatch.setattr(access, "filters", [])
    monkeypatch.setattr(access, "handlers", [])
    monkeypatch.setattr(access, "propagate", True)
    monkeypatch.chdir(tmp_path)
    caplog.set_level(logging.INFO)
    config = Settings(_env_file=None, transport="http")
    monkeypatch.setattr(cli, "_configure_logging", lambda: None)
    monkeypatch.setattr(cli, "_install_sigterm_handler", lambda: None)
    monkeypatch.setattr(cli, "get_settings", lambda: config)

    def serve(**options: object) -> None:
        assert options["transport"] == "streamable-http"
        fmt = '%s - "%s %s HTTP/%s" %d'
        access.info(fmt, "local", "GET", "/prefix/authorize?state=one&%73tate=two", "1.1", 302)
        access.info(fmt, "local", "POST", "/other?field=value?more", "1.1", 400)
        access.info(fmt, "local", "GET", "/path%3Fpart", "1.1", 404)
        access.info("unrecognized request %s", "/other?state=three")
        logging.getLogger("uvicorn.error").error("fixture error")

    monkeypatch.setattr(cli, "build_server", lambda _: SimpleNamespace(run=serve))
    assert cli.main([]) == 0
    records = [r for r in caplog.records if r.name == "uvicorn.access"]
    assert records[0].args == ("local", "GET", "/prefix/authorize", "1.1", 302)
    formatter = AccessFormatter("%(request_line)s %(status_code)s", use_colors=False)
    assert [formatter.format(r) for r in records] == [
        "GET /prefix/authorize HTTP/1.1 302 Found",
        "POST /other HTTP/1.1 400 Bad Request",
        "GET /path%3Fpart HTTP/1.1 404 Not Found",
    ]
    assert all("?" not in r.getMessage() for r in caplog.records)
    assert 'local - "GET /prefix/authorize HTTP/1.1" 302' in caplog.text
    assert "unexpected Uvicorn access log format" in caplog.text
    assert ("uvicorn.error", logging.ERROR, "fixture error") in caplog.record_tuples
