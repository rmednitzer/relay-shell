from __future__ import annotations

import configparser
import gzip
import importlib.util
import itertools
import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

SCRIPT = Path(__file__).parents[1] / "deploy/evidence/relay-audit-evidence-sync"
VERIFIER = Path(__file__).parents[1] / "deploy/evidence/relay-audit-evidence.py"
GENESIS = "0" * 64


def _load_verifier() -> Any:
    """Import the verifier script as a module to reuse its exact chain hashing."""
    spec = importlib.util.spec_from_file_location("relay_audit_evidence", VERIFIER)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_VERIFIER_MOD = _load_verifier()


def _record(seq: int, prev: str, ts: str) -> dict[str, Any]:
    """A valid chained audit record whose `chain` matches the verifier's hash."""
    row: dict[str, Any] = {"ts": ts, "tool": "shell_exec", "tier": 1, "seq": seq, "prev": prev}
    row["chain"] = _VERIFIER_MOD.canonical_chain(prev, row)
    return row


def _write_segment(
    path: Path, records: list[dict[str, Any]], *, trailing_newline: bool = True
) -> None:
    body = "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in records)
    if not trailing_newline and body.endswith("\n"):
        body = body[:-1]
    path.write_text(body, encoding="utf-8")


def _run_verifier(
    log_dir: Path,
    *,
    retain: int | None = None,
    approvals: Path | None = None,
) -> tuple[subprocess.CompletedProcess[str], dict[str, Any] | None]:
    env = {
        **os.environ,
        "RELAY_AUDIT_LOG_DIR": str(log_dir),
        "RELAY_AUDIT_APPROVALS": str(approvals or log_dir / "no-approvals.json"),
    }
    if retain is not None:
        env["RELAY_AUDIT_RETAIN_SEGMENTS"] = str(retain)
    result = subprocess.run(
        [sys.executable, str(VERIFIER)],
        check=False,
        capture_output=True,
        text=True,
        env=env,
        timeout=15,  # a FIFO in the segment set must never block the verifier
    )
    evidence_file = log_dir / "chain-verification.jsonl"
    evidence = None
    if evidence_file.exists():
        evidence = json.loads(evidence_file.read_text(encoding="utf-8").splitlines()[-1])
    return result, evidence


def _executable(path: Path, body: str) -> None:
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)


def _run_sync(
    tmp_path: Path,
    *,
    verify_status: int = 0,
    fail_rsync_call: int = 0,
    remote_check: str = "off",
    remote_anchor: dict[str, Any] | None = None,
    local_anchor: dict[str, Any] | None = None,
    pull_status: int = 23,
    pull_stdout: str = "",
    pull_stderr: str = 'rsync: [sender] link_stat "/evidence/latest-anchor.json" failed: '
    "No such file or directory (2)\n"
    "rsync error: some files/attrs were not transferred (code 23)",
    remote_bytes: bytes | None = None,
) -> tuple[subprocess.CompletedProcess[str], Path, Path]:
    verifier = tmp_path / "verify"
    rsync = tmp_path / "rsync"
    log = tmp_path / "rsync.log"
    count = tmp_path / "rsync.count"
    _executable(verifier, '#!/bin/sh\nexit "${FAKE_VERIFY_STATUS:-0}"\n')
    _executable(
        rsync,
        """#!/bin/sh
set -eu
n=0
[ ! -f "$FAKE_RSYNC_COUNT" ] || n=$(cat "$FAKE_RSYNC_COUNT")
n=$((n + 1))
printf '%s\n' "$n" > "$FAKE_RSYNC_COUNT"
{
  printf 'CALL\n'
  printf '%s\n' "$@"
  printf 'END\n'
} >> "$FAKE_RSYNC_LOG"
for last; do :; done
case "$last" in
  */latest-anchor.json)
    # The rollback check pulls the remote anchor into a local temp file.
    if [ -n "${FAKE_REMOTE_ANCHOR:-}" ]; then cp "$FAKE_REMOTE_ANCHOR" "$last"; exit 0; fi
    [ -z "${FAKE_PULL_STDOUT:-}" ] || printf '%s\n' "$FAKE_PULL_STDOUT"
    [ -z "${FAKE_PULL_STDERR:-}" ] || printf '%s\n' "$FAKE_PULL_STDERR" >&2
    exit "${FAKE_PULL_STATUS:-23}"
    ;;
esac
[ "${FAKE_RSYNC_FAIL_CALL:-0}" -ne "$n" ] || exit 23
""",
    )
    evidence_dir = tmp_path / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)

    if local_anchor is not None:
        (evidence_dir / "latest-anchor.json").write_text(json.dumps(local_anchor), encoding="utf-8")
    remote_file = tmp_path / "remote-anchor.json"
    if remote_anchor is not None:
        remote_file.write_text(json.dumps(remote_anchor), encoding="utf-8")
    if remote_bytes is not None:
        remote_file.write_bytes(remote_bytes)

    env = {
        **os.environ,
        "RELAY_AUDIT_REMOTE_CHECK": remote_check,
        "RELAY_AUDIT_APPROVALS": str(tmp_path / "approvals.json"),
        "RELAY_AUDIT_COMPARE_BIN": str(VERIFIER),
        "FAKE_REMOTE_ANCHOR": (
            str(remote_file) if remote_anchor is not None or remote_bytes is not None else ""
        ),
        "FAKE_PULL_STATUS": str(pull_status),
        "FAKE_PULL_STDOUT": pull_stdout,
        "FAKE_PULL_STDERR": pull_stderr,
        "RELAY_AUDIT_LOG_DIR": str(evidence_dir),
        "RELAY_AUDIT_RSYNC_DEST": "test.invalid:/evidence/",
        "RELAY_AUDIT_SSH_KNOWN_HOSTS": str(tmp_path / "known_hosts"),
        "RELAY_AUDIT_VERIFY_BIN": str(verifier),
        "RELAY_AUDIT_RSYNC_BIN": str(rsync),
        "FAKE_VERIFY_STATUS": str(verify_status),
        "FAKE_RSYNC_FAIL_CALL": str(fail_rsync_call),
        "FAKE_RSYNC_LOG": str(log),
        "FAKE_RSYNC_COUNT": str(count),
    }
    result = subprocess.run(
        [str(SCRIPT)],
        check=False,
        capture_output=True,
        text=True,
        env=env,
    )
    return result, log, count


def _calls(log: Path) -> list[list[str]]:
    blocks = log.read_text(encoding="utf-8").split("CALL\n")[1:]
    return [block.split("END\n", 1)[0].splitlines() for block in blocks]


def test_sync_publishes_payload_before_anchor(tmp_path: Path) -> None:
    result, log, count = _run_sync(tmp_path)

    assert result.returncode == 0, result.stderr
    assert count.read_text(encoding="utf-8").strip() == "2"
    payload, anchor = _calls(log)
    assert "--delay-updates" in payload
    assert "--include=audit.jsonl*" in payload
    assert "--include=chain-verification.jsonl" in payload
    assert "--include=retained-checkpoints.json" in payload
    assert "--include=latest-anchor.json" not in payload
    assert "--delay-updates" in anchor
    assert "--include=latest-anchor.json" in anchor
    assert "--include=audit.jsonl*" not in anchor


def test_sync_publishes_nothing_when_verification_fails(tmp_path: Path) -> None:
    result, log, count = _run_sync(tmp_path, verify_status=7)

    assert result.returncode == 7
    assert not log.exists()
    assert not count.exists()


def test_sync_does_not_publish_anchor_when_payload_fails(tmp_path: Path) -> None:
    result, log, count = _run_sync(tmp_path, fail_rsync_call=1)

    assert result.returncode == 23
    assert count.read_text(encoding="utf-8").strip() == "1"
    assert len(_calls(log)) == 1


def test_sync_reports_failure_when_anchor_publish_fails(tmp_path: Path) -> None:
    result, log, count = _run_sync(tmp_path, fail_rsync_call=2)

    assert result.returncode == 23
    assert count.read_text(encoding="utf-8").strip() == "2"
    assert len(_calls(log)) == 2


# --- A14-D9: refuse to overwrite the off-host copy with an older or forked chain ---

_EPOCH = "a" * 64


def _anchor(seq: int, chain: str = "c" * 64, *, epoch: str | None = _EPOCH) -> dict[str, Any]:
    return {"valid": True, "latest_seq": seq, "latest_chain": chain, "latest_epoch": epoch}


def test_evidence_service_bounds_the_whole_oneshot() -> None:
    unit = configparser.ConfigParser(interpolation=None)
    unit.read(SCRIPT.with_name("relay-audit-evidence.service"), encoding="utf-8")
    service = unit["Service"]
    assert service["Type"] == "oneshot"
    # The timer fires hourly with up to five minutes of jitter. Leave recovery
    # time even if a responsive SSH peer never completes the remote rsync.
    assert service["TimeoutStartSec"] == "45min"
    assert service["TimeoutStopSec"] == "30s"


@pytest.mark.parametrize(("mode", "steps"), [("pull", 3), ("off", 2)])
def test_sync_bounds_every_ssh_connection(tmp_path: Path, mode: str, steps: int) -> None:
    result, log, _ = _run_sync(
        tmp_path, remote_check=mode, remote_anchor=_anchor(3), local_anchor=_anchor(3)
    )
    assert result.returncode == 0, result.stderr
    calls = _calls(log)
    assert len(calls) == steps
    for args in calls:
        shell = shlex.split(args[args.index("-e") + 1])
        assert shell[0] == "/usr/bin/ssh"
        for option in (
            "ConnectTimeout=30",
            "ServerAliveInterval=30",
            "ServerAliveCountMax=3",
            "BatchMode=yes",
            "StrictHostKeyChecking=yes",
            f"UserKnownHostsFile={tmp_path / 'known_hosts'}",
            "ControlMaster=no",
            "ControlPath=none",
        ):
            assert ("-o", option) in itertools.pairwise(shell)


def test_sync_publishes_when_the_local_chain_is_ahead_of_the_remote_one(tmp_path: Path) -> None:
    result, log, count = _run_sync(
        tmp_path,
        remote_check="pull",
        remote_anchor=_anchor(10, "1" * 64),
        local_anchor=_anchor(25, "2" * 64),
    )
    assert result.returncode == 0, result.stderr
    assert count.read_text(encoding="utf-8").strip() == "3"  # pull, payload, anchor
    pull = _calls(log)[0]
    assert pull[-2] == "test.invalid:/evidence/latest-anchor.json"
    assert "--delay-updates" not in pull, "the pull must never write to the destination"


def test_sync_refuses_a_local_chain_that_is_behind_the_remote_anchor(tmp_path: Path) -> None:
    result, log, count = _run_sync(
        tmp_path,
        remote_check="pull",
        remote_anchor=_anchor(30),
        local_anchor=_anchor(12),
    )
    assert result.returncode == 4
    assert "refusing to publish" in result.stderr
    assert count.read_text(encoding="utf-8").strip() == "1", "only the pull ran"
    assert len(_calls(log)) == 1


def test_sync_refuses_a_chain_that_forked_at_the_same_sequence(tmp_path: Path) -> None:
    result, _log, count = _run_sync(
        tmp_path,
        remote_check="pull",
        remote_anchor=_anchor(30, "1" * 64),
        local_anchor=_anchor(30, "2" * 64),
    )
    assert result.returncode == 4
    assert "diverge" in result.stderr
    assert count.read_text(encoding="utf-8").strip() == "1"


def test_sync_accepts_the_same_sequence_with_the_same_chain(tmp_path: Path) -> None:
    result, _log, _count = _run_sync(
        tmp_path,
        remote_check="pull",
        remote_anchor=_anchor(30, "1" * 64),
        local_anchor=_anchor(30, "1" * 64),
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("epoch", ["c" * 64, None])
def test_sync_refuses_an_unreviewed_epoch_before_copying(tmp_path: Path, epoch: str | None) -> None:
    # A previous approval is not evidence that this transition was reviewed.
    result, log, count = _run_sync(
        tmp_path,
        remote_check="pull",
        remote_anchor=_anchor(500, epoch="b" * 64),
        local_anchor={**_anchor(3, epoch=epoch), "approved_historic_resets": 1},
    )
    assert result.returncode == 4, result.stderr
    assert "refusing to publish" in result.stderr
    assert count.read_text(encoding="utf-8").strip() == "1"
    assert len(_calls(log)) == 1


@pytest.mark.parametrize("side", ["local", "remote"])
@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("valid", False),
        ("latest_seq", True),
        ("latest_seq", -1),
        ("latest_seq", None),
        ("latest_epoch", "bad"),
        ("latest_chain", None),
    ],
)
def test_sync_refuses_incomplete_anchor_feedback(
    tmp_path: Path, side: str, field: str, value: Any
) -> None:
    local, remote = _anchor(10), _anchor(1, epoch="b" * 64)
    (local if side == "local" else remote)[field] = value
    result, _log, count = _run_sync(
        tmp_path, remote_check="pull", remote_anchor=remote, local_anchor=local
    )
    assert result.returncode == 2, result.stderr
    assert count.read_text(encoding="utf-8").strip() == "1"


def test_sync_refuses_duplicate_anchor_fields(tmp_path: Path) -> None:
    # The first sequence would stop a rollback. A decoder keeping only the
    # second would instead authorize publication.
    raw = b'{"latest_seq":20,' + json.dumps(_anchor(5)).encode()[1:]
    result, _log, count = _run_sync(
        tmp_path, remote_check="pull", remote_bytes=raw, local_anchor=_anchor(10)
    )
    assert result.returncode == 2, result.stderr
    assert count.read_text().strip() == "1"


def _epoch_change() -> dict[str, str]:
    return {
        "remote_chain": "1" * 64,
        "local_epoch": "b" * 64,
        "approved_at": "2026-02-01T12:00:00+00:00",
        "reason": "Compared snapshot and reviewed replacement chain.",
    }


def test_duplicate_ledger_fields_are_ambiguous(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load_verifier()
    entry = '{"remote_chain":null,' + json.dumps(_epoch_change())[1:]
    raw = ('{"version":1,"approved_resets":[],"approved_epoch_changes":[' + entry + "]}").encode()
    monkeypatch.setattr(mod, "_read_ledger", lambda: raw)
    assert mod.load_approvals()[-1] is not None


def test_only_the_reviewed_epoch_may_replace_the_reviewed_tip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("RELAY_AUDIT_LOG_DIR", str(tmp_path))
    mod = _load_verifier()
    genesis = _record(0, GENESIS, "2026-02-01T10:00:00+00:00")
    _write_segment(tmp_path / "audit.jsonl", [genesis])
    change = {**_epoch_change(), "local_epoch": mod.chain_epoch(genesis)}
    ledger = {"version": 1, "approved_resets": [], "approved_epoch_changes": [change]}
    raw = json.dumps(ledger).encode()
    # Supply the bytes after the ownership check. Parse the real ledger twice.
    monkeypatch.setattr(mod, "_read_ledger", lambda: raw)
    assert mod.main() == 0
    local = json.loads(mod.ANCHOR.read_text(encoding="utf-8"))
    assert local["latest_epoch"] == change["local_epoch"]
    assert local["approved_historic_resets"] == 0
    remote = tmp_path / "remote.json"
    reviewed = _anchor(500, "1" * 64)
    remote.write_text(json.dumps(reviewed), encoding="utf-8")
    assert mod.compare_remote_anchor(str(remote))[0] == 0

    remote.write_text(json.dumps(_anchor(501, "2" * 64)), encoding="utf-8")
    assert mod.compare_remote_anchor(str(remote))[0] == 4
    remote.write_text(json.dumps(reviewed), encoding="utf-8")
    mod.ANCHOR.write_text(json.dumps({**local, "latest_epoch": "d" * 64}), encoding="utf-8")
    assert mod.compare_remote_anchor(str(remote))[0] == 4

    mod.ANCHOR.write_text(json.dumps(local), encoding="utf-8")
    raw += b"\n"
    assert mod.compare_remote_anchor(str(remote))[0] == 4


@pytest.mark.parametrize(
    "changes",
    [
        "all",
        [None],
        [_epoch_change(), _epoch_change()],
        [{**_epoch_change(), "remote_chain": "1" * 63}],
        [{**_epoch_change(), "local_epoch": None}],
        [{**_epoch_change(), "approved_at": "2026-01-01"}],
        [{**_epoch_change(), "reason": " "}],
    ],
)
def test_malformed_epoch_approvals_fail_verification(
    changes: object, monkeypatch: pytest.MonkeyPatch
) -> None:
    mod = _load_verifier()
    ledger = {"version": 1, "approved_resets": [], "approved_epoch_changes": changes}
    monkeypatch.setattr(mod, "_read_ledger", lambda: json.dumps(ledger).encode())
    assert "approved_epoch_changes" in mod.load_approvals()[-1]


def test_sync_skips_the_check_only_for_a_successful_empty_pull(tmp_path: Path) -> None:
    result, log, count = _run_sync(
        tmp_path,
        remote_check="pull",
        local_anchor=_anchor(5),
        pull_status=0,
        pull_stdout="Number of files: 0\nNumber of created files: 0",
        pull_stderr="",
    )
    assert result.returncode == 0, result.stderr
    assert "skipping the rollback check" in result.stderr
    assert count.read_text(encoding="utf-8").strip() == "3"
    pull, payload, anchor = _calls(log)
    for option in ("--ignore-missing-args", "--stats"):
        assert option in pull and option not in payload and option not in anchor


@pytest.mark.parametrize(
    ("status", "stats", "diagnostic"),
    [
        (0, "", ""),
        (0, "Number of files: 1 (reg: 1)", ""),  # skipped oversized source
        (0, "Number of files: 0\nNumber of files: 1", ""),
        (0, "Number of files: 0", "read failed"),
        (
            23,
            "Number of files: 0",
            'rsync: link_stat "anchor" failed: No such file or directory (2)',
        ),
        (24, "Number of files: 0", "file vanished"),
    ],
)
def test_sync_refuses_an_ambiguous_first_pull(
    tmp_path: Path, status: int, stats: str, diagnostic: str
) -> None:
    result, _log, count = _run_sync(
        tmp_path,
        remote_check="pull",
        local_anchor=_anchor(5),
        pull_status=status,
        pull_stdout=stats,
        pull_stderr=diagnostic,
    )
    assert result.returncode == (status or 2)
    assert "refusing to publish" in result.stderr
    assert count.read_text().strip() == "1"


@pytest.mark.skipif(shutil.which("rsync") is None, reason="requires rsync")
def test_first_sync_over_the_rsync_remote_protocol(tmp_path: Path) -> None:
    # Keep both rsync processes real. Replace only the SSH transport with a local pipe.
    # On rsync 3.5.0 a missing argument can report both ENOENT and a broken pipe.
    wrapper = tmp_path / "paired"
    _executable(
        wrapper,
        f"""#!{sys.executable}
import os, shlex, sys
args = sys.argv[1:]
if args[:3] == ["127.0.0.1", "rsync", "--server"]:
    args = args[2:]
else:
    args[args.index("-e") + 1] = shlex.quote(sys.argv[0])
os.execvp("rsync", ["rsync", *args])
""",
    )
    logs, mirror = tmp_path / "logs", tmp_path / "mirror"
    logs.mkdir()
    mirror.mkdir()
    _write_segment(logs / "audit.jsonl", _chain(2))
    env = {
        **os.environ,
        "RELAY_AUDIT_VERIFY_BIN": str(VERIFIER),
        "RELAY_AUDIT_COMPARE_BIN": str(VERIFIER),
        "RELAY_AUDIT_LOG_DIR": str(logs),
        "RELAY_AUDIT_APPROVALS": str(tmp_path / "no-approvals.json"),
        "RELAY_AUDIT_RSYNC_BIN": str(wrapper),
        "RELAY_AUDIT_RSYNC_DEST": f"127.0.0.1:{mirror}/",
        "RELAY_AUDIT_RSYNC_PATH": "rsync",
        "RELAY_AUDIT_RSYNC_CHOWN": "",
        "RELAY_AUDIT_REMOTE_CHECK": "pull",
    }

    def sync() -> subprocess.CompletedProcess[str]:
        return subprocess.run([str(SCRIPT)], env=env, timeout=20, text=True, capture_output=True)

    first = sync()
    assert first.returncode == 0, first.stderr
    assert "skipping the rollback check" in first.stderr
    anchor = mirror / "latest-anchor.json"
    assert anchor.read_bytes() == (logs / anchor.name).read_bytes()
    assert (mirror / "audit.jsonl").read_bytes() == (logs / "audit.jsonl").read_bytes()
    second = sync()
    assert second.returncode == 0 and "skipping the rollback check" not in second.stderr
    anchor.write_bytes(b"x" * 65537)
    before = {p.name: p.read_bytes() for p in mirror.iterdir()}
    assert sync().returncode == 2
    assert before == {p.name: p.read_bytes() for p in mirror.iterdir()}


def test_sync_fails_closed_on_a_generic_partial_transfer_error(tmp_path: Path) -> None:
    """rsync exit 23 also covers permission and I/O errors, which must not disable the check."""
    result, _log, count = _run_sync(
        tmp_path,
        remote_check="pull",
        local_anchor=_anchor(5),
        pull_status=23,
        pull_stderr=(
            'rsync: [sender] send_files failed to open "/evidence/latest-anchor.json": '
            "Permission denied (13)\n"
            "rsync error: some files/attrs were not transferred (code 23)"
        ),
    )
    assert result.returncode == 23
    assert "refusing to publish" in result.stderr
    assert count.read_text(encoding="utf-8").strip() == "1"


def test_sync_fails_closed_on_exit_23_without_a_missing_file_report(tmp_path: Path) -> None:
    result, _log, count = _run_sync(
        tmp_path, remote_check="pull", local_anchor=_anchor(5), pull_status=23, pull_stderr=""
    )
    assert result.returncode == 23
    assert count.read_text(encoding="utf-8").strip() == "1"


@pytest.mark.parametrize("mode", ["Pull", "of", "none", "pull "])
def test_sync_rejects_an_unknown_remote_check_mode(tmp_path: Path, mode: str) -> None:
    result, _log, count = _run_sync(tmp_path, remote_check=mode, local_anchor=_anchor(5))
    assert result.returncode == 2
    assert "must be 'pull' or 'off'" in result.stderr
    assert not count.exists(), "nothing may be published or pulled"


def test_sync_bounds_the_size_of_the_pulled_anchor(tmp_path: Path) -> None:
    _result, log, _count = _run_sync(
        tmp_path, remote_check="pull", local_anchor=_anchor(5), remote_anchor=_anchor(5)
    )
    assert "--max-size=65536" in _calls(log)[0]


def test_oversized_remote_anchor_is_refused_before_parsing(tmp_path: Path) -> None:
    result, _log, count = _run_sync(
        tmp_path,
        remote_check="pull",
        local_anchor=_anchor(5),
        remote_bytes=b'{"valid":true,"pad":"' + b"x" * 70000 + b'"}',
    )
    assert result.returncode == 2
    assert "exceeds" in result.stderr
    assert count.read_text(encoding="utf-8").strip() == "1"


def test_sync_stops_on_a_pull_failure_other_than_a_missing_file(tmp_path: Path) -> None:
    result, _log, count = _run_sync(
        tmp_path, remote_check="pull", local_anchor=_anchor(5), pull_status=255
    )
    assert result.returncode == 255
    assert count.read_text(encoding="utf-8").strip() == "1"


def test_sync_check_can_be_switched_off_for_a_write_only_destination(tmp_path: Path) -> None:
    result, _log, count = _run_sync(tmp_path, remote_check="off", local_anchor=_anchor(5))
    assert result.returncode == 0
    assert count.read_text(encoding="utf-8").strip() == "2"


def test_anchor_comparison_rejects_an_invalid_or_unreadable_remote_anchor(tmp_path: Path) -> None:
    mod = _load_verifier()
    local = tmp_path / "latest-anchor.json"
    local.write_text(json.dumps(_anchor(1)), encoding="utf-8")
    mod.ANCHOR = local
    remote = tmp_path / "remote.json"
    remote.write_text(json.dumps({**_anchor(99), "valid": False}), encoding="utf-8")
    assert mod.compare_remote_anchor(str(remote))[0] == 2
    remote.write_text("not json", encoding="utf-8")
    assert mod.compare_remote_anchor(str(remote))[0] == 2
    assert mod.compare_remote_anchor(str(tmp_path / "absent.json"))[0] == 2


# --- A24-E2: an unverified segment must stop publication ---


@pytest.mark.parametrize("kind", ["live", "rotated", "empty-archive", "prefix"])
def test_verifier_rejects_a_gap_in_the_chained_region(tmp_path: Path, kind: str) -> None:
    first, last = _chain(2)
    _write_segment(tmp_path / "audit.jsonl.2", [first])
    path = tmp_path / ("audit.jsonl" if kind in {"live", "prefix"} else "audit.jsonl.1")
    legacy = {"tool": "shell_exec", "ts": last["ts"]}
    if kind == "empty-archive":
        path.touch()
    elif kind == "prefix":
        _write_segment(path, [legacy, last])
    else:
        _write_segment(path, [legacy])
    if kind in {"rotated", "empty-archive"}:
        _write_segment(tmp_path / "audit.jsonl", [last])

    result, evidence = _run_verifier(tmp_path)
    assert result.returncode == 1
    assert evidence is not None and not evidence["valid"]
    assert any(error.startswith(f"{path.name}:") for error in evidence["errors"])
    assert not (tmp_path / "retained-checkpoints.json").exists()
    assert json.loads((tmp_path / "latest-anchor.json").read_bytes())["valid"] is False


@pytest.mark.parametrize("kind", ["live-link", "gzip-link", "dangling", "fifo", "directory"])
def test_verifier_rejects_linked_or_nonregular_segments(tmp_path: Path, kind: str) -> None:
    first, last = _chain(2)
    _write_segment(tmp_path / "audit.jsonl.1", [first])
    path = tmp_path / ("audit.jsonl.0.gz" if kind == "gzip-link" else "audit.jsonl")
    target = tmp_path / "other"
    if kind == "fifo":
        os.mkfifo(path)
    elif kind == "directory":
        path.mkdir()
    else:
        if kind == "live-link":
            _write_segment(target, [last])
        elif kind == "gzip-link":
            target.write_bytes(gzip.compress(json.dumps(last).encode() + b"\n"))
        path.symlink_to(target)

    result, evidence = _run_verifier(tmp_path)
    assert result.returncode == 1
    assert evidence is not None and not evidence["valid"]
    assert any(error.startswith(f"{path.name}: read error") for error in evidence["errors"])
    assert evidence["records"] == 1  # never read a record through the link
    assert not (tmp_path / "retained-checkpoints.json").exists()


@pytest.mark.parametrize(
    "name",
    [
        "no-approvals.json",
        "retained-checkpoints.json",
        "retained-checkpoints.tmp",
        "chain-verification.jsonl",
        "latest-anchor.json",
        "latest-anchor.tmp",
    ],
)
def test_verifier_refuses_linked_inputs_and_outputs(tmp_path: Path, name: str) -> None:
    _write_segment(tmp_path / "audit.jsonl", _chain(2))
    other = tmp_path / "other"
    other.write_bytes(b'{"version":1,"approved_resets":[]}\n')
    expected = other.read_bytes(), other.stat().st_mode
    (tmp_path / name).symlink_to(other)
    result, _ = _run_verifier(tmp_path)
    assert result.returncode == 1
    assert "Traceback" not in result.stderr
    assert (other.read_bytes(), other.stat().st_mode) == expected


@pytest.mark.parametrize("name", ["latest-anchor.tmp", "chain-verification.jsonl"])
def test_verifier_never_truncates_or_appends_through_a_hard_link(tmp_path: Path, name: str) -> None:
    _write_segment(tmp_path / "audit.jsonl", _chain(2))
    other = tmp_path / "other"
    other.write_bytes(b'{"keep":true}\n')
    (tmp_path / name).hardlink_to(other)
    result, _ = _run_verifier(tmp_path)
    assert result.returncode == 1 and "single-link" in result.stderr
    assert other.read_bytes() == b'{"keep":true}\n'


def test_verifier_checks_the_descriptor_even_after_a_name_swap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path, other = tmp_path / "audit.jsonl", tmp_path / "other"
    _write_segment(path, _chain(1))
    original = os.open

    def swapped_open(target: Path, flags: int, mode: int) -> int:
        path.rename(other)
        path.symlink_to(other)
        return original(target, flags, mode)

    with monkeypatch.context() as patch:
        patch.setattr(os, "open", swapped_open)
        with pytest.raises(OSError):
            list(_VERIFIER_MOD.lines(path))
    assert path.is_symlink()


def test_real_verifier_stops_sync_before_any_transfer(tmp_path: Path) -> None:
    _write_segment(tmp_path / "audit.jsonl.1", _chain(2))
    _write_segment(tmp_path / "audit.jsonl", [{"tool": "shell_exec"}])
    rsync = tmp_path / "rsync"
    marker = tmp_path / "invoked"
    _executable(rsync, '#!/bin/sh\ntouch "$MARKER"\nexit 1\n')
    result = subprocess.run(
        [str(SCRIPT)],
        check=False,
        capture_output=True,
        text=True,
        timeout=15,
        env={
            **os.environ,
            "RELAY_AUDIT_LOG_DIR": str(tmp_path),
            "RELAY_AUDIT_APPROVALS": str(tmp_path / "no-approvals.json"),
            "RELAY_AUDIT_VERIFY_BIN": str(VERIFIER),
            "RELAY_AUDIT_RSYNC_DEST": "test.invalid:/evidence/",
            "RELAY_AUDIT_RSYNC_BIN": str(rsync),
            "RELAY_AUDIT_REMOTE_CHECK": "pull",
            "MARKER": str(marker),
        },
    )
    assert result.returncode == 1 and "no chained audit records" in result.stderr
    assert not marker.exists()


@pytest.mark.parametrize("fresh", [b"", b'{"ts":"'])
def test_verifier_accepts_a_legacy_prefix_and_a_freshly_rotated_log(
    tmp_path: Path, fresh: bytes
) -> None:
    rows = [{"tool": "shell_exec"}, *_chain(2)]
    raw = b"".join(json.dumps(row).encode() + b"\n" for row in rows)
    (tmp_path / "audit.jsonl.1.gz").write_bytes(gzip.compress(raw))
    (tmp_path / "audit.jsonl").write_bytes(fresh)
    result, evidence = _run_verifier(tmp_path)
    assert result.returncode == 0, result.stderr
    assert evidence is not None and evidence["valid"]
    assert evidence["records"] == 2 and evidence["torn_tails"] == int(bool(fresh))


# --- EVID-1: verifier segment ordering + torn-write tolerance ---


def test_verifier_orders_segments_by_record_ts_not_mtime(tmp_path: Path) -> None:
    """A rotated segment whose file mtime is NEWER than the live segment (as
    logrotate `delaycompress` produces when it compresses on a later cycle) must
    not break the seam check: ordering follows the record `ts`, not mtime.

    Regression for EVID-1: the pre-fix mtime sort would place the live segment
    (seq 2..3) before the rotated one (seq 0..1) and report a broken rotation
    seam, failing the run and silently suppressing the off-host sync.
    """
    r0 = _record(0, GENESIS, "2026-08-04T10:00:00+00:00")
    r1 = _record(1, r0["chain"], "2026-08-04T10:01:00+00:00")
    r2 = _record(2, r1["chain"], "2026-08-04T11:00:00+00:00")
    r3 = _record(3, r2["chain"], "2026-08-04T11:01:00+00:00")

    rotated = tmp_path / "audit.jsonl-20260804"
    active = tmp_path / "audit.jsonl"
    _write_segment(rotated, [r0, r1])
    _write_segment(active, [r2, r3])

    # Invert mtimes: the rotated (older, seq 0..1) file gets the NEWER mtime,
    # exactly the delaycompress inversion. A mtime sort would misorder them.
    os.utime(active, (1_000_000, 1_000_000))
    os.utime(rotated, (2_000_000, 2_000_000))

    result, evidence = _run_verifier(tmp_path)

    assert result.returncode == 0, f"stderr={result.stderr}"
    assert evidence is not None
    assert evidence["valid"] is True, evidence["errors"]
    assert evidence["records"] == 4
    assert not any("seam" in e for e in evidence["errors"])
    # Summary is emitted in chain order regardless of mtime.
    assert [s["first_seq"] for s in evidence["segment_summary"]] == [0, 2]


def test_verifier_tolerates_torn_final_line_on_active_segment(tmp_path: Path) -> None:
    """A torn (partial) final record on the LIVE segment (a read racing an
    in-progress append) is tolerated, not a hard failure."""
    r0 = _record(0, GENESIS, "2026-08-04T10:00:00+00:00")
    r1 = _record(1, r0["chain"], "2026-08-04T10:01:00+00:00")
    active = tmp_path / "audit.jsonl"
    _write_segment(active, [r0, r1])
    # Append a torn record: a valid-JSON prefix, no closing brace, no newline.
    with active.open("a", encoding="utf-8") as fh:
        fh.write('{"ts":"2026-08-04T10:02:00+00:00","tool":"shell_exec","tier":1,"seq":2')

    result, evidence = _run_verifier(tmp_path)

    assert result.returncode == 0, f"stderr={result.stderr}"
    assert evidence is not None
    assert evidence["valid"] is True, evidence["errors"]
    assert evidence["torn_tails"] == 1
    assert evidence["records"] == 2  # only the two complete records counted


def test_verifier_flags_malformed_line_that_is_not_the_tail(tmp_path: Path) -> None:
    """A parse failure that is NOT the final line is real corruption, not a torn
    append: it must fail the run even on the active segment."""
    r0 = _record(0, GENESIS, "2026-08-04T10:00:00+00:00")
    r1 = _record(1, r0["chain"], "2026-08-04T10:02:00+00:00")
    active = tmp_path / "audit.jsonl"
    # A garbage line sits BETWEEN two valid records (a following line exists),
    # so it cannot be a torn trailing append.
    body = (
        json.dumps(r0, separators=(",", ":"))
        + "\n"
        + '{"torn":"prefix-with-no-close"\n'
        + json.dumps(r1, separators=(",", ":"))
        + "\n"
    )
    active.write_text(body, encoding="utf-8")

    result, evidence = _run_verifier(tmp_path)

    assert result.returncode != 0
    assert evidence is not None
    assert evidence["valid"] is False
    assert evidence["torn_tails"] == 0
    assert any("invalid JSON" in e for e in evidence["errors"])


def test_verifier_does_not_tolerate_torn_tail_on_rotated_segment(tmp_path: Path) -> None:
    """Only the live segment may present a torn tail. A missing-newline / partial
    final line on a ROTATED segment is genuine truncation and must be flagged."""
    r0 = _record(0, GENESIS, "2026-08-04T10:00:00+00:00")
    rotated = tmp_path / "audit.jsonl-1"
    body = json.dumps(r0, separators=(",", ":")) + "\n" + '{"torn":"partial-no-newline"'
    rotated.write_text(body, encoding="utf-8")

    result, evidence = _run_verifier(tmp_path)

    assert result.returncode != 0
    assert evidence is not None
    assert evidence["valid"] is False
    assert evidence["torn_tails"] == 0
    assert any("invalid JSON" in e for e in evidence["errors"])


# --- A14-D3: retention pruning must not stall the evidence pipeline ---------


def _chain(count: int, *, start_seq: int = 0, prev: str = GENESIS) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for i in range(count):
        seq = start_seq + i
        row = _record(seq, prev, f"2026-01-{seq + 1:02d}T00:00:00+00:00")
        rows.append(row)
        prev = row["chain"]
    return rows


@pytest.mark.parametrize(
    "change",
    [
        {"seq": False},
        {"seq": -1},
        {"seq": 0.0},
        {"prev": "x" * 64},
        {"ts": "2026-01-01"},
        {"ts": "0001-01-01T00:00:00+01:00"},
        {"ts": None},
        {"args": {"value": float("nan")}},
    ],
)
def test_both_verifiers_reject_invalid_fields_even_when_the_hash_matches(
    tmp_path: Path, change: dict[str, Any]
) -> None:
    from relay_shell.audit import verify_chain

    row = _chain(1)[0] | change
    row["chain"] = _VERIFIER_MOD.canonical_chain(row["prev"], row)
    path = tmp_path / "audit.jsonl"
    _write_segment(path, [row])
    result, evidence = _run_verifier(tmp_path)
    local = verify_chain(str(path))
    assert not local.ok and local.broken_at == 1
    assert result.returncode == 1 and "Traceback" not in result.stderr
    assert evidence is not None and not evidence["valid"]
    assert any("audit.jsonl:1:" in e for e in evidence["errors"])


@pytest.mark.parametrize(
    "line",
    [
        b"[]",
        b'{"seq": 0}',
        b'{"prev": "fixture-only", "chain": 1}',
        b'{"args": {"x": "fixture-only", "\\u0078": 2}}',
        b'{"args": {"x": 1e999}}',
        b'{"args": {"x": "\xff"}}',
        b'{"args": ' + b"[" * 2000 + b"]" * 2000 + b"}",
        b'{"args": ' + b"1" * 6000 + b"}",
    ],
    ids=["array", "partial", "wrong-type", "duplicate", "overflow", "bytes", "deep", "integer"],
)
def test_both_verifiers_reject_damage_before_the_first_chained_record(
    tmp_path: Path, line: bytes
) -> None:
    from relay_shell.audit import verify_chain

    path = tmp_path / "audit.jsonl"
    _write_segment(path, _chain(2))
    path.write_bytes(line + b"\n" + path.read_bytes())
    result, evidence = _run_verifier(tmp_path)
    local = verify_chain(str(path))
    assert not local.ok and local.broken_at == 1
    assert result.returncode == 1 and "Traceback" not in result.stderr
    assert evidence is not None and not evidence["valid"] and evidence["records"] == 2
    assert evidence["errors"][0].startswith("audit.jsonl:1:")
    assert "fixture-only" not in local.reason + result.stderr + json.dumps(evidence)


@pytest.mark.parametrize(
    "line", [b'{"tool":\n', b'{"tool": "\xff"}\n', b'{"tool": "\xff"}', b'{"tool": @}']
)
def test_a_complete_bad_last_line_is_not_an_append_in_progress(tmp_path: Path, line: bytes) -> None:
    path = tmp_path / "audit.jsonl"
    _write_segment(path, _chain(1))
    with path.open("ab") as handle:
        handle.write(line)
    result, evidence = _run_verifier(tmp_path)
    assert result.returncode == 1
    assert evidence is not None and not evidence["valid"] and evidence["torn_tails"] == 0
    assert evidence["errors"][0].startswith("audit.jsonl:2:")


@pytest.mark.parametrize("ascii_only", [True, False])
def test_live_append_can_end_inside_any_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ascii_only: bool
) -> None:
    first, second = _chain(2)
    second["args"] = {"x": ['雪🌲\\"\x01', -2.35e-20, True, False, None, {}]}
    second["chain"] = _VERIFIER_MOD.canonical_chain(second["prev"], second)
    encoded = json.dumps(second, ensure_ascii=ascii_only).encode()
    before = json.dumps(first).encode() + b"\n"
    pieces = [before, b""]
    monkeypatch.setattr(_VERIFIER_MOD, "lines", lambda _: iter(pieces))
    for stop in range(1, len(encoded)):
        pieces[1] = encoded[:stop]
        *_, torn, errors = _VERIFIER_MOD.verify_segment(tmp_path / "audit.jsonl")
        assert torn and not errors, (stop, errors)


@pytest.mark.parametrize(("depth", "valid"), [(512, True), (513, False)])
def test_record_depth_limit_includes_the_top_level_object(
    tmp_path: Path, depth: int, valid: bool
) -> None:
    from relay_shell.audit import verify_chain

    path = tmp_path / "audit.jsonl"
    _write_segment(path, _chain(1))
    prefix = b'{"args":' + b"[" * (depth - 1) + b"0" + b"]" * (depth - 1) + b"}\n"
    path.write_bytes(prefix + path.read_bytes())
    result, evidence = _run_verifier(tmp_path)
    assert verify_chain(str(path)).ok is valid
    assert result.returncode == (0 if valid else 1)
    assert evidence is not None and evidence["valid"] is valid


def test_broken_compressed_segment_reports_the_failure(tmp_path: Path) -> None:
    # A gzip header followed by a reserved DEFLATE block type.
    (tmp_path / "audit.jsonl.1.gz").write_bytes(b"\x1f\x8b\x08" + bytes(7) + b"\x07")
    result, evidence = _run_verifier(tmp_path)
    assert result.returncode == 1 and "Traceback" not in result.stderr
    assert evidence is not None and not evidence["valid"]
    assert "audit.jsonl.1.gz: read error" in evidence["errors"][0]


def test_both_verifiers_still_accept_legacy_objects_and_valid_numbers(tmp_path: Path) -> None:
    from relay_shell.audit import verify_chain

    path = tmp_path / "audit.jsonl"
    row = _chain(1)[0] | {"args": {"duration": 0.25, "nested": {"seq": True}}}
    row["chain"] = _VERIFIER_MOD.canonical_chain(GENESIS, row)
    _write_segment(path, [{"tool": "old"}, row], trailing_newline=False)
    result, evidence = _run_verifier(tmp_path)
    local = verify_chain(str(path))
    assert local.ok and local.anchored and local.records == 1
    assert result.returncode == 0
    assert evidence is not None and evidence["valid"] and evidence["records"] == 1


def _rotated_history(log_dir: Path, segments: int = 4) -> list[list[dict[str, Any]]]:
    """``segments`` rotated files of 2 records each (oldest = ``audit.jsonl.<n>``) plus an
    active ``audit.jsonl``, all one continuous genesis-anchored chain."""
    rows = _chain((segments + 1) * 2)
    parts = [rows[i : i + 2] for i in range(0, len(rows), 2)]
    for index, part in enumerate(parts[:-1]):
        _write_segment(log_dir / f"audit.jsonl.{segments - index}", part)
    _write_segment(log_dir / "audit.jsonl", parts[-1])
    return parts


def test_verifier_accepts_rotation_pruning_after_a_checkpointed_run(tmp_path: Path) -> None:
    _rotated_history(tmp_path, segments=4)
    first, evidence = _run_verifier(tmp_path, retain=3)
    assert first.returncode == 0, first.stderr
    assert evidence is not None and evidence["retention_pruned_head"] is None
    assert (tmp_path / "retained-checkpoints.json").is_file()

    # logrotate drops the oldest rotated segment (rotate 3 keeps three).
    (tmp_path / "audit.jsonl.4").unlink()
    result, evidence = _run_verifier(tmp_path, retain=3)
    assert result.returncode == 0, result.stderr
    assert evidence is not None and evidence["valid"] is True
    assert evidence["retention_pruned_head"] == "checkpoint"
    assert evidence["first_retained_seq"] == 2
    assert evidence["latest_epoch"] is not None  # carried over from the checkpoint


def test_verifier_rejects_head_deletion_beyond_the_retention_window(tmp_path: Path) -> None:
    _rotated_history(tmp_path, segments=4)
    assert _run_verifier(tmp_path, retain=3)[0].returncode == 0
    # An attacker (or fault) removes one segment MORE than logrotate would have.
    (tmp_path / "audit.jsonl.4").unlink()
    (tmp_path / "audit.jsonl.3").unlink()
    result, evidence = _run_verifier(tmp_path, retain=3)
    assert result.returncode == 1
    assert evidence is not None and evidence["valid"] is False
    assert (
        "not genesis-anchored" in result.stderr and "2 rotated segments retained" in result.stderr
    )


def test_verifier_rejects_a_non_genesis_head_without_a_checkpoint(tmp_path: Path) -> None:
    parts = _rotated_history(tmp_path, segments=4)
    (tmp_path / "audit.jsonl.4").unlink()
    result, evidence = _run_verifier(tmp_path, retain=3)  # no earlier valid run
    assert result.returncode == 1
    assert evidence is not None and evidence["valid"] is False
    assert "approved_heads" in result.stderr
    assert parts[1][0]["prev"] in result.stderr  # the exact values an operator must review


def test_verifier_rejects_a_head_that_continues_an_unknown_chain(tmp_path: Path) -> None:
    _rotated_history(tmp_path, segments=4)
    assert _run_verifier(tmp_path, retain=3)[0].returncode == 0
    (tmp_path / "audit.jsonl.4").unlink()
    # Replace the new oldest segment with one that continues a DIFFERENT history.
    foreign = _chain(2, start_seq=2, prev="f" * 64)
    _write_segment(tmp_path / "audit.jsonl.3", foreign)
    result, _ = _run_verifier(tmp_path, retain=3)
    assert result.returncode == 1


def test_verifier_ignores_a_corrupt_checkpoint_file_and_fails_closed(tmp_path: Path) -> None:
    _rotated_history(tmp_path, segments=4)
    assert _run_verifier(tmp_path, retain=3)[0].returncode == 0
    (tmp_path / "audit.jsonl.4").unlink()
    (tmp_path / "retained-checkpoints.json").write_text("{not json", encoding="utf-8")
    result, evidence = _run_verifier(tmp_path, retain=3)
    assert result.returncode == 1
    assert "ignoring unreadable checkpoint file" in result.stderr
    assert evidence is not None and evidence["valid"] is False


def test_verifier_does_not_checkpoint_an_invalid_run(tmp_path: Path) -> None:
    rows = _chain(4)
    rows[2]["chain"] = "0" * 63 + "1"  # break the hash
    _write_segment(tmp_path / "audit.jsonl", rows)
    result, _ = _run_verifier(tmp_path)
    assert result.returncode == 1
    assert not (tmp_path / "retained-checkpoints.json").exists()


def _saved_checkpoints(log_dir: Path) -> list[tuple[int, str]]:
    saved = json.loads((log_dir / "retained-checkpoints.json").read_text(encoding="utf-8"))
    return [(entry["seq"], entry["chain"]) for entry in saved["checkpoints"]]


def test_verifier_checkpoints_rotated_boundaries_not_the_live_tail(tmp_path: Path) -> None:
    # EVID-2: the live segment's last record moves every run and is never a boundary.
    parts = _rotated_history(tmp_path, segments=4)
    assert _run_verifier(tmp_path, retain=3)[0].returncode == 0
    rotated_ends = [(part[-1]["seq"], part[-1]["chain"]) for part in parts[:-1]]
    assert _saved_checkpoints(tmp_path) == rotated_ends

    # More live records and more hourly runs add nothing to the checkpoint file.
    tail = _chain(1, start_seq=parts[-1][-1]["seq"] + 1, prev=parts[-1][-1]["chain"])
    _write_segment(tmp_path / "audit.jsonl", parts[-1] + tail)
    for _ in range(3):
        assert _run_verifier(tmp_path, retain=3)[0].returncode == 0
    assert _saved_checkpoints(tmp_path) == rotated_ends


def test_verifier_keeps_the_anchor_of_a_pruned_head_across_runs(tmp_path: Path) -> None:
    # The checkpoint that anchors the pruned head is needed by every run until the
    # next prune, even though its segment is gone.
    parts = _rotated_history(tmp_path, segments=4)
    assert _run_verifier(tmp_path, retain=3)[0].returncode == 0
    (tmp_path / "audit.jsonl.4").unlink()
    for _ in range(3):
        result, evidence = _run_verifier(tmp_path, retain=3)
        assert result.returncode == 0, result.stderr
        assert evidence is not None and evidence["retention_pruned_head"] == "checkpoint"
    saved = _saved_checkpoints(tmp_path)
    assert saved[0] == (parts[0][-1]["seq"], parts[0][-1]["chain"])
    assert saved[1:] == [(part[-1]["seq"], part[-1]["chain"]) for part in parts[1:-1]]


def test_verifier_survives_a_checkpoint_file_full_of_live_tails(tmp_path: Path) -> None:
    # EVID-2 regression: hourly runs used to merge the live tail into a list capped at
    # MAX_CHECKPOINTS by insertion order. Once full, a valid run evicted the oldest
    # boundaries, exactly the ones the next prune needs, and every later run failed.
    _rotated_history(tmp_path, segments=5)
    assert _run_verifier(tmp_path, retain=3)[0].returncode == 0
    path = tmp_path / "retained-checkpoints.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    document["checkpoints"] += [
        {"seq": 100_000 + n, "chain": f"{n:064x}", "epoch": None}
        for n in range(_VERIFIER_MOD.MAX_CHECKPOINTS)
    ]
    path.write_text(json.dumps(document), encoding="utf-8")
    assert _run_verifier(tmp_path, retain=3)[0].returncode == 0  # rewrites the file

    # Two consecutive prunes, each anchored by the boundary the previous run kept.
    for oldest in ("audit.jsonl.5", "audit.jsonl.4"):
        (tmp_path / oldest).unlink()
        for _ in range(2):  # and the hourly runs in between
            result, evidence = _run_verifier(tmp_path, retain=3)
            assert result.returncode == 0, result.stderr
            assert evidence is not None and evidence["retention_pruned_head"] == "checkpoint"
    assert len(_saved_checkpoints(tmp_path)) == 4  # anchor + three rotated boundaries


@pytest.mark.skipif(os.name != "posix" or os.geteuid() != 0, reason="ledger must be root-owned")
def test_verifier_accepts_a_root_approved_pruned_head(tmp_path: Path) -> None:
    # Bootstrap for hosts that crossed the retention window before checkpoints existed.
    parts = _rotated_history(tmp_path, segments=4)
    (tmp_path / "audit.jsonl.4").unlink()
    head = parts[1][0]
    ledger = tmp_path / "approvals.json"
    ledger.write_text(
        json.dumps(
            {
                "version": 1,
                "approved_resets": [],
                "approved_heads": [
                    {
                        "first_seq": head["seq"],
                        "prev": head["prev"],
                        "approved_at": "2026-02-01T00:00:00+00:00",
                        "reason": "Reviewed: oldest segment rotated out pre-checkpoints.",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    ledger.chmod(0o644)
    result, evidence = _run_verifier(tmp_path, retain=3, approvals=ledger)
    assert result.returncode == 0, result.stderr
    assert evidence is not None and evidence["retention_pruned_head"] == "approved"

    # A different (seq, prev) is not covered by that approval.
    (tmp_path / "audit.jsonl.3").unlink()
    result, _ = _run_verifier(tmp_path, retain=3, approvals=ledger)
    assert result.returncode == 1


@pytest.mark.parametrize("value", ["abc", "", "0", "-3", "3661", "1.5"])
def test_verifier_rejects_malformed_retention_values(tmp_path: Path, value: str) -> None:
    # The setting decides whether a non-genesis history is trusted: never coerce it.
    _write_segment(tmp_path / "audit.jsonl", _chain(2))
    env = {
        **os.environ,
        "RELAY_AUDIT_LOG_DIR": str(tmp_path),
        "RELAY_AUDIT_APPROVALS": str(tmp_path / "none.json"),
        "RELAY_AUDIT_RETAIN_SEGMENTS": value,
    }
    result = subprocess.run(
        [sys.executable, str(VERIFIER)], check=False, capture_output=True, text=True, env=env
    )
    assert result.returncode == 1
    assert "RELAY_AUDIT_RETAIN_SEGMENTS must be" in result.stderr
    assert not (tmp_path / "retained-checkpoints.json").exists()


def test_verifier_fails_when_checkpoints_cannot_be_persisted(tmp_path: Path) -> None:
    # Publishing a "valid" anchor that recorded no checkpoint would stall the pipeline
    # for good once logrotate removes the genesis segment; fail loudly instead.
    _write_segment(tmp_path / "audit.jsonl", _chain(3))
    (tmp_path / "retained-checkpoints.tmp").mkdir()  # blocks the atomic write
    result, evidence = _run_verifier(tmp_path)
    assert result.returncode == 1
    assert "could not write" in result.stderr
    assert evidence is not None and evidence["valid"] is False


def test_checkpoint_history_scales_with_the_retention_window(tmp_path: Path) -> None:
    env = {"RELAY_AUDIT_RETAIN_SEGMENTS": "1000", "RELAY_AUDIT_LOG_DIR": str(tmp_path)}
    old = {k: os.environ.get(k) for k in env}
    os.environ.update(env)
    try:
        module = _load_verifier()
    finally:
        for key, value in old.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
    assert module.RETAIN_SEGMENTS == 1000
    assert module.MAX_CHECKPOINTS >= 1001  # every endpoint of a full window plus the active one


@pytest.mark.skipif(os.name != "posix" or os.geteuid() != 0, reason="ledger must be root-owned")
def test_approved_head_can_carry_the_chain_epoch(tmp_path: Path) -> None:
    parts = _rotated_history(tmp_path, segments=4)
    (tmp_path / "audit.jsonl.4").unlink()
    head = parts[1][0]
    epoch = "ab" * 32

    def _ledger(extra: dict[str, Any]) -> Path:
        path = tmp_path / "approvals.json"
        path.write_text(
            json.dumps(
                {
                    "version": 1,
                    "approved_resets": [],
                    "approved_heads": [
                        {
                            "first_seq": head["seq"],
                            "prev": head["prev"],
                            "approved_at": "2026-02-01T00:00:00+00:00",
                            "reason": "Reviewed pre-checkpoint rotation.",
                            **extra,
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        path.chmod(0o644)
        return path

    result, evidence = _run_verifier(tmp_path, retain=3, approvals=_ledger({"epoch": epoch}))
    assert result.returncode == 0, result.stderr
    assert evidence is not None and evidence["latest_epoch"] == epoch
    saved = json.loads((tmp_path / "retained-checkpoints.json").read_text(encoding="utf-8"))
    assert all(entry["epoch"] == epoch for entry in saved["checkpoints"])

    # A malformed epoch invalidates the ledger (fail closed).
    result, _ = _run_verifier(tmp_path, retain=3, approvals=_ledger({"epoch": "not-hex"}))
    assert result.returncode == 1 and "epoch must be 64 lowercase hex" in result.stderr


def test_rsync_runs_unprivileged_on_the_destination_by_default(tmp_path: Path) -> None:
    """A14-D9: the root-equivalent write on the backup host is opt-in, not the default."""
    _result, log, _count = _run_sync(tmp_path, remote_check="off", local_anchor=_anchor(5))
    flags = [a for call in _calls(log) for a in call if a.startswith("--rsync-path=")]
    assert flags and set(flags) == {"--rsync-path=rsync"}


# --- AU-2 / AU-3 / AU-5: per-record errors, relay-written records ---------------


def test_verifier_accepts_a_relay_record_with_an_undecodable_file_name(tmp_path: Path) -> None:
    """AU-2: a Tier-3 content binding that resolved a non-UTF-8 file name used to write a
    lone surrogate, which the strict verifier could not encode: a read error that failed
    every run until the segment aged out. The relay now escapes it at record time."""
    from relay_shell.audit import AuditLogger

    log = AuditLogger(str(tmp_path / "audit.jsonl"), chain=True)
    log.record(tool="shell_exec", args={"command": "id"}, output="", exit_code=0, tier=0)
    log.record(
        tool="shell_exec",
        args={"command": "bash /srv/data/s.sh"},
        output="",
        exit_code=None,
        tier=3,
        action="confirm_plan",
        content={"bound": {os.fsdecode(b"/srv/data/s\xff"): "sha256:" + "0" * 64}},
    )
    result, evidence = _run_verifier(tmp_path)
    assert result.returncode == 0, result.stderr
    assert evidence is not None and evidence["valid"] is True and evidence["records"] == 2


def test_verifier_reports_a_legacy_surrogate_record_and_keeps_going(tmp_path: Path) -> None:
    """AU-2: a record a relay before 0.6.0 wrote with a lone surrogate is one error; the
    rest of the segment is still verified (here: a later hash mismatch is found)."""
    r0 = _record(0, GENESIS, "2026-08-04T10:00:00+00:00")
    r1: dict[str, Any] = {"ts": "2026-08-04T10:01:00+00:00", "tool": "shell_exec"}
    r1.update(args={"command": "cat s\udcff"}, seq=1, prev=r0["chain"])
    r1["chain"] = _VERIFIER_MOD.lossy_chain(r0["chain"], r1)  # the pre-0.6.0 hash
    r2 = _record(2, r1["chain"], "2026-08-04T10:02:00+00:00")
    r3 = _record(3, r2["chain"], "2026-08-04T10:03:00+00:00")
    r3["tool"] = "edited"
    lines = [json.dumps(r) for r in (r0, r1, r2, r3)]  # ensure_ascii: "\udcff" escape
    (tmp_path / "audit.jsonl-20260804").write_text("\n".join(lines) + "\n", encoding="utf-8")

    result, evidence = _run_verifier(tmp_path)
    assert result.returncode == 1
    assert evidence is not None
    errors = evidence["errors"]
    assert not any("read error" in e for e in errors)
    assert len(errors) == 2, errors
    assert "audit.jsonl-20260804:2: record contains a lone surrogate" in errors[0]
    assert "before 0.6.0" in errors[0]
    assert errors[1] == "audit.jsonl-20260804:4: chain hash mismatch"
    assert evidence["records"] == 4


def test_verifier_reports_invalid_utf8_per_line(tmp_path: Path) -> None:
    """A line that is not UTF-8 in a rotated segment is one error, not a read error that
    abandons the segment."""
    rows = _chain(3)
    body = b"".join(json.dumps(r).encode() + b"\n" for r in rows)
    lines = body.splitlines(keepends=True)
    damaged = lines[0] + b'{"tool": "\xff"}\n' + lines[1] + lines[2]
    (tmp_path / "audit.jsonl-20260101").write_bytes(damaged)

    result, evidence = _run_verifier(tmp_path)
    assert result.returncode == 1
    assert evidence is not None
    assert evidence["errors"] == ["audit.jsonl-20260101:2: invalid UTF-8"]
    assert evidence["records"] == 3


def test_verifier_reports_a_torn_line_once(tmp_path: Path) -> None:
    """AU-5: the fragment an interrupted append left is one invalid line. The record it
    lost is not reported again as a sequence and previous-hash break after it."""
    r0, r1, r2, r3 = _chain(4)
    body = (
        json.dumps(r0)
        + "\n"
        + json.dumps(r1)[:40]  # seq 1 cut short, terminated by the next append
        + "\n"
        + json.dumps(r2)
        + "\n"
        + json.dumps(r3)
        + "\n"
    )
    (tmp_path / "audit.jsonl").write_text(body, encoding="utf-8")

    result, evidence = _run_verifier(tmp_path)
    assert result.returncode == 1
    assert evidence is not None
    assert len(evidence["errors"]) == 1, evidence["errors"]
    assert evidence["errors"][0].startswith("audit.jsonl:2: invalid JSON")


def test_verifier_rejects_a_record_lost_in_a_copytruncate_window(tmp_path: Path) -> None:
    """AU-3: a record written between logrotate's copy and its truncate is lost. The relay
    keeps its anchor, so the seam between the copy and the active log shows it."""
    from relay_shell.audit import AuditLogger

    active = tmp_path / "audit.jsonl"
    log = AuditLogger(str(active), chain=True)
    for command in ("id", "ls"):
        log.record(tool="shell_exec", args={"command": command}, output="", exit_code=0, tier=0)
    (tmp_path / "audit.jsonl-20261214").write_bytes(active.read_bytes())
    log.record(tool="shell_exec", args={"command": "rm"}, output="", exit_code=0, tier=0)
    os.truncate(active, 0)
    log.record(tool="shell_exec", args={"command": "uptime"}, output="", exit_code=0, tier=0)

    result, evidence = _run_verifier(tmp_path)
    assert result.returncode == 1
    assert evidence is not None
    assert any("broken rotation seam after seq 1" in e for e in evidence["errors"])
