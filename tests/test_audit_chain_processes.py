"""Several relay processes can share one chained audit log (ADR 0019).

Each stdio client starts its own relay-shell process, and all of them append to
the configured `RELAY_SHELL_AUDIT_PATH`. With `RELAY_SHELL_AUDIT_CHAIN=true` each
process used to keep its own `seq` / `prev`, so concurrent writers forked the
chain. The writers now serialize on an advisory lock beside the log and pick up
each other's records before appending.
"""

from __future__ import annotations

import json
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from relay_shell.audit import AuditLogger, verify_chain

_WRITER = textwrap.dedent(
    """
    import sys, time
    from relay_shell.audit import AuditLogger

    path, start, count, name = sys.argv[1], float(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
    log = AuditLogger(path, chain=True)
    while time.time() < start:
        time.sleep(0.001)
    for i in range(count):
        log.record(tool=name, args={"i": i}, output="x", exit_code=0, tier=0)
    """
)


def _run_writers(path: Path, writers: int, records: int) -> None:
    import time

    start = time.time() + 1.0  # a common start so the writers really interleave
    procs = [
        subprocess.Popen(
            [sys.executable, "-c", _WRITER, str(path), str(start), str(records), f"w{n}"]
        )
        for n in range(writers)
    ]
    for proc in procs:
        assert proc.wait(timeout=120) == 0


def test_concurrent_processes_keep_one_chain(tmp_path: Path) -> None:
    log = tmp_path / "audit.jsonl"
    _run_writers(log, writers=4, records=150)
    result = verify_chain(str(log))
    assert result.ok, result.reason
    assert result.records == 600
    assert result.anchored
    tools = [json.loads(line)["tool"] for line in log.read_text().splitlines()]
    assert len(set(tools)) == 4  # every writer is in the one chain


def test_a_restarted_process_continues_another_writers_chain(tmp_path: Path) -> None:
    log = tmp_path / "audit.jsonl"
    first = AuditLogger(str(log), chain=True)
    second = AuditLogger(str(log), chain=True)  # opened while `first` is live
    first.record(tool="a", args={}, output="", exit_code=0, tier=0)
    second.record(tool="b", args={}, output="", exit_code=0, tier=0)
    first.record(tool="a", args={}, output="", exit_code=0, tier=0)
    result = verify_chain(str(log))
    assert result.ok, result.reason
    assert result.records == 3
    seqs = [json.loads(line)["seq"] for line in log.read_text().splitlines()]
    assert seqs == [0, 1, 2]


def test_lock_file_is_private_and_beside_the_log(tmp_path: Path) -> None:
    log = tmp_path / "audit.jsonl"
    AuditLogger(str(log), chain=True).record(tool="t", args={}, output="", exit_code=0, tier=0)
    lock = tmp_path / ".audit.jsonl.lock"
    assert lock.is_file()
    assert lock.stat().st_mode & 0o777 == 0o600


def test_unchained_logger_takes_no_lock(tmp_path: Path) -> None:
    log = tmp_path / "audit.jsonl"
    AuditLogger(str(log)).record(tool="t", args={}, output="", exit_code=0, tier=0)
    assert not (tmp_path / ".audit.jsonl.lock").exists()


def test_unopenable_lock_keeps_logging(tmp_path: Path) -> None:
    # The lock path is a directory: the logger cannot take it, keeps the
    # single-process behaviour and still writes a valid chain.
    log = tmp_path / "audit.jsonl"
    (tmp_path / ".audit.jsonl.lock").mkdir()
    logger = AuditLogger(str(log), chain=True)
    assert logger.chain_lock is False
    assert not logger.degraded
    logger.record(tool="t", args={}, output="", exit_code=0, tier=0)
    logger.record(tool="t", args={}, output="", exit_code=0, tier=0)
    assert verify_chain(str(log)).ok


def test_symlinked_lock_is_not_followed(tmp_path: Path) -> None:
    log = tmp_path / "audit.jsonl"
    target = tmp_path / "elsewhere"
    target.write_text("keep")
    (tmp_path / ".audit.jsonl.lock").symlink_to(target)
    logger = AuditLogger(str(log), chain=True)
    assert logger.chain_lock is False
    logger.record(tool="t", args={}, output="", exit_code=0, tier=0)
    assert target.read_text() == "keep"


@pytest.mark.parametrize("rotate", ["create", "copytruncate"])
def test_rotation_between_writers_keeps_the_chain_continuous(tmp_path: Path, rotate: str) -> None:
    log = tmp_path / "audit.jsonl"
    a = AuditLogger(str(log), chain=True)
    b = AuditLogger(str(log), chain=True)
    a.record(tool="a", args={}, output="", exit_code=0, tier=0)
    b.record(tool="b", args={}, output="", exit_code=0, tier=0)
    rotated = tmp_path / "audit.jsonl.1"
    if rotate == "create":
        log.rename(rotated)
        log.touch()
    else:
        rotated.write_text(log.read_text())
        log.write_text("")
    a.record(tool="a", args={}, output="", exit_code=0, tier=0)
    b.record(tool="b", args={}, output="", exit_code=0, tier=0)
    old = [json.loads(x) for x in rotated.read_text().splitlines()]
    new = [json.loads(x) for x in log.read_text().splitlines()]
    assert [r["seq"] for r in old + new] == [0, 1, 2, 3]
    assert new[0]["prev"] == old[-1]["chain"]
    assert verify_chain(str(log)).ok  # a valid segment continuing the rotated file


def test_lock_file_never_matches_the_audit_glob(tmp_path: Path) -> None:
    # The evidence shipper and verifier take `audit.jsonl*`, and restart recovery
    # scans rotated siblings: the lock must be none of those.
    log = tmp_path / "audit.jsonl"
    AuditLogger(str(log), chain=True).record(tool="t", args={}, output="", exit_code=0, tier=0)
    assert [p.name for p in tmp_path.glob("audit.jsonl*")] == ["audit.jsonl"]
    assert (tmp_path / ".audit.jsonl.lock").is_file()
