"""Several relay processes can share one chained audit log (ADR 0019).

Each stdio client starts its own relay-shell process, and all of them append to
the configured `RELAY_SHELL_AUDIT_PATH`. With `RELAY_SHELL_AUDIT_CHAIN=true` each
process used to keep its own `seq` / `prev`, so concurrent writers forked the
chain. The writers now serialize on an advisory lock beside the log and pick up
each other's records before appending.
"""

from __future__ import annotations

import gc
import json
import logging
import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from relay_shell import audit as audit_mod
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


# --- a failed append stays visible (review follow-up) ------------------------


def _fail_next_write(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make the next audit write fail the way a full disk does: the handler reports it."""
    original = audit_mod._AuditFileHandler.emit
    state = {"failed": False}

    def emit(self: logging.Handler, record: logging.LogRecord) -> None:
        if not state["failed"]:
            state["failed"] = True
            self.handleError(record)
            return
        original(self, record)  # type: ignore[arg-type]

    monkeypatch.setattr(logging, "raiseExceptions", False)
    monkeypatch.setattr(audit_mod._AuditFileHandler, "emit", emit)


def _append_from_another_process(path: Path) -> None:
    code = (
        "import sys\n"
        "from relay_shell.audit import AuditLogger\n"
        "AuditLogger(sys.argv[1], chain=True).record("
        "tool='other', args={}, output='', exit_code=0, tier=0)\n"
    )
    subprocess.run([sys.executable, "-c", code, str(path)], check=True, timeout=60)


def test_failed_append_is_not_covered_by_another_writer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    log = tmp_path / "audit.jsonl"
    logger = AuditLogger(str(log), chain=True)
    logger.record(tool="a", args={}, output="", exit_code=0, tier=0)  # seq 0
    _fail_next_write(monkeypatch)
    logger.record(tool="a", args={"lost": True}, output="", exit_code=0, tier=0)  # lost
    assert logger.degraded
    _append_from_another_process(log)  # continues from seq 0 on disk: writes seq 1
    logger.record(tool="a", args={}, output="", exit_code=0, tier=0)
    records = [json.loads(x) for x in log.read_text().splitlines()]
    assert [r["tool"] for r in records] == ["a", "other", "a"]
    # The writer that lost a record keeps its anchor: its next record does not chain
    # onto the other writer's, so the verifier reports the break at the loss.
    assert records[2]["prev"] != records[1]["chain"]
    assert not verify_chain(str(log)).ok


def test_failed_append_is_not_covered_by_a_rotation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    log = tmp_path / "audit.jsonl"
    logger = AuditLogger(str(log), chain=True)
    logger.record(tool="a", args={}, output="", exit_code=0, tier=0)  # seq 0
    _fail_next_write(monkeypatch)
    logger.record(tool="a", args={}, output="", exit_code=0, tier=0)  # seq 1, lost
    rotated = tmp_path / "audit.jsonl.1"
    log.rename(rotated)
    log.touch()
    logger.record(tool="a", args={}, output="", exit_code=0, tier=0)
    first = json.loads(log.read_text().splitlines()[0])
    # Not re-anchored on the rotated tail (seq 0): the gap at seq 1 stays visible.
    assert first["seq"] == 2


def test_chain_resyncs_again_after_a_successful_append(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    log = tmp_path / "audit.jsonl"
    logger = AuditLogger(str(log), chain=True)
    _fail_next_write(monkeypatch)
    logger.record(tool="a", args={}, output="", exit_code=0, tier=0)  # seq 0, lost
    logger.record(tool="a", args={}, output="", exit_code=0, tier=0)  # seq 1, written
    _append_from_another_process(log)  # seq 2
    logger.record(tool="a", args={}, output="", exit_code=0, tier=0)
    seqs = [json.loads(x)["seq"] for x in log.read_text().splitlines()]
    # Once a write succeeded, the next append picks up the other writer's record.
    assert seqs == [1, 2, 3]


# --- the lock descriptor is released (review follow-up) ---------------------


def _fds_for(path: Path) -> int:
    count = 0
    for fd in os.listdir("/proc/self/fd"):
        try:
            if os.readlink(f"/proc/self/fd/{fd}") == str(path):
                count += 1
        except OSError:
            continue
    return count


@pytest.mark.skipif(not Path("/proc/self/fd").is_dir(), reason="needs /proc")
def test_discarded_loggers_release_the_lock_descriptor(tmp_path: Path) -> None:
    log = tmp_path / "audit.jsonl"
    lock = tmp_path / ".audit.jsonl.lock"
    live = AuditLogger(str(log), chain=True)
    for _ in range(25):
        AuditLogger(str(log), chain=True)
    gc.collect()
    assert _fds_for(lock) == _fds_for(log) == 1
    del live
    gc.collect()
    assert _fds_for(lock) == _fds_for(log) == 0


@pytest.mark.skipif(not Path("/proc/self/fd").is_dir(), reason="needs /proc")
def test_close_releases_the_lock_descriptor(tmp_path: Path) -> None:
    log = tmp_path / "audit.jsonl"
    lock = tmp_path / ".audit.jsonl.lock"
    logger = AuditLogger(str(log), chain=True)
    assert logger.chain_lock and _fds_for(lock) == 1
    logger.close()
    logger.close()  # idempotent
    assert not logger.chain_lock and _fds_for(lock) == 0
    # Still writes, as a single process without the lock does.
    logger.record(tool="t", args={}, output="", exit_code=0, tier=0)
    assert verify_chain(str(log)).ok
