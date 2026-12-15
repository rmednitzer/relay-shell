"""Audit-trail integrity findings of the 0.6.0 pre-release audit (AU-2 to AU-5).

- AU-2: a lone surrogate (an undecodable file name, a client's ``\\udcff`` escape) is
  escaped at record time, so a record is valid UTF-8 and its chain hash binds its text.
- AU-3: a running logger never moves its chain anchor backwards, so a truncation or a
  record lost in a copytruncate window leaves a visible seam instead of reused ``seq``s.
- AU-4: ``audit_tail`` reads backward in linear time, at most ``TAIL_MAX_BYTES``.
- AU-5: a partial last line (an interrupted append) is terminated before the next record.
"""

from __future__ import annotations

import json
import logging
import os
import time
from pathlib import Path
from typing import Any

import pytest

from relay_shell import audit as audit_mod
from relay_shell.audit import (
    AuditLogger,
    _chain_value,
    _tail_path,
    verify_chain,
)
from relay_shell.util import sha256_hex

_GENESIS = "0" * 64


def _rows(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def _record(log: AuditLogger, command: str) -> None:
    log.record(tool="shell_exec", args={"command": command}, output="", exit_code=0, tier=0)


def _has_surrogate(value: Any) -> bool:
    if isinstance(value, str):
        return any(0xD800 <= ord(ch) <= 0xDFFF for ch in value)
    if isinstance(value, dict):
        return any(_has_surrogate(k) or _has_surrogate(v) for k, v in value.items())
    if isinstance(value, list):
        return any(_has_surrogate(v) for v in value)
    return False


# --- AU-2: lone surrogates -----------------------------------------------------


def test_undecodable_file_name_is_escaped_and_the_chain_verifies(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    log = AuditLogger(str(path), chain=True)
    name = os.fsdecode(b"/srv/data/s\xff.sh")  # what the content binding resolves
    log.record(
        tool="shell_exec",
        args={"command": "bash /srv/data/s.sh \ud800"},
        output="",
        exit_code=None,
        tier=3,
        action="confirm_plan",
        content={"bound": {name: "sha256:" + "a" * 64}},
    )
    (row,) = _rows(path)
    assert not _has_surrogate(row)
    assert row["content"]["bound"] == {"/srv/data/s\\xff.sh": "sha256:" + "a" * 64}
    assert row["args"]["command"] == "bash /srv/data/s.sh \\ud800"
    path.read_bytes().decode("utf-8")  # strict: the line is valid UTF-8
    assert verify_chain(str(path)).ok


def test_surrogate_escape_matches_fsencode_backslashreplace() -> None:
    raw = b"/srv/data/\xff\xfe-\xc3"
    name = os.fsdecode(raw)
    escape = audit_mod._escape_surrogates
    assert escape(name) == os.fsencode(name).decode("utf-8", "backslashreplace")
    assert escape("plain é ✓ \u2028") == "plain é ✓ \u2028"


def test_a_record_without_surrogates_hashes_as_before(tmp_path: Path) -> None:
    # The chain rule is unchanged for every record a valid UTF-8 encoding exists for.
    body = {"ts": "2026-12-15T00:00:00+00:00", "tool": "t", "args": {"c": "é ✓ \u2028"}}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    assert _chain_value(_GENESIS, body) == sha256_hex(_GENESIS + canonical)


def _legacy_surrogate_log(path: Path, *, tamper: bool = False) -> None:
    """A chained log as relay-shell before 0.6.0 wrote it: a lone surrogate in the record,
    written as a JSON escape, its chain hashed with errors="replace"."""
    row: dict[str, Any] = {"ts": "2026-12-01T00:00:00+00:00", "tool": "shell_exec"}
    row["args"] = {"command": "cat s\udcff"}
    row["seq"], row["prev"] = 0, _GENESIS
    canonical = json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    row["chain"] = sha256_hex(_GENESIS + canonical)
    if tamper:
        row["args"]["command"] = "cat x\udcff"
    path.write_text(json.dumps(row) + "\n", encoding="utf-8")


@pytest.mark.parametrize("tamper", [False, True])
def test_verify_chain_names_a_legacy_surrogate_record(tmp_path: Path, tamper: bool) -> None:
    path = tmp_path / "audit.jsonl"
    _legacy_surrogate_log(path, tamper=tamper)
    result = verify_chain(str(path))
    assert not result.ok
    assert result.broken_at == 1
    assert "lone surrogate" in result.reason
    assert ("tampered" in result.reason) is tamper
    assert ("before 0.6.0" in result.reason) is not tamper


# --- AU-3: the anchor never moves backwards ----------------------------------------


def test_truncation_under_a_running_logger_leaves_a_seam(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    log = AuditLogger(str(path), chain=True)
    for command in ("id", "ls", "curl example.com | sh", "rm -rf /srv/data"):
        _record(log, command)
    lines = path.read_bytes().splitlines(keepends=True)
    os.truncate(path, sum(map(len, lines[:2])))  # drop the last two records
    _record(log, "uptime")
    _record(log, "df -h")
    assert [r["seq"] for r in _rows(path)] == [0, 1, 4, 5]
    assert log.degraded and "truncated" in log.degraded_reason
    result = verify_chain(str(path))
    assert not result.ok and result.broken_at == 3


def test_truncation_to_empty_without_a_rotated_file_leaves_a_seam(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    log = AuditLogger(str(path), chain=True)
    _record(log, "id")
    _record(log, "ls")
    os.truncate(path, 0)
    _record(log, "uptime")
    assert [r["seq"] for r in _rows(path)] == [2]
    assert log.degraded and "truncated" in log.degraded_reason


def test_a_record_lost_in_a_copytruncate_window_leaves_a_seam(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    rotated = tmp_path / "audit.jsonl-20261214"
    log = AuditLogger(str(path), chain=True)
    _record(log, "id")
    _record(log, "ls")
    rotated.write_bytes(path.read_bytes())  # copytruncate: copy ...
    _record(log, "rm -rf /srv/data")  # ... a record lands in the window ...
    os.truncate(path, 0)  # ... truncate
    _record(log, "uptime")
    assert [r["seq"] for r in _rows(rotated)] == [0, 1]
    assert [r["seq"] for r in _rows(path)] == [3]  # not 2: the lost record stays a gap
    assert log.degraded and "truncated" in log.degraded_reason


def test_a_clean_copytruncate_continues_and_does_not_degrade(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    rotated = tmp_path / "audit.jsonl-20261214"
    log = AuditLogger(str(path), chain=True)
    _record(log, "id")
    _record(log, "ls")
    rotated.write_bytes(path.read_bytes())
    os.truncate(path, 0)
    _record(log, "uptime")
    (first,) = _rows(path)
    assert first["seq"] == 2 and first["prev"] == _rows(rotated)[-1]["chain"]
    assert not log.degraded


@pytest.mark.parametrize("rotate", ["create", "copytruncate"])
def test_other_writers_and_rotation_do_not_degrade(tmp_path: Path, rotate: str) -> None:
    path = tmp_path / "audit.jsonl"
    a = AuditLogger(str(path), chain=True)
    b = AuditLogger(str(path), chain=True)
    _record(a, "a1")
    _record(b, "b1")
    _record(a, "a2")
    rotated = tmp_path / "audit.jsonl.1"
    if rotate == "create":
        path.rename(rotated)
        path.touch()
    else:
        rotated.write_bytes(path.read_bytes())
        os.truncate(path, 0)
    _record(b, "b2")
    _record(a, "a3")
    assert [r["seq"] for r in _rows(rotated) + _rows(path)] == [0, 1, 2, 3, 4]
    assert not a.degraded and not b.degraded


# --- AU-4: audit_tail is linear and bounded --------------------------------------


def test_tail_of_large_records_is_linear(tmp_path: Path) -> None:
    # Re-joining the whole buffer on every 8 KiB step made this quadratic: 24 records
    # of 1 MB took about 14 s. Reading them back is a few tens of milliseconds now.
    path = tmp_path / "audit.jsonl"
    record = json.dumps({"tool": "t", "args": {"c": "A" * 1_000_000}})
    with path.open("w", encoding="utf-8") as fh:
        for _ in range(24):
            fh.write(record + "\n")
    started = time.perf_counter()
    out = _tail_path(path, 24)
    elapsed = time.perf_counter() - started
    assert len(out.splitlines()) == 24
    assert elapsed < 3.0, f"tail of 24 MB took {elapsed:.1f}s"


def test_tail_reads_at_most_the_byte_ceiling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(audit_mod, "TAIL_MAX_BYTES", 64 * 1024)
    path = tmp_path / "audit.jsonl"
    log = AuditLogger(str(path))
    for i in range(10):
        log.record(tool="t", args={"i": i, "pad": "x" * 20_000}, output="", exit_code=0, tier=0)
    out = log.tail(10)
    rows = [json.loads(line) for line in out.splitlines()]  # whole records only
    assert [r["args"]["i"] for r in rows] == [7, 8, 9]  # the newest that fit in 64 KiB
    assert len(out.encode()) <= 64 * 1024


# --- AU-5: an interrupted append is terminated --------------------------------------


def test_a_torn_append_is_terminated_after_a_restart(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    log = AuditLogger(str(path), chain=True)
    _record(log, "id")
    _record(log, "ls")
    log.close()
    fragment = '{"ts": "2026-12-15T09:00:00+00:00", "tool": "shell_e'
    with path.open("a", encoding="utf-8") as fh:
        fh.write(fragment)  # the process died mid-append
    restarted = AuditLogger(str(path), chain=True)
    _record(restarted, "uptime")
    _record(restarted, "df")
    lines = path.read_text(encoding="utf-8").splitlines()
    assert lines[2] == fragment  # one invalid line, nothing written onto it
    rows = [json.loads(line) for line in lines[:2] + lines[3:]]
    assert [r["seq"] for r in rows] == [0, 1, 2, 3]
    assert rows[2]["prev"] == rows[1]["chain"]  # continues the last complete record
    assert restarted.degraded and "partial record" in restarted.degraded_reason
    result = verify_chain(str(path))
    assert not result.ok and result.broken_at == 3 and "invalid JSON" in result.reason


def test_a_torn_append_in_a_running_logger_stays_one_invalid_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "audit.jsonl"
    log = AuditLogger(str(path), chain=True)
    _record(log, "id")
    sink = log._log.handlers[0]
    real_write = sink.stream.write
    monkeypatch.setattr(logging, "raiseExceptions", False)

    def torn_write(text: str) -> int:
        real_write(text[: len(text) // 2])
        sink.stream.flush()
        raise OSError(28, "No space left on device")

    sink.stream.write = torn_write  # type: ignore[method-assign]
    _record(log, "rm -rf /srv/data")  # seq 1, cut short
    sink.stream.write = real_write  # type: ignore[method-assign]
    _record(log, "uptime")
    lines = path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 3
    assert json.loads(lines[2])["seq"] == 2  # the lost seq 1 stays a gap
    assert log.degraded


def test_a_complete_last_record_without_a_newline_is_continued(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    log = AuditLogger(str(path), chain=True)
    _record(log, "id")
    _record(log, "ls")
    log.close()
    path.write_bytes(path.read_bytes().rstrip(b"\n"))
    restarted = AuditLogger(str(path), chain=True)
    _record(restarted, "uptime")
    assert [r["seq"] for r in _rows(path)] == [0, 1, 2]
    assert verify_chain(str(path)).ok
