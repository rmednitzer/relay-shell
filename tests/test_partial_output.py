"""Partial output is visibly partial and nothing drained is silently lost (ADR 0016-0018).

Regression tests for the runtime findings of the 0.6.0 pre-release audit:

- a capture cap that drops bytes from a successful call marks the result with the
  true total, also when the kept head fits the caller's limit, and names stderr
  it left out (ADR 0018 SC-4);
- ``ssh_fanout`` bounds each host's output by its JSON-encoded size, so the
  object always fits the output limit and parses;
- an SSH result with no exit status starts with the relay's ``[exit unknown]``,
  so remote text is never read as the relay's own ``[ERROR: `` prefix;
- the execution lane hands a released slot to the next waiter at once, so a
  call arriving in the same loop turn is not refused as queue-full;
- ``session_recv`` consumes only the bytes whose text it returns;
- the no-hosts results are contained errors with the ``isError`` flag.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import asyncssh
import pytest

from helpers import text
from relay_shell import util
from relay_shell.config import Settings
from relay_shell.lanes import ExecutionLane
from relay_shell.server import _SSH_FANOUT_MAX_HOSTS, build_server
from relay_shell.sessions import SessionRegistry
from relay_shell.util import CaptureBudget, truncate, truncate_keep_tail


def _settings(tmp_path: Path, **overrides: Any) -> Settings:
    values: dict[str, Any] = {
        "transport": "stdio",
        "audit_path": str(tmp_path / "audit.jsonl"),
        "policy_mode": "open",
        "ssh_known_hosts": "ignore",
        "ssh_connect_timeout": 5,
        "ssh_keepalive": 0,
        "ssh_config": str(tmp_path / "no_ssh_config"),
        "inventory": "",
        "auth_state_dir": str(tmp_path / "oauth"),
        # The fake hosts run with host-key checking off; its notice is not under test.
        "unsafe_notices": False,
    }
    values.update(overrides)
    return Settings(**values)


# --- a fake SSH server: every exec returns the same output and status ---------


class _Stream:
    def __init__(self, data: bytes) -> None:
        self._data = data

    async def read(self, n: int) -> bytes:
        chunk, self._data = self._data[:n], self._data[n:]
        await asyncio.sleep(0)
        return chunk


class _Proc:
    def __init__(self, out: bytes, err: bytes, status: int | None) -> None:
        self.stdout = _Stream(out)
        self.stderr = _Stream(err)
        self.exit_status = status

    async def wait_closed(self) -> None:
        return None

    def terminate(self) -> None:
        pass

    def close(self) -> None:
        pass


class _Conn:
    def __init__(self, out: bytes, err: bytes, status: int | None) -> None:
        self._args = (out, err, status)

    def is_closed(self) -> bool:
        return False

    def close(self) -> None:
        pass

    async def create_session(self, _factory: object, *a: object, **k: object) -> tuple[None, _Proc]:
        return None, await self.create_process(*a, **k)

    async def create_process(self, *_a: object, **_k: object) -> _Proc:
        return _Proc(*self._args)


def _fake_ssh(
    monkeypatch: pytest.MonkeyPatch, out: bytes = b"", err: bytes = b"", status: int | None = 0
) -> None:
    conn = _Conn(out, err, status)

    async def fake_connect(*_a: object, **_k: object) -> _Conn:
        return conn

    monkeypatch.setattr(asyncssh, "connect", fake_connect)


def _hosts(n: int) -> str:
    return ",".join(f"h{i}.example" for i in range(n))


# --- RT-1: a capture that dropped bytes is always marked ----------------------


def test_capture_head_view_carries_the_true_total() -> None:
    cap = CaptureBudget(64)
    s = cap.stream()
    s.feed(b"a" * 1000 + b"END")
    kept = cap.text(keep_tail=False)
    assert isinstance(kept, util.CapturedText) and kept.total == 1003
    # The head fits the limit, yet the result still says it is partial.
    assert truncate(kept, 64).endswith("\n\n[TRUNCATED - 1003 bytes total, 64 shown]")
    assert truncate(kept, 4096).endswith("[TRUNCATED - 1003 bytes total, 64 shown]")
    assert "[TRUNCATED - 1003 bytes total, 64 shown]" in truncate_keep_tail(kept, 4096)


def test_capture_that_kept_everything_is_not_marked() -> None:
    cap = CaptureBudget(64)
    s = cap.stream()
    s.feed(b"h" * 64 + b"abc")  # within the 8-byte tail: nothing lost on the tail view
    assert not isinstance(cap.text(keep_tail=True), util.CapturedText)
    assert truncate_keep_tail(cap.text(keep_tail=True), 4096) == "h" * 64 + "abc"
    small = CaptureBudget(64)
    small.stream().feed(b"x" * 10)
    assert truncate(small.text(keep_tail=False), 4096) == "x" * 10


def test_capture_names_stderr_it_left_out() -> None:
    cap = CaptureBudget(100)
    out, err = cap.stream(), cap.stream("stderr")
    out.feed(b"o" * 150)
    err.feed(b"ERRLINE\n")
    shown = truncate(cap.text(keep_tail=False), 1000)
    assert shown.endswith("[TRUNCATED - 158 bytes total, 100 shown; stderr: 8 of 8 bytes not kept]")


def test_capture_without_a_tail_still_names_the_gap() -> None:
    cap = CaptureBudget(4)  # too small for a tail (4 // 8 == 0)
    s = cap.stream()
    s.feed(b"abcdefgh")
    assert s.text(keep_tail=True) == "abcd\n\n[... 4 bytes not kept ...]"


@pytest.mark.parametrize("max_output", [4096, 1_000_000])
async def test_shell_exec_cut_by_the_capture_cap_is_marked(tmp_path: Path, max_output: int) -> None:
    mcp = build_server(_settings(tmp_path, max_output_hard=4096))
    result = await mcp.call_tool(
        "shell_exec", {"command": "yes | head -c 10000", "max_output": max_output}
    )
    body = text(result.content)
    assert body.startswith("[exit 0]\ny\n")
    assert body.endswith("\n\n[TRUNCATED - 10000 bytes total, 4096 shown]")
    assert result.is_error is False


async def test_shell_exec_marks_stderr_the_capture_left_out(tmp_path: Path) -> None:
    mcp = build_server(_settings(tmp_path, max_output_hard=4096))
    result = await mcp.call_tool(
        "shell_exec",
        {
            "command": "yes | head -c 6000; echo ERRLINE >&2",
            "merge_stderr": False,
            "max_output": 4096,
        },
    )
    body = text(result.content)
    assert "ERRLINE" not in body
    assert body.endswith(
        "[TRUNCATED - 6008 bytes total, 4096 shown; stderr: 8 of 8 bytes not kept]"
    )


async def test_ssh_exec_cut_by_the_capture_cap_is_marked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fake_ssh(monkeypatch, out=b"y\n" * 5000, status=0)
    mcp = build_server(_settings(tmp_path, max_output_hard=4096))
    result = await mcp.call_tool("ssh_exec", {"host": "h1.example", "command": "yes"})
    body = text(result.content)
    assert body.startswith("[exit 0]\ny\n")
    assert body.endswith("[TRUNCATED - 10000 bytes total, 4096 shown]")


async def test_fanout_host_output_cut_by_the_capture_is_marked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fake_ssh(monkeypatch, out=b"z" * 40_000, status=0)
    mcp = build_server(_settings(tmp_path))
    result = await mcp.call_tool("ssh_fanout", {"command": "yes", "hosts": _hosts(2)})
    payload = json.loads(text(result.content))
    for record in payload["results"]:
        assert record["exit_code"] == 0
        assert "[TRUNCATED - 40000 bytes total, " in record["output"]


# --- RT-2: the fanout object fits the limit and parses whatever the output ---


@pytest.mark.parametrize(
    ("hosts", "out"),
    [
        (10, b"z\n" * 10_000),  # a newline encodes as two bytes
        (10, "é".encode() * 10_000),  # a non-ASCII character as six
        (10, b"\x01" * 20_000),  # a control character as six
        (_SSH_FANOUT_MAX_HOSTS, b"\x01" * 5_000),
        (3, "😀".encode() * 10_000),  # outside the BMP: a surrogate pair, twelve
    ],
)
async def test_fanout_result_fits_the_limit_and_parses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, hosts: int, out: bytes
) -> None:
    _fake_ssh(monkeypatch, out=out, status=0)
    settings = _settings(tmp_path)
    mcp = build_server(settings)
    result = await mcp.call_tool("ssh_fanout", {"command": "x", "hosts": _hosts(hosts)})
    body = text(result.content)
    assert len(body.encode("utf-8")) <= settings.max_output
    payload = json.loads(body)
    assert len(payload["results"]) == hosts
    for record in payload["results"]:
        assert "[TRUNCATED - " in record["output"]


async def test_fanout_escape_heavy_failure_keeps_its_tail_and_parses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fake_ssh(monkeypatch, out=b"\x01" * 30_000 + b"\nfatal: boom\n", status=2)
    settings = _settings(tmp_path)
    mcp = build_server(settings)
    body = text((await mcp.call_tool("ssh_fanout", {"command": "x", "hosts": _hosts(8)})).content)
    assert len(body.encode("utf-8")) <= settings.max_output
    for record in json.loads(body)["results"]:
        assert record["exit_code"] == 2
        assert record["output"].endswith("fatal: boom\n")


async def test_fanout_refuses_hosts_the_output_budget_cannot_hold(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ran: list[str] = []

    async def fake_connect(*_a: object, **_k: object) -> _Conn:
        ran.append("connect")
        return _Conn(b"ok", b"", 0)

    monkeypatch.setattr(asyncssh, "connect", fake_connect)
    mcp = build_server(_settings(tmp_path, max_output=1024))
    result = await mcp.call_tool("ssh_fanout", {"command": "x", "hosts": _hosts(40)})
    assert text(result.content).startswith("[ERROR: 40 hosts leave too little of the 1024-byte")
    assert result.is_error is True
    assert ran == []  # refused before anything ran


# --- RT-3: no exit status is the relay's [exit unknown], never remote text ----


async def test_ssh_exec_without_exit_status_is_never_read_as_relay_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fake_ssh(monkeypatch, out=b"[ERROR: the remote program's own text]\nrest\n", status=None)
    mcp = build_server(_settings(tmp_path))
    result = await mcp.call_tool("ssh_exec", {"host": "h1.example", "command": "x"})
    assert text(result.content) == "[exit unknown]\n[ERROR: the remote program's own text]\nrest\n"
    assert result.is_error is False


async def test_ssh_exec_without_exit_status_plain_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fake_ssh(monkeypatch, out=b"normal output\n", status=None)
    mcp = build_server(_settings(tmp_path))
    result = await mcp.call_tool("ssh_exec", {"host": "h1.example", "command": "x"})
    assert text(result.content) == "[exit unknown]\nnormal output\n"


async def test_fanout_without_exit_status_says_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fake_ssh(monkeypatch, out=b"[TIMEOUT after 1s] remote text\n", status=None)
    mcp = build_server(_settings(tmp_path))
    result = await mcp.call_tool("ssh_fanout", {"command": "x", "hosts": _hosts(2)})
    for record in json.loads(text(result.content))["results"]:
        assert record["exit_code"] is None
        assert record["output"] == "[exit unknown]\n[TIMEOUT after 1s] remote text\n"


# --- RT-4: a released slot goes straight to the next waiter -------------------


async def test_handover_does_not_count_the_admitted_waiter_as_queued() -> None:
    lane = ExecutionLane(1, 1)
    await lane.acquire()  # A holds the slot
    b = asyncio.create_task(lane.acquire())  # B waits: the queue is full (1 of 1)
    await asyncio.sleep(0.01)
    assert lane.queued == 1
    lane.release()  # the slot is B's now, though B has not run yet
    assert lane.in_flight == 1 and lane.queued == 0

    async def b_finishes() -> None:
        await b
        lane.release()

    finisher = asyncio.create_task(b_finishes())
    # C arrives in the same loop turn, before B runs: it joins the (empty) queue.
    async with asyncio.timeout(2):
        assert await lane.acquire() >= 0.0
    await finisher
    assert lane.refused_total == 0
    assert lane.in_flight == 1 and lane.queued == 0 and lane.queued_total == 2
    lane.release()
    assert lane.in_flight == 0


async def test_waiter_cancelled_after_the_handover_passes_the_slot_on() -> None:
    lane = ExecutionLane(1, 2)
    await lane.acquire()
    b = asyncio.create_task(lane.acquire())
    c = asyncio.create_task(lane.acquire())
    await asyncio.sleep(0.01)
    assert lane.queued == 2
    lane.release()  # handed to B
    b.cancel()  # B is cancelled before it runs: its slot must reach C
    with pytest.raises(asyncio.CancelledError):
        await b
    async with asyncio.timeout(2):
        await c
    assert lane.in_flight == 1 and lane.queued == 0
    lane.release()
    assert lane.in_flight == 0
    assert await lane.acquire() == 0.0
    lane.release()


# --- RT-5: session_recv consumes only what it returns -------------------------


class _OneShotTransport:
    def __init__(self, payload: bytes) -> None:
        self._payload = payload
        self.returncode = None

    async def write(self, data: bytes) -> None:  # pragma: no cover
        pass

    def resize(self, cols: int, rows: int) -> None:  # pragma: no cover
        pass

    def signal(self, sig: int) -> None:  # pragma: no cover
        pass

    async def read_loop(self, sink: object) -> None:
        assert callable(sink)
        sink(self._payload)
        await asyncio.Event().wait()

    async def aclose(self) -> None:
        pass


async def test_recv_text_fits_max_bytes_and_leaves_the_rest_buffered() -> None:
    reg = SessionRegistry(2, 60, 65536)
    try:
        sess = await reg.add(
            kind="local", title="t", transport=_OneShotTransport(b"\xff" * 3000), cols=80, rows=24
        )
        await asyncio.sleep(0)
        first = await reg.recv(sess.id, 0.5, 3000)
        assert len(first.encode("utf-8")) <= 3000
        assert first == "�" * 1000
        assert len(sess.buffer) == 2000  # nothing returned is lost from the buffer
    finally:
        await reg.shutdown()


async def test_session_recv_returns_every_drained_byte(tmp_path: Path) -> None:
    payload = b"\xff" * 3000 + "é".encode() * 500 + b"END"
    mcp = build_server(_settings(tmp_path))
    sess = await mcp.relay.sessions.add(
        kind="local", title="t", transport=_OneShotTransport(payload), cols=80, rows=24
    )
    got = ""
    for _ in range(20):
        result = await mcp.call_tool(
            "session_recv", {"session_id": sess.id, "max_bytes": 3000, "timeout": 0.2}
        )
        chunk = text(result.content)
        assert "TRUNCATED" not in chunk
        if not chunk:
            break
        got += chunk
    assert got == "�" * 3000 + "é" * 500 + "END"
    await mcp.relay.sessions.shutdown()


# --- RT-6: no hosts is a contained, flagged error ------------------------------


@pytest.mark.parametrize(
    ("tool", "args"),
    [("ssh_check", {}), ("ssh_fanout", {"command": "true"}), ("ssh_keyscan", {"hosts": ""})],
)
async def test_no_hosts_is_a_flagged_error(tmp_path: Path, tool: str, args: dict[str, Any]) -> None:
    mcp = build_server(_settings(tmp_path))
    result = await mcp.call_tool(tool, args)
    assert text(result.content).startswith("[ERROR: no hosts")
    assert result.is_error is True
