"""Bounded execution lane for run-to-completion calls (ADR 0017)."""

from __future__ import annotations

import asyncio
import threading
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from helpers import audit_lines, text
from relay_shell import shelltools
from relay_shell.config import Settings
from relay_shell.lanes import EXECUTION_LANE_TOOLS, ExecutionLane, LaneFull
from relay_shell.metrics import (
    EXECUTION_IN_FLIGHT,
    EXECUTION_QUEUED,
    EXECUTION_QUEUED_TOTAL,
)
from relay_shell.server import build_server
from relay_shell.sessions import LocalPtyTransport
from relay_shell.util import sha256_hex

# --- the lane on its own ---------------------------------------------------


def test_limit_must_be_positive() -> None:
    with pytest.raises(ValueError):
        ExecutionLane(0, 4)
    with pytest.raises(ValueError):
        ExecutionLane(1, -1)


async def test_free_slot_is_taken_without_waiting() -> None:
    lane = ExecutionLane(2, 4)
    assert await lane.acquire() == 0.0
    assert lane.snapshot() == {
        "limit": 2,
        "max_queued": 4,
        "in_flight": 1,
        "queued": 0,
        "queued_total": 0,
        "refused_total": 0,
        "queue_wait_max_s": 0.0,
    }
    lane.release()
    assert lane.in_flight == 0


async def test_waiters_are_admitted_in_arrival_order() -> None:
    lane = ExecutionLane(1, 4)
    await lane.acquire()
    order: list[int] = []

    async def waiter(n: int) -> None:
        await lane.acquire()
        order.append(n)
        lane.release()

    tasks = [asyncio.create_task(waiter(n)) for n in range(3)]
    await asyncio.sleep(0.01)
    assert lane.queued == 3 and lane.queued_total == 3
    lane.release()
    await asyncio.gather(*tasks)
    assert order == [0, 1, 2]
    assert lane.in_flight == 0 and lane.queued == 0
    assert lane.queue_wait_max_s > 0


async def test_cancelled_waiter_takes_no_slot() -> None:
    lane = ExecutionLane(1, 4)
    await lane.acquire()
    arrivals: list[int] = []
    waiting = asyncio.create_task(lane.acquire(on_wait=lambda: arrivals.append(1)))
    await asyncio.sleep(0.01)
    assert lane.queued == 1
    # A waiter is counted when it joins the queue, before it is admitted or cancelled.
    assert arrivals == [1]
    waiting.cancel()
    with pytest.raises(asyncio.CancelledError):
        await waiting
    assert lane.queued == 0 and lane.in_flight == 1 and lane.queued_total == 1
    lane.release()
    # The slot the cancelled waiter would have had is free again.
    assert await lane.acquire() == 0.0
    lane.release()


async def test_queue_is_bounded() -> None:
    lane = ExecutionLane(1, 1)
    await lane.acquire()
    waiting = asyncio.create_task(lane.acquire())
    await asyncio.sleep(0.01)
    assert lane.queued == 1
    # A call that would join a full queue is refused at once and never counted as queued.
    arrivals: list[int] = []
    with pytest.raises(LaneFull):
        await lane.acquire(on_wait=lambda: arrivals.append(1))
    assert arrivals == [] and lane.refused_total == 1
    assert lane.queued == 1 and lane.queued_total == 1
    lane.release()
    await waiting
    lane.release()
    assert lane.in_flight == 0 and lane.queued == 0


async def test_zero_queue_bound_never_waits() -> None:
    lane = ExecutionLane(1, 0)
    assert await lane.acquire() == 0.0
    with pytest.raises(LaneFull):
        await lane.acquire()
    lane.release()
    assert await lane.acquire() == 0.0
    lane.release()


def test_release_without_acquire_is_refused() -> None:
    with pytest.raises(RuntimeError):
        ExecutionLane(1, 4).release()


# --- which tools are in the lane -------------------------------------------


async def test_lane_membership_is_pinned(settings: Settings) -> None:
    mcp = build_server(settings)
    registered = {t.name for t in await mcp.list_tools()}
    assert registered >= EXECUTION_LANE_TOOLS
    assert {
        "shell_exec",
        "shell_script",
        "ssh_exec",
        "ssh_fanout",
        "ssh_check",
        "ssh_keyscan",
        "ssh_upload",
        "ssh_download",
    } == EXECUTION_LANE_TOOLS
    # The operator's way to see and stop work is never behind the lane.
    for tool in (
        "session_kill",
        "session_list",
        "session_recv",
        "server_info",
        "audit_tail",
        "operation_confirm",
        "ssh_forward_close",
    ):
        assert tool not in EXECUTION_LANE_TOOLS


# --- the lane inside the server --------------------------------------------


async def _wait_for(predicate: object, timeout: float = 5.0) -> None:
    deadline = asyncio.get_running_loop().time() + timeout
    while not predicate():  # type: ignore[operator]
        if asyncio.get_running_loop().time() > deadline:
            raise AssertionError("condition not reached")
        await asyncio.sleep(0.01)


async def test_over_limit_calls_wait_and_control_tools_do_not(
    settings: Settings,
) -> None:
    mcp = build_server(settings.model_copy(update={"max_concurrent_calls": 1}))
    lane = mcp.relay.lane  # type: ignore[attr-defined]
    first = asyncio.create_task(mcp.call_tool("shell_exec", {"command": "sleep 1; echo one"}))
    await _wait_for(lambda: lane.in_flight == 1)
    second = asyncio.create_task(mcp.call_tool("shell_exec", {"command": "echo two"}))
    await _wait_for(lambda: lane.queued == 1)

    # Control-lane tools answer while the lane is full.
    info = await asyncio.wait_for(mcp.call_tool("server_info", {}), timeout=0.5)
    assert '"in_flight": 1' in text(info.content) and '"queued": 1' in text(info.content)
    assert '"max_concurrent_calls": 1' in text(info.content)
    assert '"max_queued_calls": 64' in text(info.content)
    listed = await asyncio.wait_for(mcp.call_tool("session_list", {}), timeout=0.5)
    assert listed.is_error is False

    one, two = await asyncio.gather(first, second)
    assert text(one.content) == "[exit 0]\none\n"
    assert text(two.content) == "[exit 0]\ntwo\n"
    assert lane.in_flight == 0 and lane.queued == 0 and lane.queued_total == 1

    exposition = mcp.relay.metrics.render()  # type: ignore[attr-defined]
    assert f"{EXECUTION_QUEUED_TOTAL} 1" in exposition
    assert f"{EXECUTION_IN_FLIGHT} 0.0" in exposition
    assert f"{EXECUTION_QUEUED} 0.0" in exposition


async def test_refusals_never_wait_for_a_slot(settings: Settings) -> None:
    cfg = settings.model_copy(
        update={"max_concurrent_calls": 1, "policy_deny": "relay-forbidden-word"}
    )
    mcp = build_server(cfg)
    lane = mcp.relay.lane  # type: ignore[attr-defined]
    busy = asyncio.create_task(mcp.call_tool("shell_exec", {"command": "sleep 1"}))
    await _wait_for(lambda: lane.in_flight == 1)
    denied = await asyncio.wait_for(
        mcp.call_tool("shell_exec", {"command": "echo relay-forbidden-word"}), timeout=0.5
    )
    assert text(denied.content).startswith("[DENIED ") and denied.is_error is True
    assert lane.queued_total == 0
    await busy


@pytest.mark.parametrize("offload", [False, True])
async def test_cancel_while_queued_is_audited_as_never_started(
    settings: Settings, tmp_path: Path, offload: bool
) -> None:
    cfg = settings.model_copy(
        update={"max_concurrent_calls": 1, "audit_intent": True, "audit_offload": offload}
    )
    mcp = build_server(cfg)
    lane = mcp.relay.lane  # type: ignore[attr-defined]
    marker = tmp_path / "must-not-exist"
    busy = asyncio.create_task(mcp.call_tool("shell_exec", {"command": "sleep 1"}))
    await _wait_for(lambda: lane.in_flight == 1)
    queued = asyncio.create_task(mcp.call_tool("shell_exec", {"command": f"touch {marker}"}))
    await _wait_for(lambda: lane.queued == 1)
    queued.cancel()
    with pytest.raises(asyncio.CancelledError):
        await queued
    await busy
    assert not marker.exists()
    assert lane.in_flight == 0 and lane.queued == 0

    records = [r for r in audit_lines(Path(cfg.audit_path)) if r["tool"] == "shell_exec"]
    touched = [r for r in records if "must-not-exist" in r["args"]["command"]]
    # One record, marked as never started: no write-ahead intent, no completion.
    assert [r.get("action") for r in touched] == ["cancelled_queued"]
    assert touched[0]["output_sha256"] == sha256_hex(
        "[CANCELLED - not started: queued for an execution slot]"
    )
    counters = mcp.relay.metrics.snapshot_counters()  # type: ignore[attr-defined]
    outcomes = {dict(k)["outcome"] for k in counters["relay_shell_tool_calls_total"]}
    assert "cancelled_queued" in outcomes


async def test_call_past_the_queue_bound_is_refused_and_audited(
    settings: Settings, tmp_path: Path
) -> None:
    cfg = settings.model_copy(
        update={"max_concurrent_calls": 1, "max_queued_calls": 0, "audit_intent": True}
    )
    mcp = build_server(cfg)
    lane = mcp.relay.lane  # type: ignore[attr-defined]
    marker = tmp_path / "must-not-exist"
    busy = asyncio.create_task(mcp.call_tool("shell_exec", {"command": "sleep 1"}))
    await _wait_for(lambda: lane.in_flight == 1)
    refused = await asyncio.wait_for(
        mcp.call_tool("shell_exec", {"command": f"touch {marker}"}), timeout=0.5
    )
    expected = (
        "[REFUSED - not started: every execution slot is busy and 0 calls already wait "
        "(RELAY_SHELL_MAX_QUEUED_CALLS); retry later]"
    )
    assert text(refused.content) == expected and refused.is_error is True
    await busy
    assert not marker.exists()
    assert lane.queued_total == 0 and lane.refused_total == 1

    records = [r for r in audit_lines(Path(cfg.audit_path)) if r["tool"] == "shell_exec"]
    touched = [r for r in records if "must-not-exist" in r["args"]["command"]]
    # One record, marked as never started: no write-ahead intent, no completion.
    assert [r.get("action") for r in touched] == ["queue_full"]
    assert touched[0]["output_sha256"] == sha256_hex(expected)
    counters = mcp.relay.metrics.snapshot_counters()  # type: ignore[attr-defined]
    outcomes = {dict(k)["outcome"] for k in counters["relay_shell_tool_calls_total"]}
    assert "queue_full" in outcomes


async def test_cancelled_waiters_are_counted_as_queued(settings: Settings) -> None:
    mcp = build_server(settings.model_copy(update={"max_concurrent_calls": 1}))
    lane = mcp.relay.lane  # type: ignore[attr-defined]
    busy = asyncio.create_task(mcp.call_tool("shell_exec", {"command": "sleep 1"}))
    await _wait_for(lambda: lane.in_flight == 1)
    queued = asyncio.create_task(mcp.call_tool("shell_exec", {"command": "true"}))
    await _wait_for(lambda: lane.queued == 1)
    queued.cancel()
    with pytest.raises(asyncio.CancelledError):
        await queued
    await busy
    # The Prometheus counter and server_info agree: the cancelled waiter joined the queue.
    exposition = mcp.relay.metrics.render()  # type: ignore[attr-defined]
    assert lane.queued_total == 1
    assert f"{EXECUTION_QUEUED_TOTAL} 1" in exposition


async def test_slot_is_released_when_the_work_fails(settings: Settings) -> None:
    mcp = build_server(settings.model_copy(update={"max_concurrent_calls": 1}))
    lane = mcp.relay.lane  # type: ignore[attr-defined]
    failed = await mcp.call_tool("shell_exec", {"command": "true", "cwd": "/nonexistent-relay-dir"})
    assert text(failed.content).startswith("[ERROR: ")
    timed_out = await mcp.call_tool("shell_exec", {"command": "sleep 5", "timeout": 1})
    assert text(timed_out.content).startswith("[TIMEOUT after 1s]")
    assert lane.in_flight == 0
    ok = await asyncio.wait_for(mcp.call_tool("shell_exec", {"command": "true"}), timeout=2)
    assert text(ok.content).startswith("[exit 0]")


async def test_slot_is_released_when_the_running_call_is_cancelled(
    settings: Settings,
) -> None:
    mcp = build_server(settings.model_copy(update={"max_concurrent_calls": 1}))
    lane = mcp.relay.lane  # type: ignore[attr-defined]
    running = asyncio.create_task(mcp.call_tool("shell_exec", {"command": "sleep 5"}))
    await _wait_for(lambda: lane.in_flight == 1)
    running.cancel()
    with pytest.raises(asyncio.CancelledError):
        await running
    assert lane.in_flight == 0
    ok = await asyncio.wait_for(mcp.call_tool("shell_exec", {"command": "true"}), timeout=2)
    assert text(ok.content).startswith("[exit 0]")


@pytest.mark.parametrize("tool", ["shell_exec", "shell_spawn"])
async def test_control_and_cancel_during_argument_split(
    settings: Settings, monkeypatch: pytest.MonkeyPatch, tool: str
) -> None:
    mcp = build_server(settings)
    loop = asyncio.get_running_loop()
    started = asyncio.Event()
    release = threading.Event()
    loop_thread = threading.get_ident()
    parser_threads: list[int] = []

    def split(command: str) -> list[str]:
        parser_threads.append(threading.get_ident())
        loop.call_soon_threadsafe(started.set)
        if threading.get_ident() != loop_thread:
            assert release.wait(10)
        return ["echo", "unused"]

    # Replace only the executor's splitter. Admission must run normally.
    monkeypatch.setattr(shelltools, "shlex", SimpleNamespace(split=split))
    spawn = AsyncMock(side_effect=AssertionError("unexpected launch"))
    args: dict[str, object] = {"command": "echo " + "word " * 4000}
    if tool == "shell_exec":
        args["use_shell"] = False
        monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)
    else:
        monkeypatch.setattr(LocalPtyTransport, "spawn", spawn)
    task = asyncio.create_task(mcp.call_tool(tool, args))
    try:
        await asyncio.wait_for(started.wait(), 10)
        assert loop_thread not in parser_threads
        info = await asyncio.wait_for(mcp.call_tool("server_info", {}), 5)
        assert not info.is_error and not task.done()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, 5)
    finally:
        release.set()
        if not task.done():
            task.cancel()
        await asyncio.gather(task, return_exceptions=True)
    spawn.assert_not_called()
    assert mcp.relay.lane.in_flight == 0  # type: ignore[attr-defined]
