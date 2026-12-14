"""Bounded execution lane for run-to-completion calls (ADR 0017)."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from helpers import audit_lines, text
from relay_shell.config import Settings
from relay_shell.lanes import EXECUTION_LANE_TOOLS, ExecutionLane
from relay_shell.metrics import (
    EXECUTION_IN_FLIGHT,
    EXECUTION_QUEUED,
    EXECUTION_QUEUED_TOTAL,
)
from relay_shell.server import build_server
from relay_shell.util import sha256_hex

# --- the lane on its own ---------------------------------------------------


def test_limit_must_be_positive() -> None:
    with pytest.raises(ValueError):
        ExecutionLane(0)


async def test_free_slot_is_taken_without_waiting() -> None:
    lane = ExecutionLane(2)
    assert await lane.acquire() == 0.0
    assert lane.snapshot() == {
        "limit": 2,
        "in_flight": 1,
        "queued": 0,
        "queued_total": 0,
        "queue_wait_max_s": 0.0,
    }
    lane.release()
    assert lane.in_flight == 0


async def test_waiters_are_admitted_in_arrival_order() -> None:
    lane = ExecutionLane(1)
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
    lane = ExecutionLane(1)
    await lane.acquire()
    waiting = asyncio.create_task(lane.acquire())
    await asyncio.sleep(0.01)
    assert lane.queued == 1
    waiting.cancel()
    with pytest.raises(asyncio.CancelledError):
        await waiting
    assert lane.queued == 0 and lane.in_flight == 1
    lane.release()
    # The slot the cancelled waiter would have had is free again.
    assert await lane.acquire() == 0.0
    lane.release()


def test_release_without_acquire_is_refused() -> None:
    with pytest.raises(RuntimeError):
        ExecutionLane(1).release()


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


async def test_cancel_while_queued_is_audited_as_never_started(
    settings: Settings, tmp_path: Path
) -> None:
    cfg = settings.model_copy(update={"max_concurrent_calls": 1, "audit_intent": True})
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
