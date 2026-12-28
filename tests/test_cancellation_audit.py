"""A cancelled call must still be audited and must not leave its command running.

Regression for audit finding H1 (2026-10-04): ``Relay.run`` wrote the audit
record only after ``work()`` returned and caught ``Exception`` (not
``CancelledError``), and the executors killed their child only on timeout. A
client disconnect or MCP cancellation therefore produced an executed command
with no audit record and an orphaned process.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import threading
import time
from contextvars import ContextVar
from pathlib import Path
from typing import Any

import anyio
import pytest

from relay_shell.audit import verify_chain
from relay_shell.config import Settings
from relay_shell.inventory import Inventory
from relay_shell.server import Relay, build_server
from relay_shell.shelltools import run_command
from relay_shell.sshpool import SshPool
from relay_shell.util import sha256_hex


def _records(settings: Settings) -> list[dict[str, Any]]:
    path = Path(settings.audit_path)
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def _wait_for_text(path: Path, timeout: float = 5.0) -> str:
    """Block (off the loop) until ``path`` holds non-empty text."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with contextlib.suppress(OSError):
            text = path.read_text().strip()
            if text:
                return text
        time.sleep(0.02)
    raise AssertionError(f"{path} was never written")


async def _run(relay: Relay, work: Any, *, text: str = "echo hi", tool: str = "shell_exec") -> str:
    return await relay.run(
        tool=tool,
        ctx=None,
        audit_args={"command": text},
        policy_text=text,
        max_output=4096,
        work=work,
    )


@pytest.mark.parametrize("offload", [False, True])
async def test_cancelled_call_is_audited_and_reraised(settings: Settings, offload: bool) -> None:
    relay = Relay(settings.model_copy(update={"audit_offload": offload}))
    started = asyncio.Event()

    async def work() -> tuple[str, int | None]:
        started.set()
        await asyncio.Event().wait()  # never finishes on its own
        return ("unreachable", 0)

    task = asyncio.create_task(_run(relay, work))
    await started.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    (rec,) = _records(settings)
    assert rec["tool"] == "shell_exec"
    assert rec["action"] == "cancelled"
    assert rec["denied"] is False
    assert rec["exit_code"] is None
    assert rec["args"] == {"command": "echo hi"}
    assert rec["output_sha256"] == sha256_hex("[CANCELLED]")  # a marker, never a body
    counters = relay.metrics.snapshot_counters()["relay_shell_tool_calls_total"]
    key = (("mode", "open"), ("outcome", "cancelled"), ("tier", "1"), ("tool", "shell_exec"))
    assert counters[key] == 1


async def test_cancel_kills_the_local_command(tmp_path: Path) -> None:
    pidfile = tmp_path / "pid"
    marker = tmp_path / "marker"
    task = asyncio.create_task(
        run_command(f"echo $$ > {pidfile}; sleep 2; touch {marker}", timeout=60)
    )
    pid = int(await asyncio.to_thread(_wait_for_text, pidfile))
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    await asyncio.sleep(2.5)  # long enough for the command to have finished on its own
    assert not marker.exists(), "the cancelled command kept running"
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)


class _HangingStream:
    async def read(self, _n: int) -> bytes:
        await asyncio.Event().wait()
        return b""


class _Proc:
    def __init__(self) -> None:
        self.stdout = _HangingStream()
        self.stderr = _HangingStream()
        self.exit_status = None
        self.terminated = False

    def terminate(self) -> None:
        self.terminated = True

    async def wait_closed(self) -> None:
        return None


class _Conn:
    def __init__(self) -> None:
        self.proc = _Proc()
        self.created = asyncio.Event()

    def is_closed(self) -> bool:
        return False

    async def create_session(self, _factory: object, *a: object, **k: object) -> tuple[None, _Proc]:
        return None, await self.create_process(*a, **k)

    async def create_process(self, *_a: object, **_k: object) -> _Proc:
        self.created.set()
        return self.proc


async def test_cancel_terminates_the_remote_command(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    conn = _Conn()
    pool = SshPool(settings=settings, inventory=Inventory(settings.ssh_config, "").load())

    async def fake_connect(*_a: object, **_k: object) -> _Conn:
        return conn

    monkeypatch.setattr(pool, "connect", fake_connect)
    task = asyncio.create_task(
        pool.run("h.example", "sleep 999", timeout=60, connect_kwargs={}, max_output_bytes=1024)
    )
    await conn.created.wait()
    await asyncio.sleep(0)  # let run() park in the drain
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert conn.proc.terminated


@pytest.mark.parametrize("offload", [False, True])
async def test_intent_record_is_written_before_the_work_runs(
    settings: Settings, offload: bool
) -> None:
    relay = Relay(settings.model_copy(update={"audit_intent": True, "audit_offload": offload}))
    seen_during_work: list[dict[str, Any]] = []

    async def work() -> tuple[str, int | None]:
        seen_during_work.extend(_records(settings))  # what is on disk mid-command
        return ("done", 0)

    await _run(relay, work)

    (during,) = seen_during_work
    assert during["action"] == "intent"
    assert during["exit_code"] is None
    intent, done = _records(settings)
    assert intent == during
    assert "action" not in done
    assert done["exit_code"] == 0
    assert done["args"] == intent["args"]


async def test_default_stays_one_record_per_call(settings: Settings) -> None:
    relay = Relay(settings)

    async def work() -> tuple[str, int | None]:
        return ("done", 0)

    await _run(relay, work)
    (rec,) = _records(settings)
    assert "action" not in rec


async def test_denied_call_writes_no_intent_record(settings: Settings) -> None:
    cfg = settings.model_copy(update={"audit_intent": True, "policy_deny": "forbidden"})
    relay = Relay(cfg)

    async def work() -> tuple[str, int | None]:  # pragma: no cover - must not run
        raise AssertionError("denied work executed")

    await _run(relay, work, text="forbidden thing")
    (rec,) = _records(settings)
    assert rec["denied"] is True
    assert "action" not in rec


async def test_cancel_before_start_does_not_break_the_runner(settings: Settings) -> None:
    """A task cancelled while still queued must not corrupt later calls."""
    relay = Relay(settings)

    async def slow() -> tuple[str, int | None]:
        await asyncio.sleep(10)
        return ("x", 0)

    async def quick() -> tuple[str, int | None]:
        return ("ok", 0)

    task = asyncio.create_task(_run(relay, slow))
    await asyncio.sleep(0)
    task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await task
    assert (await _run(relay, quick)).startswith("[exit 0]")


async def _success() -> tuple[str, int]:
    return "synthetic output", 0


def _hold_appends(
    relay: Relay, monkeypatch: pytest.MonkeyPatch
) -> tuple[asyncio.Event, threading.Event]:
    """Only block a worker. An accidental inline append fails without hanging pytest."""
    ready, release = asyncio.Event(), threading.Event()
    loop = asyncio.get_running_loop()
    caller = threading.get_ident()
    emit = relay.audit._emit

    def held(entry: dict[str, Any]) -> None:
        loop.call_soon_threadsafe(ready.set)
        if threading.get_ident() != caller and not release.wait(5):
            raise AssertionError("append was never released")
        emit(entry)

    monkeypatch.setattr(relay.audit, "_emit", held)
    return ready, release


async def test_offload_is_opt_in(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    assert not settings.audit_offload
    relay = Relay(settings)
    calls = []
    monkeypatch.setattr(relay.audit, "_emit", lambda entry: calls.append(threading.get_ident()))
    await _run(relay, _success)
    assert calls == [threading.get_ident()]
    monkeypatch.setenv("RELAY_SHELL_AUDIT_OFFLOAD", "true")
    assert Settings().audit_offload


async def test_offload_waits_in_order_through_cancellation(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    relay = Relay(settings.model_copy(update={"audit_offload": True, "audit_chain": True}))
    ready, release = _hold_appends(relay, monkeypatch)
    loop = asyncio.get_running_loop()
    submit = loop.run_in_executor
    submissions = []

    def track(executor: Any, fn: Any, *args: Any) -> Any:
        submissions.append(args)
        return submit(executor, fn, *args)

    monkeypatch.setattr(loop, "run_in_executor", track)
    # Use inline classification so only the audit writer submits executor work.
    calls = [
        asyncio.create_task(_run(relay, _success, text=f"echo {i}", tool="ssh_exec"))
        for i in range(8)
    ]
    try:
        await asyncio.wait_for(ready.wait(), 2)
        for task in calls[:2]:  # writer and next waiter
            task.cancel()
            await asyncio.sleep(0)
            task.cancel()
        await asyncio.sleep(0)
        assert len(submissions) == 1
        assert all(not t.done() for t in calls)
        assert _records(settings) == []
    finally:
        release.set()
    results = await asyncio.wait_for(asyncio.gather(*calls, return_exceptions=True), 5)
    assert all(isinstance(r, asyncio.CancelledError) for r in results[:2])
    assert results[2:] == ["[exit 0]\nsynthetic output"] * 6
    records = _records(settings)
    assert [r["args"]["command"] for r in records] == [f"echo {i}" for i in range(8)]
    assert all(r["exit_code"] == 0 and "action" not in r for r in records)
    assert verify_chain(settings.audit_path).ok
    counters = relay.metrics.snapshot_counters()["relay_shell_tool_calls_total"]
    assert sum(counters.values()) == 8


@pytest.mark.parametrize("scope_cancel", [False, True])
async def test_cancel_during_offloaded_intent_never_starts_work(
    settings: Settings, monkeypatch: pytest.MonkeyPatch, scope_cancel: bool
) -> None:
    relay = Relay(settings.model_copy(update={"audit_offload": True, "audit_intent": True}))
    ready, release = _hold_appends(relay, monkeypatch)
    ran = False

    async def work() -> tuple[str, int]:
        nonlocal ran
        ran = True
        return "unexpected", 0

    scope = anyio.CancelScope()

    async def call() -> None:
        with scope:
            await _run(relay, work)
            pytest.fail("cancellation was lost")

    task = asyncio.create_task(call())
    try:
        await asyncio.wait_for(ready.wait(), 2)
        if scope_cancel:
            scope.cancel()
        else:
            task.cancel()
        await asyncio.sleep(0)
        assert not ran and not task.done()
    finally:
        release.set()
    if scope_cancel:
        await asyncio.wait_for(task, 5)
        assert scope.cancelled_caught
    else:
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, 5)
    assert not ran and relay.lane.in_flight == 0
    assert [r["action"] for r in _records(settings)] == ["intent", "cancelled"]


async def test_offloaded_denial_keeps_output_and_request_context_out_of_worker(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    relay = Relay(settings.model_copy(update={"audit_offload": True, "policy_deny": "forbidden"}))
    marker = ContextVar("marker", default="")
    marker.set("request context")
    captured = []
    emit = relay.audit._emit

    def inspect(entry: dict[str, Any]) -> None:
        captured.append((marker.get(), entry.copy()))
        emit(entry)

    monkeypatch.setattr(relay.audit, "_emit", inspect)
    body = await _run(relay, _success, text="forbidden")
    assert body.startswith("[DENIED")
    ((context, entry),) = captured
    assert not context and entry["denied"] and entry["output_sha256"] == sha256_hex(body)
    assert body not in json.dumps(entry)
    assert _records(settings) == [entry]


@pytest.mark.parametrize("failure", ["submit", "worker", "shutdown", "cancel_pending"])
async def test_offload_unavailable_executor_and_late_worker_append_once(
    settings: Settings, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    relay = Relay(settings.model_copy(update={"audit_offload": True, "audit_chain": True}))
    queued = []

    def unavailable(executor: Any, fn: Any, *args: Any) -> asyncio.Future[None]:
        queued.append((fn, args))
        if failure == "submit":
            raise RuntimeError("thread unavailable")
        result = asyncio.get_running_loop().create_future()
        if failure == "worker":
            result.set_exception(RuntimeError("worker unavailable"))
        elif failure == "cancel_pending":
            asyncio.get_running_loop().call_soon(result.cancel)
        else:
            result.cancel()
        return result

    with monkeypatch.context() as patch:
        patch.setattr(asyncio.get_running_loop(), "run_in_executor", unavailable)
        assert await _run(relay, _success, tool="ssh_exec") == "[exit 0]\nsynthetic output"
    assert relay.audit.degraded
    assert len(_records(settings)) == 1
    ((fn, args),) = queued
    await asyncio.to_thread(fn, *args)
    await _run(relay, _success)
    assert [r["seq"] for r in _records(settings)] == [0, 1]
    assert verify_chain(settings.audit_path).ok


async def test_offloaded_write_failure_stays_visible(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    relay = Relay(settings.model_copy(update={"audit_offload": True, "audit_chain": True}))
    await _run(relay, _success)
    sink = relay.audit._file_sink
    assert sink is not None and sink.stream is not None

    def fail(_line: str) -> None:
        raise OSError("no space left")

    with monkeypatch.context() as patch:
        patch.setattr(logging, "raiseExceptions", False)
        patch.setattr(sink.stream, "write", fail)
        assert await _run(relay, _success) == "[exit 0]\nsynthetic output"
        assert relay.audit.degraded
    await _run(relay, _success)
    assert [r["seq"] for r in _records(settings)] == [0, 2]
    assert not verify_chain(settings.audit_path).ok


@pytest.mark.parametrize("lookup", ["awaiting_secret", "pending_line", "check_signature"])
@pytest.mark.parametrize("offload", [False, True])
async def test_cancellation_during_read_only_preparation_has_one_record_and_no_effect(
    settings: Settings, monkeypatch: pytest.MonkeyPatch, lookup: str, offload: bool
) -> None:
    mcp = build_server(settings.model_copy(update={"audit_offload": offload}))
    relay = mcp.relay
    started = asyncio.Event()
    release = threading.Event()
    finished = threading.Event()
    loop = asyncio.get_running_loop()
    effects = []

    async def hold(_sid: str) -> None:
        started.set()
        await asyncio.Event().wait()

    async def send(*args: object, **kwargs: object) -> None:
        effects.append("sent")

    class Broker:
        requires_signature = True

        def check_signature(self, *_args: str) -> str:
            loop.call_soon_threadsafe(started.set)
            try:
                assert release.wait(10)
                return "operator"
            finally:
                finished.set()

        def arm_signed(self, *_args: str) -> str:
            effects.append("armed")
            return "operator"

    if lookup == "check_signature":
        monkeypatch.setattr(relay, "broker", Broker())
        tool = "operation_confirm"
        args = {"token": "token-fixture", "signature": "signature-fixture"}
    else:
        monkeypatch.setattr(relay.sessions, lookup, hold)
        monkeypatch.setattr(relay.sessions, "send", send)
        tool = "session_send"
        args = {"session_id": "session-fixture", "data": "input-fixture"}

    task = asyncio.create_task(mcp.call_tool(tool, args))
    try:
        await asyncio.wait_for(started.wait(), 5)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, 5)
    finally:
        release.set()
        if not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
    if lookup == "check_signature":
        assert await asyncio.to_thread(finished.wait, 5)
    assert effects == []
    (record,) = _records(settings)
    assert record["tool"] == tool
    assert record["action"] == "cancelled"
    assert record["args"] == {}
    assert record["output_sha256"] == sha256_hex("[CANCELLED - not started]")
    assert not record.get("confirm_consumed")
    assert "-fixture" not in Path(settings.audit_path).read_text()
    counters = relay.metrics.snapshot_counters()["relay_shell_tool_calls_total"]
    cancellations = [
        value
        for labels, value in counters.items()
        if dict(labels)["tool"] == tool and dict(labels)["outcome"] == "cancelled"
    ]
    assert cancellations == [1]
