"""A client that drops its HTTP connection cancels its call (protocol revision 2026-07-28).

The server is a real uvicorn listener on loopback, built with the options
``http_transport_kwargs`` returns. Plain sockets control the disconnect point.
The SDK test cancels one call while keeping two client sessions open. The
last tests cancel the runner in process where a disconnect cannot be timed.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import re
import shlex
import signal
import threading
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import anyio
import httpx2
import pytest
import uvicorn
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from helpers import text
from relay_shell import server as server_module
from relay_shell import sessions as sessions_module
from relay_shell.auth.oauth import FileOAuthProvider, make_oauth_provider
from relay_shell.config import Settings
from relay_shell.server import Relay, build_server, http_transport_kwargs
from relay_shell.shelltools import run_command

_MODERN = "2026-07-28"
_CLIENT_INFO = {"name": "fixture-client", "version": "1"}


async def _until(condition: Callable[[], object], what: str) -> None:
    """Poll, with a bound, for a state another process or task produces."""
    try:
        async with asyncio.timeout(8):
            while not condition():  # noqa: ASYNC110 - other processes raise no event
                await asyncio.sleep(0.01)
    except TimeoutError:
        raise AssertionError(f"timed out waiting for {what}") from None


def _pid(path: Path) -> int:
    """The pid a command wrote to ``path``, or 0 while it has not."""
    with contextlib.suppress(OSError):
        content = path.read_text()
        if content.endswith("\n"):
            return int(content)
    return 0


def _running(pgid: int) -> list[int]:
    """Members of process group ``pgid`` still running (a zombie awaiting its reaper is not)."""
    found = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            state, _ppid, group = (entry / "stat").read_text().rsplit(")", 1)[1].split()[:3]
        except (FileNotFoundError, ProcessLookupError):
            continue
        if int(group) == pgid and state != "Z":
            found.append(int(entry.name))
    return found


async def _group_gone(pgid: int) -> None:
    await _until(lambda: not _running(pgid), f"process group {pgid} to end")


def _records(settings: Settings, tool: str = "") -> list[dict[str, Any]]:
    path = Path(settings.audit_path)
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    records = [json.loads(line) for line in lines if line]
    return [r for r in records if not tool or r["tool"] == tool]


def _outcomes(relay: Relay, tool: str) -> dict[str, int]:
    counters = relay.metrics.snapshot_counters().get("relay_shell_tool_calls_total", {})
    return {
        dict(key)["outcome"]: int(value)
        for key, value in counters.items()
        if dict(key)["tool"] == tool
    }


@dataclass
class _Client:
    reader: asyncio.StreamReader
    writer: asyncio.StreamWriter

    async def response(self) -> tuple[int, dict[str, Any]]:
        async with asyncio.timeout(8):
            head = await self.reader.readuntil(b"\r\n\r\n")
            length = re.search(rb"(?i)content-length: *(\d+)", head)
            assert length is not None
            body = await self.reader.readexactly(int(length.group(1)))
        return int(head.split()[1]), json.loads(body)

    async def close(self) -> None:
        self.writer.close()
        await self.writer.wait_closed()


@dataclass
class _Server:
    relay: Relay
    mcp: Any
    uvicorn: uvicorn.Server
    port: int

    def request_bytes(
        self,
        tool: str,
        arguments: dict[str, Any],
        *,
        version: str | None = _MODERN,
        headers: dict[str, str] | None = None,
    ) -> bytes:
        params: dict[str, Any] = {"name": tool, "arguments": arguments}
        send = {
            "Host": f"127.0.0.1:{self.port}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if version is not None:
            send["MCP-Protocol-Version"] = version
        if version == _MODERN:
            send |= {"Mcp-Method": "tools/call", "Mcp-Name": tool}
            params["_meta"] = {
                "io.modelcontextprotocol/protocolVersion": version,
                "io.modelcontextprotocol/clientCapabilities": {},
                "io.modelcontextprotocol/clientInfo": _CLIENT_INFO,
            }
        body = json.dumps(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}
        ).encode()
        send |= headers or {}
        send["Content-Length"] = str(len(body))
        head = "".join(f"{name}: {value}\r\n" for name, value in send.items())
        return f"POST /mcp HTTP/1.1\r\n{head}\r\n".encode() + body

    async def connect(self, payload: bytes) -> _Client:
        reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
        writer.write(payload)
        await writer.drain()
        return _Client(reader, writer)

    async def call(self, tool: str, arguments: dict[str, Any], **kwargs: Any) -> _Client:
        return await self.connect(self.request_bytes(tool, arguments, **kwargs))

    async def idle(self) -> None:
        """Wait until the server has seen every client connection close."""
        await _until(lambda: not self.uvicorn.server_state.connections, "connections to close")


@contextlib.asynccontextmanager
async def _serve(settings: Settings, **update: Any) -> AsyncIterator[_Server]:
    cfg = settings.model_copy(update={"transport": "http", "auth_enabled": False, **update})
    mcp: Any = build_server(cfg)
    options = http_transport_kwargs(cfg)
    del options["port"]  # the kernel picks one
    app = mcp.streamable_http_app(**options)
    server = uvicorn.Server(
        uvicorn.Config(
            app, host=options["host"], port=0, log_config=None, timeout_graceful_shutdown=1
        )
    )
    task = asyncio.create_task(server.serve())
    try:
        await _until(lambda: server.started, "the listener")
        port = server.servers[0].sockets[0].getsockname()[1]
        yield _Server(mcp.relay, mcp, server, port)
    finally:
        server.should_exit = True
        await task


def _no_server_errors(caplog: pytest.LogCaptureFixture) -> None:
    bad = [r for r in caplog.records if r.levelno >= logging.ERROR or r.exc_info]
    assert not bad, [r.getMessage() for r in bad]


# --- a disconnect cancels the running call ------------------------------------


@pytest.mark.parametrize("offload", [False, True])
async def test_disconnect_kills_the_command_and_frees_the_slot(
    settings: Settings, tmp_path: Path, caplog: pytest.LogCaptureFixture, offload: bool
) -> None:
    pidfile, marker = tmp_path / "pid", tmp_path / "marker"
    async with _serve(settings, max_concurrent_calls=1, audit_offload=offload) as srv:
        client = await srv.call(
            "shell_exec", {"command": f"echo $$ > {pidfile}; sleep 30; touch {marker}"}
        )
        await _until(lambda: _pid(pidfile), "the command to start")
        await client.close()

        await _group_gone(_pid(pidfile))
        await _until(lambda: _records(settings), "the audit record")
        assert srv.relay.lane.in_flight == 0

        second = await srv.call("shell_exec", {"command": "echo next"})
        status, reply = await second.response()
        await second.close()
        assert status == 200 and "next" in reply["result"]["content"][0]["text"]
        assert _outcomes(srv.relay, "shell_exec") == {"cancelled": 1, "ok": 1}

    assert not marker.exists()
    cancelled, completed = _records(settings)
    assert cancelled["action"] == "cancelled" and cancelled["exit_code"] is None
    assert "confirm_consumed" not in cancelled
    assert completed["exit_code"] == 0 and "action" not in completed
    _no_server_errors(caplog)


@pytest.mark.parametrize("tool", ["shell_script", "shell_exec"])
async def test_disconnect_kills_a_child_that_ignores_sigterm(
    settings: Settings, tmp_path: Path, tool: str
) -> None:
    pidfile, childfile = tmp_path / "pid", tmp_path / "child"
    body = (
        f"sh -c 'trap \"\" TERM; echo $$ > {childfile}; exec sleep 30' &\n"
        f"echo $$ > {pidfile}\nwait\n"
    )
    arguments = {"script": body} if tool == "shell_script" else {"command": body}
    async with _serve(settings) as srv:
        client = await srv.call(tool, arguments)
        await _until(lambda: _pid(pidfile) and _pid(childfile), "both processes to start")
        assert _pid(childfile) in _running(_pid(pidfile))
        await client.close()

        await _group_gone(_pid(pidfile))
        await _until(lambda: _records(settings), "the audit record")

    (record,) = _records(settings, tool)
    assert record["action"] == "cancelled"


@pytest.mark.parametrize("tool", ["shell_exec", "shell_script", "shell_spawn"])
async def test_stop_reaches_the_group_after_its_leader_exits(
    settings: Settings, tmp_path: Path, tool: str
) -> None:
    """A24-R2: the shell is reaped, but its child still holds the output pipe or PTY."""
    pidfile = tmp_path / "leader"
    body = f'trap "" HUP; sleep 30 & echo $$ > {shlex.quote(str(pidfile))}'
    async with _serve(settings) as srv:
        if tool == "shell_spawn":
            sid = await _spawn(srv, shlex.join(["/bin/sh", "-c", body]))
        elif tool == "shell_script":
            client = await srv.call(tool, {"script": body, "timeout": 2})
        else:
            client = await srv.call(tool, {"command": body})

        try:
            await _until(lambda: _pid(pidfile), "the shell to start its child")
            pgid = _pid(pidfile)
            await _until(lambda: not Path(f"/proc/{pgid}").exists(), "the shell to be reaped")
            assert _running(pgid)
            if tool == "shell_spawn":
                # With close=True the final SIGKILL in teardown would hide a missed signal.
                result = await srv.mcp.call_tool(
                    "session_kill", {"session_id": sid, "close": False}
                )
                assert "sent SIGTERM" in text(result.content)
            elif tool == "shell_script":
                status, reply = await client.response()
                await client.close()
                assert status == 200 and reply["result"]["isError"]
                assert "[TIMEOUT after 2s]" in reply["result"]["content"][0]["text"]
            else:
                await client.close()
                await _until(lambda: _records(settings, tool), "the cancelled call")
                assert _records(settings, tool)[0]["action"] == "cancelled"
            await _group_gone(pgid)
        finally:
            if (pgid := _pid(pidfile)) > 1 and _running(pgid):
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(pgid, signal.SIGKILL)
            if tool == "shell_spawn":
                await srv.relay.sessions.close(sid)


async def test_disconnect_while_waiting_for_a_slot_runs_nothing(
    settings: Settings, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    release, marker = tmp_path / "release", tmp_path / "marker"
    async with _serve(settings, max_concurrent_calls=1) as srv:
        first = await srv.call(
            "shell_exec", {"command": f"while [ ! -e {release} ]; do sleep 0.02; done"}
        )
        await _until(lambda: srv.relay.lane.in_flight == 1, "the first call to take the slot")
        second = await srv.call("shell_exec", {"command": f"touch {marker}"})
        await _until(lambda: srv.relay.lane.queued == 1, "the second call to queue")
        await second.close()

        await _until(lambda: _records(settings), "the audit record")
        assert (srv.relay.lane.queued, srv.relay.lane.in_flight) == (0, 1)
        (record,) = _records(settings)
        assert record["action"] == "cancelled_queued"

        release.touch()
        status, _ = await first.response()
        await first.close()
        assert status == 200
        assert _outcomes(srv.relay, "shell_exec") == {"cancelled_queued": 1, "ok": 1}

    assert not marker.exists()
    _no_server_errors(caplog)


# --- earlier revisions: a disconnect is not a cancellation --------------------


async def test_server_info_reports_the_protocol_of_this_call(settings: Settings) -> None:
    async with _serve(settings) as srv:
        # Same server and request ID, separate clients. Omitting the header
        # selects the SDK's legacy default, even after a modern request.
        for version in ("2025-06-18", _MODERN, None, "2025-11-25"):
            client = await srv.call("server_info", {}, version=version)
            try:
                status, reply = await client.response()
                assert status == 200 and not reply["result"]["isError"]
                info = json.loads(reply["result"]["content"][0]["text"])
                assert info["protocol_version"] == (version or "2025-03-26")
                assert info["http_legacy_sessions"] is False
            finally:
                await client.close()


@pytest.mark.parametrize("version", ["2025-06-18", "2025-11-25", None])
async def test_earlier_revisions_run_to_the_end_after_a_disconnect(
    settings: Settings, tmp_path: Path, caplog: pytest.LogCaptureFixture, version: str | None
) -> None:
    started, release, marker = tmp_path / "started", tmp_path / "release", tmp_path / "marker"
    command = f"touch {started}; while [ ! -e {release} ]; do sleep 0.02; done; touch {marker}"
    async with _serve(settings) as srv:
        client = await srv.call("shell_exec", {"command": command}, version=version)
        await _until(started.exists, "the command to start")
        await client.close()
        await srv.idle()
        assert not _records(settings)

        release.touch()
        await _until(lambda: _records(settings), "the audit record")
        assert marker.exists()

    (record,) = _records(settings)
    assert record["exit_code"] == 0 and "action" not in record
    _no_server_errors(caplog)


@pytest.mark.parametrize("legacy_sessions", [False, True])
@pytest.mark.parametrize("version", ["2025-11-25", _MODERN])
async def test_sdk_cancellation_is_scoped_to_the_call(
    settings: Settings,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    version: str,
    legacy_sessions: bool,
) -> None:
    """The same SDK can negotiate either revision. Keep both clients connected."""
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    release = tmp_path / "go"
    started = [tmp_path / f"ready-{i}" for i in range(2)]
    finished = [tmp_path / f"done-{i}" for i in range(2)]

    async def execute(client: ClientSession, i: int) -> None:
        start, go, end = (shlex.quote(str(p)) for p in (started[i], release, finished[i]))
        command = f"touch {start}; while [ ! -e {go} ]; do sleep 0.02; done; touch {end}"
        response = await client.call_tool("shell_exec", {"command": command, "timeout": 20})
        assert not response.is_error

    headers = {}
    options = {}
    if legacy_sessions:
        options = {"http_legacy_sessions": True, "auth_enabled": True}
        provider = make_oauth_provider(settings.model_copy(update=options))
        token = provider._issue("shared-client", ["mcp:tools"]).access_token
        headers = {"Authorization": "Bearer " + token}
    can_cancel = version == _MODERN or legacy_sessions
    async with _serve(settings, max_concurrent_calls=2, **options) as srv:
        url = f"http://127.0.0.1:{srv.port}/mcp"
        async with (
            asyncio.timeout(30),
            httpx2.AsyncClient(headers=headers, trust_env=False) as http,
            streamable_http_client(url, http_client=http) as left,
            ClientSession(*left) as first,
            streamable_http_client(url, http_client=http) as right,
            ClientSession(*right) as second,
            asyncio.TaskGroup() as group,
        ):
            for client in (first, second):
                if version == _MODERN:
                    await client.discover()
                else:
                    await client.initialize()
                assert client.protocol_version == version
            abandoned = group.create_task(execute(first, 0))
            other = group.create_task(execute(second, 1))
            try:
                await _until(lambda: all(p.exists() for p in started), "both commands")
                abandoned.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await abandoned
                if can_cancel:
                    await _until(lambda: _records(settings), "one cancellation")
                assert srv.relay.lane.in_flight == (1 if can_cancel else 2)
                assert not other.done()
            finally:
                release.touch()
            await other
            await _until(lambda: len(_records(settings)) == 2, "both outcomes")
            assert (await first.list_tools()).tools

        assert [p.exists() for p in finished] == [not can_cancel, True]
        expected = {"cancelled": 1, "ok": 1} if can_cancel else {"ok": 2}
        assert _outcomes(srv.relay, "shell_exec") == expected
        assert sum(r.get("action") == "cancelled" for r in _records(settings)) == int(can_cancel)
        if legacy_sessions:
            manager = srv.mcp.session_manager
            await _until(lambda: not manager._server_instances, "client DELETE")
            assert not manager._session_owners
            assert all(r["client_id"] == "shared-client" for r in _records(settings))


@pytest.mark.parametrize("end", ["cancel", "delete", "shutdown"])
async def test_legacy_disconnect_and_cleanup_in_flight(
    settings: Settings, tmp_path: Path, end: str
) -> None:
    version = "2025-06-18"
    options = {"http_legacy_sessions": True, "auth_enabled": True}
    provider = make_oauth_provider(settings.model_copy(update=options))
    token = provider._issue("shared-client", ["mcp:tools"]).access_token
    headers = {
        "Authorization": "Bearer " + token,
        "MCP-Protocol-Version": version,
        "Accept": "application/json, text/event-stream",
    }
    pidfile = tmp_path / "pid"
    async with _serve(settings, **options) as srv:
        manager = srv.mcp.session_manager
        url = f"http://127.0.0.1:{srv.port}/mcp"
        async with httpx2.AsyncClient(trust_env=False) as http:
            init = await http.post(
                url,
                headers=headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 0,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": version,
                        "clientInfo": _CLIENT_INFO,
                        "capabilities": {},
                    },
                },
            )
            assert init.status_code == 200 and init.json()["result"]["protocolVersion"] == version
            headers["Mcp-Session-Id"] = init.headers["Mcp-Session-Id"]
            ready = await http.post(
                url, headers=headers, json={"jsonrpc": "2.0", "method": "notifications/initialized"}
            )
            assert ready.status_code == 202
            info = await http.post(
                url,
                headers=headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "server_info", "arguments": {}},
                },
            )
            status = json.loads(info.json()["result"]["content"][0]["text"])
            assert status["protocol_version"] == version and status["http_legacy_sessions"]
            assert "RELAY_SHELL_HTTP_LEGACY_SESSIONS" in " ".join(status["warnings"])
            client = await srv.call(
                "shell_exec",
                {"command": f"echo $$ > {shlex.quote(str(pidfile))}; sleep 20"},
                version=version,
                headers=headers,
            )
            await _until(lambda: _pid(pidfile), "command process group")
            await client.close()
            # The legacy socket close is not the cancellation signal.
            assert _running(_pid(pidfile)) and not _records(settings, "shell_exec")
            if end == "cancel":
                cancel = await http.post(
                    url,
                    headers=headers,
                    json={
                        "jsonrpc": "2.0",
                        "method": "notifications/cancelled",
                        "params": {"requestId": 1},
                    },
                )
                assert cancel.status_code == 202
            elif end == "delete":
                assert (await http.delete(url, headers=headers)).status_code == 200
            if end != "shutdown":
                await _group_gone(_pid(pidfile))
                await _until(lambda: _records(settings, "shell_exec"), "the cancellation record")
                assert srv.relay.lane.in_flight == 0
    await _group_gone(_pid(pidfile))
    assert not manager._session_owners and not manager._server_instances
    (row,) = _records(settings, "shell_exec")
    assert row["action"] == "cancelled" and row["client_id"] == "shared-client"
    assert srv.relay.lane.in_flight == 0


# --- ordinary exchanges are unchanged -----------------------------------------


async def test_completed_request_and_early_disconnects(
    settings: Settings, caplog: pytest.LogCaptureFixture
) -> None:
    async with _serve(settings) as srv:
        # A response that is read, then the connection is closed.
        client = await srv.call("shell_exec", {"command": "echo hi"})
        status, reply = await client.response()
        await client.close()
        assert status == 200 and reply["result"]["isError"] is False
        assert reply["result"]["content"][0]["text"].startswith("[exit 0]\nhi")

        # Gone before the body is complete: nothing is dispatched or recorded.
        payload = srv.request_bytes("shell_exec", {"command": "echo never"})
        partial = await srv.connect(payload[:-10])
        await _until(lambda: srv.uvicorn.server_state.tasks, "the request to be accepted")
        await partial.close()
        await srv.idle()
        await _until(lambda: not srv.uvicorn.server_state.tasks, "the request to finish")

    (record,) = _records(settings)
    assert record["exit_code"] == 0 and "action" not in record
    _no_server_errors(caplog)


async def test_disconnect_reaches_the_call_through_authentication(
    settings: Settings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    issuer = "http://127.0.0.1:8080"
    provider = FileOAuthProvider(
        settings.auth_state_dir,
        single_client=True,
        access_ttl=3600,
        refresh_ttl=3600,
        code_ttl=60,
        require_approval=False,
        resource_url=issuer,
    )
    token = provider._issue("verified-client", ["mcp:tools"]).access_token
    monkeypatch.setattr("relay_shell.auth.make_oauth_provider", lambda _cfg: provider)
    pidfile = tmp_path / "pid"
    async with _serve(settings, auth_enabled=True, auth_issuer=issuer) as srv:
        client = await srv.call(
            "shell_exec",
            {"command": f"echo $$ > {pidfile}; sleep 30"},
            headers={"Authorization": f"Bearer {token}"},
        )
        await _until(lambda: _pid(pidfile), "the command to start")
        await client.close()
        await _group_gone(_pid(pidfile))
        await _until(lambda: _records(settings, "shell_exec"), "the audit record")

    (record,) = _records(settings, "shell_exec")
    assert record["action"] == "cancelled" and record["client_id"] == "verified-client"


# --- sessions and confirmation ------------------------------------------------


async def _spawn(srv: _Server, command: str) -> str:
    started = text((await srv.mcp.call_tool("shell_spawn", {"command": command})).content)
    match = re.search(r"session (\S+) started", started)
    assert match is not None, started
    return match.group(1)


async def test_disconnect_during_session_recv_keeps_later_output(settings: Settings) -> None:
    async with _serve(settings) as srv:
        sid = await _spawn(srv, "cat")
        session = srv.relay.sessions._sessions[sid]
        client = await srv.call("session_recv", {"session_id": sid, "timeout": 60})
        await _until(lambda: session._waiters == 1, "the read to wait")
        await client.close()

        await _until(lambda: _records(settings, "session_recv"), "the audit record")
        assert session._waiters == 0
        assert _records(settings, "session_recv")[0]["action"] == "cancelled"

        await srv.mcp.call_tool("session_send", {"session_id": sid, "data": "later"})
        await _until(lambda: b"later" in session.buffer, "the output")
        read = await srv.mcp.call_tool("session_recv", {"session_id": sid})
        assert "later" in text(read.content)
        await srv.relay.sessions.close(sid)


async def test_disconnect_during_session_close_still_tears_the_session_down(
    settings: Settings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sessions_module, "_TERM_GRACE", 1.5)
    pidfile = tmp_path / "pid"
    async with _serve(settings) as srv:
        sid = await _spawn(srv, f"sh -c 'trap \"\" TERM HUP; echo $$ > {pidfile}; exec sleep 30'")
        await _until(lambda: _pid(pidfile), "the child to start")
        client = await srv.call("session_kill", {"session_id": sid})
        await _until(lambda: srv.relay.sessions.count() == 0, "the teardown to begin")
        assert _running(_pid(pidfile))
        await client.close()

        await _until(lambda: _records(settings, "session_kill"), "the audit record")
        assert _records(settings, "session_kill")[0]["action"] == "cancelled"
        await _group_gone(_pid(pidfile))


async def test_disconnect_after_the_token_was_used_is_recorded_and_stays_used(
    settings: Settings, tmp_path: Path
) -> None:
    pidfile, victim, script = tmp_path / "pid", tmp_path / "victim", tmp_path / "job.sh"
    script.write_text("sleep 30\n")
    command = f"echo $$ > {pidfile}; bash {script}; rm -rf {victim}"
    async with _serve(settings, confirm_tier3=True) as srv:
        plan = text((await srv.mcp.call_tool("shell_exec", {"command": command})).content)
        match = re.search(r'token="([^"]+)"', plan)
        assert match is not None, plan
        await srv.mcp.call_tool("operation_confirm", {"token": match.group(1)})
        client = await srv.call("shell_exec", {"command": command})
        await _until(lambda: _pid(pidfile), "the confirmed command to start")
        await client.close()
        await _group_gone(_pid(pidfile))
        await _until(lambda: len(_records(settings, "shell_exec")) == 2, "the audit record")

        again = text((await srv.mcp.call_tool("shell_exec", {"command": command})).content)
        assert again.startswith("[CONFIRM REQUIRED")

    planned, cancelled, _ = _records(settings, "shell_exec")
    assert cancelled["action"] == "cancelled" and cancelled["confirm_consumed"] is True
    # The record says which file was confirmed, as that of a completed call does.
    assert list(cancelled["content"]["bound"]) == [str(script)]
    assert cancelled["content"] == planned["content"]


# --- points a disconnect cannot be timed to hit -------------------------------


class _Gate:
    """Hold a worker thread inside a function until the test lets it go."""

    def __init__(self, function: Callable[..., Any], *, on_call: int = 1) -> None:
        self.entered = threading.Event()
        self.release = threading.Event()
        self._function = function
        self._left = on_call

    def __call__(self, *args: Any) -> Any:
        self._left -= 1
        if self._left == 0:
            self.entered.set()
            self.release.wait(8)
        return self._function(*args)


async def _cancel_inside(gate: _Gate, call: Callable[[], Any], *, direct: bool = False) -> None:
    """Cancel ``call`` as the SDK does (an anyio scope) while it is inside ``gate``.

    A scope cancels again at every later await. ``direct`` cancels the task instead,
    which happens only while it waits in the gate, so a runner that drops the
    cancellation goes on.
    """
    if direct:
        task = asyncio.create_task(call())
        try:
            await _until(gate.entered.is_set, "the gated step")
            for _ in range(3):
                task.cancel()
                await asyncio.sleep(0)
            assert not task.done()
        finally:
            gate.release.set()
        with pytest.raises(asyncio.CancelledError):
            await task
        return
    try:
        async with anyio.create_task_group() as group:
            group.start_soon(call)
            await _until(gate.entered.is_set, "the gated step")
            group.cancel_scope.cancel()
            # Classification is waited for, so the gate has to open inside the scope.
            gate.release.set()
    finally:
        gate.release.set()


_DIRECT = pytest.mark.parametrize("direct", [False, True], ids=["anyio-scope", "task-cancel"])


@_DIRECT
async def test_cancel_during_classification_is_recorded(
    settings: Settings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, direct: bool
) -> None:
    marker = tmp_path / "marker"
    mcp: Any = build_server(settings)
    gate = _Gate(mcp.relay._classify)
    monkeypatch.setattr(mcp.relay, "_classify", gate)

    def call() -> Any:
        return mcp.call_tool("shell_exec", {"command": f"touch {marker}"})

    await _cancel_inside(gate, call, direct=direct)

    (record,) = _records(settings)
    assert record["action"] == "cancelled" and not marker.exists()
    assert _outcomes(mcp.relay, "shell_exec") == {"cancelled": 1}


async def test_waiting_for_a_cancelled_classification_does_not_spin(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A cancelled scope cancels again at every step, which an unshielded wait would repeat."""
    mcp: Any = build_server(settings)
    gate = _Gate(mcp.relay._classify)
    monkeypatch.setattr(mcp.relay, "_classify", gate)
    shield, waits = asyncio.shield, 0

    def counted(future: Any) -> Any:
        nonlocal waits
        waits += 1
        return shield(future)

    monkeypatch.setattr(asyncio, "shield", counted)
    try:
        async with anyio.create_task_group() as group:
            group.start_soon(lambda: mcp.call_tool("shell_exec", {"command": "true"}))
            await _until(gate.entered.is_set, "the classification")
            group.cancel_scope.cancel()
            with anyio.CancelScope(shield=True):
                await asyncio.sleep(0.1)
            assert waits <= 2
            gate.release.set()
    finally:
        gate.release.set()


@_DIRECT
@pytest.mark.parametrize("offload", [False, True])
async def test_cancel_during_classification_keeps_a_denial(
    settings: Settings, monkeypatch: pytest.MonkeyPatch, offload: bool, direct: bool
) -> None:
    cfg = settings.model_copy(update={"policy_deny": "forbidden-thing", "audit_offload": offload})
    mcp: Any = build_server(cfg)
    gate = _Gate(mcp.relay._classify)
    monkeypatch.setattr(mcp.relay, "_classify", gate)

    def call() -> Any:
        return mcp.call_tool("shell_script", {"script": "echo forbidden-thing"})

    await _cancel_inside(gate, call, direct=direct)

    (record,) = _records(cfg)
    assert record["denied"] is True and "action" not in record
    assert _outcomes(mcp.relay, "shell_script") == {"denied": 1}


@_DIRECT
async def test_cancel_during_classification_records_the_command_tier(
    settings: Settings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, direct: bool
) -> None:
    victim = tmp_path / "victim"
    victim.mkdir()
    mcp: Any = build_server(settings.model_copy(update={"confirm_tier3": True}))
    gate = _Gate(mcp.relay._classify)
    monkeypatch.setattr(mcp.relay, "_classify", gate)

    def call() -> Any:
        return mcp.call_tool("shell_exec", {"command": f"rm -rf {victim}"})

    await _cancel_inside(gate, call, direct=direct)

    # No token was minted or used, and nothing ran.
    (record,) = _records(settings)
    assert record["action"] == "cancelled" and record["tier"] == 3
    assert "confirm_consumed" not in record and victim.exists()


async def test_slot_is_free_before_the_cancelled_record_is_written(
    settings: Settings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pidfile = tmp_path / "pid"
    async with _serve(settings, max_concurrent_calls=1, audit_offload=True) as srv:
        gate = _Gate(srv.relay.audit._emit)
        monkeypatch.setattr(srv.relay.audit, "_emit", gate)
        client = await srv.call("shell_exec", {"command": f"echo $$ > {pidfile}; sleep 30"})
        await _until(lambda: _pid(pidfile), "the command to start")
        await client.close()
        try:
            await _until(gate.entered.is_set, "the cancelled record")
            assert not _records(settings)
            assert srv.relay.lane.in_flight == 0
        finally:
            gate.release.set()
        await _until(lambda: _records(settings), "the audit record")

    (record,) = _records(settings)
    assert record["action"] == "cancelled"


async def test_slot_is_free_while_a_call_cancelled_before_its_start_is_recorded(
    settings: Settings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    marker = tmp_path / "marker"
    update = {"max_concurrent_calls": 1, "audit_offload": True, "audit_intent": True}
    mcp: Any = build_server(settings.model_copy(update=update))
    intent, final = _Gate(mcp.relay.audit._emit), _Gate(mcp.relay.audit._emit)
    gates = iter((intent, final))
    monkeypatch.setattr(mcp.relay.audit, "_emit", lambda entry: next(gates)(entry))

    task = asyncio.create_task(mcp.call_tool("shell_exec", {"command": f"touch {marker}"}))
    try:
        await _until(intent.entered.is_set, "the intent record")
        assert mcp.relay.lane.in_flight == 1
        task.cancel()
        intent.release.set()
        await _until(final.entered.is_set, "the cancelled record")
        assert mcp.relay.lane.in_flight == 0
    finally:
        intent.release.set()
        final.release.set()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert [r["action"] for r in _records(settings)] == ["intent", "cancelled"]
    assert not marker.exists()


@pytest.mark.parametrize(
    ("hashing", "consumed"),
    [(2, False), (3, True)],
    ids=["before-the-token-is-used", "after-the-token-is-used"],
)
async def test_cancel_while_hashing_bound_files_is_recorded(
    settings: Settings,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    hashing: int,
    consumed: bool,
) -> None:
    script, marker = tmp_path / "job.sh", tmp_path / "marker"
    script.write_text(f"touch {marker}\nrm -rf {tmp_path / 'victim'}\n")
    arguments = {"command": f"bash {script}"}
    mcp: Any = build_server(settings.model_copy(update={"confirm_tier3": True}))
    # Hashing runs at the plan, again before the token is looked up, and again
    # once the call holds its execution slot.
    gate = _Gate(server_module.bind_content, on_call=hashing)
    monkeypatch.setattr(server_module, "bind_content", gate)
    plan = text((await mcp.call_tool("shell_exec", arguments)).content)
    match = re.search(r'token="([^"]+)"', plan)
    assert match is not None, plan
    await mcp.call_tool("operation_confirm", {"token": match.group(1)})

    await _cancel_inside(gate, lambda: mcp.call_tool("shell_exec", arguments))

    record = _records(settings, "shell_exec")[-1]
    assert record["action"] == "cancelled" and not marker.exists()
    assert record.get("confirm_consumed", False) is consumed
    assert mcp.relay.lane.in_flight == 0


@pytest.mark.parametrize("use_shell", [True, False], ids=["shell", "argv"])
async def test_cancel_during_spawn_kills_what_the_shell_started(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, use_shell: bool
) -> None:
    pidfile = tmp_path / "pid"
    command = f"sleep 30 & echo $$ > {pidfile}; wait"
    if not use_shell:
        command = shlex.join(["/bin/sh", "-c", command])
    loop = asyncio.get_running_loop()
    connect = loop.connect_read_pipe
    release = asyncio.Event()

    async def slow_connect(*args: Any) -> Any:
        # The shell exists and runs; asyncio is still wiring up its pipes.
        await release.wait()
        return await connect(*args)

    monkeypatch.setattr(loop, "connect_read_pipe", slow_connect)
    try:
        async with anyio.create_task_group() as group:
            group.start_soon(lambda: run_command(command, timeout=60, use_shell=use_shell))
            await _until(lambda: _pid(pidfile), "the shell to start its child")
            group.cancel_scope.cancel()
            # Let the cancelled call finish connecting its pipes and
            # reclaim the child before the task group itself can exit.
            loop.call_soon(release.set)
    finally:
        release.set()

    try:
        await _group_gone(_pid(pidfile))
    finally:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(_pid(pidfile), signal.SIGKILL)


@pytest.mark.parametrize("kind", ["argv", "shell", "script", "failed"])
async def test_cancelled_launch_keeps_its_slot(
    settings: Settings, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    mcp: Any = build_server(settings.model_copy(update={"max_concurrent_calls": 1}))
    lane = mcp.relay.lane
    entered, finish = asyncio.Event(), asyncio.Event()
    real = asyncio.create_subprocess_shell if kind == "shell" else asyncio.create_subprocess_exec
    child: asyncio.subprocess.Process | None = None

    async def create(*args: Any, **kwargs: Any) -> asyncio.subprocess.Process:
        nonlocal child
        if entered.is_set():
            assert child is None or child.returncode is not None
            return await real(*args, **kwargs)
        if kind != "failed":
            child = await real(*args, **kwargs)
        entered.set()
        await finish.wait()
        if child is None:
            raise OSError("late launch error")
        return child

    monkeypatch.setattr(asyncio, real.__name__, create)
    tool = "shell_script" if kind == "script" else "shell_exec"
    args: dict[str, Any] = (
        {"script": "echo done"}
        if kind == "script"
        else {"command": "sleep 15", "use_shell": kind == "shell"}
    )
    first = asyncio.create_task(mcp.call_tool(tool, args))
    second = None
    try:
        await asyncio.wait_for(entered.wait(), 5)
        second = asyncio.create_task(
            mcp.call_tool("shell_exec", {"command": "true", "use_shell": kind == "shell"})
        )
        await _until(lambda: lane.queued == 1, "the second call to queue")
        first.cancel()
        await asyncio.sleep(0)
        first.cancel()
        info = await asyncio.wait_for(mcp.call_tool("server_info", {}), 5)
        assert not info.is_error
        assert (lane.in_flight, lane.queued) == (1, 1)
        assert not first.done() and not second.done()
        if child is not None:
            assert child.returncode is None
        finish.set()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(first, 5)
        assert not (await asyncio.wait_for(second, 5)).is_error
        if child is not None:
            assert child.returncode == -signal.SIGKILL
        assert (lane.in_flight, lane.queued) == (0, 0)
        assert _outcomes(mcp.relay, tool)["cancelled"] == 1
        assert [r.get("action") for r in _records(settings, tool)].count("cancelled") == 1
    finally:
        finish.set()
        for task in (first, second):
            if task is not None:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
        if child is not None and child.returncode is None:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(child.pid, signal.SIGKILL)
            await asyncio.wait_for(child.wait(), 5)
