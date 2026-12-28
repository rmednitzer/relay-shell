"""No way out of a session or a run leaves a channel open on the SSH connection.

The server's program ignores TERM, so only closing the channel ends it. With ``slots`` set,
closing the channel is not enough either: OpenSSH frees a session slot when the program ends.
"""

from __future__ import annotations

import asyncio
import contextlib
import gc
import socket
import time
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Any

import anyio
import asyncssh
import pytest
from asyncssh.stream import SSHServerStreamSession

from relay_shell import sshpool
from relay_shell.config import Settings
from relay_shell.errors import ForwardError, OutcomeUnknownError, SessionError
from relay_shell.inventory import Inventory
from relay_shell.sshpool import SshPool


async def _until(condition: Callable[[], bool], timeout: float = 3.0) -> None:
    for _ in range(int(timeout / 0.01)):
        if condition():
            return
        await asyncio.sleep(0.01)
    raise AssertionError("the condition did not become true in time")


class _Session(asyncssh.SSHServerSession):  # type: ignore[type-arg]
    def __init__(self, state: _State) -> None:
        self.state = state
        self.chan: Any = None
        self.running = True  # its program, from the opened channel on

    def connection_made(self, chan: Any) -> None:
        self.chan = chan
        self.state.sessions.append(self)
        self.state.open += 1

    def connection_lost(self, exc: Exception | None) -> None:
        self.state.open -= 1

    def pty_requested(self, *_a: Any) -> bool:
        return True

    def shell_requested(self) -> bool:
        self.state.commands.append("")
        return True

    def exec_requested(self, command: str) -> bool:
        self.state.commands.append(command)
        if self.state.proxy is not None and command == "stuck-reply":
            self.state.proxy.hold()  # the reply to this request is still to be written
        if command == "lost":
            self.state.connections[-1].abort()
        if command == "lost-reply":
            # No failure reply reaches the client. Only this channel closes.
            self.chan.abort()
            return False
        return command != "refused"

    def session_started(self) -> None:
        self.chan.write("ready\n")
        command = self.state.commands[-1]
        if command == "ok":
            self.running = False
            self.chan.exit(0)
        elif command == "eof-only":
            self.chan.write_eof()

    def signal_received(self, signal: str) -> None:
        self.state.signals.append(signal)  # and keep running

    def data_received(self, data: str, datatype: Any) -> None:
        self.state.received.append(data)
        if self.state.stop_reading:
            self.chan.pause_reading()  # no more window for the client

    def eof_received(self) -> bool:
        return True


class _Sftp(asyncssh.SFTPServer):
    def __init__(self, state: _State, chan: Any, session: _Session | None = None) -> None:
        super().__init__(chan)
        self.state = state
        self.session = session
        state.sftp_started += 1

    def exit(self) -> None:
        self.state.sftp_ended += 1
        if self.session is not None:
            self.session.running = False


class _State:
    def __init__(self) -> None:
        self.open = 0
        self.sessions: list[_Session] = []
        self.commands: list[str] = []
        self.signals: list[str] = []
        self.stop_reading = False
        # Set to hold the server's answer to a channel open until released.
        self.gate: asyncio.Event | None = None
        self.asked = asyncio.Event()
        self.sftp_started = 0
        self.sftp_ended = 0
        self.connections: list[Any] = []
        self.lost = 0  # connections that ended
        self.proxy: _Proxy | None = None
        self.received: list[str] = []
        # Programs that may run on a connection, or on all of them together.
        self.slots: int | None = None
        self.shared = False
        self.refusal = asyncssh.OPEN_CONNECT_FAILED  # what OpenSSH answers
        self.sftp = False

    def new_session(self, sessions: list[_Session]) -> Any:
        """The answer to an open request on the connection that holds ``sessions``."""
        counted = self.sessions if self.shared else sessions
        if self.slots is not None and sum(s.running for s in counted) >= self.slots:
            raise asyncssh.ChannelOpenError(self.refusal, "open failed")
        session = _Session(self)
        sessions.append(session)
        if self.sftp:
            return SSHServerStreamSession(None, lambda chan: _Sftp(self, chan, session), 3)
        return session


class _Proxy:
    """A TCP relay that can stop delivering the server's bytes to the client."""

    def __init__(self) -> None:
        self.flowing = asyncio.Event()
        self.flowing.set()
        self.held = asyncio.Event()
        self.tasks: set[asyncio.Task[None]] = set()
        self.port = 0
        self._server: Any = None

    def hold(self) -> None:
        self.held.clear()
        self.flowing.clear()

    def release(self) -> None:
        self.flowing.set()

    async def start(self, upstream: int) -> None:
        async def _pipe(reader: Any, writer: Any, gated: bool) -> None:
            try:
                with contextlib.suppress(OSError):
                    while data := await reader.read(65536):
                        if gated and not self.flowing.is_set():
                            self.held.set()
                            await self.flowing.wait()
                        writer.write(data)
            finally:
                writer.close()

        async def _accept(reader: Any, writer: Any) -> None:
            up_reader, up_writer = await asyncio.open_connection("127.0.0.1", upstream)
            self.tasks.add(asyncio.create_task(_pipe(reader, up_writer, False)))
            self.tasks.add(asyncio.create_task(_pipe(up_reader, writer, True)))

        self._server = await asyncio.start_server(_accept, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        self._server.close()
        for task in self.tasks:
            task.cancel()
        await asyncio.gather(*self.tasks, return_exceptions=True)


class _Env:
    def __init__(self, pool: SshPool, state: _State, port: int) -> None:
        self.pool = pool
        self.state = state
        self.kw: dict[str, Any] = {"user": "tester", "port": port, "known_hosts": "ignore"}

    def pins(self) -> int:
        return sum(entry.pins for entry in self.pool._conns.values())

    async def forward(self, spec: str) -> Any:
        return await self.pool.add_forward("127.0.0.1", spec, connect_kwargs=self.kw)

    def remote_ports(self) -> list[int]:
        """The ports that the server has open for the last connection."""
        return [port for _host, port in self.state.connections[-1]._local_listeners]

    async def run(self, command: str, timeout: float = 5) -> tuple[str, int | None]:
        return await self.pool.run(
            "127.0.0.1",
            command,
            timeout=timeout,  # type: ignore[arg-type]
            connect_kwargs=self.kw,
        )

    async def spawn(self) -> Any:
        return await self.pool.open_process(
            "127.0.0.1", command="", cols=80, rows=24, connect_kwargs=self.kw
        )

    async def upload(self, folder: Path) -> None:
        self.state.sftp = True
        source, copy = folder / "source", folder / "copy"
        source.write_bytes(b"content")
        await self.pool.sftp_put(
            "127.0.0.1", str(source), str(copy), recurse=False, connect_kwargs=self.kw
        )
        assert copy.read_bytes() == b"content" and self.state.sftp_started == 1

    async def assert_released(self) -> None:
        """The server holds no channel, and the same connection still works."""
        await _until(lambda: self.state.open == 0)
        assert self.pins() == 0
        connections = len(self.state.connections)
        out, code = await self.run("ok")
        assert (out, code) == ("ready\n", 0)
        assert len(self.state.connections) == connections == 1


@pytest.fixture
async def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[_Env]:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(sshpool, "_CLOSE_TIMEOUT", 0.2, raising=False)
    monkeypatch.setattr(sshpool, "_WAIT_CLOSED_TIMEOUT", 0.2)
    state = _State()

    class _Server(asyncssh.SSHServer):
        def connection_made(self, conn: Any) -> None:
            self.sessions: list[_Session] = []
            state.connections.append(conn)

        def connection_lost(self, exc: Exception | None) -> None:
            state.lost += 1

        def begin_auth(self, username: str) -> bool:
            return False

        def connection_requested(self, *_addresses: Any) -> bool:
            return True  # what an `L:` forward asks for

        def server_requested(self, _host: str, _port: int) -> bool:
            return True  # and an `R:` forward

        def session_requested(self) -> Any:
            gate = state.gate
            if gate is None:
                return state.new_session(self.sessions)

            async def _later() -> Any:
                state.asked.set()
                await gate.wait()
                return state.new_session(self.sessions)

            return _later()

    server = await asyncssh.create_server(
        _Server,
        "127.0.0.1",
        0,
        server_host_keys=[asyncssh.generate_private_key("ssh-ed25519")],
        line_editor=False,  # the program reads the terminal itself
        max_sessions=100,  # `slots` limits them where a test needs it
    )
    proxy = _Proxy()
    await proxy.start(server.sockets[0].getsockname()[1])
    state.proxy = proxy
    settings = Settings(
        audit_path=str(tmp_path / "a.jsonl"),
        ssh_known_hosts="ignore",
        ssh_keepalive=0,
        ssh_config=str(tmp_path / "none"),
    )
    pool = SshPool(settings=settings, inventory=Inventory(settings.ssh_config, "").load())
    # Nothing may be left for asyncio to report: no unretrieved exception, no lost task.
    reported: list[dict[str, Any]] = []
    loop = asyncio.get_running_loop()
    loop.set_exception_handler(lambda _loop, context: reported.append(context))
    try:
        yield _Env(pool, state, proxy.port)
    finally:
        if state.gate is not None:
            state.gate.set()
        proxy.release()
        await pool.close_all()
        await proxy.stop()
        server.close()
        await server.wait_closed()
        gc.collect()
        await asyncio.sleep(0)
        loop.set_exception_handler(None)
        assert reported == []


async def _cancel(task: asyncio.Task[Any]) -> None:
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


async def test_closing_a_session_closes_the_channel(env: _Env) -> None:
    transport = await env.spawn()
    assert env.state.open == 1
    await transport.aclose()
    assert env.state.signals == ["TERM"]
    await env.assert_released()


async def test_closing_a_session_with_unsent_input_closes_the_channel(
    env: _Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sshpool, "_DRAIN_TIMEOUT", 0.1)
    env.state.stop_reading = True
    transport = await env.spawn()
    # More than the channel window, so part of it cannot be sent.
    await transport.write(b"x" * (4 * 1024 * 1024))
    await transport.drain()  # gives up after a while
    assert transport._p.channel.get_write_buffer_size()
    await transport.aclose()
    # The server does not finish a channel it stopped reading, but it got the close.
    server_side = env.state.sessions[0].chan
    await _until(server_side.is_closing)
    assert env.pins() == 0
    assert (await env.run("ok"))[1] == 0


async def test_text_for_a_remote_that_does_not_read_is_limited(
    env: _Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sshpool, "_DRAIN_TIMEOUT", 0.05)
    env.state.stop_reading = True
    transport = await env.spawn()
    text = b"x" * (1024 * 1024)
    pending = transport._p.channel.get_write_buffer_size
    with pytest.raises(SessionError, match="not reading input"):
        for _ in range(10):  # the channel window takes the first of them
            await transport.write(text)
            await transport.drain()
    assert sshpool._MAX_PENDING_WRITE < pending() <= sshpool._MAX_PENDING_WRITE + len(text)
    await transport.aclose()


@pytest.mark.parametrize("ends", ["program", "connection", "relay"])
async def test_a_text_that_a_closing_channel_drops_is_an_error(
    env: _Env, monkeypatch: pytest.MonkeyPatch, ends: str
) -> None:
    monkeypatch.setattr(sshpool, "_DRAIN_TIMEOUT", 0.5)
    monkeypatch.setattr(sshpool, "_CLOSE_TIMEOUT", 1.0)  # the wait below ends first
    env.state.stop_reading = True
    transport = await env.spawn()
    await transport.write(b"x" * (4 * 1024 * 1024))  # more than the channel window
    waiting = asyncio.create_task(transport.drain())
    await asyncio.sleep(0.05)
    assert not waiting.done()
    closing = None
    if ends == "program":
        env.state.sessions[0].chan.exit(1)
    elif ends == "connection":
        env.state.connections[0].abort()
    else:
        closing = asyncio.create_task(transport.aclose())
    with pytest.raises(SessionError, match="part of it may be lost"):
        await waiting
    await (closing or transport.aclose())


async def test_a_text_for_a_closed_channel_is_an_error(env: _Env) -> None:
    transport = await env.spawn()
    await transport.aclose()
    with pytest.raises(SessionError, match="nothing was sent"):
        await transport.write(b"ls\n")
    await transport.drain()


@pytest.mark.parametrize("cancels", ["task", "scope"])
async def test_cancelled_run_closes_the_channel(env: _Env, cancels: str) -> None:
    if cancels == "task":
        task = asyncio.create_task(env.run("stuck", 60))
        await _until(lambda: env.state.commands == ["stuck"])
        await _cancel(task)
    else:
        # A cancel scope cancels again at every await until it is left.
        with anyio.CancelScope() as scope:
            async with anyio.create_task_group() as group:
                group.start_soon(env.run, "stuck", 60)
                await _until(lambda: env.state.commands == ["stuck"])
                scope.cancel()
    await env.assert_released()
    assert env.state.signals == ["TERM"]


async def test_timed_out_run_closes_the_channel(env: _Env) -> None:
    out, code = await env.run("stuck", 0.3)
    assert code is None and out.startswith("[TIMEOUT after 0.3s] outcome unknown")
    await env.assert_released()


async def test_run_cancelled_before_the_command_is_answered(env: _Env) -> None:
    await env.run("ok")
    proxy = env.state.proxy
    assert proxy is not None
    task = asyncio.create_task(env.run("stuck-reply", 60))
    await asyncio.wait_for(proxy.held.wait(), 3)
    await _cancel(task)
    # The channel closes at once, not only when the server's answer arrives.
    await _until(lambda: env.state.open == 0)
    proxy.release()
    await env.assert_released()


async def test_run_cancelled_while_the_channel_opens_never_runs_the_command(env: _Env) -> None:
    env.state.gate = asyncio.Event()
    task = asyncio.create_task(env.run("stuck", 60))
    await asyncio.wait_for(env.state.asked.wait(), 3)
    await _cancel(task)
    assert len(env.pool._opening) == 1  # the event loop keeps only a weak reference
    env.state.gate.set()
    env.state.gate = None
    await _until(lambda: len(env.state.sessions) == 1)
    await env.assert_released()
    assert env.state.commands == ["ok"] and not env.pool._opening


async def test_run_timed_out_while_the_channel_opens_never_runs_the_command(env: _Env) -> None:
    env.state.gate = asyncio.Event()
    out, code = await env.run("stuck", 0.3)
    assert code is None and out.startswith("[TIMEOUT after 0.3s] outcome unknown")
    env.state.gate.set()
    env.state.gate = None
    await _until(lambda: len(env.state.sessions) == 1)
    await env.assert_released()
    assert env.state.commands == ["ok"]


async def test_session_cancelled_while_the_channel_opens_is_never_started(env: _Env) -> None:
    env.state.gate = asyncio.Event()
    task = asyncio.create_task(env.spawn())
    await asyncio.wait_for(env.state.asked.wait(), 3)
    await _cancel(task)
    env.state.gate.set()
    env.state.gate = None
    await _until(lambda: len(env.state.sessions) == 1)
    await env.assert_released()
    assert env.state.commands == ["ok"]


async def _abandon(env: _Env, count: int) -> asyncio.Event:
    """Cancel ``count`` calls whose channel the server neither opens nor refuses."""
    env.state.gate = gate = asyncio.Event()
    for _ in range(count):
        env.state.asked.clear()
        task = asyncio.create_task(env.run("stuck", 60))
        await asyncio.wait_for(env.state.asked.wait(), 3)
        await _cancel(task)
    env.state.gate = None  # later requests are answered, these only with the gate
    return gate


@pytest.fixture
def three_abandoned(monkeypatch: pytest.MonkeyPatch) -> None:
    """A smaller limit, for the tests that do not depend on its value."""
    monkeypatch.setattr(sshpool, "_MAX_ABANDONED", 3, raising=False)


async def test_unanswered_channels_do_not_pile_up_on_a_connection(env: _Env) -> None:
    gate = await _abandon(env, 9)  # ADR 0012 and the changelog name ten
    assert (await env.run("ok"))[1] == 0
    assert len(env.state.connections) == 1 and len(env.pool._opening) == 9
    gates = [gate, await _abandon(env, 1)]
    # The next call gets a new connection. The old one closes, and with it what waited there.
    assert (await env.run("ok"))[1] == 0
    assert len(env.state.connections) == 2
    await _until(lambda: env.state.lost == 1 and not env.pool._opening)
    for late in gates:
        late.set()
    assert env.state.commands == ["ok", "ok"]


@pytest.mark.usefixtures("three_abandoned")
async def test_a_connection_with_unanswered_channels_stays_open_for_its_holder(env: _Env) -> None:
    transport = await env.spawn()
    gate = await _abandon(env, 3)
    assert (await env.run("ok"))[1] == 0
    assert len(env.state.connections) == 2 and env.state.lost == 0
    await transport.write(b"still here\n")
    await _until(lambda: "".join(env.state.received) == "still here\n")
    await transport.aclose()
    await _until(lambda: env.state.lost == 1 and not env.pool._opening)
    gate.set()


@pytest.mark.usefixtures("three_abandoned")
async def test_late_answers_make_room_on_the_connection_again(env: _Env) -> None:
    (await _abandon(env, 3)).set()
    await _until(lambda: not env.pool._opening)
    await env.assert_released()  # on the same connection


@pytest.mark.parametrize("kind", ["run", "timeout", "session", "upload", "forward"])
async def test_every_kind_of_unanswered_channel_counts(
    env: _Env, tmp_path: Path, kind: str
) -> None:
    await env.run("ok")
    proxy = env.state.proxy
    assert proxy is not None
    (entry,) = env.pool._conns.values()
    proxy.hold()
    if kind == "timeout":
        assert "[TIMEOUT" in (await env.run("ok", 0.2))[0]
    else:
        calls: dict[str, Callable[[], Any]] = {
            "run": lambda: env.run("ok", 60),
            "session": env.spawn,
            "upload": lambda: env.upload(tmp_path),
            "forward": lambda: env.forward("R:0:127.0.0.1:9"),
        }
        task = asyncio.ensure_future(calls[kind]())
        await asyncio.wait_for(proxy.held.wait(), 3)
        await _cancel(task)
    assert entry.abandoned == 1
    proxy.release()
    await _until(lambda: entry.abandoned == 0 and not env.pool._opening)


@pytest.mark.parametrize("end", ["close_all", "dropped"])
async def test_connection_ending_while_an_abandoned_channel_opens(env: _Env, end: str) -> None:
    env.state.gate = asyncio.Event()
    task = asyncio.create_task(env.run("stuck", 60))
    await asyncio.wait_for(env.state.asked.wait(), 3)
    await _cancel(task)
    if end == "close_all":
        await env.pool.close_all()
    else:
        env.state.connections[0].abort()
    await _until(lambda: not env.pool._opening)
    assert env.state.commands == []


async def test_connection_dropped_while_a_caller_waits_for_the_channel(env: _Env) -> None:
    env.state.gate = asyncio.Event()
    task = asyncio.create_task(env.run("stuck", 60))
    await asyncio.wait_for(env.state.asked.wait(), 3)
    env.state.connections[0].abort()
    with pytest.raises(asyncssh.ChannelOpenError):
        await task
    assert env.pins() == 0


async def test_run_closes_a_channel_held_open_after_the_output_ended(env: _Env) -> None:
    out, code = await env.run("eof-only")
    assert code is None and out == "[exit unknown]\nready\n"
    await env.assert_released()


async def test_session_close_cancelled_again_still_closes_and_unpins(env: _Env) -> None:
    transport = await env.spawn()
    # The pool lock is busy, so releasing the pin must not need it.
    async with env.pool._lock:
        with anyio.move_on_after(0.05) as scope:
            await transport.aclose()
    assert scope.cancelled_caught
    await env.assert_released()


@pytest.mark.parametrize(
    "refusal",
    [
        asyncssh.OPEN_CONNECT_FAILED,
        asyncssh.OPEN_ADMINISTRATIVELY_PROHIBITED,
        asyncssh.OPEN_RESOURCE_SHORTAGE,
    ],
)
@pytest.mark.parametrize("ends", ["timeout", "cancel", "session"])
async def test_programs_that_outlive_their_calls_do_not_block_the_host(
    env: _Env, ends: str, refusal: int
) -> None:
    env.state.slots = 2
    env.state.refusal = refusal
    for n in range(1, 4):  # the third one finds the first connection full
        if ends == "timeout":
            assert (await env.run("stuck", 0.1))[0].startswith("[TIMEOUT")
        elif ends == "cancel":
            task = asyncio.create_task(env.run("stuck", 60))
            await _until(lambda n=n: len(env.state.commands) == n)  # type: ignore[misc]
            await _cancel(task)
        else:
            await (await env.spawn()).aclose()
    assert await env.run("ok") == ("ready\n", 0)
    assert env.state.commands == ["" if ends == "session" else "stuck"] * 3 + ["ok"]
    # The full connection is closed, so nothing of it is left on the server or here.
    assert len(env.state.connections) == 2
    await _until(lambda: env.state.lost == 1)
    assert env.pins() == 0 and not env.pool._retired
    assert await env.run("ok") == ("ready\n", 0)  # on the new one
    assert len(env.state.connections) == 2


@pytest.mark.parametrize("holder", ["session", "forward", "command"])
async def test_a_full_connection_stays_open_for_its_holder(env: _Env, holder: str) -> None:
    env.state.slots = 1
    transport = handle = task = None
    if holder == "session":
        transport = await env.spawn()
    elif holder == "command":
        task = asyncio.create_task(env.run("stuck", 60))
        await _until(lambda: env.state.commands == ["stuck"])
    else:
        await env.run("stuck", 0.1)
        handle = await env.pool.add_forward("127.0.0.1", "L:0:127.0.0.1:9", connect_kwargs=env.kw)
    for _ in range(2):
        assert await env.run("ok") == ("ready\n", 0)
    assert len(env.state.connections) == 2 and env.state.lost == 0
    assert [entry.pins for entry in env.pool._retired] == [1]
    if transport is not None:
        await transport.write(b"text")
        await _until(lambda: env.state.received == ["text"])
        await transport.aclose()
    elif task is not None:
        await _cancel(task)
    else:
        assert handle is not None
        assert [row["id"] for row in env.pool.list_forwards()] == [handle.id]
        await env.pool.close_forward(handle.id)
    await _until(lambda: env.state.lost == 1)
    assert not env.pool._retired and env.pins() == 0
    assert await env.run("ok") == ("ready\n", 0)
    assert len(env.state.connections) == 2


@pytest.mark.parametrize("call", ["session", "upload"])
async def test_every_call_leaves_a_full_connection(env: _Env, tmp_path: Path, call: str) -> None:
    env.state.slots = 1
    await env.run("stuck", 0.1)
    if call == "session":
        await (await env.spawn()).aclose()
        assert env.state.commands == ["stuck", ""]
    else:
        await env.upload(tmp_path)
    assert len(env.state.connections) == 2
    await _until(lambda: env.state.lost == 1)


async def test_an_upload_counts_as_a_use_of_its_connection(env: _Env, tmp_path: Path) -> None:
    await env.upload(tmp_path)
    env.state.slots = 0
    with pytest.raises(asyncssh.ChannelOpenError, match="open failed"):
        await env.run("ok")
    assert len(env.state.connections) == 2


async def test_a_session_holds_the_new_connection(env: _Env) -> None:
    env.state.slots = 1
    await env.run("stuck", 0.1)
    transport = await env.spawn()
    assert len(env.state.connections) == 2 and env.pins() == 1
    await transport.aclose()
    assert env.pins() == 0


async def test_calls_refused_together_share_the_new_connection(env: _Env) -> None:
    env.state.slots = 3
    for _ in range(3):
        await env.run("stuck", 0.1)
    results = await asyncio.gather(*(env.run("ok") for _ in range(3)))
    assert results == [("ready\n", 0)] * 3
    assert len(env.state.connections) == 2


async def test_a_burst_on_a_new_connection_gets_a_second_one(env: _Env) -> None:
    env.state.slots = 2
    calls = [asyncio.create_task(env.run("stuck", 60)) for _ in range(3)]
    await _until(lambda: len(env.state.commands) == 3)
    assert len(env.state.connections) == 2 and env.state.lost == 0
    for call in calls:
        await _cancel(call)


async def test_first_transfers_in_parallel_get_a_second_connection(
    env: _Env, tmp_path: Path
) -> None:
    env.state.sftp = True
    env.state.slots = 2
    source = tmp_path / "source"
    source.write_bytes(b"content")
    copies = [tmp_path / f"copy{n}" for n in range(3)]
    await asyncio.gather(
        *(
            env.pool.sftp_put(
                "127.0.0.1", str(source), str(copy), recurse=False, connect_kwargs=env.kw
            )
            for copy in copies
        )
    )
    assert [copy.read_bytes() for copy in copies] == [b"content"] * 3
    assert len(env.state.connections) == 2
    await _until(lambda: env.state.lost == 1)


async def test_a_full_connection_stays_in_use_if_no_new_one_can_be_made(
    env: _Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    env.state.slots = 1
    await env.run("stuck", 0.1)
    logins = 0

    async def _refuse(*_args: Any, **_options: Any) -> Any:
        nonlocal logins
        logins += 1
        await asyncio.sleep(0.05)
        raise ConnectionRefusedError("no new connection")

    monkeypatch.setattr(asyncssh, "connect", _refuse)
    for n in (1, 2):
        errors = await asyncio.gather(*(env.run("ok") for _ in range(2)), return_exceptions=True)
        assert [str(error) for error in errors] == ["no new connection"] * 2
        assert logins == n  # one for both
    env.state.sessions[0].running = False  # the program has ended
    assert await env.run("ok") == ("ready\n", 0)
    assert env.state.commands == ["stuck", "ok"]
    assert len(env.state.connections) == 1 and env.state.lost == 0
    assert env.pins() == 0 and not env.pool._retired


async def test_a_call_cancelled_during_the_new_login_leaves_it_to_the_others(
    env: _Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    env.state.slots = 1
    await env.run("stuck", 0.1)
    connect = asyncssh.connect
    logins: list[asyncio.Event] = []

    async def _held(*args: Any, **options: Any) -> Any:
        logins.append(asyncio.Event())
        await logins[-1].wait()
        return await connect(*args, **options)

    monkeypatch.setattr(asyncssh, "connect", _held)
    first = asyncio.create_task(env.run("ok"))
    await _until(lambda: len(logins) == 1)
    second = asyncio.create_task(env.run("ok"))
    await _until(lambda: env.pins() == 2)
    await _cancel(first)
    await _until(lambda: len(logins) == 2)
    logins[-1].set()
    assert await second == ("ready\n", 0)
    assert env.state.commands == ["stuck", "ok"] and len(env.state.connections) == 2


async def test_a_call_is_tried_on_one_new_connection_only(env: _Env) -> None:
    env.state.slots = 1
    await env.run("stuck", 0.1)
    first = asyncio.create_task(env.run("stuck", 60))
    second = asyncio.create_task(env.run("ok"))  # finds the new connection full as well
    with pytest.raises(asyncssh.ChannelOpenError, match="open failed"):
        await second
    assert len(env.state.connections) == 2
    await _until(lambda: env.state.commands == ["stuck", "stuck"])
    await _cancel(first)


async def test_a_server_that_opens_no_channel_keeps_its_connection(env: _Env) -> None:
    env.state.slots = 0
    for _ in range(3):
        with pytest.raises(asyncssh.ChannelOpenError, match="open failed"):
            await env.run("ok")
    assert len(env.state.connections) == 1 and env.state.lost == 0
    assert env.state.commands == [] and env.pins() == 0


async def test_calls_in_parallel_to_such_a_server_make_one_more_connection(env: _Env) -> None:
    env.state.slots = 0
    errors = await asyncio.gather(*(env.run("ok") for _ in range(5)), return_exceptions=True)
    assert [str(error) for error in errors] == ["open failed"] * 5
    with pytest.raises(asyncssh.ChannelOpenError, match="open failed"):
        await env.run("ok")
    assert len(env.state.connections) == 2
    await _until(lambda: env.state.lost == 1)
    assert env.pins() == 0 and not env.pool._retired


async def test_a_channel_refused_on_the_new_connection_too_is_an_error(env: _Env) -> None:
    env.state.slots = 1
    env.state.shared = True
    await env.run("stuck", 0.1)
    for _ in range(3):
        with pytest.raises(asyncssh.ChannelOpenError, match="open failed"):
            await env.run("ok")
    assert len(env.state.connections) == 2  # not one more for every call
    assert env.state.commands == ["stuck"] and env.pins() == 0


@pytest.mark.parametrize(
    ("command", "error"),
    [("refused", asyncssh.ChannelOpenError), ("lost", OutcomeUnknownError)],
)
async def test_a_command_that_was_sent_is_not_sent_again(
    env: _Env, command: str, error: type[Exception]
) -> None:
    await env.run("ok")
    with pytest.raises(error):
        await env.run(command)
    assert env.state.commands == ["ok", command]
    assert len(env.state.connections) == 1


@pytest.mark.parametrize("pty", [False, True])
@pytest.mark.parametrize(
    ("command", "error"),
    [("refused", asyncssh.ChannelOpenError), ("lost-reply", OutcomeUnknownError)],
)
async def test_a_closed_channel_is_distinct_from_an_explicit_command_refusal(
    env: _Env, pty: bool, command: str, error: type[Exception]
) -> None:
    await env.run("ok")  # a pre-dispatch channel refusal would qualify for a fresh login
    with pytest.raises(error) as caught:
        if pty:
            await env.pool.open_process(
                "127.0.0.1", command=command, cols=80, rows=24, connect_kwargs=env.kw
            )
        else:
            await env.run(command)
    if command == "lost-reply":
        assert "outcome unknown" in str(caught.value)
    assert env.state.commands == ["ok", command]
    await env.assert_released()


async def test_an_unknown_kind_of_channel_is_not_tried_again(env: _Env) -> None:
    env.state.slots = 1
    env.state.refusal = asyncssh.OPEN_UNKNOWN_CHANNEL_TYPE
    await env.run("stuck", 0.1)
    with pytest.raises(asyncssh.ChannelOpenError):
        await env.run("ok")
    assert len(env.state.connections) == 1


async def test_a_connection_that_ended_before_its_use_is_replaced(
    env: _Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    await env.run("ok")
    pin = env.pool._pin

    async def _late_pin(conn: Any) -> Any:
        # Another call replaced the full connection while this one waited for the lock.
        monkeypatch.setattr(env.pool, "_pin", pin)
        assert await env.pool.connect("127.0.0.1", **env.kw, instead_of=conn) is not conn
        return await pin(conn)

    monkeypatch.setattr(env.pool, "_pin", _late_pin)
    assert await env.run("ok") == ("ready\n", 0)
    assert len(env.state.connections) == 2
    await _until(lambda: env.state.lost == 1)


async def test_a_call_that_already_has_the_replaced_connection_holds_it(
    env: _Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    first = await env.spawn()
    pin = env.pool._pin

    async def _late_pin(conn: Any) -> Any:
        monkeypatch.setattr(env.pool, "_pin", pin)
        assert await env.pool.connect("127.0.0.1", **env.kw, instead_of=conn) is not conn
        return await pin(conn)

    monkeypatch.setattr(env.pool, "_pin", _late_pin)
    second = await env.spawn()
    await first.aclose()
    await second.write(b"text")  # its connection is still open
    await _until(lambda: env.state.received == ["text"])
    assert len(env.state.connections) == 2 and env.state.lost == 0
    await second.aclose()
    await _until(lambda: env.state.lost == 1)


async def test_the_second_try_gets_the_rest_of_the_timeout(env: _Env) -> None:
    env.state.slots = 1
    await env.run("stuck", 0.1)
    env.state.gate = asyncio.Event()
    started = time.monotonic()
    task = asyncio.create_task(env.run("stuck", 2))
    await asyncio.wait_for(env.state.asked.wait(), 3)
    await asyncio.sleep(1.6)
    env.state.gate.set()
    env.state.gate = None
    out, code = await task
    assert code is None and out.startswith("[TIMEOUT after 2s] outcome unknown")
    assert env.state.commands == ["stuck", "stuck"]
    assert time.monotonic() - started < 3  # a full second timeout would take 3.6


async def test_shutdown_closes_a_replaced_connection(env: _Env) -> None:
    env.state.slots = 1
    transport = await env.spawn()
    await env.run("ok")
    assert len(env.pool._retired) == 1
    await env.pool.close_all()
    await _until(lambda: env.state.lost == 2)
    await transport.aclose()


async def test_a_call_that_the_shutdown_refuses_makes_no_new_connection(env: _Env) -> None:
    await env.run("ok")
    env.state.gate = asyncio.Event()
    task = asyncio.create_task(env.run("stuck"))
    await asyncio.wait_for(env.state.asked.wait(), 3)
    await env.pool.close_all()
    with pytest.raises(asyncssh.ChannelOpenError, match="closed"):
        await task
    assert env.state.commands == ["ok"]
    assert len(env.state.connections) == 1 and not env.pool._conns


async def test_a_waiting_call_that_leaves_does_not_end_the_login(
    env: _Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    connect = asyncssh.connect
    release = asyncio.Event()
    logins = 0

    async def _held(*args: Any, **options: Any) -> Any:
        nonlocal logins
        logins += 1
        await release.wait()
        return await connect(*args, **options)

    monkeypatch.setattr(asyncssh, "connect", _held)
    first = asyncio.create_task(env.run("ok"))
    await _until(lambda: logins == 1)
    second = asyncio.create_task(env.run("ok"))
    await asyncio.sleep(0.05)
    await _cancel(second)
    release.set()
    assert await asyncio.wait_for(first, 3) == ("ready\n", 0)
    assert logins == 1 and env.state.commands == ["ok"]


@pytest.mark.parametrize(
    ("spec", "first_check"),
    [("L:0:127.0.0.1:9", "list"), ("R:0:127.0.0.1:9", "count"), ("D:0", "limit")],
)
async def test_a_lost_connection_frees_its_forward_slot(
    env: _Env, monkeypatch: pytest.MonkeyPatch, spec: str, first_check: str
) -> None:
    monkeypatch.setattr(
        env.pool, "settings", env.pool.settings.model_copy(update={"max_forwards": 1})
    )
    old = await env.forward(spec)
    entry = old.entry
    assert entry.pins == 1 and env.pool.forward_count() == 1
    with pytest.raises(ForwardError, match="forward limit reached"):
        await env.forward(spec)
    env.state.connections[0].abort()
    await _until(entry.conn.is_closed)
    if first_check == "list":
        assert env.pool.list_forwards() == []
    elif first_check == "count":
        assert env.pool.forward_count() == 0
    # Even without a list or metrics scrape, a new forward can use the slot.
    new = await env.forward(spec)
    assert entry.pins == 0 and new.entry.pins == 1
    assert env.pool.forward_count() == 1
    assert [row["id"] for row in env.pool.list_forwards()] == [new.id]
    assert "unknown forward" in await env.pool.close_forward(old.id)
    assert new.entry.pins == 1
    await env.pool.close_forward(new.id)
    await _until(lambda: new.entry.pins == 0)


async def test_a_connection_removed_before_pinning_cannot_own_a_forward(
    env: _Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A caller sharing a login can wake after the pool has removed the entry.
    async def lost_owner(conn: Any) -> None:
        return None

    monkeypatch.setattr(env.pool, "_pin", lost_owner)
    with pytest.raises(ForwardError, match="no longer in the pool"):
        await env.forward("D:0")
    assert env.pool.list_forwards() == []


async def test_a_forward_that_lost_its_connection_while_opening_is_not_listed(
    env: _Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    listen = asyncssh.SSHClientConnection.forward_local_port

    async def lose_reply(conn: Any, *args: Any) -> Any:
        listener = await listen(conn, *args)
        env.state.connections[0].abort()
        await _until(conn.is_closed)
        return listener

    monkeypatch.setattr(asyncssh.SSHClientConnection, "forward_local_port", lose_reply)
    with pytest.raises(ForwardError, match="connection closed"):
        await env.forward("L:0:127.0.0.1:9")
    assert env.pool.list_forwards() == [] and env.pins() == 0


async def test_a_forward_without_a_free_slot_does_not_block_the_pool(
    env: _Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    release = asyncio.Event()
    closed: list[int] = []

    class _Listener:
        def get_port(self) -> int:
            return 0

        def close(self) -> None:
            closed.append(id(self))

        async def wait_closed(self) -> None:
            await release.wait()

    async def _listen(*_args: Any) -> _Listener:
        await asyncio.sleep(0.05)  # both calls have passed the first check
        return _Listener()

    monkeypatch.setattr(asyncssh.SSHClientConnection, "forward_local_port", _listen)
    monkeypatch.setattr(
        env.pool, "settings", env.pool.settings.model_copy(update={"max_forwards": 1})
    )
    calls = [
        asyncio.create_task(
            env.pool.add_forward("127.0.0.1", "L:0:127.0.0.1:9", connect_kwargs=env.kw)
        )
        for _ in range(2)
    ]
    await _until(lambda: len(closed) == 1)
    assert await asyncio.wait_for(env.run("ok"), 3) == ("ready\n", 0)
    release.set()
    results = await asyncio.gather(*calls, return_exceptions=True)
    assert [str(r) for r in results if isinstance(r, ForwardError)] == [
        "forward limit reached (1); close an existing forward first"
    ]
    assert env.pool.forward_count() == 1 and env.pins() == 1


def _is_free(port: int) -> bool:
    with socket.socket() as probe, contextlib.suppress(OSError):
        probe.bind(("127.0.0.1", port))
        return True
    return False


async def test_a_cancelled_remote_forward_leaves_no_port_open(env: _Env) -> None:
    await env.run("ok")
    assert env.state.proxy is not None
    env.state.proxy.hold()  # the server opens the port, but its answer does not arrive
    task = asyncio.create_task(env.forward("R:0:127.0.0.1:9"))
    await _until(lambda: bool(env.remote_ports()))
    port = env.remote_ports()[0]
    await _cancel(task)
    env.state.proxy.release()
    await _until(lambda: not env.remote_ports())
    assert env.pins() == 0 and env.pool.forward_count() == 0
    handle = await env.forward(f"R:{port}:127.0.0.1:9")
    assert handle.kind == "remote" and handle.listen_port == port


@pytest.mark.parametrize(
    ("spec", "method"), [("L:0:127.0.0.1:9", "forward_local_port"), ("D:0", "forward_socks")]
)
async def test_a_cancelled_local_forward_leaves_no_port_open(
    env: _Env, monkeypatch: pytest.MonkeyPatch, spec: str, method: str
) -> None:
    listen = getattr(asyncssh.SSHClientConnection, method)
    opened: list[Any] = []

    async def _slow(*args: Any) -> Any:
        opened.append(await listen(*args))
        await asyncio.sleep(0.05)  # it listens, but the call does not know yet
        return opened[0]

    monkeypatch.setattr(asyncssh.SSHClientConnection, method, _slow)
    task = asyncio.create_task(env.forward(spec))
    await _until(lambda: bool(opened))
    port = opened[0].get_port()
    assert not _is_free(port)
    await _cancel(task)
    await _until(lambda: _is_free(port))
    assert env.pins() == 0 and env.pool.forward_count() == 0


async def test_a_closed_forward_serves_the_connections_that_it_has(env: _Env) -> None:
    async def _echo(reader: Any, writer: Any) -> None:
        while data := await reader.read(100):
            writer.write(data)
        writer.close()

    target = await asyncio.start_server(_echo, "127.0.0.1", 0)
    handle = await env.forward(f"L:0:127.0.0.1:{target.sockets[0].getsockname()[1]}")
    reader, writer = await asyncio.open_connection("127.0.0.1", handle.listen_port)
    for text in (b"one", b"two"):
        writer.write(text)
        assert await asyncio.wait_for(reader.readexactly(3), 3) == text
        if text == b"one":
            closing = env.pool.close_forward(handle.id)
            assert await asyncio.wait_for(closing, 3) == f"closed forward {handle.id}"
            assert env.pool.forward_count() == 0
            with pytest.raises(ConnectionRefusedError):
                await asyncio.open_connection("127.0.0.1", handle.listen_port)
            assert env.pins() == 1  # so the connection is not closed as an idle one
    writer.close()
    await _until(lambda: env.pins() == 0)
    target.close()


async def test_the_shutdown_ends_what_runs_through_a_closed_forward(env: _Env) -> None:
    async def _wait(reader: Any, writer: Any) -> None:
        await reader.read()
        writer.close()

    target = await asyncio.start_server(_wait, "127.0.0.1", 0)
    handle = await env.forward(f"L:0:127.0.0.1:{target.sockets[0].getsockname()[1]}")
    reader, writer = await asyncio.open_connection("127.0.0.1", handle.listen_port)
    await asyncio.wait_for(env.pool.close_forward(handle.id), 3)
    assert env.pool._opening
    await env.pool.close_all()
    assert await asyncio.wait_for(reader.read(), 3) == b""
    await _until(lambda: not env.pool._opening)
    writer.close()
    target.close()


@pytest.mark.parametrize("ending", ["answer", "cancel"])
async def test_closing_a_remote_forward_waits_for_the_server(env: _Env, ending: str) -> None:
    handle = await env.forward("R:0:127.0.0.1:9")
    assert env.remote_ports() == [handle.listen_port] and env.pins() == 1
    assert env.state.proxy is not None
    env.state.proxy.hold()
    task = asyncio.create_task(env.pool.close_forward(handle.id))
    await _until(lambda: not env.remote_ports())
    await asyncio.sleep(0.05)
    assert not task.done() and env.pins() == 1
    if ending == "cancel":
        await _cancel(task)
    env.state.proxy.release()
    await _until(lambda: env.pins() == 0)
    if ending == "answer":
        assert await task == f"closed forward {handle.id}"


async def test_calls_that_leave_during_the_login_report_nothing(
    env: _Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    logins = 0

    async def _hang(*_args: Any, **_options: Any) -> Any:
        nonlocal logins
        logins += 1
        await asyncio.Event().wait()

    monkeypatch.setattr(asyncssh, "connect", _hang)
    first = asyncio.create_task(env.run("ok"))
    await _until(lambda: logins == 1)
    second = asyncio.create_task(env.run("ok"))
    await asyncio.sleep(0.05)
    await _cancel(second)
    await _cancel(first)  # the fixture checks what asyncio reports
    assert logins == 1 and not env.pool._pending


@pytest.mark.parametrize("direction", ["put", "get"])
async def test_sftp_timeout_while_opening_never_starts_the_copy(
    env: _Env, tmp_path: Path, direction: str
) -> None:
    env.state.sftp = True
    env.state.gate = asyncio.Event()
    source, dest = tmp_path / "source", tmp_path / "dest"
    source.write_bytes(b"content")
    move = env.pool.sftp_put if direction == "put" else env.pool.sftp_get
    task = asyncio.create_task(
        move("127.0.0.1", str(source), str(dest), recurse=False, connect_kwargs=env.kw, timeout=1)
    )
    await asyncio.wait_for(env.state.asked.wait(), 3)
    try:
        result = await asyncio.wait_for(task, 3)
        assert result.startswith("[TIMEOUT after 1s]") and "no copy requested" in result
        assert env.pins() == 0
    finally:
        env.state.gate.set()
    # The late answer must release only this channel, without touching the destination.
    await _until(lambda: env.state.sftp_ended == 1 and not env.pool._opening)
    assert not dest.exists()
    assert not next(iter(env.pool._conns.values())).conn.is_closed()


async def test_sftp_cancelled_while_the_client_starts_leaves_no_channel(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    state = _State()

    class _Server(asyncssh.SSHServer):
        def connection_made(self, conn: Any) -> None:
            state.connections.append(conn)

        def begin_auth(self, username: str) -> bool:
            return False

    server = await asyncssh.create_server(
        _Server,
        "127.0.0.1",
        0,
        server_host_keys=[asyncssh.generate_private_key("ssh-ed25519")],
        sftp_factory=lambda chan: _Sftp(state, chan),
    )
    proxy = _Proxy()
    await proxy.start(server.sockets[0].getsockname()[1])
    settings = Settings(
        audit_path=str(tmp_path / "a.jsonl"),
        ssh_known_hosts="ignore",
        ssh_keepalive=0,
        ssh_config=str(tmp_path / "none"),
    )
    pool = SshPool(settings=settings, inventory=Inventory(settings.ssh_config, "").load())
    kw: dict[str, Any] = {"user": "tester", "port": proxy.port, "known_hosts": "ignore"}
    try:
        conn = await pool.connect("127.0.0.1", **kw)
        proxy.hold()  # the confirmation of the channel does not arrive yet
        task = asyncio.create_task(
            pool.sftp_put("127.0.0.1", str(tmp_path / "x"), "x", recurse=False, connect_kwargs=kw)
        )
        await asyncio.wait_for(proxy.held.wait(), 3)
        await _cancel(task)
        proxy.release()
        # The client starts, then ends, so the server's SFTP session ends too.
        await _until(lambda: state.sftp_ended == 1)
        await _until(lambda: not state.connections[0]._channels)
        assert state.sftp_started == 1
        assert not conn.is_closed()
        assert [entry.pins for entry in pool._conns.values()] == [0]
    finally:
        await pool.close_all()
        await proxy.stop()
        server.close()
        await server.wait_closed()


@pytest.mark.parametrize(
    ("direction", "stuck"),
    [("put", "open"), ("put", "write"), ("put", "close"), ("get", "read")],
)
@pytest.mark.parametrize("ending", ["timeout", "cancel", "lost"])
async def test_sftp_transfer_ends_when_the_server_stops_answering(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, direction: str, stuck: str, ending: str
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(sshpool, "_CLOSE_TIMEOUT", 0.2, raising=False)
    connections: list[Any] = []

    class _Server(asyncssh.SSHServer):
        def connection_made(self, conn: Any) -> None:
            connections.append(conn)

        def begin_auth(self, username: str) -> bool:
            return False

    asked = asyncio.Event()

    async def _never(*_args: object) -> None:
        asked.set()
        await asyncio.Event().wait()

    files: list[Any] = []

    class _Files(asyncssh.SFTPServer):
        def open(self, *args: Any) -> Any:
            files.append(super().open(*args))
            return files[-1]

    handler = type("_Stuck", (_Files,), {stuck: _never})
    server = await asyncssh.create_server(
        _Server,
        "127.0.0.1",
        0,
        server_host_keys=[asyncssh.generate_private_key("ssh-ed25519")],
        sftp_factory=handler,
    )
    source = tmp_path / "source"
    source.write_bytes(b"x" * 100_000)
    other = str(tmp_path / "copy")
    settings = Settings(
        audit_path=str(tmp_path / "a.jsonl"),
        ssh_known_hosts="ignore",
        ssh_keepalive=0,
        ssh_config=str(tmp_path / "none"),
    )
    pool = SshPool(settings=settings, inventory=Inventory(settings.ssh_config, "").load())
    kw: dict[str, Any] = {"user": "tester", "port": server.sockets[0].getsockname()[1]}
    move = pool.sftp_put if direction == "put" else pool.sftp_get
    limit = 1 if ending == "timeout" else 0
    task = asyncio.create_task(
        move("127.0.0.1", str(source), other, recurse=False, connect_kwargs=kw, timeout=limit)
    )
    try:
        if ending == "cancel":
            await asyncio.wait_for(asked.wait(), 3)
            task.cancel()
        elif ending == "lost":
            await asyncio.wait_for(asked.wait(), 3)
            connections[0].abort()
        done, _ = await asyncio.wait((task,), timeout=5)
        assert done, "the transfer did not end"
        if ending == "timeout":
            assert task.result().startswith("[TIMEOUT after 1s] outcome unknown")
        elif ending == "lost":
            with pytest.raises(OutcomeUnknownError, match=r"outcome unknown.*before retrying"):
                task.result()
            assert len(connections) == 1
        else:
            assert task.cancelled()
        await _until(lambda: not connections[0]._channels)
        assert [entry.pins for entry in pool._conns.values()] == [0]
        assert next(iter(pool._conns.values())).conn.is_closed() == (ending == "lost")
    finally:
        task.cancel()
        await asyncio.wait((task,), timeout=2)
        await pool.close_all()
        server.close()
        for file in files:  # the server's side of the transfer that never ended
            file.close()
