from __future__ import annotations

import asyncio
import os
import pty
import re
import signal
import time
import tty
from collections.abc import Callable
from pathlib import Path

import pytest

from relay_shell.config import Settings
from relay_shell.errors import SessionError
from relay_shell.sessions import LocalPtyTransport, SessionRegistry


async def _spawn(reg: SessionRegistry, argv: list[str]) -> str:
    tr = await LocalPtyTransport.spawn(argv, cwd=None, env=dict(os.environ), cols=80, rows=24)
    sess = await reg.add(kind="local", title=" ".join(argv), transport=tr, cols=80, rows=24)
    return sess.id


async def test_local_pty_roundtrip() -> None:
    reg = SessionRegistry(max_sessions=8, idle_timeout=60, buffer_cap=65536)
    try:
        sid = await _spawn(reg, ["/bin/cat"])
        await reg.send(sid, b"ping-123\n")
        out = await reg.recv(sid, timeout=3.0, max_bytes=4096)
        assert "ping-123" in out
        await reg.kill(sid, signal.SIGTERM)
        await reg.close(sid)
    finally:
        await reg.shutdown()


async def test_an_observed_empty_group_is_never_signalled_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transport = await LocalPtyTransport.spawn(
        ["/bin/true"], cwd=None, env=dict(os.environ), cols=80, rows=24
    )
    try:
        await asyncio.wait_for(transport._proc.wait(), 5)
        await asyncio.wait_for(transport.read_loop(lambda _: None), 5)
        # The number might now belong to a different group.
        attempts: list[int] = []
        monkeypatch.setattr(os, "killpg", lambda pgid, sig: attempts.append(sig))
        transport.signal(signal.SIGUSR1)
    finally:
        await transport.aclose()
    assert attempts == []


async def test_recv_timeout_returns_empty_quickly() -> None:
    reg = SessionRegistry(8, 60, 65536)
    try:
        sid = await _spawn(reg, ["/bin/cat"])
        out = await reg.recv(sid, timeout=0.2, max_bytes=1024)
        assert out == ""
    finally:
        await reg.shutdown()


async def test_session_limit_enforced() -> None:
    reg = SessionRegistry(max_sessions=1, idle_timeout=60, buffer_cap=4096)
    try:
        await _spawn(reg, ["/bin/cat"])
        with pytest.raises(SessionError):
            await _spawn(reg, ["/bin/cat"])
    finally:
        await reg.shutdown()


async def test_unknown_session_raises() -> None:
    reg = SessionRegistry(8, 60, 4096)
    with pytest.raises(SessionError):
        await reg.recv("nope", 0.1, 100)


async def test_closed_session_reports_exit() -> None:
    reg = SessionRegistry(8, 60, 65536)
    try:
        sid = await _spawn(reg, ["/bin/sh", "-c", "echo done; exit 0"])
        seen = ""
        for _ in range(20):
            seen += await reg.recv(sid, timeout=0.5, max_bytes=4096)
            if "ended" in seen or "done" in seen:
                break
        assert "done" in seen or "ended" in seen
    finally:
        await reg.shutdown()


async def test_session_recv_ended_message_shape_with_exit() -> None:
    """Pin the exact wire shape of the ``ended`` sentinel when exit_code is known.

    Client renderers grep for this marker, so the shape is frozen (leading
    newline, bracket pair, ``exit=N`` field). Both branches (with and without
    exit) sit side by side in ``SessionRegistry.recv``; test both.
    """
    reg = SessionRegistry(8, 60, 65536)
    pattern = re.compile(r"^\n\[session [A-Za-z0-9_\-]+ ended, exit=-?\d+\]$")
    try:
        sid = await _spawn(reg, ["/bin/sh", "-c", "exit 0"])
        sess = reg._sessions[sid]
        # Drain any preamble to reach the closed-buffer branch.
        for _ in range(40):
            await reg.recv(sid, timeout=0.2, max_bytes=4096)
            if sess.closed and not sess.buffer:
                break
        # Force exit_code directly instead of waiting for the OS to set
        # returncode on the asyncio process: the branch under test is
        # "closed with exit_code set" vs "closed with exit_code None", and
        # where exit_code came from is irrelevant to the wire format.
        sess.exit_code = 7
        out = await reg.recv(sid, timeout=0.1, max_bytes=4096)
        assert pattern.match(out), f"unexpected ended shape: {out!r}"
        assert out == f"\n[session {sid} ended, exit=7]"
    finally:
        await reg.shutdown()


async def test_session_recv_ended_message_shape_without_exit() -> None:
    """When ``exit_code`` is None at teardown, the marker omits the exit field."""
    reg = SessionRegistry(8, 60, 65536)
    pattern = re.compile(r"^\n\[session [A-Za-z0-9_\-]+ ended\]$")
    try:
        sid = await _spawn(reg, ["/bin/sh", "-c", "exit 0"])
        sess = reg._sessions[sid]
        for _ in range(40):
            await reg.recv(sid, timeout=0.2, max_bytes=4096)
            if sess.closed and not sess.buffer:
                break
        sess.exit_code = None
        out = await reg.recv(sid, timeout=0.1, max_bytes=4096)
        assert pattern.match(out), f"unexpected ended shape: {out!r}"
        assert out == f"\n[session {sid} ended]"
    finally:
        await reg.shutdown()


async def test_active_recv_waiter_not_reaped_by_idle_sweep() -> None:
    """A session with a live ``recv()`` waiter is in use and must survive the sweep.

    Regression: ``recv`` refreshed ``last_used`` only at entry, so a long poll
    (``timeout`` > the registry idle timeout) let the session age past idle
    while a client was blocked on it, and a concurrent ``_sweep`` (fired by
    ``list``) tore it down under the waiter. The sweep now skips any session
    with ``_waiters > 0``.
    """
    # idle_timeout=1s; the recv below polls for 3s, longer than idle.
    reg = SessionRegistry(max_sessions=8, idle_timeout=1, buffer_cap=65536)
    try:
        sid = await _spawn(reg, ["/bin/cat"])  # stays alive, produces no output
        recv_task = asyncio.create_task(reg.recv(sid, timeout=3.0, max_bytes=4096))
        # Let recv register itself as a waiter.
        await asyncio.sleep(0.1)
        assert reg._sessions[sid]._waiters == 1, "recv must mark the session in-use"

        # Wait past the idle window, then trigger a sweep via list().
        await asyncio.sleep(1.3)
        listed = await reg.list()
        assert any(s["id"] == sid for s in listed), (
            "session with a live recv waiter must not be idle-reaped"
        )
        assert sid in reg._sessions

        # The waiter times out and returns empty, not the 'ended' sentinel a
        # mid-wait teardown would inject.
        out = await recv_task
        assert out == "", f"waiter should time out cleanly, got {out!r}"
        assert reg._sessions[sid]._waiters == 0, "waiter count released on return"
    finally:
        await reg.shutdown()


async def test_pty_spawn_failure_does_not_leak_master_fd() -> None:
    """A failed PTY spawn must release both pty ends, not just the slave.

    Regression: when ``create_subprocess_exec`` raised, ``LocalPtyTransport.spawn``
    closed only ``slave_fd``, leaking the master fd once per failed spawn.
    """
    argv = ["/nonexistent-relay-shell-binary"]
    # Warm-up: the first spawn may lazily allocate event-loop plumbing
    # (child-watcher pipes); measure only once that exists.
    with pytest.raises(FileNotFoundError):
        await LocalPtyTransport.spawn(argv, cwd=None, env={}, cols=80, rows=24)
    before = sorted(os.listdir("/proc/self/fd"))
    for _ in range(3):
        with pytest.raises(FileNotFoundError):
            await LocalPtyTransport.spawn(argv, cwd=None, env={}, cols=80, rows=24)
    after = sorted(os.listdir("/proc/self/fd"))
    assert after == before, "failed PTY spawn leaked a file descriptor"


class _RecordingTransport:
    """Transport double that records ``aclose``; satisfies the Protocol."""

    def __init__(self) -> None:
        self.closed = False

    async def write(self, data: bytes) -> None:  # pragma: no cover - unused
        pass

    def resize(self, cols: int, rows: int) -> None:  # pragma: no cover - unused
        pass

    def signal(self, sig: int) -> None:  # pragma: no cover - unused
        pass

    @property
    def returncode(self) -> int | None:
        return None

    async def read_loop(self, sink: object) -> None:
        # Stay "running" until cancelled at teardown, like a live PTY.
        await asyncio.Event().wait()

    async def aclose(self) -> None:
        self.closed = True


async def test_session_overflow_keeps_the_unread_suffix_and_prompt() -> None:
    """A read can overflow one end of the window or replace it entirely."""
    ready: asyncio.Future[Callable[[bytes], None]] = asyncio.get_running_loop().create_future()

    class Stream(_RecordingTransport):
        async def read_loop(self, sink: object) -> None:
            assert callable(sink)
            ready.set_result(sink)
            await asyncio.Event().wait()

    reg = SessionRegistry(1, 60, 4096)
    try:
        sess = await reg.add(kind="ssh", title="stream", transport=Stream(), cols=80, rows=24)
        feed = await asyncio.wait_for(ready, 2)
        feed(b"a" * 4096)
        assert await reg.recv(sess.id, 0, 1024) == "a" * 1024
        feed(b"b" * 2048)
        assert sess.buffer == b"a" * 2048 + b"b" * 2048
        assert sess.dropped == 1024

        burst = b"x" * (65536 - 5) + b"\nPass"
        feed(burst)
        feed(b"word: ")
        expected = (burst + b"word: ")[-4096:]
        assert sess.produced == 4096 + 2048 + len(burst) + 6
        assert sess.dropped == sess.produced - 1024 - len(expected)
        assert await reg.recv(sess.id, 0, 4096) == expected.decode()
        assert not sess.buffer
        assert await reg.awaiting_secret(sess.id)
        await reg.send(sess.id, b"\n")
        assert not await reg.awaiting_secret(sess.id)
    finally:
        await reg.shutdown()


async def test_register_session_closes_transport_when_registry_refuses(tmp_path: Path) -> None:
    """The shared spawn-registration path reaps a refused transport (R-003).

    Regression: ``shell_spawn`` / ``ssh_spawn`` registered the new transport
    directly with ``sessions.add``, so a refusal (session limit) surfaced as
    the tool's error string while the running child stayed unsupervised.
    """
    from relay_shell.server import Relay

    settings = Settings(
        transport="stdio",
        audit_path=str(tmp_path / "audit.jsonl"),
        ssh_known_hosts="ignore",
        ssh_config=str(tmp_path / "no_ssh_config"),
        max_sessions=1,
    )
    app = Relay(settings)
    first = _RecordingTransport()
    second = _RecordingTransport()
    try:
        await app.register_session(kind="local", title="one", transport=first, cols=80, rows=24)
        with pytest.raises(SessionError):
            await app.register_session(
                kind="local", title="two", transport=second, cols=80, rows=24
            )
    finally:
        await app.sessions.shutdown()
    assert second.closed, "refused transport must be closed, not leaked"
    assert first.closed  # closed by the registry shutdown, not the failure path


async def test_oversized_winsize_is_clamped_not_leaked(monkeypatch: pytest.MonkeyPatch) -> None:
    # struct.pack("H") raises struct.error above 65535, which is not an OSError,
    # so it escaped _set_winsize and leaked the pty fds in LocalPtyTransport.spawn.
    import fcntl
    import os

    from relay_shell import sessions

    seen: list[bytes] = []
    monkeypatch.setattr(fcntl, "ioctl", lambda _fd, _op, packed: seen.append(packed))
    sessions._set_winsize(0, cols=70000, rows=99999)
    assert seen and seen[0][:4] == b"\xff\xff\xff\xff"
    before = len(os.listdir("/proc/self/fd")) if os.path.isdir("/proc/self/fd") else None
    for _ in range(3):
        tr = await sessions.LocalPtyTransport.spawn(
            ["/bin/sh", "-c", "exit 0"], cwd=None, env=dict(os.environ), cols=70000, rows=70000
        )
        await tr.aclose()
    if before is not None:
        assert len(os.listdir("/proc/self/fd")) <= before + 1


async def _timed_close(argv: list[str], settle: float = 0.4) -> tuple[float, int | None]:
    tr = await LocalPtyTransport.spawn(argv, cwd=None, env=dict(os.environ), cols=80, rows=24)
    await asyncio.sleep(settle)  # let the child install its traps / reach its prompt
    start = time.monotonic()
    await tr.aclose()
    return time.monotonic() - start, tr.returncode


@pytest.mark.parametrize("shell", ["/bin/sh", "/bin/bash"])
async def test_closing_an_interactive_shell_does_not_wait_out_the_sigterm_grace(
    shell: str,
) -> None:
    """Interactive shells ignore SIGTERM, so closing one must not wait out the 5 s grace
    and end in SIGKILL; SIGHUP, which a closing terminal sends, ends it at once."""
    if not Path(shell).exists():
        pytest.skip(f"{shell} not installed")
    elapsed, rc = await _timed_close([shell, "-i"])
    assert elapsed < 2.0, f"close took {elapsed:.2f}s"
    assert rc == -signal.SIGHUP


async def test_close_gives_sigterm_handlers_their_turn_before_hangup() -> None:
    """A daemon that shuts down on SIGTERM but reloads on SIGHUP must see SIGTERM only."""
    script = 'trap "exit 0" TERM; trap "exit 7" HUP; while :; do sleep 0.05; done'
    elapsed, rc = await _timed_close(["/bin/bash", "-c", script])
    assert elapsed < 2.0
    assert rc == 0, "the child saw SIGHUP before its SIGTERM handler could finish"


async def test_close_still_kills_a_child_that_ignores_term_and_hup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from relay_shell import sessions

    monkeypatch.setattr(sessions, "_TERM_GRACE", 1.2)
    script = 'trap "" TERM HUP; while :; do sleep 0.05; done'
    elapsed, rc = await _timed_close(["/bin/sh", "-c", script])
    assert 1.0 < elapsed < 4.0
    assert rc == -signal.SIGKILL


def _live_group_members(pgid: int) -> list[int]:
    """Non-zombie processes in process group ``pgid`` (a reaped-by-nobody zombie is not live)."""
    live = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            stat = Path(f"/proc/{entry}/stat").read_text()
        except OSError:
            continue
        state, _ppid, group = stat[stat.rindex(")") + 2 :].split()[:3]
        if state != "Z" and int(group) == pgid:
            live.append(int(entry))
    return live


@pytest.mark.parametrize(
    "script",
    [
        # Leader ignores SIGTERM and ends on SIGHUP; the descendant ignores both.
        'trap "" TERM; (trap "" TERM HUP; exec sleep 300) & wait',
        # Leader ends on SIGTERM (already true before the SIGHUP step).
        '(trap "" TERM HUP; exec sleep 300) & wait',
    ],
    ids=["leader-ends-on-hup", "leader-ends-on-term"],
)
async def test_close_reaps_group_members_that_outlive_the_leader(
    monkeypatch: pytest.MonkeyPatch, script: str
) -> None:
    """The leader exiting says nothing about group descendants that ignore SIGTERM and
    SIGHUP. Regression: close returned with them still running and the session removed."""
    from relay_shell import sessions

    monkeypatch.setattr(sessions, "_TERM_GRACE", 1.5)
    tr = await LocalPtyTransport.spawn(
        ["/bin/bash", "-c", script], cwd=None, env=dict(os.environ), cols=80, rows=24
    )
    pgid = tr._proc.pid
    await asyncio.sleep(0.5)
    assert len(_live_group_members(pgid)) >= 1  # the descendant is up
    await tr.aclose()
    deadline = time.monotonic() + 2
    while _live_group_members(pgid) and time.monotonic() < deadline:  # noqa: ASYNC110
        await asyncio.sleep(0.05)  # SIGKILL delivery is asynchronous; /proc has no event
    leftover = _live_group_members(pgid)
    for pid in leftover:
        os.kill(pid, signal.SIGKILL)
    assert not leftover, f"close left group members running: {leftover}"


async def test_close_with_an_empty_group_does_not_wait_for_the_grace(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from relay_shell import sessions

    monkeypatch.setattr(sessions, "_TERM_GRACE", 5.0)
    elapsed, rc = await _timed_close(["/bin/sleep", "30"])
    assert elapsed < 1.0
    assert rc == -signal.SIGTERM


# --- Two calls that type into one session at the same time (A24-S18) --------


async def test_two_texts_sent_at_once_arrive_one_after_the_other(tmp_path: Path) -> None:
    """A long text is written in pieces while the program reads it."""
    reg = SessionRegistry(8, 60, 65536)
    first, second = b"a" * 60_000, b"b" * 60_000
    got = tmp_path / "got"
    script = f"stty raw -echo; printf ready; sleep 0.5; head -c 120000 > {got}; printf done"
    try:
        sid = await _spawn(reg, ["/bin/sh", "-c", script])
        seen = ""
        while "ready" not in seen:
            seen += await reg.recv(sid, timeout=5, max_bytes=4096)
        # Neither write may be left waiting for a program that has long read on.
        await asyncio.wait_for(asyncio.gather(reg.send(sid, first), reg.send(sid, second)), 20)
        while "done" not in seen:
            seen += await reg.recv(sid, timeout=5, max_bytes=4096)
        assert got.read_bytes() == first + second
    finally:
        await reg.shutdown()


async def _raw_terminal() -> tuple[LocalPtyTransport, int, int]:
    """A transport, its descriptor, and the end that a program would read."""
    master, slave = pty.openpty()
    tty.setraw(slave)
    os.set_blocking(master, False)
    proc = await asyncio.create_subprocess_exec("/bin/sleep", "30", start_new_session=True)
    return LocalPtyTransport(master, proc), master, slave


async def test_a_text_that_waits_for_the_program_ends_with_its_session(tmp_path: Path) -> None:
    transport, master, slave = await _raw_terminal()
    opened = {slave}
    try:
        # This end stays open and nobody reads it, so no hang-up wakes the writer.
        waiting = asyncio.create_task(transport.write(b"a" * 300_000))
        await asyncio.sleep(0.2)
        assert not waiting.done()
        await transport.aclose()
        # Else the next session that gets this descriptor number could not be read.
        assert not asyncio.get_running_loop().remove_writer(master)
        with pytest.raises(SessionError, match="session ended before all"):
            await asyncio.wait_for(waiting, 5)
        # The number of the closed descriptor can belong to another file by now.
        other = tmp_path / "other"
        fd = os.open(other, os.O_WRONLY | os.O_CREAT)
        opened |= {fd, os.dup2(fd, master)}
        with pytest.raises(SessionError, match="session ended before all"):
            await transport.write(b"late")
        assert other.read_bytes() == b""
        terminals = pty.openpty()
        opened |= {*terminals, os.dup2(terminals[1], master)}
        transport.resize(33, 44)
        assert os.get_terminal_size(terminals[1]).columns != 33
    finally:
        for fd in opened:
            os.close(fd)


async def test_a_text_that_waits_for_the_program_ends_with_the_program() -> None:
    transport, _, slave = await _raw_terminal()
    reader = asyncio.create_task(transport.read_loop(lambda data: None))
    try:
        waiting = asyncio.create_task(transport.write(b"a" * 300_000))
        await asyncio.sleep(0.2)
        assert not waiting.done()
        os.close(slave)
        with pytest.raises(SessionError, match="session ended before all"):
            await asyncio.wait_for(waiting, 5)
        await asyncio.wait_for(reader, 5)
    finally:
        reader.cancel()
        await transport.aclose()


async def test_a_terminal_that_cannot_be_written_is_an_ended_session() -> None:
    transport, master, slave = await _raw_terminal()
    null = os.open(os.devnull, os.O_RDONLY)
    try:
        os.dup2(null, master)
        with pytest.raises(SessionError, match="session ended before all"):
            await transport.write(b"ls\n")
    finally:
        os.close(null)
        os.close(slave)
        await transport.aclose()


async def test_the_line_holds_only_what_the_program_was_given() -> None:
    """A24-S18: the next text is checked behind this line."""
    reg = SessionRegistry(8, 60, 65536, line_max=1 << 20)
    transport, master, slave = await _raw_terminal()
    sess = await reg.add(kind="local", title="t", transport=transport, cols=80, rows=24)
    try:
        await reg.send(sess.id, b"echo ")
        sess.tail[:] = b"Password: "
        waiting = asyncio.create_task(reg.send(sess.id, b"a" * 300_000 + b"\x15b\n"))
        await asyncio.sleep(0.2)
        assert not waiting.done()
        waiting.cancel()
        with pytest.raises(asyncio.CancelledError):
            await waiting
        assert not asyncio.get_running_loop().remove_writer(master)
        assert 5 < transport.written < 300_000
        typed = "echo " + "a" * (transport.written - 5)
        # A24-C6: both the edited line and the raw keys must describe exactly
        # the accepted prefix, even when it exceeds the signing display limit.
        assert (await reg.pending_line(sess.id))[:2] == (typed, typed)
        assert await reg.awaiting_secret(sess.id)
        got = b""
        while len(got) < transport.written:
            got += os.read(slave, 65536)
        assert got.decode() == typed
    finally:
        os.close(slave)
        await reg.shutdown()


async def test_a_refused_text_is_not_a_part_of_the_line() -> None:
    reg = SessionRegistry(8, 60, 65536)
    transport = _Gated()
    transport.gate.set()
    sess = await reg.add(kind="ssh", title="t", transport=transport, cols=80, rows=24)
    await reg.send(sess.id, b"rm -rf ")
    line = await reg.pending_line(sess.id)
    sess.tail[:] = b"Password: "
    transport.refuses = True
    for text in (b"\x15", b"\x03", b"\n", b"x"):
        with pytest.raises(SessionError, match="not reading"):
            await reg.send(sess.id, text)
        assert await reg.pending_line(sess.id) == line
        assert await reg.awaiting_secret(sess.id)  # nothing answered the prompt
    await reg.shutdown()


async def test_a_prompt_stays_answered_by_the_part_that_was_given() -> None:
    class _Ends(_Gated):
        written = 0

        async def write(self, data: bytes) -> None:
            self.written += len(data) // 2
            raise SessionError("the session ended before all of the text was sent")

    reg = SessionRegistry(8, 60, 65536)
    sess = await reg.add(kind="local", title="t", transport=_Ends(), cols=80, rows=24)
    sess.tail[:] = b"Password: "
    with pytest.raises(SessionError, match="ended before all"):
        await reg.send(sess.id, b"one\ntwo\n", secret=True)
    assert not await reg.awaiting_secret(sess.id)
    assert (await reg.pending_line(sess.id)).pending == ""
    await reg.shutdown()


async def test_a_text_does_not_wait_until_an_earlier_one_has_left() -> None:
    """The remote end does not read. Both texts are queued, and both calls wait at once."""
    reg = SessionRegistry(8, 60, 65536)
    transport = _Gated()
    transport.gate.set()
    transport.left.clear()
    sess = await reg.add(kind="ssh", title="t", transport=transport, cols=80, rows=24)
    sends = [asyncio.create_task(reg.send(sess.id, text)) for text in (b"echo a\n", b"\x03")]
    await asyncio.sleep(0.05)
    assert transport.got == b"echo a\n\x03"
    assert transport.draining == 2
    transport.left.set()
    await asyncio.wait_for(asyncio.gather(*sends), 5)
    await reg.shutdown()


class _Gated:
    """A transport that writes the second half of a text once ``gate`` is open. What it wrote
    has left once ``left`` is set."""

    returncode = None

    def __init__(self) -> None:
        self.got = b""
        self.gate = asyncio.Event()
        self.left = asyncio.Event()
        self.left.set()
        self.draining = 0
        self.refuses = False

    async def drain(self) -> None:
        self.draining += 1
        await self.left.wait()

    async def write(self, data: bytes) -> None:
        if self.refuses:
            raise SessionError("remote is not reading input")
        half = len(data) // 2
        self.got += data[:half]
        await self.gate.wait()
        self.got += data[half:]

    def resize(self, cols: int, rows: int) -> None:
        pass

    def signal(self, sig: int) -> None:
        pass

    async def read_loop(self, sink: object) -> None:
        await asyncio.Event().wait()

    async def aclose(self) -> None:
        pass


async def test_a_text_is_checked_against_the_line_it_will_follow() -> None:
    reg = SessionRegistry(8, 60, 65536)
    transport = _Gated()
    sess = await reg.add(kind="ssh", title="t", transport=transport, cols=80, rows=24)
    line = await reg.pending_line(sess.id)
    first = asyncio.create_task(reg.send(sess.id, b"echo ", line=line))
    late = asyncio.create_task(reg.send(sess.id, b"rm -rf ./victim\n", line=line))
    await asyncio.sleep(0.05)
    transport.gate.set()
    await first
    with pytest.raises(SessionError, match="nothing was sent"):
        await late
    assert transport.got == b"echo "
    # Behind the line as it is now, and from a caller that checked nothing, it is sent.
    await reg.send(sess.id, b"a", line=await reg.pending_line(sess.id))
    await reg.send(sess.id, b"b\n")
    assert transport.got == b"echo ab\n"
    await reg.shutdown()


async def test_a_text_that_waited_is_not_written_after_the_session_closed() -> None:
    reg = SessionRegistry(8, 60, 65536)
    transport = _Gated()
    sess = await reg.add(kind="ssh", title="t", transport=transport, cols=80, rows=24)
    first = asyncio.create_task(reg.send(sess.id, b"echo a\n"))
    late = asyncio.create_task(reg.send(sess.id, b"echo b\n"))
    await asyncio.sleep(0.05)
    await reg.close(sess.id)
    transport.gate.set()
    await first
    with pytest.raises(SessionError, match="unknown session"):
        await late
    assert transport.got == b"echo a\n"


async def test_a_local_write_timeout_keeps_the_accepted_prefix_and_releases_the_writer(
    settings: Settings,
) -> None:
    from relay_shell.server import build_server

    mcp = build_server(
        settings.model_copy(
            update={
                "default_timeout": 10,
                "max_timeout": 1,
                "policy_mode": "guarded",
                "max_input": 1 << 20,
            }
        )
    )
    reg = mcp.relay.sessions
    transport, master, slave = await _raw_terminal()
    sess = await reg.add(kind="local", title="t", transport=transport, cols=80, rows=24)
    try:
        # The slave stays open, but nobody consumes the input.
        async with asyncio.timeout(6):
            result = await mcp.call_tool(
                "session_send", {"session_id": sess.id, "data": "a" * 64000}
            )
        assert result.is_error
        body = "".join(getattr(c, "text", "") for c in result.content)
        assert "timed out" in body and "before retrying" in body
        assert not asyncio.get_running_loop().remove_writer(master)
        assert 0 < transport.written < 64000
        assert await reg.pending_input(sess.id) == "a" * transport.written
        # A retry cannot use the old line. The queued prefix remains readable once.
        received = bytearray()
        os.set_blocking(slave, False)
        async with asyncio.timeout(2):
            while len(received) < transport.written:
                try:
                    received += os.read(slave, 32768)
                except BlockingIOError:
                    await asyncio.sleep(0)
        assert received == b"a" * transport.written
        await reg.send(sess.id, b"\n")
        assert await reg.pending_input(sess.id) == ""
    finally:
        os.close(slave)
        await reg.shutdown()


async def test_a_local_write_deadline_includes_queueing(settings: Settings) -> None:
    from relay_shell.server import build_server

    reg = build_server(settings.model_copy(update={"default_timeout": 1})).relay.sessions
    tr = _Gated()
    tr.gate.set()
    sess = await reg.add(kind="local", title="t", transport=tr, cols=80, rows=24)
    try:
        async with sess._writing, asyncio.timeout(4):
            with pytest.raises(SessionError, match="nothing was sent"):
                await reg.send(sess.id, b"first")
        await reg.send(sess.id, b"second")
        assert tr.got == b"second"
    finally:
        await reg.shutdown()


class _Output(_Gated):
    def __init__(self) -> None:
        super().__init__()
        self.started = asyncio.Event()
        self.end = asyncio.Event()

    async def read_loop(self, sink: object) -> None:
        assert callable(sink)
        self.emit = sink
        self.started.set()
        await self.end.wait()


@pytest.mark.parametrize("kind", ["local", "ssh"])
@pytest.mark.parametrize("char", ["é", "日", "😀"])
async def test_recv_holds_an_unfinished_character_across_reads(kind: str, char: str) -> None:
    reg = SessionRegistry(2, 60, 4096)
    tr = _Output()
    sess = await reg.add(kind=kind, title="t", transport=tr, cols=80, rows=24)
    try:
        await asyncio.wait_for(tr.started.wait(), 2)
        raw = char.encode()
        for cut in range(1, len(raw)):
            tr.emit(b"one" + raw[:cut])
            assert await reg.recv(sess.id, 0, 256) == "one"
            assert await reg.recv(sess.id, 0, 256) == ""
            assert bytes(sess.buffer) == raw[:cut]
            waiting = asyncio.create_task(reg.recv(sess.id, 2, 256))
            await asyncio.sleep(0)
            assert not waiting.done()
            tr.emit(raw[cut:] + b"two")
            assert await waiting == char + "two"
        assert not sess.buffer and sess.dropped == 0
    finally:
        await reg.shutdown()


async def test_recv_releases_bad_or_unfinished_output_exactly_once() -> None:
    reg = SessionRegistry(2, 60, 4096)
    tr = _Output()
    sess = await reg.add(kind="local", title="t", transport=tr, cols=80, rows=24)
    try:
        await asyncio.wait_for(tr.started.wait(), 2)
        tr.emit(b"\xff" * 86 + b"\xf0\x9f")
        assert await reg.recv(sess.id, 0, 256) == "�" * 85
        assert await reg.recv(sess.id, 0, 256) == "�"
        assert await reg.recv(sess.id, 0.01, 256) == ""
        tr.emit(b"!")
        assert await reg.recv(sess.id, 0, 256) == "�!"
        tr.emit(b"\xf0\x9f")
        waiting = asyncio.create_task(reg.recv(sess.id, 2, 256))
        await asyncio.sleep(0)
        tr.end.set()
        assert await waiting == "�"
        assert "ended" in await reg.recv(sess.id, 1, 256)
    finally:
        await reg.shutdown()
