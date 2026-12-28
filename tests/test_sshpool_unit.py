"""Unit tests for SshPool that don't need an in-process SSH server.

``test_ssh_integration.py`` exercises the real asyncssh protocol stack; these
tests cover connection-cache and single-flight semantics in isolation by
monkeypatching ``asyncssh.connect``.
"""

from __future__ import annotations

import asyncio
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import asyncssh
import pytest

from relay_shell import sshpool
from relay_shell.config import Settings
from relay_shell.errors import OutcomeUnknownError, SessionError
from relay_shell.inventory import Inventory
from relay_shell.sshpool import _MAX_PENDING_WRITE, SshPool, SshProcessTransport


class _MockConn:
    """Minimal asyncssh connection surface used by SshPool."""

    def __init__(self) -> None:
        self._closed = False
        self.probes = 0

    def is_closed(self) -> bool:
        self.probes += 1
        return self._closed

    def close(self) -> None:
        self._closed = True


def _make_pool(tmp_path: Path) -> SshPool:
    settings = Settings(
        transport="stdio",
        audit_path=str(tmp_path / "audit.jsonl"),
        ssh_known_hosts="ignore",
        ssh_config=str(tmp_path / "no_ssh_config"),
        ssh_connect_timeout=5,
        ssh_keepalive=0,
    )
    inv = Inventory(str(tmp_path / "no_ssh_config"), "").load()
    return SshPool(settings=settings, inventory=inv)


async def test_connect_single_flight_for_same_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F-2 regression: concurrent connect() to the same target dedupes.

    Without single-flight, N concurrent callers for the same key each miss the
    cache (the check is inside the lock, ``asyncssh.connect`` outside), each
    fires a real connect, and N-1 connections leak when later writers overwrite
    the cache slot.
    """
    call_count = 0

    async def fake_connect(*_args: object, **_kwargs: object) -> _MockConn:
        nonlocal call_count
        call_count += 1
        # Let the other callers pile up at the cache miss.
        await asyncio.sleep(0.05)
        return _MockConn()

    monkeypatch.setattr(asyncssh, "connect", fake_connect)
    pool = _make_pool(tmp_path)

    conns = await asyncio.gather(*[pool.connect("h1.example") for _ in range(5)])

    assert call_count == 1, (
        f"single-flight: expected 1 underlying asyncssh.connect, got {call_count}. "
        "Pre-fix this would be 5."
    )
    assert all(c is conns[0] for c in conns), (
        "All concurrent callers must receive the same connection object."
    )


async def test_connect_different_targets_do_not_dedupe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Distinct targets must not share an in-flight slot: the cache key is
    ``user@host:port`` and single-flight is per key."""
    call_count = 0

    async def fake_connect(*_args: object, **_kwargs: object) -> _MockConn:
        nonlocal call_count
        call_count += 1
        await asyncio.sleep(0.02)
        return _MockConn()

    monkeypatch.setattr(asyncssh, "connect", fake_connect)
    pool = _make_pool(tmp_path)

    await asyncio.gather(
        pool.connect("h1.example"),
        pool.connect("h2.example"),
        pool.connect("h3.example"),
    )

    assert call_count == 3


async def test_connect_failure_clears_inflight_slot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failed connect must clear the in-flight future so a follow-up
    call retries rather than awaits a stale failed future forever."""
    attempts = 0

    async def fake_connect(*_args: object, **_kwargs: object) -> _MockConn:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise OSError("simulated transport failure")
        return _MockConn()

    monkeypatch.setattr(asyncssh, "connect", fake_connect)
    pool = _make_pool(tmp_path)

    with pytest.raises(OSError, match="simulated"):
        await pool.connect("h1.example")
    # The slot was released, so the follow-up re-dials.
    conn = await pool.connect("h1.example")
    assert conn is not None
    assert attempts == 2


class _TrackingConn:
    """Conn variant that records ``close()`` calls."""

    def __init__(self) -> None:
        self._closed = False
        self.close_count = 0

    def is_closed(self) -> bool:
        return self._closed

    def close(self) -> None:
        self._closed = True
        self.close_count += 1


class _SlowSftp:
    """Fake SFTP client whose transfers sleep, to exercise the per-call cap.

    Mirrors the asyncssh surface used by ``SshPool.sftp_put`` / ``sftp_get``.
    """

    def __init__(self, delay: float) -> None:
        self._delay = delay
        self.exited = False

    async def __aenter__(self) -> _SlowSftp:
        return self

    async def __aexit__(self, *_exc: object) -> None:
        self.exited = True

    async def put(self, *_a: object, **_k: object) -> None:
        await asyncio.sleep(self._delay)

    async def get(self, *_a: object, **_k: object) -> None:
        await asyncio.sleep(self._delay)


class _SftpConn(_MockConn):
    def __init__(self, delay: float) -> None:
        super().__init__()
        self.sftp = _SlowSftp(delay)

    def start_sftp_client(self) -> _SlowSftp:
        return self.sftp


_CK: dict[str, object] = {"user": "", "port": 0, "key_path": "", "known_hosts": "", "jump": ""}


@pytest.mark.parametrize(("delay", "logins"), [(3, 2), (6, 1)])
async def test_sftp_retry_and_copy_share_the_open_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, delay: int, logins: int
) -> None:
    """A refused open can cost some or all of the budget."""
    pool = _make_pool(tmp_path)
    first, second = _SftpConn(0), _SftpConn(0)
    connect = AsyncMock(side_effect=[first, second])
    monkeypatch.setattr(pool, "connect", connect)
    move = AsyncMock()
    monkeypatch.setattr(second.sftp, "put", move)
    loop = asyncio.get_running_loop()
    clock = loop.time
    elapsed = 0
    monkeypatch.setattr(loop, "time", lambda: clock() + elapsed)

    async def delayed_open(client: _SlowSftp) -> _SlowSftp:
        nonlocal elapsed
        elapsed += delay
        if client is first.sftp:
            raise asyncssh.ChannelOpenError(asyncssh.OPEN_CONNECT_FAILED, "refused")
        return client

    monkeypatch.setattr(_SlowSftp, "__aenter__", delayed_open)
    msg = await pool.sftp_put(
        "h1.example", "/local/x", "/remote/x", recurse=False, connect_kwargs=_CK, timeout=5
    )
    assert connect.await_count == logins
    assert msg.startswith("[TIMEOUT after 5s]") and "no copy requested" in msg
    move.assert_not_called()


@pytest.mark.parametrize(
    "error",
    [
        asyncssh.SFTPConnectionLost("closed"),
        asyncssh.SFTPNoConnection("channel closed"),
        TimeoutError("transport timed out"),
        ConnectionResetError("lost reply"),
        asyncssh.ChannelOpenError(asyncssh.OPEN_CONNECT_FAILED, "after dispatch"),
    ],
)
async def test_sftp_never_retries_a_lost_copy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    conn = _SftpConn(0)
    move = AsyncMock(side_effect=error)
    monkeypatch.setattr(conn.sftp, "put", move)
    connect = AsyncMock(return_value=conn)
    monkeypatch.setattr(asyncssh, "connect", connect)
    with pytest.raises(OutcomeUnknownError, match="outcome unknown"):
        await _make_pool(tmp_path).sftp_put(
            "h1.example", "/local/x", "/remote/x", recurse=False, connect_kwargs=_CK
        )
    assert move.await_count == connect.await_count == 1
    assert conn.sftp.exited


@pytest.mark.parametrize("error", [FileNotFoundError(), asyncssh.SFTPPermissionDenied("denied")])
async def test_sftp_keeps_definite_file_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    conn = _SftpConn(0)
    monkeypatch.setattr(conn.sftp, "get", AsyncMock(side_effect=error))
    monkeypatch.setattr(asyncssh, "connect", AsyncMock(return_value=conn))
    with pytest.raises(type(error)):
        await _make_pool(tmp_path).sftp_get(
            "h1.example", "/remote/x", "/local/x", recurse=False, connect_kwargs=_CK, timeout=1
        )
    assert conn.sftp.exited


async def test_sftp_put_timeout_fires(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # F-6: a hung transfer is bounded by the per-call timeout, not just the
    # connection keepalive. The put sleeps 5s; the 1s cap must win.
    conn = _SftpConn(delay=5.0)

    async def fake_connect(*_a: object, **_k: object) -> _SftpConn:
        return conn

    monkeypatch.setattr(asyncssh, "connect", fake_connect)
    pool = _make_pool(tmp_path)
    msg = await pool.sftp_put(
        "h1.example", "/local/x", "/remote/x", recurse=False, connect_kwargs=_CK, timeout=1
    )
    assert msg.startswith("[TIMEOUT after 1s] outcome unknown")
    assert "partial upload /local/x" in msg
    assert "outcome unknown" in msg and "before retrying a mutation" in msg
    assert conn.sftp.exited  # the sftp client was closed on the way out


async def test_sftp_get_timeout_fires(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    conn = _SftpConn(delay=5.0)

    async def fake_connect(*_a: object, **_k: object) -> _SftpConn:
        return conn

    monkeypatch.setattr(asyncssh, "connect", fake_connect)
    pool = _make_pool(tmp_path)
    msg = await pool.sftp_get(
        "h1.example", "/remote/x", "/local/x", recurse=False, connect_kwargs=_CK, timeout=1
    )
    assert msg.startswith("[TIMEOUT after 1s] outcome unknown")
    assert "partial download" in msg
    assert "outcome unknown" in msg and "before retrying a mutation" in msg


async def test_sftp_put_no_cap_completes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # timeout=0 (the default) means no per-call cap.
    conn = _SftpConn(delay=0.0)

    async def fake_connect(*_a: object, **_k: object) -> _SftpConn:
        return conn

    monkeypatch.setattr(asyncssh, "connect", fake_connect)
    pool = _make_pool(tmp_path)
    msg = await pool.sftp_put(
        "h1.example", "/local/x", "/remote/x", recurse=False, connect_kwargs=_CK, timeout=0
    )
    assert msg.startswith("uploaded")


class _GatedStream:
    """A remote stream that blocks on ``read`` until released, then EOFs.

    Models a long-running command: ``run`` parks in ``_drain`` awaiting the
    first chunk, giving a concurrent idle sweep a window to (wrongly) evict
    the connection the run is still using.
    """

    def __init__(self, gate: asyncio.Event) -> None:
        self._gate = gate
        self._done = False

    async def read(self, _n: int) -> bytes:
        if self._done:
            return b""
        await self._gate.wait()
        self._done = True
        return b""


class _GatedProc:
    def __init__(self, gate: asyncio.Event) -> None:
        self.stdout = _GatedStream(gate)
        self.stderr = _GatedStream(gate)
        self.exit_status = 0

    async def wait_closed(self) -> None:
        return None

    def terminate(self) -> None:  # pragma: no cover - not hit on the happy path
        pass


class _GatedConn(_MockConn):
    def __init__(self, gate: asyncio.Event) -> None:
        super().__init__()
        self._gate = gate

    async def create_session(
        self, _factory: object, *a: object, **k: object
    ) -> tuple[None, _GatedProc]:
        return None, await self.create_process(*a, **k)

    async def create_process(self, *_a: object, **_k: object) -> _GatedProc:
        return _GatedProc(self._gate)


async def test_long_run_connection_not_evicted_mid_flight(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A long ``run`` pins its connection so a concurrent idle sweep cannot
    close it mid-drain.

    Regression for the idle-reaper-vs-in-use bug on the ``run`` path. ``run``
    connects once and drives the channel directly, so its cache entry's
    ``last_used`` freezes at connect time. ``max_timeout`` and
    ``ssh_idle_timeout`` are independently configurable, so a run can outlive
    the idle window; unpinned, a concurrent ``connect()``'s ``_sweep_conns``
    would close the connection under the running command. ``run`` therefore
    pins for its whole duration.
    """
    gate = asyncio.Event()
    conn = _GatedConn(gate)

    async def fake_connect(*_a: object, **_k: object) -> _GatedConn:
        return conn

    monkeypatch.setattr(asyncssh, "connect", fake_connect)

    settings = Settings(
        transport="stdio",
        audit_path=str(tmp_path / "audit.jsonl"),
        ssh_known_hosts="ignore",
        ssh_config=str(tmp_path / "no_ssh_config"),
        ssh_idle_timeout=300,  # aggressive reaping ...
        max_timeout=3600,  # ... while long commands are permitted
    )
    inv = Inventory(str(tmp_path / "no_ssh_config"), "").load()
    pool = SshPool(settings=settings, inventory=inv)

    run_task = asyncio.create_task(
        pool.run("h1.example", "sleep 3600", timeout=3600, connect_kwargs=_CK)
    )
    try:
        # Let run connect and reach the drain.
        for _ in range(50):
            await asyncio.sleep(0)
            if pool._conns:
                break
        key = next(iter(pool._conns))
        assert pool._conns[key].pins == 1, "an in-flight run must pin its connection"

        # Age the entry past the idle window; the pin must hold.
        pool._conns[key].last_used = time.monotonic() - 1000
        await pool._sweep_conns()
        assert key in pool._conns, "run's live connection must survive the idle sweep"
        assert not conn.is_closed(), "run's connection must not be closed mid-flight"
    finally:
        gate.set()  # let the command finish
        _out, code = await asyncio.wait_for(run_task, 5)
    assert code == 0
    # The pin is released once run returns, so the idle entry is evictable.
    assert pool._conns[key].pins == 0
    pool._conns[key].last_used = time.monotonic() - 1000
    await pool._sweep_conns()
    assert key not in pool._conns, "connection is evictable once the run completes"


async def test_close_all_during_connect_discards_conn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``close_all`` while an owner's ``asyncssh.connect`` is in flight cancels the
    in-flight future. The owner must not cache the completed connection (the
    registry was cleared) and must not call ``set_result`` on the cancelled
    future (``InvalidStateError`` plus a leaked connection). It must close the
    connection and surface ``CancelledError``.
    """
    connect_gate = asyncio.Event()
    tracking: list[_TrackingConn] = []

    async def fake_connect(*_args: object, **_kwargs: object) -> _TrackingConn:
        await connect_gate.wait()
        conn = _TrackingConn()
        tracking.append(conn)
        return conn

    monkeypatch.setattr(asyncssh, "connect", fake_connect)
    pool = _make_pool(tmp_path)

    task = asyncio.create_task(pool.connect("h1.example"))  # parks at connect_gate
    await asyncio.sleep(0)

    await pool.close_all()  # cancels the in-flight future on the pending slot

    # The owner now sees the connect succeed but holds a cancelled future.
    connect_gate.set()

    with pytest.raises((asyncio.CancelledError, BaseException)):
        await task

    # Closed, not cached: close_all already cleared the registry.
    assert len(tracking) == 1
    assert tracking[0].close_count == 1, (
        "owner must close the just-completed connection when the in-flight "
        "future was cancelled by close_all"
    )


def test_parse_forward_spec_valid_and_malformed() -> None:
    # QUAL-2: valid specs parse; malformed ones raise a *controlled* ValueError
    # that does not leak raw Python parse internals through the tool wrapper.
    assert SshPool._parse_forward_spec("L:8080:web:80") == ("L", 8080, "web", 80)
    assert SshPool._parse_forward_spec("r:9000:db:5432") == ("R", 9000, "db", 5432)
    assert SshPool._parse_forward_spec("D:1080") == ("D", 1080, "", 0)
    for bad, frag in [
        ("L:notanint:web:80", "invalid L forward spec"),
        ("L:8080:web", "invalid L forward spec"),
        ("R:8080:web:nope", "invalid R forward spec"),
        ("D:notanint", "invalid D forward spec"),
        ("X:1:2:3", "must start with L:, R: or D:"),
    ]:
        with pytest.raises(ValueError) as ei:
            SshPool._parse_forward_spec(bad)
        msg = str(ei.value)
        assert frag in msg, bad
        assert "invalid literal for int" not in msg
        assert "unpack" not in msg


@pytest.mark.parametrize("trigger", ["miss", "interval", "idle"])
async def test_warm_hits_check_only_the_target_until_a_sweep_is_due(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, trigger: str
) -> None:
    now = 2000.0
    monkeypatch.setattr(sshpool, "time", SimpleNamespace(monotonic=lambda: now))
    pool = _make_pool(tmp_path)
    target, peer = _MockConn(), _MockConn()
    key = sshpool._conn_key("warm.example", None, None, "ignore")
    pool._conns[key] = sshpool._ConnEntry(target, last_used=now)
    timeout = 10 if trigger == "idle" else 0
    pool.settings = pool.settings.model_copy(update={"ssh_idle_timeout": timeout})
    monkeypatch.setattr(asyncssh, "connect", AsyncMock(return_value=_MockConn()))
    pool._conns["peer"] = sshpool._ConnEntry(peer, last_used=now - 9.5)
    await pool._sweep_conns()
    target.probes = peer.probes = 0
    now += 0.25
    for _ in range(3):
        assert await pool.connect("warm.example") is target
    assert target.probes >= 3
    assert peer.probes == 0

    if trigger != "idle":
        peer.close()
    if trigger == "miss":
        await pool.connect("new.example")
    else:
        # Both deadlines are measured from the full sweep, never from a hit.
        now += 0.5 if trigger == "idle" else 0.75
        assert await pool.connect("warm.example") is target
    assert "peer" not in pool._conns
    assert peer.is_closed()


@pytest.mark.parametrize("failure", ["closed", "probe", "expired"])
async def test_warm_hit_never_reuses_a_stale_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    now = time.monotonic()
    monkeypatch.setattr(sshpool, "time", SimpleNamespace(monotonic=lambda: now))
    pool = _make_pool(tmp_path)
    old, fresh = _MockConn(), _MockConn()
    key = sshpool._conn_key("warm.example", None, None, "ignore")
    pool._conns[key] = sshpool._ConnEntry(old, last_used=now)
    await pool._sweep_conns()
    if failure == "expired":
        pool._conns[key].last_used -= pool.settings.ssh_idle_timeout + 1
    elif failure == "closed":
        old.close()
    else:
        monkeypatch.setattr(old, "is_closed", Mock(side_effect=RuntimeError("unavailable")))
    monkeypatch.setattr(asyncssh, "connect", AsyncMock(return_value=fresh))
    assert await pool.connect("warm.example") is fresh
    assert old._closed
    assert pool._conns[key].conn is fresh


async def test_sweep_conns_respects_pins(tmp_path: Path) -> None:
    """Idle reaper must not evict a pinned (in-use) connection.

    Regression for the idle-reaper-vs-in-use bug: a session, forward or
    in-flight transfer holds a connection nothing has recently re-``connect()``ed,
    so its ``last_used`` ages past the idle timeout. The sweep must skip
    ``pins > 0`` and reap only once the last holder releases.
    """
    from relay_shell.sshpool import _ConnEntry

    settings = Settings(
        transport="stdio",
        audit_path=str(tmp_path / "audit.jsonl"),
        ssh_known_hosts="ignore",
        ssh_config=str(tmp_path / "no_ssh_config"),
        ssh_idle_timeout=1,
    )
    inv = Inventory(str(tmp_path / "no_ssh_config"), "").load()
    pool = SshPool(settings=settings, inventory=inv)

    conn = _MockConn()
    entry = _ConnEntry(conn=conn, last_used=time.monotonic() - 3600, pins=1)
    pool._conns["u@h:22"] = entry

    await pool._sweep_conns()
    assert "u@h:22" in pool._conns, "pinned connection must survive the idle sweep"
    assert not conn.is_closed(), "pinned connection must not be closed"

    # _unpin refreshes last_used (release counts as activity); re-age the entry
    # to prove it is evictable purely because it is no longer pinned.
    pool._unpin(entry)
    entry.last_used = time.monotonic() - 3600
    await pool._sweep_conns()
    assert "u@h:22" not in pool._conns, "unpinned + idle connection must be evicted"
    assert conn.is_closed(), "evicted connection must be closed"


async def test_sweep_conns_evicts_closed_even_if_pinned(tmp_path: Path) -> None:
    """A *closed* connection is dead regardless of pins and must be purged so a
    re-connect does not return a dead handle; pinning only defends against
    *idle* eviction, never against reaping an already-broken socket."""
    from relay_shell.sshpool import _ConnEntry

    settings = Settings(
        transport="stdio",
        audit_path=str(tmp_path / "audit.jsonl"),
        ssh_known_hosts="ignore",
        ssh_config=str(tmp_path / "no_ssh_config"),
        ssh_idle_timeout=1800,
    )
    inv = Inventory(str(tmp_path / "no_ssh_config"), "").load()
    pool = SshPool(settings=settings, inventory=inv)

    conn = _MockConn()
    conn.close()  # mark closed/dead
    entry = _ConnEntry(conn=conn, last_used=time.monotonic(), pins=2)
    pool._conns["u@h:22"] = entry

    await pool._sweep_conns()
    assert "u@h:22" not in pool._conns, "closed connection must be purged even when pinned"


class _FakeProc:
    def __init__(self) -> None:
        self.terminated = False

    def terminate(self) -> None:
        self.terminated = True

    async def wait_closed(self) -> None:
        return None


class _ProcConn(_MockConn):
    """Conn surface for open_process: exposes create_process."""

    def __init__(self) -> None:
        super().__init__()
        self.proc = _FakeProc()

    async def create_session(
        self, _factory: object, *a: object, **k: object
    ) -> tuple[None, _FakeProc]:
        return None, await self.create_process(*a, **k)

    async def create_process(self, *_a: object, **_k: object) -> _FakeProc:
        return self.proc


async def test_open_process_pins_and_transport_aclose_unpins(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A spawned session pins its connection for its whole lifetime and the
    transport releases the pin in ``aclose``: a mid-session idle sweep cannot
    evict the connection, but a closed session no longer holds it.
    """
    conn = _ProcConn()

    async def fake_connect(*_a: object, **_k: object) -> _ProcConn:
        return conn

    monkeypatch.setattr(asyncssh, "connect", fake_connect)

    settings = Settings(
        transport="stdio",
        audit_path=str(tmp_path / "audit.jsonl"),
        ssh_known_hosts="ignore",
        ssh_config=str(tmp_path / "no_ssh_config"),
        ssh_idle_timeout=1,
    )
    inv = Inventory(str(tmp_path / "no_ssh_config"), "").load()
    pool = SshPool(settings=settings, inventory=inv)

    tr = await pool.open_process("h1.example", command="", cols=80, rows=24, connect_kwargs=_CK)
    key = next(iter(pool._conns))
    assert pool._conns[key].pins == 1, "open_process must pin the connection"

    pool._conns[key].last_used = time.monotonic() - 3600
    await pool._sweep_conns()
    assert key in pool._conns, "pinned session connection survives the idle sweep"

    await tr.aclose()
    assert pool._conns[key].pins == 0, "aclose must release the pin"
    pool._conns[key].last_used = time.monotonic() - 3600
    await pool._sweep_conns()
    assert key not in pool._conns, "connection is evictable once the session closes"


async def test_add_forward_enforces_cap(tmp_path: Path) -> None:
    """SSH-3: a saturated forward pool refuses new forwards.

    A client looping ``ssh_forward`` would otherwise grow ``_forwards`` without
    bound and exhaust local fds and listen ports. The pre-check fires before any
    dial, so no real connection is needed.
    """
    from relay_shell.errors import ForwardError
    from relay_shell.sshpool import ForwardHandle

    settings = Settings(
        transport="stdio",
        audit_path=str(tmp_path / "audit.jsonl"),
        ssh_known_hosts="ignore",
        ssh_config=str(tmp_path / "no_ssh_config"),
        max_forwards=2,
    )
    inv = Inventory(str(tmp_path / "no_ssh_config"), "").load()
    pool = SshPool(settings=settings, inventory=inv)
    for i in range(2):
        pool._forwards[f"fwd-{i}"] = ForwardHandle(
            f"fwd-{i}", "local", "L:0:localhost:22", 1000 + i, "localhost:22", object()
        )
    assert pool.forward_count() == 2
    with pytest.raises(ForwardError, match="forward limit reached"):
        await pool.add_forward("h", "L:0:localhost:22", connect_kwargs={})
    # The refused call did not grow the registry.
    assert pool.forward_count() == 2


async def test_conn_cache_enforces_max_conns(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The connection cache is hard-bounded by ``max_conns``.

    Regression for the unbounded-``_conns`` gap: the cache underneath
    ``max_sessions`` / ``max_forwards`` must also have a ceiling, or a caller
    varying the target (or per-call ``user``/``port``/``key_path``) across many
    reachable hosts accumulates live SSH sessions until an idle sweep happens to
    run. A new connect evicts (and closes) the least-recently-used *unpinned*
    entry so the cache never exceeds the cap.
    """
    conns: list[_MockConn] = []

    async def fake_connect(*_a: object, **_k: object) -> _MockConn:
        c = _MockConn()
        conns.append(c)
        return c

    monkeypatch.setattr(asyncssh, "connect", fake_connect)

    settings = Settings(
        transport="stdio",
        audit_path=str(tmp_path / "audit.jsonl"),
        ssh_known_hosts="ignore",
        ssh_config=str(tmp_path / "no_ssh_config"),
        ssh_idle_timeout=0,  # idle eviction OFF: only the cap can bound the cache
        max_conns=3,
    )
    inv = Inventory(str(tmp_path / "no_ssh_config"), "").load()
    pool = SshPool(settings=settings, inventory=inv)

    for i in range(5):
        await pool.connect(f"h{i}.example")
        await asyncio.sleep(0)  # space out last_used so LRU order is deterministic

    assert len(pool._conns) == 3, f"cache must stay within max_conns=3, got {len(pool._conns)}"
    # h0 and h1 are the least recently used.
    assert conns[0].is_closed() and conns[1].is_closed(), (
        "evicted (LRU) connections must be closed, not leaked"
    )
    assert not any(c.is_closed() for c in conns[2:])


async def test_conn_cache_cap_never_evicts_pinned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Insertion preserves a pinned connection and retries eviction on a later insert."""
    conns: list[_MockConn] = []

    async def fake_connect(*_a: object, **_k: object) -> _MockConn:
        c = _MockConn()
        conns.append(c)
        return c

    monkeypatch.setattr(asyncssh, "connect", fake_connect)
    settings = Settings(
        transport="stdio",
        audit_path=str(tmp_path / "audit.jsonl"),
        ssh_known_hosts="ignore",
        ssh_config=str(tmp_path / "no_ssh_config"),
        ssh_idle_timeout=0,
        max_conns=1,
    )
    inv = Inventory(str(tmp_path / "no_ssh_config"), "").load()
    pool = SshPool(settings=settings, inventory=inv)

    first = await pool.connect("pinned.example")
    # Pin it as an in-flight run/session would.
    entry = await pool._pin(first)
    assert entry is not None
    # A second distinct target cannot evict the pinned entry, so both remain.
    await pool.connect("other.example")
    assert not first.is_closed(), "a pinned connection must never be evicted"
    assert len(pool._conns) == 2, "a live holder takes precedence over the cache limit"
    pool._unpin(entry)
    assert len(pool._conns) == 2  # releasing the pin does not sweep the cache
    last = await pool.connect("next.example")
    assert len(pool._conns) == 1
    assert first.is_closed() and conns[1].is_closed()
    assert not last.is_closed()


class _BulkStream:
    """A stream that yields ``total`` bytes in fixed chunks, then EOF."""

    def __init__(self, total: int, chunk: int = 4096) -> None:
        self._left = total
        self._chunk = chunk

    async def read(self, _n: int) -> bytes:
        if self._left <= 0:
            return b""
        n = min(self._chunk, self._left)
        self._left -= n
        return b"x" * n


class _BulkProc:
    def __init__(self, out_total: int, err_total: int) -> None:
        self.stdout = _BulkStream(out_total)
        self.stderr = _BulkStream(err_total)
        self.exit_status = 0

    async def wait_closed(self) -> None:
        return None

    def terminate(self) -> None:  # pragma: no cover - happy path
        pass


class _BulkConn(_MockConn):
    def __init__(self, out_total: int, err_total: int) -> None:
        super().__init__()
        self._out = out_total
        self._err = err_total

    async def create_session(
        self, _factory: object, *a: object, **k: object
    ) -> tuple[None, _BulkProc]:
        return None, await self.create_process(*a, **k)

    async def create_process(self, *_a: object, **_k: object) -> _BulkProc:
        return _BulkProc(self._out, self._err)


async def test_run_output_budget_is_shared_across_streams(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``run``'s ``max_output_bytes`` bounds the COMBINED stdout+stderr buffer.

    Regression for the per-stream budget: separate ``cap`` counters for stdout and
    stderr allow peak transient memory of 2x cap. With both streams producing well
    over ``cap``, the combined kept bytes (the returned string before the
    post-drain marker) must not exceed ``cap``.
    """
    cap = 8192
    conn = _BulkConn(out_total=cap * 4, err_total=cap * 4)

    async def fake_connect(*_a: object, **_k: object) -> _BulkConn:
        return conn

    monkeypatch.setattr(asyncssh, "connect", fake_connect)
    pool = _make_pool(tmp_path)

    out, code = await pool.run(
        "h1.example", "bulk", timeout=10, connect_kwargs=_CK, max_output_bytes=cap
    )
    assert code == 0
    # Drop the truncation marker to measure only the kept payload.
    payload = out.split("\n\n[TRUNCATED", 1)[0]
    assert len(payload.encode("utf-8")) <= cap, (
        f"combined kept bytes {len(payload.encode('utf-8'))} exceeded the shared cap {cap}; "
        "pre-fix stdout+stderr could each keep up to cap (2x total)"
    )


async def test_failed_option_building_does_not_poison_the_connect_slot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # An error raised after the single-flight slot is claimed but before the connect
    # (here: an invalid known_hosts mode) must resolve the slot's future; otherwise
    # every later identical call hangs forever.
    async def fake_connect(*_a: object, **_k: object) -> _MockConn:
        return _MockConn()

    monkeypatch.setattr(asyncssh, "connect", fake_connect)
    pool = _make_pool(tmp_path)
    for _ in range(2):
        with pytest.raises(ValueError, match="known_hosts"):
            await asyncio.wait_for(pool.connect("h1.example", known_hosts="bogus"), 3)


async def test_cancelled_connect_owner_does_not_cancel_waiters(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Waiters on the same key must retry when only the connect owner was cancelled.
    calls = 0
    started = asyncio.Event()

    async def fake_connect(*_a: object, **_k: object) -> _MockConn:
        nonlocal calls
        calls += 1
        if calls == 1:
            started.set()
            await asyncio.sleep(30)
        return _MockConn()

    monkeypatch.setattr(asyncssh, "connect", fake_connect)
    pool = _make_pool(tmp_path)
    owner = asyncio.create_task(pool.connect("h1.example"))
    await started.wait()
    waiter = asyncio.create_task(pool.connect("h1.example"))
    await asyncio.sleep(0.05)
    owner.cancel()
    with pytest.raises(asyncio.CancelledError):
        await owner
    conn = await asyncio.wait_for(waiter, 3)
    assert isinstance(conn, _MockConn)
    assert not waiter.cancelled()
    await pool.close_all()


class _Stdin:
    """The parts of an asyncssh ``SSHWriter`` that the transport uses. The size of its write
    buffer is known only to its channel (tests/test_ssh_channels.py has a real one)."""

    def __init__(self, pending: int = 0, error: Exception | None = None) -> None:
        self.channel = SimpleNamespace(get_write_buffer_size=lambda: pending)
        self.error = error
        self.closing = False
        self.written: list[bytes] = []

    def is_closing(self) -> bool:
        return self.closing

    def write(self, data: bytes) -> None:
        if self.closing:
            raise BrokenPipeError("Channel not open for sending")
        self.written.append(data)

    async def drain(self) -> None:
        if self.error is not None:
            raise self.error


async def test_ssh_process_transport_says_that_a_closed_channel_took_nothing() -> None:
    stdin = _Stdin()
    stdin.closing = True
    transport = SshProcessTransport(SimpleNamespace(stdin=stdin))
    with pytest.raises(SessionError, match="nothing was sent"):
        await transport.write(b"ls\n")
    assert stdin.written == []


async def test_ssh_process_transport_refuses_unbounded_input_buffering() -> None:
    healthy = _Stdin(_MAX_PENDING_WRITE)
    await SshProcessTransport(SimpleNamespace(stdin=healthy)).write(b"ls\n")
    assert healthy.written == [b"ls\n"]

    stuck = _Stdin(_MAX_PENDING_WRITE + 1)
    with pytest.raises(SessionError, match=r"not reading input .* nothing was sent"):
        await SshProcessTransport(SimpleNamespace(stdin=stuck)).write(b"more\n")
    assert stuck.written == []


@pytest.mark.parametrize(
    "error", [BrokenPipeError(), TimeoutError(), asyncssh.ConnectionLost("Connection lost")]
)
async def test_ssh_process_transport_reports_text_that_a_closing_channel_drops(
    error: Exception,
) -> None:
    stdin = _Stdin(error=error)
    transport = SshProcessTransport(SimpleNamespace(stdin=stdin))
    await transport.write(b"ls\n")
    stdin.closing = True
    with pytest.raises(SessionError, match="part of it may be lost"):
        await transport.drain()


async def test_ssh_process_transport_leaves_text_queued_for_a_slow_remote() -> None:
    stdin = _Stdin(error=TimeoutError())
    transport = SshProcessTransport(SimpleNamespace(stdin=stdin))
    await transport.write(b"ls\n")
    await transport.drain()
    assert stdin.written == [b"ls\n"]


# --- A14-R3: a caller must not be able to downgrade host-key verification ---


def _pool_with(tmp_path: Path, **overrides: object) -> SshPool:
    settings = Settings(
        transport="stdio",
        audit_path=str(tmp_path / "audit.jsonl"),
        ssh_config=str(tmp_path / "no_ssh_config"),
        ssh_connect_timeout=5,
        ssh_keepalive=0,
        **overrides,  # type: ignore[arg-type]
    )
    inventory_file = tmp_path / "inventory.json"
    inventory_file.write_text('{"lab": {"hostname": "lab.invalid", "known_hosts": "ignore"}}')
    inv = Inventory(str(tmp_path / "no_ssh_config"), str(inventory_file)).load()
    return SshPool(settings=settings, inventory=inv)


@pytest.mark.parametrize(
    ("server_default", "requested", "refused"),
    [
        ("strict", "ignore", True),
        ("strict", "accept-new", True),
        ("strict", "strict", False),
        ("accept-new", "ignore", True),
        ("accept-new", "strict", False),
        ("ignore", "accept-new", False),
    ],
)
async def test_per_call_downgrade_is_refused_when_weaker_is_disallowed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    server_default: str,
    requested: str,
    refused: bool,
) -> None:
    from relay_shell.errors import RelayError

    async def fake_connect(*_a: object, **_k: object) -> _MockConn:
        return _MockConn()

    monkeypatch.setattr(asyncssh, "connect", fake_connect)
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / ".ssh").mkdir()
    (tmp_path / ".ssh" / "known_hosts").touch()  # strict reads it before it connects
    pool = _pool_with(tmp_path, ssh_known_hosts=server_default, ssh_allow_weaker_known_hosts=False)
    if refused:
        with pytest.raises(RelayError, match="would weaken the server default"):
            await pool.connect("h1.example", known_hosts=requested)
    else:
        assert isinstance(await pool.connect("h1.example", known_hosts=requested), _MockConn)


async def test_per_call_downgrade_is_allowed_by_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def fake_connect(*_a: object, **_k: object) -> _MockConn:
        return _MockConn()

    monkeypatch.setattr(asyncssh, "connect", fake_connect)
    pool = _pool_with(tmp_path, ssh_known_hosts="strict")  # flag left at its default
    assert isinstance(await pool.connect("h1.example", known_hosts="ignore"), _MockConn)


async def test_operator_inventory_override_is_not_a_caller_downgrade(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The inventory is operator-written; only the caller-supplied value is policed.
    seen: dict[str, object] = {}

    async def fake_connect(*_a: object, **kwargs: object) -> _MockConn:
        seen.update(kwargs)
        return _MockConn()

    monkeypatch.setattr(asyncssh, "connect", fake_connect)
    pool = _pool_with(tmp_path, ssh_known_hosts="strict", ssh_allow_weaker_known_hosts=False)
    assert isinstance(await pool.connect("lab"), _MockConn)
    assert seen["known_hosts"] is None  # `ignore` mode


async def test_audit_records_the_effective_known_hosts_mode(tmp_path: Path) -> None:
    import json

    from relay_shell.server import build_server

    inventory_file = tmp_path / "inventory.json"
    inventory_file.write_text('{"lab": {"hostname": "lab.invalid", "known_hosts": "ignore"}}')
    settings = Settings(
        transport="stdio",
        audit_path=str(tmp_path / "audit.jsonl"),
        policy_mode="open",
        ssh_known_hosts="strict",
        ssh_allow_weaker_known_hosts=False,
        ssh_config=str(tmp_path / "no_ssh_config"),
        inventory=str(inventory_file),
        ssh_connect_timeout=1,
    )
    mcp = build_server(settings)
    # Inventory override, nothing per call: the audit must say `ignore`, not `strict`.
    await mcp.call_tool("ssh_exec", {"host": "lab", "command": "true", "timeout": 1})
    # A refused per-call downgrade on an unrelated host.
    out = (
        await mcp.call_tool(
            "ssh_exec",
            {"host": "other.invalid", "command": "true", "known_hosts": "ignore", "timeout": 1},
        )
    ).content
    text = "".join(getattr(b, "text", "") for b in out)
    assert "would weaken the server default" in text
    recs = [
        json.loads(ln)
        for ln in (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    modes = {r["args"]["host"]: r["args"]["known_hosts"] for r in recs if r["tool"] == "ssh_exec"}
    assert modes == {"lab": "ignore", "other.invalid": "ignore"}


def test_effective_known_hosts_never_raises_on_a_malformed_inventory_value(tmp_path: Path) -> None:
    # The audit helper runs before the audited runner is entered; a non-string inventory
    # `known_hosts` must not escape as an uncaught transport failure.
    from relay_shell.server import Relay

    inventory_file = tmp_path / "inventory.json"
    inventory_file.write_text('{"odd": {"hostname": "odd.invalid", "known_hosts": 7}}')
    settings = Settings(
        transport="stdio",
        audit_path=str(tmp_path / "audit.jsonl"),
        ssh_config=str(tmp_path / "no_ssh_config"),
        inventory=str(inventory_file),
    )
    relay = Relay.__new__(Relay)
    relay.settings = settings
    relay.inventory = Inventory(str(tmp_path / "no_ssh_config"), str(inventory_file)).load()
    assert relay.effective_known_hosts("odd", "") == "7"


async def test_timeout_guidance_survives_response_truncation_with_long_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The guidance precedes the caller-controlled paths, so a path near PATH_MAX cannot
    # push it out of the (2 KiB) tool response.
    conn = _SftpConn(delay=5.0)

    async def fake_connect(*_a: object, **_k: object) -> _SftpConn:
        return conn

    monkeypatch.setattr(asyncssh, "connect", fake_connect)
    pool = _make_pool(tmp_path)
    long_path = "/" + "d" * 4000
    msg = await pool.sftp_put(
        "h1.example", long_path, long_path, recurse=False, connect_kwargs=_CK, timeout=1
    )
    assert "verify the remote state before retrying a mutation" in msg[:512]


async def test_user_prefix_preserves_the_inventory_route_and_audit_mode(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from relay_shell.server import build_server

    seen: list[tuple[str, dict[str, object]]] = []

    async def connect(host: str, **kwargs: object) -> _MockConn:
        seen.append((host, kwargs))
        return _MockConn()

    monkeypatch.setattr(asyncssh, "connect", connect)
    (tmp_path / "known_hosts").touch()
    monkeypatch.setattr(sshpool, "_known_hosts_path", lambda: str(tmp_path / "known_hosts"))
    inventory = tmp_path / "inventory"
    inventory.write_text(
        '{"box":{"hostname":"192.0.2.5","port":2244,"known_hosts":"strict",'
        '"user":"other","identity_file":"/example/box","jump":"hop"}}'
    )
    settings = Settings(
        transport="stdio",
        audit_path=str(tmp_path / "audit.jsonl"),
        inventory=str(inventory),
        ssh_config=str(tmp_path / "empty"),
        ssh_known_hosts="ignore",
    )
    app = build_server(settings).relay
    assert app.effective_known_hosts("alice@box", "") == "strict"
    pool = SshPool(settings=settings, inventory=app.inventory)
    try:
        first = await pool.connect("alice@box")
        assert await pool.connect("box", user="alice") is first
        await pool.connect("alice@box", user="bob", port=2222, key_path="/example/new", jump="hop2")
    finally:
        await pool.close_all()
    assert len(seen) == 2
    for target, opts in seen:
        assert target == "192.0.2.5"
        assert opts["known_hosts"] is not None
    assert [(o["username"], o["port"], o["client_keys"], o["tunnel"]) for _, o in seen] == [
        ("alice", 2244, ["/example/box"], "hop"),
        ("bob", 2222, ["/example/new"], "hop2"),
    ]


@pytest.mark.parametrize("mode", ["strict", "ignore"])
async def test_selected_alias_options_follow_the_call_and_share_one_dial(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mode: str,
) -> None:
    seen: list[tuple[str, dict[str, object]]] = []

    async def connect(host: str, **kwargs: object) -> _MockConn:
        seen.append((host, kwargs))
        return _MockConn()

    monkeypatch.setattr(asyncssh, "connect", connect)
    (tmp_path / "known_hosts").touch()
    monkeypatch.setattr(sshpool, "_known_hosts_path", lambda: str(tmp_path / "known_hosts"))
    cfg = tmp_path / "config"
    extra = tmp_path / "included"
    extra.write_text(
        'Host bo*\n Port\t"2233"\n User "default"\n'
        'Match originalhost box user alice\n  ProxyJump "via"\n  HostKeyAlias "name"\n'
    )
    cfg.write_text(
        f'Include {extra}\nHost box\n HostName "192.0.2.7"\n'
        ' Port 1234\n User later\n IdentityFile "/example/key %r %p"\n'
        " ConnectTimeout 10s\n ForwardAgent yes\n"
    )
    settings = Settings(ssh_config=str(cfg), ssh_known_hosts=mode)
    pool = SshPool(settings=settings, inventory=Inventory(str(cfg), "").load())
    try:
        conn = await pool.connect("alice@box")
        assert await pool.connect("box", user="alice") is conn
        await pool.connect("box")
        await pool.connect("box", port=2022, user="alice", jump="hop")
    finally:
        await pool.close_all()
    assert len(seen) == 3 and all(h == "192.0.2.7" for h, _ in seen)
    for _, opts in seen:
        assert opts["client_keys"] == [f"/example/key {opts['username']} {opts['port']}"]
        assert "agent_forwarding" not in opts
    assert [(o["username"], o["port"], o.get("tunnel")) for _, o in seen] == [
        ("alice", 2233, "via"),
        ("default", 2233, None),
        ("alice", 2022, "hop"),
    ]
    assert seen[0][1].get("host_key_alias") == ("name" if mode == "strict" else None)


async def test_aliases_with_distinct_keys_never_share_an_unverified_connection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[object] = []

    async def connect(host: str, **kwargs: object) -> _MockConn:
        calls.append(kwargs.get("client_keys"))
        return _MockConn()

    monkeypatch.setattr(asyncssh, "connect", connect)
    cfg = tmp_path / "config"
    cfg.write_text(
        "Host one two\n HostName 192.0.2.5\n"
        "Match originalhost one\n IdentityFile /example/one\n"
        "Match originalhost two\n IdentityFile /example/two\n"
    )
    pool = SshPool(
        settings=Settings(ssh_known_hosts="ignore"), inventory=Inventory(str(cfg), "").load()
    )
    try:
        a = await pool.connect("one")
        assert a is not await pool.connect("two")
        assert a is await pool.connect("one")
    finally:
        await pool.close_all()
    assert calls == [["/example/one"], ["/example/two"]]


@pytest.mark.parametrize("line", ["", " HostName 192.0.2.1\n Port 99999\n"])
async def test_a_missing_alias_or_invalid_port_cannot_silently_change_the_route(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    line: str,
) -> None:
    cfg = tmp_path / "config"
    good = "Host box\n HostName 192.0.2.1\n Port 2222\n"
    cfg.write_text(good)
    pool = SshPool(
        settings=Settings(ssh_known_hosts="ignore"), inventory=Inventory(str(cfg), "").load()
    )
    dial = AsyncMock(return_value=_MockConn())
    monkeypatch.setattr(asyncssh, "connect", dial)
    try:
        cfg.write_text("Host box\n" + line)
        with pytest.raises(ValueError, match="alias"):
            await pool.connect("box")
        dial.assert_not_called()
        cfg.write_text(good)
        await asyncio.wait_for(pool.connect("box"), 3)
        assert dial.await_count == 1
        assert dial.await_args and dial.await_args.kwargs["port"] == 2222
    finally:
        await pool.close_all()
