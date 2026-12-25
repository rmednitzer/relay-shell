"""Integration tests against an in-process asyncssh server (no network).

The fixture starts an SSH server on an ephemeral loopback port with no
authentication required, an exec/shell handler, and an SFTP subsystem rooted
at a temp dir. It exercises the real :class:`SshPool` code paths.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import asyncssh
import pytest

from relay_shell.config import Settings
from relay_shell.inventory import Inventory
from relay_shell.sessions import SessionRegistry
from relay_shell.sshpool import SshPool


class _NoAuthServer(asyncssh.SSHServer):
    def begin_auth(self, username: str) -> bool:
        return False  # no authentication required


class _ForwardServer(_NoAuthServer):
    """SSH server that accepts both direct-tcpip and tcpip-forward channels."""

    def connection_requested(
        self, dest_host: str, dest_port: int, orig_host: str, orig_port: int
    ) -> bool:
        return True  # allow L: (direct-tcpip) and D: (SOCKS-relayed) forwards

    def server_requested(self, listen_host: str, listen_port: int) -> bool:
        return True  # allow R: (tcpip-forward) forwards


async def _handle(process: Any) -> None:
    command = process.command
    if command is None:
        process.stdout.write("shell-ready\n")
        async for line in process.stdin:
            if line.strip() == "quit":
                break
            process.stdout.write("echo:" + line)
        process.exit(0)
        return
    if command.strip() == "echo ok":
        process.stdout.write("ok\n")
        process.exit(0)
    elif command.strip().startswith("echo "):
        process.stdout.write(command.strip()[5:] + "\n")
        process.exit(0)
    elif command.strip() == "hang":
        # Used by the timeout test: never returns until killed.
        await asyncio.sleep(60)
        process.exit(0)
    else:
        process.stderr.write("unsupported\n")
        process.exit(3)


@pytest.fixture
async def ssh_port(tmp_path: Path) -> AsyncIterator[int]:
    host_key = asyncssh.generate_private_key("ssh-ed25519")
    remote_root = tmp_path / "remote"
    remote_root.mkdir()

    def _sftp(chan: Any) -> Any:
        return asyncssh.SFTPServer(chan, chroot=str(remote_root))

    server = await asyncssh.create_server(
        _NoAuthServer,
        "127.0.0.1",
        0,
        server_host_keys=[host_key],
        process_factory=_handle,
        sftp_factory=_sftp,
    )
    port = server.sockets[0].getsockname()[1]
    try:
        yield port
    finally:
        server.close()
        await server.wait_closed()


def _pool(tmp_path: Path) -> SshPool:
    settings = Settings(
        audit_path=str(tmp_path / "a.jsonl"),
        ssh_known_hosts="ignore",
        ssh_connect_timeout=5,
        ssh_keepalive=0,
        ssh_config=str(tmp_path / "none"),
    )
    inv = Inventory(settings.ssh_config, "").load()
    return SshPool(settings=settings, inventory=inv)


def _ck(port: int) -> dict[str, Any]:
    return {"user": "tester", "port": port, "key_path": "", "known_hosts": "ignore", "jump": ""}


async def test_ssh_exec_ok(ssh_port: int, tmp_path: Path) -> None:
    pool = _pool(tmp_path)
    try:
        out, code = await pool.run(
            "127.0.0.1", "echo hello", timeout=10, connect_kwargs=_ck(ssh_port)
        )
        assert code == 0
        assert "hello" in out
    finally:
        await pool.close_all()


async def test_ssh_exec_nonzero(ssh_port: int, tmp_path: Path) -> None:
    pool = _pool(tmp_path)
    try:
        out, code = await pool.run("127.0.0.1", "doomed", timeout=10, connect_kwargs=_ck(ssh_port))
        assert code == 3
        assert "unsupported" in out
    finally:
        await pool.close_all()


async def test_ssh_connection_is_reused(ssh_port: int, tmp_path: Path) -> None:
    pool = _pool(tmp_path)
    try:
        c1 = await pool.connect("127.0.0.1", **_ck(ssh_port))
        c2 = await pool.connect("127.0.0.1", **_ck(ssh_port))
        assert c1 is c2
    finally:
        await pool.close_all()


async def test_ssh_connect_rejects_invalid_known_hosts_mode(tmp_path: Path) -> None:
    pool = _pool(tmp_path)
    try:
        with pytest.raises(ValueError, match="known_hosts must be one of"):
            await pool.connect(
                "127.0.0.1",
                user="tester",
                port=22,
                key_path="",
                known_hosts="invalid-mode",
                jump="",
            )
    finally:
        await pool.close_all()


async def test_sftp_put_and_get(ssh_port: int, tmp_path: Path) -> None:
    pool = _pool(tmp_path)
    local = tmp_path / "local"
    local.mkdir()
    src = local / "a.txt"
    src.write_text("payload-xyz", encoding="utf-8")
    try:
        msg = await pool.sftp_put(
            "127.0.0.1", str(src), "uploaded.txt", recurse=False, connect_kwargs=_ck(ssh_port)
        )
        assert "uploaded" in msg
        assert (tmp_path / "remote" / "uploaded.txt").read_text() == "payload-xyz"

        dst = local / "back.txt"
        await pool.sftp_get(
            "127.0.0.1", "uploaded.txt", str(dst), recurse=False, connect_kwargs=_ck(ssh_port)
        )
        assert dst.read_text() == "payload-xyz"
    finally:
        await pool.close_all()


@pytest.mark.parametrize("direction", ["put", "get"])
async def test_sftp_recursive_depth_limit(ssh_port: int, tmp_path: Path, direction: str) -> None:
    """128 directory levels copy; one more fails and leaves a partial copy (docs/tools.md)."""
    pool = _pool(tmp_path)
    local, remote = tmp_path / "local", tmp_path / "remote"
    local.mkdir()
    src_root, dst_root = (local, remote) if direction == "put" else (remote, local)

    async def _copy(levels: int) -> Path:
        name = f"tree{levels}"
        deepest = (src_root / name).joinpath(*["d"] * (levels - 1))
        deepest.mkdir(parents=True)
        (deepest / "leaf").write_text("x", encoding="utf-8")
        if direction == "put":
            await pool.sftp_put(
                "127.0.0.1", str(local / name), name, recurse=True, connect_kwargs=_ck(ssh_port)
            )
        else:
            await pool.sftp_get(
                "127.0.0.1", name, str(local / name), recurse=True, connect_kwargs=_ck(ssh_port)
            )
        return dst_root / name

    try:
        copied = await _copy(128)
        assert len(list(copied.rglob("leaf"))) == 1

        with pytest.raises(asyncssh.SFTPError):
            await _copy(129)
        partial = dst_root / "tree129"
        assert partial.is_dir()
        assert not list(partial.rglob("leaf"))
    finally:
        await pool.close_all()


async def test_ssh_pty_session(ssh_port: int, tmp_path: Path) -> None:
    pool = _pool(tmp_path)
    reg = SessionRegistry(8, 60, 65536)
    try:
        tr = await pool.open_process(
            "127.0.0.1", command="", cols=80, rows=24, connect_kwargs=_ck(ssh_port)
        )
        sess = await reg.add(kind="ssh", title="t", transport=tr, cols=80, rows=24)
        banner = ""
        for _ in range(10):
            banner += await reg.recv(sess.id, timeout=0.5, max_bytes=4096)
            if "shell-ready" in banner:
                break
        assert "shell-ready" in banner
        await reg.send(sess.id, b"hello\n")
        echoed = ""
        for _ in range(10):
            echoed += await reg.recv(sess.id, timeout=0.5, max_bytes=4096)
            if "echo:hello" in echoed:
                break
        assert "echo:hello" in echoed
    finally:
        await reg.shutdown()
        await pool.close_all()


# ---------------------------------------------------------------------------
# Fault injection + uncovered code paths (backlog B-022)
# ---------------------------------------------------------------------------


@pytest.fixture
async def forward_ssh_port(tmp_path: Path) -> AsyncIterator[int]:
    """SSH server that accepts both inbound and outbound forwarding requests."""
    host_key = asyncssh.generate_private_key("ssh-ed25519")
    server = await asyncssh.create_server(
        _ForwardServer,
        "127.0.0.1",
        0,
        server_host_keys=[host_key],
        process_factory=_handle,
    )
    port = server.sockets[0].getsockname()[1]
    try:
        yield port
    finally:
        server.close()
        await server.wait_closed()


async def test_ssh_run_timeout(ssh_port: int, tmp_path: Path) -> None:
    pool = _pool(tmp_path)
    try:
        out, code = await pool.run("127.0.0.1", "hang", timeout=1, connect_kwargs=_ck(ssh_port))
        assert code is None
        assert out.startswith("[TIMEOUT after 1s] outcome unknown")
        assert "verify the remote state before retrying a mutation" in out
    finally:
        await pool.close_all()


async def test_ssh_transport_resize_signal(ssh_port: int, tmp_path: Path) -> None:
    """Exercise SshProcessTransport.resize and .signal on a live process."""
    pool = _pool(tmp_path)
    try:
        tr = await pool.open_process(
            "127.0.0.1", command="", cols=80, rows=24, connect_kwargs=_ck(ssh_port)
        )
        # Both are best-effort and must not raise.
        tr.resize(120, 40)
        tr.signal(15)  # SIGTERM -> mapped to "TERM"
        tr.signal(99)  # unmapped -> falls back to "TERM"
        await tr.aclose()
    finally:
        await pool.close_all()


async def test_ssh_forward_local(forward_ssh_port: int, tmp_path: Path) -> None:
    pool = _pool(tmp_path)
    try:
        handle = await pool.add_forward(
            "127.0.0.1",
            "L:0:127.0.0.1:80",
            connect_kwargs=_ck(forward_ssh_port),
        )
        assert handle.kind == "local"
        assert handle.target == "127.0.0.1:80"
        assert handle.listen_port > 0

        forwards = pool.list_forwards()
        assert len(forwards) == 1
        assert forwards[0]["id"] == handle.id
        assert forwards[0]["kind"] == "local"
        assert pool.forward_count() == 1

        msg = await pool.close_forward(handle.id)
        assert "closed forward" in msg
        assert pool.forward_count() == 0
    finally:
        await pool.close_all()


async def test_ssh_forward_remote(forward_ssh_port: int, tmp_path: Path) -> None:
    pool = _pool(tmp_path)
    try:
        handle = await pool.add_forward(
            "127.0.0.1",
            "R:0:127.0.0.1:80",
            connect_kwargs=_ck(forward_ssh_port),
        )
        assert handle.kind == "remote"
        assert handle.target == "127.0.0.1:80"
    finally:
        await pool.close_all()


async def test_ssh_forward_dynamic(forward_ssh_port: int, tmp_path: Path) -> None:
    pool = _pool(tmp_path)
    try:
        handle = await pool.add_forward("127.0.0.1", "D:0", connect_kwargs=_ck(forward_ssh_port))
        assert handle.kind == "dynamic"
        assert handle.target == "socks"
        assert handle.listen_port > 0
    finally:
        await pool.close_all()


async def test_ssh_forward_invalid_kind(forward_ssh_port: int, tmp_path: Path) -> None:
    pool = _pool(tmp_path)
    try:
        with pytest.raises(ValueError, match="forward spec must start with"):
            await pool.add_forward("127.0.0.1", "X:0:foo:80", connect_kwargs=_ck(forward_ssh_port))
    finally:
        await pool.close_all()


async def test_ssh_close_forward_unknown_id_returns_error(
    forward_ssh_port: int, tmp_path: Path
) -> None:
    pool = _pool(tmp_path)
    try:
        msg = await pool.close_forward("fwd-does-not-exist")
        assert "ERROR" in msg
        assert "unknown forward" in msg
    finally:
        await pool.close_all()


async def test_ssh_accept_new_persists_host_key(
    ssh_port: int, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """accept-new mode appends the server host key to ~/.ssh/known_hosts."""
    monkeypatch.setenv("HOME", str(tmp_path))
    kh = tmp_path / ".ssh" / "known_hosts"
    assert not kh.exists()

    pool = _pool(tmp_path)
    try:
        out, code = await pool.run(
            "127.0.0.1",
            "echo ok",
            timeout=5,
            connect_kwargs={
                "user": "tester",
                "port": ssh_port,
                "key_path": "",
                "known_hosts": "accept-new",
                "jump": "",
            },
        )
        assert code == 0
        assert "ok" in out
        assert kh.is_file()
        content = kh.read_text(encoding="utf-8")
        # Persisted line is "<hostname> <algo> <b64>"; algo for our test key is ed25519.
        assert "ssh-ed25519" in content
        assert "127.0.0.1" in content

        # A second connection in the same mode must not duplicate the line.
        await pool.close_all()
        pool2 = _pool(tmp_path)
        try:
            await pool2.run(
                "127.0.0.1",
                "echo ok",
                timeout=5,
                connect_kwargs={
                    "user": "tester",
                    "port": ssh_port,
                    "key_path": "",
                    "known_hosts": "accept-new",
                    "jump": "",
                },
            )
            assert kh.read_text(encoding="utf-8").count("ssh-ed25519") == 1
        finally:
            await pool2.close_all()
    finally:
        await pool.close_all()


async def test_ssh_strict_mode_reads_known_hosts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """strict verifies against the account's file and refuses without one."""
    monkeypatch.setenv("HOME", str(tmp_path))
    pool = _pool(tmp_path)
    try:
        with pytest.raises(FileNotFoundError, match="known_hosts"):
            await pool._known_hosts_arg("strict", "h")
        (tmp_path / ".ssh").mkdir()
        (tmp_path / ".ssh" / "known_hosts").write_text("h ssh-ed25519 x\n", encoding="utf-8")
        known = await pool._known_hosts_arg("strict", "h")
        assert known is not None and known.has_entry("h", 22)
        # ignore never verifies; accept-new reads the file in _connect_accept_new.
        assert await pool._known_hosts_arg("ignore", "h") is None
        with pytest.raises(ValueError, match="known_hosts must be one of"):
            await pool._known_hosts_arg("yes", "h")
    finally:
        await pool.close_all()


async def test_ssh_connect_options_keepalive_and_ssh_config(ssh_port: int, tmp_path: Path) -> None:
    """connect() applies keepalive_interval and ssh_config when set."""
    cfg = tmp_path / "ssh_config"
    cfg.write_text("Host 127.0.0.1\n  StrictHostKeyChecking no\n", encoding="utf-8")
    settings = Settings(
        audit_path=str(tmp_path / "a.jsonl"),
        ssh_known_hosts="ignore",
        ssh_connect_timeout=5,
        ssh_keepalive=15,  # sets keepalive_interval
        ssh_config=str(cfg),  # passes the config file to asyncssh
    )
    inv = Inventory(settings.ssh_config, "").load()
    pool = SshPool(settings=settings, inventory=inv)
    try:
        out, code = await pool.run("127.0.0.1", "echo ok", timeout=5, connect_kwargs=_ck(ssh_port))
        assert code == 0
        assert "ok" in out
    finally:
        await pool.close_all()


async def test_ssh_connect_options_key_path(ssh_port: int, tmp_path: Path) -> None:
    """connect() expands and forwards a client key path."""
    key = asyncssh.generate_private_key("ssh-ed25519")
    key_path = tmp_path / "id_test"
    key_path.write_bytes(key.export_private_key())
    key_path.chmod(0o600)

    pool = _pool(tmp_path)
    try:
        out, code = await pool.run(
            "127.0.0.1",
            "echo ok",
            timeout=5,
            connect_kwargs={
                "user": "tester",
                "port": ssh_port,
                "key_path": str(key_path),
                "known_hosts": "ignore",
                "jump": "",
            },
        )
        assert code == 0
        assert "ok" in out
    finally:
        await pool.close_all()


async def test_ssh_close_all_drops_forwards(forward_ssh_port: int, tmp_path: Path) -> None:
    """close_all() must release every cached connection and tracked forward."""
    pool = _pool(tmp_path)
    handle = await pool.add_forward(
        "127.0.0.1", "L:0:127.0.0.1:80", connect_kwargs=_ck(forward_ssh_port)
    )
    assert pool.forward_count() == 1
    assert handle.listen_port > 0
    await pool.close_all()
    assert pool.forward_count() == 0
    assert pool.list_forwards() == []


async def test_close_forward_swallows_listener_close_exception(
    forward_ssh_port: int, tmp_path: Path
) -> None:
    """If the listener's close() itself raises, close_forward() degrades gracefully.

    Fault injection: the listener is swapped for an object whose .close()
    and .wait_closed() always raise. close_forward() must still return the
    "closed forward" message and pop the handle from the registry
    (best-effort teardown, per the suppress block in sshpool.py).
    """
    pool = _pool(tmp_path)
    handle = await pool.add_forward(
        "127.0.0.1", "L:0:127.0.0.1:80", connect_kwargs=_ck(forward_ssh_port)
    )

    class _BrokenListener:
        def close(self) -> None:
            raise RuntimeError("listener close failed")

        async def wait_closed(self) -> None:
            raise RuntimeError("wait_closed failed")

    # The handle is a dataclass with a `listener` field; swap it.
    handle.listener = _BrokenListener()  # type: ignore[assignment]
    try:
        msg = await pool.close_forward(handle.id)
        assert "closed forward" in msg
        assert pool.forward_count() == 0
        await asyncio.gather(*pool._opening)
        assert handle.entry is not None and handle.entry.pins == 0  # it can be closed as idle
    finally:
        await pool.close_all()


async def test_connection_cache_reuses_on_same_target(ssh_port: int, tmp_path: Path) -> None:
    """A second connect() against the same target returns the cached entry."""
    pool = _pool(tmp_path)
    try:
        conn1 = await pool.connect("127.0.0.1", **_ck(ssh_port))
        conn2 = await pool.connect("127.0.0.1", **_ck(ssh_port))
        assert conn1 is conn2
        assert len(pool._conns) == 1
    finally:
        await pool.close_all()


async def test_connection_cache_evicts_idle_entries(ssh_port: int, tmp_path: Path) -> None:
    """A connection that exceeds ssh_idle_timeout is dropped on the next connect."""
    settings = Settings(
        audit_path=str(tmp_path / "a.jsonl"),
        ssh_known_hosts="ignore",
        ssh_connect_timeout=5,
        ssh_keepalive=0,
        ssh_idle_timeout=1,  # short window keeps the test fast
        ssh_config=str(tmp_path / "none"),
    )
    inv = Inventory(settings.ssh_config, "").load()
    pool = SshPool(settings=settings, inventory=inv)
    try:
        conn1 = await pool.connect("127.0.0.1", **_ck(ssh_port))
        # Backdate last_used so the next connect() sweep evicts it.
        # The cache key is internal; pick the only entry there is.
        assert len(pool._conns) == 1
        only_key = next(iter(pool._conns))
        pool._conns[only_key].last_used -= 10  # well past 1s timeout

        conn2 = await pool.connect("127.0.0.1", **_ck(ssh_port))
        # A fresh connection must have been opened.
        assert conn1 is not conn2
        assert len(pool._conns) == 1
    finally:
        await pool.close_all()


async def test_connection_cache_purges_closed_entries(ssh_port: int, tmp_path: Path) -> None:
    """A cached connection whose ``is_closed()`` returns True is purged on sweep."""
    pool = _pool(tmp_path)
    try:
        conn1 = await pool.connect("127.0.0.1", **_ck(ssh_port))
        # Close out from under the cache. is_closed() now reports True.
        conn1.close()
        await conn1.wait_closed()
        assert conn1.is_closed()

        conn2 = await pool.connect("127.0.0.1", **_ck(ssh_port))
        assert conn1 is not conn2
        assert not conn2.is_closed()
    finally:
        await pool.close_all()


async def test_connection_cache_idle_timeout_zero_disables_eviction(
    ssh_port: int, tmp_path: Path
) -> None:
    """ssh_idle_timeout=0 keeps the historical behavior (idle entries are kept)."""
    settings = Settings(
        audit_path=str(tmp_path / "a.jsonl"),
        ssh_known_hosts="ignore",
        ssh_connect_timeout=5,
        ssh_keepalive=0,
        ssh_idle_timeout=0,  # disable
        ssh_config=str(tmp_path / "none"),
    )
    inv = Inventory(settings.ssh_config, "").load()
    pool = SshPool(settings=settings, inventory=inv)
    try:
        conn1 = await pool.connect("127.0.0.1", **_ck(ssh_port))
        only_key = next(iter(pool._conns))
        # Backdate way past any sensible window; still must not evict.
        pool._conns[only_key].last_used -= 1_000_000

        conn2 = await pool.connect("127.0.0.1", **_ck(ssh_port))
        assert conn1 is conn2
    finally:
        await pool.close_all()


async def test_live_pty_session_connection_survives_idle_sweep(
    ssh_port: int, tmp_path: Path
) -> None:
    """A live ``ssh_spawn`` session pins its connection against the idle reaper.

    End-to-end regression (real asyncssh stack) for the idle-reaper-vs-in-use
    bug: a spawned session drives its channel directly and never
    re-``connect()``s, so its cache entry ages past the idle window while the
    session is alive. Without the pin count the next sweep closed the
    connection under the running session. A pinned entry survives the sweep
    and becomes evictable only once the session's transport is closed.
    """
    settings = Settings(
        audit_path=str(tmp_path / "a.jsonl"),
        ssh_known_hosts="ignore",
        ssh_connect_timeout=5,
        ssh_keepalive=0,
        ssh_idle_timeout=1,  # short window keeps the test fast
        ssh_config=str(tmp_path / "none"),
    )
    inv = Inventory(settings.ssh_config, "").load()
    pool = SshPool(settings=settings, inventory=inv)
    reg = SessionRegistry(8, 60, 65536)
    try:
        tr = await pool.open_process(
            "127.0.0.1", command="", cols=80, rows=24, connect_kwargs=_ck(ssh_port)
        )
        sess = await reg.add(kind="ssh", title="t", transport=tr, cols=80, rows=24)
        assert len(pool._conns) == 1
        key = next(iter(pool._conns))
        assert pool._conns[key].pins == 1, "the live session must pin its connection"

        # Age the entry past the idle window and sweep; the pin holds.
        pool._conns[key].last_used -= 1000
        await pool._sweep_conns()
        assert key in pool._conns, "pinned session connection must survive the sweep"
        assert not pool._conns[key].conn.is_closed(), "connection must stay open"

        # The session is still usable after the sweep.
        await reg.send(sess.id, b"hello\n")
        echoed = ""
        for _ in range(10):
            echoed += await reg.recv(sess.id, timeout=0.5, max_bytes=4096)
            if "echo:hello" in echoed:
                break
        assert "echo:hello" in echoed, "session must remain live after the idle sweep"

        # Closing the session releases the pin; the now-idle entry is reaped.
        await reg.close(sess.id)
        assert pool._conns[key].pins == 0, "closing the session must release the pin"
        pool._conns[key].last_used -= 1000
        await pool._sweep_conns()
        assert key not in pool._conns, "connection is evictable once the session closes"
    finally:
        await reg.shutdown()
        await pool.close_all()


async def test_connection_cache_sweep_treats_is_closed_exception_as_closed(
    ssh_port: int, tmp_path: Path
) -> None:
    """If ``is_closed()`` raises, the sweep treats the entry as dead and evicts it.

    Defensive branch: a connection in an exotic state (asyncssh invariant
    violation, GC race) must not wedge the pool. The sweep absorbs the
    exception and drops the entry; the next connect() opens a fresh one.

    ``_sweep_conns`` is driven directly: going through ``connect()`` would
    orphan the real cached conn behind the swap and leak background tasks
    into teardown.
    """
    from relay_shell.sshpool import _ConnEntry

    pool = _pool(tmp_path)
    try:
        # A real connection, so close_all() releases it normally; only the
        # entry under test is swapped in.
        await pool.connect("127.0.0.1", **_ck(ssh_port))

        class _BadConn:
            def is_closed(self) -> bool:
                raise RuntimeError("internal error")

            def close(self) -> None:
                raise RuntimeError("close failed")

        bad_key = "bad@127.0.0.1:9999"
        pool._conns[bad_key] = _ConnEntry(conn=_BadConn())  # type: ignore[arg-type]
        assert bad_key in pool._conns

        await pool._sweep_conns()

        # The bad entry is evicted; the real connection survives.
        assert bad_key not in pool._conns
        assert len(pool._conns) == 1
    finally:
        await pool.close_all()


# --- host-key trust and connection-cache identity (audit H2 / H3) -------------


async def _serve(port: int = 0) -> tuple[Any, int]:
    """Start a no-auth SSH server with a *fresh* host key on ``port``."""
    server = await asyncssh.create_server(
        _NoAuthServer,
        "127.0.0.1",
        port,
        server_host_keys=[asyncssh.generate_private_key("ssh-ed25519")],
        process_factory=_handle,
    )
    return server, server.sockets[0].getsockname()[1]


def _ck_mode(port: int, mode: str, **extra: str) -> dict[str, Any]:
    return {
        "user": "tester",
        "port": port,
        "key_path": extra.get("key_path", ""),
        "known_hosts": mode,
        "jump": extra.get("jump", ""),
    }


async def test_accept_new_refuses_a_changed_host_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """accept-new is TOFU: first contact is recorded, a different key is refused."""
    monkeypatch.setenv("HOME", str(tmp_path))
    kh = tmp_path / ".ssh" / "known_hosts"
    first, port = await _serve()
    pool = _pool(tmp_path)
    try:
        out, code = await pool.run(
            "127.0.0.1", "echo ok", timeout=5, connect_kwargs=_ck_mode(port, "accept-new")
        )
        assert (code, out.strip()) == (0, "ok")
    finally:
        await pool.close_all()
        first.close()
        await first.wait_closed()
    # Recorded in canonical OpenSSH form for a non-default port.
    recorded = kh.read_text(encoding="utf-8")
    assert recorded.startswith(f"[127.0.0.1]:{port} ssh-ed25519 ")

    # Same address, different host key (re-keyed host or a MITM).
    second, _ = await _serve(port)
    pool2 = _pool(tmp_path)
    try:
        with pytest.raises(asyncssh.HostKeyNotVerifiable):
            await pool2.run(
                "127.0.0.1", "echo ok", timeout=5, connect_kwargs=_ck_mode(port, "accept-new")
            )
    finally:
        await pool2.close_all()
        second.close()
        await second.wait_closed()
    # The attacker key was not persisted.
    assert kh.read_text(encoding="utf-8") == recorded


async def test_accept_new_reconnects_to_a_known_host_unchanged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    kh = tmp_path / ".ssh" / "known_hosts"
    server, port = await _serve()
    try:
        for _ in range(2):  # second pass verifies against the recorded key
            pool = _pool(tmp_path)
            try:
                _, code = await pool.run(
                    "127.0.0.1", "echo ok", timeout=5, connect_kwargs=_ck_mode(port, "accept-new")
                )
                assert code == 0
            finally:
                await pool.close_all()
        assert len(kh.read_text(encoding="utf-8").splitlines()) == 1
    finally:
        server.close()
        await server.wait_closed()


def test_known_hosts_snapshot_fails_closed_on_an_unparsable_file(tmp_path: Path) -> None:
    from relay_shell.sshpool import _read_known_hosts

    assert _read_known_hosts(str(tmp_path / "absent"), "h").has_entry("h", 22) is False
    other = tmp_path / "other"
    other.write_text("another ssh-ed25519 !!!not-base64!!!\n", encoding="utf-8")
    # A corrupt entry for a different host.
    assert _read_known_hosts(str(other), "h").has_entry("h", 22) is False
    # A corrupt entry for *this* host reads as "known", so no key is accepted for it.
    # An undecodable file and a malformed line refuse the connection.
    corrupt = tmp_path / "corrupt"
    corrupt.write_text("h ssh-ed25519 !!!not-base64!!!\n", encoding="utf-8")
    assert _read_known_hosts(str(corrupt), "h").has_entry("h", 22) is True
    binary = tmp_path / "binary"
    binary.write_bytes(b"\xff\xfe\x00garbage\n")
    with pytest.raises(ValueError):
        _read_known_hosts(str(binary), "h")
    short = tmp_path / "short"
    short.write_text("h\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid known hosts entry"):
        _read_known_hosts(str(short), "h")


async def test_cache_does_not_reuse_a_connection_across_verification_modes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A strict call must not ride a connection opened with known_hosts=ignore."""
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / ".ssh").mkdir()
    (tmp_path / ".ssh" / "known_hosts").write_text("", encoding="utf-8")  # strict must refuse
    server, port = await _serve()
    pool = _pool(tmp_path)
    try:
        await pool.connect("127.0.0.1", **_ck_mode(port, "ignore"))
        with pytest.raises(asyncssh.HostKeyNotVerifiable):
            await pool.connect("127.0.0.1", **_ck_mode(port, "strict"))
    finally:
        await pool.close_all()
        server.close()
        await server.wait_closed()


def test_conn_key_separates_identity_inputs() -> None:
    from relay_shell.sshpool import _conn_key

    base = _conn_key("h", "u", 22, "strict", "/k1", "")
    assert base == _conn_key("h", "u", 22, "strict", "/k1", "")
    assert base != _conn_key("h", "u", 22, "ignore", "/k1", "")
    assert base != _conn_key("h", "u", 22, "strict", "/k2", "")
    assert base != _conn_key("h", "u", 22, "strict", "/k1", "bastion")


# ---------------------------------------------------------------------------
# 2026-10-14 audit regressions
# ---------------------------------------------------------------------------


def _listening_addrs(port: int) -> set[str]:
    """Local addresses (hex, as in /proc/net/tcp*) of LISTEN sockets on ``port``."""
    found: set[str] = set()
    for table in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            rows = Path(table).read_text(encoding="utf-8").splitlines()[1:]
        except OSError:
            continue
        for row in rows:
            fields = row.split()
            addr, _, p = fields[1].rpartition(":")
            if int(p, 16) == port and fields[3] == "0A":
                found.add(addr)
    return found


@pytest.mark.skipif(not Path("/proc/net/tcp").exists(), reason="needs /proc/net/tcp")
@pytest.mark.parametrize("spec", ["L:0:127.0.0.1:80", "D:0"])
async def test_local_and_dynamic_forwards_listen_on_loopback_only(
    forward_ssh_port: int, tmp_path: Path, spec: str
) -> None:
    # Binding "" makes asyncssh listen on every interface, i.e. an unauthenticated
    # TCP forward / SOCKS proxy for anything that can reach the relay host.
    pool = _pool(tmp_path)
    try:
        handle = await pool.add_forward("127.0.0.1", spec, connect_kwargs=_ck(forward_ssh_port))
        assert _listening_addrs(handle.listen_port) == {"0100007F"}
    finally:
        await pool.close_all()


async def test_append_known_host_repairs_a_missing_final_newline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from relay_shell.sshpool import _append_known_host

    monkeypatch.setenv("HOME", str(tmp_path))
    kh = tmp_path / ".ssh" / "known_hosts"
    kh.parent.mkdir()
    kh.write_text("hostA ssh-ed25519 AAAAexisting", encoding="utf-8")  # no trailing newline
    _append_known_host("hostB", "ssh-ed25519", "AAAAnew", None)
    assert kh.read_text(encoding="utf-8").splitlines() == [
        "hostA ssh-ed25519 AAAAexisting",
        "hostB ssh-ed25519 AAAAnew",
    ]


async def test_ssh_timeout_closes_the_channel(ssh_port: int, tmp_path: Path) -> None:
    pool = _pool(tmp_path)
    closed: list[bool] = []
    real = asyncssh.SSHClientProcess.close

    def _spy(self: Any) -> None:
        closed.append(True)
        real(self)

    try:
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(asyncssh.SSHClientProcess, "close", _spy)
            out, _ = await pool.run("127.0.0.1", "hang", timeout=1, connect_kwargs=_ck(ssh_port))
        assert "[TIMEOUT after 1s]" in out
        assert closed
    finally:
        await pool.close_all()
