"""asyncssh-backed connection pool, SFTP, port forwarding, and a PTY adapter.

Cache keys distinguish the inventory target, user, port, verification mode,
identity file, jump host and mapped SSH alias. New connections resolve the
alias's settings, including ``HostKeyAlias``, before applying explicit overrides.
Changing the configuration does not revalidate a pooled connection.

The ``known_hosts`` policy is explicit:
``strict`` (verify against the known_hosts file), ``ignore`` (no verification),
or ``accept-new`` (trust-on-first-use, persisted to the known_hosts file). Under
``accept-new`` AsyncSSH decides which name and port are verified, and the relay
judges first contact by that name, from one snapshot of the file.

A lost command reply leaves the outcome unknown even when the underlying
connection survives. After SSH login a positive SFTP timeout covers channel
setup and copying together. Distinguish a setup failure before copying from
a transfer that may have left a partial file.
A failed command keeps the end of its output as well as the start (ADR 0018).
"""

from __future__ import annotations

import asyncio
import contextlib
import re
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Coroutine
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Any

import asyncssh

from .errors import ForwardError, OutcomeUnknownError, RelayError, SessionError
from .inventory import HostSpec, Inventory
from .util import CaptureBudget, StreamCapture, gen_id, prepend

__all__ = ["EXIT_UNKNOWN", "ForwardHandle", "SshPool", "SshProcessTransport"]

_SIG_NAMES = {2: "INT", 9: "KILL", 15: "TERM", 1: "HUP", 3: "QUIT"}
# Local listen address for L:/D: forwards. Never "" (asyncssh binds every interface for
# that), which would expose an unauthenticated forward/SOCKS proxy to the network.
_LOOPBACK = "127.0.0.1"
_KNOWN_HOSTS_MODES = frozenset({"strict", "accept-new", "ignore"})
# Verification strength, strongest first; used to refuse a per-call downgrade.
_KNOWN_HOSTS_WEAKNESS = {"strict": 0, "accept-new": 1, "ignore": 2}
# How long `run` waits for the channel to close after both output streams hit EOF.
_WAIT_CLOSED_TIMEOUT = 5.0
# How long closing a session waits for the remote program to end after TERM.
_CLOSE_TIMEOUT = 5.0
# Removes the host certificate algorithms from AsyncSSH's offer, so a server presents
# its plain key.
_PLAIN_HOST_KEY_ALGS = "-*-cert-v01@openssh.com"
# AsyncSSH refuses a certificate signed with such an algorithm (ssh-rsa, SHA-1) before it
# asks the client about the CA, so only the error text tells this case apart.
_REFUSED_CA_ALGORITHM = "Host CA signature algorithm not allowed"
# The server opened no channel. AsyncSSH's OPEN_REQUEST_* codes come later and
# must never trigger a retry. The command could already have been requested.
_CHANNEL_REFUSED = frozenset(
    {
        asyncssh.OPEN_ADMINISTRATIVELY_PROHIBITED,
        asyncssh.OPEN_CONNECT_FAILED,
        asyncssh.OPEN_RESOURCE_SHORTAGE,
    }
)
# ssh_spawn stdin back-pressure: bound the local write buffer and the wait for it to drain.
_MAX_PENDING_WRITE = 1 << 20
# How many requests to open a channel may wait on one connection for a server that never
# answers, after their callers have left. Then the next call gets a new connection.
_MAX_ABANDONED = 10
# Appended to SSH timeouts after dispatch. The remote side may
# have finished, be finishing, or have done part of the work, so a mutation must be
# reconciled against remote state before a retry. It comes BEFORE any caller-controlled
# text (paths): the tool response is truncated, and long paths must not push it out.
_OUTCOME_UNKNOWN = (
    "outcome unknown: the remote side may still be running, may have completed, or may "
    "have applied part of the change; verify the remote state before retrying a mutation"
)
_DRAIN_TIMEOUT = 5.0
# First line of an ssh_exec / ssh_fanout result whose command ran to EOF but whose exit
# status never arrived (none sent, or the channel outlived the wait for it). Written by
# the relay, so the remote output after it is never read as relay text (ADR 0016).
EXIT_UNKNOWN = "[exit unknown]"

# Caller-supplied connection tokens. asyncssh substitutes the host and user into the
# operator's ``ProxyCommand`` (``%h``, ``%n``, ``%r``) and splits the result into argv, so
# whitespace, quotes or a leading ``-`` would add arguments (``-oProxyCommand=...``) to a
# local command; ``${VAR}`` in the value is expanded afterwards. The host is also written to
# known_hosts verbatim under ``accept-new``. A backslash is refused too: shlex treats it as an
# escape, so ``name\\`` would swallow the following space and merge two trusted arguments.
# Only a plain hostname, address or bracketed IPv6 literal passes; operator-written
# inventory/ssh_config aliases are trusted as written.
_HOST_TOKEN_RE = re.compile(r"[A-Za-z0-9_\[][A-Za-z0-9._\-:%\[\]]{0,254}")
_USER_TOKEN_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._\-]{0,127}")


def _check_ssh_tokens(*, host: str | None = None, user: str | None = None) -> None:
    """Raise ``RelayError`` unless the caller-supplied host/user are plain tokens."""
    if host is not None and not _HOST_TOKEN_RE.fullmatch(host):
        raise RelayError("invalid ssh host: expected a hostname or address (no spaces or quotes)")
    if user is not None and not _USER_TOKEN_RE.fullmatch(user):
        raise RelayError("invalid ssh user: expected a plain account name")


def _check_jump(jump: str) -> None:
    """Validate a caller-supplied ``[user@]host[:port][,...]`` jump chain hop by hop."""
    for hop in jump.split(","):
        user, sep, host = hop.rpartition("@")
        try:
            _check_ssh_tokens(host=host, user=user if sep else None)
        except RelayError:
            raise RelayError("invalid ssh jump: expected [user@]host[:port][,...]") from None


def _known_hosts_path() -> str:
    return str(Path("~/.ssh/known_hosts").expanduser())


def _conn_key(
    host: str,
    user: str | None,
    port: int | None,
    mode: str = "",
    key_path: str = "",
    jump: str = "",
    alias: str = "",
) -> str:
    """Cache identity of a connection.

    Everything that decides *who we are talking to* or *who we are* must be in
    the key, otherwise a later call asking for stricter verification, another
    identity key or another jump host silently reuses a connection established
    under weaker or different terms. An unset port stays unset: ``ssh_config`` may
    choose another than 22. An ``ssh_config`` alias counts, because its ``HostKeyAlias``
    decides which key is expected. The connect timeout is excluded: it does not change
    the peer.
    """
    return f"{user or ''}@{host}:{port or ''}|{mode}|{key_path}|{jump}|{alias}"


# A known_hosts line cannot hold such a name, or it would mean other hosts too.
_NOT_A_HOST_FIELD = re.compile(r"[\s,*?!|/]|\A[@#]")


def _known_host_pattern(hostname: str, port: int | None) -> str:
    """OpenSSH known_hosts host field: ``host`` on port 22, else ``[host]:port``."""
    return hostname if not port or port == 22 else f"[{hostname}]:{port}"


class _KnownHosts(asyncssh.SSHKnownHosts):
    """One reading of a known_hosts file, used to verify and to judge first contact.

    AsyncSSH looks a host up under the name that ``ssh_config`` chooses, for example the
    ``HostKeyAlias``. While that name has no entry, one for ``dialled``, the name the
    relay connects to, still counts: v0.6.0 knew and recorded only that one.
    """

    def __init__(self, text: str, dialled: str, *, strict: bool = False) -> None:
        super().__init__(text)
        self._lines = text.splitlines()
        self._dialled = dialled
        self._strict = strict
        # The name, address and port AsyncSSH last looked up.
        self._looked_up: tuple[str, str, int | None] | None = None

    def _listed_as(self, host: str, port: int | None) -> str | None:
        """The name whose entries decide about ``host``, or None if it is new."""
        for name in (host, self._dialled):
            if self._lists(name, port):
                return name
        return None

    def has_entry(self, host: str, port: int | None) -> bool:
        return self._listed_as(host, port) is not None

    def _lists(self, hostname: str, port: int | None) -> bool:
        """True if there is a key or CA entry for this name and port.

        A line that only revokes a key does not make a host known: AsyncSSH refuses
        that key itself, and any other key is a first contact.
        """
        matched = super().match(hostname, "", port or 22)
        if matched[0] or matched[1] or matched[3] or matched[5]:
            return True
        # AsyncSSH silently skips an entry whose key field is corrupt, so a damaged
        # entry for this host would look unknown. Its host field still counts.
        names = {hostname, _known_host_pattern(hostname, port)}
        for line in self._lines:
            fields = line.removeprefix("@cert-authority").split()
            if fields and names.intersection(fields[0].split(",")):
                return True
        return False

    def match(self, host: str, addr: str, port: int | None) -> Any:
        """AsyncSSH's lookup, under the name that decides.

        An old entry for a reused address must neither vouch for a name nor block it, so the
        address counts only in ``strict`` mode, while no name has an entry. A revocation is
        kept whether it is for the host, ``dialled`` or the address, with the port or without.
        """
        self._looked_up = (host, addr, port)
        name = self._listed_as(host, port)
        by_address = self._strict and name is None
        found = list(super().match(name or host, addr if by_address else "", port))
        if name == host and found[1] and not found[0]:
            # An authority for the alias does not replace the key recorded for ``dialled``.
            found[0] = super().match(self._dialled, "", port)[0]
        for other in (host, self._dialled):
            for where in (port, None):
                revoked = super().match(other, addr, where)
                for kind in (2, 4, 6):
                    found[kind] = [*found[kind], *revoked[kind]]
        return tuple(found)

    def unrestricted_new_host(self) -> bool:
        """True if the name last looked up has no entry and no revoked key applies to it."""
        if self._looked_up is None:
            return False
        host, addr, port = self._looked_up
        return not self.has_entry(host, port) and not self.match(host, addr, port)[2]


def _read_known_hosts(path: str, dialled: str, *, strict: bool = False) -> _KnownHosts:
    """Parse ``path``. A failure refuses the connection.

    Without a file every host is new in ``accept-new`` mode, so it reads as empty there.
    """
    try:
        text = Path(path).read_text(encoding="utf-8")
    except FileNotFoundError:
        if strict:
            raise
        text = ""
    return _KnownHosts(text, dialled, strict=strict)


class _FirstContactClient(asyncssh.SSHClient):
    """Accepts an untrusted host key only for a name and port with no entry."""

    def __init__(self, known: _KnownHosts) -> None:
        self._known = known
        # The name and port AsyncSSH verified, once it accepted a new key for them.
        self.first_contact: tuple[str, int] | None = None
        self.refused_certificate = False
        self.connected_at = time.monotonic()

    def connection_made(self, conn: asyncssh.SSHClientConnection) -> None:
        self.connected_at = time.monotonic()

    def validate_host_public_key(
        self, host: str, addr: str, port: int, key: asyncssh.SSHKey
    ) -> bool:
        if self._known.has_entry(host, port):
            return False
        self.first_contact = (host, port)
        return True

    def validate_host_ca_key(self, host: str, addr: str, port: int, key: asyncssh.SSHKey) -> bool:
        # An unknown CA is never trusted. On first contact the caller connects again
        # and records the plain key, as OpenSSH falls back to it.
        self.refused_certificate = not self._known.has_entry(host, port)
        return False


def _append_known_host(hostname: str, algo: str, b64: str, port: int | None = None) -> None:
    """Synchronous known_hosts append (run off the event loop)."""
    kh = Path(_known_hosts_path())
    kh.parent.mkdir(parents=True, exist_ok=True)
    existing = kh.read_text(encoding="utf-8") if kh.is_file() else ""
    pattern = _known_host_pattern(hostname, port)
    for line in existing.splitlines():
        fields = line.split()
        # The same key under another name does not cover this host.
        if len(fields) >= 3 and pattern in fields[0].split(",") and fields[1:3] == [algo, b64]:
            return
    # A final line without a newline would fuse with the new entry and corrupt both.
    sep = "\n" if existing and not existing.endswith("\n") else ""
    with kh.open("a", encoding="utf-8") as fh:
        fh.write(f"{sep}{pattern} {algo} {b64}\n")


def _close_channel(proc: Any) -> None:
    """Close a process's channel now, without awaiting anything."""
    # abort() first: close() alone waits until queued input was sent, which never
    # happens when the remote side has stopped reading.
    with contextlib.suppress(Exception):
        proc.channel.abort()
    with contextlib.suppress(Exception):
        proc.close()


def _terminate_and_close(proc: Any) -> None:
    with contextlib.suppress(Exception):
        proc.terminate()
    _close_channel(proc)


def _abort_sftp(client: Any) -> None:
    """Close an SFTP client's channel now, without waiting for the server."""
    # AsyncSSH has no public handle on this channel. A no-op once it is closed.
    with contextlib.suppress(Exception):
        client._handler._writer.channel.abort()


def _release_if_opened[T](release: Callable[[T], None], task: asyncio.Task[T]) -> None:
    if not task.cancelled() and task.exception() is None:
        release(task.result())


def _answered(entry: _ConnEntry, _task: asyncio.Task[Any]) -> None:
    entry.abandoned -= 1


class _ChannelOwner:
    """Closes a process channel whose caller left before it was handed over."""

    def __init__(self, entry: _ConnEntry | None) -> None:
        self.entry = entry
        self.abandoned = False
        self.channel_lost = False
        self.proc: _OwnedProcess | None = None

    def abandon(self) -> None:
        self.abandoned = True
        if self.proc is not None:
            _terminate_and_close(self.proc)


class _OwnedProcess(asyncssh.SSHClientProcess[bytes]):
    """Reports itself to its owner as soon as the server confirms the channel."""

    def __init__(self, owner: _ChannelOwner) -> None:
        super().__init__()
        self._owner = owner

    def connection_made(self, chan: Any) -> None:
        super().connection_made(chan)
        self._owner.proc = self
        if self._owner.entry is not None:
            self._owner.entry.served = True
        # Confirmed after the caller left. Closing here, before the command is
        # requested, means it never runs.
        if self._owner.abandoned:
            chan.abort()

    def connection_lost(self, exc: Exception | None) -> None:
        self._owner.channel_lost = True
        super().connection_lost(exc)


class _OwnerCancelled(Exception):
    """The caller that owned a single-flight connect was cancelled (waiters retry)."""


@dataclass
class ForwardHandle:
    id: str
    kind: str
    spec: str
    listen_port: int
    target: str
    listener: Any
    # Pinned until explicit close finishes or this connection itself closes.
    entry: _ConnEntry | None = None


@dataclass
class _ConnEntry:
    """Cached SSH connection plus the monotonic time it was last used."""

    conn: Any
    last_used: float = field(default_factory=time.monotonic)
    # Live holders (ssh_spawn session, port forward, in-flight run/transfer). The
    # idle reaper never evicts an entry with pins > 0: a long-lived holder connects
    # once and drives channels directly, never refreshing last_used.
    pins: int = 0
    # The server has opened a channel on it.
    served: bool = False
    # Openings whose caller has left and which the server has not answered.
    abandoned: int = 0
    # Another connection replaced it in the cache. The last holder closes it.
    retired: bool = False


class SshProcessTransport:
    """Adapts an asyncssh remote process to the session ``Transport``."""

    def __init__(
        self,
        proc: Any,
        *,
        pool: SshPool | None = None,
        entry: _ConnEntry | None = None,
    ) -> None:
        self._p = proc
        # Pool and cache entry backing this session's connection, pinned for the
        # session's lifetime and released in ``aclose`` (optional so tests can
        # build a bare transport around a fake process).
        self._pool = pool
        self._entry = entry
        self._closing = False

    async def write(self, data: bytes) -> None:
        stdin = self._p.stdin
        # A remote that stops reading must not let session_send grow the local
        # write buffer without bound (max_input only caps a single call).
        pending = stdin.channel.get_write_buffer_size()
        if pending > _MAX_PENDING_WRITE:
            raise SessionError(
                f"the remote is not reading input ({pending} bytes pending); nothing was sent. "
                "Wait until it reads, or close the session"
            )
        try:
            stdin.write(data)
        except OSError as exc:  # the channel is closed
            raise SessionError("the session ended; nothing was sent") from exc

    async def drain(self) -> None:
        stdin = self._p.stdin
        try:
            await asyncio.wait_for(stdin.drain(), _DRAIN_TIMEOUT)
        except (OSError, asyncssh.Error) as exc:  # a timeout, or the channel closed
            if self._closing or stdin.is_closing():  # it drops what it has not sent
                raise SessionError(
                    "the session ended while the text was being sent; part of it may be lost"
                ) from exc
            # The rest stays queued (the cap in `write` stops further growth).

    def resize(self, cols: int, rows: int) -> None:
        with contextlib.suppress(Exception):
            self._p.change_terminal_size(cols, rows)

    def signal(self, sig: int) -> None:
        name = _SIG_NAMES.get(sig, "TERM")
        try:
            self._p.send_signal(name)
        except Exception:  # noqa: BLE001 - any failure -> best-effort terminate
            with contextlib.suppress(Exception):
                self._p.terminate()

    @property
    def returncode(self) -> int | None:
        rc = self._p.returncode
        return int(rc) if isinstance(rc, int) else None

    async def read_loop(self, sink: object) -> None:
        assert callable(sink)
        while True:
            data = await self._p.stdout.read(65536)
            if not data:
                return
            sink(data if isinstance(data, bytes) else str(data).encode("utf-8", "replace"))

    async def aclose(self) -> None:
        self._closing = True
        try:
            with contextlib.suppress(Exception):
                self._p.terminate()
            with contextlib.suppress(Exception):
                await asyncio.wait_for(self._p.wait_closed(), _CLOSE_TIMEOUT)
        finally:
            # Whatever happened above, a program that ignores TERM must not keep its
            # channel, and the session must not stay pinned against the idle reaper.
            _close_channel(self._p)
            if self._pool is not None:
                self._pool._unpin(self._entry)


@dataclass
class SshPool:
    settings: Any
    inventory: Inventory
    _conns: dict[str, _ConnEntry] = field(default_factory=dict)
    _forwards: dict[str, ForwardHandle] = field(default_factory=dict)
    # In-flight connect() futures keyed by connection key, so concurrent callers for
    # one target share a single ``asyncssh.connect``. Otherwise both would miss the
    # cache and dial, and the second would silently leak the first connection.
    _pending: dict[str, asyncio.Future[Any]] = field(default_factory=dict)
    # Connections that were replaced while something still ran on them. Each has at least
    # one holder, so the limits on calls, sessions and forwards bound them too.
    _retired: list[_ConnEntry] = field(default_factory=list)
    _closings: int = field(default=0, init=False)  # how often close_all was called
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    # Channel openings, file copies and closings of forwards in progress. They can outlive a
    # cancelled caller: an opening is still closed once the server confirms it.
    _opening: set[asyncio.Task[Any]] = field(default_factory=set)
    _next_sweep: float = field(default=0.0, init=False)

    async def _sweep_conns(self, requested: str | None = None) -> None:
        """Evict closed or idle connections from the cache.

        Always check the requested key. Check its peers on a miss, an
        explicit sweep or the first lookup at the next deadline. Setting
        ``ssh_idle_timeout=0`` disables only idle eviction.
        """
        timeout = float(getattr(self.settings, "ssh_idle_timeout", 0) or 0)
        doomed: list[Any] = []
        async with self._lock:
            now = time.monotonic()
            if requested is None or requested not in self._conns or now >= self._next_sweep:
                keys = tuple(self._conns)
                # Poll unrelated closed peers once a second during repeated
                # hits. A new or unpinned entry starts a fresh idle window
                # of at least one second when idle eviction is enabled.
                self._next_sweep = now + 1.0
            else:
                keys = (requested,)
            for key in keys:
                entry = self._conns[key]
                try:
                    closed = entry.conn.is_closed()
                except Exception:  # noqa: BLE001 - defensive: treat as closed
                    closed = True
                # Never idle-evict a pinned entry; a closed connection is dead
                # regardless of pins and is purged.
                idle_evict = timeout > 0 and entry.pins == 0 and now - entry.last_used > timeout
                if closed or idle_evict:
                    doomed.append(self._conns.pop(key).conn)
                elif timeout > 0 and entry.pins == 0:
                    # A hit can bring the next sweep forward, never postpone it.
                    self._next_sweep = min(self._next_sweep, entry.last_used + timeout)
        for conn in doomed:
            with contextlib.suppress(Exception):
                conn.close()

    def _select_conn_evictions(self, need: int) -> list[str]:
        """Keys of the least-recently-used *unpinned* cached connections to drop
        so inserting ``need`` more entries keeps ``_conns`` within ``max_conns``.

        Caller holds ``_lock``. If too many entries are pinned, the cache
        can exceed the target. Releasing a pin makes the entry eligible for
        eviction on a later insertion or idle sweep.
        """
        cap = int(getattr(self.settings, "max_conns", 0) or 0)
        if cap <= 0:
            return []
        overflow = len(self._conns) + need - cap
        if overflow <= 0:
            return []
        evictable = sorted(
            (key for key, entry in self._conns.items() if entry.pins == 0),
            key=lambda key: self._conns[key].last_used,
        )
        return evictable[:overflow]

    async def _pin(self, conn: Any) -> _ConnEntry | None:
        """Pin the entry backing ``conn`` against idle eviction.

        Returns the entry (pass it to :meth:`_unpin`) or ``None`` if the pool no
        longer knows ``conn``, so the reaper cannot touch it anyway.
        """
        async with self._lock:
            for entry in (*self._conns.values(), *self._retired):
                if entry.conn is conn:
                    entry.pins += 1
                    entry.last_used = time.monotonic()
                    return entry
        return None

    def _unpin(self, entry: _ConnEntry | None) -> None:
        """Release a pin taken by :meth:`_pin` (a no-op for ``None``)."""
        # No lock and no await: a caller that is cancelled again during cleanup
        # must still release its pin.
        if entry is None:
            return
        if entry.pins > 0:
            entry.pins -= 1
        entry.last_used = time.monotonic()
        if entry.retired and entry.pins == 0:
            self._retired = [other for other in self._retired if other is not entry]
            with contextlib.suppress(Exception):
                entry.conn.close()

    @contextlib.asynccontextmanager
    async def _pinned(self, conn: Any) -> AsyncIterator[_ConnEntry | None]:
        """Pin ``conn``'s cache entry for a scoped operation. Long-lived holders
        (sessions, forwards) take a pin of their own and release it on their own close.
        """
        entry = await self._pin(conn)
        try:
            yield entry
        finally:
            self._unpin(entry)

    async def _with_connection[T](
        self,
        target: str,
        connect_kwargs: dict[str, Any],
        use: Callable[[Any, _ConnEntry | None], Awaitable[T]],
    ) -> T:
        """Run ``use`` with the connection to ``target``, pinned until it returns.

        ``use`` opens one channel. If the server refuses it, ``use`` runs once more on a new
        connection. That repeats no effect: nothing is sent on a channel before the server
        has opened it. OpenSSH keeps a session slot until the remote program ends, also when
        its channel is closed, so programs that outlive their calls can fill a connection.
        """
        closings = self._closings
        conn = await self.connect(target, **connect_kwargs)
        async with self._pinned(conn) as entry:
            try:
                return await use(conn, entry)
            except asyncssh.ChannelOpenError as exc:
                # A server that opened no channel on it would refuse a new one as well. With
                # other holders it can have opened one: an SFTP client tells that late.
                unused = entry is not None and not entry.served and entry.pins == 1
                if exc.code not in _CHANNEL_REFUSED or unused or closings != self._closings:
                    raise
            # Until there is a new one, the old one stays in the cache.
            conn = await self.connect(target, **connect_kwargs, instead_of=conn)
        async with self._pinned(conn) as entry:
            return await use(conn, entry)

    async def _known_hosts_arg(self, mode: str, host: str) -> _KnownHosts | None:
        """asyncssh ``known_hosts`` argument for ``strict`` and ``ignore``.

        For ``accept-new`` see :meth:`_connect_accept_new`.
        """
        if mode not in _KNOWN_HOSTS_MODES:
            allowed = ", ".join(repr(v) for v in sorted(_KNOWN_HOSTS_MODES))
            raise ValueError(f"known_hosts must be one of {allowed}")
        if mode != "strict":
            return None
        return await asyncio.to_thread(_read_known_hosts, _known_hosts_path(), host, strict=True)

    async def _persist_host_key(self, conn: Any, hostname: str, port: int | None = None) -> None:
        try:
            key = conn.get_server_host_key()
            blob = key.export_public_key("openssh")
            text = blob.decode() if isinstance(blob, bytes) else str(blob)
            parts = text.split()
            if len(parts) < 2:
                return
            await asyncio.to_thread(_append_known_host, hostname, parts[0], parts[1], port)
        except Exception:  # noqa: BLE001 - host-key persistence is best-effort
            return

    async def _connect_accept_new(self, host: str, opts: dict[str, Any]) -> Any:
        """Trust on first use: verify a known host, accept and record a new one."""
        known = await asyncio.to_thread(_read_known_hosts, _known_hosts_path(), host)

        async def _attempt(client: _FirstContactClient, options: dict[str, Any]) -> Any:
            return await asyncssh.connect(
                host, known_hosts=known, client_factory=lambda: client, **options
            )

        client = _FirstContactClient(known)
        try:
            conn = await _attempt(client, opts)
        except asyncssh.HostKeyNotVerifiable as exc:
            # A revoked key could be the CA behind the refused algorithm, so any
            # revocation that applies to the name keeps the refusal.
            weak_ca = str(exc).startswith(_REFUSED_CA_ALGORITHM)
            if not (client.refused_certificate or (weak_ca and known.unrestricted_new_host())):
                raise
            # What the first attempt left of the connect timeout. AsyncSSH applies it after
            # it has read ssh_config, so a slow ``Match exec`` does not count. 0 is no limit.
            left = opts["connect_timeout"] - (time.monotonic() - client.connected_at)
            client = _FirstContactClient(known)
            plain = {
                **opts,
                "server_host_key_algs": _PLAIN_HOST_KEY_ALGS,
                "connect_timeout": max(left, 0.001),
            }
            conn = await _attempt(client, plain)
        if client.first_contact is not None:
            name, port = client.first_contact
            # ``ssh`` looks a HostKeyAlias up without the port, so record it that way.
            aliased = bool(getattr(conn, "_host_key_alias", None))
            if aliased and _NOT_A_HOST_FIELD.search(name):
                name, aliased = host, False  # an entry for this name counts as well
            try:
                await self._persist_host_key(conn, name, None if aliased else port)
            except BaseException:
                conn.close()  # the caller never receives it, so nothing else would
                raise
        return conn

    async def connect(
        self,
        target: str,
        *,
        user: str = "",
        port: int = 0,
        key_path: str = "",
        known_hosts: str = "",
        jump: str = "",
        connect_timeout: int = 0,
        instead_of: Any = None,
    ) -> Any:
        """Return the cached connection to ``target``, or a new one.

        A new one replaces the connection ``instead_of``, which is not returned.
        """
        spec: HostSpec = self.inventory.resolve(target)
        inline_user = ""
        if not self.inventory.knows(target):
            # Validate the caller's tokens, not the operator's resolved address.
            login, sep, name = target.partition("@")
            _check_ssh_tokens(host=name if sep else target, user=login if sep else None)
            if sep:
                inline_user = login
        if user:
            _check_ssh_tokens(user=user)
        if jump:
            _check_jump(jump)
        # A mapped alias has its own identity even if keys are not verified.
        # Only explicit overrides seed the reader. A flat listing cannot decide
        # the precedence of matching Host and Match blocks.
        alias = spec.name if spec.source == "ssh_config" and spec.hostname != spec.name else ""
        eff_user = user or (inline_user if alias else spec.user) or ""
        eff_port = port or (0 if alias else spec.port) or 0
        eff_key = key_path or ("" if alias else spec.identity_file) or ""
        eff_jump = jump or ("" if alias else spec.jump) or ""
        mode = (known_hosts or spec.known_hosts or self.settings.ssh_known_hosts).lower()
        # Only the caller-supplied value is policed: the server default and an
        # operator-written inventory entry are the operator's own choices.
        if (
            known_hosts
            and not self.settings.ssh_allow_weaker_known_hosts
            and _KNOWN_HOSTS_WEAKNESS.get(known_hosts.lower(), 0)
            > _KNOWN_HOSTS_WEAKNESS.get(self.settings.ssh_known_hosts, 0)
        ):
            raise RelayError(
                f"known_hosts={known_hosts.lower()} would weaken the server default "
                f"{self.settings.ssh_known_hosts!r}; refused "
                "(RELAY_SHELL_SSH_ALLOW_WEAKER_KNOWN_HOSTS=false)"
            )
        key = _conn_key(
            spec.hostname, eff_user or None, eff_port or None, mode, eff_key, eff_jump, alias
        )

        await self._sweep_conns(key)
        # Cache lookup and single-flight claim happen together under the lock. If
        # another coroutine is already connecting to this key we await its future;
        # otherwise we claim the slot and connect outside the lock so other hosts
        # are not blocked.
        other_future: asyncio.Future[Any] | None = None
        own_future: asyncio.Future[Any] | None = None
        async with self._lock:
            entry = self._conns.get(key)
            if (
                entry is not None
                and entry.conn is not instead_of
                and entry.abandoned < _MAX_ABANDONED
                and not entry.conn.is_closed()
            ):
                entry.last_used = time.monotonic()
                return entry.conn
            other_future = self._pending.get(key)
            if other_future is None:
                own_future = asyncio.get_running_loop().create_future()
                # With no concurrent waiter nobody retrieves a failed connect's
                # exception and asyncio logs "Future exception was never retrieved"
                # with a traceback. The owner re-raises the real error itself.
                own_future.add_done_callback(lambda f: f.cancelled() or f.exception())
                self._pending[key] = own_future
        if own_future is None:
            assert other_future is not None
            # task.cancel() cancels an awaited future, which would be the shared one and
            # poison every other waiter and the owner. wait() leaves it alone. So does
            # shield(), but from Python 3.14 on that logs the owner's error in this case.
            await asyncio.wait((other_future,))
            try:
                return other_future.result()
            except _OwnerCancelled:
                # The owner was cancelled, this waiter was not: retry (one waiter
                # becomes the new owner).
                return await self.connect(
                    target,
                    user=user,
                    port=port,
                    key_path=key_path,
                    known_hosts=known_hosts,
                    jump=jump,
                    connect_timeout=connect_timeout,
                    instead_of=instead_of,
                )

        try:
            # Everything that can raise or be cancelled after the slot is claimed
            # stays inside this try, so the slot is always released and later
            # callers never wait on an unresolved future.
            #
            opts: dict[str, Any] = {
                "connect_timeout": connect_timeout or self.settings.ssh_connect_timeout,
            }
            if self.settings.ssh_keepalive:
                opts["keepalive_interval"] = self.settings.ssh_keepalive
            hostname = spec.hostname
            if alias:
                hostname, options = await asyncio.to_thread(
                    self.inventory.alias_options, alias, eff_user, eff_port, verify=mode != "ignore"
                )
                if not hostname:
                    raise ValueError("SSH alias has lost its HostName, reload the inventory")
                opts.update(options)
            if eff_user:
                opts["username"] = eff_user
            if eff_port:
                opts["port"] = eff_port
            if eff_key:
                opts["client_keys"] = [str(Path(eff_key).expanduser())]
            if eff_jump:
                opts["tunnel"] = eff_jump
            cfg = self.inventory.ssh_config_file
            if cfg:
                opts["config"] = [cfg]

            if mode == "accept-new":
                conn = await self._connect_accept_new(hostname, opts)
            else:
                opts["known_hosts"] = await self._known_hosts_arg(mode, hostname)
                conn = await asyncssh.connect(hostname, **opts)
        except BaseException as exc:
            # Including CancelledError: clear the slot so a later caller can retry.
            # Pop only OUR slot: if close_all raced and a new caller installed a
            # fresh future, leave it. A cancelled owner must not cancel its waiters;
            # they get _OwnerCancelled and retry themselves.
            async with self._lock:
                if self._pending.get(key) is own_future:
                    self._pending.pop(key, None)
            if not own_future.done():
                own_future.set_exception(
                    _OwnerCancelled() if isinstance(exc, asyncio.CancelledError) else exc
                )
            raise
        # If the future was cancelled out from under us (only ``close_all`` does
        # this) discard the connection rather than cache it after the registry
        # was cleared, and surface the cancellation.
        if own_future.cancelled():
            with contextlib.suppress(Exception):
                conn.close()
            async with self._lock:
                if self._pending.get(key) is own_future:
                    self._pending.pop(key, None)
            raise asyncio.CancelledError("SshPool was closed while connecting")
        doomed: list[Any] = []
        async with self._lock:
            # Enforce max_conns before caching; evictees are closed outside the
            # lock. `need` is 0 when overwriting an existing key, 1 for a fresh one.
            need = 0 if key in self._conns else 1
            for evict_key in self._select_conn_evictions(need):
                doomed.append(self._conns.pop(evict_key).conn)
            replaced = self._conns.get(key)
            if replaced is not None and replaced.pins:
                replaced.retired = True
                self._retired.append(replaced)
            elif replaced is not None:
                doomed.append(replaced.conn)
            self._conns[key] = _ConnEntry(conn=conn)
            if self._pending.get(key) is own_future:
                self._pending.pop(key, None)
        own_future.set_result(conn)
        for dead in doomed:
            with contextlib.suppress(Exception):
                dead.close()
        return conn

    def _opened(self, task: asyncio.Task[Any]) -> None:
        self._opening.discard(task)
        if not task.cancelled():
            task.exception()  # retrieved: the caller may be gone

    async def _own_open[T](
        self,
        entry: _ConnEntry | None,
        opening: Coroutine[Any, Any, T],
        release: Callable[[T], None],
    ) -> T:
        """Open a channel in a task of its own, releasing it if the caller leaves.

        Cancelling an AsyncSSH channel open leaves the channel open with no owner
        once the server confirms it. A server that never answers keeps the task until the
        connection ends, so ``connect`` replaces one that has too many of them.
        """
        task = asyncio.create_task(opening)
        self._opening.add(task)
        task.add_done_callback(self._opened)
        try:
            # Unlike awaiting the task, wait() does not cancel it with the caller.
            await asyncio.wait((task,))
            return task.result()
        except BaseException:
            task.add_done_callback(partial(_release_if_opened, release))
            if entry is not None and not task.done():
                entry.abandoned += 1
                task.add_done_callback(partial(_answered, entry))
            raise

    async def _create_process(
        self, conn: Any, entry: _ConnEntry | None, command: str | None, **options: Any
    ) -> Any:
        """``conn.create_process`` that cannot leak the channel or run a command late."""
        owner = _ChannelOwner(entry)

        async def _open() -> Any:
            # The same call create_process makes, with our own process class.
            try:
                _, proc = await conn.create_session(
                    partial(_OwnedProcess, owner), command, encoding=None, **options
                )
            except asyncssh.ChannelOpenError as exc:
                # AsyncSSH 2.25.0 also resolves a pending request to False on
                # channel close. It calls connection_lost before this task resumes.
                # Check here, before our own cleanup can close a refused session.
                if exc.code == asyncssh.OPEN_REQUEST_SESSION_FAILED and owner.channel_lost:
                    raise OutcomeUnknownError(
                        f"SSH channel closed before the session reply; {_OUTCOME_UNKNOWN}"
                    ) from exc
                raise
            return proc

        try:
            return await self._own_open(entry, _open(), _terminate_and_close)
        except BaseException:
            owner.abandon()
            raise

    async def run(
        self,
        target: str,
        command: str,
        *,
        timeout: int,
        connect_kwargs: dict[str, Any],
        max_output_bytes: int | None = None,
    ) -> tuple[str, int | None]:
        # What is left of ``timeout``, so that a second try cannot double it.
        left = float(timeout)

        # The connection stays pinned for the run's duration: last_used freezes at
        # connect time, so a run outliving the idle window would otherwise be evicted
        # and closed mid-drain by a concurrent connect()'s sweep. max_timeout (up to
        # 86400) can exceed ssh_idle_timeout (down to 0), so pin explicitly rather than
        # rely on a cross-setting invariant.
        async def _run(conn: Any, entry: _ConnEntry | None) -> tuple[str, int | None]:
            nonlocal left
            started = time.monotonic()
            # Bounded and unbounded paths share the process creation and channel
            # cleanup, so no way out of a run leaves a channel on the connection. Only the
            # bounded path caps kept bytes.
            budget = CaptureBudget(max_output_bytes)
            # One head budget shared by stdout and stderr so the *combined* head
            # stays within the cap; fanout's sizing math assumes it. Each stream
            # also keeps a bounded tail for a failed call (ADR 0018).
            out = budget.stream()
            err = budget.stream("stderr")

            def _text(*, keep_tail: bool) -> str:
                # CapturedText with the true total when bytes were left out (SC-4).
                return budget.text(keep_tail=keep_tail)

            async def _drain(stream: Any, capture: StreamCapture) -> int:
                while True:
                    chunk = await stream.read(65536)
                    if not chunk:
                        return capture.seen
                    capture.feed(chunk)

            proc: Any | None = None

            async def _open_and_drain() -> tuple[int, int]:
                # create_process is inside the same wait_for envelope so a server
                # that accepts the connection but stalls on process creation is
                # still bounded by ``timeout``.
                nonlocal proc
                proc = await self._create_process(conn, entry, command)
                return await asyncio.gather(_drain(proc.stdout, out), _drain(proc.stderr, err))

            try:
                await asyncio.wait_for(_open_and_drain(), left)
                assert proc is not None  # narrows the Optional; set by _open_and_drain
                # wait_closed needs its own bound: a misbehaving peer can hold the
                # channel open after EOF. The output is in hand, so a lingering
                # channel is not a command timeout: keep it (exit status may be unknown).
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(proc.wait_closed(), _WAIT_CLOSED_TIMEOUT)
            except TimeoutError:
                # TERM only reaches a cooperative direct child, and closing the channel
                # does not end the others (see _with_connection). Bound the wait so
                # cleanup cannot hang. ``proc`` is None if the timeout fired while the
                # process was being created.
                if proc is not None:
                    _terminate_and_close(proc)
                    with contextlib.suppress(Exception):
                        await asyncio.wait_for(proc.wait_closed(), 2)
                # Output received before the deadline shows where the command stalled.
                partial = _text(keep_tail=True)
                marker = f"[TIMEOUT after {timeout}s] {_OUTCOME_UNKNOWN}"
                return (prepend(f"{marker}\n", partial) if partial else marker, None)
            except asyncio.CancelledError:
                # Caller went away: terminate and close rather than leave the
                # command on the shared connection, then propagate for audit.
                if proc is not None:
                    _terminate_and_close(proc)
                raise
            except asyncssh.ChannelOpenError:
                # No open channel or an explicit refusal. _create_process has
                # already separated a lost reply from a refused request.
                left = max(left - (time.monotonic() - started), 0.0)
                raise
            except (asyncssh.Error, OSError, EOFError) as exc:
                # The connection failed once the command could have been sent. Only
                # a refusal before dispatch proves it did not run (ADR 0018).
                raise OutcomeUnknownError(
                    f"the SSH connection failed after the command was requested "
                    f"({exc.__class__.__name__}: {str(exc).strip() or 'no detail'}); "
                    f"{_OUTCOME_UNKNOWN}"
                ) from exc
            finally:
                # Also a channel the server held open past EOF. No-op once closed.
                if proc is not None:
                    _close_channel(proc)
            code = proc.exit_status
            exit_code = int(code) if isinstance(code, int) else None
            # A failed or unknown exit keeps the end of its output (ADR 0018). A
            # successful one returns the kept head; either way text that left bytes
            # out carries its true total, so the caller's truncation marks it (SC-4).
            failed = exit_code != 0
            text = _text(keep_tail=failed)
            if exit_code is None:
                # No exit status arrived (none sent, or the channel outlived
                # wait_closed): a relay-written prefix, so the remote output is never
                # read as the relay's own `[ERROR: ` or `[TIMEOUT after ` text.
                text = prepend(f"{EXIT_UNKNOWN}\n", text)
            return (text, exit_code)

        return await self._with_connection(target, connect_kwargs, _run)

    async def open_process(
        self,
        target: str,
        *,
        command: str,
        cols: int,
        rows: int,
        connect_kwargs: dict[str, Any],
    ) -> SshProcessTransport:
        async def _open(conn: Any, entry: _ConnEntry | None) -> SshProcessTransport:
            proc = await self._create_process(
                conn, entry, command or None, term_type="xterm-256color", term_size=(cols, rows)
            )
            # The session drives the channel directly and never re-connects, so it holds
            # the connection for its lifetime; the transport releases it in aclose().
            # No await in between: a cancelled caller would leave the remote PTY behind.
            if entry is not None:
                entry.pins += 1
            return SshProcessTransport(proc, pool=self, entry=entry)

        return await self._with_connection(target, connect_kwargs, _open)

    async def _sftp_transfer(
        self,
        target: str,
        *,
        upload: bool,
        src: str,
        dst: str,
        route: str,
        recurse: bool,
        connect_kwargs: dict[str, Any],
        timeout: int,
    ) -> str:
        """Shared body of :meth:`sftp_put` / :meth:`sftp_get`; ``route`` names the transfer."""
        left = float(timeout)
        kind = "upload" if upload else "download"
        no_copy = f"[TIMEOUT after {timeout}s] opening SFTP client, no copy requested"

        async def _transfer(conn: Any, entry: _ConnEntry | None) -> str:
            nonlocal left
            # Login has its own bound. Opening the channel and copying share one
            # budget, including any refused open on the previous connection.
            loop = asyncio.get_running_loop()
            deadline = loop.time() + left if timeout > 0 else None
            budget = asyncio.timeout_at(deadline)
            client = conn.start_sftp_client()
            sftp = None
            transfer = None
            try:
                async with budget:
                    sftp = await self._own_open(entry, client.__aenter__(), _abort_sftp)
                    if entry is not None:
                        entry.served = True
                    # The answer can be ready just as the timeout callback comes due.
                    if deadline is not None and loop.time() >= deadline:
                        return no_copy
                    move = sftp.put if upload else sftp.get
                    # A cancelled copy may wait for a remote file close. Keep it
                    # separate so even this wait is bounded in the cleanup below.
                    transfer = asyncio.ensure_future(move(src, dst, recurse=recurse, preserve=True))
                    self._opening.add(transfer)
                    transfer.add_done_callback(self._opened)
                    await asyncio.wait((transfer,))
                    transfer.result()
            except (
                TimeoutError,
                asyncssh.ChannelOpenError,
                asyncssh.DisconnectError,
                asyncssh.SFTPConnectionLost,
                asyncssh.SFTPNoConnection,
                ConnectionError,
                EOFError,
            ) as exc:
                # The transport can raise TimeoutError independently of our
                # deadline, including with timeout=0. Only our timer owns the marker.
                if budget.expired():
                    if transfer is None:
                        return no_copy
                    return f"[TIMEOUT after {timeout}s] {_OUTCOME_UNKNOWN}; partial {kind} {route}"
                if sftp is None:
                    if deadline is not None:
                        left = deadline - loop.time()
                        if left <= 0:
                            return no_copy
                    raise  # Only an open refusal can reach the pool's retry path.
                raise OutcomeUnknownError(
                    f"SFTP {kind} lost its connection ({type(exc).__name__}); "
                    f"{_OUTCOME_UNKNOWN}; check the destination for a partial copy"
                ) from exc
            finally:
                if sftp is not None:
                    try:
                        if transfer is not None:
                            transfer.cancel()
                            await asyncio.wait((transfer,), timeout=_CLOSE_TIMEOUT)
                        with contextlib.suppress(TimeoutError):
                            await asyncio.wait_for(
                                client.__aexit__(None, None, None), _CLOSE_TIMEOUT
                            )
                    finally:
                        _abort_sftp(sftp)
            return f"{'uploaded' if upload else 'downloaded'} {route}"

        return await self._with_connection(target, connect_kwargs, _transfer)

    async def sftp_put(
        self,
        target: str,
        local: str,
        remote: str,
        *,
        recurse: bool,
        connect_kwargs: dict[str, Any],
        timeout: int = 0,
    ) -> str:
        return await self._sftp_transfer(
            target,
            upload=True,
            src=local,
            dst=remote,
            route=f"{local} -> {target}:{remote}",
            recurse=recurse,
            connect_kwargs=connect_kwargs,
            timeout=timeout,
        )

    async def sftp_get(
        self,
        target: str,
        remote: str,
        local: str,
        *,
        recurse: bool,
        connect_kwargs: dict[str, Any],
        timeout: int = 0,
    ) -> str:
        return await self._sftp_transfer(
            target,
            upload=False,
            src=remote,
            dst=local,
            route=f"{target}:{remote} -> {local}",
            recurse=recurse,
            connect_kwargs=connect_kwargs,
            timeout=timeout,
        )

    @staticmethod
    def _parse_forward_spec(spec: str) -> tuple[str, int, str, int]:
        """Parse an L/R/D forward spec into (kind, listen_port, dest_host, dest_port).

        Raises a controlled ``ValueError`` (not a raw "invalid literal for int()"
        or unpack error) on a malformed spec, so the surfaced message stays
        bounded (QUAL-2). ``D`` (dynamic SOCKS) has no destination; it returns
        host="" port=0.
        """
        kind, _, rest = spec.partition(":")
        kind = kind.upper().strip()
        if kind in ("L", "R"):
            try:
                lport_s, dhost, dport_s = rest.split(":")
                # This destination does not go through connect()'s host checks.
                # Reject malformed input before opening either kind of listener.
                if (
                    len(dhost) > 255
                    or not dhost.isprintable()
                    or (dhost.isdigit() and not dhost.isdecimal())
                ):
                    raise ValueError
                return kind, int(lport_s), dhost, int(dport_s)
            except ValueError:
                raise ValueError(
                    f"invalid {kind} forward spec; expected "
                    f"{kind}:<listen_port>:<dest_host>:<dest_port>"
                ) from None
        if kind == "D":
            try:
                return "D", int(rest), "", 0
            except ValueError:
                raise ValueError("invalid D forward spec; expected D:<listen_port>") from None
        raise ValueError("forward spec must start with L:, R: or D:")

    def _discard_closed_forwards(self) -> None:
        # AsyncSSH closes the listeners before is_closed() becomes true. Check the
        # owner, even if a different connection is now cached for the same host.
        # Like _unpin, this runs in one turn of the event loop, including on a scrape.
        for fid, handle in tuple(self._forwards.items()):
            if handle.entry is not None and handle.entry.conn.is_closed():
                del self._forwards[fid]
                self._unpin(handle.entry)

    async def add_forward(
        self, target: str, spec: str, *, connect_kwargs: dict[str, Any]
    ) -> ForwardHandle:
        # Validate before connecting so a malformed spec fails fast (QUAL-2).
        kind, lport, dhost, dport = self._parse_forward_spec(spec)
        # Cap active forwards (SSH-3): a persuaded client looping ssh_forward
        # would otherwise exhaust local fds / listen ports. This pre-check fails
        # fast before dialling; the authoritative check under the lock below
        # finds out if a concurrent caller took the last slot.
        cap = self.settings.max_forwards
        async with self._lock:
            self._discard_closed_forwards()
            if len(self._forwards) >= cap:
                raise ForwardError(
                    f"forward limit reached ({cap}); close an existing forward first"
                )
        conn = await self.connect(target, **connect_kwargs)
        # A caller sharing a login can wake after the pool has removed the entry.
        # Do not open a port without an owner to track until it closes.
        entry = await self._pin(conn)
        if entry is None:
            raise ForwardError("SSH connection is no longer in the pool")
        listener: Any = None

        async def _listen() -> Any:
            if kind == "L":
                return await conn.forward_local_port(_LOOPBACK, lport, dhost, dport)
            if kind == "R":
                return await conn.forward_remote_port("", lport, dhost, dport)
            return await conn.forward_socks(_LOOPBACK, lport)  # D (validated above)

        try:
            fid = gen_id("fwd")
            # Closed again if it opens after the caller has left: no forward id names it.
            listener = await self._own_open(entry, _listen(), lambda late: late.close())
            name = {"L": "local", "R": "remote", "D": "dynamic"}[kind]
            to = "socks" if kind == "D" else f"{dhost}:{dport}"
            handle = ForwardHandle(fid, name, spec, listener.get_port(), to, listener, entry)
            async with self._lock:
                if conn.is_closed():
                    raise ForwardError("SSH connection closed while opening the forward")
                self._discard_closed_forwards()
                if len(self._forwards) >= cap:
                    raise ForwardError(
                        f"forward limit reached ({cap}); close an existing forward first"
                    )
                self._forwards[fid] = handle
            return handle
        except BaseException:
            # An untracked listener has no forward id for ssh_forward_close to
            # name and would keep its port for the life of the connection. It is
            # closed without the lock, which a login needs to clear its slot.
            if listener is not None:
                with contextlib.suppress(Exception):
                    listener.close()
            self._unpin(entry)
            raise

    def list_forwards(self) -> list[dict[str, object]]:
        self._discard_closed_forwards()
        return [
            {
                "id": h.id,
                "kind": h.kind,
                "spec": h.spec,
                "listen_port": h.listen_port,
                "target": h.target,
            }
            for h in self._forwards.values()
        ]

    def forward_count(self) -> int:
        """Number of active SSH port forwards, for /metrics."""
        self._discard_closed_forwards()
        return len(self._forwards)

    async def close_forward(self, fid: str) -> str:
        async with self._lock:
            self._discard_closed_forwards()
            handle = self._forwards.pop(fid, None)
        if handle is None:
            return f"[ERROR: unknown forward: {fid}]"
        closing = asyncio.create_task(self._end_forward(handle))
        self._opening.add(closing)
        closing.add_done_callback(self._opened)
        # A local port is closed at once, and what still runs through it goes on. A remote one
        # is closed when the server answers. Unlike awaiting the task, wait() does not cancel
        # it with the caller.
        await asyncio.wait((closing,), timeout=None if handle.kind == "remote" else 0)
        return f"closed forward {fid}"

    async def _end_forward(self, handle: ForwardHandle) -> None:
        """Close a forward and release its pin once nothing runs through it any more."""
        try:
            with contextlib.suppress(Exception):
                handle.listener.close()
                await handle.listener.wait_closed()
        finally:
            self._unpin(handle.entry)

    async def close_all(self) -> None:
        async with self._lock:
            forwards = list(self._forwards.values())
            entries = [*self._conns.values(), *self._retired]
            pending = list(self._pending.values())
            self._closings += 1  # a call whose channel is refused now makes no new connection
            self._forwards.clear()
            self._conns.clear()
            self._retired.clear()
            self._pending.clear()
        for fut in pending:
            if not fut.done():
                fut.cancel()
        for handle in forwards:
            with contextlib.suppress(Exception):
                handle.listener.close()
        for entry in entries:
            with contextlib.suppress(Exception):
                entry.conn.close()
