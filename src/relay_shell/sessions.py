"""Unified session registry for local PTYs and SSH PTYs.

A *session* is a long-lived interactive process behind a pseudo-terminal. The
registry is transport-agnostic: any object implementing :class:`Transport`
(a local PTY, an SSH remote process) is driven the same way, so the
``session_*`` tools work uniformly across local and remote sessions.

Design choices for reliability:

* The registry caps session count and unread bytes per session. A busy
  session has no fixed lifetime. These PTYs are separate from HTTP protocol
  sessions and their idle timer.
* Create and list sweep idle sessions and drained, exited sessions. A live
  receive waiter protects the session from that sweep.
* ``recv`` clears its wakeup event *under the buffer lock* immediately
  before awaiting. The reader callback (``_sink``) is a synchronous
  ``add_reader`` callback on the asyncio event loop, so its buffer/event
  mutations cannot interleave with a ``recv`` task: the single-threaded loop,
  not the lock, serializes them, and the lost-wakeup invariant holds without
  ``_sink`` taking the lock. If the reader ever moves off the event loop (e.g.
  a dedicated thread), ``_sink`` must acquire ``sess._lock`` to keep it.
* A reader task per session ends on EOF; failures are contained and mark the
  session closed rather than propagating.
"""

from __future__ import annotations

import asyncio
import codecs
import contextlib
import fcntl
import os
import pty
import re
import signal
import struct
import termios
import time
from dataclasses import dataclass, field
from typing import Any, NamedTuple, Protocol

from . import patterns, seccomp
from .errors import SessionError
from .util import gen_id

__all__ = [
    "LocalPtyTransport",
    "Session",
    "SessionRegistry",
    "Transport",
    "TypedLine",
    "has_editing_key",
    "typed_lines",
    "typed_reasons",
]

_READ_CHUNK = 65536
_PENDING_MAX = 4096
# The line a shell runs is the line its editor submits, not the bytes typed (CL-10): the
# editing keys a terminal's line discipline and readline share are applied to it. Enter
# (LF/CR) submits the line, Ctrl-C and Ctrl-U discard it, BS and DEL erase a character
# and Ctrl-W the word before the cursor. Any other control character (Tab completion,
# an arrow key's escape sequence, Ctrl-R, Ctrl-Y) edits it in a way not modelled: it is
# kept in the line, so the line is reported as one the classifier cannot fully see.
_ENTER = "\n\r"
_DISCARD = "\x03\x15"
_ERASE = "\x08\x7f"
_WERASE = "\x17"
# Behind these an Enter may not submit the line: every control character that is not modelled
# above, and an escape sequence without its end. bash takes the Enter for a part of the key
# after Ctrl-V, Ctrl-X, Ctrl-] and Esc, and other programs do so after others.
_TAKES_ENTER = r"(?:[\x00-\x02\x04-\x07\t\x0b\x0c\x0e-\x14\x16\x18-\x1f]|\x1b(?:\[[ -?]*|O))"
_OPEN_KEY = re.compile(_TAKES_ENTER + r"\Z")
# A line break, in a group if it submits the line. In a bracketed paste most line editors
# take it as text.
_LINE_BREAK = re.compile(
    rf"\x1b\[200~.*?(?:\x1b\[201~|\Z)|{_TAKES_ENTER}[\r\n]|([\r\n])", re.DOTALL
)
_PASTE, _PASTE_END = "\x1b[200~", "\x1b[201~"
# Marks a pending line longer than _PENDING_MAX: its start was dropped, so it is unknown.
_TRUNCATED = "\x00"
_UNMODELLED = re.compile(r"[\x00-\x1f\x7f-\x9f]")
# Bash history expansion in an interactive shell: `!!`, `!$`, `!-2`, `!word`, and a line
# starting with `^old^new`. `!` before a blank, `=`, `(` or `"` is literal.
_HISTORY = re.compile(r"(?<![\\$])!(?![\s=(\"]|$)|^\^")
_SINGLE_QUOTED = re.compile(r"'[^']*'")
REASON_LINE_EDIT = "a line-editing key the classifier does not model"
REASON_HISTORY = "a shell history expansion"


def has_editing_key(text: str) -> bool:
    """A control key other than Enter may change text the signer can no longer see."""
    return any(m[0] not in _ENTER for m in _UNMODELLED.finditer(text))


def typed_lines(pending: str, typed: str) -> tuple[list[str], str]:
    """The lines a terminal submits, and the line left pending, when ``typed`` is written
    after the partial line ``pending``, with BS/DEL, Ctrl-W, Ctrl-U and Ctrl-C applied.

    Linear in ``typed``. The line left pending is whole: the call that types it may submit it.
    """
    lines: list[str] = []
    line = list(pending)
    for ch in typed:
        if ch in _ENTER:
            lines.append("".join(line))
            line = []
        elif ch in _DISCARD:
            line = []
        elif ch in _ERASE:
            if line and line[-1] != _TRUNCATED:
                line.pop()
        elif ch in _WERASE:
            while line and line[-1] in " \t":
                line.pop()
            while line and line[-1] not in " \t" + _TRUNCATED:
                line.pop()
        else:
            line.append(ch)
    return lines, "".join(line)


def typed_reasons(pending: str, typed: str) -> tuple[str, ...]:
    """Why the lines of :func:`typed_lines` may not be what the shell runs, or ``()``."""
    lines, rest = typed_lines(pending, typed)
    reasons: dict[str, None] = {}
    for line in (*lines, rest):
        if _UNMODELLED.search(line):
            reasons[REASON_LINE_EDIT] = None
        maybe = "!" in line or line.startswith("^")
        if maybe and _HISTORY.search(_SINGLE_QUOTED.sub("", line)):
            reasons[REASON_HISTORY] = None
    return tuple(reasons)


def _advance_keys(keys: str, cut: bool, typed: str, limit: int) -> tuple[str, bool]:
    """What was sent since the last Enter once ``typed`` follows, and whether that is ``cut``
    because it is longer than the pending line may be.

    Keys that edit the line stay as they were sent: what they do is up to the program that
    reads them, and an operator who signs has to see that (ADR 0015). A Ctrl-C or Ctrl-U
    with nothing before it is dropped.
    """
    text = keys + typed
    start, last = 0, ""
    for m in _LINE_BREAK.finditer(text):
        last = m[0]
        if m[1]:
            start, cut = m.end(), False
    keys = text[start:]
    if not cut:
        keys = keys.lstrip(_DISCARD)
        if len(keys) <= limit:
            return keys, False
    # Keep only what decides how a line break that follows is read: whether a paste is open,
    # and a key that may take it. No mark of a paste is longer than what is kept of that key.
    pasting = last.startswith(_PASTE) and not last.endswith(_PASTE_END)
    key = _OPEN_KEY.search(keys)
    return (_PASTE if pasting else "") + (key[0][:8] if key else ""), True


def _advance_line(pending: str, typed: str, limit: int = _PENDING_MAX) -> str:
    """The partial line left on a PTY after ``typed`` is written after ``pending``.

    One longer than ``limit`` keeps its end behind a marker that makes it unknown to the next
    call (:data:`REASON_LINE_EDIT`), which an erase never removes.
    """
    rest = typed_lines(pending, typed)[1]
    if len(rest) > limit:
        rest = _TRUNCATED + rest[-limit:].lstrip(_TRUNCATED)
    return rest


_TAIL_BYTES = 512
# CSI, OSC, character-set and keypad-mode escape sequences, stripped before looking at
# the prompt text. CSI parameter bytes span 0x30 through 0x3f (ECMA-48), including
# the private parameters that fish sends while it redraws the line.
_ANSI_RE = re.compile(
    rb"\x1b\[[\x30-\x3f]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[()][0-9A-Za-z]|\x1b[=>]"
)
# The masked echo of a typed secret (`*`, bullet, black circle) and how it is redrawn.
_MASKED_ECHO_RE = re.compile(_ANSI_RE.pattern + rb"|[*\x08]|\xe2\x80\xa2|\xe2\x97\x8f")


def _looks_like_secret_prompt(tail: bytes, *, answering: bool = False) -> bool:
    # A trailing `*`, bullet, black circle or backspace is the masked echo of a partly typed
    # secret. A trailing carriage return only moves the cursor back over the prompt line (a
    # submitted line ends in a newline). While a secret is being typed (``answering``) a
    # newline can also be the masked echo wrapping at the right margin.
    text = _ANSI_RE.sub(b"", tail).decode("utf-8", "replace")
    text = text.rstrip(" \t\r\x08*\u2022\u25cf" + ("\n" if answering else ""))
    last = re.split(r"[\r\n]", text)[-1]
    return bool(patterns.SECRET_PROMPT_PATTERN.search(last))


def _termios_reads_secret(iflag: int, oflag: int, lflag: int) -> bool:
    """True if this terminal state is one in which a program may be reading a secret.

    ECHO off alone says nothing: a line editor (bash, zsh, fish, the Python and node
    REPLs) echoes by itself and keeps ECHO off while it waits for any command. A secret
    reader that takes whole lines leaves ICANON on. One that takes single characters
    (``read -s -n``, masked input) keeps ISIG on, does not set INLCR, and either leaves
    both newline translations on (ICRNL, and ONLCR output), as in a cooked terminal, or
    switches both off, as a full-screen password dialog does. With ISIG off and no ONLCR
    output the terminal is raw: a client (ssh, tmux, screen, script) passes the keys on
    to a terminal that cannot be seen from here, so a secret may be read behind it. Any
    other state is left to the prompt text.
    """
    if lflag & termios.ECHO:
        return False
    if lflag & termios.ICANON:
        return True
    nl_to_crnl = bool(oflag & termios.OPOST and oflag & termios.ONLCR)
    if not lflag & termios.ISIG:
        return not nl_to_crnl
    if iflag & termios.INLCR:
        return False
    return bool(iflag & termios.ICRNL) == nl_to_crnl


def _utf8_cut(data: bytes | bytearray, limit: int) -> int:
    """Largest ``n <= limit`` that does not split a UTF-8 character at ``data[n]``.

    ``recv`` consumes what it returns, so cutting a multibyte character in half would
    turn both halves into permanent replacement characters. Falls back to ``limit`` if
    no boundary is found within one character's width (binary data).
    """
    if len(data) <= limit:
        return len(data)
    end = limit
    while end > 0 and limit - end < 4 and (data[end] & 0xC0) == 0x80:
        end -= 1
    return end if end > 0 and (data[end] & 0xC0) != 0x80 else limit


def _take_decoded(data: bytes | bytearray, limit: int, *, final: bool) -> tuple[int, str]:
    """The bytes to consume from ``data`` and their text, which is at most ``limit``
    UTF-8 bytes.

    Invalid bytes decode to U+FFFD, three bytes each, so ``limit`` raw bytes can
    decode to up to three times ``limit``. The largest prefix whose text fits is
    found by bisection. Only a live, incomplete character can consume no bytes.
    """
    end = _utf8_cut(data, limit)
    # A transport read can end anywhere. Leave the undecoded suffix in the
    # ring (and inside its byte limit) until another read or EOF.
    text, end = codecs.utf_8_decode(data[:end], "replace", final or end < len(data))
    if len(text.encode("utf-8")) <= limit:
        return end, text
    lo, hi = 0, end  # text(lo) fits, text(hi) does not
    best = (0, "")
    while hi - lo > 1:
        mid = (lo + hi) // 2
        cut = _utf8_cut(data, mid)
        candidate = data[:cut].decode("utf-8", "replace")
        if len(candidate.encode("utf-8")) <= limit:
            lo, best = mid, (cut, candidate)
        else:
            hi = mid
    if best[0] == 0:
        return 1, data[:1].decode("utf-8", "replace")
    return best


class Transport(Protocol):
    """The minimal contract a session backend must satisfy."""

    async def write(self, data: bytes) -> None: ...

    def resize(self, cols: int, rows: int) -> None: ...

    def signal(self, sig: int) -> None: ...

    @property
    def returncode(self) -> int | None: ...

    async def read_loop(self, sink: object) -> None: ...

    async def aclose(self) -> None: ...


# Teardown signal schedule for a local PTY child: SIGTERM at 0, SIGHUP once
# `_HANGUP_AFTER` has passed, SIGKILL at `_TERM_GRACE` (all seconds).
_TERM_GRACE = 5.0
_HANGUP_AFTER = 0.5


def _set_winsize(fd: int, cols: int, rows: int) -> None:
    with contextlib.suppress(OSError, ValueError):  # ValueError: closed, the number is -1
        # Clamp to unsigned short: above 65535 struct.pack raises struct.error
        # (not OSError), which would leak the pty fds in spawn().
        packed = struct.pack("HHHH", min(max(1, rows), 0xFFFF), min(max(1, cols), 0xFFFF), 0, 0)
        fcntl.ioctl(fd, termios.TIOCSWINSZ, packed)


class LocalPtyTransport:
    """A local child process attached to a pseudo-terminal."""

    def __init__(
        self,
        master_fd: int,
        proc: asyncio.subprocess.Process,
        monitor: seccomp.SeccompMonitor | None = None,
    ) -> None:
        self._fd = master_fd
        self._proc = proc
        self._monitor = monitor
        self._closed = False
        self._writable: asyncio.Future[None] | None = None  # what a blocked `write` waits for
        self._ended = False  # no program has the terminal open any more, or it is closed here
        self.written = 0  # bytes that the terminal has taken
        # start_new_session makes the child a group leader (pgid == pid). Kept
        # because os.getpgid(pid) fails once the leader is reaped while
        # descendants in the group may still run.
        self._pgid: int | None = proc.pid

    @classmethod
    async def spawn(
        cls,
        argv: list[str],
        *,
        cwd: str | None,
        env: dict[str, str],
        cols: int,
        rows: int,
    ) -> LocalPtyTransport:
        master_fd, slave_fd = pty.openpty()
        monitor = seccomp.get_active()
        launcher = None
        try:
            _set_winsize(slave_fd, cols, rows)
            os.set_blocking(master_fd, False)
            # The monitor, if armed, already has an isolated launcher. The same
            # process claims the controlling terminal in both modes (ADR 0014).
            if monitor is not None and monitor.arm():
                launcher = monitor.launcher
                assert launcher is not None
            else:
                launcher = seccomp.Launcher()
            proc = await asyncio.create_subprocess_exec(
                *launcher.wrap_argv(argv, terminal=True),
                stdin=slave_fd,
                stdout=slave_fd,
                stderr=slave_fd,
                cwd=cwd or None,
                env=env,
                start_new_session=True,
                pass_fds=launcher.pass_fds,
            )
            await launcher.wait_exec(proc)
        except BaseException:
            os.close(master_fd)
            if monitor is not None:
                await monitor.astop()
            raise
        finally:
            os.close(slave_fd)
            if launcher is not None:
                launcher.close()
        # The transport keeps the supervisor for the whole PTY lifetime.
        return cls(master_fd, proc, monitor)

    async def write(self, data: bytes) -> None:
        loop = asyncio.get_running_loop()
        view = memoryview(data)
        # Once the program is gone, a full terminal reports that it can be written and
        # still takes nothing, so only `_ended` stops this loop.
        while view and not self._ended:
            try:
                taken = os.write(self._fd, view)
                self.written += taken
                view = view[taken:]
            except BlockingIOError:
                self._writable = loop.create_future()
                loop.add_writer(self._fd, self._wake)
                try:
                    await self._writable
                finally:
                    if self._fd >= 0:
                        loop.remove_writer(self._fd)
            except OSError:
                break
        if view:
            raise SessionError("the session ended before all of the text was sent")

    def _wake(self) -> None:
        if self._writable is not None and not self._writable.done():
            self._writable.set_result(None)

    def _end(self) -> None:
        self._ended = True
        # A finished session can remain available for reading until the idle
        # sweep. Retire a group already gone before its number can be recycled.
        self._signal_group(0)
        with contextlib.suppress(RuntimeError):  # the loop it waits in may be gone (shutdown)
            self._wake()

    def _release(self) -> None:
        """Close the terminal. The number of its descriptor can belong to another file from
        now on, so it is not used again."""
        fd, self._fd = self._fd, -1
        with contextlib.suppress(OSError, RuntimeError):
            asyncio.get_running_loop().remove_writer(fd)
        self._end()
        with contextlib.suppress(OSError):
            os.close(fd)

    def resize(self, cols: int, rows: int) -> None:
        _set_winsize(self._fd, cols, rows)

    def reads_secret(self) -> bool:
        """True while the terminal is set up for reading a secret."""
        try:
            iflag, oflag, _cflag, lflag, *_ = termios.tcgetattr(self._fd)
        except (termios.error, OSError, ValueError):
            return False
        return _termios_reads_secret(iflag, oflag, lflag)

    def _signal_group(self, sig: int) -> bool:
        if self._pgid is None:
            return False
        try:
            os.killpg(self._pgid, sig)
        except ProcessLookupError:
            self._pgid = None
            return False
        except OSError:
            return False
        return True

    def signal(self, sig: int) -> None:
        self._signal_group(sig)

    @property
    def returncode(self) -> int | None:
        return self._proc.returncode

    async def read_loop(self, sink: object) -> None:
        assert callable(sink)
        loop = asyncio.get_running_loop()
        event = asyncio.Event()
        # POSIX-only module, so the selector loop's add_reader is always available.
        loop.add_reader(self._fd, event.set)
        try:
            while True:
                await event.wait()
                event.clear()
                while True:
                    try:
                        chunk = os.read(self._fd, _READ_CHUNK)
                    except BlockingIOError:
                        break
                    except OSError:
                        chunk = b""
                    if not chunk:
                        return
                    sink(chunk)
        finally:
            with contextlib.suppress(OSError, ValueError):
                loop.remove_reader(self._fd)
            self._end()

    async def _reap_group(self, deadline: float) -> None:
        """Once the leader is gone, give the rest of its group until ``deadline``, then SIGKILL.

        The leader exiting on SIGTERM or SIGHUP says nothing about descendants in its
        group that ignore both; without this a close returned while they ran on with their
        session removed. Descendants that handle SIGTERM get the remaining grace before
        SIGKILL; an empty group costs one syscall.
        """
        loop = asyncio.get_running_loop()
        # A process group has no awaitable handle. aclose handles cancellation.
        while self._signal_group(0):
            if loop.time() >= deadline:
                self.signal(signal.SIGKILL)
                return
            await asyncio.sleep(0.05)

    async def aclose(self) -> None:
        if self._closed:
            return
        self._closed = True
        deadline = asyncio.get_running_loop().time() + _TERM_GRACE
        self.signal(signal.SIGTERM)
        try:
            try:
                await asyncio.wait_for(self._proc.wait(), _HANGUP_AFTER)
            except TimeoutError:
                # Interactive shells ignore SIGTERM but exit on SIGHUP (what a
                # closing terminal sends); without it every close sat out the whole
                # grace period and ended in SIGKILL. SIGHUP follows SIGTERM only
                # after a short grace so a daemon that traps SIGTERM for orderly
                # shutdown (and treats SIGHUP as "reload") is not hung up mid-shutdown.
                self.signal(signal.SIGHUP)
                await asyncio.wait_for(self._proc.wait(), _TERM_GRACE - _HANGUP_AFTER)
            await self._reap_group(deadline)
        except asyncio.CancelledError:
            # `_closed` is already set, so no second aclose will follow; a child
            # that ignores SIGTERM would outlive its session, so kill it first.
            self.signal(signal.SIGKILL)
            raise
        except (TimeoutError, ProcessLookupError, RuntimeError):
            # RuntimeError: the process handle is bound to another (closed) event
            # loop, as in the shutdown path, so it cannot be awaited; still kill it.
            self.signal(signal.SIGKILL)
            with contextlib.suppress(Exception):
                await asyncio.wait_for(self._proc.wait(), 2)
        finally:
            self._release()
            if self._monitor is not None:
                # The supervisor has already drained (the notify fd hangs up when
                # the filtered task tree dies); this joins its thread and releases
                # its fds. Idempotent.
                await self._monitor.astop()


class TypedLine(NamedTuple):
    """The line that is being typed into a session."""

    pending: str = ""  # as the model of :func:`typed_lines` has it
    keys: str | None = ""  # as it was sent; None if that is too long to keep
    secret: bool = False  # it may hold input that was withheld from the audit record


@dataclass
class Session:
    id: str
    kind: str
    title: str
    transport: Transport
    cols: int
    rows: int
    created: float = field(default_factory=time.monotonic)
    last_used: float = field(default_factory=time.monotonic)
    buffer: bytearray = field(default_factory=bytearray)
    produced: int = 0
    dropped: int = 0
    closed: bool = False
    exit_code: int | None = None
    _event: asyncio.Event = field(default_factory=asyncio.Event)
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    # Held for one `send`: a long text goes out in pieces while the program reads it.
    _writing: asyncio.Lock = field(default_factory=asyncio.Lock)
    _reader: asyncio.Task[None] | None = None
    # Number of `recv()` calls long-polling this session. A live waiter means
    # the session is in use, so the idle sweep must not reap it: a
    # `recv(timeout=T)` longer than the idle timeout would otherwise be torn
    # down mid-wait. Mutated only on the event-loop thread with no `await`
    # between read and write, so it needs no lock.
    _waiters: int = 0
    # The line being typed (text sent since the last Enter / Ctrl-C / Ctrl-U). The
    # policy classifies this plus the next send, so a destructive command split
    # across several `session_send` calls is seen whole.
    pending: str = ""
    # The same line as it was sent, and whether it was cut: see `_advance_keys`.
    keys: str = ""
    keys_cut: bool = False
    # True while `keys` may hold input that was withheld from the audit record.
    pending_secret: bool = False
    # The last few hundred bytes the session produced, kept (independently of the
    # recv buffer, which `recv` drains) so the registry can tell whether the
    # session is sitting at a secret prompt. Cleared when input submits the line.
    tail: bytearray = field(default_factory=bytearray)
    # True after withheld input that did not submit the line: more of it may follow.
    answering: bool = False

    def typed(self) -> TypedLine:
        """The line that is being typed."""
        return TypedLine(self.pending, None if self.keys_cut else self.keys, self.pending_secret)

    def follow(self, data: bytes, secret: bool, limit: int) -> bool:
        """Work out the line that is being typed after ``data``. Whether Enter submitted it and
        nothing follows, so that the prompt, if there was one, is answered."""
        typed = data.decode("utf-8", "replace")
        self.pending = _advance_line(self.pending, typed, limit)
        self.keys, self.keys_cut = _advance_keys(self.keys, self.keys_cut, typed, limit)
        # A reader that returns without Enter (`read -n`) leaves the secret in both.
        self.pending_secret = (self.keys_cut or self.keys != "") and (secret or self.pending_secret)
        answered = not self.pending and any(ch in _ENTER for ch in typed)
        # A secret may arrive in several sends, or be erased and retyped, at the same prompt.
        self.answering = secret and not answered
        return answered


class SessionRegistry:
    """Owns all live sessions and enforces the resource envelope.

    ``line_max`` bounds what is kept of a line that several calls type.
    """

    def __init__(
        self,
        max_sessions: int,
        idle_timeout: float,
        buffer_cap: int,
        line_max: int = _PENDING_MAX,
        local_write_timeout: float = 60,
    ) -> None:
        self._sessions: dict[str, Session] = {}
        self._lock = asyncio.Lock()
        self._teardowns: set[asyncio.Future[Any]] = set()
        self._max = max_sessions
        self._idle = idle_timeout
        self._cap = buffer_cap
        self._line_max = line_max
        self._local_write_timeout = local_write_timeout

    async def add(
        self,
        *,
        kind: str,
        title: str,
        transport: Transport,
        cols: int,
        rows: int,
    ) -> Session:
        await self._sweep()
        async with self._lock:
            if len(self._sessions) >= self._max:
                raise SessionError(
                    f"session limit reached ({self._max}); close idle sessions first"
                )
            sid = gen_id("ssh" if kind == "ssh" else "sh")
            sess = Session(
                id=sid, kind=kind, title=title, transport=transport, cols=cols, rows=rows
            )
            self._sessions[sid] = sess

        def _sink(data: bytes) -> None:
            size = len(data)
            sess.produced += size
            # Discard before appending, including any prefix of this read
            # that already falls outside the window.
            overflow = len(sess.buffer) + size - self._cap
            if overflow > 0:
                sess.dropped += overflow
                del sess.buffer[:overflow]
            sess.buffer += data if size <= self._cap else data[size - self._cap :]
            if sess.answering:
                # The mask and repeated wraps can each push the prompt out. Keep a
                # line break so the next prompt cannot join the one being answered.
                echo = _MASKED_ECHO_RE.sub(b"", sess.tail + data)
                sess.tail[:] = re.sub(rb"[\r\n]{2,}", b"\n", echo)[-_TAIL_BYTES:]
            elif size >= _TAIL_BYTES:
                sess.tail[:] = data[-_TAIL_BYTES:]
            else:
                sess.tail += data
                if len(sess.tail) > _TAIL_BYTES:
                    del sess.tail[:-_TAIL_BYTES]
            if not sess._event.is_set():
                sess._event.set()

        sess._reader = asyncio.create_task(self._run_reader(sess, _sink))
        return sess

    async def _run_reader(self, sess: Session, sink: object) -> None:
        try:
            await sess.transport.read_loop(sink)
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 - contain backend failures
            pass
        finally:
            sess.closed = True
            sess.exit_code = sess.transport.returncode
            sess._event.set()

    async def _get(self, sid: str) -> Session:
        async with self._lock:
            sess = self._sessions.get(sid)
        if sess is None:
            raise SessionError(f"unknown session: {sid}")
        return sess

    async def pending_input(self, sid: str) -> str:
        """The partial line already typed into the session (never raises)."""
        return (await self.pending_line(sid)).pending

    async def pending_line(self, sid: str) -> TypedLine:
        """:meth:`pending_input` and what else is known about that line (never raises)."""
        async with self._lock:
            sess = self._sessions.get(sid)
        return TypedLine() if sess is None else sess.typed()

    async def awaiting_secret(self, sid: str) -> bool:
        """True if the session is at a prompt for a secret (never raises).

        Two independent signals: the last output line reads like a password
        prompt (works for local and SSH sessions), or the local PTY is in the
        state a secret is read in (what ``sudo``/``ssh``/``passwd`` set up).
        Used so the audit trail can withhold the next input, which has no
        keyword for pattern redaction to find.
        """
        async with self._lock:
            sess = self._sessions.get(sid)
        if sess is None:
            return False
        reads_secret = getattr(sess.transport, "reads_secret", None)
        if callable(reads_secret):
            with contextlib.suppress(Exception):
                if reads_secret():
                    return True
        return _looks_like_secret_prompt(bytes(sess.tail), answering=sess.answering)

    async def send(
        self, sid: str, data: bytes, *, secret: bool = False, line: TypedLine | None = None
    ) -> None:
        """Write ``data``. ``secret`` says the audit record withholds it. ``line`` is the line
        it was checked behind: if that is another one by now, nothing is written."""
        sess = await self._get(sid)
        sess.last_used = time.monotonic()
        # One budget includes time behind an earlier writer. The SSH transport
        # queues input immediately and already has its own drain bound.
        timer = asyncio.timeout(self._local_write_timeout if sess.kind == "local" else None)
        started = False
        try:
            async with timer, sess._writing:
                await self._get(sid)  # it may have been closed in the meantime
                if line is not None and line != sess.typed():
                    raise SessionError(
                        "the line typed into this session has changed since this call was checked; "
                        "nothing was sent. Issue the call again, with a new confirmation "
                        "if it used one"
                    )
                deadline = timer.when()
                if deadline is not None and asyncio.get_running_loop().time() >= deadline:
                    raise SessionError("local terminal input timed out, nothing was sent")
                started = True
                await self._write(sess, data, secret)
        except TimeoutError as exc:
            if not timer.expired():
                raise
            # _write has already reconciled the line with the accepted bytes.
            detail = (
                "input may be partial. Check the session before retrying"
                if started
                else "nothing was sent"
            )
            raise SessionError(f"local terminal input timed out, {detail}") from exc
        # An SSH channel has taken the text by now. The wait until it left holds up no other call.
        drain = getattr(sess.transport, "drain", None)
        if callable(drain):
            await drain()

    async def _write(self, sess: Session, data: bytes, secret: bool) -> None:
        """Write ``data``. The line that is being typed holds what the program was given of it."""
        line = sess.pending, sess.keys, sess.keys_cut, sess.pending_secret, sess.answering
        prompt = bytes(sess.tail)
        written = getattr(sess.transport, "written", 0)
        answered = sess.follow(data, secret, self._line_max)
        if answered:
            sess.tail.clear()  # before the program can print the next prompt
        try:
            await sess.transport.write(data)
        except BaseException:  # refused, cancelled or closed
            sess.pending, sess.keys, sess.keys_cut, sess.pending_secret, sess.answering = line
            sent = data[: getattr(sess.transport, "written", 0) - written]
            if not (sent and sess.follow(sent, secret, self._line_max)) and answered:
                sess.tail[:] = (prompt + sess.tail)[-_TAIL_BYTES:]
            raise

    async def recv(self, sid: str, timeout: float, max_bytes: int) -> str:
        sess = await self._get(sid)
        # last_used at entry is not enough when the wait outlasts the idle
        # timeout, so `_sweep` also skips sessions with a live waiter. Both
        # writes have no intervening await, so a concurrent sweep sees a
        # consistent (last_used=now, waiter present) state.
        sess.last_used = time.monotonic()
        sess._waiters += 1
        try:
            loop = asyncio.get_running_loop()
            deadline = loop.time() + max(0.0, timeout)
            while True:
                async with sess._lock:
                    if sess.buffer:
                        # Consume only what is returned: the text, not the raw bytes,
                        # must fit max_bytes, or the runner's limit would cut the end
                        # of output already drained from the buffer.
                        end, text = _take_decoded(sess.buffer, max_bytes, final=sess.closed)
                        if end:
                            del sess.buffer[:end]
                            if not sess.buffer and not sess.closed:
                                sess._event.clear()
                            return text
                        # Only an incomplete character remains. Wait for more
                        # bytes or EOF with the original receive deadline.
                    if sess.closed:
                        if sess.exit_code is not None:
                            return f"\n[session {sid} ended, exit={sess.exit_code}]"
                        return f"\n[session {sid} ended]"
                    sess._event.clear()
                remaining = deadline - loop.time()
                if remaining <= 0:
                    return ""
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(sess._event.wait(), remaining)
        finally:
            sess._waiters -= 1
            sess.last_used = time.monotonic()

    async def resize(self, sid: str, cols: int, rows: int) -> None:
        sess = await self._get(sid)
        sess.cols, sess.rows = cols, rows
        sess.last_used = time.monotonic()
        sess.transport.resize(cols, rows)

    async def kill(self, sid: str, sig: int) -> None:
        sess = await self._get(sid)
        sess.transport.signal(sig)
        if sig == signal.SIGINT:  # as Ctrl-C does, it makes most shells drop the line
            sess.keys, sess.keys_cut = _advance_keys(
                sess.keys, sess.keys_cut, "\x03", self._line_max
            )
        sess.last_used = time.monotonic()

    async def close(self, sid: str) -> None:
        async with self._lock:
            sess = self._sessions.pop(sid, None)
        if sess is None:
            raise SessionError(f"unknown session: {sid}")
        await self._teardown_unregistered([sess])

    async def _teardown_unregistered(self, sessions: list[Session]) -> None:
        """Tear down sessions that are already out of the registry, to completion.

        Once popped, a session is reachable only from here, so a caller cancelled
        part-way (client disconnect, MCP cancellation) must not abandon it: the
        teardown runs as its own task and the caller merely stops waiting for it.
        The sessions close concurrently, so one slow child does not delay the rest.
        """
        if not sessions:
            return
        task = asyncio.ensure_future(
            asyncio.gather(*(self._teardown(s) for s in sessions), return_exceptions=True)
        )
        self._teardowns.add(task)  # the loop holds tasks weakly
        task.add_done_callback(self._teardowns.discard)
        await asyncio.shield(task)

    async def _teardown(self, sess: Session) -> None:
        if sess._reader is not None:
            sess._reader.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await sess._reader
        with contextlib.suppress(Exception):
            await sess.transport.aclose()
        sess.closed = True

    def snapshot(self, sid: str, sess: Session) -> dict[str, object]:
        now = time.monotonic()
        return {
            "id": sid,
            "kind": sess.kind,
            "title": sess.title,
            "size": f"{sess.cols}x{sess.rows}",
            "age_s": round(now - sess.created, 1),
            "idle_s": round(now - sess.last_used, 1),
            "buffered": len(sess.buffer),
            "produced": sess.produced,
            "dropped": sess.dropped,
            "closed": sess.closed,
            "exit_code": sess.exit_code,
        }

    async def list(self) -> list[dict[str, object]]:
        await self._sweep()
        async with self._lock:
            return [self.snapshot(sid, s) for sid, s in self._sessions.items()]

    def count(self) -> int:
        """Synchronous count of currently-tracked sessions, for /metrics."""
        return len(self._sessions)

    async def _sweep(self) -> None:
        now = time.monotonic()
        doomed: list[Session] = []
        async with self._lock:
            for sid in list(self._sessions):
                sess = self._sessions[sid]
                # Never reap a session out from under a waiting recv().
                if sess._waiters > 0:
                    continue
                idle = now - sess.last_used
                if (sess.closed and not sess.buffer and idle > 5) or idle > self._idle:
                    doomed.append(self._sessions.pop(sid))
        await self._teardown_unregistered(doomed)

    async def shutdown(self) -> None:
        async with self._lock:
            sessions = list(self._sessions.values())
            self._sessions.clear()
        await self._teardown_unregistered(sessions)
