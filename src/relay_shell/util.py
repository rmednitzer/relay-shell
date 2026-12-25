"""Small, dependency-free helpers: time, hashing, clamping, truncation, ids."""

from __future__ import annotations

import hashlib
import secrets
from datetime import UTC, datetime

__all__ = [
    "CaptureBudget",
    "CapturedText",
    "StreamCapture",
    "clamp",
    "gen_id",
    "now_iso",
    "prepend",
    "quoted_name",
    "sha256_hex",
    "truncate",
    "truncate_keep_tail",
]

# Share of a failed call's output budget kept for the end of the output (ADR 0018).
_TAIL_SHARE = 4
# Share of a capture cap each stream keeps as a rolling tail once its head is full.
_CAPTURE_TAIL_SHARE = 8


def now_iso() -> str:
    """Current UTC time as an ISO 8601 string with offset."""
    return datetime.now(UTC).isoformat()


def sha256_hex(data: str | bytes) -> str:
    """Hex SHA-256 of a string (UTF-8) or bytes."""
    if isinstance(data, str):
        data = data.encode("utf-8", "replace")
    return hashlib.sha256(data).hexdigest()


def quoted_name(name: str) -> str:
    """``name`` for one line of text: quoted and escaped if it has characters that do not print.

    A file name can hold line breaks, terminal control sequences and characters that
    reverse the reading direction. Raw, they could add or hide lines around the name.
    """
    return name if name.isprintable() else repr(name)


def clamp(value: int, lo: int, hi: int) -> int:
    """Clamp ``value`` into the inclusive ``[lo, hi]`` range."""
    if lo > hi:
        lo, hi = hi, lo
    return max(lo, min(hi, value))


class CapturedText(str):
    """Output of a bounded capture that left bytes out (ADR 0018 SC-4).

    A capture keeps at most its cap, so its text can be shorter than what the
    program wrote while still fitting the caller's limit. ``total`` is the true
    byte count of every captured stream, ``note`` names a part left out that the
    text cannot show (``"stderr: 8 of 8 bytes not kept"``) and ``marked`` says
    whether the text already names its gap inline (a failed call's head and
    tail). :func:`truncate` and :func:`truncate_keep_tail` mark unmarked captured
    text even when it fits their limit, and name the true total, so a partial
    view is always visibly partial.
    """

    total: int
    note: str
    marked: bool

    def __new__(
        cls, text: str, *, total: int, note: str = "", marked: bool = False
    ) -> CapturedText:
        obj = super().__new__(cls, text)
        obj.total = total
        obj.note = note
        obj.marked = marked
        return obj


def prepend(prefix: str, text: str) -> str:
    """``prefix + text``, keeping what :class:`CapturedText` knows about ``text``."""
    if isinstance(text, CapturedText):
        return CapturedText(prefix + text, total=text.total, note=text.note, marked=text.marked)
    return prefix + text


def _capture_total(text: str, raw: bytes) -> tuple[int, str]:
    """The total a marker names for ``text`` and the note it adds (empty or ``"; ..."``)."""
    if not isinstance(text, CapturedText):
        return len(raw), ""
    return max(text.total, len(raw)), (f"; {text.note}" if text.note else "")


def truncate(text: str, limit: int) -> str:
    """Return ``text`` truncated to ``limit`` UTF-8 bytes with a marker.

    Truncation is on a byte budget (not characters) so the result is safe to
    hash and bound regardless of multi-byte content. Captured text that left
    bytes out (:class:`CapturedText`) is marked with its true total even when it
    fits ``limit``.
    """
    raw = text.encode("utf-8", "replace")
    unmarked_capture = isinstance(text, CapturedText) and not text.marked
    if len(raw) <= limit and not unmarked_capture:
        return text
    total, note = _capture_total(text, raw)
    head = raw[:limit]
    return (
        f"{head.decode('utf-8', 'replace')}\n\n"
        f"[TRUNCATED - {total} bytes total, {len(head)} shown{note}]"
    )


def _clean_tail(tail: bytes) -> bytes:
    """Start a kept tail on a whole character and, where one is near, a whole line.

    A cut can land inside a multi-byte character, whose continuation bytes would
    decode to U+FFFD, or mid-line. The line adjustment only looks at the first
    quarter of the tail, so one long final line is still kept.
    """
    skip = 0
    while skip < min(3, len(tail)) and (tail[skip] & 0xC0) == 0x80:
        skip += 1
    tail = tail[skip:]
    newline = tail.find(b"\n", 0, len(tail) // 4)
    if newline != -1 and newline + 1 < len(tail):
        tail = tail[newline + 1 :]
    return tail


def truncate_keep_tail(text: str, limit: int) -> str:
    """Like :func:`truncate`, but keep the end of the output as well as the start.

    Used for failed calls (non-zero exit, timeout, error), whose cause is usually
    in the last lines (ADR 0018). Three quarters of ``limit`` go to the head and
    one quarter to the tail; the marker between them names both and the total.
    Within ``limit`` the text is returned unchanged, as with :func:`truncate`,
    unless it is captured text that left bytes out without saying so inline.
    """
    raw = text.encode("utf-8", "replace")
    total, note = _capture_total(text, raw)
    if len(raw) <= limit:
        if isinstance(text, CapturedText) and not text.marked:
            return f"{text}\n\n[TRUNCATED - {total} bytes total, {len(raw)} shown{note}]"
        return text
    tail_budget = limit // _TAIL_SHARE
    head = raw[: limit - tail_budget]
    tail = _clean_tail(raw[len(raw) - tail_budget :]) if tail_budget else b""
    return (
        f"{head.decode('utf-8', 'replace')}\n\n[TRUNCATED - {total} bytes total, "
        f"{len(head)} head + {len(tail)} tail shown{note}]\n\n{tail.decode('utf-8', 'replace')}"
    )


class CaptureBudget:
    """One head budget shared by the output streams of one process (PERF-4).

    stdout and stderr each get a :class:`StreamCapture` from :meth:`stream`. Their
    heads draw on one ``cap`` so the kept head bytes of both stay within it; once
    the head is full, each stream also keeps a rolling tail of ``cap // 8`` bytes,
    so a call holds at most ``1.25 * cap`` bytes while it runs. ``cap`` of ``None``
    (or not positive) keeps everything.

    :meth:`text` joins the streams in the order they were made and, when bytes
    were left out, returns :class:`CapturedText` with the true total, so the
    result is marked even when the kept head fits the caller's limit.
    """

    __slots__ = ("_streams", "cap", "kept", "tail_cap")

    def __init__(self, cap: int | None) -> None:
        self.cap = cap if (cap is not None and cap > 0) else None
        self.kept = 0
        self.tail_cap = self.cap // _CAPTURE_TAIL_SHARE if self.cap is not None else 0
        self._streams: list[StreamCapture] = []

    def stream(self, name: str = "") -> StreamCapture:
        """A new stream on this budget; ``name`` (``"stderr"``) labels what it lost."""
        capture = StreamCapture(self, name)
        self._streams.append(capture)
        return capture

    def text(self, *, keep_tail: bool) -> str:
        """Every stream's text; :class:`CapturedText` when any of it was left out."""
        body = "".join(s.text(keep_tail=keep_tail) for s in self._streams)
        lost = [s for s in self._streams if s.lost(keep_tail=keep_tail)]
        if not lost:
            return body
        # The head view leaves a stream's later bytes out without saying so; a named
        # stream (stderr after a full stdout head) is listed so its loss is visible.
        note = ""
        if not keep_tail:
            note = "; ".join(
                f"{s.name}: {s.dropped} of {s.seen} bytes not kept" for s in lost if s.name
            )
        return CapturedText(
            body, total=sum(s.seen for s in self._streams), note=note, marked=keep_tail
        )


class StreamCapture:
    """Bounded capture of one output stream: its head, then a rolling tail.

    :meth:`text` returns the head alone (what a successful call shows, as before
    ADR 0018) or, for a failed call, the head and the tail with a marker naming
    the bytes dropped between them. :meth:`CaptureBudget.text` marks the head
    view as partial when it left bytes out.
    """

    __slots__ = ("_budget", "_head", "_tail", "dropped", "name", "seen")

    def __init__(self, budget: CaptureBudget, name: str = "") -> None:
        self._budget = budget
        self._head: list[bytes] = []
        self._tail = bytearray()
        self.name = name
        self.seen = 0
        self.dropped = 0

    def lost(self, *, keep_tail: bool) -> bool:
        """Whether :meth:`text` with this ``keep_tail`` leaves any byte out."""
        if not self.dropped:
            return False
        return not (keep_tail and len(self._tail) == self.dropped)

    def feed(self, chunk: bytes) -> None:
        self.seen += len(chunk)
        budget = self._budget
        if budget.cap is None:
            self._head.append(chunk)
            return
        room = budget.cap - budget.kept
        piece = chunk[:room] if room > 0 else b""
        if piece:
            self._head.append(piece)
            budget.kept += len(piece)
        rest = chunk[len(piece) :]
        if not rest:
            return
        self.dropped += len(rest)
        if budget.tail_cap:
            self._tail += rest
            excess = len(self._tail) - budget.tail_cap
            if excess > 0:
                del self._tail[:excess]

    def text(self, *, keep_tail: bool) -> str:
        head = b"".join(self._head)
        if not self.dropped or not keep_tail:
            return head.decode("utf-8", "replace")
        if not self._tail:
            # A cap too small to keep a tail: still name what was left out.
            return f"{head.decode('utf-8', 'replace')}\n\n[... {self.dropped} bytes not kept ...]"
        if len(self._tail) == self.dropped:
            # Nothing was lost between head and tail: they are contiguous.
            return (head + bytes(self._tail)).decode("utf-8", "replace")
        tail = _clean_tail(bytes(self._tail))
        gap = self.dropped - len(tail)
        return (
            f"{head.decode('utf-8', 'replace')}\n\n[... {gap} bytes not kept ...]\n\n"
            f"{tail.decode('utf-8', 'replace')}"
        )


# 128 bits of entropy (defence in depth). Session and forward handles act as
# bearer handles: whoever presents one can drive the PTY or close the forward.
# Today every approved client can already list them (sessions are shared by
# design, docs/auth.md), so guessing adds nothing; the wider id keeps handles
# unguessable if they ever appear where the listing does not (logs, transcripts,
# a future per-client view). The previous token_hex(6) gave 48 bits.
_ID_ENTROPY_BYTES = 16


def gen_id(prefix: str) -> str:
    """An unguessable id (128 random bits, hex) with a human-readable prefix."""
    return f"{prefix}-{secrets.token_hex(_ID_ENTROPY_BYTES)}"
