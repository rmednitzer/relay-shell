"""Small, dependency-free helpers: time, hashing, clamping, truncation, ids."""

from __future__ import annotations

import hashlib
import secrets
from datetime import UTC, datetime

__all__ = [
    "CaptureBudget",
    "StreamCapture",
    "clamp",
    "gen_id",
    "now_iso",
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


def clamp(value: int, lo: int, hi: int) -> int:
    """Clamp ``value`` into the inclusive ``[lo, hi]`` range."""
    if lo > hi:
        lo, hi = hi, lo
    return max(lo, min(hi, value))


def truncate(text: str, limit: int) -> str:
    """Return ``text`` truncated to ``limit`` UTF-8 bytes with a marker.

    Truncation is on a byte budget (not characters) so the result is safe to
    hash and bound regardless of multi-byte content.
    """
    raw = text.encode("utf-8", "replace")
    if len(raw) <= limit:
        return text
    head = raw[:limit].decode("utf-8", "replace")
    return f"{head}\n\n[TRUNCATED - {len(raw)} bytes total, {limit} shown]"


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
    Within ``limit`` the text is returned unchanged, as with :func:`truncate`.
    """
    raw = text.encode("utf-8", "replace")
    if len(raw) <= limit:
        return text
    tail_budget = limit // _TAIL_SHARE
    head = raw[: limit - tail_budget]
    tail = _clean_tail(raw[len(raw) - tail_budget :]) if tail_budget else b""
    return (
        f"{head.decode('utf-8', 'replace')}\n\n[TRUNCATED - {len(raw)} bytes total, "
        f"{len(head)} head + {len(tail)} tail shown]\n\n{tail.decode('utf-8', 'replace')}"
    )


class CaptureBudget:
    """One head budget shared by the output streams of one process (PERF-4).

    stdout and stderr each get a :class:`StreamCapture` from :meth:`stream`. Their
    heads draw on one ``cap`` so the kept head bytes of both stay within it; once
    the head is full, each stream also keeps a rolling tail of ``cap // 8`` bytes,
    so a call holds at most ``1.25 * cap`` bytes while it runs. ``cap`` of ``None``
    (or not positive) keeps everything.
    """

    __slots__ = ("cap", "kept", "tail_cap")

    def __init__(self, cap: int | None) -> None:
        self.cap = cap if (cap is not None and cap > 0) else None
        self.kept = 0
        self.tail_cap = self.cap // _CAPTURE_TAIL_SHARE if self.cap is not None else 0

    def stream(self) -> StreamCapture:
        return StreamCapture(self)


class StreamCapture:
    """Bounded capture of one output stream: its head, then a rolling tail.

    :meth:`text` returns the head alone (what a successful call shows, as before
    ADR 0018) or, for a failed call, the head and the tail with a marker naming
    the bytes dropped between them.
    """

    __slots__ = ("_budget", "_head", "_tail", "dropped", "seen")

    def __init__(self, budget: CaptureBudget) -> None:
        self._budget = budget
        self._head: list[bytes] = []
        self._tail = bytearray()
        self.seen = 0
        self.dropped = 0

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
        if not self.dropped or not keep_tail or not self._tail:
            return head.decode("utf-8", "replace")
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
