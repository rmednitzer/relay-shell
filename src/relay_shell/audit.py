"""Append-only, output-hashed audit trail.

One record per line: a JSON object by default, or CEF / LEEF
(``RELAY_SHELL_AUDIT_FORMAT``). The output *body* is never written - only its
SHA-256 and byte length. Callers redact arguments before they arrive here
(see :mod:`relay_shell.redaction`). Protect metadata and digests too.

Tool calls wait for their own append attempt. With ``RELAY_SHELL_AUDIT_OFFLOAD``,
one append at a time runs in a worker while the server loop remains available.

With ``RELAY_SHELL_AUDIT_CHAIN`` (JSONL only) each record carries ``seq``,
``prev`` and ``chain`` so :func:`verify_chain` can detect an edit, insertion,
deletion or reorder (ADR 0007). Relay processes that share one log serialize
their chained appends with an advisory lock, ``.<log name>.lock`` beside it
(ADR 0019); ``server_info`` reports whether it is held as ``audit.chain_lock``.

The handler is rotation-safe (:class:`logging.handlers.WatchedFileHandler`):
make ``audit.jsonl`` append-only on disk with ``chattr +a`` and rotate it with
the bundled logrotate config; the handler reopens the file after rotation.

Audit failures must never break a tool call: if the sink cannot be opened the
logger degrades to stderr (or silence) and records ``degraded=True``.
"""

from __future__ import annotations

import asyncio
import contextlib
import errno
import fcntl
import gzip
import hashlib
import json
import logging
import math
import os
import re
import stat
import sys
import threading
import weakref
from collections import deque
from collections.abc import Callable, Iterator, Mapping
from contextvars import Context
from dataclasses import dataclass
from datetime import UTC, datetime
from io import TextIOWrapper
from logging.handlers import WatchedFileHandler
from pathlib import Path
from typing import IO, Any, NotRequired, TypedDict, Unpack

from anyio import CancelScope
from anyio.lowlevel import checkpoint_if_cancelled

from .util import now_iso, sha256_hex

__all__ = ["AuditLogger", "ChainResult", "verify_chain"]


_U64_MASK = (1 << 64) - 1
_I64_SIGN_BIT = 1 << 63

# A lone UTF-16 surrogate: what `os.fsdecode` makes of an undecodable byte of a file
# name (U+DC80..U+DCFF) and what a client's JSON `\ud800` escape decodes to. It has no
# UTF-8 encoding, so a record holding one cannot be hashed or shipped exactly (AU-2).
_SURROGATE = re.compile("[\ud800-\udfff]")
# What an escaped record rewrites: every backslash and every lone surrogate.
_ESCAPED_CHAR = re.compile("[\\\\\ud800-\udfff]")
# Top-level field present (``true``) only on a record whose text was escaped (ADR 0007).
ESCAPED_FIELD = "escaped"


def _escape_char(match: re.Match[str]) -> str:
    char = match.group()
    if char == "\\":
        return "\\\\"
    code = ord(char)
    if 0xDC80 <= code <= 0xDCFF:
        # The undecodable byte itself, as `os.fsencode(name).decode("utf-8",
        # "backslashreplace")` writes it: "s\udcff" becomes "s\\xff".
        return f"\\x{code - 0xDC00:02x}"
    return f"\\u{code:04x}"


def _escape_text(text: str) -> str:
    """Return ``text`` with each backslash doubled and each lone surrogate escaped.

    Applied to every string of a record that holds a lone surrogate, so the escape is
    injective: a literal ``\\xff`` becomes ``\\\\xff`` and can never equal the ``\\xff``
    an undecodable byte becomes. Always returns a plain ``str``.
    """
    return _ESCAPED_CHAR.sub(_escape_char, str.__str__(text))


def _has_surrogate(value: Any) -> bool:
    """True if a string, key or ``str()`` fallback anywhere in ``value`` has a lone surrogate."""
    if isinstance(value, str):
        return not value.isascii() and _SURROGATE.search(value) is not None
    if value is None or isinstance(value, (bool, int, float)):
        return False
    if isinstance(value, dict):
        return any(
            (isinstance(k, str) and _has_surrogate(k)) or _has_surrogate(v)
            for k, v in value.items()
        )
    if isinstance(value, (list, tuple)):
        return any(_has_surrogate(v) for v in value)
    # json.dumps(default=str) writes str(value).
    return _has_surrogate(str(value))


def _escape_value(value: Any) -> Any:
    if isinstance(value, str):
        return _escape_text(value)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, dict):
        return {
            (_escape_text(k) if isinstance(k, str) else k): _escape_value(v)
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_escape_value(v) for v in value]
    # json.dumps(default=str) would write str(value); escape that text.
    return _escape_text(str(value))


def _clean_record(entry: dict[str, Any]) -> dict[str, Any]:
    """Return ``entry`` with no lone surrogate in any string, key or ``str()`` fallback.

    Records are written as UTF-8 and the chain hashes their UTF-8 form, so a lone
    surrogate (an undecodable file name the content binding resolved, or a ``\\udcff``
    escape a client sent) must not reach either: it was written as a JSON escape that
    decodes back to the surrogate, hashed lossily as ``?`` and rejected by the strict
    off-host verifier. A record without one is returned as it is, so every other record
    is byte-identical. A record with one has every string, key and ``str()`` fallback
    escaped by :func:`_escape_text` (backslashes too, so two different keys never become
    one and drop an entry) and gains ``"escaped": true`` (ADR 0007, "Lone surrogates").
    """
    if not _has_surrogate(entry):
        return entry
    escaped: dict[str, Any] = _escape_value(entry)
    escaped[ESCAPED_FIELD] = True
    return escaped


def _format_jsonl(entry: dict[str, Any]) -> str:
    return json.dumps(entry, default=str, ensure_ascii=False)


def _syscall_arg_fields(args: tuple[int, ...]) -> tuple[list[int], list[str]]:
    """Return index-compatible signed values and lossless unsigned hex values."""
    unsigned = [arg & _U64_MASK for arg in args]
    signed = [value if value < _I64_SIGN_BIT else value - (_U64_MASK + 1) for value in unsigned]
    exact_hex = [f"0x{value:016x}" for value in unsigned]
    return signed, exact_hex


def _stringify(value: Any) -> str:
    if isinstance(value, (str, int, float, bool)) or value is None:
        return str(value)
    return json.dumps(value, default=str, ensure_ascii=False, separators=(",", ":"))


def _cef_escape(value: str) -> str:
    # CEF extension escaping for separators and line breaks.
    return (
        value.replace("\\", "\\\\")
        .replace("=", "\\=")
        .replace("|", "\\|")
        .replace("\n", "\\n")
        .replace("\r", "\\r")
    )


def _cef_header_escape(value: str) -> str:
    # CEF *header* fields escape backslash and the `|` separator only (`=` is
    # an extension-only escape). The header fields are constants today, so this
    # is defensive (FMT-2): a future dynamic field cannot break the header or
    # split a record.
    return value.replace("\\", "\\\\").replace("|", "\\|").replace("\n", "\\n").replace("\r", "\\r")


def _leef_escape(value: str) -> str:
    # LEEF extension escaping with tab-separated key-value fields.
    return (
        value.replace("\\", "\\\\")
        .replace("=", "\\=")
        .replace("\t", "\\t")
        .replace("\n", "\\n")
        .replace("\r", "\\r")
    )


def _format_cef(entry: dict[str, Any]) -> str:
    # Header fields: vendor|product|version|signatureID|name|severity (FMT-2).
    header = "|".join(
        _cef_header_escape(f)
        for f in ("relay-shell", "relay-shell", "1.0", "audit", "tool-call", "5")
    )
    ext = " ".join(f"{k}={_cef_escape(_stringify(v))}" for k, v in sorted(entry.items()))
    return f"CEF:0|{header}|{ext}"


def _format_leef(entry: dict[str, Any]) -> str:
    # LEEF 2.0's 6th header field declares the extension delimiter. A tab is
    # declared in the spec's hex form `x09` so a strict parser does not treat
    # `audit` as the delimiter (FMT-1).
    ext = "\t".join(f"{k}={_leef_escape(_stringify(v))}" for k, v in sorted(entry.items()))
    return f"LEEF:2.0|relay-shell|relay-shell|1.0|audit|x09|{ext}"


_FORMATTERS = {"jsonl": _format_jsonl, "cef": _format_cef, "leef": _format_leef}


# --- Tamper-evident hash chain (opt-in; see docs/adr/0007-audit-hash-chain.md) ---

# Anchor for seq 0. A rotated file inherits its anchor from the last record of
# the prior file (that record's `chain` becomes the next record's `prev`).
_CHAIN_GENESIS = "0" * 64


def _open_regular_fd(path: str | os.PathLike[str], flags: int) -> int:
    """Open and validate a regular descriptor without blocking on a FIFO."""
    fd = os.open(path, flags | os.O_NONBLOCK, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(
                errno.EINVAL,
                "audit path is not a regular file (records not durably stored)",
                str(path),
            )
        return fd
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(fd)
        raise


_TAIL_CHUNK = 65536
# The most bytes one `audit_tail` call reads back from the end of the active log (AU-4).
# A window of records larger than this returns the newest whole records that fit, so a
# log of very large records cannot make one read-only call read without bound.
TAIL_MAX_BYTES = 8 * 1024 * 1024


def _tail_bytes(fh: IO[bytes], lines: int, max_bytes: int | None) -> bytes:
    """Return the whole lines at the end of ``fh`` that hold its last ``lines`` lines.

    Reads backward in chunks, keeping them in a list with a running newline count, so
    the cost is linear in the bytes read (re-joining the buffer on every step made a
    window of 1 MB records quadratic, AU-4). It stops once it holds ``lines + 1``
    newlines, at the start of the file, or after ``max_bytes``. A partial leading line
    is dropped unless the read reached the start of the file.
    """
    fh.seek(0, os.SEEK_END)
    offset = fh.tell()
    chunks: list[bytes] = []
    newlines = 0
    total = 0
    while offset > 0 and newlines <= lines:
        step = min(_TAIL_CHUNK, offset)
        if max_bytes is not None:
            step = min(step, max_bytes - total)
            if step <= 0:
                break
        offset -= step
        fh.seek(offset)
        chunk = fh.read(step)
        chunks.append(chunk)
        newlines += chunk.count(b"\n")
        total += len(chunk)
    chunks.reverse()
    data = b"".join(chunks)
    if offset > 0:
        cut = data.find(b"\n")
        data = data[cut + 1 :] if cut != -1 else b""
    return data


def _tail_path(path: Path, lines: int, max_bytes: int | None = None) -> str:
    """Return the last non-empty lines from a plain or gzip-compressed file.

    ``max_bytes`` bounds how far back a plain file is read (``audit_tail`` passes
    :data:`TAIL_MAX_BYTES`); the chain anchor reads without it.
    """
    if lines <= 0:
        return ""

    with os.fdopen(_open_regular_fd(path, os.O_RDONLY), "rb") as fh:
        if path.suffix == ".gz":
            compressed_records: deque[str] = deque(maxlen=lines)
            with gzip.open(fh, "rt", encoding="utf-8", errors="replace") as compressed:
                for raw in compressed:
                    if raw.strip():
                        compressed_records.append(raw.rstrip("\r\n"))
            return "\n".join(compressed_records)
        data = _tail_bytes(fh, lines, max_bytes)

    text = data.decode("utf-8", errors="replace")
    text_records = [line for line in text.split("\n") if line.strip()]
    return "\n".join(text_records[-lines:])


def _active_tail(path: Path) -> tuple[str, str, int]:
    """Return ``(last complete line, unterminated tail, file size)`` of the active log.

    The unterminated tail is what follows the last newline: empty for a log that ends
    with one, the fragment of an interrupted append (a crash or a full disk mid-write)
    otherwise. Both are stripped; the complete line is the last non-empty one.
    """
    with os.fdopen(_open_regular_fd(path, os.O_RDONLY), "rb") as fh:
        size = os.fstat(fh.fileno()).st_size
        data = _tail_bytes(fh, 1, None) if size else b""
    head, _, fragment = data.rpartition(b"\n")
    complete = [line for line in head.split(b"\n") if line.strip()]
    last = complete[-1] if complete else b""
    return (
        last.decode("utf-8", errors="replace").strip(),
        fragment.decode("utf-8", errors="replace").strip(),
        size,
    )


def _ends_mid_line(path: Path) -> bool:
    """True if the log at ``path`` is non-empty and its last byte is not a newline."""
    try:
        fd = _open_regular_fd(path, os.O_RDONLY)
    except (OSError, ValueError):
        return False
    try:
        size = os.fstat(fd).st_size
        return size > 0 and os.pread(fd, 1, size - 1) != b"\n"
    except OSError:
        return False
    finally:
        _close_quietly(fd)


def _latest_rotated_path(target: Path) -> Path | None:
    """Find the newest sibling produced by dateext or numeric log rotation."""
    candidates: list[tuple[int, str, Path]] = []
    for path in target.parent.iterdir():
        if not path.name.startswith(target.name) or path == target or not path.is_file():
            continue
        suffix = path.name[len(target.name) :]
        if suffix.endswith(".gz"):
            suffix = suffix[:-3]
        if not (len(suffix) > 1 and suffix[0] in {"-", "."} and suffix[1:].isdigit()):
            continue
        candidates.append((path.stat().st_mtime_ns, path.name, path))
    latest = max(candidates, default=None)
    return latest[2] if latest is not None else None


def _chain_value(prev: str, entry_without_chain: dict[str, Any]) -> str:
    """SHA-256 over the previous chain hash + the canonical record body.

    The body is serialized with sorted keys and compact separators so the
    value is independent of dict insertion order and of the on-disk
    formatter: a verifier reconstructs the exact same input from a parsed
    JSONL line by dropping the record's own ``chain`` field. Any edit,
    insertion, interior deletion, or reordering of records breaks the
    recomputation or the ``prev`` linkage downstream. (Head/tail truncation
    of the file is a separate concern handled by the genesis anchor and the
    off-host copy — see :func:`verify_chain` and ADR 0007.)

    The input is encoded as strict UTF-8, so the hash binds the exact text. A body
    holding a lone surrogate has no UTF-8 form and raises ``UnicodeEncodeError``;
    the logger never writes one (:func:`_clean_record`), and a verifier reports one
    as a break (ADR 0007, "Lone surrogates").
    """
    return hashlib.sha256((prev + _canonical(entry_without_chain)).encode("utf-8")).hexdigest()


def _canonical(entry_without_chain: dict[str, Any]) -> str:
    return json.dumps(
        entry_without_chain,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
        ensure_ascii=False,
    )


def _lossy_chain_value(prev: str, entry_without_chain: dict[str, Any]) -> str:
    """The hash relay-shell before 0.6.0 wrote for a record with a lone surrogate.

    It encoded with ``errors="replace"``, so every lone surrogate hashed as ``?``.
    Used only to tell such a legacy record from an edited one in a verifier message.
    """
    return sha256_hex(prev + _canonical(entry_without_chain))


def _surrogate_break(lineno: int, matches_lossy: bool) -> str:
    if matches_lossy:
        detail = (
            "relay-shell before 0.6.0 wrote it and hashed it lossily (as '?'), so its "
            "chain hash cannot bind its exact text"
        )
    else:
        detail = "its chain hash does not match even the lossy pre-0.6.0 form (tampered)"
    return f"line {lineno}: record contains a lone surrogate; {detail}"


def _is_chained(rec: Any) -> bool:
    """True if ``rec`` is a JSONL record carrying the three chain fields."""
    return (
        isinstance(rec, dict)
        and isinstance(rec.get("seq"), int)
        and isinstance(rec.get("prev"), str)
        and isinstance(rec.get("chain"), str)
    )


@dataclass(frozen=True)
class ChainResult:
    """Outcome of :func:`verify_chain` over one on-disk audit file."""

    ok: bool
    records: int  # chained records verified
    start_seq: int | None  # seq of the first chained record (anchor)
    start_prev: str | None  # the first record's `prev` (cross-file anchor)
    broken_at: int | None  # 1-based line number of the first break, else None
    reason: str
    # True iff the verified region begins at genesis (seq 0, prev == genesis).
    # This is the head-truncation signal; tail-truncation is undetectable from
    # the file alone and is caught only by the off-host seam comparison (see
    # verify_chain and ADR 0007).
    anchored: bool = False
    # Whether the audit file existed and was readable. `verify_chain` treats a
    # missing file as "no break found" (ok=True, records=0); the CLI fails
    # closed and rejects a missing or empty log.
    present: bool = True


def _unique_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate JSON field")
    return fields


def _check_json_values(value: Any, depth: int = 0) -> None:
    if isinstance(value, (dict, list)):
        # The decoder's nesting limit varies between Python builds. Bound the
        # walk before canonicalising or carrying a value into the evidence.
        if depth >= 512:
            raise ValueError("record nesting exceeds 512")
        for child in value.values() if isinstance(value, dict) else value:
            _check_json_values(child, depth + 1)
    elif isinstance(value, float) and not math.isfinite(value):
        raise ValueError("non-finite JSON number")


def _parse_record(raw: bytes) -> dict[str, Any]:
    """The two verifiers run independently. Keep their record checks in step (A24-E3)."""
    row = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_fields)
    if not isinstance(row, dict):
        raise ValueError("expected an audit object")
    _check_json_values(row)
    if row.keys().isdisjoint(("seq", "prev", "chain")):
        return row  # a possible legacy record
    if type(row.get("seq")) is not int or row["seq"] < 0:
        raise ValueError("invalid sequence number")
    for field in ("prev", "chain"):
        value = row.get(field)
        if not isinstance(value, str) or not re.fullmatch("[0-9a-f]{64}", value):
            raise ValueError("invalid chain field")
    ts = row.get("ts")
    if not isinstance(ts, str):
        raise ValueError("missing timestamp")
    parsed = datetime.fromisoformat(ts)
    if parsed.tzinfo is None:
        raise ValueError("timestamp needs an offset")
    parsed.astimezone(UTC)  # must be representable when ordering segments
    return row


def verify_chain(path: str) -> ChainResult:
    """Verify the hash chain of an audit ``jsonl`` file.

    Walks the file once, skipping any leading legacy (unchained) JSON records,
    and verifies that from the first chained record to EOF the chain is
    internally consistent: each ``seq`` increments by one, each ``prev``
    equals the previous record's ``chain``, and each record's body
    recomputes to its stated ``chain``. A line that is not JSON is a break
    anywhere, before the first chained record too: there it is most likely
    the fragment of an interrupted first append, whose record is lost (ADR
    0007, "Torn appends").

    What this proves, and what it does NOT (a keyless single-file chain):
    it proves the records from the first surviving one to the last are
    unaltered, contiguous, and correctly ordered. It does *not* prove the
    first surviving record is the true beginning (head-truncation) or the
    last is the true end (tail-truncation) — both leave a shorter but
    internally valid sub-chain. ``ChainResult.anchored`` is the
    head-truncation signal: a log built from genesis but no longer starting
    at seq 0 / genesis ``prev`` has had leading records removed (or is a
    mid-stream rotation segment). Tail-truncation is undetectable from the
    file alone; catch it with the cross-rotation seam against the off-host
    copy (the prior file's last ``chain`` == this file's first ``prev``).
    Never raises.
    """
    try:
        p = Path(path).expanduser()
        if not p.is_file():
            return ChainResult(
                True, 0, None, None, None, f"audit file not found: {path}", present=False
            )
    except Exception as exc:  # noqa: BLE001 - never raise from a verifier
        return ChainResult(
            False, 0, None, None, None, f"cannot access audit file: {exc}", present=False
        )

    records = 0
    started = False
    start_seq: int | None = None
    start_prev: str | None = None
    expected_seq = 0
    expected_prev = _CHAIN_GENESIS
    try:
        with os.fdopen(_open_regular_fd(p, os.O_RDONLY), "rb") as fh:
            for lineno, raw in enumerate(fh, start=1):
                if not raw.strip(b" \t\r\n"):
                    continue
                try:
                    rec = _parse_record(raw)
                except (UnicodeDecodeError, json.JSONDecodeError):
                    # A line that is not JSON is a break wherever it is. Before the first
                    # chained record it is most likely the fragment of an interrupted
                    # first append: the record it held is lost, and the chain the relay
                    # then starts at genesis would otherwise verify as complete.
                    if started:
                        reason = f"line {lineno}: invalid JSON inside the chained region"
                    else:
                        reason = (
                            f"line {lineno}: invalid JSON before the first chained record "
                            "(the fragment of an interrupted append, whose record is lost, "
                            "or a line that is not a JSON audit record)"
                        )
                    return ChainResult(False, records, start_seq, start_prev, lineno, reason)
                except (ValueError, RecursionError, OverflowError):
                    # The parser can include untrusted record text in its exception.
                    reason = f"line {lineno}: invalid audit record"
                    return ChainResult(False, records, start_seq, start_prev, lineno, reason)
                if "seq" not in rec:
                    if started:
                        return ChainResult(
                            False,
                            records,
                            start_seq,
                            start_prev,
                            lineno,
                            f"line {lineno}: record missing chain fields inside the chained region",
                        )
                    continue  # leading legacy / unchained record
                if not started:
                    started = True
                    start_seq = expected_seq = rec["seq"]
                    start_prev = expected_prev = rec["prev"]
                    if rec["seq"] == 0 and rec["prev"] != _CHAIN_GENESIS:
                        return ChainResult(
                            False,
                            records,
                            start_seq,
                            start_prev,
                            lineno,
                            f"line {lineno}: seq 0 must anchor to genesis",
                        )
                if rec["seq"] != expected_seq:
                    return ChainResult(
                        False,
                        records,
                        start_seq,
                        start_prev,
                        lineno,
                        f"line {lineno}: expected seq {expected_seq}, found {rec['seq']}",
                    )
                if rec["prev"] != expected_prev:
                    return ChainResult(
                        False,
                        records,
                        start_seq,
                        start_prev,
                        lineno,
                        f"line {lineno}: prev does not match the previous record's chain",
                    )
                body = {k: v for k, v in rec.items() if k != "chain"}
                try:
                    computed = _chain_value(rec["prev"], body)
                except (RecursionError, OverflowError):
                    reason = f"line {lineno}: record too complex"
                    return ChainResult(False, records, start_seq, start_prev, lineno, reason)
                except UnicodeEncodeError:
                    lossy = _lossy_chain_value(rec["prev"], body) == rec["chain"]
                    return ChainResult(
                        False,
                        records,
                        start_seq,
                        start_prev,
                        lineno,
                        _surrogate_break(lineno, lossy),
                    )
                if computed != rec["chain"]:
                    return ChainResult(
                        False,
                        records,
                        start_seq,
                        start_prev,
                        lineno,
                        f"line {lineno}: record body does not match its chain hash (tampered)",
                    )
                records += 1
                expected_prev = rec["chain"]
                expected_seq += 1
    except OSError as exc:
        return ChainResult(False, records, start_seq, start_prev, None, f"read error: {exc}")

    if not started:
        return ChainResult(
            True, 0, None, None, None, "no chained records found (empty or unchained log)"
        )
    anchored = start_seq == 0 and start_prev == _CHAIN_GENESIS
    if anchored:
        reason = f"chain intact and genesis-anchored: {records} record(s) from seq 0"
    else:
        # Head-truncation or a mid-stream rotation segment; one file cannot
        # tell which. The fail-closed CLI rejects this unless the operator
        # asserts a rotation segment with `--segment`.
        reason = (
            f"chain internally consistent: {records} record(s) from seq {start_seq}, "
            f"but NOT genesis-anchored (leading records removed, or a mid-stream "
            f"rotation segment — verify the seam against the prior file)"
        )
    return ChainResult(True, records, start_seq, start_prev, None, reason, anchored=anchored)


class _AuditFileHandler(WatchedFileHandler):
    owner: weakref.ReferenceType[AuditLogger] | None = None
    _initial_open = True

    def _open(self) -> TextIOWrapper[Any]:
        # Validate the descriptor we will write, rather than chmodding a path
        # that may refer to a device or change between inspection and use.
        # O_NONBLOCK prevents an unsupported FIFO from hanging initialization
        # or a rotation reopen. It has no effect on regular files.
        fd = _open_regular_fd(self.baseFilename, os.O_APPEND | os.O_CREAT | os.O_WRONLY)
        try:
            # Existing append-only files can refuse chmod while still accepting
            # append writes. Preserve the existing best-effort hardening policy.
            if self._initial_open:
                with contextlib.suppress(OSError):
                    os.fchmod(fd, 0o600)
            stream = os.fdopen(fd, "a", encoding=self.encoding, errors=self.errors)
            self._initial_open = False
            return stream
        except BaseException:
            with contextlib.suppress(OSError):
                os.close(fd)
            raise

    def emit(self, record: logging.LogRecord) -> None:
        try:
            super().emit(record)
        except OSError:
            # WatchedFileHandler reopens before FileHandler's error handler.
            # Surface a rejected rotation target without breaking the tool call.
            self.handleError(record)

    def end_partial_line(self) -> None:
        """Write one newline to the log, ending a record an interrupted append left open.

        Goes through the same reopen check and stream as a record, so it lands in the
        file the next record is written to. Raises ``OSError`` if the write fails.
        """
        self.acquire()
        try:
            self.reopenIfNeeded()
            if self.stream is None:
                self.stream = self._open()
            self.stream.write("\n")
            self.stream.flush()
        finally:
            self.release()

    def handleError(self, record: logging.LogRecord) -> None:
        owner = self.owner() if self.owner is not None else None
        if owner is not None:
            owner.note_write_failure()
            owner.mark_degraded("audit write failed at runtime")
        super().handleError(record)


def _close_quietly(fd: int) -> None:
    with contextlib.suppress(OSError):
        os.close(fd)


class _CallFields(TypedDict):
    tool: str
    args: dict[str, Any]
    output: str
    exit_code: int | None
    tier: int
    request_id: NotRequired[str]
    client_id: NotRequired[str]
    denied: NotRequired[bool]
    action: NotRequired[str]
    content: NotRequired[Mapping[str, Any] | None]
    confirm_consumed: NotRequired[bool]


class AuditLogger:
    """Writes structured audit records. Construction never raises."""

    def __init__(
        self,
        path: str,
        also_stderr: bool = False,
        fmt: str = "jsonl",
        chain: bool = False,
        offload: bool = False,
    ) -> None:
        self.path = path
        self.degraded = False
        self.degraded_reason = ""
        self.format = fmt
        self.offload = offload
        # A completion signal only. Waiting calls stay on the server's event
        # loop and submit no work until the previous append finishes.
        self._last_append: asyncio.Future[None] | None = None
        # `_chain_lock` keeps seq monotonic and prev == previous chain when
        # another thread records (e.g. the seccomp-notify supervisor, ADR 0006).
        # `_lock_fd` does the same across relay processes sharing the log (ADR 0019).
        # Neither is taken when `chain` is off.
        self.chain = chain
        self._chain_lock = threading.Lock()
        self._lock_fd: int | None = None
        # Closes `_lock_fd` when this logger is closed or collected (ADR 0019).
        self._lock_closer: weakref.finalize[Any, Any] | None = None
        # True once the cross-process chain lock is held open (ADR 0019).
        self.chain_lock = False
        # Set when the last chained append did not reach the log. The next append then
        # keeps this process's anchor instead of re-reading the tail, so the lost record
        # stays a visible seam rather than being covered by another writer's records or
        # a rotation (ADR 0019).
        self._append_failed = False
        # (st_dev, st_ino, st_size) of the active log after this process's last
        # chained write; a different value means another writer or a rotation.
        self._seen: tuple[int, int, int] | None = None
        # True while the log is known to end with this process's last, complete record,
        # so the check for a partial last line (AU-5) can be skipped.
        self._ends_clean = False
        self._file_sink: _AuditFileHandler | None = None
        # Makes "first degraded reason wins" atomic across supervisor threads.
        self._degrade_lock = threading.Lock()
        self._seq = 0
        self._prev = _CHAIN_GENESIS

        # A named logger would share handlers with every other instance.
        # Keep routing and failure feedback local to this writer (ADR 0019).
        sink: logging.Handler
        try:
            target = Path(path).expanduser()
            target.parent.mkdir(parents=True, exist_ok=True)
            sink = _AuditFileHandler(str(target), encoding="utf-8", errors="backslashreplace")
            # The finalizer retains the handler, so its owner link must be weak.
            sink.owner = weakref.ref(self)
            weakref.finalize(self, sink.close)
            self._file_sink = sink
        except (OSError, ValueError, RuntimeError) as exc:  # invalid/unwritable path -> degrade
            self.degraded = True
            self.degraded_reason = str(exc)
            sink = logging.StreamHandler(sys.stderr)
        sink.setFormatter(logging.Formatter("%(message)s"))
        self._handlers: list[logging.Handler] = [sink]

        if also_stderr and not self.degraded:
            echo = logging.StreamHandler(sys.stderr)
            echo.setFormatter(logging.Formatter("AUDIT %(message)s"))
            self._handlers.append(echo)

        if self.chain and not self.degraded:
            self._open_chain_lock()
            with self._chain_lock, self._process_lock():
                # A partial last line is ended, if at all, by the first append.
                self._resume_chain()
                self._seen = self._stat_active()

    def _open_chain_lock(self) -> None:
        """Open the advisory lock that chained writers of this log share (ADR 0019).

        Every stdio client starts its own relay process, and all of them append
        to the same configured log. The lock is ``.<log name>.lock`` beside it,
        mode 0600, never followed through a symlink and only used when it is a
        regular file. The leading dot keeps it out of every ``audit.jsonl*`` match:
        rotated-sibling discovery, the evidence shipper and its verifier. If it
        cannot be opened the logger keeps the single-process behaviour:
        ``chain_lock`` stays False, which ``server_info`` reports, and concurrent
        writers would fork the chain as before. Never raises.
        """
        lock_path = Path(self.path).expanduser()
        lock_path = lock_path.with_name(f".{lock_path.name}.lock")
        flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
        try:
            fd = os.open(lock_path, flags, 0o600)
        except (OSError, ValueError):
            return
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError(errno.EINVAL, "audit chain lock is not a regular file")
        except OSError:
            with contextlib.suppress(OSError):
                os.close(fd)
            return
        self._lock_fd = fd
        self._lock_closer = weakref.finalize(self, _close_quietly, fd)
        self.chain_lock = True

    def close(self) -> None:
        """Release the cross-process chain lock descriptor. Idempotent.

        Collection releases it too, so a discarded logger (``--check-config``, tests,
        a rebuilt server) never leaks it; ``close`` only makes the release prompt.
        """
        closer, self._lock_closer = self._lock_closer, None
        with self._chain_lock:
            self._lock_fd = None
            self.chain_lock = False
        if closer is not None:
            closer()

    def note_write_failure(self) -> None:
        """Record that the chained append in progress did not reach the log."""
        self._append_failed = True

    @contextlib.contextmanager
    def _process_lock(self) -> Iterator[bool]:
        """Hold the cross-process chain lock, if there is one, for one append.

        Yields whether the lock is held. A failed ``flock`` writes the record
        anyway: audit must never break a caller, and the chain then behaves as it
        did with one writer.
        """
        fd = self._lock_fd
        locked = False
        if fd is not None:
            with contextlib.suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_EX)
                locked = True
        try:
            yield locked
        finally:
            if locked and fd is not None:
                with contextlib.suppress(OSError):
                    fcntl.flock(fd, fcntl.LOCK_UN)

    def _stat_active(self) -> tuple[int, int, int] | None:
        try:
            st = Path(self.path).expanduser().stat()
        except (OSError, ValueError):
            return None
        return (st.st_dev, st.st_ino, st.st_size)

    def _sync_chain(self, current: tuple[int, int, int] | None) -> None:
        """Pick up records another process appended since this one last wrote.

        Called under both locks before each chained append, with the active log's
        current ``(device, inode, size)``. If the active log is the file this
        process last wrote and has the size it left, nobody else wrote and the
        in-memory anchor is current. Otherwise the anchor is re-read from the tail
        exactly as at startup, and taken only if it moves the chain forward:
        another writer's records and a rotation (create or copytruncate) only add
        to it. A tail behind the in-memory anchor, or one that diverges from it at
        the same ``seq``, means records this process wrote are gone (the log was
        truncated, or a record was written in a copytruncate window); so does an
        unreadable tail in a file that shrank. The anchor then stays where it is,
        so the next record leaves a visible seam where the records went missing
        instead of reusing their ``seq`` values, and the logger is marked degraded
        (AU-3). A tail that is not a chained record leaves the anchor as it is.

        After a failed append it does nothing: the anchor already counts the lost
        record, and re-reading the tail would cover the gap with another writer's
        records or a rotated file's tail. The next record then breaks the chain
        where the loss happened, which ``--verify-audit`` reports.
        """
        if self._append_failed:
            return
        if current is not None and current == self._seen:
            return
        shrank = (
            current is not None
            and self._seen is not None
            and current[:2] == self._seen[:2]
            and current[2] < self._seen[2]
        )
        anchor = self._read_anchor()
        if anchor == (self._seq, self._prev):
            return
        if anchor is not None and anchor[0] > self._seq:
            self._seq, self._prev = anchor
            return
        if anchor is None and not shrank:
            return
        self.mark_degraded(
            "audit log truncated: records this process wrote are no longer in the log; "
            "the chain keeps its anchor, so verification shows the gap"
        )

    def _read_anchor(self) -> tuple[int, str] | None:
        """Return the ``(seq, prev)`` the next record continues from the log, if any.

        Reads the last on-disk record of the active log. If the active log is empty,
        as it is after logrotate creates a fresh file, the newest rotated sibling
        supplies it. A non-empty malformed active tail never falls back to older
        history: it gives no anchor, rather than masking possible corruption.

        The one exception is an interrupted append: a last line with no newline that
        does not parse. That is the fragment of a record a crash or a full disk cut
        short, and the anchor is the last complete record before it, so the next record
        continues the chain (the fragment stays in the log as one invalid line, which
        both verifiers report; AU-5). A last line that parses but lacks its newline
        is a complete record and is used as such. Never raises.
        """
        try:
            target = Path(self.path).expanduser()
            last, fragment, size = _active_tail(target)
            if fragment:
                try:
                    json.loads(fragment)
                except ValueError:
                    pass  # an interrupted append: continue from the record before it
                else:
                    last = fragment
            if not last and size == 0:
                rotated = _latest_rotated_path(target)
                if rotated is not None:
                    last = _tail_path(rotated, 1).strip()
            if not last:
                return None
            rec = json.loads(last)
            if _is_chained(rec):
                return int(rec["seq"]) + 1, str(rec["chain"])
        except Exception:  # noqa: BLE001 - a bad tail gives no anchor, never an error
            return None
        return None

    def _resume_chain(self) -> None:
        """Continue an existing chain across restarts and log rotation.

        Resumes from the anchor :meth:`_read_anchor` finds, so a restart does not
        reset the chain to genesis mid-stream. Best-effort: a missing / unchained /
        unparseable tail leaves the chain at genesis (seq 0). That produces a
        *visible seam* a verifier reports, never a silent gap. Construction of the
        audit logger must not fail.
        """
        anchor = self._read_anchor()
        if anchor is not None:
            self._seq, self._prev = anchor

    def _end_partial_line(self) -> None:
        """Terminate a partial last line before the next record is appended (AU-5).

        An append cut short (a crash, a full disk) leaves a record without its
        newline; the next record would be written onto it and both would be lost
        to a parser. A newline first keeps the fragment one invalid line. Called
        only under both chain locks, so the fragment cannot be another relay
        process's append in progress. Marks the logger degraded: a record is lost.
        """
        sink = self._file_sink
        if sink is None or not _ends_mid_line(Path(self.path).expanduser()):
            return
        self.mark_degraded(
            "audit log ended in a partial record (an interrupted append, or a write "
            "that was not the relay's); a newline was added so the next record starts "
            "on its own line"
        )
        with contextlib.suppress(OSError):
            sink.end_partial_line()

    @staticmethod
    def _call_entry(fields: _CallFields) -> dict[str, Any]:
        """Build the same output-free entry for synchronous and async callers.

        ``action`` is an optional, additive marker for a control-plane phase of
        a call (the Tier-3 confirmation broker sets ``confirm_plan`` on the
        challenge record and ``confirm_execute`` on the executed record; ADR
        0009). Like ``request_id``/``client_id`` it is written only when
        non-empty, so a default call (and the whole default-off configuration)
        produces a byte-identical record. ``content`` is the file binding of a
        confirmed Tier-3 call (bound paths with their SHA-256, unbound references
        with the reason; ADR 0020), written only when non-empty.
        ``confirm_consumed`` marks a call that used its Tier-3 confirmation token
        but never started (queue refusal, cancellation in the queue or during
        intent). It needs a new confirmation. Written only when true.
        """
        output = fields["output"]
        entry: dict[str, Any] = {
            "ts": now_iso(),
            "tool": fields["tool"],
            "tier": fields["tier"],
            "denied": fields.get("denied", False),
            "args": fields["args"],
            "output_sha256": sha256_hex(output),
            "output_len": len(output.encode("utf-8", "replace")),
            "exit_code": fields["exit_code"],
        }
        if request_id := fields.get("request_id"):
            entry["request_id"] = request_id
        if client_id := fields.get("client_id"):
            entry["client_id"] = client_id
        if action := fields.get("action"):
            entry["action"] = action
        if content := fields.get("content"):
            entry["content"] = dict(content)
        if fields.get("confirm_consumed"):
            entry["confirm_consumed"] = True
        return entry

    def record(self, **fields: Unpack[_CallFields]) -> None:
        """Append synchronously, including from resource and prompt worker threads."""
        self._emit(self._call_entry(fields))

    async def record_async(self, **fields: Unpack[_CallFields]) -> None:
        """Wait for this tool's append attempt, then propagate any cancellation."""
        if not self.offload:
            self.record(**fields)
            return

        # Reserve a turn without yielding. Only one append per logger may be
        # outstanding in the executor. A future carries no record or result.
        loop = asyncio.get_running_loop()
        previous = self._last_append
        self._last_append = finished = loop.create_future()
        cancelled: asyncio.CancelledError | None = None

        async def settle(pending: asyncio.Future[None]) -> None:
            nonlocal cancelled
            while not pending.done():
                try:
                    await asyncio.shield(pending)
                except asyncio.CancelledError as exc:
                    # A cancelled executor future also cancels the shield.
                    # Only a caller cancellation should cancel the tool.
                    caller = asyncio.current_task()
                    if not pending.cancelled() or (caller is not None and caller.cancelling()):
                        cancelled = exc
            if pending.cancelled():
                raise RuntimeError("audit worker stopped before append")
            pending.result()

        try:
            # AnyIO cancels at every checkpoint in a cancelled scope. Shield
            # that scope and handle direct (even repeated) Task.cancel above.
            with CancelScope(shield=True):
                if previous is not None:
                    await settle(previous)
                append = self._append_once(self._call_entry(fields))
                try:
                    # Do not let a new thread inherit the request context.
                    await settle(Context().run(loop.run_in_executor, None, append))
                except (RuntimeError, OSError):
                    self.mark_degraded("audit worker unavailable, writing synchronously")
                    append()
        finally:
            finished.set_result(None)
            if self._last_append is finished:
                self._last_append = None
        if cancelled is not None:
            raise cancelled
        await checkpoint_if_cancelled()

    def _append_once(self, entry: dict[str, Any]) -> Callable[[], None]:
        # Executor startup can fail after enqueueing. In that case the
        # synchronous fallback and a late worker must not both append.
        lock = threading.Lock()
        attempted = False

        def append_once() -> None:
            nonlocal attempted
            with lock:
                if not attempted:
                    attempted = True
                    # Also isolate the write from a reused thread's context.
                    Context().run(self._emit, entry)

        return append_once

    def mark_degraded(self, reason: str) -> None:
        """Flag the sink degraded after a runtime failure elsewhere (ADR 0006).

        Used for the gap the seccomp-notify supervisor reports when it fails open
        (the child ran unfiltered, so its syscalls are missing from the trail).
        Called from supervisor threads, so the check and both stores are one
        critical section. The first reason is kept, so a later gap never hides
        an earlier, more severe one such as a failed write.
        """
        with self._degrade_lock:
            if not self.degraded:
                self.degraded_reason = reason
                self.degraded = True

    def record_syscall(
        self,
        *,
        pid: int,
        syscall: str,
        nr: int,
        args: tuple[int, ...],
        request_id: str = "",
    ) -> None:
        """Append one syscall-notification observation (ADR 0006).

        A *passive* tier-0 event emitted by the seccomp-notify supervisor for
        a single allowed-to-continue syscall in a spawned child. It is an
        ADDITIONAL line in the same stream, never a replacement for the
        per-call record: it carries no output hash (there is no output) and
        records only scalar register arguments — never a dereferenced user
        buffer. The numeric array uses signed 64-bit two's-complement values
        so common SIEM integer mappings can ingest every kernel ``__u64``;
        the aligned hexadecimal array preserves the exact unsigned bits.
        Off-host parsers key on ``tool`` to route it.
        """
        signed_args, exact_hex_args = _syscall_arg_fields(args)
        entry: dict[str, Any] = {
            "ts": now_iso(),
            "tool": "syscall_notify",
            "tier": 0,
            "pid": pid,
            "syscall": syscall,
            "nr": nr,
            "syscall_args": signed_args,
            "syscall_args_hex": exact_hex_args,
        }
        if request_id:
            entry["request_id"] = request_id
        self._emit(entry)

    def record_syscall_overflow(self, *, pid: int, cap: int, request_id: str = "") -> None:
        """Append one ``syscall_notify_overflow`` marker (ADR 0006).

        Emitted once per tool call when the child crosses the per-call event
        cap. Beyond the cap the supervisor keeps answering CONTINUE (the child
        is never blocked) but stops emitting per-syscall events; this single
        line records that the cap was hit.
        """
        entry: dict[str, Any] = {
            "ts": now_iso(),
            "tool": "syscall_notify_overflow",
            "tier": 0,
            "pid": pid,
            "cap": cap,
        }
        if request_id:
            entry["request_id"] = request_id
        self._emit(entry)

    def _write(self, message: str) -> None:
        record = logging.LogRecord(
            "relay_shell.audit", logging.INFO, __file__, 0, message, (), None
        )
        for handler in self._handlers:
            handler.handle(record)

    def _emit(self, entry: dict[str, Any]) -> None:
        """Format + append one record, advancing the hash chain under lock.

        Shared by :meth:`record` and the syscall-event recorders. Audit must
        never break a caller, so failures mark the sink degraded. When chaining is on,
        the anchor advances once the line has been handed to the logging handler.
        ``logging`` swallows I/O errors from the handler itself (it reports them to
        stderr and returns), so a write that failed on disk still advances the anchor;
        the missing record then shows up as a ``seq`` gap that ``--verify-audit``
        reports, which is the intended tamper-evident outcome. The handler flags the
        failure, so the next append keeps that anchor even if another process wrote
        or the log rotated in between (:meth:`_sync_chain`). ``_chain_lock``
        serializes the seccomp-notify supervisor thread against the tool-call path
        inside one process; the ``flock`` on ``.<log name>.lock`` serializes relay
        processes sharing the log, and ``_sync_chain`` continues from a record
        another process appended (ADR 0019).
        """
        try:
            formatter = _FORMATTERS.get(self.format, _format_jsonl)
            # No lone surrogate reaches the log or the chain hash (AU-2).
            entry = _clean_record(entry)
            if self.chain:
                with self._chain_lock, self._process_lock() as locked:
                    current = self._stat_active()
                    unchanged = self._ends_clean and current is not None and current == self._seen
                    self._sync_chain(current)
                    if locked and not unchanged:
                        self._end_partial_line()
                    entry["seq"] = self._seq
                    entry["prev"] = self._prev
                    chain = _chain_value(self._prev, entry)
                    entry["chain"] = chain
                    # Preserve a previous write gap if formatting itself fails.
                    message = formatter(entry)
                    # The handler sets the flag again if this write fails.
                    self._append_failed = False
                    self._write(message)
                    self._seq += 1
                    self._prev = chain
                    self._ends_clean = not self._append_failed
                    self._seen = self._stat_active()
            else:
                self._write(formatter(entry))
        except Exception:  # noqa: BLE001 - audit failure must not break the call
            # A formatter can include record data in the exception. Report the
            # loss without echoing it to a health endpoint or the same sink.
            self.mark_degraded("audit record preparation or write failed at runtime")

    def tail(self, lines: int) -> str:
        """Return the last ``lines`` audit records as on-disk text lines.

        Records are returned in their original on-disk order (oldest first).
        The empty string is returned if the audit file does not exist, is
        empty, or cannot be read - this method must never raise; it is
        consumed by a read-only diagnostic tool and a failure here should
        not break the caller.

        Reading is opened on a fresh fd; the writer's append-only fd is
        untouched so this is safe to call concurrently with normal tool
        execution. ``WatchedFileHandler`` line-buffers each emit, so any
        record returned here is structurally complete.

        Implementation reads backward from end-of-file in 64 KiB chunks
        and stops as soon as it has ``lines + 1`` newlines (the +1
        catches a partial leading line), in time linear in the bytes read.
        It never reads more than :data:`TAIL_MAX_BYTES` (8 MiB): when the
        requested records do not fit, it returns the newest whole records
        that do, so fewer than ``lines``. Memory is bounded by that ceiling,
        not by file size, so the bounded-execution invariant holds even when
        the audit log has not rotated in a long time.
        """
        if lines <= 0:
            return ""
        # Broad except: any failure (odd OSError, ValueError from an embedded
        # NUL, decode error) must collapse to "" for the diagnostic tool.
        try:
            return _tail_path(Path(self.path).expanduser(), lines, TAIL_MAX_BYTES)
        except Exception:  # noqa: BLE001 - contract is "never raise"
            return ""
