"""Append-only, output-hashed audit trail.

One record per line: a JSON object by default, or CEF / LEEF
(``RELAY_SHELL_AUDIT_FORMAT``). The output *body* is never written - only its
SHA-256 and byte length - so the log is safe to ship off-host. Arguments are
redacted by the caller (see :mod:`relay_shell.redaction`) before they arrive here.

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

import contextlib
import errno
import fcntl
import gzip
import json
import logging
import os
import stat
import sys
import threading
import weakref
from collections import deque
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from io import TextIOWrapper
from logging.handlers import WatchedFileHandler
from pathlib import Path
from typing import Any

from .util import now_iso, sha256_hex

__all__ = ["AuditLogger", "ChainResult", "verify_chain"]


_U64_MASK = (1 << 64) - 1
_I64_SIGN_BIT = 1 << 63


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


def _tail_path(path: Path, lines: int) -> str:
    """Return the last non-empty lines from a plain or gzip-compressed file."""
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

        fh.seek(0, os.SEEK_END)
        size = fh.tell()
        if size == 0:
            return ""

        chunk_size = 8192
        data = b""
        offset = size
        while offset > 0 and data.count(b"\n") <= lines:
            read = min(chunk_size, offset)
            offset -= read
            fh.seek(offset)
            data = fh.read(read) + data

    text = data.decode("utf-8", errors="replace")
    text_records = [line for line in text.split("\n") if line.strip()]
    return "\n".join(text_records[-lines:])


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
    """
    canonical = json.dumps(
        entry_without_chain,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
        ensure_ascii=False,
    )
    return sha256_hex(prev + canonical)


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


def verify_chain(path: str) -> ChainResult:
    """Verify the hash chain of an audit ``jsonl`` file.

    Walks the file once, skipping any leading legacy (unchained) records,
    and verifies that from the first chained record to EOF the chain is
    internally consistent: each ``seq`` increments by one, each ``prev``
    equals the previous record's ``chain``, and each record's body
    recomputes to its stated ``chain``.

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
        with os.fdopen(
            _open_regular_fd(p, os.O_RDONLY), "r", encoding="utf-8", errors="replace"
        ) as fh:
            for lineno, raw in enumerate(fh, start=1):
                line = raw.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    if started:
                        return ChainResult(
                            False,
                            records,
                            start_seq,
                            start_prev,
                            lineno,
                            f"line {lineno}: invalid JSON inside the chained region",
                        )
                    continue
                if not _is_chained(rec):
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
                if _chain_value(rec["prev"], body) != rec["chain"]:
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
    owner: Any = None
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

    def handleError(self, record: logging.LogRecord) -> None:
        if self.owner is not None:
            self.owner.note_write_failure()
            self.owner.mark_degraded("audit write failed at runtime")
        super().handleError(record)


def _close_quietly(fd: int) -> None:
    with contextlib.suppress(OSError):
        os.close(fd)


class AuditLogger:
    """Writes structured audit records. Construction never raises."""

    def __init__(
        self,
        path: str,
        also_stderr: bool = False,
        fmt: str = "jsonl",
        chain: bool = False,
    ) -> None:
        self.path = path
        self.degraded = False
        self.degraded_reason = ""
        self.format = fmt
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
        # Makes "first degraded reason wins" atomic across supervisor threads.
        self._degrade_lock = threading.Lock()
        self._seq = 0
        self._prev = _CHAIN_GENESIS
        self._log = logging.getLogger("relay_shell.audit")
        self._log.setLevel(logging.INFO)
        self._log.propagate = False
        for handler in list(self._log.handlers):
            # Close before removing: re-initializing on the process-global
            # logger (--check-config, tests) otherwise leaks one fd per
            # construction until GC.
            with contextlib.suppress(Exception):
                handler.close()
            self._log.removeHandler(handler)

        sink: logging.Handler
        try:
            target = Path(path).expanduser()
            target.parent.mkdir(parents=True, exist_ok=True)
            sink = _AuditFileHandler(str(target), encoding="utf-8", errors="backslashreplace")
            sink.owner = self
        except (OSError, ValueError, RuntimeError) as exc:  # invalid/unwritable path -> degrade
            self.degraded = True
            self.degraded_reason = str(exc)
            sink = logging.StreamHandler(sys.stderr)
        sink.setFormatter(logging.Formatter("%(message)s"))
        self._log.addHandler(sink)

        if also_stderr and not self.degraded:
            echo = logging.StreamHandler(sys.stderr)
            echo.setFormatter(logging.Formatter("AUDIT %(message)s"))
            self._log.addHandler(echo)

        if self.chain and not self.degraded:
            self._open_chain_lock()
            with self._chain_lock, self._process_lock():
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
    def _process_lock(self) -> Iterator[None]:
        """Hold the cross-process chain lock, if there is one, for one append.

        A failed ``flock`` writes the record anyway: audit must never break a
        caller, and the chain then behaves as it did with one writer.
        """
        fd = self._lock_fd
        locked = False
        if fd is not None:
            with contextlib.suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_EX)
                locked = True
        try:
            yield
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

    def _sync_chain(self) -> None:
        """Pick up records another process appended since this one last wrote.

        Called under both locks before each chained append. If the active log is
        the file this process last wrote and has the size it left, nobody else
        wrote and the in-memory anchor is current. Otherwise (another writer, a
        rotation, a truncation) the anchor is re-read from the tail exactly as at
        startup; a tail that is not a chained record leaves the anchor as it is.

        After a failed append it does nothing: the anchor already counts the lost
        record, and re-reading the tail would cover the gap with another writer's
        records or a rotated file's tail. The next record then breaks the chain
        where the loss happened, which ``--verify-audit`` reports.
        """
        if self._append_failed:
            return
        current = self._stat_active()
        if current is not None and current == self._seen:
            return
        self._resume_chain()

    def _resume_chain(self) -> None:
        """Continue an existing chain across restarts and log rotation.

        Reads the last on-disk record and resumes from its ``seq`` + ``chain``
        so a restart does not reset the chain to genesis mid-stream. If the
        active log is empty, as it is after logrotate creates a fresh file,
        the newest rotated sibling supplies the anchor. A non-empty malformed
        active tail never falls back to older history: it starts a visible
        genesis seam rather than masking possible corruption.

        Best-effort: a missing / unchained / unparseable tail leaves the chain
        at genesis (seq 0). That produces a *visible seam* a verifier reports,
        never a silent gap. Construction of the audit logger must not fail.
        """
        with contextlib.suppress(Exception):
            target = Path(self.path).expanduser()
            last = _tail_path(target, 1).strip()
            if not last and target.stat().st_size == 0:
                rotated = _latest_rotated_path(target)
                if rotated is not None:
                    last = _tail_path(rotated, 1).strip()
            if not last:
                return
            rec = json.loads(last)
            if _is_chained(rec):
                self._seq = int(rec["seq"]) + 1
                self._prev = str(rec["chain"])

    def record(
        self,
        *,
        tool: str,
        args: dict[str, Any],
        output: str,
        exit_code: int | None,
        tier: int,
        request_id: str = "",
        client_id: str = "",
        denied: bool = False,
        action: str = "",
        content: Mapping[str, Any] | None = None,
    ) -> None:
        """Append one audit line. Best-effort; swallows its own errors.

        ``action`` is an optional, additive marker for a control-plane phase of
        a call (the Tier-3 confirmation broker sets ``confirm_plan`` on the
        challenge record and ``confirm_execute`` on the executed record; ADR
        0009). Like ``request_id``/``client_id`` it is written only when
        non-empty, so a default call (and the whole default-off configuration)
        produces a byte-identical record. ``content`` is the file binding of a
        confirmed Tier-3 call (bound paths with their SHA-256, unbound references
        with the reason; ADR 0020), written only when non-empty.
        """
        entry: dict[str, Any] = {
            "ts": now_iso(),
            "tool": tool,
            "tier": tier,
            "denied": denied,
            "args": args,
            "output_sha256": sha256_hex(output),
            "output_len": len(output.encode("utf-8", "replace")),
            "exit_code": exit_code,
        }
        if request_id:
            entry["request_id"] = request_id
        if client_id:
            entry["client_id"] = client_id
        if action:
            entry["action"] = action
        if content:
            entry["content"] = dict(content)
        self._emit(entry)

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

    def _emit(self, entry: dict[str, Any]) -> None:
        """Format + append one record, advancing the hash chain under lock.

        Shared by :meth:`record` and the syscall-event recorders. Audit must
        never break a caller, so all failure is swallowed. When chaining is on,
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
        with contextlib.suppress(Exception):
            formatter = _FORMATTERS.get(self.format, _format_jsonl)
            if self.chain:
                with self._chain_lock, self._process_lock():
                    self._sync_chain()
                    entry["seq"] = self._seq
                    entry["prev"] = self._prev
                    chain = _chain_value(self._prev, entry)
                    entry["chain"] = chain
                    # The handler sets the flag again if this write fails.
                    self._append_failed = False
                    self._log.info(formatter(entry))
                    self._seq += 1
                    self._prev = chain
                    self._seen = self._stat_active()
            else:
                self._log.info(formatter(entry))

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

        Implementation reads backward from end-of-file in 8 KiB chunks
        and stops as soon as it has ``lines + 1`` newlines (the +1
        catches a partial leading line). Worst-case memory is bounded
        by ``lines * record_size + chunk_size``, not by file size, so
        the bounded-execution invariant holds even when the audit log
        has not rotated in a long time.
        """
        if lines <= 0:
            return ""
        # Broad except: any failure (odd OSError, ValueError from an embedded
        # NUL, decode error) must collapse to "" for the diagnostic tool.
        try:
            return _tail_path(Path(self.path).expanduser(), lines)
        except Exception:  # noqa: BLE001 - contract is "never raise"
            return ""
