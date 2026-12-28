#!/usr/bin/env python3
"""Verify retained Relay Shell chains and emit an externally shippable anchor."""

from __future__ import annotations

import gzip
import hashlib
import json
import math
import os
import re
import stat
import sys
import zlib
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, NamedTuple

LOG_DIR = Path(os.environ.get("RELAY_AUDIT_LOG_DIR", "/var/log/relay-shell"))
APPROVALS = Path(
    os.environ.get("RELAY_AUDIT_APPROVALS", "/etc/relay-shell/audit-approved-resets.json")
)
EVIDENCE = LOG_DIR / "chain-verification.jsonl"
ANCHOR = LOG_DIR / "latest-anchor.json"
# Boundary records seen by earlier VALID runs. Once logrotate prunes the oldest
# segments the retained history no longer starts at genesis; it is still trustworthy
# when its first record continues a record this file proves was verified before.
CHECKPOINTS = LOG_DIR / "retained-checkpoints.json"
HEX64 = frozenset("0123456789abcdef")
MAX_RETAIN_SEGMENTS = 3660  # ten years of daily rotation


def _retain_segments() -> tuple[int, str | None]:
    """Rotated segments logrotate keeps (`rotate N`); head-pruning is only legitimate at N.

    A malformed or out-of-range value is an error (the run fails), never silently
    coerced: this setting decides whether a non-genesis history is trusted.
    """
    raw = os.environ.get("RELAY_AUDIT_RETAIN_SEGMENTS", "90").strip()
    try:
        value = int(raw)
    except ValueError:
        return 90, f"RELAY_AUDIT_RETAIN_SEGMENTS must be an integer, got {raw!r}"
    if not 1 <= value <= MAX_RETAIN_SEGMENTS:
        return 90, f"RELAY_AUDIT_RETAIN_SEGMENTS must be 1..{MAX_RETAIN_SEGMENTS}, got {value}"
    return value, None


RETAIN_SEGMENTS, RETAIN_ERROR = _retain_segments()
# Defensive bound on the checkpoint file: a full window needs one boundary per rotated
# segment plus the anchor of a pruned head.
MAX_CHECKPOINTS = max(512, 2 * RETAIN_SEGMENTS + 16)
GENESIS = "0" * 64
# The live, actively-appended segment. Rotated segments carry a numeric/date
# suffix (optionally `.gz`); only this one is written concurrently with the
# verifier, so only it can present a torn trailing record (EVID-1).
ACTIVE_LOG = "audit.jsonl"


def _canonical(row: dict[str, Any]) -> str:
    body = {key: value for key, value in row.items() if key != "chain"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def canonical_chain(previous: str, row: dict[str, Any]) -> str:
    """The record's chain hash (ADR 0007): strict UTF-8, so it binds the exact text.

    Raises ``UnicodeEncodeError`` for a record holding a lone surrogate, which
    relay-shell 0.6.0 and later never write; :func:`verify_segment` reports it.
    """
    return hashlib.sha256((previous + _canonical(row)).encode("utf-8")).hexdigest()


def lossy_chain(previous: str, row: dict[str, Any]) -> str:
    """The hash relay-shell before 0.6.0 wrote for a record with a lone surrogate.

    It encoded with ``errors="replace"`` (each lone surrogate as ``?``). Used only to
    tell such a legacy record from an edited one in the error message.
    """
    return hashlib.sha256((previous + _canonical(row)).encode("utf-8", "replace")).hexdigest()


def timestamp(value: object) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            return None
        return parsed.astimezone(UTC)
    except (TypeError, ValueError, OverflowError):
        return None


def normalized_timestamp(value: object) -> str | None:
    parsed = timestamp(value)
    return parsed.isoformat() if parsed else None


def _regular_fd(path: Path, flags: int = os.O_RDONLY) -> int:
    """Validate the opened file, including after a rename between discovery and open."""
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise OSError(f"{path.name} is not a regular file")
        if flags & os.O_WRONLY and info.st_nlink != 1:
            raise OSError(f"{path.name} is not a single-link output")
        return fd
    except BaseException:
        os.close(fd)
        raise


def lines(path: Path) -> Iterator[bytes]:
    # Raw lines, split on b"\n" only; verify_segment decodes each one strictly, so
    # a line that is not UTF-8 (corruption, or a torn multibyte in the live
    # segment's in-progress append) is one invalid line, not a read error that
    # abandons the rest of the segment (AU-2, EVID-1).
    with os.fdopen(_regular_fd(path), "rb") as handle:
        if path.suffix == ".gz":
            with gzip.GzipFile(fileobj=handle, mode="rb") as archive:
                yield from archive
        else:
            yield from handle


def chain_epoch(first: dict[str, Any]) -> str:
    material = f"relay-shell-genesis\0{first.get('ts', '')}\0{first.get('chain', '')}"
    # surrogatepass only matters for a forged record; a valid one encodes the same.
    return hashlib.sha256(material.encode("utf-8", "surrogatepass")).hexdigest()


def _read_ledger() -> bytes:
    with os.fdopen(_regular_fd(APPROVALS), "rb") as ledger:
        metadata = os.fstat(ledger.fileno())
        if metadata.st_uid != 0:
            raise ValueError("approval ledger must be owned by root")
        if metadata.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise ValueError("approval ledger must not be group- or world-writable")
        return ledger.read()


def _unique_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate JSON field")
    return fields


def _is_digest(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and set(value) <= HEX64


def _epoch_changes(entries: object) -> set[tuple[str, str]]:
    """Bind review to the remote tip being replaced and the new local genesis."""
    if not isinstance(entries, list):
        raise ValueError("approved_epoch_changes must be a list")
    changes: set[tuple[str, str]] = set()
    for index, entry in enumerate(entries):
        name = f"approved_epoch_changes[{index}]"
        if not isinstance(entry, dict):
            raise ValueError(f"{name} must be an object")
        remote_chain, local_epoch = entry.get("remote_chain"), entry.get("local_epoch")
        if not _is_digest(remote_chain) or not _is_digest(local_epoch):
            raise ValueError(f"{name} needs a 64-hex remote_chain and local_epoch")
        if normalized_timestamp(entry.get("approved_at")) is None:
            raise ValueError(f"{name}.approved_at must be timezone-aware")
        reason = entry.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError(f"{name}.reason must be non-empty")
        if (remote_chain, local_epoch) in changes:
            raise ValueError(f"duplicate {name}")
        changes.add((remote_chain, local_epoch))
    return changes


def load_approvals() -> tuple[
    dict[str, dict[str, str]],
    dict[tuple[int, str], dict[str, str]],
    set[tuple[str, str]],
    str | None,
    str | None,
]:
    """Return ``(approved_resets, approved_heads, epoch_changes, ledger_sha256, error)``.

    ``approved_heads`` is the root-reviewed bootstrap for a retained history that no
    longer starts at genesis: an exact ``(first_seq, prev)`` of the oldest retained
    record, for hosts that crossed the retention window before checkpoints existed.
    """
    try:
        raw = _read_ledger()
        document = json.loads(raw, object_pairs_hook=_unique_fields)
        if (
            not isinstance(document, dict)
            or type(document.get("version")) is not int
            or document["version"] != 1
        ):
            raise ValueError("approval ledger must be an object with version 1")
        entries = document.get("approved_resets")
        if not isinstance(entries, list):
            raise ValueError("approved_resets must be a list")

        approvals: dict[str, dict[str, str]] = {}
        for index, entry in enumerate(entries):
            if not isinstance(entry, dict):
                raise ValueError(f"approved_resets[{index}] must be an object")
            first_ts = normalized_timestamp(entry.get("first_ts"))
            approved_at = normalized_timestamp(entry.get("approved_at"))
            reason = entry.get("reason")
            if first_ts is None:
                raise ValueError(f"approved_resets[{index}].first_ts must be timezone-aware")
            if approved_at is None:
                raise ValueError(f"approved_resets[{index}].approved_at must be timezone-aware")
            if not isinstance(reason, str) or not reason.strip():
                raise ValueError(f"approved_resets[{index}].reason must be non-empty")
            if first_ts in approvals:
                raise ValueError(f"duplicate approved reset timestamp: {first_ts}")
            approvals[first_ts] = {
                "first_ts": first_ts,
                "approved_at": approved_at,
                "reason": reason.strip(),
            }

        heads: dict[tuple[int, str], dict[str, str]] = {}
        head_entries = document.get("approved_heads", [])
        if not isinstance(head_entries, list):
            raise ValueError("approved_heads must be a list")
        for index, entry in enumerate(head_entries):
            if not isinstance(entry, dict):
                raise ValueError(f"approved_heads[{index}] must be an object")
            first_seq = entry.get("first_seq")
            prev = entry.get("prev")
            approved_at = normalized_timestamp(entry.get("approved_at"))
            reason = entry.get("reason")
            if not isinstance(first_seq, int) or isinstance(first_seq, bool) or first_seq < 1:
                raise ValueError(f"approved_heads[{index}].first_seq must be an integer >= 1")
            if not _is_digest(prev):
                raise ValueError(f"approved_heads[{index}].prev must be 64 lowercase hex chars")
            if approved_at is None:
                raise ValueError(f"approved_heads[{index}].approved_at must be timezone-aware")
            if not isinstance(reason, str) or not reason.strip():
                raise ValueError(f"approved_heads[{index}].reason must be non-empty")
            if (first_seq, prev) in heads:
                raise ValueError(f"duplicate approved head: seq {first_seq} prev {prev}")
            epoch = entry.get("epoch")
            if epoch is not None and not _is_digest(epoch):
                raise ValueError(f"approved_heads[{index}].epoch must be 64 lowercase hex chars")
            heads[(first_seq, prev)] = {
                "approved_at": approved_at,
                "reason": reason.strip(),
                "epoch": epoch or "",
            }

        changes = _epoch_changes(document.get("approved_epoch_changes", []))
        digest = hashlib.sha256(raw).hexdigest()
        return approvals, heads, changes, digest, None
    except FileNotFoundError:
        return {}, {}, set(), None, None
    except (OSError, ValueError, RecursionError) as exc:
        return {}, {}, set(), None, f"invalid approval ledger {APPROVALS}: {exc}"


def load_checkpoints() -> tuple[dict[tuple[int, str], str | None], str | None]:
    """Read the checkpoint file. A missing file is empty; an unreadable one is empty
    too (head-pruned history then fails closed) and is reported as a warning."""
    try:
        with os.fdopen(_regular_fd(CHECKPOINTS), encoding="utf-8") as handle:
            document = json.load(handle)
        entries = document["checkpoints"]
        if document.get("version") != 1 or not isinstance(entries, list):
            raise ValueError("unsupported checkpoint file")
        found: dict[tuple[int, str], str | None] = {}
        for entry in entries:
            seq, chain, epoch = entry["seq"], entry["chain"], entry.get("epoch")
            if not isinstance(seq, int) or not isinstance(chain, str):
                raise ValueError("malformed checkpoint entry")
            found[(seq, chain)] = epoch if isinstance(epoch, str) else None
        return found, None
    except FileNotFoundError:
        return {}, None
    except (OSError, UnicodeError, ValueError, KeyError, TypeError) as exc:
        return {}, f"ignoring unreadable checkpoint file {CHECKPOINTS}: {exc}"


def _replace_document(path: Path, text: str) -> None:
    if path.is_symlink():
        raise OSError(f"{path.name} is a symbolic link")
    temporary = path.with_suffix(".tmp")
    # Validate before truncating. A prior interrupted write can leave this file.
    with os.fdopen(_regular_fd(temporary, os.O_CREAT | os.O_WRONLY), "w", encoding="utf-8") as out:
        os.fchmod(out.fileno(), 0o600)
        out.truncate(0)
        out.write(text)
    temporary.replace(path)


def save_checkpoints(entries: list[dict[str, Any]]) -> None:
    """Replace the checkpoint file with exactly the boundaries the next runs can need.

    ``entries`` holds the last record of every retained ROTATED segment plus, after a
    prune, the checkpoint that anchored this run. Nothing else is kept: the live
    segment's tail moves every run and is never a rotation boundary, and boundaries
    older than the retention window can no longer anchor anything. Merging every
    run's tail into a count-capped list evicted the oldest boundaries first, which
    are exactly the ones the next prune needs (EVID-2).
    """
    unique: dict[tuple[int, str], dict[str, Any]] = {}
    for entry in entries:
        unique[(entry["seq"], entry["chain"])] = entry
    kept = list(unique.values())
    if len(kept) > MAX_CHECKPOINTS:
        # Defensive bound only; a full window is far below it. Keep the newest
        # boundaries but never drop the anchor (always first in ``entries``).
        kept = kept[:1] + kept[1:][-(MAX_CHECKPOINTS - 1) :]
    _replace_document(CHECKPOINTS, json.dumps({"version": 1, "checkpoints": kept}, indent=1) + "\n")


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


def _unfinished_token(exc: UnicodeDecodeError | json.JSONDecodeError) -> bool:
    """A read concurrent with an append can end between tokens or inside one."""
    if isinstance(exc, UnicodeDecodeError):
        return exc.reason == "unexpected end of data"
    if exc.pos == len(exc.doc) or exc.msg.startswith("Unterminated string"):
        return True
    suffix = exc.doc[exc.pos :]
    if exc.msg == "Expecting value":
        return suffix == "-" or any(word.startswith(suffix) for word in ("true", "false", "null"))
    if exc.msg.startswith("Invalid \\u"):
        return re.fullmatch("u[0-9a-fA-F]{0,4}", suffix) is not None
    # A number can end just before its decimal places or exponent digits.
    return suffix in (".", "e", "e+", "e-", "E", "E+", "E-") and exc.doc[exc.pos - 1].isdigit()


class _Segment(NamedTuple):
    path: Path
    first: dict[str, Any]
    last: dict[str, Any]
    count: int
    legacy_line: int | None


def verify_segment(path: Path) -> tuple[_Segment | None, bool, list[str]]:
    """Verify one segment in isolation (order-independent).

    A legacy prefix can only be judged once the segments are ordered. Intra-segment checks
    (chain-hash recompute, ``seq`` monotonicity, ``prev`` linkage) do not depend
    on cross-segment ordering, so they run here per file. Only an unfinished
    final record in the live file can be a concurrent append (EVID-1).

    Every problem is reported per line and the walk goes on (AU-2): a record whose
    hash cannot be computed (a lone surrogate) or a line that is not UTF-8 never
    abandons the rest of the segment. An invalid line is reported once: the next
    record's ``seq`` and ``prev`` are not checked against the record before it,
    since an interrupted append that left the line also lost that record (AU-5).
    """
    first: dict[str, Any] | None = None
    last: dict[str, Any] | None = None
    count = 0
    errors: list[str] = []
    is_active = path.name == ACTIVE_LOG
    legacy_line: int | None = None
    torn_tail = False
    # True after an invalid line: the next record's linkage is not checked.
    after_invalid = False
    try:
        for line_number, raw in enumerate(lines(path), 1):
            if not raw.strip(b" \t\r\n"):
                continue
            try:
                row = _parse_record(raw)
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                # Only the last line from the binary iterator can lack a newline.
                if (
                    is_active
                    and not raw.endswith(b"\n")
                    and raw.lstrip().startswith(b"{")
                    and _unfinished_token(exc)
                ):
                    torn_tail = True
                    continue
                problem = "invalid UTF-8" if isinstance(exc, UnicodeDecodeError) else "invalid JSON"
                errors.append(f"{path.name}:{line_number}: {problem}")
                after_invalid = True
                continue
            except (ValueError, RecursionError, OverflowError):
                # Structural errors and parser limits cannot be cured by appending bytes.
                errors.append(f"{path.name}:{line_number}: invalid audit record")
                after_invalid = True
                continue
            if "seq" not in row:
                if first is not None:
                    errors.append(f"{path.name}:{line_number}: unchained record in chained region")
                elif legacy_line is None:
                    legacy_line = line_number
                continue
            try:
                hash_matches = canonical_chain(row["prev"], row) == row["chain"]
            except (RecursionError, OverflowError):
                errors.append(f"{path.name}:{line_number}: record too complex")
                after_invalid = True
                continue
            except UnicodeEncodeError:
                if lossy_chain(row["prev"], row) == row["chain"]:
                    detail = (
                        "relay-shell before 0.6.0 wrote it and hashed it lossily, so its "
                        "chain hash cannot bind its exact text"
                    )
                else:
                    detail = "its chain hash does not match even the lossy pre-0.6.0 form"
                errors.append(
                    f"{path.name}:{line_number}: record contains a lone surrogate; {detail}"
                )
            else:
                if not hash_matches:
                    errors.append(f"{path.name}:{line_number}: chain hash mismatch")
            if last is not None and not after_invalid:
                if row["seq"] != last["seq"] + 1:
                    errors.append(
                        f"{path.name}:{line_number}: sequence {row['seq']} follows {last['seq']}"
                    )
                if row["prev"] != last["chain"]:
                    errors.append(f"{path.name}:{line_number}: previous hash mismatch")
            first = first or row
            last = row
            count += 1
            after_invalid = False
    except (OSError, EOFError, zlib.error) as exc:
        errors.append(f"{path.name}: read error: {exc}")
    # A newly rotated live file can be empty or still receiving its first append.
    # A whole unchained archive has no trustworthy position in the sequence.
    if first is None or last is None:
        if not errors and (not is_active or legacy_line is not None):
            errors.append(f"{path.name}: no chained audit records in segment")
        return None, torn_tail, errors
    return _Segment(path, first, last, count, legacy_line), torn_tail, errors


def main() -> int:
    approvals, approved_heads, _, approval_digest, approval_error = load_approvals()
    checkpoints, checkpoint_warning = load_checkpoints()
    errors: list[str] = []
    if approval_error:
        errors.append(approval_error)
    if RETAIN_ERROR:
        errors.append(RETAIN_ERROR)
    if checkpoint_warning:
        print(checkpoint_warning, file=sys.stderr)

    # Phase 1: verify each segment independently. Ordering is deferred to phase 2
    # so that file-discovery order (and thus filesystem mtime) never affects the
    # cross-segment seam decisions.
    verified: list[_Segment] = []
    torn_tails = 0
    for path in LOG_DIR.glob("audit.jsonl*"):
        checked, torn_tail, seg_errors = verify_segment(path)
        errors.extend(seg_errors)
        if torn_tail:
            torn_tails += 1
        if checked is not None:
            verified.append(checked)

    # Phase 2: order segments by the first record's timestamp — the
    # chain-authoritative chronological order — NOT by filesystem mtime, which
    # logrotate `delaycompress` inverts when it rewrites a rotated segment's mtime
    # at compression time (EVID-1). Records are written in time order, so within
    # an epoch `first_ts` rises with `seq`; across an approved genesis reset it
    # keeps epochs in chronological order where `first_seq` alone (0 again) cannot.
    # `first_seq` then the file name are stable tiebreakers for determinism.
    def _order_key(segment: _Segment) -> tuple[str, int, str]:
        ts = normalized_timestamp(segment.first.get("ts")) or ""
        return (ts, int(segment.first["seq"]), segment.path.name)

    verified.sort(key=_order_key)

    segments: list[dict[str, Any]] = []
    total = 0
    previous_last: dict[str, Any] | None = None
    used_approvals: set[str] = set()
    latest_epoch: str | None = None
    rotated_count = sum(1 for segment in verified if segment.path.name != ACTIVE_LOG)
    pruned_head: str | None = None
    # The checkpoint that anchored a pruned head this run. It must survive the
    # rewrite: every run until the next prune needs it again.
    anchor_checkpoint: dict[str, Any] | None = None
    fresh_checkpoints: list[dict[str, Any]] = []

    for path, first, last, count, prefix in verified:
        if prefix is not None and (previous_last is not None or first["seq"] != 0):
            errors.append(f"{path.name}:{prefix}: unchained record in chained region")

        if previous_last is None:
            if first["seq"] != 0 or first["prev"] != GENESIS:
                head = (first["seq"], first["prev"])
                before = (first["seq"] - 1, first["prev"])
                if head in approved_heads:
                    pruned_head = "approved"
                    # The chain epoch cannot be recomputed from a pruned history; the
                    # reviewed ledger entry may carry it (from the last anchor).
                    latest_epoch = approved_heads[head]["epoch"] or None
                elif before in checkpoints and rotated_count >= RETAIN_SEGMENTS:
                    # Logrotate pruned older segments: the oldest retained record
                    # continues one a previous valid run verified, and the full
                    # retention window is still present (deleting one more segment
                    # drops the count below it and fails here).
                    pruned_head = "checkpoint"
                    latest_epoch = checkpoints[before]
                    anchor_checkpoint = {
                        "seq": before[0],
                        "chain": before[1],
                        "epoch": checkpoints[before],
                    }
                else:
                    errors.append(
                        f"{path.name}: retained history is not genesis-anchored and does "
                        f"not continue a verified checkpoint (first seq {first['seq']}, "
                        f"prev {first['prev']}; {rotated_count} rotated segments retained, "
                        f"{RETAIN_SEGMENTS} required). If this host rotated before "
                        "checkpoints existed, review the evidence and add an approved_heads "
                        "entry for exactly this seq and prev"
                    )
        elif first["seq"] == previous_last["seq"] + 1 and first["prev"] == previous_last["chain"]:
            pass
        elif first["seq"] == 0 and first["prev"] == GENESIS:
            reset_time = normalized_timestamp(first.get("ts"))
            if reset_time in approvals and reset_time not in used_approvals:
                used_approvals.add(reset_time)
            else:
                errors.append(
                    f"{path.name}: unapproved genesis reset at {first.get('ts', 'unknown')}"
                )
        else:
            errors.append(f"{path.name}: broken rotation seam after seq {previous_last['seq']}")
        if first["seq"] == 0 and first["prev"] == GENESIS:
            latest_epoch = chain_epoch(first)

        segments.append(
            {
                "file": path.name,
                "records": count,
                "first_seq": first["seq"],
                "last_seq": last["seq"],
                "first_ts": first.get("ts"),
                "last_ts": last.get("ts"),
                "chain_epoch": latest_epoch,
            }
        )
        total += count
        previous_last = last
        if path.name != ACTIVE_LOG:
            # Only a rotated segment's last record is a boundary a later prune can
            # need; the live tail changes every run (EVID-2).
            fresh_checkpoints.append(
                {
                    "seq": last["seq"],
                    "chain": last["chain"],
                    "epoch": latest_epoch,
                    "ts": last.get("ts"),
                }
            )

    if not segments:
        errors.append("no chained audit records found")

    LOG_DIR.mkdir(mode=0o755, parents=True, exist_ok=True)
    if not errors:
        # Persist the boundary records BEFORE declaring the run valid: a run that cannot
        # record them would publish a valid anchor and then stall for good once logrotate
        # removes the genesis segment, so it must fail loudly now.
        try:
            save_checkpoints(([anchor_checkpoint] if anchor_checkpoint else []) + fresh_checkpoints)
        except OSError as exc:
            errors.append(f"could not write {CHECKPOINTS}: {exc}")

    now = datetime.now(UTC).isoformat()
    valid = not errors
    anchor = {
        "evidence_type": "relay_shell_audit_anchor",
        "generated_at": now,
        "valid": valid,
        "records": total,
        "segments": len(segments),
        "approval_policy": "exact_timestamp",
        "approval_ledger_sha256": approval_digest,
        "approved_historic_resets": len(used_approvals),
        "retention_pruned_head": pruned_head,
        "first_retained_seq": segments[0]["first_seq"] if segments else None,
        "latest_seq": previous_last.get("seq") if previous_last else None,
        "latest_epoch": latest_epoch,
        "latest_chain": previous_last.get("chain") if previous_last else None,
        "latest_record_ts": previous_last.get("ts") if previous_last else None,
    }
    evidence = {
        **anchor,
        "evidence_type": "relay_shell_chain_verification",
        "errors": errors[:50],
        "torn_tails": torn_tails,
        "approved_reset_timestamps": sorted(used_approvals),
        "segment_summary": segments,
    }

    try:
        flags = os.O_CREAT | os.O_WRONLY | os.O_APPEND
        with os.fdopen(_regular_fd(EVIDENCE, flags), "a", encoding="utf-8") as handle:
            os.fchmod(handle.fileno(), 0o600)
            handle.write(json.dumps(evidence, separators=(",", ":")) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        _replace_document(ANCHOR, json.dumps(anchor, indent=2) + "\n")
    except OSError as exc:
        print(f"could not write verification evidence: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(anchor, separators=(",", ":")))
    for error in errors[:50]:
        print(error, file=sys.stderr)
    return 0 if valid else 1


MAX_ANCHOR_BYTES = 65536  # an anchor is a few hundred bytes; bound what a remote can feed us


def _read_anchor(path: Path, side: str) -> dict[str, Any]:
    with os.fdopen(_regular_fd(path), "rb") as handle:
        raw = handle.read(MAX_ANCHOR_BYTES + 1)
    if len(raw) > MAX_ANCHOR_BYTES:
        raise ValueError(f"{side} anchor exceeds {MAX_ANCHOR_BYTES} bytes")
    anchor = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_fields)
    if not isinstance(anchor, dict) or anchor.get("valid") is not True:
        raise ValueError(f"{side} anchor is not marked valid")
    seq = anchor.get("latest_seq")
    if type(seq) is not int or seq < 0:
        raise ValueError(f"{side} anchor has no valid latest_seq")
    if not _is_digest(anchor.get("latest_chain")):
        raise ValueError(f"{side} anchor has no valid latest_chain")
    if "latest_epoch" not in anchor or (
        anchor["latest_epoch"] is not None and not _is_digest(anchor["latest_epoch"])
    ):
        raise ValueError(f"{side} anchor has no valid latest_epoch")
    return anchor


def compare_remote_anchor(remote_path: str) -> tuple[int, str]:
    """Refuse to publish an anchor that is older than, or has diverged from, the remote one.

    The sync is a mirror, so a locally rewritten chain that still verifies would overwrite
    the off-host copy and erase the evidence of the rewrite (A14-D9). Within one chain epoch
    the sequence only grows: a smaller ``latest_seq`` is a rollback, and the same
    ``latest_seq`` with a different ``latest_chain`` is a fork. Replacing another epoch
    requires a separate review, even if the local chain starts at genesis (A24-E1).
    Return 0 to publish, 4 on rollback, fork or unapproved replacement and 2 on
    unreadable or invalid evidence.
    """
    try:
        remote = _read_anchor(Path(remote_path), "remote")
        local = _read_anchor(ANCHOR, "local")
    except (OSError, ValueError, RecursionError) as exc:
        return 2, f"cannot compare anchors: {exc}"
    if remote["latest_epoch"] != local["latest_epoch"]:
        _, _, changes, digest, error = load_approvals()
        if error:
            return 2, error
        if digest != local.get("approval_ledger_sha256"):
            return 4, "approval ledger changed since verification: refusing to publish"
        if (remote["latest_chain"], local["latest_epoch"]) not in changes:
            return 4, "no matching approved_epoch_changes entry: refusing to publish"
        return 0, "approved epoch change from the reviewed remote anchor"
    r_seq, l_seq = remote["latest_seq"], local["latest_seq"]
    if l_seq < r_seq:
        return (
            4,
            f"local latest_seq {l_seq} is behind the remote anchor's {r_seq}: refusing to publish",
        )
    if l_seq == r_seq and remote.get("latest_chain") != local.get("latest_chain"):
        return 4, f"local and remote chains diverge at seq {l_seq}: refusing to publish"
    return 0, f"local anchor (seq {l_seq}) is not behind the remote anchor (seq {r_seq})"


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--check-remote-anchor":
        _code, _message = compare_remote_anchor(sys.argv[2])
        print(_message, file=sys.stderr if _code else sys.stdout)
        raise SystemExit(_code)
    raise SystemExit(main())
