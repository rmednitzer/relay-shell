# ADR 0019: Several relay processes can share one chained audit log

- Status: Accepted
- Date: 2026-12-14

## Context

ADR 0007 added an opt-in hash chain (`RELAY_SHELL_AUDIT_CHAIN=true`): each record carries
`seq`, `prev` and `chain`, and `relay-shell --verify-audit` and the off-host evidence verifier
recompute it. Each `AuditLogger` kept the anchor (`seq`, `prev`) in memory, read it from the
log's last record at startup, and advanced it under a thread lock. The documentation said so:
one relay process owns one chained log, and a second writer forks the chain.

That assumption does not hold for the stdio transport. Every stdio MCP client starts its own
relay-shell process, and they all append to the configured `RELAY_SHELL_AUDIT_PATH`. Two
clients open at once (an editor and a desktop app, or two terminals) each kept their own
anchor, so their records interleaved with duplicate `seq` values and `prev` links to records
the other process never saw. Verification then reported a break that was not tampering, and
an operator learns to ignore chain breaks, which defeats the chain. A reproduction with four
writers of 150 records each produced `seq` values `0, 0, 1, 1, ...` on the old code.

A common pattern for chained audit logs in MCP control planes is a writer that takes an
exclusive file lock around each append, checks that its anchor still matches the log's tail,
and continues from the tail when another writer appended, so a log with several writers stays
one chain.

## Decision

1. **Chained writers serialize on an advisory lock beside the log.** With the chain on, the
   logger opens `.<log name>.lock` in the log's directory (`.audit.jsonl.lock` by default):
   created with mode 0600, opened with `O_NOFOLLOW`, used only if it is a regular file. Each
   chained append holds `flock(LOCK_EX)` on it, inside the existing thread lock, so the order
   is always thread lock, then file lock.
2. **Each append continues from the log, not from memory.** Under the lock, the logger compares
   the active log's `(device, inode, size)` with the values it recorded after its own last
   write. If they match, nobody else wrote and the in-memory anchor is current. If not (another
   process appended, or the file was rotated or truncated), it re-reads the anchor from the tail
   with the same rules as at startup: the newest rotated sibling when the active file is empty,
   and no fallback past a malformed non-empty tail. The one exception is the append after a
   write that failed: the in-memory anchor already counts the lost record, so it is kept, and
   that append breaks the chain where the record went missing instead of continuing another
   writer's records or a rotated file's tail over the gap.
3. **The lock file's name never matches `audit.jsonl*`.** The leading dot keeps it out of
   rotated-sibling discovery, the evidence shipper's `--include='audit.jsonl*'` and the
   verifier's `glob("audit.jsonl*")`.
4. **Failure to lock is not fatal.** If the lock file cannot be opened (an unwritable
   directory, a symlink or a non-regular file at that path), the logger keeps the previous
   single-process behaviour and `server_info.audit.chain_lock` is `false`. If `flock` fails for
   one append, the record is written anyway. Audit never breaks a tool call (ADR 0007).
5. **Unchained logs are unchanged.** Without the chain no lock file is created and no lock is
   taken; the record format stays byte-identical in both modes.
6. **The lock descriptor belongs to its logger.** It is closed by `AuditLogger.close()` or when
   the logger is collected, so a process that builds several loggers (`--check-config`, tests,
   a rebuilt server) holds one descriptor, not one per logger.

## Consequences

- Several stdio clients, or a stdio client next to the HTTP service, can share one chained log
  and `--verify-audit` passes on it.
- A chained append costs one `flock`/unlock pair and two `stat` calls more: on the test machine
  about 36 µs per record instead of 17 µs. Unchained logging is unaffected.
- Appends of chained processes now wait for each other. A writer holds the lock only for one
  formatted line and its write; the kernel releases it if the process dies.
- The service needs to create one more file in the audit directory. The shipped installer makes
  the directory owned by the service user, so it can; `server_info.audit.chain_lock` shows when
  it could not.
- The lock is advisory. Only relay-shell processes take it; anything else appending to the log
  (another tool, an operator's `echo`) still breaks the chain, which is the point of the chain.
- Processes sharing a log must agree on `RELAY_SHELL_AUDIT_CHAIN` and `RELAY_SHELL_AUDIT_FORMAT`.
  An unchained writer's lines end the chain, as before.

## STPA

Controlled process: the audit trail's integrity evidence. Controllers: each relay process's
`AuditLogger`. Feedback: `--verify-audit`, the evidence verifier and `server_info.audit`.

- **Losses.** L-1: tampering with the audit trail goes unnoticed. L-2: the audit trail is
  unusable as evidence for an incident.
- **Hazards.** H-1: legitimate operation produces chain breaks, so real breaks are dismissed as
  noise (→ L-1). H-2: an audit write blocks or fails because of the coordination (→ L-2).
  H-3: a record that was never written leaves no trace in the chain (→ L-1).
- **Unsafe control actions.**
  - UCA-1 (provided unsafely): a process appends a record linked to a stale anchor while
    another process has appended (H-1).
  - UCA-2 (too late / too long): a process waits indefinitely for the lock, stalling tool
    calls (H-2).
  - UCA-3 (provided unsafely): the lock file is taken for a log segment and shipped or
    verified as one (H-1).
  - UCA-4 (provided unsafely): the logger follows a planted symlink at the lock path and
    creates or locks a file elsewhere (H-2).
  - UCA-5 (provided unsafely): after a failed append, the next append re-reads the anchor
    from a tail another writer or a rotation produced, so the chain closes over the lost
    record (H-3).
  - UCA-6 (not provided): every discarded logger keeps its lock descriptor open until the
    process runs out of descriptors and audit writes fail (H-2).
- **Constraints.**
  - SC-1 (UCA-1): every chained append happens under the file lock and after `_sync_chain`.
    Verified by `tests/test_audit_chain_processes.py::test_concurrent_processes_keep_one_chain`
    (four processes, 600 records, one genesis-anchored chain, repeated runs) and
    `test_a_restarted_process_continues_another_writers_chain`, and across rotation by
    `test_rotation_between_writers_keeps_the_chain_continuous` (create and copytruncate).
  - SC-2 (UCA-2): the lock is held only around one formatted write; the kernel releases it when a
    holder dies; a failed `flock` writes anyway. Lock failure is covered by
    `test_unopenable_lock_keeps_logging`.
  - SC-3 (UCA-3): the lock file name starts with a dot. Verified by
    `test_lock_file_never_matches_the_audit_glob`.
  - SC-4 (UCA-4): `O_NOFOLLOW` and a regular-file check. Verified by
    `test_symlinked_lock_is_not_followed` and `test_lock_file_is_private_and_beside_the_log`.
  - SC-5 (UCA-5): the handler flags a failed write and the next append keeps the in-memory
    anchor. Verified by `test_failed_append_is_not_covered_by_another_writer`,
    `test_failed_append_is_not_covered_by_a_rotation` and
    `test_chain_resyncs_again_after_a_successful_append`.
  - SC-6 (UCA-6): a finalizer and `close()` release the descriptor. Verified by
    `test_discarded_loggers_release_the_lock_descriptor` and
    `test_close_releases_the_lock_descriptor`.
- **Causal scenarios.** CS-1: an operator runs two MCP clients against one host; both start
  relay-shell over stdio with the chain on; their interleaved records fork the chain, and the
  weekly verification report shows a break that is ignored, as is the next one, which is real
  (UCA-1, prevented by SC-1). CS-2: a process is killed while holding the lock; the kernel
  drops the lock with the process and the next writer continues (UCA-2, prevented by SC-2).
- **Residuals.** A process that is stopped (`SIGSTOP`, a debugger) while holding the lock
  stalls the other processes' chained appends until it continues. An unchained writer, or any
  non-relay writer, still breaks the chain.

## Alternatives considered

- **One audit file per process.** Avoids coordination, but splits one host's trail into many
  files that the shipper, verifier and an investigator must merge, and loses one ordering.
- **Lock the log file itself.** The file is reopened on rotation and may carry `chattr +a`;
  a separate, stable lock file avoids both.
- **A cursor file recording the anchor.** The log's own tail already is the anchor and is read
  at startup; a second source of truth adds a way to disagree.
- **Refuse to start when another process holds the log.** It would break the stdio model,
  which starts one process per client, and add a refusal (ADR 0013).
