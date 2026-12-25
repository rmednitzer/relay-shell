# ADR 0019: Several relay processes can share one chained audit log

- Status: Accepted
- Date: 2026-12-14
- Note (2026-12-24): Each live logger owns its handlers.
- Note (2026-12-24): Optional offloading of tool audit appends (PERF-1).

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
   *Amended 2026-12-15 (AU-3):* the re-read anchor is taken only if it moves the chain
   forward. Another writer and a rotation (create or copytruncate) only add records, so their
   tail is ahead of, or equal to, the in-memory anchor. A tail behind it, one that diverges
   from it at the same `seq`, or an unreadable tail in a file whose inode is unchanged but
   which is now smaller than this process left it, means records it wrote are gone: the log
   was truncated, or a record landed between logrotate's copy and its truncate. The logger
   then keeps its anchor, so its next record leaves a seam where they went missing instead
   of reusing their `seq` values, and marks the sink degraded (`audit log truncated`). A
   truncation followed by `seq` values that continue the lost records made both verifiers
   pass before.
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
    - UCA-7 (provided unsafely, 2026-12-15): after the log was truncated, or lost a record in a
      copytruncate window, the next append re-reads the anchor from the shorter tail and
      reuses the lost records' `seq` values, so the chain verifies without them (H-3).
    - UCA-8 (provided unsafely, 2026-12-15): an append is written onto the partial last line
      an interrupted append left, so both records are lost to a parser and a restart begins a
      genesis seam that cannot be approved (H-1, H-3). When the torn append was the first
      record of a fresh log, the repair has no complete record to continue from and the next
      record starts at genesis after the fragment; a verifier that skips the fragment as
      legacy history passes the log as complete (H-3).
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
    - SC-7 (UCA-7): `_sync_chain` never moves the anchor backwards or onto a diverging tail,
      and marks the sink degraded when it keeps it. Verified in
      `tests/test_audit_integrity.py` by `test_truncation_under_a_running_logger_leaves_a_seam`,
      `test_truncation_to_empty_without_a_rotated_file_leaves_a_seam` and
      `test_a_record_lost_in_a_copytruncate_window_leaves_a_seam`, and off-host by
      `tests/test_evidence_deploy.py::test_verifier_rejects_a_record_lost_in_a_copytruncate_window`.
      Writers and rotation are unaffected: `test_other_writers_and_rotation_do_not_degrade`,
      `test_a_clean_copytruncate_continues_and_does_not_degrade` and the SC-1 tests.
    - SC-8 (UCA-8): under both locks, an append first ends a partial last line with a newline
      and marks the sink degraded; a restart continues from the last complete record before
      such a fragment (ADR 0007, "Lone surrogates, truncation and torn appends"). Both
      verifiers report a line that is not JSON wherever it is, before the first chained record
      too, so a fragment with no complete record before it still fails verification. Verified
      by `test_a_torn_append_is_terminated_after_a_restart`,
      `test_a_torn_append_in_a_running_logger_stays_one_invalid_line`,
      `test_a_complete_last_record_without_a_newline_is_continued`,
      `test_a_torn_first_append_is_reported_by_both_verifiers` and
      `tests/test_evidence_deploy.py::test_verifier_reports_a_torn_line_once`.
- **Causal scenarios.** CS-1: an operator runs two MCP clients against one host; both start
  relay-shell over stdio with the chain on; their interleaved records fork the chain, and the
  weekly verification report shows a break that is ignored, as is the next one, which is real
  (UCA-1, prevented by SC-1). CS-2: a process is killed while holding the lock; the kernel
  drops the lock with the process and the next writer continues (UCA-2, prevented by SC-2).
- **Residuals.** A process that is stopped (`SIGSTOP`, a debugger) while holding the lock
  stalls the other processes' chained appends until it continues. An unchained writer, or any
  non-relay writer, still breaks the chain. SC-7 protects the records a running process
  knows about: a truncation while no relay process runs, or one a process that never wrote
  to the log cannot see, is still caught only by the off-host copy (ADR 0007). A torn line or
  a truncation seam fails every evidence run until logrotate prunes its segment; there is no
  ledger entry that approves it.

## Alternatives considered

- **One audit file per process.** Avoids coordination, but splits one host's trail into many
  files that the shipper, verifier and an investigator must merge, and loses one ordering.
- **Lock the log file itself.** The file is reopened on rotation and may carry `chattr +a`;
  a separate, stable lock file avoids both.
- **A cursor file recording the anchor.** The log's own tail already is the anchor and is read
  at startup; a second source of truth adds a way to disagree.
- **Refuse to start when another process holds the log.** It would break the stdio model,
  which starts one process per client, and add a refusal (ADR 0013).

## 2026-12-24 — Handler ownership within one process

The CLI uses one logger. A process embedding several relay instances can have
several destinations. Each instance must send records and report write failures
only through its own handlers. Writers that deliberately share a file still
coordinate through the lock above.

- **CS-3 / UCA-9.** Reconfiguring a shared handler while an earlier logger is
  live can omit a record from its trail or append it to the wrong one (H-1,
  H-3 → L-1, L-2). That also risks disclosing audit metadata to another reader.
  Checking a chain alone cannot establish that its records belong there.
- **SC-9.** Keep the file, fallback and optional echo local to the logger.
  Closing a live peer's file is premature. Retaining discarded handlers can
  exhaust descriptors (H-2). Keep only a weak reference back to the owner
  and close its file on collection. The shared stderr stream stays open.
- **Verification.** Interleave writes to separate files and to a shared chain,
  check stderr and inject a write failure in `tests/test_audit.py`. Check
  descriptor lifetime in `tests/test_audit_chain_processes.py`. Operators
  still need separate paths and permissions for separate audiences. Preserve
  existing logs and compare with off-host evidence if routing is in doubt.

## 2026-12-24 — Waiting for a slow audit sink (PERF-1)

The default tool path writes synchronously. An operator can opt into
`RELAY_SHELL_AUDIT_OFFLOAD=true` when a slow flush or a contended chain lock
delays unrelated work on the server's event loop. This changes where a tool
append runs. The caller still waits for the append attempt. A flush does
not guarantee durable storage.

- **CS-4 / UCA-10 (H-2 → L-2).** A stalled sink can delay every request.
  Submitting every write to the common thread pool could instead tie up all
  workers. **SC-10** allows one tool append at a time per logger. Callers on
  the server loop wait their turn in arrival order. Only the current caller
  submits work. The writer has no separate queue of records to drain at exit.
  This bounds submitted work, not the number of incoming requests. A caller
  retains its own request and result while waiting. The execution lane and its
  queue keep their existing limits.
- **CS-5 / UCA-11 (H-1, H-3 → L-1, L-2).** A disconnect while waiting or
  writing could omit a terminal record or let a later record overtake it.
  **SC-11** keeps the caller responsible through completion, including repeated
  cancellation. Propagate cancellation afterwards. A completed command keeps
  its real outcome. Do not retry an effect because its reply was lost.
- **CS-6 / UCA-12.** Starting work before its requested intent append finishes
  can leave an unexplained effect (H-3). An approved file can also change
  during the wait. **SC-12** waits for intent, stops on cancellation and
  checks bound content again after the wait
  ([ADR 0020](0020-confirmation-content-binding.md)). A changed file requires
  fresh confirmation. The existing final check-to-use race still applies.
- **Data and verification.** The worker receives the redacted audit entry
  with the output digest and length. Request context and raw output stay out
  of the submission. Check blocked writes, ordering, cancellation, binding
  changes and failure reporting in `tests/test_cancellation_audit.py` and
  `tests/test_confirm_content_binding.py`, and
  verify the resulting chain. Synchronous resource, prompt and supervisor
  writers retain their existing locks. Cross-process order follows the file
  lock. A stuck filesystem can still delay a reply indefinitely. Restore the
  sink, check `server_info.audit` and verify the trail against off-host copies.
  If the executor cannot accept a write, mark degradation and fall back to
  synchronous delivery. A late worker and the fallback share a single attempt.
