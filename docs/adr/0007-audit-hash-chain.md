# ADR 0007: Tamper-evident audit log via per-record hash chaining

- Status: Accepted
- Date: 2026-06-01
- Amended by ADR 0019 (2026-12-14): chained writers in several relay processes serialize
  on an advisory `flock` of `.<log name>.lock` and continue from the log's tail, so they
  share one chain; `server_info.audit.chain_lock` reports the lock. The single-process
  anchor described under "Restart- and rotation-safe" is the fallback when the lock file
  cannot be opened.
- Amended 2026-12-15 (relay-shell 0.6.0): the chain input is strict UTF-8 and the logger
  escapes lone surrogates (and, in such a record, backslashes); a torn last line is
  terminated before the next append, and a line that is not JSON fails verification even
  before the first chained record. See "Lone surrogates, truncation and torn appends".

## Context

ADR 0002 makes the **service account**, not an internal sandbox, the trust
boundary, and names the append-only audit log as the first compensating
control. ADR 0003 classifies each call; the audit record is where that
classification, the redacted arguments, and the SHA-256 of the output are
committed to disk. The log is the most security-load-bearing artifact the
project produces: the forensic record of everything a persuaded model (or a
compromised client) did through the relay.

Until now its integrity rested on two controls, both **outside** the record:

1. **`chattr +a`** (append-only) on the on-disk file, preserved across
   rotation by `deploy/logrotate/relay-shell`.
2. **Off-host shipping** to a SIEM (`docs/audit-shipper.md`), so the
   authoritative copy lives somewhere the relay host cannot reach.

Both are necessary and both are kept. But `SECURITY.md` §"Residual risk"
states that a compromise of the client or transport yields the capabilities of
the service account, and in privileged posture, root. A root-equivalent
attacker can `chattr -a` the file (root holds `CAP_LINUX_IMMUTABLE`), rewrite
or excise lines, and restore the attribute **in the window before the next
shipper flush**. Nothing in the on-disk record lets a downstream consumer
detect that line *N* was edited, that a run of lines was deleted, or that two
records were reordered. The hash-not-body invariant protects output
*confidentiality*, not record-stream *integrity*. That is the gap this ADR
closes.

The OWASP Logging Cheat Sheet (then a trusted reference in `CLAUDE.md`) calls for
log integrity protection for this threat. The canonical construction is a hash
chain: each record commits to the hash of the one before it, so any edit,
insertion, reorder, or interior deletion is detectable by recomputation, even
from the shipped copy, after the fact, without trusting the relay host.
Truncation at the file's head or tail is the chain's known boundary; see "What
the single-file chain proves" below.

## Decision

Add an **opt-in, additive** per-record hash chain to the audit log.

- **Opt-in, default off.** A new `RELAY_SHELL_AUDIT_CHAIN` setting (default
  `false`) turns it on. When off, the record is **byte-identical** to v0.1: no
  new fields, no new code on the write path, no lock taken.
- **Additive record shape.** When on, each record gains three trailing
  fields and nothing else changes:
    - `seq`: a monotonic integer, 0 at genesis.
    - `prev`: the previous record's `chain` (the 64-zero genesis anchor for
      `seq` 0).
    - `chain`: `SHA-256(prev || canonical(record-without-chain))`, where the
      canonical form is the record serialized with **sorted keys** and compact
      separators so the value is independent of dict insertion order and of
      the on-disk formatter. The existing fields (`ts`, `tool`, `tier`,
      `denied`, `args`, `output_sha256`, `output_len`, `exit_code`,
      `request_id`, `client_id`) keep their meaning and position. Off-host
      parsers built against the current shape keep working; they simply see
      three extra keys.
- **`jsonl` only.** The chain is resumed across restarts and rotation by
  re-parsing the last on-disk record, which is only well-defined for the
  canonical `jsonl` format. `RELAY_SHELL_AUDIT_CHAIN=true` with
  `RELAY_SHELL_AUDIT_FORMAT=cef|leef` is **rejected at startup** (a config
  validation error). CEF/LEEF target a SIEM that owns integrity on its side.
- **Restart- and rotation-safe.** On construction the logger reads the last
  record and resumes from its `seq + 1` and `chain`. If the active file is
  empty after rotation, it reads the newest dateext- or numeric-named rotated
  sibling (plain or gzip-compressed) and resumes from that tail. While the
  process keeps running, the in-memory anchor follows the file
  (`WatchedFileHandler` reopens after a rename; `copytruncate` keeps the same
  fd), so the new file continues the same `seq`/`chain`. A missing, unchained,
  or unparseable active tail starts a fresh chain at genesis: a *visible seam*
  (a `seq` reset) that a verifier surfaces, never a silent gap. A non-empty
  malformed active tail is never bypassed in favor of older rotated history.
  The off-host stream remains authoritative for detecting missing tails and
  validating cross-file seams.
- **Ordering invariant under concurrency.** The `seq`/`prev` read-modify-write
  and the line emit are taken under one lock, so the chain stays monotonic and
  correctly linked even if a caller records from another thread (e.g. the ADR
  0006 seccomp-notify supervisor). With seccomp-notify off every write runs on
  the event-loop thread and the lock is uncontended; with it on, the lock
  serializes the supervisor thread's `syscall_notify` lines against the
  tool-call path. It is engaged only when chaining is on. Across relay processes
  sharing one log (one per stdio client), an advisory `flock` and a re-read of the
  tail before each append keep one chain ([ADR 0019](0019-shared-audit-chain.md)).
- **Offline verification, no new tool, fail-closed.** A new CLI verb
  `relay-shell --verify-audit [--audit-path PATH] [--segment] [--json]`
  walks a file, mirroring `--check-config` and `--verify-deploy`. It is
  deliberately **not** an MCP tool: verifying the audit trail is an
  operator/forensic action, not something the audited model should drive
  (this also leaves the 21-tool contract, `tests/test_server.py::_EXPECTED`,
  untouched). The library `audit.verify_chain` is
  *structural*: it reports `ok` (no in-region break), `records`, `present`,
  and whether the region is genesis-`anchored`. The CLI applies a
  **fail-closed policy**: exit 0 only when the file exists, carries a chained
  record, verifies clean, and is genesis-anchored; a missing / empty /
  unchained log, a broken chain, or a non-genesis start (head-truncation)
  exits 2. `--segment` relaxes only the genesis-anchor requirement, for
  verifying a mid-stream rotation segment that legitimately starts at
  `seq > 0`. The default refuses to bless an absent or front-excised trail.

## What the single-file chain proves (and what it does not)

A keyless single-file chain proves the records from its first surviving one
to its last are **unaltered, contiguous, and correctly ordered**. By
recomputation it detects an **edit, insertion, reorder, or interior
deletion** anywhere in that range. It does **not**, from one file in
isolation, prove the boundaries:

- **Head-truncation** (excising leading records, including `seq` 0): the
  remaining records still form a valid sub-chain. Caught by the **genesis
  anchor**: a log built from genesis but no longer starting at `seq` 0 /
  genesis `prev` has had leading records removed. The CLI **fails this by
  default** (`ChainResult.anchored` exposes it programmatically); `--segment`
  opts out for a mid-stream rotation segment that legitimately starts at
  `seq > 0`. The ambiguous case (head-truncation vs rotation segment) resolves
  to "refuse" unless the operator asserts the segment.
- **Tail-truncation** (dropping the newest records): leaves a shorter but
  valid prefix and is **not detectable from the file alone**. The defense is
  the off-host copy, which holds the later records, the same off-host
  shipping this ADR already designates as the durability/truncation control.
  An on-host high-water-mark would not change this: the residual-risk attacker
  who can truncate the log can clear an on-host checkpoint too (the same reason
  `chattr +a` is not sufficient). Tail-truncation is out of scope for the
  in-file chain by the same architectural choice that rejected external
  anchoring below.

The user-facing claims (`SECURITY.md`, README, `--verify-audit` help,
`docs/deployment.md` §6a, `docs/runbook.md` §2.3) are scoped to exactly
this: edits / insertions / reorders / interior deletions + head-truncation
in the file; tail-truncation and cross-file/durability off-host.

## Consequences

- The audit-record schema grows three optional fields under
  `RELAY_SHELL_AUDIT_CHAIN=true`. Documented in `docs/architecture.md`
  §"Request lifecycle" (step 5) and `docs/runbook.md` §2.3. The default-off
  record is unchanged, so this is purely additive, the same compatibility
  promise ADR 0006 makes for its `syscall_notify` events.
- `server_info().audit` reports `format` and `chain` (and, since ADR 0019,
  `chain_lock`), so the live integrity posture is visible without re-deriving it from
  env names.
- The runbook §2.3 "audit-the-audit" step gains a chain-verification check
  (`relay-shell --verify-audit`) when chaining is enabled. The §3.3
  security-sensitive checklist gains the chain fields alongside the existing
  audit-record-field check.
- `docs/audit-shipper.md` is unchanged: the chained record is still one JSONL
  line per call on the stream the three recipes already tail. A SIEM that
  re-verifies the chain gains end-to-end tamper-evidence from the relay host to
  the sink.
- Operational guidance: enable chaining on a **freshly rotated** log so the
  chain runs from genesis. Verify the live log (or a shipped copy) with
  `--verify-audit --audit-path`; the fail-closed default suits a log that should
  be complete from genesis. Add `--segment` only for a mid-stream rotation
  segment. When the process ran across a rotation, or restarted with an empty
  active file, cross-rotation continuity is an equality check on the seam
  (`prev` of file *N+1*'s first record == `chain` of file *N*'s last record),
  which the verifier prints as the start anchor. Unexpected genesis segments
  remain verification failures unless an operator explicitly records and
  reviews the reset as an incident.

## Rejected alternatives

- **HMAC-with-a-secret-key instead of a plain hash chain.** An HMAC keyed by
  a secret the relay does not store on the same host would also defend
  against an attacker *forging* a fresh consistent chain after truncating
  the log (a plain chain lets a root attacker recompute a clean chain over
  doctored records). But it requires a key-management story (where the key
  lives, rotation; a host that holds the key to sign yields it to the same
  compromise) out of proportion to an opt-in integrity aid, and it changes the
  verification trust model from "anyone with the file" to "anyone with the file
  and the key". The plain chain already defeats the dominant threat, *silent
  in-place edits and excisions that the off-host shipper has not yet
  captured*, because the shipped prefix pins every hash the attacker would have
  to remain consistent with. Tamper-*evidence* against a host that holds no
  signing secret is the goal; tamper-*proofing* against a key-holding root is
  the off-host shipper's job. Recorded so a future HMAC/Merkle-anchor extension
  has a starting point.
- **External anchoring (periodic Merkle root to a notary / transparency
  log).** Strongest integrity, but adds a network dependency and a second
  service on the audit hot path, the coupling the single-process architecture
  (ADR 0001) avoids. The hash chain is the in-band primitive an external anchor
  would *build on*; ship the primitive first.
- **Rely on `chattr +a` and the off-host shipper alone (status quo).** Both
  are kept, but neither makes a *single altered record* detectable from the
  file, and the shipper has a flush window. The chain is the missing
  in-record evidence.
- **A second `audit.chain` sidecar file of hashes.** Splitting the chain from
  the records makes off-host shipping and forensic correlation harder and adds
  a second file to keep append-only and rotate in lockstep. One stream with the
  hash inline (as resource-read events, `tool="resource:<name>"`, already
  discriminate on a field rather than a file) ships on the existing pipeline.
- **Chain in CEF/LEEF too.** The chain math is format-independent, but
  *resuming* it across a restart means re-parsing the last record, which is
  clean for `jsonl` and lossy for the SIEM text formats. Rather than emit a
  chain that cannot be reliably resumed (producing genesis seams on every
  restart), the combination is refused at startup. SIEM integrity is the
  aggregator's responsibility in those deployments.

## Validation outcome (2026-06-01)

Implemented and validated in the same PR (the ADR 0005 four-step pass; full
record in `docs/adr/0005-codebase-validation.md` §"Validation outcome
(2026-06-01)" and `audit/2026-06-01-engagement.md`):

- `ruff check`, `ruff format --check`, `mypy --strict` clean. `pytest -q`:
  277 passed, 13 deselected (up from 250; +27 chain/config/CLI tests).
  `pytest -m fuzz`: 13 invariants pass. `coverage`: 92% with subprocess
  collection (floor 90%); `config.py` 99%, `audit.py` 95%.
- 21 MCP tools and 3 resources unchanged: the chain adds a **CLI verb**, not a
  tool, so `tests/test_server.py::_EXPECTED` is untouched.
- Behavior validation: a chained log emits `seq`/`prev`/`chain` with a
  genesis anchor and correct linkage; resumes seq across a simulated
  restart; `verify_chain` returns intact on a clean log and detects edit,
  chain-field forgery, interior deletion, reorder, a garbage line, a
  non-genesis seq-0 anchor, and a legacy line inside the region; reports
  `anchored=false` for a head-truncated log and `present=false` for a
  missing file; default-off records carry none of the three fields
  (byte-identical to v0.1); and `audit_chain=true` with a non-`jsonl`
  format is rejected at startup. The `--verify-audit` CLI is fail-closed:
  exit 0 on a clean genesis chain; exit 2 on an edited body, a
  head-truncated log (no `--segment`), a missing log, or an unchained log;
  exit 0 on a head-truncated log *with* `--segment`.

### PR-review hardening

Automated review (Copilot + Codex) plus the bundled `/security-review`
converged on one point: the initial draft **overclaimed** detection and was too
lenient by default. A keyless single-file chain cannot detect boundary
truncation, and a verifier must not bless an absent or front-excised log. The
fix kept the architecture (no sidecar, no external anchor, both rejected above)
and (a) made `--verify-audit`
**fail-closed**: a missing / empty / unchained log, a broken chain, or a
non-genesis start (head-truncation) all exit 2 by default, with `--segment`
the explicit opt-out for a rotation segment; (b) added `ChainResult.anchored`
/ `present` so head-truncation and absence are surfaced; (c) scoped
**tail-truncation** and cross-file durability to the off-host stream in every
user-facing claim. A 2026-07-28 operational review subsequently closed the
rotation-then-restart gap: an empty active file now resumes from the newest
rotated sibling, while a non-empty malformed tail still fails visibly instead
of falling back. See "What the single-file chain proves". Regression tests pin
head-truncation (`anchored=false`), tail-truncation (valid-prefix, the
documented limitation), and the fail-closed CLI exit codes for missing,
unchained, head-truncated (with and without `--segment`), and genesis logs.

No change to policy admission, tier semantics, the no-sandbox posture, or
any tool's response shape. This pass hardened a compensating control
(ADR 0002's first one); it did not move the trust boundary.


## Audit sink descriptor validation (2026-11-02)

A privileged validation run exposed path-based permission hardening of a device
before file-type validation. FIFO opens could also block, including chain resume
after initialization failure, while a rotation-open error could escape the
handler's degraded-state update.

Validate the descriptor used for writes with fstat, both initially and after
rotation. Open nonblocking so unsupported FIFOs cannot stall initialization or
reopen. Only the initial regular descriptor is subject to best-effort fchmod;
preserve existing rotation-file permissions and create missing files at 0600.
Initialization failure uses the existing stderr fallback and skips chain-tail
reads. Reopen failures mark degraded through the existing first-reason-wins API.

This changes unsupported sink handling, with no record-schema, hash-chain,
execution-authority or policy-mode change. Control-authority STPA changes are
not applicable; the operational constraints are nonblocking FIFO failure, no device
metadata mutation, visible degradation and unchanged valid-file append/rotation.
Device/symlink, FIFO with/without readers, rotation, path replacement, descriptor
cleanup and chmod-refusal regressions test these constraints. Qualified Python
profiles and privileged file-mode evidence must be retained at release.

Operator-controlled paths and other filesystem actors remain trusted. This does
not establish durable storage, fsync guarantees, a hostile-directory boundary or
independent off-host evidence. Roll back the complete runtime if necessary while
preserving accepted audit records; no data migration is required.

Audit-tail reads (plain and gzip) and chain-verification opens use the same
regular-descriptor validation. This also prevents a regular-to-FIFO replacement
from blocking between a path check and the actual read. Invalid paths and an
unavailable home directory degrade initialization through the existing fallback.

O_NONBLOCK is not a general storage or network-filesystem timeout; regular-file
I/O latency remains governed by the operating system and storage.

## Lone surrogates, truncation and torn appends (2026-12-15)

The 0.6.0 pre-release audit found three ways the chain could pass while evidence was lost
or fail for every run while nothing was wrong (AU-2, AU-3, AU-5; the anchor rule for a
running logger is in [ADR 0019](0019-shared-audit-chain.md)).

**Lone surrogates (AU-2).** A Python string can hold a lone UTF-16 surrogate: `os.fsdecode`
turns an undecodable byte of a file name into U+DC80..U+DCFF, and a client's JSON `\ud800`
escape decodes to one. A Tier-3 content binding (ADR 0020) that resolved a symlink to a
non-UTF-8 name put one into `content`. The record was written as a JSON escape that decodes
back to the surrogate, and the chain hashed it with `errors="replace"`, as `?`. The relay's
verifier repeated that and passed; the strict off-host verifier could not encode the record
and abandoned the segment, so every run failed until logrotate pruned it. `replace` also
made the hash non-injective: `s\udcff`, `s\udc80` and `s?` hash alike.

- **Record time.** If any string, key or `str()` fallback of a record holds a lone
  surrogate, the logger escapes every string, key and `str()` fallback of that record
  before formatting and hashing, in every format: a backslash as `\\`, U+DC80..U+DCFF as
  `\xNN`, the byte it stands for (the text `os.fsencode(name).decode("utf-8",
  "backslashreplace")` gives for a name without a backslash), any other as `\uDXXX`; and
  the record gains a top-level `"escaped": true`. A record without a lone surrogate is
  unchanged, byte for byte, and has no `escaped` field. Doubling the backslash makes the
  escape injective and reversible within the record: a name that really contains the text
  `\xff` is written `\\xff`, so it can never become the same key as a name ending in the
  undecodable byte 0xFF (`\xff`). Escaping surrogates alone collapsed two such keys of
  the content binding's `bound` map into one entry, losing one file's digest while both
  verifiers passed. The verifiers hash the record as written and need no rule of their own
  for this.
- **The rule, version 2 (relay-shell 0.6.0).** `chain = SHA-256(prev || canonical)` with the
  input encoded as **strict** UTF-8. For every record without a lone surrogate, which is
  every record 0.6.0 and later write, this is byte-for-byte the version 1 rule, so existing
  logs keep verifying. A record with one has no strict encoding; both verifiers report it as
  a break and say whether it matches the lossy version 1 hash (written by a relay before
  0.6.0) or not (edited). The off-host verifier reports it for that line and goes on.
- **Residual.** An old log with such a record fails `--verify-audit` at that line and the
  evidence run until its segment is pruned. The message names the cause; nothing is
  accepted silently.

**Torn appends (AU-5).** A write cut short by a crash or a full disk leaves a record without
its newline. The next record was written onto it, so both became one unparseable line, and
a restart that read that tail started a genesis seam inside the segment, which the approval
ledger cannot approve (it approves resets at segment starts only). Now, under both chain
locks, a chained append first checks the log's last byte; if it is not a newline it writes
one, and marks the sink degraded. On restart a last line that has no newline and does not
parse is treated as that fragment: the anchor is the last complete record before it. A last
line that parses is a complete record, newline or not. A complete malformed line still gives
no anchor (the visible genesis seam above). The fragment stays in the log as one invalid
line; the off-host verifier reports it once and does not check the next record's linkage
against the record before it. Unchained logs, and chained ones without the cross-process
lock, are not repaired: without the lock the fragment could be another process's append in
progress.

If the torn append was the first record of a fresh log, there is no complete record to
continue from, so the next record starts at genesis right after the fragment. `verify_chain`
used to skip every line before the first chained record as legacy history, so that log
verified as intact and genesis-anchored although a record was lost. Both verifiers now
treat a line that is not JSON as a break wherever it is, before the first chained record
too: `--verify-audit` fails at that line (`invalid JSON before the first chained record`),
and the off-host verifier reports it as `invalid JSON` (it already did; only the last line
of the live `audit.jsonl` is tolerated there as an append in progress). Unchained JSON
records before the chain, written before chaining was enabled, are still skipped. A log
that holds other non-JSON lines before its chain (CEF or LEEF records from before a format
change) now fails `--verify-audit`; verify the chain from the segment after the next
rotation.

Verification: `tests/test_audit_integrity.py` and the AU-2 / AU-5 tests in
`tests/test_evidence_deploy.py`.

## Retained segments at the publication gate (2026-12-27)

<span class="rs-unreleased">Not in v0.7.0</span> A24-E2 extends the audit evidence controls in
[ADR 0019](0019-shared-audit-chain.md). The verifier tells the sync wrapper whether
the retained history is fit to copy. Its exit status gates publication. A stale
or incomplete result can hide a gap (H-3, L-1) or leave the operator without
usable evidence (L-2).

- **CS-7 / UCA-13.** If the verifier drops an entire unchained archive, the
  neighbouring segments can still join. **SC-13** requires a chain record in
  every archive. A new live file may still be empty or hold just a torn first
  append. Only the segment that begins the retained chain at genesis may have
  a legacy JSON prefix. A separate unchained file has no chain position to
  verify. Its name, timestamps and modification time cannot establish one.
- **CS-8 / UCA-14.** A link can redirect a read or a write. A FIFO can stall
  the check. **SC-14** requires nonblocking opens without following a final
  symlink and a regular-file check on the descriptor in use, including for
  compressed segments. Reject invalid inputs before updating checkpoints or
  publishing. Inspect the reported file and preserve the original evidence
  before repair.

Run `tests/test_evidence_deploy.py` with valid rotations, mixed records, linked
files and special files. This protects the verifier against path substitution
at open. The operator still controls parent directories. The later rsync reads
the paths again, so verification and publication do not form one snapshot.

## Publishing a different chain epoch (2026-12-27)

<span class="rs-unreleased">Not in v0.7.0</span> The evidence sync decides whether to replace files on the backup host.
The verifier sees retained local segments. A first genesis there does not
tell it whether the destination already holds another history. The operator
needs the last independent snapshot to investigate a break. Losses and
hazards follow [ADR 0019](0019-shared-audit-chain.md).

- **CS-9 / UCA-15 (H-3 → L-1, L-2).** After local history disappears, a new
  chain can verify. Publishing it immediately can erase evidence. A count of
  past approvals or a matching reset time alone cannot identify the copy
  about to be replaced. If a second writer advances the destination, a
  previous review can be stale.
- **SC-15.** In pull mode, compare valid anchors before sending any payload.
  Reject duplicate names in an anchor or the ledger. Two readers could
  otherwise select different values for the same field.
  At an epoch change require a root-reviewed ledger entry naming the exact
  remote tip and local epoch. Recheck the ledger against the digest from the
  local verification. Preserve both copies on refusal. A delayed or omitted
  copy leaves evidence at risk of local rotation. Alert on anchor age and
  investigate before retention expires. Review the snapshot before approving
  a transition, then rerun the comparison.

`tests/test_evidence_deploy.py` checks refusal before the first write, a
matching review, stale feedback and malformed inputs. The operator must
serialize publishers and protect snapshots. The pull and the write are
separate operations. This cannot prove ancestry of a longer chain or guard
against a compromised root, a missing first anchor or an explicit write-only
configuration.

## 2026-12-27 — Malformed records (A24-E3)

The operator relies on local verification and the sync relies on the standalone
verifier. An ambiguous record or a parser failure can make a damaged trail look
intact (H-3, L-1) or leave only a stale anchor (L-2). In CS-10, a verifier skips
an incomplete chain header as legacy data or stops before reporting the damage
(UCA-16). A successful check must refer to the current input.

SC-16 requires unambiguous UTF-8 JSON objects, complete chain fields with the
writer's types and a usable timestamp on chained records. An object without
any chain fields can still be a legacy record. Reject invalid records with
their line number and without the data. A parse error on a newline-terminated
record is final. Only an unterminated last fragment of the active file can
still be an append in progress for the standalone verifier.

The paired cases in `tests/test_evidence_deploy.py` run both readers. They
also check that subsequent damage remains visible and that a valid chain
with a legacy prefix still verifies. This checks the chain envelope, not the
meaning of tool arguments or the completeness of retained history. Preserve
the failing files, compare with independent copies and rerun before trusting
the trail. Reverting the readers restores their previous acceptance rules
and does not repair evidence.

## 2026-12-27 — First mirror pull (A24-E5)

In pull mode the sync decides whether to replace off-host evidence. Treating a
failed read as a first sync can lose the earlier trail (H-3, L-1). Requiring
one exact set of error messages for a missing file can block a new mirror
indefinitely (L-2). In CS-11, rsync 3.5.0 reports both a missing source and
a broken pipe for the same pull. Neither error authorizes a write (UCA-17).

SC-17 requires a successful pull. Use rsync's missing-source option and
require an explicit count of zero source files, no diagnostics and no local
anchor before skipping comparison. A file larger than the cap still counts.
A present regular file must pass comparison. A transfer error, unexpected
file type or ambiguous absence stops the run before the first write. This
uses the same single pull and the same host verification.

The rsync protocol and failure cases in `tests/test_evidence_deploy.py`
exercise these decisions. The destination must report its files honestly.
Keep independent snapshots and serialize mirror writers. Inspect both
copies after a failed push. Reverting can again block the first sync and
does not undo a successful transfer.

## 2026-12-27 — Bound the off-host job (A24-E6)

The hourly timer does not restart an active unit. In CS-11 a destination can
accept the connection and then stop answering. An unlimited oneshot leaves
the independent copy stale even as local history rotates (H-3, L-1 and L-2).
An SSH peer can also answer transport requests while its file copy is stuck.

Bound the connect and handshake on every pass and use encrypted liveness
requests on the existing SSH session. Bound the service as a whole,
including local verification and a responsive but stalled receiver. Allow
45 minutes plus a 30-second stop grace within the hourly schedule. Check
the age of the last successful anchor independently of the service exit.

A timeout can interrupt either write after the receiver changed files.
Do not retry within the job or proceed from a failed payload to the anchor
(UCA-17, SC-17). Inspect both copies and preserve the last good snapshot
before recovery. Reverting the unit and wrapper removes these bounds. It
does not undo a partial transfer. `tests/test_evidence_deploy.py` checks the
unit, the SSH arguments on each pass and the failed-transfer sequence.

## Client request IDs (2026-12-27, A24-R5)

<span class="rs-unreleased">Not in v0.7.0</span> A caller can supply a large or sensitive identifier which
may be repeated in every syscall observation of the call. Unbounded work or
disclosure (L-ID) can occur before an otherwise valid record is chained
(H-ID). UCA-ID is persisting raw, unreviewed metadata as a trusted identity.
SC-ID screens the request ID before it reaches either the call or the syscall
recorders, bounds work before scanning and withholds the entire value on a
match or scan error. Tests use synthetic IDs and verify response correlation
and independent OAuth attribution. Masked IDs can collide. Even an ordinary
ID is not authentication, and arbitrary bare secrets may evade heuristics.
Existing records and the JSON-RPC response are unaffected.
