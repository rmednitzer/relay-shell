# Audit evidence verifier and off-host sync

These deployment assets verify every retained Relay Shell audit segment,
validate cross-rotation seams, write a compact latest anchor, and copy the
evidence to an operator-selected off-host destination (units
`relay-audit-evidence.service` and `relay-audit-evidence.timer`, hourly).
This README is canonical for the verifier, anchor and rsync mirror; streaming
the live log with Vector, Fluent Bit or `systemd-journal-remote` is covered in
[`docs/audit-shipper.md`](https://github.com/rmednitzer/relay-shell/blob/main/docs/audit-shipper.md).

A genesis reset that follows an older retained segment is fail-closed: it is
accepted only when its exact first record timestamp appears in a root-owned
approval ledger. This avoids broad date cutoffs and keeps each exception
reviewable. A log that starts again at genesis with no older segment left needs
no entry for local verification. **Not in v0.7.0.** Replacing a different
off-host epoch in pull mode needs its own [review](#reviewing-an-epoch-change).

## Install

Install the scripts and units with root ownership. Run the commands as root from this
directory. On a host that already has the two configuration files, the commands keep them:

```bash
install -d -m 0755 /usr/local/libexec
install -m 0755 relay-audit-evidence.py /usr/local/libexec/relay-audit-evidence
install -m 0755 relay-audit-evidence-sync /usr/local/libexec/
install -m 0644 relay-audit-evidence.service relay-audit-evidence.timer \
  /etc/systemd/system/
test -e /etc/relay-shell/audit-evidence.env || \
  install -m 0644 audit-evidence.env.example /etc/relay-shell/audit-evidence.env
test -e /etc/relay-shell/audit-approved-resets.json || \
  install -m 0644 approved-resets.json.example \
    /etc/relay-shell/audit-approved-resets.json
systemctl daemon-reload
```

The unit carries the same sandboxing as `relay-health-metrics.service`
(`PrivateDevices`, `ProtectClock`, `ProtectHostname`, `RestrictNamespaces`,
`MemoryDenyWriteExecute`, `SystemCallArchitectures=native`, no capabilities).
The verifier, rsync and ssh need none of what these remove. One consequence: a
hardware-backed ssh key (`sk-*`, FIDO) cannot reach its device under
`PrivateDevices`; give this job an ordinary key file.

Set `RELAY_AUDIT_RSYNC_DEST` in `audit-evidence.env` to an rsync destination
whose SSH identity is already constrained separately. The service deliberately
does not create or manage credentials. Then enable the timer:

```bash
systemctl enable --now relay-audit-evidence.timer
```

The other settings, with their defaults: `RELAY_AUDIT_LOG_DIR` (`/var/log/relay-shell`),
`RELAY_AUDIT_APPROVALS` (`/etc/relay-shell/audit-approved-resets.json`),
`RELAY_AUDIT_RETAIN_SEGMENTS` (`90`), `RELAY_AUDIT_REMOTE_CHECK` (`pull`),
`RELAY_AUDIT_RSYNC_PATH` (`rsync`), `RELAY_AUDIT_RSYNC_CHOWN` (empty: no `--chown`) and
`RELAY_AUDIT_SSH_KNOWN_HOSTS` (`/var/lib/relay-shell/.ssh/known_hosts`; host keys are checked
strictly). Retention, the remote check and the rsync path are described below.

The verifier reads every `audit.jsonl*` file in `RELAY_AUDIT_LOG_DIR`, so the relay's log must
be named `audit.jsonl` there (the default `RELAY_SHELL_AUDIT_PATH`). The audit chain must be
on (`RELAY_SHELL_AUDIT_CHAIN=true`). A history without any chained record fails the run.

**Not in v0.7.0.** Every archive must contain a chained record. Legacy JSON records
may precede the first retained genesis in that same file. A later unchained record,
including one before a rotation's first chained record, stops the sync. A new
`audit.jsonl` can be empty or have only its first append in progress if a retained
archive establishes the chain.

Use regular files for segments, the ledger, checkpoints, verification history and
anchors. The verifier rejects final symbolic links and refuses to write through
multiply linked files. The operator must protect parent directories and prevent
replacement between verification and rsync. These are separate reads.

Before upgrading, check the matching files. Preserve any pre-chain archives
separately, outside the `audit.jsonl*` set, after verifying their provenance.
If verification fails, preserve the affected files and investigate before
restarting the sync. Check that the next valid anchor reaches the destination.

When several relay processes share the chained log (ADR 0019), the directory also holds the lock file
`.audit.jsonl.lock`; its leading dot keeps it out of `audit.jsonl*`, so it is neither verified
nor copied, and the records of all processes form one chain.

## Approval ledger

The ledger is JSON:

```json
{
  "version": 1,
  "approved_resets": [
    {
      "first_ts": "2026-01-02T03:04:05.678901+00:00",
      "approved_at": "2026-01-02T04:00:00+00:00",
      "reason": "Reviewed service restart after rotation; retained seam and journal matched."
    }
  ]
}
```

The verifier requires:

- root ownership;
- no group or world write bit;
- version `1`;
- unique, timezone-aware `first_ts` values;
- non-empty `reason` and `approved_at` fields.

The timestamp identifies the first record of the new genesis segment exactly.
Do not approve a range, a date, or a host-wide bypass. Preserve incident
evidence outside this file and put a concise evidence reference in `reason`.

### Reviewing an epoch change

**Not in v0.7.0.** When `latest_epoch` changes, pull mode stops before sending
any files. Keep the remote snapshot and a separate copy of the local evidence.
Check both histories and establish why the chain restarted. A historical reset
timestamp or approval of a pruned head only explains a local seam. A repeated
JSON field name in either anchor or the ledger stops the run. Check the
original evidence to resolve the ambiguity.

After review, add an `approved_epoch_changes` array to the same version 1
ledger, preserving the existing entries. Each entry has this shape. Replace
the example values with the remote anchor's `latest_chain`, the local anchor's
`latest_epoch` (both 64 lowercase hex characters) and the review details.

```json
{
  "remote_chain": "1111111111111111111111111111111111111111111111111111111111111111",
  "local_epoch": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "approved_at": "2026-02-01T12:00:00+00:00",
  "reason": "Compared the retained snapshot with the reviewed replacement chain."
}
```

Rerun the whole sync so verification and comparison use the same ledger.
A changed remote tip requires another review. If the local epoch is unknown
(`null`), recover it from independent evidence before replacing a known one.
When both epochs are unknown, the sequence and fork checks still apply.
Retire the entry after verifying the off-host copy. It can be reused if that
exact remote tip is restored. Keep one publisher per destination since the
remote anchor can still change between the pull and the write.

## Retention and pruning

`deploy/logrotate/relay-shell` keeps `rotate 90` segments, so after about 90 days the oldest
segment is deleted and the retained history no longer starts at sequence 0. The verifier
accepts that only when both hold:

1. the oldest retained record continues a record (`seq - 1`, `prev`) that an earlier valid
   run checkpointed in `retained-checkpoints.json`, and
2. at least `RELAY_AUDIT_RETAIN_SEGMENTS` rotated segments (default 90, set it to the
   logrotate `rotate` value) are still present.

Deleting a segment more than logrotate would have normally fails condition 2, and a history
that continues an unknown chain fails condition 1. This catches accidents and crude deletion.
It is **not** a defence against someone who can write the log directory: condition 2 counts
files, so such a writer can split a retained segment in two (every hash and seam still verify)
to restore the count, and the chain is keyless (ADR 0007). The off-host copy is the authority
for that case. `RELAY_AUDIT_RETAIN_SEGMENTS` must be an integer from 1 to 3660; anything else
fails the run instead of being coerced, and the checkpoint history is sized from it. The run
also fails (rather than publishing a valid anchor) if `retained-checkpoints.json` cannot be
written, since the next prune would then stall the pipeline. The anchor reports
`retention_pruned_head` (`checkpoint`, `approved` or `null`) and `first_retained_seq`.
Deleting whole segments at the retention boundary is, by design, indistinguishable from
rotation locally: the off-host copy remains the authority. The sync never deletes a file there,
but it replaces files of the same name, so keep snapshots as well (see below).

**Hosts that already crossed the window** have no checkpoint, so the verifier fails with the
exact `seq` and `prev` of the oldest retained record. After reviewing the evidence (compare
with the off-host copy), approve exactly that record in the root-owned ledger:

```json
{
  "version": 1,
  "approved_resets": [],
  "approved_heads": [
    {
      "first_seq": 4321,
      "prev": "<64 lowercase hex chars from the error message>",
      "approved_at": "2026-10-14T12:00:00+00:00",
      "reason": "Oldest segment rotated out before checkpoints existed; off-host copy matches.",
      "epoch": "<optional: latest_epoch from the last good anchor / off-host evidence>"
    }
  ]
}
```

`approved_heads` entries are validated like resets (root-owned ledger, timezone-aware
`approved_at`, non-empty `reason`, unique, `first_seq >= 1`). The chain epoch cannot be
recomputed from a pruned history; if you supply the optional 64-hex `epoch` (the
`latest_epoch` of the last good anchor, kept in `chain-verification.jsonl` or off-host) the
anchor and the new checkpoints carry it, otherwise `latest_epoch` is `null` until a genesis
reset reappears. The next valid run records
checkpoints, and later rotations need no further approval.

## Validate

```bash
# Run the verifier only through the unit. A hand run as root leaves root-owned
# files in the log directory, and the unit then fails. To repair such a host,
# chown whichever of these exist in /var/log/relay-shell to
# relay-shell:relay-shell: chain-verification.jsonl, latest-anchor.json and
# retained-checkpoints.json.
systemctl start relay-audit-evidence.service
systemctl status relay-audit-evidence.service
cat /var/log/relay-shell/latest-anchor.json
```

A valid anchor requires:

- every retained record hash to recompute;
- sequence and `prev` continuity inside every file;
- each cross-file seam to continue, or to match one exact approved reset;
- a beginning for the retained history that is either genesis-anchored or a verified
  continuation after logrotate pruned older segments (see "Retention and pruning").

**Not in v0.7.0.** Both readers reject malformed UTF-8, repeated JSON keys,
non-finite numbers, nesting deeper than 512 objects and arrays, and incomplete
or ill-typed chain fields. Chained timestamps need an offset and must convert
to UTC. A newline ends a record, so even the last line fails if it is damaged
and ends in a newline. Check existing logs before upgrading both verifiers.

Problems are reported per line and the verifier keeps checking the rest of the segment: a
line that is not UTF-8 or not JSON, a hash mismatch, a sequence or `prev` break. Two cases
have their own message:

- **A torn line.** An append cut short (a crash, a full disk) leaves a fragment. Since
  0.6.0 the relay ends it with a newline before its next record, marks its audit sink
  degraded, and continues the chain, so the fragment is one `invalid JSON` error. The next
  record's sequence and `prev` are not checked against the record before the fragment:
  the record it lost is reported once, not as three breaks. The run still fails, because a
  record is missing. Only an unfinished last record of the live `audit.jsonl`
  can count as an append in progress (`torn_tails` in the evidence).
- **A lone surrogate.** A relay before 0.6.0 wrote an undecodable file name (from a Tier-3
  content binding) or a client's lone `\udcff` escape as a JSON escape and hashed it
  lossily. The chain hash is strict UTF-8 (ADR 0007, "Lone surrogates"), so such a record is
  reported as `record contains a lone surrogate`, saying whether it matches the lossy
  pre-0.6.0 hash (written by an old relay) or not (edited). It used to be a `read error`
  that abandoned the whole segment. Since 0.6.0 the relay escapes these characters, so new
  records never carry one; an old record keeps failing the run until its segment is pruned.


The verifier writes:

- `chain-verification.jsonl`: append-only verification history;
- `latest-anchor.json`: atomic compact state for health and ingestion checks;
- `retained-checkpoints.json`: boundary records (`seq`, `chain`, chain epoch) used to
  accept pruned history: the last record of every retained rotated segment, plus, after a
  prune, the checkpoint that anchored the oldest retained record. Each valid run rewrites
  it with exactly that set (the live segment's tail is never a boundary); it is written
  only after a valid run and shipped off-host with the payload.

The sync wrapper fails before publishing anything when verification fails. It
uses delayed replacements and publishes audit segments plus verification
history first, then publishes `latest-anchor.json` in a second rsync pass.
`RELAY_AUDIT_VERIFY_BIN` and `RELAY_AUDIT_RSYNC_BIN` can override the verifier
and rsync binaries (primarily for testing); defaults match the installed paths.
The anchor is therefore the commit marker for the off-host generation: consumers
must reject stale or invalid anchors and must not infer completeness from a
partially transferred payload.

### Rollback check and the shape of the destination

The sync is a mirror, so a local chain that was rewritten and still verifies would overwrite
the off-host copy. Before publishing, the wrapper therefore pulls the remote
`latest-anchor.json` and runs `relay-audit-evidence --check-remote-anchor` on it
(`RELAY_AUDIT_REMOTE_CHECK=pull`, the default). Within one chain epoch it refuses (exit 4) a
local anchor whose `latest_seq` is behind the remote one, or whose `latest_chain` differs at
the same sequence. **Not in v0.7.0.** A different epoch requires a
[matching review](#reviewing-an-epoch-change) or the sync exits 4. An invalid or
incomplete anchor stops the run (exit 2). If the
remote anchor does not exist yet, the first sync skips comparison with a message.
**Not in v0.7.0.** The pull needs rsync support for `--ignore-missing-args` and
`--stats`. Only a successful pull with zero source files, no diagnostics and no
local copy of the remote anchor qualifies. Any transfer error stops the run,
including rsync exit 23. The wrapper also refuses an oversized anchor (the pull is capped at 64 KiB
and the parser at the same size) and an unknown `RELAY_AUDIT_REMOTE_CHECK` value (only `pull`
and `off` are accepted). A write-only destination cannot be read back, so it needs
`RELAY_AUDIT_REMOTE_CHECK=off` set explicitly. A local chain that is ahead is accepted without
proving that the remote anchor is its ancestor. This check
protects the history that is already off-host; it does not make the destination append-only.

**Not in v0.7.0.** The hourly oneshot has 45 minutes to verify, pull and publish.
On timeout systemd stops the unit with a 30-second stop grace. The timer can
start a later run once the old one stops. Size `TimeoutStartSec` for the slowest
expected transfer if using a drop-in. Leave room before the next hourly run.

On each pass SSH allows 30 seconds for connection and handshake. After 30
seconds without incoming data it sends an encrypted liveness request over
that connection, with `ServerAliveCountMax=3`. These command-line options
override per-host settings. A peer can answer them while rsync stalls.
Running the wrapper outside the service needs a separate overall deadline.

Alert on the age of the last anchor and on service failures. After a timeout
check the last independent snapshot, the receiver's files and both anchors.
An interrupted push can already have replaced some files. Reconcile them
before retrying. The wrapper never retries a failed pass or publishes the
anchor after a failed payload.

### Two-host rehearsal

On 2026-12-27 the wrapper ran between two disposable Linux guests on an isolated
link using OpenSSH 10.0p2, an unprivileged receiver and rsync 3.5.0 at both ends.
To repeat with synthetic data, pin the receiver's host key and keep pull mode on.

1. Start with an empty destination directory. Publish a valid chain, repeat it
   and then extend it. After each success, compare all four files byte for byte
   with the sender's live segment, verification history, checkpoints and anchor.
2. Try a mismatched host key and a read-only destination. Require failure with
   no change to the destination. Restore the original settings.
3. Offer a shorter chain in the same epoch and then a different tip at the same
   sequence. Both must exit 4 and leave all four files unchanged. Return to a
   valid extension and confirm the next run succeeds.

The rehearsal passed these checks. It does not qualify a production receiver,
its forced command or its snapshot policy. The paired rsync regression test in
`tests/test_evidence_deploy.py` runs without SSH and also checks an oversized anchor.

### Destination controls

Harden the destination as well:

- Use a dedicated backup account and an SSH key restricted on the backup host with a forced
  command, for example `command="rrsync -wo /var/backups/relay-shell",restrict ssh-ed25519
  AAAA...` (`rrsync -wo` allows writing only). Then set `RELAY_AUDIT_RSYNC_PATH=rsync` and
  `RELAY_AUDIT_REMOTE_CHECK=off`, or keep the check by allowing read access.
- `RELAY_AUDIT_RSYNC_PATH` defaults to plain `rsync` (changed on 2026-10-14, A14-D9; it was
  `sudo -n /usr/bin/rsync`). The backup account must therefore own the destination
  directory. An installation that relied on the old default and needs root-owned files on
  the backup host sets `RELAY_AUDIT_RSYNC_PATH="sudo -n /usr/bin/rsync"` explicitly and
  accepts that a compromised audited host then has root-equivalent write there.
- Keep snapshots or a second immutable copy on the backup host (ZFS/btrfs snapshots, object
  lock): the mirror will faithfully replicate whatever an attacker with the key writes.

The off-host copy remains authoritative for tail-truncation detection. This
verifier cannot prove that a locally removed newest record never existed.
