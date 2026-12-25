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
no entry, so watch `latest_epoch`.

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
on (`RELAY_SHELL_AUDIT_CHAIN=true`). A history without any chained record fails the run, and so
does an unchained record that follows chained ones in the same file. A file that holds only
unchained records is skipped without an error, so confirm after a configuration change that
`latest_seq` in the anchor still grows.
When several
relay processes share the chained log (ADR 0019), the directory also holds the lock file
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

Problems are reported per line and the verifier keeps checking the rest of the segment: a
line that is not UTF-8 or not JSON, a hash mismatch, a sequence or `prev` break. Two cases
have their own message:

- **A torn line.** An append cut short (a crash, a full disk) leaves a fragment. Since
  0.6.0 the relay ends it with a newline before its next record, marks its audit sink
  degraded, and continues the chain, so the fragment is one `invalid JSON` error. The next
  record's sequence and `prev` are not checked against the record before the fragment:
  the record it lost is reported once, not as three breaks. The run still fails, because a
  record is missing. Only the last line of the live `audit.jsonl` is tolerated as an append
  in progress (`torn_tails` in the evidence).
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
the same sequence. A different epoch is a new chain and is not compared, whether or not a
reset was approved, and its files replace off-host files of the same name. Compare every
change of `latest_epoch` with a snapshot from before it. If the
remote anchor does not exist yet (first sync: rsync reports only a missing source file) the
check is skipped with a message. Every other pull failure stops the run, including a generic
rsync exit 23 for a permission or I/O error, an oversized anchor (the pull is capped at 64 KiB
and the parser at the same size) and an unknown `RELAY_AUDIT_REMOTE_CHECK` value (only `pull`
and `off` are accepted). A write-only destination cannot be read back, so it needs
`RELAY_AUDIT_REMOTE_CHECK=off` set explicitly. A local chain that is ahead is accepted without
proving that the remote anchor is its ancestor. This check
protects the history that is already off-host; it does not make the destination append-only.

The sync has no network timeout of its own. A destination that stops answering holds the run,
and the timer starts no new one meanwhile. Alert on the age of the last anchor.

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
