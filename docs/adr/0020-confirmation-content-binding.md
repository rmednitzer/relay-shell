# ADR 0020: Tier-3 confirmations bind the local files a command runs or reads

- Status: Accepted
- Date: 2026-12-14
- Note (2026-12-24): Recheck after write-ahead logging as well as the execution queue.
- Note (2026-12-24): the scan can also miss a file because of how the command is written.
  Tracked as A24-C1 in `BACKLOG.md`. Check that the plan lists every file you expect.

## Context

With `RELAY_SHELL_CONFIRM_TIER3=true` an irreversible (Tier 3) call runs only after a
plan, an arm and an identical re-issue (ADR 0009), and with
`RELAY_SHELL_CONFIRM_APPROVAL=signature` only after the operator signed a challenge naming
the call (ADR 0015). The token binds `sha256(tool \0 op_key)`, where `op_key` is the command
text and every audited argument. That is everything the call *says*, but not everything it
*does*: a command can run code or read data from a local file whose content its text does
not show.

- `bash ./cleanup.sh && rm -rf /var/cache/app` runs whatever `cleanup.sh` holds when it
  executes.
- `dd if=./disk.img of=/dev/sdb` writes whatever `disk.img` holds to the disk.
- A Tier-3 `shell_script` that ends with `./post.sh` runs whatever `post.sh` holds.

Between the plan the operator approved and the call that executes, those files can change:
by the model itself (with any write it is allowed), by another process, or by a slower path
(the call waiting for an execution slot, ADR 0017). The approval then covered different code
or data than ran.

The scope is narrower than "any script". The classifier rates a call by what its text shows:
running a script on its own (`bash ./deploy.sh`, `./deploy.sh`) is Tier 1, so the broker never
gates it. Binding matters where a referenced file rides along with something irreversible.

Binding referenced content is a common pattern in MCP control planes that gate operations on
approval: hash the files an approved command refers to (interpreter scripts and paths in
writable locations), put the hashes into the payload the approval digest covers, list the
references that cannot be hashed so the approver sees them, and re-check the hashes just
before launch.

## Decision

1. **The binding.** For a Tier-3 call gated by the broker, `binding.bind_content` scans the
   command (`shell_exec`, `shell_spawn`, and a `shell_script` whose interpreter is a shell,
   compared as the executor compares it: trimmed and case-insensitive),
   segment by segment after environment assignments and wrappers (`sudo`, `doas`, `env`,
   `nice`, `ionice`, `timeout`, `stdbuf`, `nohup`, `exec`, `command`, `time`, `setsid`,
   `chrt`), for:
    - the script of a shell or script interpreter (`bash x.sh`, `python3 y.py`, `sh < z.sh`,
      `pwsh -File a.ps1`), but not inline code (`-c`, `-e`) or a module (`-m`);
    - the file of `source` / `.`;
    - a program run by path (`./deploy`, `/opt/tool/run`);
    - the input file of `dd` (`if=`).

    Each reference is resolved against the call's `cwd` (or the relay's working directory),
    symlinks followed to the real path, and hashed with SHA-256 if it is a regular file within
    the bounds (256 MiB per file, 512 MiB and 32 references per call). The file is opened
    non-blocking and its type checked on the descriptor, so a FIFO swapped in after the check
    cannot stall the read, and exactly the admitted size is read: a file that grows or shrinks
    meanwhile is reported as changed, never read to its end. Anything else is listed as
    **unbound** with the reason: not found, not a regular file, a path that cannot be resolved
    (a symlink loop), contains an expansion (`$VAR`, a glob, a brace), over a bound, changed
    while hashing, or, for `ssh_exec` / `ssh_spawn` / `ssh_fanout`, on the remote host.

2. **The token binds it.** When the binding is not empty its canonical form is appended to
   `op_key`, so the operation hash covers the bound files' content. A file that changed
   between plan and re-issue (or was created, removed or re-pointed) gives a different hash:
   the re-issue is planned afresh instead of consuming the armed token.
3. **The approver sees it.** The plan response lists the bound files with a short hash and the
   unbound references with their reasons. The signed challenge (ADR 0015) gains a `files`
   field with the same content, added only when non-empty, so a call without file references
   signs the same line as before.
4. **It is checked again before the call runs.** A confirmed call is re-bound just before
   `work()`, after any wait for an execution slot (ADR 0017) and before the opt-in `intent`
   record. If a bound file changed, the call is refused: `[DENIED tier 3 (IRREVERSIBLE):
   <path> changed after the confirmation; plan the call again ...]`, audited `denied: true`
   with `action: "confirm_stale"`, flagged `isError`. The consumed token stays consumed.
5. **The audit trail records it.** `confirm_plan`, `confirm_execute` and `confirm_stale`
   records carry an additive `content` field (`bound`: path to SHA-256, `unbound`: reference
   to reason, and `parsed: false` when the command could not be fully parsed) when the
   binding is not empty. No file content is logged, and the paths, references and reasons
   pass through the same redaction as the audited arguments, in the records and in the signed
   challenge alike: a secret-shaped file name is scrubbed there as it is in `args`. The raw
   names stay in the operation key, which is only hashed.

Nothing changes with the broker off (the default): no binding is computed and records are
byte-identical. Classification, the deny list and the modes are unchanged.

## Consequences

- An approval now covers the scripts and input files the operator can see named in the call,
  as they were when approved.
- Planning, consuming and running a Tier-3 call with file references reads those files up to
  three times (off the event loop). A large `dd` image is hashed each time, up to the bound.
- A script edited between plan and execution needs a new confirmation, which is the point;
  a script that rewrites itself while running is not affected (it is checked before it runs).
- The plan text and the signed challenge get longer for calls with file references.
- References the scan misses are not bound and not listed. The scan is a heuristic over
  shell syntax, like the classifier.

## STPA

Controlled process: execution of an approved Tier-3 call. Controllers: the operator (or the
client, without signature approval) arming the token; the runner admitting the re-issue.
Feedback: the plan text, the challenge, the audit records.

- **Losses.** L-1: irreversible damage from code or data the approver did not approve.
  L-2: an audit trail that cannot show what ran under an approval.
- **Hazards.** H-1: the approval token admits a call whose referenced file content differs
  from what was approved (→ L-1). H-2: the approver cannot tell which content is covered by
  the approval (→ L-1). H-3: the record of an approved call does not identify the files it
  ran (→ L-2).
- **Unsafe control actions.**
    - UCA-1 (provided unsafely): the runner consumes an armed token although a referenced file
      changed after the plan (H-1).
    - UCA-2 (too late): a confirmed call runs after waiting in the execution lane, during which
      a bound file changed (H-1).
    - UCA-3 (provided unsafely): the operator signs a challenge that does not show which files
      are, and which are not, covered (H-2).
    - UCA-4 (provided unsafely): the binding breaks a call or the event loop (a parse error, a
      huge file read synchronously, a FIFO that blocks the read, a path that cannot be
      resolved, a file that keeps growing while it is read).
    - UCA-5 (provided unsafely): the binding writes a secret-shaped file name to the audit
      trail or the signed challenge, where the same name is redacted from `args` (→ L-2).
    - UCA-6 (not provided): a `shell_script` interpreter written `BASH` or ` bash ` runs as
      bash but is not bound, so an armed token runs changed content (H-1).
- **Constraints.**
    - SC-1 (UCA-1): bound content is part of the operation hash. Verified by
      `tests/test_confirm_content_binding.py::test_a_file_changed_after_arming_needs_a_new_confirmation`.
    - SC-2 (UCA-2): a confirmed call is re-bound after acquiring its slot and refused on change.
      Verified by `test_a_file_changed_while_queued_is_refused`.
    - SC-3 (UCA-3): the plan and the challenge list bound and unbound references. Verified by
      `test_plan_lists_and_audits_the_bound_file`, `test_unbound_references_are_shown_to_the_approver`
      and `test_challenge_line_is_unchanged_without_files`.
    - SC-4 (H-3): the plan, execute and stale records carry the binding. Verified by
      `test_plan_lists_and_audits_the_bound_file` and `test_a_file_changed_while_queued_is_refused`.
    - SC-5 (UCA-4): parsing failures are reported, never raised; files are hashed in a worker
      thread within size and count bounds; nothing runs with the broker off. Verified by
      `test_unparsable_line_is_reported_not_raised`, `test_size_and_count_bounds`,
      `test_a_fifo_is_never_opened_blocking`, `test_a_symlink_loop_is_unbound_not_raised`,
      `test_a_growing_file_is_not_read_past_its_admitted_size` and
      `test_broker_off_records_carry_no_content`. References are de-duplicated in constant time
      (`test_references_are_deduplicated_in_order`), so the scan stays linear in the command.
    - SC-6 (UCA-5): `audit_view` redacts names and reasons. Verified by
      `test_audit_view_redacts_secret_shaped_names`.
    - SC-7 (UCA-6): the interpreter is normalized as the executor normalizes it. Verified by
      `test_script_interpreter_is_normalized_like_the_executor`.
- **Causal scenarios.** CS-1: a model plans `bash ./fix.sh && rm -rf /srv/old`, the operator
  reviews `fix.sh` and signs; the model then edits `fix.sh` and re-issues (UCA-1, prevented by
  SC-1). CS-2: the confirmed call waits behind 32 long calls; meanwhile a deploy job replaces
  the image named by `dd if=` (UCA-2, prevented by SC-2).
- **Residuals.** The window between the final check and the executor opening the file remains
  (milliseconds). Files referenced *inside* a bound script, through variables or command
  substitution, and every file on a remote host are not bound; the last two are listed as
  unbound when the scan sees them. A command that only runs a script stays Tier 1 and is not
  confirmed at all (ADR 0003).

## Amendment (2026-12-15): resolve where the shell resolves

An audit found references bound to a different file than the shell runs, and references the
scan missed. The binding and the opaque floor (ADR 0022) share one parser, so each fix below
applies to both.

- **Resolution context.** A relative or `~` reference after a directory change (`cd`,
  `pushd`, `popd`, `env -C`, `sudo -i`, `su -`, `systemd-run`, `find -execdir`) is not bound
  (`after a directory change`), except after a plain absolute top-level `cd` or `pushd`
  whose success what follows depends on: for the rest of a `cd /dir && ...` list, after
  `cd /dir || exit`, or after `cd /dir;` (or a line end) once an unconditional `set -e` /
  `set -o errexit` ran. A failed `cd` leaves the shell where it was and it goes on, so
  `cd /dir; ./x.sh` without `set -e`, anything past the `&&` list, a `cd` run through a
  runner (`env cd`, `sudo cd`) and a `cd` inside a `bash -c` string after an outer `set -e`
  are not followed. `~` uses the `HOME` of `env_json` when it sets one, and is
  not bound after the command assigns `HOME` (`after HOME changes`). The slash-less file of
  `source` / `.` is searched on the effective `PATH` (from `env_json` when set) and then in
  the working directory; a relative `PATH` entry or a `PATH` the command assigns leaves it
  unbound (`resolved through PATH`).
- **Coverage.** The scan now follows shell keywords (`if`, `then`, `do`, `{`, `!`, ...), the
  command strings of `bash -c`, `sh -c`, `env -S`, `su -c` and `flock -c` (rescanned, at
  most four levels deep), and the runners `xargs`, `find -exec`, `busybox`, `taskset`,
  `flock`, `watch`, `strace`, `ltrace`, `runuser`, `su`, `run0`, `systemd-run`, `pkexec`,
  `chroot` and `builtin`, with their value-taking options (`sudo -u`, `--user`, `-iu`).
  Unknown options of a runner are followed by a path-like program. `pwsh -File`,
  `awk -f`/`--file=` and interpreter options that take a value (`python -W`, `-X`,
  `bash -o`, `-O`, `perl -M`) are parsed. A `#` inside a word is not a comment.
- **Code loaded first.** A file an interpreter runs before its program is bound, also when
  the program is inline code: `bash --rcfile`/`--init-file` (read and classified as shell),
  a path given to `node --require`/`-r`/`--import`/`--loader`, `ruby -r`,
  `bun`/`deno --preload` and `php -z`; the text of `fish -C`/`--init-command` is scanned
  like a `-c` string.
- **A linked interpreter.** A local program whose real path is an installed shell or
  interpreter (`./b evil.sh` where `b` links to `bash`) has its script bound as well.
- **Uncertain script choice.** When the script an interpreter runs is uncertain because an
  unknown option may take a value, and a later argument exists, the binding reports
  `parsed: false`.
- **Robustness.** A NUL or a lone surrogate in a reference, the working directory or the
  overlay is listed as `invalid path`; any unexpected error in the binding yields an empty
  binding with `parsed: false`, never a failed call. The tokenizer is linear (the shlex
  parser it replaces was quadratic on a long token); the scan stops at 256 KiB with
  `parsed: false`.
- **Bounded names.** `audit_view` caps each name and reason at 512 characters with a `(+N)`
  count, like other audited strings; the operation key keeps the full names.
- **Sessions.** `session_send` references are listed as not bound (`session: cwd unknown`):
  the relay does not know the session's working directory. This adds a listing and no
  binding, so the token is unchanged for input without references.

Constraints added: SC-8 (a reference resolves in the shell's context or is unbound),
verified by `tests/test_binding_v19.py::test_a_relative_reference_after_a_directory_change_is_unresolved`,
`test_home_comes_from_the_overlay`, `test_source_without_a_slash_resolves_through_path`,
`test_the_file_that_runs_is_the_one_bound`,
`test_a_cd_the_shell_may_survive_failing_is_not_followed`,
`test_a_cd_to_a_missing_directory_does_not_bind_a_guessed_file`,
`test_a_cd_that_must_succeed_is_followed`, `test_code_loaded_before_inline_code_is_bound`
and `test_a_bash_startup_file_is_read_and_bound`; SC-9 (binding never raises and stays bounded),
verified by `test_invalid_paths_are_unbound_not_raised`,
`test_an_unexpected_failure_is_a_binding_that_did_not_parse`,
`test_audit_view_names_are_capped` and `test_binding_a_long_command_is_bounded`; the
`env_json` inspection that runs before `Relay.run` never raises either (an overlay nested
past the decoder's recursion limit is still audited and fails in the runner), verified by
`test_an_overlay_that_cannot_be_decoded_is_audited`.

Residuals: a directory change the scan cannot follow (a function, an alias, `CDPATH`) still
resolves against the call's directory; files a bound script refers to are named as opaque
(ADR 0022) but not bound; a module named without a path (`python -m x`, `node -r pkg`,
`ruby -r lib`, `lua -l x`) is not bound, though the interpreter may find it in the working
directory; `strict` in `shell_script` (its `set -e` prefix) is not taken into account, so a
strict script's plain `cd /dir` is followed only when the script itself runs `set -e`.

## Alternatives considered

- **Bind references inside bound scripts too (two levels).** More coverage, but a second
  heuristic over arbitrary script languages, and its misses are silent. One level, with
  unbound references shown, keeps what is covered predictable.
- **Copy the approved file and run the copy.** Closes the last window, but changes what the
  command runs (its path, its relative imports) and needs a writable staging area.
- **Raise script execution to Tier 3.** It would make the binding apply to every script, but
  changes classification for every deployment (ADR 0003, ADR 0013); out of scope here.
- **Refuse calls with unbound references.** Safer, but many legitimate commands contain a
  variable or a missing optional file; showing them to the approver leaves the decision there.

## 2026-12-24 — Intent before dispatch

The wait in UCA-2 can also occur during an optional intent append. Keep the
check on admission to the execution lane. If that check passes and the relay
writes an intent, check the bound files again before starting work. This
applies to both [writer modes](0019-shared-audit-chain.md). A stale result
leaves the token spent. The final check still cannot make reading and
executing a file atomic. See
`tests/test_confirm_content_binding.py::test_confirmed_file_is_rechecked_after_intent`.
