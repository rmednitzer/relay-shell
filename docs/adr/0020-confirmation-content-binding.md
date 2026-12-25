# ADR 0020: Tier-3 confirmations bind the local files a command runs or reads

- Status: Accepted
- Date: 2026-12-14
- Note (2026-12-24): Recheck after write-ahead logging as well as the execution queue.
- Amended 2026-12-24: the scan follows the lexical rules of the shell and says what it did not
  read, see the last section.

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

## Reading the command as the shell does (2026-12-24)

Up to v0.6.0 the scan had a tokenizer of its own that did not follow all rules of the shell. How a
command was written, for example over two lines or with a here-document, could then hide a file
from the scan or resolve it in the wrong directory. The plan did not say so, and the file could
change after the approval (A24-C1).

`src/relay_shell/shellsyntax.py` now reads the text with the lexical rules of the shell. The
binding, the reading of scripts and the tier patterns
([ADR 0022](0022-classifier-modern-surface.md#2026-12-24-patterns-version-22)) share it.

1. **Every program that the text holds is scanned.** This includes a command substitution
   wherever the shell runs it, the text of `eval`, `trap` and `alias`, and the here-document,
   here-string or `stdin` argument that a shell reads as its program. A file that a shell or
   another interpreter gets as its program is bound, also when it is the input of a group around
   it, as in `{ python3; } < x.py`. So is the file that `BASH_ENV` in `env_json` names, because a
   non-interactive `bash` runs it first.
2. **A command that no shell reads is split into words.** `shell_spawn` and `shell_exec` with
   `use_shell=false` start the first word with the others as its arguments. The scan splits the text
   as they do, so `;`, `$` or `#` has no meaning of its own there.
3. **Data does not steer the scan.** A here-document that no shell reads is still searched for
   files, because it may be written to a script. A `cd` or an assignment in it no longer changes
   how a later command resolves.
4. **What the scan cannot read is said.** The plan, the challenge and the record then say that the
   command was not read in full (`parsed: false` in `content`). That happens when:
    - a quote, a bracket or a compound command such as `case` is not closed or closes twice, or
      nesting or length passes a bound;
    - a shell or another interpreter, such as `python3`, reads a program that the text does not
      hold, for example from a pipe;
    - a shell or an interpreter gets its program from a process substitution, as in
      `python3 <(./gen)`. The commands inside it are scanned like any others;
    - an interpreter looks for its files itself, as with `node --test`, `bun test` and `deno test`,
      runs several, as with `bun --parallel`, or goes on with a program from standard input after the
      code in the text, as `python3 -i` and `node -i` do;
    - it holds `${ command; }` or `source -p`, which are new in `bash` 5.3. Older versions and a plain
      `sh` report an error there. The files that `source -p` can name are listed. A file that runs
      inside `${ command; }` is not;
    - a shell may not get its program from the start, because another command may have read the
      same input before it (`read x; bash`), because it runs in a loop, or because `sudo -S`, `su`,
      `xargs`, `watch` or `find -exec` starts it. `</dev/stdin` and `<&0` name that same input and
      do not give the command one of its own;
    - `read`, `mapfile` or `select` takes the next lines of a program that a shell reads from
      standard input. `bash` reads the text of `shell_script` that way. A copy of that input on
      another descriptor (`3<&0`) counts too;
    - an expansion decides which program runs (`$RUNNER x.sh`). In that case the plan can lack the
      file that this command names. A quoted argument that could be other text, such as a `sed`
      program, counts only if there is such a file;
    - `exec`, `hash -p`, an `alias` or a function in the environment (`BASH_FUNC_x%%`) changes what
      a later name or input means;
    - the command sets `BASH_ENV`, or names it where `bash` can set it: in `read` or `let`, in an
      array, or as an argument of a function;
    - it sets a variable whose name only the running shell knows and that can turn out to be
      `BASH_ENV`. `export "$x"` counts, `export "MY_$x"` does not. Without the quotes it does count,
      because `$x` can then add a second name;
    - `env_json` gives `BASH_ENV` a path that is not absolute, which names another file after a
      `cd`;
    - `bash` expands an argument once more and a command in it runs, as in `read 'a[$(./x.sh)]'` or
      `compgen -W "$(./list)"`. This includes every part of a condition in `[[ ]]`. In a subscript
      and in arithmetic a single quote does not stop a command either, as in `a['$(./x.sh)']=1`;
    - `env -S` gets a text that it splits in another way than a shell;
    - the name of a script leads to an open file of the command, such as `/dev/fd/3` or a link to
      `/dev/stdin`. The relay does not look it up, because it would find a file of its own process.
      A name whose links lead through more than 4,096 others, or to a path of more than 4,096
      characters, is not looked up either;
    - `bash` and a plain `sh` read the text differently. `shell_exec` runs `/bin/sh` and
      `shell_script` runs `bash`, and on Debian and Ubuntu those are two shells. An option of `bash`
      can do the same: `!(…)` is a subshell or, with `extglob`, a pattern.
5. **A name stays on its line.** A file name with a line break or another character that does not
   print is shown quoted, so it cannot add a line to the plan or hide one.

A binding with `parsed: false` is information for the approver. It refuses nothing, as before.

| Unsafe control action | Constraint | Scenario and test |
|---|---|---|
| UCA-7, not provided: a file that the call runs is neither bound nor listed, because of how the command is written (H-1, H-2) | SC-10: the scan lists the file, or the plan says that part of the command was not read | CS-3, a command over two lines or in a substitution: `test_a_file_run_through_shell_syntax_is_listed`, `test_the_file_of_the_call_directory_is_the_one_listed`, `test_a_quoted_word_that_may_be_text_counts_if_there_is_such_a_file`, `test_a_case_is_followed_wherever_it_starts`, `test_a_callback_is_a_command`, `test_a_callback_gets_an_argument`, `test_the_startup_file_of_the_overlay_is_bound`, `test_a_function_in_the_overlay_is_not_fully_parsed`. CS-4, a program that a shell reads as input: `test_the_program_on_standard_input_is_bound_and_read`, `test_a_program_the_text_does_not_hold_is_not_fully_parsed`, `test_the_input_around_an_interpreter_is_its_program`, `test_what_the_text_does_not_settle_is_not_fully_parsed`. CS-7, a command takes a part of that input first: `test_a_shell_may_not_get_its_input_from_the_start`, `test_a_builtin_takes_the_next_line_of_a_program_on_standard_input`, `test_standard_input_under_another_name_is_the_same_input`. CS-8, no shell reads the command: `test_the_words_of_a_command_without_a_shell_are_read`, `test_no_shell_expands_or_splits_these_words`. CS-10, an option decides which word is the program, or loads one more: `test_options_of_other_interpreters`, `test_a_program_that_is_not_in_the_text_is_not_parsed`, `test_a_program_that_goes_on_with_standard_input`, `test_the_directories_of_source_are_searched`, `test_a_library_that_enable_loads_is_listed`, `test_gawk_adds_awk_to_the_name_of_a_program`, `test_a_script_behind_the_directory_of_an_interpreter` |
| UCA-8, provided unsafely: another file is bound than the one that runs (H-1) | SC-11: text that the shell does not execute changes no directory, `HOME` or `PATH`. A name that means another file in each process is not bound | CS-5, a here-document with a `cd` line: `test_data_never_changes_the_directory`, `test_a_directory_the_shell_may_not_be_in_is_unknown`. CS-9, a script name below `/proc/self`: `test_a_name_of_an_open_file_is_not_looked_up_here`, `test_a_place_too_deep_to_look_up_is_not_known` |
| UCA-9, provided unsafely: a file name adds a line to the plan or hides one (H-2) | SC-12: every name is shown on one line | CS-6, a file name with a line break: `test_a_name_stays_on_its_line_of_a_reply`, `test_a_name_stays_on_its_line_of_a_notice` |

The options of `python3`, `node`, `deno`, `bun`, `perl`, `ruby`, `php`, `lua`, `tclsh`, `awk` and
`fish` were compared with the real programs, those of `node` in versions 18 to 26. Up to v0.6.0 the
plan for `node --env-file .env server.js` named `.env` and not `server.js`. `node` also accepts `_`
for `-` in the name of an option. For `gawk -f lib` and `gawk -f ./lib` the plan lists `lib.awk` as
well if there is such a file, because `gawk` looks for both. In the same way it lists the
`node.config.json` that `node` reads if it is given an option for a configuration file but no name.
A `~` stands for the home directory only where the shell expands it: a quote up to the first slash
or an option in front of it, as in `--file=~/x`, prevents that. Some programs then expand it
themselves, so a file of that name in the home directory is listed as well
(`test_a_quoted_tilde_is_a_file_name`, `test_a_program_can_expand_a_quoted_tilde_itself`).

`test_a_changed_file_needs_a_new_confirmation` follows four of these forms from the plan to the
refused re-issue. The time for the scan stays linear in the length of the command (UCA-4):
`test_hostile_input_stays_quick`, `test_an_unclosed_quote_does_not_backtrack`,
`test_a_nested_delimiter_stays_quick` and `test_a_long_name_or_option_is_read_in_linear_time`. The
walk along a file name has a bound: `test_the_walk_along_a_name_is_bounded`. All of them are in
`tests/test_binding_syntax.py`.

**Residuals.** The scan reads the text. It does not run it.

- Neither listed nor announced:
    - what the value of a variable or the output of a substitution adds to a command whose program
      is in the text. A second shell can read the value as code (`bash -c "ls $x"`, `eval`,
      `watch`). Without quotes it can be several words, and another program than the listed one runs
      (`timeout $T ./x.sh`). The shell can also expand it once more (`${x@P}`, `PS4`, a subscript
      that a variable holds, the value of a variable that an earlier command declared as an integer
      or as a reference);
    - a variable name that arithmetic puts together;
    - a file that a bound script runs, a program that the shell finds through `PATH`, a library that
      `enable -f` finds through `BASH_LOADABLES_PATH`, and a program that `gawk -f` finds through
      `AWKPATH`;
    - what `find -exec` or `xargs` inserts into a command, be it the name of a program or code for a
      shell;
    - a module that an interpreter finds by its name (`python3 -m build`), a script that a package
      manager starts by its name (`npm run build`), and the file behind an option that a later version
      of an interpreter adds;
    - code that a listed configuration names, as in `node --config-file=c.json`, and code that the file
      of `node --env-file` loads by setting `NODE_OPTIONS`. That file itself is not listed: it holds
      secrets, and with its hash in the audit record a reader could test guesses of a weak one;
    - code in the text of another language (`python3 -c "os.system('./x')"`) or in syntax that only
      another shell has (`zsh`, `fish`);
    - a file that a variable other than `BASH_ENV` gives a program to load (`LD_PRELOAD`,
      `PYTHONSTARTUP`);
    - a script that a remote shell or a container gets as input (`ssh host bash < x.sh`), and what a
      program starts that the relay does not know as a runner (`unshare`, `script -c`, `parallel`,
      `tmux`).
- In a script or a session, and in a program that the call gives to a shell as input, a program
  that reads standard input takes the next lines. The scan announces only `read`, `mapfile` and
  `select`. After another one, such as `head` or `ssh` without `-n`, it reads those lines as
  commands and says nothing. Nearly every program could read them, so a note would stand in almost
  every plan. Give such a program an input of its own (`</dev/null`). The scan also says nothing
  if `read` gets this input by a file name that a variable, a wildcard or a link stands for.
- `parsed: false` does not say which part was not read, and it can be too careful. A function that
  reads lines gives the note also when each call of it has an input of its own. So does a program
  that is given `BASH_ENV` as an argument, although only a function or a builtin could set it.

Rollback: revert the change. No stored state changes, and pending tokens end with the process in any
case.
