# ADR 0003: Tiered authority

- Status: Accepted
- Date: 2026-05-19
- Amended by ADR 0011 (2026-07-15): PowerShell 7 cmdlets join the Tier-2, Tier-3 and
  privilege patterns.
- Amended by ADR 0013 (2026-10-14): `open` is the tested default, and an admitted Tier 2/3
  call carries a `[NOTICE ...]` line; see the addendum below.
- Amended by ADR 0022 (2026-12-14): rules for cloud and platform CLIs and HTTP methods, and
  an opaque floor (`RELAY_SHELL_POLICY_OPAQUE_TIER`, default Tier 2) for a command whose
  effect its text does not show; local scripts a command runs are read and classified.
- 2026-12-15: audit corrections (patterns version 19), see the note at the end.
- Amended 2026-12-24 (patterns version 22): the reader of ADR 0020 decides which continued lines
  are joined before the patterns see them, see the last section of ADR 0022.
- See also ADR 0009, ADR 0015 and ADR 0020 (the opt-in Tier-3 confirmation that acts on
  Tier 3) and ADR 0016 (a `[DENIED ...]` result also sets the MCP `isError` flag).

## Context

With no internal sandbox (ADR 0002), the model sits inside the execution
loop. A bash script cannot assess "this restarts a service users depend on,
ask first"; a reasoning layer can. We want that judgement captured and, when
desired, *enforced* - without crippling the default single-owner workflow.

## Decision

Classify every call into a tier and admit it according to a configured mode.

| Tier | Meaning | Examples |
|------|---------|----------|
| 0 | Read-only / observe | `server_info`, `ssh_hosts`, `ssh_check`, `session_recv` |
| 1 | Reversible / low blast | `ls`, open a PTY, send keystrokes |
| 2 | Stateful / visible impact | service restart, package install, SFTP, forward |
| 3 | Irreversible / high blast | `rm -rf`, `mkfs`, `shutdown`, `drop database`, force-push |

Classification is based on the tool plus a scan of the command/script text. A command no
pattern matches is Tier 1. Since ADR 0022, a command whose effect the text does not show
(a script, inline code, `eval`, a computed command name, a piped program) is raised to the
opaque floor, Tier 2 by default: what the classifier cannot see is not called reversible.

Modes (`RELAY_SHELL_POLICY_MODE`):

- `open` - permit all, still classify and audit. Default; matches the
  documented single-owner posture.
- `guarded` - refuse Tier >= 2 unless `RELAY_SHELL_POLICY_ALLOW` matches; lower
  tiers pass.
- `readonly` - permit only Tier 0.

`RELAY_SHELL_POLICY_DENY` is evaluated **first in every mode**, including `open`, so
an absolute prohibition always holds. A refusal is audited (with the tier and
reason) and returned as a `[DENIED ...]` string, never an exception.

## Consequences

- The tier is always recorded, so the audit trail shows intent and blast
  radius even when nothing is enforced.
- An operator can tighten a deployment (observation-only client, change
  allowlist) without code changes.
- Classification is heuristic and advisory in `open` mode: defence in depth,
  not a sandbox. It complements, and never replaces, the deployment controls
  in ADR 0002. The regex sets are intentionally simple and auditable; extend
  them per deployment via the deny/allow lists rather than by widening the
  built-in heuristics silently.

## Rejected

- No classification (rely only on deployment controls): loses the intent
  record and the ability to tighten without a rebuild.
- A full capability/command allowlist as the primary control: unbounded for
  general administration; high friction for low risk reduction on a
  single-owner host. The deny list plus `guarded` allow list covers the cases
  that matter without that cost.

## 2026-10-14 update: classifier tuning (A14-C9, `PATTERNS_VERSION` 16)

The 2026-10-14 audit corpus showed the heuristics drifting in both directions; the
reproduced cases are fixed. The classifier is still not a boundary: a permitted shell
command is not contained by it, and `guarded`/`readonly` remain advisory for anything the
patterns do not name.

- **Under-classified, now escalated.** Tier 3: `rm \<newline>-rf` (line continuations are
  removed before matching, as the shell does), `sudo -u root reboot`, `nice -n 10 reboot`,
  `timeout 5 reboot` (wrappers with arguments), `redis-cli FLUSHALL|FLUSHDB`. Tier 2:
  `systemctl start|enable|reload|...` (including with `--user`/`-H host`), `service ...
  start`, `useradd`/`usermod`/`groupadd`/`chpasswd`/..., `iptables -A/-I/-D/...`, `nft add/
  delete/...`, `firewall-cmd --add/--permanent/...`, `kubectl exec|drain|cordon|patch|edit|
  create|...` after global flags, `redis-cli shutdown|config set`, `docker-compose`, and a
  `>`/`>>`/`tee` into `~/.ssh/`, `authorized_keys`, a shell rc file, `sudoers`, /root,
  /boot, /usr, /bin, /sbin, /lib*, /opt, /srv, /sys or /var/{spool,lib,www}. Account,
  firewall and cache commands match in command position only, so `man useradd` does not.
- **Over-classified, now lower.** `crontab -l`, `docker compose ps|logs|config|...`, and a
  privilege wrapper named by a read-only command (`grep sudo /var/log/auth.log`,
  `man sudo`, `echo sudo`). Other segments of the same line are still scanned, so
  `grep x f | sudo tee y` stays Tier 2, and a line that can evaluate text
  (`echo 'sudo id' | sh`, `eval`, `$(...)`) keeps the privilege tier.
- **Verification.** Every case has a positive and a near-miss test
  (`tests/test_classifier_v16.py`); a differential run over a realistic corpus and 60,000
  random commands against v15 showed no Tier 3 downgrade except where a line continuation
  joins the lines (`echo hi \<newline>reboot` is one command whose argument is `reboot`).
- **Still heuristic.** Quoting, `eval`, variable indirection, `sh -c` strings, scripts, and
  commands not named above remain Tier 1 (see the limits below).

### STPA trace for the 2026-10-14 tuning (authority and automated decision)

The tier decides whether `guarded` and `readonly` refuse a call and whether the opt-in
Tier-3 broker (ADR 0009) demands a second step, so moving a command between tiers moves
authority. Boundary: `policy.classify`, the policy modes, and the audit record of the
decision; the shell and the remote host are outside it. Controller: the classifier (an
automated decision); human intervention: the operator's deny/allow lists and the audit
review.

- **Losses.** L-1 A destructive or persistent change runs without the refusal or the
  second step the operator configured. L-2 A harmless read is refused, so the operator
  loosens the mode (or stops using it) and the control weakens. L-3 The audit record
  hides what ran.
- **Hazards.** H-1 A command that changes state is admitted as Tier 1 (under-classified).
  H-2 A read-only command is refused as Tier 2/3 (over-classified). H-3 The text the
  classifier sees differs from what the shell executes (line continuations, wrappers).
- **Constraints.** SC-1 (H-1) A named state-changing command is Tier 2 or 3 wherever the
  shell would run it. SC-2 (H-2) The same word as an argument or text of a read-only
  command does not escalate. SC-3 (H-3) The classifier reads the command as the shell
  does for the cases it models: continuations outside single quotes are removed, and
  wrappers with arguments are skipped only at a command boundary. SC-4 Every pattern is
  linear, because classification runs before admission on the event loop.
- **Unsafe control actions.** UCA-1 (not provided) a state change is not escalated:
  `rm \<nl>-rf`, `sudo -u root reboot`, `nice -n 10 reboot`, `systemctl start`,
  `iptables -A`, `kubectl exec`, `redis-cli FLUSHALL`, a redirect into `authorized_keys`.
  UCA-2 (provided unsafely) a read is escalated: `crontab -l`, `docker compose ps`,
  `grep sudo auth.log`, `kubectl get pod delete`, `systemctl --user status stop`,
  `firewall-cmd --permanent --get-zones`, `echo timeout 5 reboot`, `grep redis-cli FLUSHDB`.
  UCA-3 (wrong order) a continuation is removed after matching, or inside single quotes
  where it is literal text. UCA-4 (too late) a quadratic pattern delays admission.
- **Causal scenarios.** CS-1 (UCA-1) a model or attacker splits or wraps the command so
  the token the pattern needs is not adjacent. CS-2 (UCA-2) a verb-shaped word is an option
  value or a resource name (`--profile logs`, `get pod delete`), so a pattern that scans
  for the verb anywhere misreads it; the patterns therefore model option arity for
  `systemctl`, `kubectl` and `docker compose` and treat a flag value as a value. CS-3
  (UCA-3) a literal `\<newline>` inside `printf '...'`; the scan keeps single-quoted spans.
  CS-4 (UCA-4) option runs repeated thousands of times; every repetition is bounded.
  CS-5 (UCA-1) a read-only command's output is executed: `echo 'sudo -n touch /x' | sh`,
  `$(echo sudo ...)`, `eval`. Naming `sudo` after `echo` is data only if nothing evaluates
  the text, so the reader exemption is switched off for any line with an interpreter or
  `xargs` after a pipe, `eval`/`source`/`exec`, a `sh -c` string, a backtick, `$(` or `<(`
  (`test_a_real_privilege_wrapper_still_escalates`).
- **Trace.** SC-1 and UCA-1: `test_wrapped_or_continued_destructive_commands_are_tier3`,
  `test_state_changes_that_were_tier1_are_now_tier2`, `test_wrappers_with_arguments_need_a_command_boundary`.
  SC-2 and UCA-2: `test_near_misses_stay_tier1`, `test_read_only_commands_no_longer_over_classify`,
  `test_a_real_privilege_wrapper_still_escalates`. SC-3: `test_line_continuation_is_removed_before_matching`.
  SC-4: `test_new_patterns_are_linear_on_adversarial_input` and `pytest -m fuzz`. All in
  `tests/test_classifier_v16.py`.
- **Assumptions and limits.** An unbalanced quote makes the continuation scan fall back to
  removing every continuation (the conservative direction). Here-document bodies are not
  tracked. Quoting, `eval`, variable indirection, `sh -c` strings, scripts and unnamed
  commands stay Tier 1; wrappers chained behind other wrappers (`sudo nice reboot`) are not
  followed. The deny-list probe reads the raw text. This is a heuristic with an operator
  override, not a boundary; the no-sandbox posture (ADR 0002) is unchanged.

## Addendum 2026-10-14: the tier now has a stated basis and reaches the caller

`policy.assess()` returns the tier with the reason it was chosen (`BASIS_*` strings), and
`PolicyDecision.basis` carries it to the runner. In `open` mode (the default, which refuses
nothing) the tier and basis now also reach the caller as a trailing `[NOTICE ...]` line for
Tier 2 and Tier 3 calls. Admission rules are unchanged. See
[ADR 0013](0013-open-by-default-with-unsafe-notices.md).


## 2026-11-02: equivalent scan gates (patterns version 17)

This performance repair addresses SC-4/UCA-4 without changing SC-1/SC-2
classification intent. The risk is a false-negative prefilter (H-1/UCA-1), so
gates use necessary syntax only: every separated delete rule consumes whitespace
immediately before a dash or slash; the drive-format rule consumes a colon. The
complete matcher and optimized matcher share rule sources. Unicode whitespace,
positive/near-miss fixtures, generated command sequences and arbitrary Unicode
inputs compare the optimized path to the full matcher. The privilege fast path
skips context processing only when no original privilege keyword exists; replacing
whole reader segments with a space cannot create one. Regex heuristics remain
heuristics, not containment. No new dependency or runtime posture change.

Rollback restores the previous complete runtime. Acceptance requires unchanged
classification on the regression corpus, existing timing limits, full tests and
fuzz gates; measured improvements are host- and workload-dependent.

ASCII-only inputs also use equivalent ASCII regex variants for common Tier-3
and Tier-2 scans. Inputs containing any non-ASCII character retain the original
Unicode regexes; replacing a published table disables its optimized variant.
Differential tests cover both paths.

## 2026-12-15: audit corrections (patterns version 19)

The 0.6.0 pre-release audit reproduced both drift directions again against version 18; the
control-plane and HTTP cases are recorded in [ADR 0022](0022-classifier-modern-surface.md).
This note extends the 2026-10-14 STPA trace; the IDs are reused.

- **UCA-4 (too late), new instance.** `_CMD` read an assignment word before a command as
  `\w+=\S*\s+`. In a long word of `;a=;a=...` every `;` started a command position whose
  `\S*` ran to the end of the word: quadratic (2.6 s for 24 KB, x4 per doubling, with the
  default 2 MiB input) in about six command-position rules, holding the GIL in the worker
  thread so the event loop stalled. CS-4 now also covers repeated separators inside one
  word. SC-4 holds again: the value is taken possessively and may contain at most four
  separator characters, so each part of a word is scanned by a bounded number of starts.
  Verified by `tests/test_classifier_v18.py::test_new_patterns_stay_linear` (new `;a=`,
  `&&a=`, `|a=`, `(a=`, `$(a=`, backtick and newline units) and
  `tests/test_classifier_v19.py::test_assignment_runs_are_linear`. A newline cost three
  times a `;` (`\na=` 1.9 s for 200 KB against 0.6 s, over the 3 s bound on CI): `^`
  under MULTILINE and a newline in the separator class made every line two command
  starts, and the whitespace after an assignment ran into the next line, so each start
  scanned six lines. A newline is now one start (`^`) and an assignment's whitespace stays
  on its line, with no tier change (0.4 s;
  `test_a_newline_costs_no_more_than_a_semicolon`).
- **UCA-1 (not provided), new instances.** `rm -v -rf`, `rm --verbose -r`, `rm -vr` (the
  rule wanted the r/f flag first); `su -c 'reboot'`, `run0 reboot`, `runuser -u x --
  reboot` (not wrappers, not privilege); `git branch -D`, `git checkout -- .`, `git stash
  clear`, `chmod 000 -R`, `ufw reset`; `terraform state rm`, `rsync --delete`, `psql -c
  'DELETE FROM ...'`. SC-1 now covers them: an `rm` short-option cluster holding r/R/f, or
  a long form, anywhere in its first 17 words of the same command (words separated by
  blanks or an escaped newline, not by a bare newline); `su`, `run0`, `runuser`
  and `machinectl shell` are privilege escalation in command position, and what they (and
  `pkexec`, `ssh host`, `kubectl exec ... --`, `docker exec`, `watch`, `nsenter`,
  `unshare`, `systemd-run`, `strace`, `parallel`, `chroot DIR`, `flock FILE`, `find -exec`)
  run is in command position, as is a command after `then`, `do`, `else`, `!` or `{`, or
  after an assignment whose quoted value holds spaces (`A="x y" cmd`). Verified by the Tier-3 and Tier-2 groups of
  `tests/test_classifier_v19.py`. Review: the `curl -G` read exemption covered the data of
  every transfer in the command, so `curl -G URL --next -d x URL` (a POST) was Tier 1;
  with `--next` or `-:` in the command it no longer applies
  (`test_curl_get_exempts_no_data_of_another_transfer`).
- **UCA-2 (provided unsafely), new instances.** A `su` that is only a file name (`cat
  /etc/pam.d/su`) must not escalate, so the new privilege names count in command position
  only (SC-2; `test_privilege_wrapper_names_as_data_stay_tier1`). Review: `ssh host`,
  `kubectl exec ... --` and `docker|podman exec ctr` matched after any word, so `echo ssh
  host reboot` and `grep -n 'ssh host reboot' docs/runbook.md` were Tier 3. They now count
  where they run themselves: at a command start, after a wrapper of the command-position
  rule, or within the first eight words of a command that does not only read or print
  (`echo`, `printf`, `grep`, `man`, ... as in the privilege reader rule). Any other leading
  program counts, so the forms no list holds keep their tier (`firejail`, `busybox`,
  `torsocks`, `sshpass -e`, `sg grp -c '...'`, `script -qc '...'`, `tmux new -d '...'`),
  and a reader piped into something that runs its output (`echo '...' | sh`, `| at now`,
  `| xargs`) is not data (`test_wrapped_remote_commands_keep_their_tier`,
  `test_remote_wrappers_named_by_a_reader_are_data`). The argument scans of `git branch`,
  `git checkout` and `git push --delete` crossed a newline into the next command (`git
  branch --list<newline>ls -d .` was Tier 2); they stop at an unescaped newline
  (`test_argument_scans_stop_at_a_newline`).
- **Residuals.** A recursive `rm` or an HTTP write named in quoted text (`git log --
  'rm -rf'`, `grep -rn 'curl -X DELETE' docs/`) is still Tier 2 or 3, an accepted
  over-classification (H-2): the same text is a command under a wrapper the classifier
  does not list (`sg -c`, `script -qc`, `firejail`, `busybox`), and the classifier fails
  toward the higher tier. A correction never lowers a write that version 18 caught
  (`tests/test_classifier_v19.py::test_no_tier_is_lower_than_v18_except_the_listed_reads`). An assignment value with more than four separator characters is not skipped,
  so the command after it is not in command position. Wrappers outside the listed ones
  (`sg`, `script -c`, `firejail`, `busybox`) are not followed by the command-name rules,
  except into `ssh host` or a container `exec`. An `ssh host` more than eight words into a
  command led by an unlisted wrapper is not followed. A reader's quoted text that names
  `ssh host reboot` and is run by other means than a pipe from that reader (`at now <<<
  '...'`) is data to the classifier. `find -exec` still counts after any word (`echo find
  . -exec reboot` is Tier 3, accepted). The version-18 `rm` long-option scan is kept as it
  was, so `rm x; ls --force` stays Tier 3 (accepted, SC-10).

## 2026-12-15: what the shell sees (H-3, patterns version 19)

More H-3 cases are modelled: the text the classifier sees now includes the decoded
`env_json` overlay, so a JSON escape cannot hide a word; `session_send` is classified as the
line editor submits it (erase keys applied, each submitted line separately), and input the
model cannot follow (other control bytes, history expansion) is opaque instead of read as
literal text; a reference resolves after an inline `cd`, through `PATH` and with the
overlay's `HOME` as the shell resolves it, or is left unresolved (after a `cd` the shell
may survive failing, the directory is not known); the startup file of `bash --rcfile` is
read like a script; `/usr/../tmp/x` is not a system path. SC-3 is extended accordingly, verified by `tests/test_binding_v19.py`
(ADR 0020 and ADR 0022 amendments). This note changes no tier table; the audit
corrections above do.

## 2026-12-27 — Malformed SSH targets (A24-R4)

The runner owns the decision and the terminal audit record. If constructing
the probe raises on a host token, the operator loses the record (L-3).
Skipping the original text or a later host could also miss a configured
deny (H-3, L-1). Keep the original text and continue checking the other
tokens. Apply SC-3 and SC-4 without DNS or an unbounded conversion to an
integer. The existing runner still checks size and policy first. Reject
invalid targets before a connection, a scan or a new listener can start.

Exercise malformed inputs, a mixed host list and an equivalent numeric
address in `tests/test_admission_guards.py`. No tier table changes.
The check cannot predict a resolver's answer. Reverting can leave a
failed call unrecorded again and cannot reconstruct earlier records.

### 2026-12-28 · Options before a verb (A24-C2)

<span class="rs-unreleased">Not in v0.7.0</span> The server must decide before a command runs. A
client can omit context and a model can mistake the value of an option
for an action. If an install or a high-impact Git, service or infrastructure
operation reads too low (L-1, H-1, UCA-1, CS-1), the operator can lose a
refusal or confirmation. If a value looks like a verb (L-2, H-2, UCA-2,
CS-2), refusing a harmless read encourages overly broad allow rules.

SC-1 through SC-4 apply to the approved spellings. Read up to six global
options, consuming a known value with its flag. Stop at an unescaped
command break or a positional word. Avoid ambiguous choices between a
valued and a boolean flag. Preserve the existing order of explicit deny,
mode and confirmation checks. Exercise paired changes and reads, flags at
the bound, repeated input, the full-regex reference and the earlier tier
corpus in `tests/test_classifier_v19.py` and `tests/test_classifier_scan_gates.py`.

This is a discrete check. Delay matters if a scan keeps other calls from
completing. A seventh option, an unknown option's arity, quoting, aliases,
text supplied as data and future CLI changes can still change the result.
Check actual target and arguments before approval. Use host permissions
for a hard boundary. Reverting the pattern table restores earlier misses.
Review outstanding challenges and allow rules when changing versions.

### 2026-12-28 · Optional logical deny probes (A24-C5)

<span class="rs-unreleased">Not in v0.7.0</span> In CS-C5.1 the operator's deny expression matches the
command they see, but the client submits a continuation or a nested command
(H-3, L-1). With `RELAY_SHELL_POLICY_DENY_LOGICAL=true` use the logical lines
and bounded command strings the classifier already sees. Keep the tool name
and the original probes. The expression and the tiers stay the same.

SC-C5.2 prevents a nested allow from admitting its enclosing call. Never
extend the allow probe. Keep locally read files out of the extra checks
and never echo the extra text in the decision. Data can resemble commands
(H-2, L-2), and dynamic expansion can still hide them. `tests/test_policy.py`
checks positive and near matches, interactive readings, mode precedence,
script data, raw fallback and the audited refusal. Disable the switch to
restore the original behavior.

### 2026-12-28 · Deletion of backups, volumes and guests (A24-C4)

<span class="rs-unreleased">Not in v0.7.0</span> In CS-C4.1 a model proposes a routine cleanup. The
operator may lose data or a guest if the relay rates the action Tier 1
and skips configured checks (L-1, H-1, UCA-1). Some tools distinguish
removing a reference from reclaiming space. Rate both steps Tier 3 for
the [listed commands](../runbook.md#storage-backup-and-guest-deletion).
Recovery depends on the tool, version and remaining copies.

Keep SC-1 through SC-4. Use command position and bounded global options.
A name supplied to an inspection command or an option can look like a
deletion verb (CS-C4.2, H-2, L-2, UCA-2). Check the paired examples and
repeated options in `tests/test_patterns.py`. Check admission before
confirmation with a stub executor in `tests/test_policy.py` (CS-C4.3).
Open mode still admits these commands. Returning to the earlier table
loses this detection. It cannot restore deleted data.
