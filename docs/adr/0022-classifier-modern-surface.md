# ADR 0022: Control planes, HTTP APIs and code the classifier cannot see

- Status: Accepted
- Date: 2026-12-14
- Updated 2026-12-15: audit corrections (patterns version 19), see the section of that date.
- Amended 2026-12-24: the patterns see the logical lines of the shell (patterns version 22), see
  the last section.

## Context

The tier classifier (ADR 0003) matches command text against regex tables. The tables grew
around a host operator's vocabulary: `rm -rf`, `mkfs`, `dd`, `systemctl`, package managers,
`git push --force`, SQL `DROP`. A command that matches nothing is Tier 1, and ADR 0003
describes the classifier as one where "ambiguity rounds up".

An AI client works mostly with other commands. Reproduced against patterns version 17, each
of these was Tier 1, so `guarded` admitted it with no allow pattern and `open` added no
notice:

- **Control planes.** `aws ec2 terminate-instances`, `aws rds delete-db-instance`,
  `gcloud projects delete`, `az group delete`, `helm uninstall`, `gh repo delete`,
  `vault kv metadata delete`, `kubectl delete namespace` (Tier 2, like any `kubectl delete`).
  On cloud resources each is as final as `rm -rf`, and the local host shows no trace.
- **HTTP APIs.** `curl -X DELETE https://api.example.com/v1/projects/42`, or a `POST` that
  issues a refund. To the classifier, `curl` without `| sh` was a read.
- **Code it cannot see.** `python3 -c 'import shutil; shutil.rmtree("/srv/data")'`,
  `bash ./cleanup.sh`, `x=rm; $x -rf /srv`, `echo <base64> | base64 -d | sh`. The command
  text does not contain what runs. The classifier reported "no state-changing pattern", a
  claim it was in no position to make.

The last group grows as clients change how they work: a model writes a short script or inline
Python more often than it types a long command line. The confirmation broker (ADR 0020)
already finds the scripts a command runs and hashes them. The classifier had no such step.

The default posture is open (ADR 0013). This decision must not add a default-on refusal. It
changes what the classifier reports, and what the opt-in `guarded` mode refuses.

## Decision

**Patterns version 18.** New rules in the tier tables:

- *Tier 3*: in command position, a cloud or platform CLI (`aws`, `gcloud`, `gsutil`, `az`,
  `oci`, `doctl`, `hcloud`, `linode-cli`, `scw`, `ibmcloud`, `openstack`, `eksctl`, `fly`,
  `flyctl`, `heroku`, `vercel`, `netlify`, `firebase`, `supabase`, `wrangler`, `gh`, `glab`,
  `vault`, `consul`, `nomad`, `helm`) followed, within its first eight words, by a
  delete-family verb (`delete`, `destroy`, `terminate`, `purge`, `drop`, `uninstall`,
  `deregister`, `deprovision`, `decommission`, `wipe`, `remove`, `rm`, `rb`, alone or as
  `delete-...`). Also `kubectl delete` of namespaces, volumes, CRDs or nodes, or with
  `--all` / `-A`; `dropDatabase(`; `drop schema`; and an HTTP `DELETE` by `curl`, `xh`,
  HTTPie, `wget`, `gh api` or `Invoke-RestMethod` / `Invoke-WebRequest`.
- *Tier 2*: a create/update-family verb after the same CLIs; `helm install|upgrade|rollback`;
  and an HTTP `POST`, `PUT` or `PATCH`, by a method flag or a flag that sends a body (curl
  `-d`, `--data*`, `--json`, `-F`, `--form`, `-T`, `--upload-file`; wget `--post-*` and
  `--body-*`; `gh api -f/-F/--field`).
- Read verbs (`describe`, `list`, `get`, `show`, `view`, `ls`) stay Tier 1, and a plain
  `kubectl delete pod` stays Tier 2: its controller recreates the pod. `release` and `run`
  are also command groups: followed by a read subcommand (`gh release view`, `gh run list`)
  they are reads, not the changing verb.

**An opaque floor.** A command whose effect its text does not show is raised to
`RELAY_SHELL_POLICY_OPAQUE_TIER` (1 to 3, default 2). The basis reads `runs code the
classifier cannot see: <reasons>`, and the `[NOTICE ...]` advice says the tier is a floor,
not an assessment. The reasons are:

- `eval` in command position.
- A command name built at run time (`$x`, `"${TOOL}"`, `$(...)` or a backtick in command
  position). `echo $x` and `x=$(date)` are not affected.
- A program read from a pipe (`| sh`, `| bash -s`, `| python3 -`) or from process
  substitution (`bash <(...)`, `source <(...)`). `| python3 -m json.tool` and `| xargs` are
  not affected.
- `sh -c $VAR`, a shell program taken from an expansion.
- Inline code of a non-shell interpreter: `python -c`, `node`/`deno`/`bun` `-e`/`-p`, `ruby
  -e`, `perl -e`, `php -r`, `osascript -e`, `pwsh -EncodedCommand`. Its text is present, but
  the tables do not know library calls such as `shutil.rmtree`.
- A here-document program for such an interpreter (`python3 - <<'EOF'`).
- A script, or a program outside the system directories (`./deploy`, `~/bin/x`), that the
  command runs and whose text the relay did not read. The references come from the parser
  ADR 0020 uses for confirmation binding. Every reference counts, also past the 32 the relay
  reads.
- A `shell_script` call with the `python` interpreter.
- A command too long to check for scripts (over 64 KiB).

The floor only raises a tier. A command whose patterns put it at or above the floor keeps
its pattern basis. The floor applies to the tools whose policy text is a command a shell runs
(`shell_exec`, `shell_script`, `shell_spawn`, `ssh_exec`, `ssh_spawn`, `ssh_fanout`,
`session_send`).

**Local scripts are read, not just named.** For `shell_exec`, `shell_spawn`, and
`shell_script` with a shell interpreter (compared trimmed and case-insensitive, as the
executor compares it), the relay reads each shell script the command runs:

- Bounds: at most 32 references, 512 KiB a file and 1 MiB in all; no read passes what is
  left of the total. The file must be a regular file with no NUL bytes, opened by its
  resolved path and non-blocking, so a FIFO cannot stall the reader.
- Only shell text is read. A script run by another interpreter (`python3 job.py`,
  `perl x.pl`) and a program whose `#!` line names one stay opaque: the classifier's
  patterns are shell patterns, and reading such code as shell would hide it from the floor.
  A file that another interpreter runs stays opaque even if a shell also runs it.
- What it holds is classified with the command. A script containing `rm -rf /srv` makes the
  call Tier 3; a script that only echoes leaves it Tier 1.
- Hidden-code reasons found inside a script also apply.
- A compiled program whose real path is in a system directory counts as installed software,
  so a virtualenv's `bin/python` is no longer hidden code.
- A reference that cannot be read whole stays opaque. A script that ran over SSH always does.

The reading and, for inputs over 16 KiB, the scan run in a worker thread, off the event
loop.

`server_info` reports `policy_opaque_tier` and `patterns_version`. In `guarded` mode with
`RELAY_SHELL_POLICY_OPAQUE_TIER=1`, a config warning says that hidden code runs as Tier 1.

## Consequences

- `open` refuses nothing new. Its results carry more notices: a control-plane delete or an
  HTTP `DELETE` now reads Tier 3, and running a local program reads Tier 2 unless its
  contents show otherwise.
- `guarded` refuses more:
    - control-plane and API changes;
    - inline code, `eval`, and any script it cannot read.
    An operator who relied on `guarded` admitting `./deploy.sh` adds an allow pattern
    (`^shell_exec \./deploy\.sh\b`), or restores the old behaviour with
    `RELAY_SHELL_POLICY_OPAQUE_TIER=1`.
- `RELAY_SHELL_POLICY_OPAQUE_TIER=3` puts hidden code behind the opt-in Tier-3 confirmation
  (ADR 0009), whose content binding (ADR 0020) then pins the scripts the approver saw.
- Audit and metrics record the higher tiers. Dashboards that count Tier 2+ calls will see a
  step on upgrade.
- A script edited between classification and execution runs as edited. The confirmation
  binding closes that gap for Tier 3; for lower tiers the classifier reads what was on disk
  at admission.
- The classifier is still a heuristic over text (ADR 0003). An AI client that holds cloud
  credentials can act through an SDK or a program the relay never sees. Scope credentials
  given to an AI client to what it needs: the classifier cannot stand in for that.

## STPA

Controlled process: the admission of each call. Controller: `Policy.check`, fed by the
pattern tables, the reference parser and the script reader. Feedback: the tier and basis in
the result notice, the audit record and the `[DENIED ...]` text.

- **Losses.** L-1: an irreversible change to infrastructure or data that no one approved.
  L-2: an operator who trusts a tier the classifier had no basis for. L-3: the relay stops
  doing ordinary work (every command refused or slowed).
- **Hazards.**
    - H-1: a destructive control-plane or API call is classified Tier 1 (→ L-1).
    - H-2: code whose effect is hidden from the text is reported as having "no state-changing
      pattern" (→ L-1, L-2).
    - H-3: the new rules or the floor refuse in `open`, or flag ordinary reads (→ L-3).
    - H-4: reading scripts blocks the event loop or reads unbounded input (→ L-3).
- **Unsafe control actions.**
    - UCA-1 (not provided): no Tier 3 for `aws ... delete-*`, `kubectl delete namespace`,
      `curl -X DELETE` (H-1).
    - UCA-2 (provided unsafely): Tier 1 for inline code, `eval`, a computed command name, a
      piped program or an unread script (H-2).
    - UCA-3 (provided unsafely): a read verb or a near-miss (`man aws`, `echo $x`,
      `| python3 -m json.tool`) raised (H-3).
    - UCA-4 (provided unsafely): a script read without bounds or on the event loop, or a
      FIFO opened blocking (H-4).
    - UCA-6 (provided unsafely): code in another language read as shell and treated as seen,
      so neither its patterns nor the floor apply (H-2).
    - UCA-5 (provided too late): the classification of a large input stalls other calls (H-4).
- **Constraints.**
    - SC-1 (UCA-1): delete-family verbs after the listed CLIs, and the kubectl and HTTP rules,
      are Tier 3. Verified by
      `tests/test_classifier_v18.py::test_destructive_control_plane_commands_are_tier3`.
    - SC-2 (UCA-1): create/update verbs and HTTP writes are Tier 2. Verified by
      `test_changing_control_plane_commands_are_tier2`.
    - SC-3 (UCA-2): each hidden-code form is named. Verified by `test_hidden_code_is_named`,
      `test_floor_raises_and_names_the_reason`, `test_remote_scripts_stay_opaque`,
      `test_tool_supplied_reason_applies`, `test_long_command_is_opaque` and
      `test_unreadable_scripts_stay_opaque`.
    - SC-4 (UCA-2): the floor never lowers a pattern tier. Verified by
      `test_floor_never_lowers_a_pattern_tier`.
    - SC-5 (UCA-3): read verbs and near-misses stay Tier 1. Verified by
      `test_reading_commands_stay_tier1` (including `gh release view` and `gh run list`),
      `test_visible_commands_have_no_opaque_reason`,
      `test_installed_programs_are_not_code_references` and
      `test_link_to_an_installed_program_is_resolved`.
    - SC-6 (H-3): `open` refuses nothing new. Verified by `test_open_server_notices_the_floor`
      and the existing open-mode tests in `tests/test_notices.py`.
    - SC-7 (UCA-4): reads are bounded per file and in total, text only, local tools only,
      and non-blocking. Verified by `test_unreadable_scripts_stay_opaque`,
      `test_scripts_are_read_only_for_local_tools`, `test_reads_never_pass_the_remaining_budget`,
      `test_a_fifo_script_never_blocks_the_reader` and
      `test_references_past_the_read_bound_stay_opaque`.
    - SC-9 (UCA-6): only shell text is read. Verified by
      `test_scripts_of_other_languages_stay_opaque`,
      `test_a_program_runs_in_the_language_its_shebang_names` and
      `test_script_interpreter_is_normalized_like_the_executor`.
    - SC-8 (UCA-4, UCA-5): script tools and inputs over 16 KiB are classified in a worker
      thread; the new patterns are linear. Verified by `test_new_patterns_stay_linear`.
- **Causal scenarios.**
    - CS-1: a client cleaning up a test environment runs `gcloud projects delete` against the
      wrong project. Under `guarded` it was admitted as Tier 1; it is now refused unless
      allowed. With confirmation on, it needs an approval (UCA-1, SC-1).
    - CS-2: a prompt-injected tool result leads the client to run `echo <base64> | base64 -d |
      sh`. The basis now says the relay cannot see what runs, instead of reporting no pattern
      (UCA-2, SC-3).
    - CS-3: a client writes `cleanup.sh` containing `rm -rf` and runs `bash cleanup.sh`. It is
      now Tier 3 from the script's content (UCA-2, SC-3).
- **Residuals.**
    - Text heuristics still miss a determined evasion: an SDK call from a compiled program, a
      script the relay cannot read, or a command assembled across several calls.
    - A local script can change after it is read (closed for Tier 3 by ADR 0020).
    - Scripts on remote hosts are never read.
    - A program under a system directory is trusted by location.
    - Inputs past the 64 KiB reference limit are not parsed for scripts; they get the floor
      instead.

## Alternatives considered

- **Default unrecognised commands to Tier 2.** Every `ls`, `cat` and `grep` would carry a
  notice, and `guarded` would refuse them. The tier would stop carrying information.
- **Parse the shell language properly.** A real parser still cannot see into a script, an
  expansion or a Python call, and it adds a large dependency to a security-relevant path.
  The tables plus a bounded reference parse cover the common forms.
- **Refuse hidden code in `open`.** A default-on refusal, contrary to ADR 0013. An operator
  who wants refusal sets `guarded`, or `RELAY_SHELL_POLICY_OPAQUE_TIER=3` with confirmation.
- **Read remote scripts over SFTP before running.** It adds a round trip and a second SSH
  operation to every remote call, and the remote file can change in between. A remote
  script stays opaque.
- **Classify Python, JavaScript and other inline code with their own tables.** That would
  mean a second heuristic per language, each with its own false negatives. Raising inline
  code to the floor is honest about what the relay knows.

## 2026-12-15: audit corrections (patterns version 19)

The 0.6.0 pre-release audit reproduced the following against version 18 (`guarded` tiers).
The decision above is unchanged; the rules are corrected in both directions. Still a
heuristic over text.

- **Under-classified, now Tier 3** (UCA-1, SC-1): `terraform|tofu apply -destroy` (was 2),
  `terraform state rm`, `terraform workspace delete`, `pulumi stack rm`, `pulumi state
  delete`, `rsync --delete` / `--delete-*` / `--del`, `DELETE FROM` and `TRUNCATE` through a
  SQL client (`psql`, `mysql`, `mariadb`, `sqlite3`, `sqlcmd`, `duckdb`, `clickhouse`,
  `cockroach`, `cqlsh`, ...; matched anywhere because the client often runs inside a
  container) or at the start of a statement (a here-document, `BEGIN; DELETE ...`), MongoDB
  `.drop()`, `.deleteMany()`, `.deleteOne()`, `.remove()`, `.findOneAndDelete()` after
  `mongo`/`mongosh`, and `git push --delete|-d|:ref` (was 2). **Now Tier 2**: `git branch
  -D|-d`, `git checkout -- <path>|-f|.`, `git switch -f|--discard-changes`, `git restore`
  (except `--staged` alone), `git stash clear|drop`, `chmod <mode> -R`, `ufw
  reset|delete|insert|...`, `gh pr checkout --force`.
- **Over-classified, now lower** (UCA-3, SC-5). CS-4: a verb-shaped resource name after a
  read subcommand was taken as the verb: `gh pr view add-login-page` (2), `gh pr diff
  drop-python2` (3), `helm status uninstall-hook` (3), `aws lambda get-function
  --function-name delete-old-snapshots` (3), `gh issue list --label remove` (3). The verb
  is now looked for only before the first read subcommand (`list`, `ls`, `view`,
  `describe`, `get`, `show`, `status`, `watch`, `inspect`, `info`, `diff`, `checks`,
  `browse`, `history`, `wait`, `download`, `template`, `lint`, `cat`, `read`, `explain`,
  alone or as a `get-...` prefix), and the value of a name option (`--*-name`, `--name`,
  `--label`, `--repo`, `-R`, `--title`, `--branch`, `--description`, `--query`) is never
  the verb. `logs` and `search` are not read stops: they are also service names (`aws logs
  delete-log-group`, `az search service delete` stay Tier 3). `release` and `run` are
  reads when a read subcommand follows directly or after one group word (`gcloud run
  services describe`).
- **`gh pr checkout` and `gh repo clone`** change only the local checkout: they are Tier 1
  like `git checkout <branch>` and `git clone`, and they stop the verb search like a read.
  `gh pr checkout --force` resets the local branch to the pull request and is Tier 2.
- **HTTP reads** (UCA-3): `| python3 -m json.tool` after curl or wget is no longer a
  program piped into an interpreter (this decision already listed it as benign for the
  opaque floor; the Tier-2 pipe rule did not follow). `curl -G` / `--get` sends `-d` and
  `--data*` in the URL of a GET; `-T`, `-F` and `--json` still count. The exemption does
  not apply when the command has a transfer separator (`--next` or `-:`): each transfer
  has its own options, so `curl -G URL --next -d x URL` POSTs and is Tier 2 (review; it
  was Tier 1, below version 18). A `gh api graphql`
  call is a read when an inline `query=` field starts with `query` or `{`, the next 1024
  characters hold no `mutation`, and no `--input` body is given; a `-F query=@file` is not
  read and stays Tier 2.
- **HTTP rules stay unanchored** (UCA-1 over UCA-3, new SC-10: no correction lowers a
  write that version 18 caught). The curl, xh, HTTPie, wget, `gh api` and
  pipe-into-interpreter rules match anywhere, so `grep -rn 'curl -X DELETE' docs/` is
  Tier 3. Anchoring them in command position was tried and reverted in review: an HTTP
  client is run by more wrappers than any list holds (`sg docker -c '...'`, `script -qc`,
  `firejail`, `busybox`, `torsocks`, `proxychains`, `faketime`), and each would have
  dropped a `DELETE` to Tier 1. Quoted text naming an HTTP write is an accepted
  over-classification; the CL-14 exemptions (`| python3 -m json.tool`, `curl -G`, a
  `gh api graphql` query) apply wherever the rule matches. The command-name rules (power,
  accounts, firewall, control-plane CLIs) are command-position rules; to see what wrappers
  run, command position now also follows `ssh [options] host`,
  `kubectl exec ... --`, `docker|podman exec [options] container`, `find -exec`, `watch`,
  `nsenter`, `unshare`, `systemd-run`, `strace`, `parallel`, `chroot DIR`, `flock FILE`,
  `pkexec`, `run0`, `runuser`, `su -c`, the keywords `then`, `do`, `else`, `!` and `{`,
  and an assignment with a quoted value (`A="x y" cmd`). These only raise tiers.
  `ssh host` and the container `exec` forms are followed only where they run themselves
  (review): at a command start, after one of the wrappers above, or within the first
  eight words of a command that does not only read or print (`echo`, `printf`, `grep`,
  `man`, ...), unless that reader's output is piped into a shell, an interpreter, `xargs`
  or `at`. So `echo ssh host reboot` and `grep -n 'ssh host reboot' docs/runbook.md` are
  Tier 1 (version 18: 1), while under any other leading program (`sg grp -c '...'`,
  `script -qc '...'`, `firejail`, `busybox`, `torsocks`, `sshpass -e`, `tmux new -d
  '...'`) `ssh host reboot` stays Tier 3. Every command of the version-18 fixture keeps
  its tier. The argument scans of `rm`, `git push --delete`, `git branch` and `git
  checkout` no longer cross a bare newline (`git branch --list<newline>ls -d .` is Tier 1);
  an escaped newline still joins the words.
- **Trace.** SC-1: `tests/test_classifier_v19.py::test_irreversible_forms_are_tier3`,
  `test_local_discards_and_firewall_resets_are_tier2`, `test_changing_verbs_keep_their_tier`,
  `test_http_writes_keep_their_tier`. SC-5: `test_read_subcommands_with_verb_like_names_stay_tier1`,
  `test_reads_no_longer_over_classify`, `test_near_misses_keep_their_tier`. SC-10:
  `test_wrapped_http_writes_keep_their_tier` (20 wrappers) and
  `test_no_tier_is_lower_than_v18_except_the_listed_reads`, which compares 3,741 commands
  (2,132 wrapper x command combinations, the test suite's string literals the redactor
  leaves alone, the CL-13/CL-14 cases) with their version-18 tiers vendored in
  `tests/fixtures/classifier_v18_tiers.json`; only 19 listed reads are lower. Also
  `test_quoted_write_text_is_an_accepted_over_classification`,
  `test_curl_get_exempts_no_data_of_another_transfer`,
  `test_wrapped_remote_commands_keep_their_tier` (31 wrappers x 3 remote forms),
  `test_remote_wrappers_named_by_a_reader_are_data`, `test_argument_scans_stop_at_a_newline`.
  SC-8: `test_new_rules_stay_linear` (every new rule on 200 KB of repeated units) and
  `test_a_newline_costs_no_more_than_a_semicolon` (a newline-separated input cost three
  times a `;`-separated one: each line was two command starts).
- **Residuals.** A GraphQL document longer than 1024 characters before its `mutation`
  reads as a query. A SQL statement in a file (`psql -f cleanup.sql`, `mysql < x.sql`) is
  not read. Quoted text that names an HTTP write (`grep`, `echo`, `man`, `git log --`)
  is over-classified as the write (accepted, see above). A read stop word used as a group name (none known among the listed CLIs)
  would hide the verb after it. An `ssh host` more than eight words into a command led by
  an unlisted wrapper is not followed. With `--next` in a curl command, a `-G` transfer's
  data is Tier 2 too (accepted over-classification).

## Amendment (2026-12-15): patterns version 19, what the floor sees

An audit found hidden code the floor missed. This amendment leaves the tier tables to the
note above; the reference parser, the policy text and the opaque reasons changed (also
`PATTERNS_VERSION` 19). Each
change only adds an opaque reason or an unbound listing: `open` refuses nothing new, and
`guarded` refusing hidden code is the behaviour this ADR describes.

- **More references found.** After shell keywords (`if`, `then`, `do`, `{`, `!`), inside
  the command strings of `bash -c`, `sh -c`, `env -S`, `su -c` and `flock -c`, and behind
  `xargs`, `find -exec`, `busybox`, `taskset`, `flock`, `watch`, `strace`, `ltrace`,
  `runuser`, `su`, `run0`, `systemd-run`, `pkexec`, `chroot` and `builtin` (ADR 0020
  amendment). Option values (`python -W`, `-X`, `bash -o`, `sudo -u`) are no longer taken
  for the script, and a `#` inside a word is not a comment. A relative reference after a
  `cd` the shell may survive failing (`cd /dir; ./x.sh` without `set -e`) is named as
  `./x.sh (cwd unknown)`, not read from `/dir`.
- **Code loaded first.** The file of `bash --rcfile`/`--init-file` is read and classified
  like a script (`bash --rcfile ./rc -i -c true` was Tier 1 whatever `rc` held); a path
  given to `node --require`/`--import`/`--loader`, `ruby -r`, `bun`/`deno --preload` or
  `php -z` is named, with inline code as well; `fish -C` text is scanned. An option naming
  where code is loaded from gives `an option that loads code (...)`: `ruby -I`, `perl -I`,
  `perl -Mlib=`, `php -c`, and `php -d` with `auto_prepend_file`, `auto_append_file` or
  `include_path`, unless every path is under a system directory. `sh`/`dash`/`ksh` take
  no startup-file option (they read `ENV`, already a variable that loads code), nor does
  `zsh` (`ZDOTDIR`).
- **A system prefix is checked after normalisation.** `/usr/../tmp/evil` is not installed
  software.
- **A linked interpreter.** A local program whose real path is an installed shell or
  interpreter is read through it: the script it is given is read (a shell script) or named
  (another language).
- **Programs a read script runs.** References inside a script the relay read are named as
  `a script or program its scripts run (...)` without being read in turn, so reading stays
  within its bounds. A read script too long to check gives
  `a script too long to check for the programs it runs`.
- **A program from standard input.** A non-shell interpreter started with no script, inline
  code or option that ends it (`python3`, `python3 -`, `node`, `shell_spawn perl`) gives
  `a program read from standard input`: the program arrives on stdin or as typed input.
- **Variables that load code.** An assignment in the command (`BASH_ENV=x bash`,
  `export LD_PRELOAD=...`, `env PYTHONPATH=... python3`) or an `env_json` key that makes a
  program load code (`BASH_ENV`, `ENV`, `LD_PRELOAD`, `LD_LIBRARY_PATH`, `PYTHONPATH`,
  `PYTHONSTARTUP`, `NODE_OPTIONS`, `PERL5OPT`, `RUBYOPT`, `GIT_CONFIG_*`, `BASH_FUNC_*`
  and others) gives `a variable that loads code (NAME)`. `PATH` counts only when an entry
  is outside the system directories. The value of a variable that holds a command
  (`PROMPT_COMMAND`, `GIT_SSH_COMMAND`, `PAGER`, `EDITOR`, ...) is scanned as a command.
- **The overlay is classified decoded.** The policy text of the local shell tools adds the
  decoded `env_json` as `NAME=value` lines, so a JSON escape (`\u0072m`) no longer hides a
  word from the tables or from `RELAY_SHELL_POLICY_DENY`. Decoding runs while the tool
  builds its arguments, before `Relay.run`, and never raises: an overlay it cannot decode
  (nested past the recursion limit) adds no lines and gives
  `an env_json overlay that could not be decoded`, so the call is still audited and the
  runner reports its own error.
- **Session input as the line editor sees it.** `session_send` applies Backspace, DEL,
  Ctrl-W, Ctrl-U and Ctrl-C before classifying, and classifies each submitted line. Other
  control or escape bytes (`a line-editing key the classifier does not model`) and a
  history expansion (`!!`, `!-2`, `!str`, `^old^new`; `a shell history expansion`) put the
  call at the floor. A pending line cut at 4096 characters keeps a marker, so later erase
  keys cannot pull hidden text back into view.

Constraints added: SC-11 (UCA-2) each form above is named or found. Verified by
`tests/test_binding_v19.py::test_hidden_references_are_found`,
`test_dot_dot_leaves_the_system_prefix`, `test_a_link_to_a_shell_names_its_script`,
`test_programs_a_read_script_runs_are_named`,
`test_an_interpreter_reading_stdin_is_opaque`, `test_inline_variables_that_load_code`,
`test_a_code_loading_overlay_variable_is_opaque`, `test_the_overlay_is_classified_decoded`,
`test_an_overlay_that_cannot_be_decoded_does_not_raise`,
`test_a_bash_startup_file_is_read_and_bound`, `test_options_that_load_code_are_opaque`,
`test_fish_init_command_is_scanned`,
`test_session_input_applies_erase_keys` and
`test_session_input_the_model_cannot_see_is_opaque`. SC-12 (UCA-3) near-misses stay
visible: `test_visible_commands_stay_visible`,
`test_no_stdin_reason_when_nothing_is_read_from_it`, `test_literal_bangs_are_not_history`
`test_overlay_path_of_installed_directories_is_not_opaque` and
`test_installed_load_paths_stay_visible`. SC-13 (UCA-5) the
tokenizer is linear (it replaces shlex, which was quadratic on a long token):
`test_binding_a_long_command_is_bounded`.

Residuals: a key the classifier models differently from the client's line editor (`readline`
bindings, `vi` mode) can still change the submitted line; files that a read script runs are
named, not read.

## 2026-12-24: patterns version 22

The tier patterns match text, so a line that ends with a backslash has to be joined with the next
one before they see it. Up to v0.6.0 that join did not follow the shell (A24-C1):

- A backslash at the end of a comment joined the next line to the comment. `true # \` with
  `reboot` on the next line was Tier 1.
- The scripts that the relay reads were not joined. A script with `rm \` and `-rf /srv/data` on
  the next line was Tier 1.

Both are Tier 3 now. The reader of
[ADR 0020](0020-confirmation-content-binding.md#reading-the-command-as-the-shell-does-2026-12-24)
decides which backslash the shell removes. The patterns see each text by itself, the command first
and then every script, so a quote that is left open in one does not change how the next one reads.

The reference parser uses the same reader. If it leaves out text that the shell may run, for example
because the nesting passes a bound, the call has the new reason `shell syntax not read in full` and
counts at least as the opaque tier. `open` refuses nothing new.

`bash` 5.3, which Ubuntu 26.04 ships, runs `${ command; }` and `${| command; }` as it runs `$(command)`
(A24-C10). A command begins there for the patterns too now, and the call has that same reason. Up to
v0.6.0 `echo ${ reboot; }` was Tier 1. It is Tier 3 now. `${reboot}` and `${x:-reboot}` name a variable
and its default, so they stay Tier 1.

To the shell, `<( )` and `>( )` are words. The parser reads them that way now:

- A shell or an interpreter that gets its program from one has the reason
  `a program from process substitution`, also behind a redirection. Up to v0.6.0
  `bash <(curl https://example.org/x)` had it and `bash < <(curl https://example.org/x)` did not.
- A shell that a pipe feeds has the reason `a program read from standard input` also when another
  program that the parser knows starts it (`env`, `timeout`, `nohup`), behind `|&` or an assignment,
  and in a group, a subshell, a loop or a `>( )`. Examples are `curl https://example.org/x | env sh`
  and `curl https://example.org/x | (cd /tmp && sh)`. Up to v0.6.0 only a shell directly behind the
  `|` or behind `sudo` had a reason. A24-C9 is about the forms that still have none.
- What follows one that is an argument is an argument as well. Up to v0.6.0
  `diff <(sort a) ./b.txt` named `./b.txt` as a program and so counted as hidden code, and
  `xargs -a <(ls) -n 1 bash ./x.sh` did not name `./x.sh`.

The parser also knows more options of other interpreters
([ADR 0020](0020-confirmation-content-binding.md#reading-the-command-as-the-shell-does-2026-12-24)):

- Code in the text has the reason `inline code` in every spelling of the option, also where v0.6.0
  gave none, as for `lua -e 1`, `Rscript -e 1`, `php -B 1` and `deno eval 1`.
- A program from standard input has its reason for `pwsh -Command -` too. For `awk -f -` and
  `python3 -- -` v0.6.0 named a script `-` instead.
- A file that an option loads is named also behind the code, as in `node -e 1 -r ./x.js`, and so is the
  library in `enable -f ./x.so`. Both have the reason for a script or program.
- A name with a version, such as `node24`, `php8.3` or `python3.14t`, is known, and so is `pypy3`.

If a policy or the confirmation depends on its tier, a line typed into a session is no longer cut at
4,096 characters before it is classified (A24-S17, UCA-18 of
[ADR 0015](0015-signed-operator-approval.md#session-input-in-the-approval-view-2026-12-24)).

The version also covers changes of the redactor, which affect no tier: in session input and `stdin` a
value ends at a control character, it stands on the line of its keyword, the word behind an assignment
or a redirect is not a value, and in `env_json` a value ends with its string (A24-S14 to A24-S16).
Where shells do not agree on which quotes are a pair, no later quote counts. All of this is in
[ADR 0015](0015-signed-operator-approval.md#session-input-in-the-approval-view-2026-12-24).

| Unsafe control action | Constraint | Scenario and test |
|---|---|---|
| UCA-7, provided unsafely: a tier for other lines than the shell runs (H-1, H-2) | SC-14: the patterns see the logical lines of the shell, for the command and for every script that is read | CS-5, a comment that ends with a backslash: `test_the_classifier_sees_the_logical_lines`, `test_a_read_script_is_joined_before_it_is_classified`. The reverse, text that the shell keeps apart: `test_the_classifier_joins_only_what_the_shell_joins` |
| UCA-8, provided unsafely: a tier that leaves out a command, because the shell runs it in a form that the patterns do not know (H-1, H-2) | SC-15: the patterns know each form that starts a command, and the call has a reason if the parser does not read the form | CS-6, `${ command; }` in a newer `bash`: `test_a_command_in_braces_counts`. The reverse, the name or the default of a variable: `test_the_name_or_the_value_of_a_variable_is_no_command` |

The tests are in `tests/test_binding_syntax.py`, those for UCA-8 in `tests/test_classifier_v19.py`.
Those for `<( )` are `test_a_program_from_a_process_substitution_has_one_reason` and, for the reverse,
`test_a_process_substitution_that_holds_data_adds_no_reason`. For the interpreters it is
`test_inline_code_has_its_reason_in_every_spelling`. About 7,200 other texts keep their
tier: the strings of the test suite, the commands in the documentation and 699 scripts of an Ubuntu
24.04 system.

Residual: the patterns join lines as a POSIX shell does. A quoted command string, which a second
shell reads, and text for PowerShell follow other rules, as before (A24-C7).

### 2026-12-28 · Command strings (A24-C7)

<span class="rs-unreleased">Not in v0.7.0</span> If the outer shell passes a quoted string to
a second shell, joining lines only for the outer one can give too low a
tier. The reference scan already reads these programs under its depth
and character limits. Keep them for the patterns, including those in a
local script already read. Check each for hidden code. Use the highest
tier, keeping the original basis on ties. Do not fetch further scripts.

For an explicit PowerShell `-Command` and for remote and session input,
also check lines joined at an odd number of trailing backticks. The
remote shell is unknown. This conservative view can flag data inside
quotes or comments and does not parse PowerShell or decode programs.
Normal deny and allow expressions still see the original policy text.
Review raised tiers before relying on guarded mode or confirmation.
The existing opaque floor covers a parse stopped at its bound. See
`tests/test_patterns.py` and `tests/test_binding_syntax.py`.

### 2026-12-28 · Shell program input (A24-C9)

<span class="rs-unreleased">Not in v0.7.0</span> When the shell reader identifies a program supplied
by another command, omitting a reason can let it run below the requested
opaque tier. Report `a program read from standard input` for input from
another descriptor, an expansion in a here-string, a substitution in an
unquoted here-document, a function or substitution with unknown input,
or a runner that can supply the program. A shell inside a command string
can inherit the same input. Also keep this reason when a command can
consume part of the separate `stdin` argument before the shell sees it.

An ordinary shell with no indication of hidden input still has no such
reason. Files, process substitutions and pipes keep their existing checks.
A conservative result can include text a shell would leave literal, for
example a dollar sign in a here-string. The reader cannot infer every
program an interpreter may obtain. Use operating system restrictions for
commands that must never run. Check raised tiers and allow rules on update.
See `tests/test_patterns.py` and `tests/test_binding_syntax.py`.
