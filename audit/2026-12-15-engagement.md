# Pre-release audit for 0.6.0, 2026-12-15

- **Baseline**: `rmednitzer/relay-shell` at `8d79363` (`main` after PR #313), 29 commits and
  ADRs 0015 to 0022 past v0.5.3.
- **Scope**: everything changed since v0.5.3, with an adversarial pass over the new
  decisions: the tier classifier and the opaque floor (ADR 0022), confirmation content
  binding (ADR 0020) and signed operator approval (ADR 0015), the shared audit chain
  (ADR 0019), the execution lane (ADR 0017), failure output (ADR 0016, 0018), readiness and
  metrics (ADR 0021), redaction, CI and release workflows, deploy tooling and documentation.
- **Method**: five read-only reviewers, one per slice (classifier and policy; confirmation
  and approval; audit trail and redaction; runtime and HTTP; supply chain, deploy and docs).
  Each finding was reproduced by running code `[V]` or, where that was impossible, shown
  from source `[R]`; the four HIGH findings were re-reproduced independently before any
  fix. Fixes were made per slice; every fix has a regression test that fails against the
  baseline source, and each fix PR passed the full gate on its own and on the combined
  stack. An automated reviewer then read the fix PRs; its findings, and one CI failure, were
  reproduced and fixed in the same PRs (§1, "Review of the fix pull requests"). Posture is unchanged: no sandbox (ADR 0002), the default mode refuses nothing new
  (ADR 0013); corrected tiers apply in `guarded`, as designed.
- **Frozen record** (runbook §8.20). Not retro-edited; later state lands in `BACKLOG.md`.
- **Gates**: baseline `ruff check`, `ruff format --check`, `mypy` clean, the default
  `pytest` run, the `-m fuzz` tests and `mkdocs build --strict` green. Final (combined
  stack, after the review fixes): the same, `pytest` 2607 passed / 19 skipped (Caddy, root, `chattr` and seccomp
  environment skips), fuzz green.

`[V]` verified by running code; `[R]` verified by reading.

## 1. Fixed in this pass

### Redaction and the signed challenge (PR #318)

| ID | Sev | Finding | Fix and evidence |
|----|-----|---------|------------------|
| AU-1 | HIGH | The bare `Authorization:` value ran through glued `;`, `&&`, `\|`, `>`, `$(`, backtick and `)`: `curl -sH Authorization:x http://h/;rm -rf /tmp/v` was recorded, and shown in a signed challenge, as `curl -sH Authorization:[REDACTED]`; the `rm` ran after signing. `token=x>/etc/passwd` and `token=x$(...)` hid the redirect and the substitution. SECURITY.md claimed the opposite `[V]` | Every bare value is one shell word; a structure-aware lexer cuts any redacted span at live shell syntax. Invariant test and fuzz property: redaction never changes the multiset of shell control characters. `tests/test_redaction_structure.py::test_a_glued_command_stays_visible`, `tests/test_fuzz.py::test_redact_never_removes_shell_syntax` |
| CF-1 | HIGH | The signature-mode challenge used the audit view (redacted, 500 characters per value): a fake PEM block, `--password "$(...)"` or padding hid a sub-command from the operator, who then signed it `[V]` | PEM bodies must be key-shaped; a substitution is shown; the challenge is redacted with its own 4096-character bound and carries `"redacted": N` when anything was redacted. `test_a_fake_key_block_does_not_hide_the_commands_inside_it`, `test_confirm_signature.py::test_server_challenge_shows_what_runs` |
| AU-6 | LOW | Secrets recorded verbatim: `*_PASS=`, `redis://:PW@h`, `Cookie:`, `?key=`, `smbclient -U u%PW`, netrc and nmcli passwords, `openssl -k`, `ssh-keygen -N`, `keytool -storepass`, `az login -p`, Vault tokens, Discord webhooks `[V]` | Rules added, linear on 200 KB adversarial inputs. `test_more_secret_shapes_are_redacted`, `test_near_misses_of_the_new_rules_are_left_alone`, `test_v19_rules_stay_linear` |

### Classifier tiers (PR #319)

| ID | Sev | Finding | Fix and evidence |
|----|-----|---------|------------------|
| CL-1 | HIGH | `_CMD`'s assignment run `(?:\w+=\S*\s+){0,6}` was quadratic: `;a=` x 8000 (24 KB) took 2.6 s, x4 per doubling, holding the GIL so the event loop stalled; the default input limit is 2 MiB `[V]` | Possessive, bounded assignment value. 24 KB now 0.06 s. `test_assignment_runs_are_linear`, new units in `test_new_patterns_stay_linear` |
| CL-2 | HIGH | Recursive or forced `rm` after another flag was Tier 1 and admitted by `guarded`: `rm -v -rf`, `rm --verbose -r`, `rm -vr`, `rm -i -rf`, `rm --one-file-system -rf` `[V]` | Any r/R/f option cluster or long form in the command. `test_rm_recursive_or_forced_after_another_flag_is_tier3` |
| CL-11 | MED | Destructive forms under-classified: `terraform apply -destroy`, `state rm`, `workspace delete`, `pulumi stack rm`, `rsync --delete`, SQL `DELETE FROM`/`TRUNCATE`, Mongo `drop()`/`deleteMany()`, `git push --delete`; local discards (`git branch -D`, `checkout -- .`, `stash clear`), `chmod 000 -R`, `ufw reset` `[V]` | Tier 3 for the irreversible forms, Tier 2 for local discards. `test_irreversible_forms_are_tier3`, `test_local_discards_and_firewall_resets_are_tier2` |
| CL-12 | LOW | `su -c 'reboot'`, `run0 reboot`, `runuser -u x -- reboot` Tier 1 `[V]` | Privilege wrappers in command position. `test_wrapped_power_commands_are_tier3` |
| CL-13 | MED | Reads with a verb-shaped name over-classified: `gh pr view add-login-page`, `helm status uninstall-hook`, `aws lambda get-function --function-name delete-old-snapshots` `[V]` | The verb search stops at the first read subcommand and skips name-option values. `test_read_subcommands_with_verb_like_names_stay_tier1` |
| CL-14 | LOW | `\| python3 -m json.tool`, `curl -G --data-urlencode`, `gh api graphql` queries over-classified `[V]` | Exempted. Quoted text naming an HTTP write (`grep 'curl -X DELETE'`) stays over-classified: anchoring the HTTP rules was tried and reverted in review because it lowered `sg -c`, `script -qc`, `firejail` and `busybox` writes to Tier 1. `test_no_tier_is_lower_than_v18_except_the_listed_reads` pins 3,741 commands against their v18 tiers |

### Hidden code and content binding (PR #320)

| ID | Sev | Finding | Fix and evidence |
|----|-----|---------|------------------|
| CL-3 / CF-2 | MED | References resolved against the call's cwd and the relay's HOME, not as the shell resolves them: after an inline `cd`, a slash-less `source` through `PATH`, `~` with an `env_json` HOME. A benign file was read and bound while another ran, and could be swapped after arming `[V]` | Unresolved and listed unbound after a directory change, resolved through the effective `PATH`, `~` from the overlay. `test_the_file_that_runs_is_the_one_bound[cd\|path]`, `test_a_relative_reference_after_a_directory_change_is_unresolved` |
| CL-4 | MED | References missed after shell keywords, inside `bash -c` / `sh -c` / `env -S` / `su -c`, behind `xargs`, `find -exec`, `busybox`, `taskset`, `flock` and other runners, `sudo -iu`, `pwsh -File`, `awk -f` `[V]` | Keywords skipped, command strings rescanned (depth 4), runners followed. `test_hidden_references_are_found` |
| CL-5 | MED | Programs run by a script the relay read were never reported `[V]` | Named as opaque, not read in turn. `test_programs_a_read_script_runs_are_named` |
| CL-6 | MED | A local symlink to an installed shell or interpreter hid its script argument `[V]` | Classified by the real basename. `test_a_link_to_a_shell_names_its_script` |
| CL-7 | MED | `/usr/../tmp/evil` passed the system-prefix exemption `[V]` | Normalised first. `test_dot_dot_leaves_the_system_prefix` |
| CL-8 | MED | An interpreter reading its program from stdin (`python3`, `python3 -`, `shell_spawn perl`) had no opaque reason `[V]` | "a program read from standard input". `test_an_interpreter_reading_stdin_is_opaque` |
| CL-9 | MED | `env_json` joined raw into the policy text: `BASH_ENV`, `LD_PRELOAD`, `PYTHONPATH`, `PROMPT_COMMAND` loaded code with no reason, and a `rm` escape hid a word from the tables and the deny list `[V]` | The decoded overlay is classified; code-loading variables are opaque. `test_the_overlay_is_classified_decoded`, `test_a_code_loading_overlay_variable_is_opaque` |
| CL-10 | MED | `session_send` was classified as raw bytes; readline applies erase keys and history first (`rX\x7fm -rf /srv`, `!!`) `[V]` | Erase keys applied, unmodelled keys and history expansion opaque. `test_session_input_applies_erase_keys` |
| CF-3 | LOW | Mid-word `#` read as a comment; option values (`python3 -W ignore`, `bash -o errexit`) taken for the script `[V]` | Fixed parsing. `test_comments_and_option_values` |
| CF-4 | LOW | `session_send` Tier-3 plans listed no references `[V]` | Listed as "session: cwd unknown". `test_session_references_are_listed_in_the_plan` |
| CF-5 / CL-15 | LOW | A NUL or lone surrogate in a path made `bind_content` raise: the call failed with no audit record `[V]` | "invalid path"; `bind_content` never raises. `test_an_invalid_reference_still_plans_and_audits` |
| AU-4 (binding) | LOW | `content` keys uncapped (one plan wrote a 1 MB record); binding a 1 MB command took 7.65 s `[V]` | Capped like other audit values; linear tokenizer, 3 ms. `test_audit_view_names_are_capped`, `test_binding_a_long_command_is_bounded` |

### Confirmation broker (PR #317)

| ID | Sev | Finding | Fix and evidence |
|----|-----|---------|------------------|
| CF-6 | LOW | Signature verification ran on the event loop, twice per call, with the key inside the signature before checking it was allowed: a slow RSA key stalled the loop 840 ms `[V]` | The key is matched against allowed signers before any cryptography; one verification, in a worker thread. `test_unlisted_key_is_refused_before_any_cryptography`, `test_operation_confirm_verifies_once_off_the_event_loop` |
| CF-7 | LOW | One client arming 256 tokens left every other client's new token evicted at birth, returned as a dead token `[V]` | Per-client share (64); a token that cannot be kept is refused (`confirm_full`). `test_one_client_cannot_fill_the_store` |
| CF-8 | LOW | A lane refusal after a consumed token said "retry later" and recorded nothing about the token `[V]` | `confirm_consumed: true` and the binding on the record; the text says to confirm again. `test_confirmed_call_refused_by_a_full_queue_asks_for_a_new_confirmation` |

### Audit trail (PR #315)

| ID | Sev | Finding | Fix and evidence |
|----|-----|---------|------------------|
| AU-2 | MED | A Tier-3 plan whose binding resolved a non-UTF-8 name wrote a lone surrogate; the relay verified, the evidence verifier aborted the segment on every run for about 90 days `[V]` | Surrogates escaped at record time (hashes of all other records unchanged); the verifier reports per record and continues. `test_undecodable_file_name_is_escaped_and_the_chain_verifies`, `test_verifier_reports_invalid_utf8_per_line` |
| AU-3 | MED | Since ADR 0019 a truncation, or a record lost in a copytruncate window, was covered: later records reused the lost sequence numbers and both verifiers passed `[V]` | The anchor never moves backwards; a visible seam and a degraded sink. `test_a_record_lost_in_a_copytruncate_window_leaves_a_seam`, `test_other_writers_and_rotation_do_not_degrade` |
| AU-4 (tail) | LOW | `audit_tail` re-scanned its buffer per chunk: 32 x 1 MB records took 25.7 s `[V]` | Linear backward read, 8 MiB ceiling per call: 0.03 s. `test_tail_of_large_records_is_linear` |
| AU-5 | LOW | After a torn append the next record was written onto the partial line, and the break could not be approved away `[V]` | The line is terminated first and the sink marked degraded. `test_a_torn_append_is_terminated_after_a_restart` |

### Runtime output and the execution lane (PR #316)

| ID | Sev | Finding | Fix and evidence |
|----|-----|---------|------------------|
| RT-1 | MED | Output cut by the capture cap on a successful call carried no marker (`shell_exec`, `ssh_exec`, each `ssh_fanout` host); with `merge_stderr=false` stderr vanished `[V]` | The capture carries the true total; a marker always follows. `test_shell_exec_cut_by_the_capture_cap_is_marked`, `test_shell_exec_marks_stderr_the_capture_left_out` |
| RT-2 | MED | `ssh_fanout` JSON outgrew `MAX_OUTPUT` after escaping and was cut mid-string: unparseable `[V]` | Each host's share counted encoded. `test_fanout_result_fits_the_limit_and_parses` |
| RT-3 | LOW | An SSH result with no exit status had no prefix, so remote `[ERROR: ` text set `isError` `[V]` | `[exit unknown]` prefix. `test_ssh_exec_without_exit_status_is_never_read_as_relay_text` |
| RT-4 | LOW | A call arriving as a slot was handed to a waiter was refused `queue_full` `[V]` | The slot moves to the waiter at release. `test_handover_does_not_count_the_admitted_waiter_as_queued` |
| RT-5 | LOW | `session_recv` drained bytes whose decoded text it then cut `[V]` | Consumes only what fits. `test_session_recv_returns_every_drained_byte` |
| RT-6 | LOW | No-hosts results of `ssh_check`, `ssh_fanout`, `ssh_keyscan` lacked `isError` `[V]` | `[ERROR: no hosts ...]`. `test_no_hosts_is_a_flagged_error` |

### Supply chain, deploy and documentation (PR #314)

| ID | Sev | Finding | Fix and evidence |
|----|-----|---------|------------------|
| SC-1 | MED | `install.sh` wrote root's backups into the service-owned home: a planted symlink redirected the write `[V]` | Root-owned `/var/backups/relay-shell-installer/preinstall`, symlink and owner checks, new files only. `test_install_managed_refuses_a_planted_backup_symlink` |
| SC-2 | MED | The SBOM workflow created the immutable GitHub release on every tag push, before verification, tests and the `pypi` approval `[R]` | The release is created last, by `release.yml`, after publish; `sbom.yml` is a reusable workflow. `test_only_the_gated_release_job_creates_a_github_release` |
| SC-3 | MED | `install-edge.sh` failed silently without a terminal at the Caddy key import and left the temporary key `[V]` | `gpg --batch --yes`, a trap, a `FATAL` message. `tests/test_install_edge_key.py` |
| SC-5 | LOW | The 3.14 build interpreter was provisioned from the 3.12 lock; duplicate setup step `[R]` | Matching lock. `test_each_development_profile_is_installed_into_its_own_interpreter` |
| SC-6 | LOW | Build tooling installed without `--only-binary=:all:` `[R]` | Added (also the SBOM tool). `test_hash_locked_installs_are_binary_only` |
| SC-7 | LOW | The health collector crashed on JSON that was not an object `[R]` | A collection error instead. `test_metrics_survive_json_that_is_not_an_object` |
| SC-8 | LOW | `healthcheck.sh` did not bracket an IPv6 host `[V]` | Bracketed. `test_healthcheck_brackets_ipv6_hosts` |
| SC-9 | LOW | The evidence unit was less hardened than its sibling `[R]` | Aligned. `tests/test_unit_hardening.py` |
| DC-1, DC-2, DC-3 | LOW | Stale required-check wording; check lists differing without explanation; CODEOWNERS missing new modules `[R]` | Updated; the differences documented as deliberate. `tests/test_codeowners.py` |

DC-4 (ADRs not linked from the changelog) and DC-5 (site banner) are fixed by the 0.6.0
release preparation.

### Review of the fix pull requests

The automated review of PRs #314 to #321 raised 14 findings on the fixes themselves, and
CI failed one timing test. Each was reproduced on the PR's branch before it was fixed; each
fix is a second commit in the same PR, with a regression test that fails against the first.
None changed a tier table entry of version 18 or weakened redaction of a shape main redacted.

| ID | Sev | Finding | Fix and evidence |
|----|-----|---------|------------------|
| RV-1 | MED | Surrogate escaping was not injective: a bound file name with an undecodable byte and another literally containing `\xff` became one key, and one digest was lost (PR #315) `[V]` | A record holding a lone surrogate escapes every backslash too and carries `"escaped": true`; every other record is byte-identical. `test_colliding_bound_file_names_both_survive` |
| RV-2 | MED | A torn first append to a fresh chained log verified as an intact genesis (PR #315) `[V]` | A line that is not JSON before the first chained record is a break in both verifiers. `test_a_torn_first_append_is_reported_by_both_verifiers` |
| RV-3 | MED | A `curl -u` / `smbclient -U` password containing a backslash kept its tail visible (PR #318) `[V]` | An escaped character is part of the value. `test_an_escaped_character_is_part_of_the_password` |
| RV-4 | MED | A quoted `Authorization` or `Cookie` value past the 4096-character bound kept its credential (PR #318) `[V]` | A quoted value runs to its closing quote; the fallback takes the credential. `test_a_long_quoted_header_value_is_redacted_whole` |
| RV-5 | MED | The shell-structure cut applied to literal data: a `$(...)` password in `env_json` was not redacted (PR #318) `[V]` | Structure is kept only in text a shell runs (`command`, `script`, `stdin`, session `data`). `test_env_json_is_redacted_as_data`, `test_the_audit_record_redacts_env_json_as_data` |
| RV-6 | HIGH | Signature mode: padding in `env_json` pushed `script` out of the signed line, reopening CF-1 (PR #318) `[V]` | What runs is listed first and whole; other values are cut at 500 characters; a call whose effect text exceeds 4096 characters is refused (`confirm_too_large`). `test_padding_in_env_json_cannot_push_the_script_out_of_the_challenge`, `test_a_script_too_long_for_the_challenge_is_refused` |
| RV-7 | MED | `curl -G URL --next -d x URL` was Tier 1 (version 18: Tier 2) (PR #319) `[V]` | No `-G` exemption with a transfer separator. `test_curl_get_exempts_no_data_of_another_transfer` |
| RV-8 | LOW | Text led by a reader (`echo`, `grep`, `printf`) that named `ssh host reboot` or a container `exec` was Tier 3 (PR #319) `[V]` | Counted only where it runs; 31 wrappers pinned at their tier. `test_remote_wrappers_named_by_a_reader_are_data`, `test_wrapped_remote_commands_keep_their_tier` |
| RV-9 | LOW | The new `rm`, `git branch`, `git checkout` and `git push --delete` argument scans crossed a newline into the next command (PR #319) `[V]` | Blanks or an escaped newline only. `test_argument_scans_stop_at_a_newline` |
| RV-10 | MED | Newline-separated input cost three times its `;` form (linear); the ReDoS guard failed in CI at 3.7 and 5.0 s against 3 s (PR #319, #320) `[V]` | A newline no longer starts each command position twice: 200 KB from 1.77 s to 0.41 s. `test_a_newline_costs_no_more_than_a_semicolon` |
| RV-11 | MED | After a `cd` that may fail (`cd /x; ./job.sh`), references were bound under the directory the shell never entered (PR #320) `[V]` | Followed only when what runs depends on it (`&&`, `\|\| exit`, `set -e`); otherwise unbound. `test_a_cd_the_shell_may_survive_failing_is_not_followed` |
| RV-12 | MED | Code loaded before inline code (`node --require x -e`, `ruby -r`, `php -z`) was not bound (PR #320) `[V]` | Bound; load-path options (`ruby -I`, `perl -Mlib=`, `php -d auto_prepend_file`) are opaque. `test_code_loaded_before_inline_code_is_bound`, `test_options_that_load_code_are_opaque` |
| RV-13 | LOW | A deeply nested `env_json` raised before `Relay.run`: no audit record (PR #320) `[V]` | An opaque reason; the call is audited and fails as before. `test_an_overlay_that_cannot_be_decoded_is_audited` |
| RV-14 | MED | `bash --rcfile FILE` / `--init-file` ran FILE at Tier 1, unseen by `guarded` and confirmation (PR #320) `[V]` | Read and bound as a shell script; `fish -C` is scanned. `test_a_bash_startup_file_is_read_and_bound` |

## 2. Behaviour changes operators may notice

1. `guarded` refuses more: corrected tiers (CL-2, CL-11, CL-12) and more hidden code at the
   opaque floor (CL-4 to CL-10, RV-11 to RV-14), unless an allow pattern admits it. `open` refuses nothing new.
2. Deny and allow patterns also see the decoded `env_json` overlay as `NAME=value` lines.
3. Redaction is structure-preserving in text a shell runs; `env_json` and other data
   arguments are redacted whole. An unquoted multi-line key block is redacted line by line.
4. The signed challenge lists what runs first and whole, other values up to 500
   characters, and may carry `redacted`; a call whose effect text passes 4096 characters
   is refused in signature mode (`confirm_too_large`). The order of `args` in the signed
   line changes from alphabetical to effect-first. A
   signature carrying an SSH certificate is refused; at most 64 pending confirmations per
   client (`confirm_full`).
5. Truncated output is always marked; an SSH result with no exit status starts
   `[exit unknown]`; no-hosts results are `[ERROR: no hosts ...]`.
6. A truncated audit log leaves a seam and degrades the sink; `--verify-audit` reports a
   legacy record holding an unescaped lone surrogate (only unreleased builds wrote one) and
   a line that is not JSON before the first chained record (after an output-format switch,
   verify from the next rotation segment). A record holding a lone surrogate carries
   `"escaped": true`.
7. `audit_tail` reads at most 8 MiB per call.
8. Installer backups move to `/var/backups/relay-shell-installer/preinstall`; remove the old
   `/var/lib/relay-shell/preinstall-backups` by hand after review. The evidence unit's
   hardening blocks hardware-backed (`sk-*`) SSH keys.
9. The GitHub release appears only after the PyPI upload succeeded.

## 3. Open items

Recorded in `BACKLOG.md` under "2026-12-15 audit pass":

- **SC-4 (MED)**: the documentation site is built from an unhashed install. A hash lock could
  not be generated offline in this pass; the exception, its blast radius and the follow-up
  are recorded in runbook backlog row L8.
- **AU-6 remainder (LOW)**: positional secrets outside the listed shapes (`htpasswd -b`,
  `echo PW | sudo -S`, `chpasswd`, `wpa_passphrase`, `curl -b`) are not redacted.
- **Accepted residuals** (documented in the ADRs, not deferred): quoted text naming a
  recursive `rm` or an HTTP write is over-classified; a data value in the challenge past 500
  characters is cut with a marker (effect text is never cut: the call is refused);
  a `cd` not guarded by `&&`, `|| exit` or `set -e` leaves later references unbound (the
  `set -e` that `shell_script strict=true` adds is not seen); an `ssh host` more than eight
  words into an unlisted wrapper's arguments is not followed; `stdin` is redacted as shell
  text; directory changes through a function,
  alias or `CDPATH`, and `vi`-mode line editing are not modelled; files a read script runs
  are named, not read; a torn line, seam or legacy record fails evidence runs until its
  segment is pruned.

## 4. Not findings (checked)

Token reuse across tools, clients, targets and arguments; single use under concurrent
re-issue; un-armed plans cannot evict an armed token; namespace, validity window and
allowed-signers parsing; symlink retargeting and growing files during binding; lane slot
release on every exit path, no orphan processes after timeouts or cancels, no exception
escaping `Relay.run` for 27 malformed inputs; `/metrics` labels from fixed sets only;
`/healthz`, `/readyz`, `/metrics` behind the edge CIDR gate as documented; chain recompute
catches edit, reorder, insertion and interior deletion; create-rotation with real logrotate;
lock file `O_NOFOLLOW`, 0600, no descriptor leak; all actions SHA-pinned, no
`pull_request_target`, OIDC jobs install nothing; every lock but the documented exceptions
hashed; `.env.example` and the deployment table match all 49 settings; the ADR index lists
0001 to 0022; no private host names or addresses in tracked text.

## 5. Limits of this pass

- No live deployment, restart or remote host was touched; SSH paths used in-process fakes.
- Caddy, root, `chattr` and seccomp-privileged tests stay skipped in this environment.
- The release workflow's new job order (SC-2) runs for the first time on the v0.6.0 tag.
- `shellcheck` was not installed.
- Classification and redaction remain heuristics (ADR 0003); nothing here claims containment.
