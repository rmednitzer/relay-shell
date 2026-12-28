# ADR 0015: Operator approval of Tier-3 confirmations with SSH signatures

- Status: Accepted
- Date: 2026-11-23
- Amended by ADR 0020 (2026-12-14): when the call refers to local files, `op` also covers
  their content and the challenge line gains a `files` field.
- 2026-12-15 note (below): the signature's key is checked against the allowed signers
  before any cryptography, and `operation_confirm` verifies once, off the event loop.
- Amended 2026-12-15 (patterns version 19, CF-1 / AU-1): the challenge's `args` show what
  runs first and in full (a plan whose command, script or target does not fit is refused),
  other arguments are cut first, redaction never removes shell syntax from text a shell
  runs, and the line gains a `redacted` count. See "Note 2026-12-15" below.
- Amended 2026-12-23 (patterns version 20). Positional credentials and
  incomplete scans are covered in the approval view below.
- Amended 2026-12-24 (A24-S1, A24-S13 to A24-S18): what the line shows for input typed into a
  session and for a command next to a masked value, and how much of such input is checked. See the
  last section.

## Context

ADR 0009 added an opt-in plan, arm, execute handshake for Tier-3 (IRREVERSIBLE)
calls. The arm step is the `operation_confirm` MCP tool, called by the client
that received the token. ADR 0009 says so plainly: "a client fully in control can
call `operation_confirm` itself and proceed". The gate is friction against
single-turn persuasion, not a human approval.

The gap is a known one in MCP control planes that gate operations with a
confirmation digest (the prior art ADR 0009 drew on): a digest held by the
requesting model is not human approval.
Any deployment that sets `RELAY_SHELL_CONFIRM_TIER3=true` pays for the extra step
without getting a human in the loop. MCP tool annotations
(`operation_confirm` advertised as not read-only, PR #298) make a client prompt
more likely, but only on clients that honour annotations.

The obvious fix, an operator verb on the relay host (`relay-shell --confirm
<id>`, or a marker file the server reads), does not work on this product. The
executor is the service account, `shell_exec` runs as that account, and the
documented privileged deployment gives it `sudo`. Anything the host can approve
by itself, the model can approve through `shell_exec`. The approval has to come
from a credential the service account does not hold.

## Decision

Add an opt-in approval mode, `RELAY_SHELL_CONFIRM_APPROVAL=signature`, in which a
confirmation token can be armed only with an SSH signature (SSHSIG, as made by
`ssh-keygen -Y sign`) over a challenge line the server issued with that token.

- **Opt-in, layered on ADR 0009.** Default `client` keeps ADR 0009 behaviour and
  a byte-identical audit record. `signature` requires `confirm_tier3=true` and
  `RELAY_SHELL_CONFIRM_ALLOWED_SIGNERS` (an OpenSSH allowed_signers file);
  either missing refuses startup. Binding, single use, TTL, client binding,
  deny/mode-first ordering and re-classification of the retried call are
  unchanged: the signature replaces only *who may arm*.
- **What the operator signs is what runs.** The plan response carries one ASCII
  line: `relay-shell-confirm v1 {"args":…,"exp":…,"id":…,"op":…,"server":…,"tool":…}`.
  `args` shows the redacted arguments. Treat the line and saved file as sensitive
  because redaction is heuristic. The command and target take priority over other
  arguments, and `redacted` counts the spans withheld. See the notes below. `op`
  is the broker's `sha256(tool \0 op_key)` binding over the un-redacted command and
  every argument; `id` is the token
  fingerprint the audit record uses; `exp` is the wall-clock expiry. The broker
  stores the line with the token and verifies the signature over exactly that
  line (with or without a trailing LF/CRLF, the only encodings a saved file can
  differ by). A signature over one plan cannot arm another.
- **Namespace and keys.** The signature must be in the `relay-shell-confirm`
  namespace, checked by the server as well as by any `namespaces=` option in the
  file, so a git commit or file signature by the same key is refused. Allowed
  signers are read once at startup; unparsable lines, wildcard or negated
  principals, `cert-authority` entries, an empty file and a group/other-writable
  file all refuse startup (asyncssh on its own skips unparsable lines silently).
  `server_info.confirm.signers` lists principals and key fingerprints.
- **Verification is asyncssh's.** `asyncssh.validate_sshsig` (already a runtime
  dependency, ADR 0001) does the cryptography. relay-shell parses the armored header
  (public key and namespace), bounds the input (16 KiB), and refuses a signature whose
  public key is not an allowed signer's before any cryptography runs (2026-12-15 note).
- **Audit.** The `operation_confirm` record keeps `token_sha256` and, in signature
  mode only, adds `signature_sha256` and `approver` (the verified principal, empty
  when nothing verified). The tool verifies before the runner, read-only and in a
  worker thread, so the record can name the approver. The arm step then arms only a
  signature that check verified: under the broker lock it re-checks that the token is
  still live and the client's and that the signature is the one verified, without
  verifying it again (2026-12-15 note). The raw token and the signature body are never
  logged.
- **Interface.** `operation_confirm` gains an optional `signature` argument. No
  new tool, no new transport, no CLI verb.

## STPA

Purpose: an irreversible operation runs only after a human who holds an approval
key has seen it. Controllers: the MCP client (model), the operator, the broker.
Controlled process: Tier-3 execution through `Relay.run`. Feedback: the plan
response (challenge line), the arm response, the audit records.

- L-1 (from ADR 0009) An irreversible operation runs without the second step its
  issuer was shown. L-2 An irreversible operation runs without the operator having
  approved it, in a deployment that asked for operator approval.
- H-2 A token is armed by a principal other than an allowed operator.
  H-3 An approval for one operation arms a different operation.
  H-4 The operator approves an operation they were shown inaccurately.
- SC-2 Only a valid signature by an allowed key, in the approval namespace, arms a
  token. SC-3 The signature covers the exact challenge issued with that token,
  which binds the operation hash. SC-4 The challenge shows the tool, the redacted
  arguments and the expiry, and is generated by the server, not the client.
- UCA-4 (provided unsafely) `arm` arms a token without a signature. Constraint:
  `arm` returns `False` whenever a verifier is configured. Test:
  `tests/test_confirm_signature.py::test_broker_arms_only_with_a_signature`.
- UCA-5 (provided unsafely) a signature made for another purpose or another plan
  arms a token. Tests: `test_verifier_refuses_everything_else` (namespace, data,
  key, tamper, oversize) and `test_broker_signature_for_one_plan_does_not_arm_another`.
- UCA-6 (too late) a signature arrives after the token expired. The broker sweeps
  first and re-checks after verification. Test:
  `test_broker_signed_arm_keeps_client_binding_and_expiry`.
- UCA-7 (not provided) the operator cannot approve in time, so the call is not run.
  Resulting state: nothing executed, the plan expires, the client re-plans. That is
  the safe direction for an irreversible operation; raise `CONFIRM_TTL` (up to
  3600 s) for signing workflows.
- CS-4 (H-4, wrong process model) the model shows the operator a misleading
  description and asks for a signature over the real line. Mitigation: the line
  itself names the command and target; the operator must read the line they sign,
  not the model's summary. Residual, documented.
- CS-8 (H-4, inaccurate feedback, 2026-12-15) the line itself misrepresents the
  operation: its `args` were the audit view, so a secret-shaped span could swallow a
  glued command (`curl -H Authorization:x http://h/;rm -rf /srv` showed as `curl -H
  Authorization:[REDACTED]`), a fake key block or a quoted `--password "$(...)"` could
  wrap one, and the 500-character per-value cap cut a long command before its
  destructive tail; with a 4096-character cap per value instead, arguments rendered in key
  order let padding in `env_json` fill the line so it ended before `script`. SC-4a: the
  arguments that say what runs and where (`approval.CHALLENGE_EFFECT_FIELDS`: host(s),
  command, script, interpreter, stdin, session data, cwd, transfer paths, forward spec) are
  rendered first and whole; every other argument follows in key order, cut at 500
  characters (`...(+N)`), and only those are cut when the line passes 4096 characters
  (`[truncated; bound by op]`); when what runs alone renders to more than 4096 characters
  the plan is refused (`ChallengeTooLarge`: `[REFUSED tier 3 ...]`, `isError`, no token,
  audited `action=confirm_too_large`), never signed cut. Redaction never removes shell
  syntax from an argument a shell runs (each redacted span ends at the first live `;` `&`
  `|` `<` `>` `(` `)`, backtick, `$(`, newline or tab, judged against the command's
  quoting); a data argument (`env_json`) is not shell and a matched value in it is replaced
  whole. The line carries `"redacted": N` when N spans were replaced, so the operator knows
  what they read is not the full text. Tests: `tests/test_confirm_signature.py::
  test_server_challenge_shows_what_runs`, `test_challenge_states_how_many_spans_were_redacted`,
  `test_padding_in_env_json_cannot_push_the_script_out_of_the_challenge`,
  `test_a_script_too_long_for_the_challenge_is_refused`,
  `tests/test_redaction_structure.py`, `tests/test_fuzz.py::
  test_redact_never_removes_shell_syntax`. Residual: a word made only of base64 characters
  on its own line inside an unquoted private-key block is still replaced (its line break
  stays), and a data argument is shown cut (marked); `op` binds both. A Tier-3 call whose
  command or script is longer than the line can show cannot be approved by signature: it
  must be split or run as a local script file, whose content `files` binds (ADR 0020).
- CS-5 (H-2, conflicting controller) a model with root edits the allowed-signers
  file and restarts the service to load its own key. Not prevented (ADR 0002: the
  service account is the boundary). Made visible: the file is read only at
  startup, a change needs a restart (journal, NRestarts), `server_info` lists
  fingerprints, and AIDE or the deployment's drift check should cover the file.
- CS-6 (stale feedback) a restart drops pending tokens and their challenges; a
  signature for a dropped token verifies against nothing and is refused (fail-safe,
  re-plan).
- Model limits: a signature proves possession of the key, not attention. A
  hardware-backed key (`ed25519-sk`) adds touch, not comprehension.

- UCA-8 (provided too long) verification of a caller-supplied signature holds the
  event loop, so every other client's call, including the operator's way to inspect
  and stop work, waits behind it (H-5 the relay stops answering control calls).
  CS-7: until 2026-12-15 the server verified twice per `operation_confirm`, on the
  event loop, and each verification called `validate_sshsig` for every accepted
  encoding and every principal (3 x up to 32), each call doing the public-key
  operation with the key embedded in the signature before matching it against the
  allowed signers. A caller-chosen RSA key with a public exponent nearly as large as
  its modulus made one call stall the loop for most of a second. SC-5: a signature
  whose embedded key is not an allowed signer's is refused after parsing, before any
  cryptography or certificate decoding; an allowed key's signature is verified at most
  once per accepted encoding; `operation_confirm` verifies once, in a worker thread.
  Tests: `tests/test_confirm_bounds.py::test_unlisted_key_is_refused_before_any_cryptography`,
  `test_certificate_signature_is_refused_before_any_cryptography`,
  `test_signature_is_verified_at_most_once_per_encoding`,
  `test_arm_after_check_does_not_verify_again` and
  `test_operation_confirm_verifies_once_off_the_event_loop`.

STRIDE notes: spoofing of the approver is addressed by the off-host key;
tampering with the challenge breaks the signature; repudiation is reduced by the
`approver` field; information disclosure is limited by showing redacted arguments
only. Denial of service: the signature size cap bounds the input, the pending-token
cap and its per-client share (ADR 0009, 2026-12-15) bound the store, and the
pre-crypto key check bounds the verification cost to at most three operations with
an allowed signer's own key, run off the event loop (UCA-8). The size cap alone does
not bound that cost: a 16 KiB signature can carry a public key chosen to be slow to
verify, which is why the key is checked first.

### 2026-12-15 note: verification cost and the arm step

The earlier text said the arm step "re-verifies under the broker lock" and that the
size and pending-token caps bounded denial of service. Neither held: the arm step
verified again *outside* the lock and then re-checked the entry under it, and the
work was done on the event loop with a key the caller chose (UCA-8, CS-7). Now:

- The public key inside the signature is compared with the allowed signers' keys
  before anything else; a different key, or a certificate, is refused without any
  cryptography. A signature carrying a certificate was accepted before only when the
  certificate's key was itself listed; list the key and sign without the
  certificate (`cert-authority` entries were never supported).
- The signature is verified once per accepted encoding (at most three), for the first
  principal listed with that key whose entry admits the namespace and the current
  time, the same principal the earlier loop returned.
- `operation_confirm` verifies once, in a worker thread. The broker remembers the
  verified signature's SHA-256 and principal on the token's entry; the arm step arms
  only when the same signature was verified for that entry, re-checking under the lock
  that the token is live and the client's. A signature that did not verify is not
  verified again.

## Note 2026-12-15: the challenge shows what runs

The plan response's line was built from the audit view of the arguments: redacted and
capped at 500 characters per value. H-4 ("the operator approves an operation they were
shown inaccurately") was mitigated only by the operator reading the line, and the line
could hide a glued or wrapped sub-command (CS-8). The server now redacts the arguments
for the challenge separately (`server._challenge_args`, `redaction.redact_args_counted`):
what runs and where (`approval.CHALLENGE_EFFECT_FIELDS`) with the challenge's whole
4096-character bound as the cap (`approval.CHALLENGE_ARGS_CHARS`), every other argument
with the audit record's 500 (`approval.CHALLENGE_DATA_CHARS`). `approval.
render_challenge_args` puts the effect fields first, in a fixed order, then the rest in key
order, so the line's bound can only cut data, never what runs (a per-value cap equal to the
line's bound alone let 4 KiB of `env_json` padding push `script` out of the line). When the
effect fields alone do not fit, the server refuses the plan before a token is minted
(`ChallengeTooLarge`, `action=confirm_too_large`), so the operator never signs a cut
command; this applies only with `RELAY_SHELL_CONFIRM_APPROVAL=signature`, and the
token-only broker and open mode are unchanged. Redaction keeps shell structure in the
arguments a shell runs (`command`, `script` of a shell interpreter, `stdin`, session
`data`; `redaction.SHELL_FIELDS`) and treats every other argument as data, where a `$(` is
part of a value, not syntax (patterns version 19). The line gains `"redacted": N` only when
N is not zero and stays one deterministic ASCII line; the order of `args` changed from key
order to effect-first. The audit record keeps its 500-character cap.

## Positional credentials in the approval view (2026-12-23)

AU-6r affects the same feedback path as CS-8. A password in a positional
argument can reach an operator's terminal and the audit log. Conversely,
masking every argument after a short option can hide a target or a command
and lead the operator to authorize the wrong action (L-2, H-4).

- **UCA-9 / CS-9** An approver sees an incomplete operation because a file
  argument to `curl -b`, a username, a redirect or a substitution looked like
  a credential. **SC-4b** Use command and argument position to select the
  credential. Preserve live shell syntax and report each replacement. Keep
  the operation binding on the original arguments. Verify both displays with
  synthetic inputs in `tests/test_patterns.py`, `tests/test_redaction.py`
  and `tests/test_confirm_signature.py`.
- **CS-9 / SC-4b, curl option values (2026-12-24).** A literal argument
  can look like a cookie flag. Treating it as a new option can hide a
  destination or leave a later cookie visible. The operation hash still
  binds the inputs, but it cannot tell the approver where the request goes.
  Consume each option's argument once, including in short flag groups.
  Check that two destinations remain distinguishable in the signed plan
  and audit record, both with and without a subsequent inline cookie.
  The static option table cannot anticipate every curl version. Decline
  the plan if the destination is unclear.
- **CS-10 / SC-4a** A long value can shrink to a single marker. The final
  display can then fit the 4,096-character limit even though the redactor
  never saw the end of the command (H-4). Check scan completeness before
  issuing a signature challenge. If any effect field exceeds the scan window
  (4,096 plus 16,384 characters per string), report `confirm_too_large` and
  issue no token. A complete scan still needs to pass the rendered limit.
  The operator can split the work, inspect the new plan and approve it
  independently. Audit summaries, ancillary data and client-only confirmation
  retain their existing bounds. The check is local to the planning step.
  `tests/test_confirm_signature.py` covers the exact limit, an incomplete
  scan, the audit outcome and recovery by submitting a shorter operation.
- **Residual risk** A marker cannot tell an operator what value will run.
  If a hidden value affects the decision, withhold approval and re-plan using
  a trusted credential source. The mechanism grants no authority to read
  secrets. Existing records and copies retain their original contents.

## Consequences

- One new module (`approval.py`), two settings, one optional tool argument, two
  additive `server_info.confirm` fields (`approval`, `signers`), two additive
  audit argument keys in signature mode.
- Operators need an SSH key outside the relay and a way to move the challenge line
  and the signature between the chat and their terminal. That is deliberate cost
  for rare irreversible work.
- A passkey approval on a server-rendered page, or a shared approval service,
  could replace this mechanism later; the broker's verifier hook is the only
  integration point.

## Rejected alternatives

- **Host CLI or marker file.** Forgeable by the service account (see Context).
- **HMAC with an operator secret.** The server would need the secret, which puts it
  on the host the model controls.
- **Shelling out to `ssh-keygen -Y verify`.** Works, but adds a subprocess on the
  arm path and a temporary file for the signature; asyncssh already verifies SSHSIG
  in process.
- **Default on.** Violates ADR 0013 (no default-on refusal or confirmation step).

## Session input in the approval view (2026-12-24)

Input typed at a secret prompt is withheld from the audit record and from the signed line.
Both show `[REDACTED: secret prompt]` in its place. Up to v0.6.0 the relay took every local
terminal without echo for a secret prompt. An interactive `bash`, `zsh`, `fish` or `python3`
turns echo off as well, because it shows the typed characters itself. So the line hid
ordinary commands (A24-S1), which is H-4 and can lead to L-2.

The opposite error has a loss of its own: L-3, a secret is disclosed in the audit log or in
the signed line. The rule has to hold against both.

- **UCA-10 / CS-11** (H-4, wrong process model) An approver signs a line that does not name
  the command, because the relay mistook a line editor for a program that reads a secret.
  **SC-6** The relay withholds session input only if the last output line reads like a prompt
  for a secret, or if the terminal is in a state in which a secret may be read. The state is
  taken from all input, output and line flags, not from echo alone. Tests in
  `tests/test_session_secret_audit.py`: `test_terminal_state_that_reads_a_secret` (18 measured
  states), `test_input_at_an_idle_bash_and_a_nested_bash_is_recorded`,
  `test_input_at_other_line_editors_is_recorded` and
  `test_signed_challenge_shows_a_command_typed_at_an_idle_bash`.
- **UCA-11 / CS-12** (L-3, missing feedback) The relay records a secret, because a client such
  as `tmux` or `ssh` stands between the relay and the program that reads it, and redraws the
  prompt. **SC-7** A raw terminal counts as a secret prompt unless it still translates newlines in
  the output. In that state the line editors of Node.js, `ksh` and `busybox sh` wait for a command,
  so only the prompt text counts there. Test: `test_a_secret_read_behind_a_raw_client_is_withheld`.
- **UCA-12 / CS-13** (L-3, stale feedback) The relay records the rest of a secret that arrives
  in several calls, because the first part cleared the prompt it remembered, or because the masked
  echo of that part pushed the prompt out of the output it keeps. **SC-8** The prompt counts until
  Enter submits the line or other output follows. The masked echo is not other output, also where it
  wraps at the right margin. For that reason a line break alone does not end the prompt either: if a
  program takes a secret without Enter and prints nothing else, the next input is withheld as well.
  Tests: `test_the_rest_of_a_split_secret_is_withheld`,
  `test_a_secret_read_by_fish_under_a_known_prompt_is_withheld` and
  `test_input_after_a_reader_that_needs_no_enter_is_recorded`.
- **UCA-13 / CS-14** (L-3, wrong process model) A program takes a secret without Enter
  (`read -n`). The secret stays on the line that the relay models, and the file list of the next
  plan names parts of it. **SC-9** While the line may hold withheld input, the file list is
  built from the new input alone. The token still covers the whole line. Test:
  `test_withheld_input_left_on_the_line_stays_out_of_the_next_plan`.
- **UCA-14 / CS-15** (H-4, missing feedback) An approver signs the last part of a command,
  because the calls before it typed the beginning without Enter. Up to v0.6.0 the line showed only
  the text of the last call, although `op` covered all of it (A24-S13). **SC-10** If earlier calls
  typed something since the last Enter, the signed line also shows that text and the text of this
  call together, as `line`. Keys that edit the line are shown as they were sent, because their
  effect depends on the program that reads them. An Enter does not count directly behind a control
  character that the relay does not model (such as Ctrl-V, Esc or Tab), behind an unfinished escape
  sequence or in a bracketed paste, because a program can take it for something else. The plan can
  therefore show a line that was already submitted. An interrupt from `session_kill` is shown as
  Ctrl-C. `line` is one of the values that are never cut, so the call is refused if they do not fit
  into the plan together. The refusal names `session_kill` as the way out and no editing key: after
  Ctrl-U a line can still be there, and the next Enter then runs it. `op` covers `line` as it is
  shown. With `RELAY_SHELL_AUDIT_SESSION_INPUT=hash` it is `line_sha256`. If an earlier part may be a
  secret, `line` holds the marker. The audit record does not repeat the line, because each call has a
  record of its own. Tests: `test_signed_challenge_shows_a_line_typed_in_several_calls`,
  `test_a_line_break_typed_as_text_does_not_end_the_signed_line`,
  `test_an_interrupt_shows_on_the_signed_line`, `test_a_line_too_long_to_show_is_not_signed`,
  `test_the_refusal_names_a_way_out_of_an_unfinished_paste`,
  `test_a_refusal_offers_no_key_that_could_run_the_line`,
  `test_a_long_line_stays_unknown_until_it_is_submitted` and
  `test_an_approval_covers_the_line_as_it_was_sent`.
- **UCA-15 / CS-16** (H-4, wrong process model) An approver signs a line that hides the command,
  because the redactor took an editing key for a part of a quoted secret. The terminal acts on a key
  such as Ctrl-U before a shell sees the quote, so the text after it can be another command
  (A24-S14). The audit record hid that command as well. **SC-11** In session input, and in `stdin`,
  which a program can pass on to a terminal, a redacted value ends at every control character except
  tab, newline and carriage return, whatever quotes surround it. A key can remove a quote or open a
  closed one again, so everything after it counts as unquoted. The exception is Ctrl-C, Ctrl-U or
  the mark of a paste at the beginning of a line with nothing open. A carriage return is the Enter
  key and counts as a newline. A command after a key is also checked for a password that only its
  position marks. No terminal reads `command` and `script`, so a control character is an ordinary
  one there. Tests:
  `test_a_command_typed_after_an_editing_key_stays_visible`,
  `test_every_control_character_ends_a_value`,
  `test_nothing_is_quoted_behind_a_key_that_may_have_removed_the_quote`,
  `test_quotes_behind_a_key_count_at_the_start_of_a_line`,
  `test_enter_typed_as_carriage_return_ends_a_line`,
  `test_a_control_key_does_not_uncover_a_secret` and
  `test_a_control_character_in_a_script_is_no_key` in `tests/test_redaction_structure.py`,
  `test_redact_never_hides_a_key_or_the_command_after_it` and
  `test_a_command_behind_a_key_is_shown_whatever_was_open_before` in `tests/test_fuzz.py`, and
  `test_a_command_behind_what_looks_like_a_secret_is_shown_and_recorded` in
  `tests/test_session_secret_audit.py`.
- **UCA-16 / CS-17** (H-4 and L-3, wrong process model) The redactor does not follow the lines of a
  command, in session input or in any other text for a shell (A24-S15). After `TOKEN=` at the end of
  a line it hid the first word of the next line, and after `Authorization:` that whole line, although
  the next line is a command. It did not find an option on the second part of a line that a backslash
  continues, so a password after it was shown and recorded. **SC-12** A value stands on the line of
  its keyword, and a continued line is one line. The lines of a here-document follow the same rules,
  because a shell may read them. Tests in `tests/test_redaction_structure.py`:
  `test_a_value_is_on_the_line_of_its_keyword`, `test_an_option_on_a_continued_line_is_found`,
  `test_the_line_ends_where_the_shell_ends_it` and `test_crlf_ends_a_line_of_a_file`.
- **UCA-17 / CS-18** (H-4, wrong process model) An approver signs a line that hides the command
  behind an assignment or a redirect (A24-S16). `TOKEN= reboot` runs `reboot` with an empty variable,
  and `make >token: reboot` passes `reboot` on to `make`. The redactor took the next word for the
  value of the keyword. It also took the closing quote of an empty value for an opening one, and in
  `env_json` an empty value hid the variables after it. **SC-13** In a command, a script and session
  input, the word after an assignment or a redirect target is not a value. `NAME=` with nothing or
  with two quotes behind it is an empty value, in `stdin` and here-documents too. A closing quote
  does not open a value. The command in a pair of backticks is read as the shell gets it that runs
  it. An interactive `zsh` runs what follows a `#`, so in session input the same holds in a comment.
  Behind a comment that the redactor cannot close, nothing counts as quoted there. In `env_json` a
  value ends with its JSON string or number. Tests:
  `test_the_command_behind_an_assignment_or_a_redirect_is_shown`,
  `test_a_value_behind_its_keyword_is_still_masked`,
  `test_stdin_can_be_a_file_for_another_program`,
  `test_a_command_near_a_substitution_stays_visible`,
  `test_a_quoted_secret_near_a_backtick_is_masked_whole`,
  `test_a_command_typed_near_a_backtick_stays_visible`,
  `test_a_secret_typed_in_an_open_backtick_is_masked`,
  `test_a_here_document_in_backticks_has_no_quotes_either`,
  `test_a_comment_in_a_script_opens_no_quote`,
  `test_a_comment_typed_into_a_session_may_be_run`,
  `test_a_typed_comment_that_leaves_nothing_open_uncovers_no_secret`,
  `test_a_typed_comment_that_leaves_something_open_ends_the_reading` and
  `test_a_value_in_env_json_ends_with_its_string` in `tests/test_redaction_structure.py`, and
  `test_the_command_behind_assignments_and_redirects_is_shown` and
  `test_every_variable_of_env_json_is_shown` in `tests/test_fuzz.py`.
- **UCA-18 / CS-19** (L-1, missing feedback) A command that is typed into a session runs without a
  confirmation, or although a deny pattern matches it, because the relay checked only the last 4,096
  characters of the line (A24-S17). Up to v0.6.0 it cut a longer line before the check, also when one
  call typed all of it. **SC-14** If the policy mode is not `open`, or if a deny pattern or the
  confirmation is set, the whole line is checked, however many calls type it. A line over
  `RELAY_SHELL_MAX_INPUT` is refused, and `session_kill` is the way out, for the reason given under
  SC-10. With default settings nothing depends on the line, so the relay keeps only its last 4,096
  characters, as before. Tests: `test_the_start_of_a_long_line_is_checked` and
  `test_a_long_line_typed_in_several_calls_stays_bounded`.
- **UCA-19 / CS-20** (L-1 and H-3, wrong order) Two calls type into one session at the same time
  (A24-S18). A long text goes out in pieces, so the two could mix. A line could also change between
  its approval and the moment at which it was sent. A text that was refused, cancelled or cut short
  changed the line that the next call was checked behind, although the program did not have it. A text
  that waited for its program could wait for ever.
  **SC-15** Texts for one session are sent one after the other. If the policy or the confirmation
  checks the line, the relay compares the unfinished line again directly before it sends the text. If
  that is another line by now, it sends nothing and says so. A confirmation that the call used stays
  spent. The line holds only what the program was given. A text that waits ends, with an error, when
  its session is closed or when no process has its terminal open any more, which a background job can
  delay. Over SSH the end of the channel counts. What was still queued there when the call returned
  is lost without an error if the session ends later. `session_kill` does not wait for it.
  Tests: `test_two_texts_sent_at_once_arrive_one_after_the_other`,
  `test_a_text_is_checked_against_the_line_it_will_follow`,
  `test_a_text_that_waited_is_not_written_after_the_session_closed`,
  `test_the_line_holds_only_what_the_program_was_given`,
  `test_a_refused_text_is_not_a_part_of_the_line`,
  `test_a_prompt_stays_answered_by_the_part_that_was_given`,
  `test_a_text_that_waits_for_the_program_ends_with_its_session`,
  `test_a_text_that_waits_for_the_program_ends_with_the_program`,
  `test_a_terminal_that_cannot_be_written_is_an_ended_session` and
  `test_a_text_does_not_wait_until_an_earlier_one_has_left` in `tests/test_sessions.py`,
  `test_a_text_for_a_closed_channel_is_an_error` and
  `test_a_text_that_a_closing_channel_drops_is_an_error` in `tests/test_ssh_channels.py`, and
  `test_a_text_is_not_sent_behind_a_line_that_nobody_checked`.
- **UCA-20 / CS-21** (H-4, wrong process model) An approver signs a line that hides the command in
  `${ command; }`. `bash` 5.3 runs that as it runs `$(command)` (A24-C10). Up to v0.6.0 the redactor
  took it for a part of the quoted value around it, as in `token="${ reboot; }"`. The audit record hid
  the command as well. **SC-16** In text for a shell a value ends at the start of such a command, as
  at `$(`. The redactor reads on behind the command only if it consists of plain words and strings,
  because old and new shells then end it at the same `}`. If not, no quote counts from there on,
  which can uncover a secret but not hide a command. `$$` is the process ID, and no command starts
  with its second character. A value ends at `$$(` all the same, because in a Makefile that is a
  substitution. In `stdin`, `${ name }` can be a part of a file for another program, so it ends no
  value there. Tests in `tests/test_redaction_structure.py`: `test_a_command_in_braces_is_shown`,
  `test_a_line_can_end_in_the_start_of_a_command`, `test_a_command_behind_the_process_id_is_shown`,
  `test_a_command_in_a_makefile_is_shown`, `test_an_older_shell_ends_the_braces_early`,
  `test_the_word_behind_a_quoted_keyword_is_shown`, `test_a_secret_near_braces_is_masked` and
  `test_braces_in_a_file_for_another_program_are_no_command`.
- **UCA-21 / CS-22** (H-4, wrong process model) An approver signs a line that hides a command,
  because the redactor pairs the quotes in another way than the shell that runs the line (a part of
  A24-C8). `bash`, `dash`, `zsh`, `ksh` and `mksh` differ from each other as well. **SC-17** The
  redactor reads on only as far as all of them pair the quotes in the same way. From there on no
  quote counts, with the same cost as in SC-16. Tests in `tests/test_redaction_structure.py`:
  `test_a_command_behind_odd_syntax_is_shown` and
  `test_a_brace_in_a_typed_comment_leaves_nothing_open`. For the reverse, a secret behind syntax that
  every shell reads in the same way: `test_a_secret_behind_plain_syntax_is_masked`,
  `test_the_quote_in_a_comment_opens_nothing`,
  `test_a_quoted_value_over_several_lines_is_masked_whole` and
  `test_the_closing_quote_stays_before_the_next_command`. The reading stops at:
    - in `${...}`, a `#` that could start a comment, a `<<`, or a quote, a backslash, a backtick or an
      expansion in the place of the operator, as in `${x$(y)}`. If everything up to the closing brace is plain,
      as in `${x:${n}:2}`, an expansion there makes no difference. In `"${...}"` also a `<(` or a
      string that holds more than plain text, variables and expansions such as `${x%% *}`;
    - in `(( ))`, such a `#`, a `$'...'`, or a string that holds a parenthesis or more than that;
    - the `)` of a `$( )` or `<( )` with an unquoted `case` in it, because it can end a pattern;
    - a `#` that could start a comment in a subscript, as in `a[ #]=1`, a `#` directly behind a
      parenthesis such as that of `a=(1)`, and a comment that holds the closing parenthesis of a
      group around it;
    - a here-document whose delimiter is more than a plain or quoted word, one in a `$( )` or `<( )`
      that closes on the same line, one whose line ends in an expansion or in a substitution behind
      the `<<`, and one whose delimiter belongs to a line that a backslash continues;
    - a here-document with a command that can still be open at the delimiter, because a plain `sh`
      reads that command to its end first. The redactor finds the end of backticks and of a `$( )`
      that holds words, strings, groups and plain expansions. It does not look for the end of a
      `$( )` with a comment, a `case`, a `$'...'`, backticks or another here-document in it, or
      behind a `${...}` with quotes in its pattern;
    - the end of a line with a `<<` in `(( ))` or in a subscript, such as `((x = 1 << 2))` or
      `a[1<<2]=1`, because a plain `sh` finds a here-document there. In a `$((...))` on one line,
      with only names, numbers, operators and plain expansions, every shell shifts;
    - a `$'...'` with an escaped quote in it, and a `$` in double quotes in front of a backslash and
      a line break.

Residual risk:

- Input typed into a local `ssh`, `tmux`, `screen`, `script` or full-screen program, or into a
  shell that `sudo` started, stays withheld, commands included. The approver sees the marker
  and should not sign it. `ssh_exec`, `ssh_spawn` and `shell_exec` name the command.
- A program that reads a secret like a line editor is recognized by its prompt text only. With
  an unknown prompt the secret is recorded. v0.6.0 withheld it. If such a program masks the secret
  with another character than `*`, `•` or `●`, only the first of several calls is withheld.
- An SSH session has no terminal settings that the relay could read, so only the prompt text
  counts there, as before.
- `line` begins after the last Enter. Of a loop or another command typed over several lines, the
  approver sees only the last one. `shell_script` shows such a command whole. A completion menu, a
  key binding or a mode of the line editor can take an Enter that the relay counts. The text before
  it is then missing from `line` (A24-C6).
- Of a password typed on a command line with a correction in it, the part after the key is recorded
  and shown, because it could as well be a command. v0.6.0 hid it in either case. A password that
  directly follows a key is shown whole, and a quoted one later on the line from its first blank or
  shell operator on. The same holds for a quoted one behind a typed comment that the redactor cannot
  close, as in `# don't`, `# <<< x` or `# match '\d+'`.
- The redactor reads backticks as a POSIX shell does. In a command for PowerShell, one in a string
  and one in a later string count as a pair, and a double-quoted password between the two is shown
  from its first blank on. v0.6.0 hid it unless it had an operator in it. In session input the same
  holds behind a single such backtick.
- In session input whose lines end with a carriage return, a quoted secret in a here-document is
  shown from its first shell operator on. v0.6.0 hid it.
- Behind a `${ command; }` that is more than plain words and strings, for example one with a
  redirect, a substitution or a `[ ]`, and behind the places that SC-17 lists, a quoted secret is
  recorded and shown from its first blank or shell operator on, and a quoted header such as
  `X-Api-Key: value` whole. v0.6.0 hid both.
- A value on the line after its keyword is recorded and shown, unless quotes of the shell surround
  both. Some YAML and JavaScript files have this form, and a here-document or `stdin` can carry them.
  v0.6.0 hid such a value. If a backslash separates a value from its own option, only some rules find
  the value, as before.
- A value that a blank separates from `NAME=` is recorded and shown, for example after
  `export TOKEN= `. For a shell it is another word. In a here-document and inside other quotes, a
  quoted value that begins with a blank is recorded and shown as well. v0.6.0 hid both.
- In `stdin`, in a here-document, and in an argument or a variable that another program runs, a
  marker can still cover a part of a command (A24-C8). It could as well cover a secret there. The
  same can happen behind a syntax error after which the shell goes on, behind an alias, which the
  redactor does not expand, and in syntax that only one shell accepts.
- The tier comes from the line as the relay models it. A program can take a key without Enter,
  apply an editing key in another way, drop the line after a signal or drop the end of a long line.
  The tier can then be too low, and no confirmation is asked for (A24-C6).
- The relay compares the unfinished line only. If another call sent a complete line in the meantime,
  the text is still sent, for example into the program that this line started.
- The redactor reads the line in the order in which it was typed, as in v0.6.0. It does not work out
  what a key does to the text before it (A24-C6). Do not sign a line that has both a marker and an
  editing key, before or after it: a Backspace can reopen a quote.
- `op` covers the whole line, so someone who holds a signed line can test guesses of a weak
  secret that was left on it. The same is true of every value the line redacts.

Rollback: revert the change. The record and the line then hide commands typed at an
interactive prompt again.

### 2026-12-27 note on terminal feedback

The terminal can send control sequences after the prompt and while it redraws a mask.
If the relay treats them as text, it can record an answer or show it to an approver
(L-3, UCA-12 / CS-13). If it discards visible text, it can hide a command instead
(H-4, UCA-10 / CS-11). Apply SC-6 and SC-8 to the same output in both checks.
Skip complete CSI sequences including private parameters. Keep ordinary text, and
stop relying on the prompt when the line is submitted or other text follows.

Exercise the reader in fish as well as a terminal with no local state. Check the
audit record, the continuation of an answer and the next ordinary command. A missing
or stale prompt can still mislead this heuristic. Reverting restores the earlier
matcher. It cannot remove a value from a record or a signed line already shared.
If disclosure is suspected, restrict access to the copies and rotate the credential.

## 2026-12-28 · Independent views of interactive input (A24-C6)

<span class="rs-unreleased">Not in v0.7.0</span> The client supplies text. The relay decides whether
to send it to a local or SSH session, and the operator can refuse a
signature. Neither the client nor the relay can verify what a terminal
or a program consumed. These additional checks extend SC-14 and SC-15.

- **UCA-22 / CS-23** (L-1, L-2, H-3). A reader takes a partial line
  without Enter. A signal, an erase key or the terminal's own length
  limit leaves a different prefix than the one the relay expects. The
  relay misses a deny or confirmation, or reuses an approval for another
  sequence. **SC-18** Check the new input and the input since the last
  modelled Enter as sent, as well as the edited text. Keep the highest
  tier, let any deny win and require a guarded exception for each risky
  view. Bind confirmation to the actual input and the unfinished line.
  Check before writing, including on retry. Repeat the unfinished-line
  comparison inside the writer lock. As in SC-15, cancellation after a
  partial write need not undo the bytes delivered.
- **UCA-23 / CS-24** (L-2, H-4). A key changes earlier quoting. A value
  masked in typing order can hide part of a command from the signer.
  **SC-19** Refuse a signature-required operation with both an editing
  key and a masked or withheld value before minting or consuming a token.
  Refuse if the necessary scan is incomplete. Keep the extra policy
  texts out of audit arguments, listings and the operator's display.
  Test the refusal, near misses, both audit modes and absence of writes
  in `tests/test_session_secret_audit.py`. The audit action for a refusal
  under this rule is `confirm_ambiguous`.

Admission is discrete. A stalled scan delays the decision. Bound each
view and move large checks off the event loop. Missing history when
checks are enabled must block the send. Without controls the usual
4,096-character retention limit still applies. A stale prompt, a different
line editor or an earlier complete command can still change the result.
A digest can still allow guessing a weak value. Do not enter credentials
as commands. Host permissions remain the boundary.

A refusal can leave a partly typed command at the terminal. Check the
session and its effects before continuing. Close it with `session_kill`
when safe, then start a fresh session. An editing key or another Enter
can run the line. Reverting the software restores the earlier decisions.
Discard outstanding plans when switching versions. A revert cannot
undo a write or erase a disclosure.

## 2026-12-28 · Credential recognition (A24-C3)

<span class="rs-unreleased">Not in v0.7.0</span> The client supplies untrusted arguments. The runner
prepares a bounded audit view and the operator's signed view before a
tool can run. The server can recognize syntax, not the contents of a
credential store or the state of a cached sudo authorization.

**UCA-24 / CS-25** (L-3, H-4). A keyword or provider prefix is missed,
a receiving command gets a password directly on standard input, or
an outer shell removes the escapes around a quoted secret. An operator
or log reader sees the value. Overly broad matching can instead hide
a command. **SC-20** Recognize specific names and formats with matching
fast paths. Treat the first line for a simple `sudo -S` as sensitive, keep
subsequent lines, and never infer this from an unrelated mention of
`sudo`. Read one literal shell command string after quote removal with
`shellsyntax`. Keep commands and live operators visible. Test paired
examples, long input, audit and signing views in `tests/test_patterns.py`,
`tests/test_redaction.py` and `tests/test_confirm_signature.py`.

Redaction is a discrete transformation. It must precede writing or
showing a line. Limits, mixed quoting, shell expansions, cached
credentials, redirects and other readers can still defeat the
assumptions. In particular a program may use a masked first line as
code. Avoid credentials on command lines. Refuse approval if the effect
of a hidden value is unclear. Changing the rules cannot recall logs or
a signed file. Restrict access to earlier copies and rotate an exposed
credential. A revert restores the earlier omissions.

## 2026-12-28 · Editing keys inside nested quotes (A24-S14)

<span class="rs-unreleased">Not in v0.7.0</span> A nightly property check found that the
SC-11 rule also needs to cover simple strings inside arithmetic and parameter
expansions. **UCA-15 / CS-16** still applies when a terminal editing key interrupts
one of those strings. Mark the quoted span only up to the first key and stop the
lexical reading there, using the same rule as ordinary quoted values. Preserve
the script reading, where a control character is literal data. Verify visible
commands after every editing key, masked synthetic values before and after the
key, ordinary nested strings, the audit copy and the signed description. Keep the
existing fuzz assertion and policy defaults.

This transformation cannot determine what a terminal actually executed. Earlier
audit records and signed descriptions remain unchanged after upgrade or revert.
Review retained records and rotate any credential exposed in an earlier record.
A revert restores the earlier omission.

## 2026-12-28 · What an input mask can hide (A24-C8)

<span class="rs-unreleased">Not in v0.7.0</span> The operator sees a bounded description. A client
can describe code as data, and the program reading it can differ from
what the relay inferred. The broker binds the original operation and
requires a signature over the server's own description.

**UCA-25 / CS-26** (L-2, L-3, H-4). A shell reads standard input as
code but the redactor treats an assignment as a record. A mask can
swallow a command. Conversely, treating every input as a script can
expose a data value. **SC-21** Use `shellsyntax` to recognize a
standalone shell reader. Only then apply script rules to its input.
For a mask over whitespace or shell syntax in an effect field, include
a warning in the signed line, before the operator decides. Do not copy
matched text into the warning. Keep ordinary single-value signatures
unchanged. Check the warning, signature binding and negative cases in
`tests/test_confirm_signature.py` and `tests/test_redaction.py`.

Signing is discrete. A stale or edited description must not authorize
a retry. Incomplete scans keep the existing refusal. Neither a warning
nor its absence proves safety. A single hidden word can be code, and
aliases, here-documents, wrappers and other interpreters can still
change the reading. Decline an unclear plan and ask for a separate,
inspectable script. Discard outstanding plans across a rollback. A
revert cannot undo an operation or remove existing audit records.
