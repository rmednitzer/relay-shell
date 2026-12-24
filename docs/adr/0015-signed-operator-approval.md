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
