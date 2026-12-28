# ADR 0016: Failed calls carry the MCP `isError` flag

- Status: Accepted
- Date: 2026-12-14
- Amended by ADR 0018 (2026-12-14): the text of a failed call now keeps a bounded tail of its
  output.
- Amended by ADR 0020 (2026-12-14): a confirmed call refused because a bound file changed
  (`confirm_stale`) also carries the flag.
- Amended by ADR 0021 (2026-12-14): the metrics `outcome` label now follows the flag; a
  timeout counts as `error`.
- Amended 2026-12-15 (0.6.0 pre-release audit): an SSH result with no exit status starts with
  the relay-written `[exit unknown]`, so remote output is never prefix-scanned as relay text,
  and the no-hosts results of `ssh_check`, `ssh_fanout` and `ssh_keyscan` became
  `[ERROR: no hosts ...]`, so they carry the flag (decision 1). See UCA-2 / SC-2.
- Note (2026-12-24): an `operation_confirm` call that arms nothing does not carry the flag
  that decision 1 asks for. Tracked as A24-R8 in `BACKLOG.md`.

## Context

Every relay-shell tool returns a bounded string, and failures are strings too:
`[DENIED ...]`, `[CONFIRM REQUIRED ...]`, `[TIMEOUT after Ns]` and `[ERROR: ...]`
(`docs/tools.md`, Errors). Until now the result of every such call went out as an
ordinary success at the protocol level: `isError` was never set, except by the SDK
itself for argument validation errors. A client could only tell a refused or
failed call from a completed one by parsing the text, and a client that only reads
the flag (a dashboard, a policy hook, an agent loop that retries on error) saw a
denial as a success.

The MCP specification reserves `isError` on `CallToolResult` for exactly this: a
tool execution error reported inside the result, so the model sees it and the
client can act on it. Setting the flag on every failure result while keeping the
result text byte-for-byte unchanged is a common pattern in MCP control planes: clients
that parse the text and clients that read the flag agree.

## Decision

1. **A call that did not do what was asked carries `isError: true`.** That is a call
   the policy refused (deny list, mode, or `RELAY_SHELL_MAX_INPUT`), a Tier-3 call
   answered with a confirmation request, a call whose work raised (contained as
   `[ERROR: ...]`), and a call whose work returned a documented failure string
   (`[ERROR: ...]` or `[TIMEOUT after Ns]`) with no exit status.
2. **A completed call does not**, whatever its exit status: `[exit 3]` is the
   command's result, delivered successfully. Per-host failures inside an
   `ssh_fanout` or `ssh_check` result are data in a completed call. The result of
   `session_recv` is a program's output passed through verbatim, so its text is never
   read as a failure string: output that starts with `[ERROR: ` is still data, and
   only a `session_recv` call that itself failed (an unknown session, say) is flagged.
3. **Only the flag changes.** The content and the SDK's structured content are the
   same bytes as before. The audit record is unchanged (it already records `denied`,
   `exit_code` and the output hash), and so are the metrics.
4. **One mechanism, one place.** `Relay.run` marks the call failed
   (`outcome.mark_failed()`); the server's `call_tool` opens a per-call
   `CallOutcome` and copies the result with `is_error=True` when it was marked.
   Because `call_tool` is the method the protocol handler calls, stdio, HTTP and
   in-process callers see the same flag. The marker is a mutable object behind a
   `ContextVar`, so concurrent calls keep their own flag.

## Consequences

- Clients can branch on the flag instead of on text. The documented strings remain
  the contract for what happened; the flag is a summary of it.
- **`isError` does not mean "no effect".** A `[TIMEOUT after Ns]` from SSH says
  `outcome unknown`, and an `[ERROR: ...]` can follow partial effects. A client that
  treats the flag as permission to retry a mutation can apply it twice. The
  operating guidance already says to verify state before retrying after a timeout;
  `docs/tools.md` now says the same about the flag.
- A client that checked `isError` to detect transport failures only now also sees
  policy refusals and timeouts as errors. That is the intended reading of the
  protocol field.

## STPA

Scope: the result flag only. No admission, classification, confirmation, execution,
audit or bound changes, so the ADR 0003 / 0009 / 0013 analyses stand. Controlled process:
the managed hosts. Controllers: the MCP client or agent loop that decides to retry,
continue or stop after a call. Feedback: the result text and the `isError` flag.

- **Losses.** L-1: an unintended or repeated change on a managed host.
- **Hazards.** H-1: a client acts on a wrong belief about whether a call had effects
  (→ L-1). H-2: the flag disagrees with what happened: remote output is read as the relay's
  own failure text, or a call that did nothing reads as completed (→ L-1).
- **Unsafe control actions.**
    - UCA-1 (provided unsafely): the client re-issues a mutation after a call that is
      flagged as an error but did have effects (a timeout with outcome unknown, a contained
      error after partial work) (H-1).
    - UCA-2 (provided unsafely): the client treats an SSH command whose output begins
      `[ERROR: ` or `[TIMEOUT after ` as failed when no exit status arrived, or a `ssh_fanout`
      with no hosts as a completed run, and retries or moves on accordingly (H-2).
- **Constraints.**
    - SC-1 (UCA-1): the flag is never described as "no effect"; the text that says
      "outcome unknown" is preserved byte-for-byte next to it. `docs/tools.md` (Errors)
      carries the wording. Verified by `tests/test_tool_error_flag.py`, which pins the flag
      per outcome, the unchanged text, concurrent isolation
      (`test_concurrent_calls_keep_their_own_flag`) and the wire format
      (`test_flag_reaches_the_wire`).
    - SC-2 (UCA-2, added 2026-12-15): every result the runner reads for a failure prefix starts
      with text the relay wrote: `[exit N]`, `[exit unknown]` (an SSH command whose exit status
      never arrived; not flagged) or a documented failure string. A call that did no work
      because it had no hosts says `[ERROR: no hosts ...]` and is flagged. Verified by
      `tests/test_partial_output.py` (`test_ssh_exec_without_exit_status_is_never_read_as_relay_text`,
      `test_no_hosts_is_a_flagged_error`).
- **Causal scenarios.** CS-1: an agent loop maps `isError` to "nothing happened" and
  retries (UCA-1, mitigated by SC-1).
- **Residuals.** The opposite omission (a failure reported as success, the previous
  behaviour) is the hazard this ADR removes; it remains possible only for failures a tool
  reports inside a completed result, which is by design (decision 2). A client can still
  read the flag as "no effect"; the documentation tells it not to, nothing stops it.

## Rejected alternatives

- **Return a JSON envelope (`{ok, data, error{code}, meta}`) from every tool.** It
  carries more structure, but it breaks every client that reads the current strings
  and the documented result forms. The flag gets the protocol benefit without that.
- **Raise from the tool so the SDK sets the flag.** The SDK would replace the result
  text with the exception text and log the call as failed; the bounded, documented
  strings would be lost.
- **Detect failures by prefix in a middleware.** The runner already knows when it
  refused, planned or contained a failure; re-deriving that from text in a second
  place would drift. Prefix matching is used only for the documented strings a
  work function returns without raising.

## Confirmation results (2026-12-27)

<span class="rs-unreleased">Not in v0.7.0</span> A24-R8 extends SC-2. A client can receive a success flag
after a token expires, a signature fails or the broker is disabled. It may
then proceed on the assumption that a change was approved (CS-2, H-2,
UCA-2 → L-1). The broker still checks the token, client, expiry and any
required signature. Reissuing a planned call still requires a live matching
confirmation and a fresh policy decision.

Mark the refusal where the arm attempt returns it. The runner uses that
marker for both `isError` and the error metric, independent of the wording.
Keep the original response and audit fields. A successful arm, including
an idempotent one, still reports success. A stale acknowledgement never
extends the token's lifetime. Review a new plan if approval has expired.
`tests/test_broker.py`, `tests/test_broker_client_binding.py` and
`tests/test_confirm_signature.py` cover rejected attempts and successful arms.
