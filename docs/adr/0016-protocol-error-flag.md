# ADR 0016: Failed calls carry the MCP `isError` flag

- Status: Accepted
- Date: 2026-12-14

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
client can act on it. A comparison with a sibling MCP control plane found that it
raises the flag on every failure envelope while keeping the envelope text
byte-for-byte unchanged, so clients that parse the text and clients that read the
flag agree.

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

## Safety and security analysis

Scope: the result flag only. No admission, classification, confirmation, execution,
audit or bound changes, so the ADR 0003 / 0009 / 0013 analyses stand.

- Loss considered: **L-1** an unintended or repeated change on a managed host.
- Hazard: **H-1** a client acts on a wrong belief about whether a call had effects.
- Unsafe control action: **UCA-1** the client re-issues a mutation after a call that
  is flagged as an error but did have effects (timeout with outcome unknown, a
  contained error after partial work).
- Causal scenario: **CS-1** an agent loop maps `isError` to "nothing happened" and
  retries.
- Constraint: **SC-1** the flag must never be described as "no effect"; the text that
  says "outcome unknown" is preserved byte-for-byte next to it.
- Verification: `tests/test_tool_error_flag.py` pins the flag per outcome, the
  unchanged text, concurrent isolation and the wire format; `docs/tools.md` (Errors)
  carries SC-1.
- The opposite omission (a failure reported as success, the previous behaviour)
  is the hazard this ADR removes; it remains possible only for failures a tool
  reports inside a completed result, which is by design (decision 2).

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
