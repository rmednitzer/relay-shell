# ADR 0018: Failed calls keep the end of their output; lost SSH outcomes are named

- Status: Accepted
- Date: 2026-12-14

## Context

relay-shell bounds every result. Before this decision the bound was head-only at
three places:

- The runner cut the body to the call's `max_output` budget (64 KiB by default) and kept
  the first bytes: `[TRUNCATED - N bytes total, M shown]`.
- Both executors buffer at most `RELAY_SHELL_MAX_OUTPUT_HARD` bytes (1 MiB) while a command
  runs (PERF-4) and dropped everything after that.
- `ssh_fanout` gives each host a small share of the budget and cut each host's output
  to its head.

The cause of a failure is usually at the end of the output: the compiler error after a
long build log, the failing step of an upgrade, the stack trace after the progress lines.
Head-only truncation removed exactly that, so a model operating through relay-shell had
to re-run a failed command (with `| tail`), and a re-run of a state-changing command is a
second change.

Timeouts were worse. A timed-out command returned only `[TIMEOUT after Ns]` (with the
SSH `outcome unknown` text) and dropped everything it had printed, though that output
shows where the command stalled.

Separately, an SSH connection that failed while a command ran, or after the exec request
was sent, surfaced as a plain `[ERROR: ConnectionLost: ...]` (and in `ssh_fanout` as
`[UNREACHABLE: ...]`). Both read as "this did not happen". The command may have started,
may still be running, or may have finished; only a refusal before dispatch proves it did
not run.

Both answers are common patterns in MCP control planes: the failure view keeps a bounded
tail of a failed command's output, and the transport distinguishes a request that was
refused before dispatch from one whose reply was lost after it was sent, reporting the
second as an unknown outcome rather than a failure.

## Decision

1. **A failed call keeps its tail.** When a call is flagged failed (ADR 0016) or its command
   exits non-zero, the runner truncates with `truncate_keep_tail`: three quarters of the
   budget for the head, one quarter for the tail, and one marker between them,
   `[TRUNCATED - N bytes total, H head + T tail shown]`. The tail starts on a whole character
   and, where a line break is near, a whole line. A non-zero exit is still the command's
   result: it keeps its tail but is **not** flagged `isError`.
2. **A successful call is unchanged.** Exit 0 (and results with no exit status that are not
   failures) keep head-only truncation and the existing marker, byte for byte.
3. **The executors keep a bounded tail while capturing.** stdout and stderr share one head
   budget of `RELAY_SHELL_MAX_OUTPUT_HARD` (PERF-4, unchanged) and each also keeps a rolling
   tail of an eighth of it, so a call buffers at most 1.25 × `RELAY_SHELL_MAX_OUTPUT_HARD`. A
   failed command's captured text is its head, a `[... K bytes not kept ...]` line naming the
   bytes dropped in between, and its tail; a successful command's is its head, as before.
   `ssh_fanout` applies the same rule per host.
4. **A timeout returns what was printed.** `[TIMEOUT after Ns]` (and the SSH `outcome
   unknown` text) stays first, so the documented prefix and the `isError` check of ADR 0016
   are unchanged; the output captured before the deadline follows on the next line.
5. **A lost SSH outcome is named.** In `SshPool.run`, an `asyncssh.ChannelOpenError` (the
   server refused the session or the exec request: the command did not start) stays an
   ordinary error. Any other connection failure after the exec request could have been sent
   raises `OutcomeUnknownError`, whose text carries the same `outcome unknown: ...` guidance as
   an SSH timeout. `ssh_fanout` reports it as `[ERROR: OutcomeUnknownError: ...]` for that
   host instead of `[UNREACHABLE: ...]`. `ssh_check` keeps its `UNREACHABLE` label: its probe is
   `echo ok`, which has no effect to be unknown.

Nothing here refuses a call, changes classification, or adds a confirmation (ADR 0013). The
audit record still carries the hash and length of the exact text returned; output bodies are
never logged (`docs/architecture.md`, request lifecycle step 5).

## Consequences

- A model sees why a long command failed without running it again.
- The text of failed and timed-out results changes, and a client that pinned
  `[TRUNCATED - N bytes total, M shown]` for a failed call now sees the `H head + T tail` form.
  The documented prefixes (`[exit N]`, `[TIMEOUT after Ns]`, `[ERROR: `) are unchanged.
- Peak capture memory per run-to-completion call rises from `MAX_OUTPUT_HARD` to
  1.25 × `MAX_OUTPUT_HARD` (1.25 MiB by default); with ADR 0017's default of 32 concurrent
  calls that is at most 40 MiB.
- Above the capture cap, the reported total in the runner's marker is the size of the captured
  text, not of everything the command printed; the `[... K bytes not kept ...]` line names
  the rest. That was already so for successful calls (the cap dropped the rest silently).
  Amended 2026-12-15: see the amendment below; the marker now names what the command printed
  and a successful call cut by the capture cap is no longer silent.
- A connection loss mid-command now reads as "outcome unknown", which tells a client not to
  retry a mutation blindly. A connection that was dead before the command was requested can
  also report it when asyncssh only notices at exec time; reporting a not-run command as
  unknown is the safe direction.

## STPA

Controlled process: the managed hosts. Controllers: the operator or model that decides to
retry, roll back or continue after a call. Feedback: the result text and the `isError` flag.

- **Losses.** L-1: an unintended second change (a state-changing command re-run).
  L-2: a wrong diagnosis acted upon (operating on a state the operator misread).
- **Hazards.** H-1: the result of a failed call hides its cause, so the caller re-runs the
  command to see it (→ L-1). H-2: a call whose remote effect is unknown is reported as not
  having happened, so the caller retries it (→ L-1, L-2).
- **Unsafe control actions.**
    - UCA-1 (provided unsafely): re-running a failed state-changing command to read its error
      (H-1 → L-1).
    - UCA-2 (provided unsafely): retrying an SSH command after a connection loss that let it
      run (H-2 → L-1).
    - UCA-3 (provided unsafely): treating a fanout host whose connection dropped as untouched
      (H-2 → L-2).
    - UCA-4 (provided unsafely): reading a tail as the whole output and missing an earlier
      error (→ L-2).
    - UCA-5 (provided unsafely): acting on a result whose structure misreports it: an
      `ssh_fanout` object cut mid-string that no longer parses, or remote output that starts
      `[ERROR: ` read as the relay's own failure text when no exit status arrived (→ L-2).
- **Constraints.**
    - SC-1 (UCA-1): a failed call and a non-zero exit keep a bounded tail and a timeout keeps its
      partial output. Verified by `tests/test_failure_output.py` (runner, executors, fanout) and
      `tests/test_shell.py::test_run_command_failure_keeps_the_last_lines`,
      `test_run_command_timeout_returns_partial_output`.
    - SC-2 (UCA-2): any SSH connection failure other than a refused channel is reported as
      `OutcomeUnknownError` with the `outcome unknown` guidance. Verified by
      `tests/test_failure_output.py::test_ssh_connection_loss_mid_command_is_outcome_unknown`,
      `test_ssh_connection_loss_while_starting_is_outcome_unknown` and
      `test_ssh_refused_channel_is_an_ordinary_error`.
    - SC-3 (UCA-3): `ssh_fanout` never labels an unknown outcome `UNREACHABLE`. Verified by
      `test_fanout_does_not_call_a_lost_outcome_unreachable`.
    - SC-4 (UCA-4): the marker names the total and the head and tail sizes, and the capture names
      the bytes not kept, so a partial view is always visibly partial. Verified by the
      property tests in `tests/test_failure_output.py` (`test_keep_tail_bounds_and_names_both_parts`)
      and `test_capture_failure_view_names_the_gap`. Amended 2026-12-15: output a capture cut
      is marked with the true total even when the kept head fits the caller's limit, stderr it
      left out is named, and `session_recv` consumes only the bytes whose text it returns.
      Verified by `tests/test_partial_output.py` (`test_shell_exec_cut_by_the_capture_cap_is_marked`,
      `test_shell_exec_marks_stderr_the_capture_left_out`,
      `test_ssh_exec_cut_by_the_capture_cap_is_marked`,
      `test_fanout_host_output_cut_by_the_capture_is_marked`,
      `test_session_recv_returns_every_drained_byte`).
    - SC-5 (decisions 2 and 3): success output is unchanged and memory stays bounded. Verified
      by `tests/test_shell.py::test_run_command_success_over_cap_stays_head_only`,
      `tests/test_failure_output.py::test_ssh_success_over_cap_is_unchanged`,
      `test_runner_success_truncation_is_head_only` and
      `test_capture_head_budget_is_shared_and_tails_are_bounded`.
    - SC-6 (UCA-5, added 2026-12-15): `ssh_fanout` bounds each host's output by its encoded JSON
      size, so the object fits `RELAY_SHELL_MAX_OUTPUT` and parses whatever the hosts print; an
      SSH result with no exit status starts with the relay-written `[exit unknown]`, so its body
      is never read as relay text. Verified by `tests/test_partial_output.py`
      (`test_fanout_result_fits_the_limit_and_parses`,
      `test_ssh_exec_without_exit_status_is_never_read_as_relay_text`,
      `test_fanout_without_exit_status_says_so`).
- **Causal scenarios.** CS-1: a model sees `[exit 2]` and the first 64 KiB of a build log, and
  runs the build again with `| tail` to find the error (UCA-1, prevented by SC-1). CS-2: a
  deploy over SSH loses its connection after the remote side started; the client sees
  `ConnectionLost` and retries (UCA-2, prevented by SC-2).
- **Residuals.** A local command's tail is whatever it wrote before exiting; buffering by the
  command itself (stdio not line-buffered when piped) can hold back its last lines on a kill.
  A model can still retry an unknown outcome; the text tells it not to, nothing stops it
  (ADR 0013).

## Amendment 2026-12-15 (0.6.0 pre-release audit)

- **A cut success result is marked.** Decision 2 kept a successful call's head byte for byte,
  but when the capture cap (`RELAY_SHELL_MAX_OUTPUT_HARD`) had already cut the output and the
  call's budget was at least that large, the runner's truncation found nothing to cut and the
  result carried no marker at all, against SC-4. The executors now return the captured text
  together with what the command printed; the runner and `ssh_fanout` mark it
  `[TRUNCATED - N bytes total, M shown]` with that true total whenever bytes were left out,
  also when the head fits the budget. With `merge_stderr=false`, stderr left out (stdout
  having filled the head) is named in the marker (`; stderr: K of N bytes not kept`).
- **`ssh_fanout` always parses.** Each host's share of the budget is counted as its encoded
  JSON string: escaping can make output several times larger (`\n` two bytes, a control or
  non-ASCII character six), so a raw-byte share could push the object past the limit, where
  the runner cut it mid-string. The envelope is measured exactly. A call whose hosts cannot
  each get 128 bytes is refused with `[ERROR: ...]` before anything runs; with the default
  budget that needs host names of several hundred characters.
- **No exit status is said so.** An SSH command that ran to the end of its output but sent no
  exit status (or whose channel outlived the wait for it) starts with `[exit unknown]`, written
  by the relay. Before, its body went to the client unprefixed, and remote output starting
  `[ERROR: ` or `[TIMEOUT after ` was flagged `isError` as if the relay had written it. It is a
  result, not a failure, and keeps its tail like a failed call.
- **`session_recv` loses nothing it drained.** It took `max_bytes` raw bytes, but an
  undecodable byte becomes a three-byte U+FFFD, and the runner's limit then cut text that was
  already gone from the buffer. It now consumes only the bytes whose text fits `max_bytes`.

## Alternatives considered

- **Keep the tail for every call.** Simpler, and a long successful listing would also show its
  end. Rejected for now: it changes the result of every successful call, and clients that read
  the first part of a long successful result (a listing, a file) would get less of it.
- **A separate tool to fetch more of a result.** It needs results to be stored, and relay-shell
  deliberately never keeps output bodies.
- **A new `[OUTCOME UNKNOWN ...]` prefix.** Clearer to read, but a new documented prefix that
  every client parsing the text would need to learn. `[ERROR: OutcomeUnknownError: ...]` keeps
  the existing prefix and `isError` behaviour and names the case in the exception type.
- **Treat every connection error as unknown, including a refused channel.** Safer still, but it
  hides a definite answer the server gave; a refused channel proves the command did not start.

## Transfers and late replies (2026-12-27)

<span class="rs-unreleased">Not in v0.7.0</span> A24-S5 applies H-2 to an SFTP destination on either host. An
upload or download may already have changed it when the connection drops. A client
acting on an ordinary connection error can repeat a write (CS-3, UCA-2, L-1 and L-2).
The SSH server can also hold an execution slot by accepting the login but leaving
channel setup unanswered (CS-4, denial of service, ADR 0012 L-2).

- **SC-7.** After SSH login, one positive timeout covers opening the SFTP client
  and copying. A refused channel can use only the remaining budget on the second
  connection. Login and bounded cleanup keep their own limits. Zero still disables
  the transfer deadline.
- **SC-8.** An expired open must never trigger a late copy (UCA-6, too late).
  Retain ownership of the open until its reply can be discarded and the channel
  closed. Once a copy could have started, a lost reply must report an unknown
  outcome. Never retry that copy. Keep a definite file error distinguishable.

The pool enforces both rules even if the client disconnects. The operator must
check the destination and reconcile partial files before retrying. No new file
contents enter the audit log. See the stalled channel and lost transfer cases in
`tests/test_ssh_channels.py` and the budget and file error cases in
`tests/test_sshpool_unit.py`.

## Lost SSH command replies (2026-12-27)

<span class="rs-unreleased">Not in v0.7.0</span> A24-S10 extends SC-2 and SC-3 to the loss of just one
channel. The connection can still serve other calls. AsyncSSH 2.25.0 reports
the same session request error for an explicit rejection and for a channel
closed before the reply. A remote command can already have taken effect in
the latter case. Treating it as a refusal can prompt a second execution
(CS-5, H-2 → UCA-2, UCA-3 → L-1, L-2).

Record channel loss at the process callback. Check it when session creation
fails, before cleanup closes the channel. Report an unknown outcome when the
reply was lost, including during PTY creation. Never replay a command after
the request. An explicit rejection on a live channel remains a definite
failure. If a rejection and closure arrive together, err on the side of
reconciliation. Neither the peer's honesty nor remote termination is assured.
Inspect the target before repeating a mutation.

`tests/test_ssh_channels.py` exercises both replies with a loopback server,
counts requests, checks pin release and reuses the surviving connection.
