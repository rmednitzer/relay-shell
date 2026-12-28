# ADR 0017: Bounded execution lane, with control tools that never wait

- Status: Accepted
- Date: 2026-12-14
- Amended by ADR 0020 (2026-12-14): a confirmed Tier-3 call with bound files is checked again
  after it takes its slot, and is refused there if a bound file changed.
- Amended 2026-12-15 (0.6.0 pre-release audit): a released slot is handed to the first waiter
  inside `release()`, so a waiter that was given the slot but has not run yet no longer counts
  as queued (UCA-8 / SC-8).
- Amended 2026-12-24: over streamable HTTP, closing the connection now cancels a queued or
  running call for clients of protocol revision 2026-07-28. Up to v0.6.0 decision 4 held only
  over stdio. See [Cancellation over HTTP](#cancellation-over-http-added-2026-12-24).

## Context

The run-to-completion tools (`shell_exec`, `shell_script`, `ssh_exec`, `ssh_fanout`,
`ssh_check`, `ssh_keyscan`, `ssh_upload`, `ssh_download`) each buffer up to
`RELAY_SHELL_MAX_OUTPUT_HARD` bytes (1 MiB by default; 1.25 times that since ADR 0018 keeps a
bounded tail for failed commands) and hold a child process or an SSH
channel while they run. PERF-4 bounded each call's buffer; CONN-1 bounded the SSH
connection cache; sessions and forwards have their own caps. Nothing bounded how many
run-to-completion calls ran at once, so a burst of parallel calls (a client fanning out,
a retry storm, a model loop) grew memory, processes and open channels without limit.
`AGENTS.md` asks for bounded concurrency.

Bounded execution lanes are a common pattern in MCP control planes: every tool call is
admitted through a bounded lane for its category, calls over the limit queue rather than
fail, queue wait and occupancy are reported, and short status and cancel calls run in a
reserved lane that is never full, so an operator can always see and stop work while long
calls hold every slot.

ADR 0013 makes the default posture open: no command is refused for what it does, and
resource bounds are listed honestly. A concurrency bound that refused calls would add a
refusal no setting explains to the caller; a bound that queues adds none. A queue is
itself a resource, though: every waiter holds its arguments (up to `RELAY_SHELL_MAX_INPUT`,
2 MiB by default), so an unbounded queue moves the exhaustion from running calls to waiting
ones.

## Decision

1. **One execution lane for the run-to-completion tools.** At most
   `RELAY_SHELL_MAX_CONCURRENT_CALLS` (default 32, range 1..1024) of the eight tools above
   run at once. Further calls wait in arrival order (FIFO); none is refused for being over
   the concurrency limit. The member set is `lanes.EXECUTION_LANE_TOOLS`, pinned by
   `tests/test_execution_lane.py`.
2. **Everything else never waits.** Session I/O and `session_kill`, `session_list`,
   forward listing and closing, `ssh_hosts`, `server_info`, `audit_tail` and
   `operation_confirm` are outside the lane, so the operator's way to inspect and stop
   work is never behind it. Spawns and forwards stay outside too: they have their own caps
   (`RELAY_SHELL_MAX_SESSIONS`, `RELAY_SHELL_MAX_FORWARDS`) and return as soon as the
   session or forward exists.
3. **Admission comes after every gate.** A call waits only after the size gate, the deny
   list, the mode check and the Tier-3 confirmation gate admitted it, so a refusal or a
   confirmation request is answered at once. The slot covers the work only: it is taken
   before the opt-in write-ahead `intent` record (so `intent` still means "about to run")
   and given back as soon as the work returns, raises or is cancelled.
4. **A call cancelled while waiting never started.** It is audited once, with
   `action: "cancelled_queued"` and the output `[CANCELLED - not started: queued for an
   execution slot]`, and counted with `outcome="cancelled_queued"`. It has no `intent`
   record and no effects. A Tier-3 token it consumed stays consumed: the operation must be
   confirmed again (fails closed). Such a record adds `confirm_consumed: true` and the
   call's file binding (`content`, ADR 0020) (2026-12-15).
5. **The queue is bounded.** At most `RELAY_SHELL_MAX_QUEUED_CALLS` (default 64, range
   0..4096) calls wait. A call that would join a full queue is refused before anything of
   it is retained: one audit record with `action: "queue_full"` and the output
   `[REFUSED - not started: every execution slot is busy and N calls already wait
   (RELAY_SHELL_MAX_QUEUED_CALLS); retry later]`, the `isError` flag, and
   `outcome="queue_full"`. Like a cancelled waiter it never started and has no `intent`
   record, and a Tier-3 token it consumed stays consumed. For such a confirmed call the
   text ends `its Tier-3 confirmation was used; re-issue it later and confirm again`
   instead of `retry later`, and the record adds `confirm_consumed: true` and `content`
   (2026-12-15); other records are unchanged. `0` means a call never waits.
   The default is far above what an attended session queues: it bounds what waiting calls
   can hold (64 × 2 MiB of arguments with the default input limit), not ordinary use.
6. **Occupancy is reported, not judged.** `server_info.limits.max_concurrent_calls` and
   `max_queued_calls`, `server_info.execution` (`limit`, `max_queued`, `in_flight`,
   `queued`, `queued_total`, `refused_total`, `queue_wait_max_s`), the gauges
   `relay_shell_execution_in_flight` and `relay_shell_execution_queued`, and the counter
   `relay_shell_execution_queued_total`, which counts a call as it joins the queue, so a
   waiter that is later cancelled is counted as well.

## Consequences

- Memory and process growth from parallel run-to-completion calls is bounded by the limit
  times the per-call caps, and what waiting calls hold by the queue bound times the input
  limit. `ssh_fanout` counts as one call; its own `concurrency` argument (at most 32)
  bounds the hosts it dials.
- A burst beyond both bounds is refused with a documented result, not retained. This is a
  resource bound like the session and forward caps (ADR 0013), not a refusal of what a
  command does.
- A call can now wait before it starts. The command's `timeout` measures the command, not
  the wait; a client deadline shorter than wait plus run cancels the call, and a cancel
  while waiting is safe (decision 4). With the default limit an attended session is not expected
  to fill the lane; a deployment that runs large parallel batches can raise the limit or
  watch `relay_shell_execution_queued`.
- The wait is bounded in practice: every slot holder ends at its clamped timeout
  (`RELAY_SHELL_MAX_TIMEOUT`), except transfers called with `timeout=0`, which run until
  the transfer finishes. Long or unbounded work belongs in `shell_spawn`/`ssh_spawn`,
  which are outside the lane.
- ADR 0013's list of what can stop or delay a call gains this entry: it delays a call, and
  refuses one only when the queue is full.

## STPA

Scope: when an admitted run-to-completion call starts. Classification, admission,
confirmation, audit content and the bounds of a single call are unchanged. Controlled
process: the relay host's execution capacity. Controllers: the runner's execution lane;
the MCP client issuing and cancelling calls. Feedback: `server_info.execution`, the
occupancy gauges and the audit records.

- **Losses.** L-1: an unintended or repeated change on a managed host. L-2: loss of the
  relay host's availability to the operator (memory or process exhaustion). L-3: the
  operator cannot see or stop work in progress.
- **Hazards.** H-1: unbounded concurrent buffering and children (→ L-2). H-2: the means to
  observe and stop work are unavailable while work saturates the server (→ L-3). H-3: an
  audit trail that cannot tell whether a cancelled call ran (→ L-1). H-4: unbounded request
  state retained by waiting calls (→ L-2).
- **Unsafe control actions.**
    - UCA-1 (provided unsafely): admitting an unbounded number of concurrent runs (H-1).
    - UCA-2 (too late): `session_kill` / `server_info` / `audit_tail` delayed behind queued
      work (H-2).
    - UCA-3 (too late): a refusal or confirmation request delayed behind queued work,
      tempting a caller to retry (→ L-1).
    - UCA-4 (not provided): a slot not given back after a failure, a timeout or a cancel,
      starving every later call (→ L-2).
    - UCA-5 (wrong order): a cancelled waiter recorded like a cancelled run, so the operator
      cannot tell whether it had effects (H-3).
    - UCA-6 (provided unsafely): retaining every call that arrives while the lane is full
      (H-4).
    - UCA-7 (wrong order): a waiter counted only once it is admitted, so cancelled waiters
      never reach the Prometheus counter and overload is hidden from dashboards (H-2).
    - UCA-8 (provided unsafely, added 2026-12-15): refusing a call as `queue_full` when the queue
      is not full, because the waiter a released slot went to still counts as queued until it
      runs (with a semaphore, a call arriving in that loop turn saw `queued == max_queued`)
      (H-2).
- **Constraints.**
    - SC-1 (UCA-1): at most `max_concurrent_calls` run-to-completion calls hold a slot.
      Verified by `tests/test_execution_lane.py::test_over_limit_calls_wait_and_control_tools_do_not`
      and `test_waiters_are_admitted_in_arrival_order`.
    - SC-2 (UCA-2): control tools are outside the lane. Verified by
      `test_lane_membership_is_pinned`; `test_over_limit_calls_wait_and_control_tools_do_not`
      answers `server_info` and `session_list` while the lane is full.
    - SC-3 (UCA-3): admission happens after every gate. Verified by
      `test_refusals_never_wait_for_a_slot`.
    - SC-4 (UCA-4): the slot is released in `finally` around the work only. Verified by
      `test_slot_is_released_when_the_work_fails`,
      `test_slot_is_released_when_the_running_call_is_cancelled` and
      `test_cancelled_waiter_takes_no_slot`.
    - SC-5 (UCA-5): a distinct `cancelled_queued` record and no `intent` record. Verified by
      `test_cancel_while_queued_is_audited_as_never_started`.
    - SC-6 (UCA-6): at most `max_queued_calls` wait; a call past that is refused, audited
      `queue_full` and never run. Verified by `test_queue_is_bounded`,
      `test_zero_queue_bound_never_waits` and
      `test_call_past_the_queue_bound_is_refused_and_audited`.
    - SC-7 (UCA-7): the queue counter is bumped as a call joins the queue. Verified by
      `test_cancelled_waiters_are_counted_as_queued`.
    - SC-8 (UCA-8): the lane keeps its own FIFO of waiters; `release()` hands the slot to the
      first one that is still waiting, which leaves `queued` at that moment, and `in_flight`
      stays unchanged. A waiter cancelled after the handover passes the slot on. Verified by
      `tests/test_partial_output.py::test_handover_does_not_count_the_admitted_waiter_as_queued`
      and `test_waiter_cancelled_after_the_handover_passes_the_slot_on`.
- **Causal scenarios.** CS-1: a client retries on its own deadline while the first call is
  still queued and then runs: both may run. The first call's cancellation takes it out of
  the queue (SC-5 records that it never started) only if the client cancels it; a client
  that abandons a call without cancelling it can cause a duplicate run, as it can without
  the lane. CS-2: a limit set too low makes ordinary attended use queue; the occupancy
  gauges and `server_info.execution` show it. CS-3: a client that retries a `queue_full`
  refusal at once adds to the burst; the text says to retry later, and the refusal costs no
  slot and no stored arguments. CS-4 (stale feedback, 2026-12-15): a confirmed Tier-3 call
  refused `queue_full` or cancelled while queued has used its single-use token, but the
  text said only "retry later" and the record carried no confirmation marker, so the
  client's retry met a fresh challenge (a new operator signature in signature mode) it was
  not told to expect, and the trail did not show that a confirmation was spent. SC-8: the
  text says to confirm again and the record carries `confirm_consumed: true` and the file
  binding; records of calls that used no token are byte-identical. Verified by
  `tests/test_confirm_bounds.py::test_confirmed_call_refused_by_a_full_queue_asks_for_a_new_confirmation`,
  `test_confirmed_call_cancelled_while_queued_is_marked` and
  `test_unconfirmed_lane_refusal_records_are_unchanged`.
- **Residuals.** The lane bounds the number of calls, not their cost. A single call can
  still use its full timeout and output budget, and transfers with `timeout=0` can hold a
  slot for as long as they run.

## Rejected alternatives

- **Refuse calls over the concurrency limit.** It would turn ordinary bursts into
  refusals, and a refused mutation invites an immediate retry. Refusal is kept for a queue
  that is already far past what ordinary use produces (decision 5).
- **An unbounded queue.** The first version of this decision; review showed that waiting
  calls retain their arguments without limit (H-4).
- **One global lane for every tool.** `session_kill` and `server_info` would wait behind the
  work they are meant to observe or stop (UCA-2).
- **A lane per tool category with separate limits.** More settings for no measured benefit
  at this scale; the one lane covers the tools that buffer and hold children.
- **Bound the wait with its own timeout.** A second deadline next to the command timeout
  and the client's own deadline adds a third source of "did it run?"; cancellation already
  ends a wait cleanly.

## Cancellation over HTTP (added 2026-12-24)

Up to v0.6.0 no HTTP client could cancel a call. The relay did not watch the connection while a call
waited or ran, so an abandoned call ran to its end and held its slot (A24-R1). An older client sends
`notifications/cancelled` as a separate request. The relay keeps no protocol session over HTTP, so it
cannot tell which call that request means.

1. The relay turns on the SDK option `json_cancel_on_disconnect`. Closing the connection then cancels
   the call for clients of protocol revision 2026-07-28, where this
   [is how a client cancels](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/cancellation).
2. Earlier revisions keep their behaviour. There a disconnect
   [should not be read as a cancellation](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports),
   so the call runs to its end.
3. Every call that reaches the runner leaves one final record, wherever it stops: while the relay
   classifies it, while it hashes bound files, in the queue or while it runs. A call that the policy
   refuses is recorded as denied even if its client has already gone. If the call had used a
   confirmation, the record says `confirm_consumed: true` and carries the file binding, as in
   decision 4.
4. A cancelled call gives its slot back before its record is written, so a slow audit sink does not
   hold the slot.
5. A cancellation that arrives while `shell_exec` or `ssh_keyscan` starts its command ends the
   whole process group.

| Unsafe control action | Constraint | Scenario and test |
|---|---|---|
| UCA-9, not provided: a call that its client gave up keeps running and holds its slot (H-2, → L-3; it can also still change a host, → L-1) | SC-9: a disconnect cancels a call of revision 2026-07-28 wherever it is, and the slot is free before the record is written | CS-5, the client gives up while the command runs or waits: `test_disconnect_kills_the_command_and_frees_the_slot`, `test_slot_is_free_before_the_cancelled_record_is_written`, `test_disconnect_kills_a_child_that_ignores_sigterm`, `test_disconnect_while_waiting_for_a_slot_runs_nothing`. CS-6, the command has just started: `test_cancel_during_spawn_kills_what_the_shell_started` |
| UCA-10, provided unsafely: a call is cancelled although its client still wants the result (→ L-1) | SC-10: only where the revision defines a disconnect as a cancellation. The guides name client and proxy timeouts as a cause | CS-7, an older client reconnects: `test_earlier_revisions_run_to_the_end_after_a_disconnect`. CS-8, a timeout or a network failure closes the connection halfway through a change. This cannot be told from a cancellation. The record says `cancelled`, and the client has to check the state before it repeats the call |
| UCA-11, not provided: a cancelled call leaves no record, or the record hides that the policy refused it or that it used a confirmation (H-3) | SC-11: one final record for each call that reaches the runner, with the refusal or the confirmation marker | CS-9, the cancellation arrives between two steps of the runner: `test_cancel_during_classification_is_recorded`, `test_cancel_during_classification_keeps_a_denial`, `test_cancel_while_hashing_bound_files_is_recorded`, `test_disconnect_after_the_token_was_used_is_recorded_and_stays_used` |

The tests are in `tests/test_http_cancel.py` and use a real uvicorn listener on loopback.

**Residuals.**

- Clients of an earlier revision still cannot cancel over HTTP. Their calls end with the command or
  its `timeout`.
- The server notices a disconnect only while nothing else arrives on the connection. If the client
  sends more bytes before it has the answer, for example a second request, the call runs on as if
  the client were still there.
- If `shell_spawn` or `shell_script` is cancelled while its shell starts, only that shell is killed.
  A process that it has already started runs on. The window is short, and `shell_script` has not
  sent its script yet.
- Processes that left the process group run on, and so can a remote program
  ([ADR 0012](0012-cancel-safe-session-teardown.md)). A cancelled transfer can leave part of a file.
- If the client disconnects after a session has started but before it has the answer, the session
  stays open. `session_list` shows it.
- In v0.7.0 a cancellation during an early session lookup or signature check can leave
  no record. See the change below (A24-R10).

To roll back, revert the change. No stored state changes.

### Read-only preparation (2026-12-27, A24-R10)

<span class="rs-unreleased">Not in v0.7.0</span> Extend SC-11 (H-3, UCA-11) to the session prompt and line
lookups and the signature check. A disconnect at any of these awaits previously
left no feedback. No input has been sent and no token armed. A read-only
worker can finish after cancellation, but only the later runner can authorize
a state change. Record one cancellation using the base tool tier and no tool
arguments. Preparation has not established which arguments may be recorded.
Count the call and propagate cancellation. Never let a late result advance
the call. The cancellation tests hold each lookup, cancel, release it and
check the effect, metrics and record with both audit modes. A lost process
or a broken sink can still lose the record.

### 2026-12-28 · Argument splitting and control calls (A24-R7)

<span class="rs-unreleased">Not in v0.7.0</span> A control call can miss its chance to stop work (L-3, H-2,
UCA-2) even with an empty queue. In CS-R7 the event loop spends seconds
splitting an admitted local command. SC-R7 puts that work in a thread for
`shell_exec` without a shell and for `shell_spawn`. The worker gets only
the command string. The awaiting task alone may arm a monitor or start a
process, after parsing succeeds. Cancellation while awaiting the split
discards the result. A running parser can finish but has no authority to
launch anything. `test_control_and_cancel_during_argument_split` pauses
each parser and checks both control access and absence of a launch.

This preserves the full policy input and the existing lane membership.
It gives no response deadline. Long scans can occupy the interpreter,
worker threads can be busy, and the execution timeout starts after launch.
If feedback is late, check the audit trail and session list before retrying.
Reverting the scheduling change restores the delay without migrating state.

### 2026-12-28 · Cancellation during local launch (RUN-1)

<span class="rs-unreleased">Not in v0.7.0</span> A process can already be running while asyncio connects
its pipes. In CS-launch the runner returned its slot and recorded cancellation
before a callback could kill that process. The next caller started work in
the same slot (H-1, UCA-1). A second cancellation could also interrupt
cleanup (H-3, UCA-11).

SC-launch keeps the launch and its cleanup in the owning call. This covers
`shell_exec`, `shell_script` and the local `ssh_keyscan` program. A late launch
failure preserves the cancellation. If a handle arrives the relay signals
its process group and waits up to three seconds, as on timeout. A successful
group signal needs no second signal to the leader. A second signal can
collect its exit status ahead of the asyncio child watcher.

The slot still returns before the final record. The control tools never wait
for it. A stuck launch, an uninterruptible child or a process that left the
group still needs operator attention. Reconcile effects before retrying.
`test_cancelled_launch_keeps_its_slot` holds a real launch or a late error,
cancels twice and checks the next call, controls and audit. Drain active calls
before reverting. There is no state migration.

## Implementation note, 2026-12-28 · Optional legacy HTTP cancellation (A24-R9)

<span class="rs-unreleased">Not in v0.7.0</span> Keep stateless HTTP as the default. Older clients
can reuse request IDs across sessions. Matching a cancellation by ID
alone could stop another client's work. With OAuth and explicit opt-in,
use the SDK dispatcher for one protocol session and check its owner
on every request. Bind the SDK subject to the grant, falling back to
the individual token for older records. The subject identifies no
human user. Keep terminal and forwarding permissions unchanged.

A stalled session can occupy a slot. Limit the process to 32 slots,
disable standalone GET streams and expire idle sessions after five
minutes. A timeout on a tool is still necessary. Filter SDK session
identifiers in server logs and [verify the proxy and client](../runbook.md#26-resource-bounds-and-timeouts)
before enabling the option. The checks in `tests/test_http_sessions.py`
and `tests/test_http_cancel.py` cover repeated IDs in different sessions,
wrong grants, saturation, expiry, an in-flight DELETE and shutdown.
