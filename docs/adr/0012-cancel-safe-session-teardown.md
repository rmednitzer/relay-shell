# ADR 0012: Cancel-safe session teardown

- Status: Accepted
- Date: 2026-10-14
- Amended 2026-12-24: closing an SSH session now also closes its channel, and a connection on
  which the server opens no more channels is replaced. A cancelled port forward leaves no port open.
  CS-7 assumed that a close ends the channel, but up to v0.6.0 only SIGTERM was sent. See
  [SSH channels](#ssh-channels-added-2026-12-24).

## Context

A session (`shell_spawn`, `ssh_spawn`) owns a child process or remote channel, a PTY
file descriptor, a reader task and, with the seccomp channel on, a supervisor thread. The
registry removes a session from `_sessions` and then tears it down. Until 2026-10-14 the
removal and the teardown were separate steps in the caller's task, so cancelling the caller
(client disconnect, MCP cancellation, shutdown) between them left a session that no
registry entry points to but whose child, fds and thread were still live. A cancel during
the SIGTERM grace wait also skipped SIGKILL, so a child that ignores SIGTERM outlived its
session (BACKLOG A14-R10).

This ADR records the decision and the STPA trace `AGENTS.md` requires for a change to a
recovery and process-termination control action. It analyses this control loop; it is not
a certification and does not replace the threat model in `SECURITY.md`.

## Decision

1. Teardown of sessions already removed from the registry (`close`, the idle sweep,
   `shutdown`) runs as its own task, awaited through `asyncio.shield`, concurrently across
   the sessions, with a strong reference held until it finishes. A cancelled caller stops
   waiting; the teardown continues.
2. `LocalPtyTransport.aclose` sends SIGKILL to the process group if it is cancelled while
   waiting for SIGTERM to take effect, then propagates the cancellation.
3. `LocalPtyTransport.aclose` escalates SIGTERM (t=0), SIGHUP (after 0.5 s if the child is
   still running), SIGKILL (at 5 s). Interactive shells ignore SIGTERM, so before this step
   every close of one waited out the whole 5 s and ended in SIGKILL; SIGHUP is the hangup a
   closing terminal sends and ends them 0.5 s after SIGTERM (measured: 5.01 s to 0.50 s for
   `sh -i` and `bash -i`). SIGHUP follows SIGTERM, not replaces or accompanies it, so a daemon that
   handles SIGTERM for an orderly shutdown and treats SIGHUP as "reload" is not hung up first.
4. After the leader exits, `aclose` keeps checking the process group (the pgid is kept from
   spawn, since `getpgid` fails once the leader is reaped) until the 5 s deadline, then
   SIGKILLs it. The leader ending on SIGTERM or SIGHUP says nothing about descendants that
   stayed in the group and ignore both; without this step step 3 turned that case from
   "SIGKILL at 5 s" into "orphaned, close returned", and a leader that ends on SIGTERM
   already left them. An empty group costs one syscall; a surviving member costs the
   remaining grace.

Rejected alternatives: **no change** (leaves the leak); **catch the cancel and tear the
rest down inline** (a second cancel can interrupt that too, and `suppress(CancelledError)`
would swallow a real cancellation); **register-then-pop under one lock** (the registry
lock is not held across the awaited teardown, by design, so a slow child does not block
`add`/`list`); **synchronous best-effort kill** (cannot close the PTY fd or join the
supervisor thread).

## STPA analysis

### Purpose, boundary, stakeholders

Purpose: when a session ends by any route, its child, descriptors and monitor thread end
with it, and the registry never claims a session it no longer owns. Boundary: the relay
process (`SessionRegistry`, the transports, the seccomp monitor) and the OS processes it
spawned; the remote host's process after an SSH channel closes is outside it. Stakeholders:
the operator (host stays usable, audit complete), MCP clients, and whoever owns the host
whose capacity the leaked processes consume.

### Losses and hazards

- L-1 Unaccounted code keeps running under the service account after its session was
  closed or abandoned (an unobserved, unaudited process).
- L-2 The relay exhausts a resource (processes, fds, threads, `max_sessions` accounting) and
  stops serving.
- L-3 A session the operator believes closed is still driving an interactive shell.
- H-1 A session is absent from the registry while its child is alive.
- H-2 A session is in the registry while its transport is closed or dead (accounting
  drifts).
- H-3 A termination request is acknowledged to the caller before the child is gone.

### Safety constraints

- SC-1 (H-1) Once a session leaves the registry, its teardown runs to completion
  independent of the caller's lifetime.
- SC-2 (H-1, H-3) A cancelled teardown still terminates the child, with SIGKILL if SIGTERM
  was not enough.
- SC-3 (H-2) A failing teardown step never prevents the remaining steps or the remaining
  sessions.
- SC-4 (L-2) Teardown work is bounded in time (5 s SIGTERM/SIGHUP grace, 2 s after SIGKILL)
  and runs concurrently, so one stuck child cannot delay the rest.
- SC-5 (H-1) A child that ignores SIGTERM does not make the close wait out the whole grace
  when a hangup would end it, and a child that handles SIGTERM is given 0.5 s to finish
  before it receives SIGHUP.
- SC-6 (H-1) A close does not return while a non-zombie member of the child's process group
  is still running past the grace deadline; it is SIGKILLed first.

### Control structure

Controllers: the MCP client (requests close or disconnects), the tool wrapper (`session_kill`,
`ssh_spawn`, `shell_spawn`), the idle sweep and `shutdown` (automatic). Controlled
processes: the child process and its PTY or SSH channel. Control actions: SIGTERM, SIGHUP, SIGKILL,
close PTY, cancel reader, stop monitor, unpin SSH connection. Feedback: `proc.wait()` result
and `returncode`, reader EOF, and `exit_code` in `session_list`. Process model: the
registry's `_sessions` map and `Session.closed`.

### Unsafe control actions

| ID | Type | Unsafe control action | Constraint |
|----|------|----------------------|------------|
| UCA-1 | Not provided | The teardown of a removed session is never run because the caller was cancelled | SC-1 |
| UCA-2 | Not provided | SIGKILL is not sent after a cancel during the SIGTERM wait | SC-2 |
| UCA-3 | Too early | The session is removed (and `max_sessions` slot freed) before the child is gone | SC-1, SC-4 (accepted: the slot frees at removal; the shielded teardown follows immediately) |
| UCA-4 | Too late / too long | One session's 5 s grace delays the teardown of the others | SC-4 |
| UCA-5 | Wrong order | The PTY fd is closed before the reader task is cancelled | SC-3 (reader is cancelled and awaited first; fd closes in `aclose`'s `finally`) |
| UCA-6 | Provided unsafely | A close signals a process group that is no longer the session's | Accepted, see CS-5 |
| UCA-7 | Too late / too long | An interactive shell ignores SIGTERM, so each close idles the full 5 s before SIGKILL | SC-4, SC-5 |
| UCA-8 | Too early / wrong order | SIGHUP reaches a daemon before its SIGTERM handler has run, and it reloads instead of exiting | SC-5 (0.5 s head start; residual: a handler slower than that sees SIGHUP mid-shutdown) |
| UCA-9 | Not provided | The leader exits on SIGHUP or SIGTERM, `wait()` returns, and no SIGKILL reaches same-group descendants that ignore both | SC-6 |

### Causal scenarios

- CS-1 (UCA-1) The idle sweep pops N sessions, the client disconnects during the first
  teardown, the cancel unwinds the loop and N-1 sessions are never touched. Addressed by
  the shielded task. Test: `test_cancelled_sweep_still_tears_down_every_doomed_session`.
- CS-2 (UCA-1) `close()` is cancelled while `transport.aclose()` awaits. Test:
  `test_cancelled_close_still_finishes_teardown`.
- CS-3 (UCA-1) The server stops while a request is mid-teardown. Test:
  `test_cancelled_shutdown_still_tears_down_every_session`.
- CS-4 (UCA-2) A child traps SIGTERM; the close is cancelled during the 5 s wait. Test:
  `test_cancelled_aclose_kills_a_term_ignoring_child` (a real child).
- CS-5 (UCA-6) A child calls `setsid` or double-forks out of the PTY child's process group,
  so `killpg` does not reach it. Not addressed: the analysis assumes the session child and
  its descendants share the process group (`start_new_session=True`). Escapees survive a
  close exactly as they do without this change.
- CS-6 (UCA-1) The event loop is torn down mid-teardown. The shielded task dies with the
  loop; fds are released by process exit. Residual, not addressed.
- CS-7 (UCA-4) A second cancel interrupts the grace wait. The SIGKILL path in `aclose`
  covers the local PTY; `SshProcessTransport.aclose` relies on `terminate()` and the channel
  close, with no SIGKILL equivalent (the remote process is outside the boundary).
- CS-8 (UCA-7) `session_kill` (close=true, the default) on `sh -i` or `bash -i`. Test:
  `test_closing_an_interactive_shell_does_not_wait_out_the_sigterm_grace` (real shells; fails
  with `close took 5.01s` without the SIGHUP step).
- CS-9 (UCA-8) A child exits on SIGTERM and would exit differently on SIGHUP. Test:
  `test_close_gives_sigterm_handlers_their_turn_before_hangup`. A child ignoring both still
  reaches SIGKILL: `test_close_still_kills_a_child_that_ignores_term_and_hup`.
- CS-10 (UCA-9) A shell that ignores SIGTERM and ends on SIGHUP has a same-group descendant
  that ignores both (found in review of the SIGHUP step; `main` killed the group at 5 s).
  Tests: `test_close_reaps_group_members_that_outlive_the_leader[leader-ends-on-hup|
  leader-ends-on-term]` (real processes; both fail with only the reap call removed).
  Residual: a zombie member nobody reaps (no init reaper) keeps the group "alive" and costs
  the full grace, never more; members that left the group are CS-5.

### Assumptions and limits

The shielded task assumes the loop keeps running until the teardown ends; `asyncio.shield`
protects against caller cancellation, not against loop shutdown. SIGKILL is best-effort
(`ProcessLookupError` and `PermissionError` are ignored). Remote processes after an SSH
channel closes are the remote host's concern. A leaked process in a different process group
is not detected. Human intervention: `session_list` shows leftover registry entries;
`ps` on the host shows leftovers outside it.

## Threat analysis

Trust boundary: the MCP transport. A client that opens many sessions and disconnects
repeatedly attacks availability (STRIDE: denial of service, resource exhaustion). The
shielded teardown bounds the cost per session (SC-4) and keeps accounting honest; the
`max_sessions` cap and the idle reaper are the other bounds. No new input, privilege or
information path is added. Plausible path versus observed: the leak was reproduced in
tests with cancellation; no exploitation observed.

## Consequences

- A cancelled `session_kill`/`close` may return before the child is gone; the audit record
  already says `cancelled`, and the teardown finishes in the background.
- Tests for the cancellation scenarios live in `tests/test_sessions_cancel.py`; the
  SIGHUP and process-group scenarios (CS-8 to CS-10) are in `tests/test_sessions.py`.
- Rollback: revert the commit; behaviour returns to the previous leak-prone sequence.

## SSH channels (added 2026-12-24)

Up to v0.6.0 the relay closed the channel of a session or command itself only when a running
`ssh_exec` timed out. Closing a session sent SIGTERM and stopped waiting after 5 s. A cancelled
`ssh_exec` did the same
without waiting, and a channel whose caller left while it was still opening had no owner at all. A
remote program that ignores the signal kept each of these channels on the shared connection until
that connection closed. OpenSSH allows
[10 sessions per connection](https://man.openbsd.org/sshd_config#MaxSessions) by default, so ten
of them block every later call to the host (A24-S3).

1. Closing an SSH session sends SIGTERM, waits up to 5 s for the remote program to end, and then
   closes the channel in every case. Input that was not sent yet is discarded, so a program that
   stopped reading cannot delay the close.
2. Every way out of `ssh_exec` closes its channel: the end of the output, a timeout, a cancellation
   and a failure.
3. A channel opens in a task of its own. When the caller leaves first, the relay closes the channel
   as soon as the server confirms it and before it sends the command, so the command never runs.
4. A file transfer runs in a task of its own as well. When it reaches its `timeout` or is cancelled,
   the relay waits at most 5 s for the copy and 5 s for the client to end, and then closes the
   channel. Before, a server that stopped answering held the call forever, `timeout` or not.
5. Releasing a connection takes no lock and waits for nothing, so a second cancellation cannot keep
   the connection in the cache forever. A caller that leaves while the relay records the key of a new
   host leaves no connection behind (part of A24-S7).
6. If the server refuses a new channel, the relay makes the call once more, on a new connection.
   Closing the channels is not enough: OpenSSH counts a session until its program ends, not until its
   channel closes, so programs that outlive their calls still fill a connection. The second attempt
   repeats nothing, because the relay sends a command only after the server has opened the channel.
   It gets what is left of the `timeout`. The old connection stays in use until there is a new one.
   After that it serves only the sessions, forwards and calls that already use it, and the last of
   them closes it. The relay makes no second attempt if the server has never opened a channel on this
   connection and nothing else uses it, because a new one would not help. It makes none either if the
   server refuses the request on an open channel, or if the connection fails after the request,
   because the command may have run then.
7. The listener of a port forward opens in a task of its own as well. When the caller leaves first,
   the relay closes the listener as soon as it is open, because no ID was returned that could close
   it. `ssh_forward_close` closes the listener and does not wait for the connections that already run
   through a local or SOCKS forward. They go on, and the last of them releases the SSH connection.
   The relay does not count the connections through a remote forward. After the close they go on only
   until it closes the SSH connection, which it can do as soon as no session, call or other forward
   uses it: when it was idle for too long, to stay within `RELAY_SHELL_MAX_CONNS`, or at once if it
   had been replaced. Up to v0.6.0 a cancelled `ssh_forward` could leave its port open, on the relay host or on the
   remote one. `ssh_forward_close` waited for those connections, and if it was cancelled, the relay
   kept the SSH connection for good (A24-S20).
8. A server can leave a request to open a channel unanswered. The task from point 3 then waits until
   the connection ends. If ten such requests of callers that have left wait on one connection, the
   next call gets a new connection, as in point 6 (A24-S21).

| Unsafe control action | Constraint | Scenario and test |
|---|---|---|
| UCA-10, not provided: a closed session keeps its channel (H-1, H-3) | SC-7: the channel closes at the latest 5 s after the close began | CS-11, the program ignores SIGTERM: `test_closing_a_session_closes_the_channel`. CS-12, it has stopped reading: `test_closing_a_session_with_unsent_input_closes_the_channel`. CS-13, the close itself is cancelled: `test_session_close_cancelled_again_still_closes_and_unpins` |
| UCA-11, not provided: a call that ends early keeps its channel (H-1) | SC-8: every way out of a call closes its channel | CS-14, cancellation: `test_cancelled_run_closes_the_channel`. CS-15, timeout: `test_timed_out_run_closes_the_channel`. CS-16, the server holds the channel open: `test_run_closes_a_channel_held_open_after_the_output_ended`. CS-18, the server stops answering during a transfer: `test_sftp_transfer_ends_when_the_server_stops_answering`, `test_sftp_cancelled_while_the_client_starts_leaves_no_channel` |
| UCA-12, too late: the command is sent after its caller left (L-1) | SC-9: a channel confirmed late is closed before the command is requested | CS-17, the server is slow to confirm: `test_run_cancelled_while_the_channel_opens_never_runs_the_command`, `test_run_timed_out_while_the_channel_opens_never_runs_the_command`, `test_session_cancelled_while_the_channel_opens_is_never_started` |
| UCA-13, not provided: a connection that the programs of earlier calls have filled stays in use, so every later call to the host fails (L-2) | SC-10: a call whose channel is refused on a connection that has worked before gets a new connection | CS-19, the programs ignore the signals, or the server does not deliver them: `test_programs_that_outlive_their_calls_do_not_block_the_host`, `test_every_call_leaves_a_full_connection`, `test_an_upload_counts_as_a_use_of_its_connection`. CS-20, many calls start at the same time: `test_calls_refused_together_share_the_new_connection`, `test_a_burst_on_a_new_connection_gets_a_second_one`, `test_first_transfers_in_parallel_get_a_second_connection` |
| UCA-14, provided unsafely: the second attempt repeats a command, or the attempts go on without end (L-1, L-2) | SC-11: only a refused channel leads to a second attempt, and there is only one | CS-21, the command was sent already: `test_a_command_that_was_sent_is_not_sent_again`, `test_an_unknown_kind_of_channel_is_not_tried_again`. CS-22, the server refuses every channel: `test_a_channel_refused_on_the_new_connection_too_is_an_error`, `test_a_call_is_tried_on_one_new_connection_only`, `test_a_server_that_opens_no_channel_keeps_its_connection`, `test_calls_in_parallel_to_such_a_server_make_one_more_connection`, `test_the_second_try_gets_the_rest_of_the_timeout` |
| UCA-15, provided unsafely: the old connection closes, or leaves the cache, while something uses it or before there is a new one. Or it never closes (H-2, L-2) | SC-12: the old connection stays in use until there is a new one, and closes with the last session, forward or call on it | CS-23, the new login fails, is cancelled or meets a shutdown: `test_a_full_connection_stays_in_use_if_no_new_one_can_be_made`, `test_a_call_cancelled_during_the_new_login_leaves_it_to_the_others`, `test_a_call_that_the_shutdown_refuses_makes_no_new_connection`. CS-24, the old connection still has users: `test_a_full_connection_stays_open_for_its_holder`, `test_a_call_that_already_has_the_replaced_connection_holds_it`, `test_shutdown_closes_a_replaced_connection` |
| UCA-16, not provided: a port stays open after its call has left, and no list shows it. Or a closed forward never releases its SSH connection (H-1, L-2) | SC-13: a listener that opens after its caller has left is closed. A closed local or SOCKS forward releases the SSH connection when nothing runs through it any more, a remote one when the server has answered, whatever happens to the call that closes it | CS-25, the caller leaves while the listener opens: `test_a_cancelled_remote_forward_leaves_no_port_open`, `test_a_cancelled_local_forward_leaves_no_port_open`. CS-26, connections still run through the closed forward: `test_a_closed_forward_serves_the_connections_that_it_has`, `test_the_shutdown_ends_what_runs_through_a_closed_forward`. CS-27, the server is slow to answer the close, or the call is cancelled then: `test_closing_a_remote_forward_waits_for_the_server` |
| UCA-17, not provided: requests that the server never answers pile up on a connection after their callers have left, until memory runs out (L-2) | SC-14: a connection with ten of them gets no further call, and it closes with the last session, forward or call on it | CS-28, the server answers no request: `test_unanswered_channels_do_not_pile_up_on_a_connection`, `test_every_kind_of_unanswered_channel_counts`. CS-29, the old connection still has users: `test_a_connection_with_unanswered_channels_stays_open_for_its_holder`. CS-30, the server is only slow: `test_late_answers_make_room_on_the_connection_again` |

The tests are in `tests/test_ssh_channels.py` and use a real asyncssh server on loopback. The relay
also ran against `sshd` of OpenSSH 9.6p1 and 10.2p1 on loopback, as root and as an unprivileged
account. Ten kinds of sessions, commands and transfers were closed, cancelled or timed out there,
each twelve times in a row, and the host stayed usable after all of them. With v0.6.0 and a root
login on 9.6p1, nine of the ten kinds blocked it.

**Residuals.** The remote program stays outside the boundary:

- An `ssh_exec` command has no terminal, so one that ignores SIGTERM keeps running on the server
  until it exits or a write to its closed output ends it. A session program keeps running if it
  ignores SIGTERM and SIGHUP. OpenSSH counts each one until it ends. The relay does not limit how
  many of them collect on a host, so check the host after timeouts and cancellations.
- The server of OpenSSH 9.6 refuses to signal a program in a root login, so there one can keep running
  although it would obey the signal. 10.2 delivers it.
- The relay does not send SIGKILL after SIGTERM. That would reach neither such a login nor a program
  that `sudo` started for another user, and it would end a program that is still cleaning up.

Limits of the second connection:

- If more calls to one host run at the same time than two connections have room for, the server can
  still refuse one.
- The login for it does not count against the `timeout`, like the login for the first one. It can take
  up to `RELAY_SHELL_SSH_CONNECT_TIMEOUT`.
- A replaced connection does not count for `RELAY_SHELL_MAX_CONNS`. Each has at least one session,
  forward or call, so the limits on those also bound the number of such connections. The exception
  is a connection that only serves what still runs through a closed local or SOCKS forward.

Limits of the count of unanswered requests:

- It is checked when a call starts. Calls that already run at the same time can all be abandoned on one
  connection, and one `ssh_fanout` can hold several places on it. The next call then replaces it.
- While ten wait, new calls to the host need a new login. If that fails, they fail, although the server
  might still answer on the old connection. Using it anyway would remove the limit.
- Each replaced connection keeps its own ten until it closes. The number of such connections is limited
  as described above, with the same exception.

A channel that the server never confirms stays until the connection closes. The `timeout` of a
transfer does not cover the start of the SFTP client (A24-S5). If the server closes the channel after
it received the command but before it answered, the call reports a refused session, although the
command may have run (A24-S10). Aborting an SFTP channel uses an internal attribute of asyncssh
2.25.0. The transfer tests fail if an update changes it.

**2026-12-27** <span class="rs-unreleased">Not in v0.7.0</span> The transfer deadline now includes SFTP startup
([ADR 0018](0018-failure-output-and-unknown-outcomes.md#transfers-and-late-replies-2026-12-27)).
The limit on unanswered channel requests still applies.

**2026-12-27** <span class="rs-unreleased">Not in v0.7.0</span> A lost command reply on a closed channel now
reports an unknown outcome
([ADR 0018](0018-failure-output-and-unknown-outcomes.md#lost-ssh-command-replies-2026-12-27)).

## Local signals after the shell exits (2026-12-27)

<span class="rs-unreleased">Not in v0.7.0</span> A24-R2 extends SC-6 to local one-shot calls and to a signal sent
without closing a PTY. The shell can exit while a child keeps the output pipe or the
terminal open (CS-31). The event loop reaps the shell, so looking up its group by
its PID fails. The relay then misses the requested signal (UCA-18, omitted), leaving
work running after a timeout or cancellation (H-1, H-3 → L-1, L-2, L-3).

**SC-15.** Use the group ID established by `start_new_session=True` at spawn.
The client supplies no group ID. Send the requested signal to that group, including
on `session_kill(close=false)`. For one-shot calls send SIGKILL only on timeout or
cancellation. Keep the existing close grace period. A signal is a discrete action.
An exit status describes the leader alone.

An unrelated group must never be selected by looking up a recycled PID (UCA-19,
wrong target). Check for the group at terminal EOF and retire its ID once the
kernel reports it gone. A numeric ID could be reused before the check. POSIX
offers no stable handle here.
Delivery is best effort, and a process which changed groups is outside this control
(CS-5). Inspect remaining work before retrying. No new privileges or output are
needed. `tests/test_http_cancel.py::test_stop_reaches_the_group_after_its_leader_exits`
checks the three stop paths with a live child and a reaped leader.
`tests/test_sessions.py::test_an_observed_empty_group_is_never_signalled_again`
checks that a later request and final cleanup both leave a retired ID alone.

### 2026-12-27 — Forwards after a disconnect (A24-S7)

A client deciding whether to reuse or open a forward needs the current state of
the SSH connection. A stale list can direct it to a port a different listener
now uses. Stale handles can also occupy every slot (L-2, H-2, UCA-16).
For SC-12 and SC-13, use the closed signal of the connection that owns the
listener. A replacement for the same host says nothing about that connection.

AsyncSSH 2.25.0 closes its listeners during connection cleanup before it reports
the connection closed. Discard the handle and release its pin once, before
listing, counting or reserving a slot. Check again when a listener opens so a
late reply cannot publish a forward already lost. Leave other connections and
explicit closes alone. Exercise all three forward kinds, a full pool and a late
open in `tests/test_ssh_channels.py`.

A broken link can go undetected until keepalives fail. A list is a snapshot,
and does not prove that the destination is available. Check the endpoint
before opening a new forward. There is no automatic retry. Reverting leaves
stale handles for the operator to close by id.

### 2026-12-27 · Blocked local input and split output (A24-S6)

<span class="rs-unreleased">Not in v0.7.0</span> The client controls when to send and receive. The
program controls when to read, and a descendant can keep the PTY open.
The relay can observe the bytes the terminal takes. It cannot tell which
operations ran. Apply the server's default timeout, capped at its maximum,
to waiting behind another writer and to writing the local input together.

- L-2 and H-3. UCA-20 and CS-20, a session that never reads holds the writer
  indefinitely and delays later input. SC-16 requires one deadline for both
  waits. End the wait, remove the writable callback and release the lock.
  A timeout does not close a session or terminate a running command.
- L-1 and H-1. UCA-21 and CS-21, a stale success or a silent retry after a
  partial write duplicates an operation. SC-17 requires an error, keeping
  only the accepted prefix in the line model and no replay. Preserve prompt
  handling for the accepted bytes. Inspect the session before sending more.
- UCA-22 and CS-22, a client acts on damaged output because a read ended in
  the middle of a character. SC-18 keeps an incomplete UTF-8 suffix inside
  the same bounded ring until more data or EOF. Return a replacement for
  malformed bytes. Check split positions, byte caps and EOF. A ring overflow
  can still drop data and a program can still print misleading text.

The tests use a real blocked terminal and staged local and SSH output.
Rollback restores unbounded local waits and can lose a split character.
Closing a session cannot undo a prefix already received by its program.

## Stdio termination (2026-12-27, A24-R6)

<span class="rs-unreleased">Not in v0.7.0</span> The supervisor sends SIGTERM to stop the local relay. A client
can still hold its input open, even halfway through a frame. Logging that the
server stopped does not prove that the process exited. The SDK reads lines in a
worker thread that the interpreter joins on exit. Closing the event loop first
also leaves session and SSH cleanup on the wrong loop.

L-1/L-2 → H-1/H-3 → UCA-1/UCA-4 → SC-1/SC-3/SC-4. Treat an unresponsive writer
as a denial-of-service risk. Cancel the transport and interrupt the pipe read
together, keep the SDK's isolation of the wire from child processes, then run
cleanup on the serving loop. Do not treat a partial request as a new command at
shutdown. The entrypoint tests keep the input open over one signal, check that
a PTY child has gone and cover normal EOF. They use exit status and process
state as feedback. This does not bound a blocked output consumer, a hung
kernel operation or remote effects. Check the surviving processes and remote
state before restarting or replaying a command.
