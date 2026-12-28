---
description: "The request lifecycle, tier classification, audit sink, module map, resource model and transports."
---

# Architecture

`relay-shell` exposes shell and SSH operations as MCP tools. The Python
MCP SDK handles [discovery and transport](tools.md#mcp-clients) and the
optional OAuth edge. `asyncssh` handles SSH. The operating system determines
what a process can do, including whether the service account can use `sudo`
for full host administration. There is no internal sandbox. The relay
classifies calls, applies the operator's policy, limits resource use, records
audit events and manages sessions.

## Request lifecycle

All tools use the same runner, `Relay.run`. A refusal ends the call at the
step that made the decision.

<div class="rs-flow" markdown>

- **Client call.** An MCP client sends a tool call over `stdio`, or over streamable HTTP
  behind a TLS and CIDR proxy, with optional OAuth 2.1. `MCPServer` (`mcp>=2.4.0,<3`) passes
  it to `Relay.run`.

- **1. [Identify](#1-identify).** Take the request and client ids. Prepare the redacted copy of
  the arguments for the audit record.

- **2. [Classify and admit](#2-classify-and-admit).** Check the input size, the deny list, then
  the tier against the policy mode.

    Can stop with `[DENIED ...]`.

- **2a. [Confirm](#2a-confirm-opt-in)** (opt-in). A Tier 3 call needs a single-use token bound to
  the call and its local files.

    Can stop with `[CONFIRM REQUIRED ...]` or `[REFUSED tier 3 ...]`.

- **2b. [Queue](#2b-queue).** Run-to-completion tools wait for an execution slot. Other tools do
  not wait.

    Can stop with `[REFUSED - not started: ...]` when the queue is full.

- **2c. [Re-check](#2c-re-check-confirmed-calls)** (confirmed calls). Hash the bound files again.

    Can stop with `[DENIED ...]` if a file changed.

- **3. [Execute](#3-execute).** Local work runs in `shelltools` or a local PTY. Remote work runs
  through `sshpool` (asyncssh): commands, terminals, SFTP and forwards. One `SessionRegistry`
  holds the local and the SSH terminals.

    Can fail with `[TIMEOUT ...]` or `[ERROR: ...]`.

- **4. [Flag and bound](#4-flag-failures-and-bound-output).** Mark a failure (`isError`), then cut
  the output to its budget. A failed call keeps its end.

- **5. [Audit](#5-audit).** Write one record with the output's length and hash, never the body.

- **6. [Notify and return](#6-notify-and-return).** Add a `[NOTICE ...]` line to a risky admitted
  call.

</div>

### 1. Identify

The runner takes a best-effort `request_id` from the MCP context.
<span class="rs-unreleased">Not in v0.7.0</span> Before creating call and syscall records, the relay replaces
the entire ID with `[REDACTED]` when it exceeds 256 UTF-8 bytes, contains
non-printing text, matches a literal redaction rule or cannot be screened.
The client still receives its original JSON-RPC ID.
It takes `client_id` only from a verified OAuth access token and leaves it
empty without OAuth. Request metadata cannot supply this identity. The
runner prepares a bounded, redacted copy for the call's audit records.

### 2. Classify and admit

The runner rejects policy text over `RELAY_SHELL_MAX_INPUT` before scanning
it for command patterns. `policy.check` applies the deny list first in every
mode. `readonly` admits only Tier 0. `guarded` requires an allow match for
Tier 2 or 3. `open` still classifies calls, with no tier-based refusal.
The runner audits a policy refusal and returns `[DENIED ...]`.

<span class="rs-unreleased">Not in v0.7.0</span> For `session_send` the runner checks the new text and
the unfinished line with that text appended, both as typed and with the
modelled edits. It takes the highest tier. Any deny wins and every view
at Tier 2 or 3 needs its own allow match in guarded mode.

### 2a. Confirm (opt-in)

With `RELAY_SHELL_CONFIRM_TIER3=true`, an admitted Tier 3 call needs a
single-use confirmation. The operation key covers the original arguments
and the contents of local files the relay can bind
([ADR 0020](adr/0020-confirmation-content-binding.md)). Without a matching
armed token, the runner returns a time-limited plan (`action=confirm_plan`).
The caller uses `operation_confirm` and repeats the same call before expiry.
The broker checks client identity and consumes the token before queueing
([ADR 0009](adr/0009-tier3-confirmation-broker.md)).

Signature approval also requires that the redacted operation fits the display
limit. Otherwise the runner records `action=confirm_too_large` and issues no
token ([ADR 0015](adr/0015-signed-operator-approval.md)). The same refusal
applies when the command, input or target fields are too long to scan in full.
Both controls are off by default.

<span class="rs-unreleased">Not in v0.7.0</span> The broker binds session input before edits even at
a secret prompt. A key that might change earlier text together with a
masked or withheld value prevents safe review. In signature mode the
runner refuses the operation before consuming or issuing a token
(`action=confirm_ambiguous`). An incomplete scan with such a key also
leads to this refusal.

### 2b. Queue

`shell_exec`, `shell_script`, `ssh_exec`, `ssh_fanout`, `ssh_check`,
`ssh_keyscan`, `ssh_upload` and `ssh_download` share
`RELAY_SHELL_MAX_CONCURRENT_CALLS` slots. Other tools bypass this queue.
Up to `RELAY_SHELL_MAX_QUEUED_CALLS` callers can wait in arrival order.
An excess call is refused (`queue_full`). A caller cancelled while waiting
never starts (`cancelled_queued`). Either outcome leaves a consumed token
spent. The slot is released at the end of step 3
([ADR 0017](adr/0017-bounded-execution-lane.md)).

### 2c. Re-check (confirmed calls)

After any wait, the runner hashes bound files again. A change results in
`[DENIED ...]` and `action=confirm_stale`. The caller needs a new plan.

### 3. Execute

`RELAY_SHELL_AUDIT_INTENT=true` adds a
[write-ahead record](deployment.md#6a-i-cancelled-calls-and-the-write-ahead-record)
before work starts. When confirmation binds files, the runner rechecks them
after the intent append too. A surviving
`action=intent` alone cannot establish whether the operation ran. The runner
converts ordinary work exceptions to bounded errors. If the connection drops
after an SSH command may have been sent, the outcome is unknown.
<span class="rs-unreleased">Not in v0.7.0</span> This also applies if just the channel closes before the
server answers the command request. Reconcile remote state before retrying.

When cancellation reaches a running command, the relay attempts local process
group cleanup or requests remote termination, records `action=cancelled` and
propagates cancellation to the SDK. Cancellation does not prove that a remote
process stopped. <span class="rs-unreleased">Not in v0.7.0</span> Both one-shot and PTY launches start a new session.
The relay uses the original group ID to signal local children even after their leader
has been reaped. A child that leaves the group can survive.

<span class="rs-unreleased">Not in v0.7.0</span> Cancellation while `session_send` reads session state
or `operation_confirm` checks a signature also produces a cancellation
record. No input has been sent and no confirmation has been armed. Until
the policy input is ready, the record carries the tool's base tier and
empty arguments. A started signature check may finish in its worker but
cannot grant approval by itself.

A client can cancel a call over stdio. Over HTTP, a client of protocol revision
`2026-07-28` cancels a call when it closes the connection.
Older clients normally run to completion or timeout.
<span class="rs-unreleased">Not in v0.7.0</span> In optional legacy mode the SDK routes cancellation
notifications by authenticated protocol session and request ID
([cancelled calls](deployment.md#6a-i-cancelled-calls-and-the-write-ahead-record)).

### 4. Flag failures and bound output

The runner checks for tool failures before truncation. For a successful
call it keeps the beginning of the output. For a failure or a non-zero or
unknown command exit it preserves both ends when possible. A truncation
marker reports omitted bytes. A known exit code appears as `[exit N]`
([ADR 0018](adr/0018-failure-output-and-unknown-outcomes.md)).

### 5. Audit

The audit record includes the timestamp, tool, tier, denied flag, redacted
bounded arguments, exit code, output byte count and SHA-256 digest. The
output body stays out of the log. Optional fields include `request_id`,
`client_id`, the `action` (for example `confirm_execute`), file binding
`content` and `confirm_consumed` when a confirmed call loses its place
before execution. `RELAY_SHELL_AUDIT_CHAIN=true` adds `seq`, `prev` and
`chain` for [tamper evidence](adr/0007-audit-hash-chain.md).

Tool audit writes are synchronous by default. With `RELAY_SHELL_AUDIT_OFFLOAD=true`,
each caller waits its turn on the
server loop. The current caller submits one redacted entry to the loop's executor and
waits for completion before the next submission ([ADR 0019](adr/0019-shared-audit-chain.md)). The same
handler and chain locks protect the append. Resources, prompts and syscall
observations keep their synchronous writes on their existing threads.

The runner updates the tool-call counter and duration histogram on completion
and on early exits. Failed and timed-out calls count as `error`. A command
returning a non-zero exit code counts as `ok`. Other outcomes include
`denied`, `confirm_required`, `queue_full`, `cancelled` and `cancelled_queued`
([ADR 0021](adr/0021-readiness-and-call-latency.md)).

### 6. Notify and return

With notices enabled, an admitted Tier 2 or 3 operation or an SSH call
with host verification off can carry a `[NOTICE ...]` after auditing.
Notices leave the output digest unchanged. `ssh_fanout` adds a `notices`
field to a JSON object and uses trailing lines for errors or truncated
output ([ADR 0013](adr/0013-open-by-default-with-unsafe-notices.md)).

The server sets MCP `isError` on refusals, pending confirmations, failures
and timeouts. A completed command can exit non-zero without a protocol
error ([ADR 0016](adr/0016-protocol-error-flag.md)).
<span class="rs-unreleased">Not in v0.7.0</span> The confirmation tool marks its own refusal text for
the runner. The protocol flag and error counter use that same result.

## Tier classification

Tier classification uses the shared pattern tables. Necessary-syntax gates skip
delete/format rule families only when their required syntax is absent. The full
Tier-3 regex remains the reference and replacement contract; replacing it disables
the built-in optimization. Privilege context is parsed only when a privilege
keyword is present. These optimizations do not truncate input or alter policy
precedence.

A command whose effect its text does not show is raised to the opaque floor
(`RELAY_SHELL_POLICY_OPAQUE_TIER`, ADR 0022). The reasons come from `patterns.OPAQUE_PATTERNS`
and from the reference parser in `binding` (the one ADR 0020 uses for confirmation): a
script or local program the command runs. For the local shell tools, `binding.read_scripts`
reads those scripts (bounded, text only) and the classifier scans what they hold with the
command. The reading, and the scan of an input over 16 KiB, run in a worker thread.

ASCII-only inputs also use equivalent ASCII regex variants for common Tier-3
and Tier-2 scans. Inputs containing any non-ASCII character retain the original
Unicode regexes; replacing a published table disables its optimized variant.
Differential tests cover both paths.

## Audit sink

The audit file handler validates its opened descriptor at initialization and every
rotation reopen. It uses nonblocking open to avoid FIFO stalls, rejects nonregular
sinks and hardens only the initial regular descriptor. Invalid initialization
falls back to stderr and skips chain-tail reads. Reopen failures mark audit health
degraded while tool calls continue; existing rotation-file modes are preserved.
<span class="rs-unreleased">Not in v0.7.0</span> A failure to prepare or format a record also marks the
sink degraded. No sequence number is consumed before formatting succeeds.
The next append can verify even if the previous record was never formatted.
Regular-file type checks alone do not prove storage durability or constrain an
operator-controlled path.

Handled tool failures, timeouts and denials return bounded text through the runner,
with the MCP `isError` flag set; a cancelled call is audited and then re-raised. This
describes the normal handler path, not guaranteed durable evidence after process loss or a
degraded sink.
The optional intent record can expose an execution with no completion record.

Audit-tail reads (plain and gzip) and chain-verification opens use the same
regular-descriptor validation. This also prevents a regular-to-FIFO replacement
from blocking between a path check and the actual read. Invalid paths and an
unavailable home directory degrade initialization through the existing fallback.

### Syscall auditing

When `RELAY_SHELL_SECCOMP_NOTIFY=true` (and the host supports it),
`Relay.run` also activates a per-call seccomp-notify monitor during step 3: a
spawned local child's forensically-interesting syscalls are appended as
*additional* `syscall_notify` lines (tier 0) tied to the same `request_id`,
never replacing the per-call record
([ADR 0006](adr/0006-seccomp-notify-audit-channel.md)). For the one-shot
executors auditing ends with the call (if a backgrounded job still carries the filter, its
listener is handed to one shared thread that keeps answering CONTINUE, unaudited, until the
kernel reports hang-up; at most 1024 such listeners are kept); a `shell_spawn` PTY
transport *adopts* it, so the monitor follows the session and its events keep
the spawning call's `request_id` until the session closes. The channel defaults
to off. While it is active, the kernel waits for CONTINUE. Losing the last
listener can cause a notified syscall to fail with `ENOSYS`. See the
[handoff limits](deployment.md#6b-syscall-level-audit-channel-optional).

## Modules

| Module | Responsibility |
|--------|----------------|
| `scripts/check_advisory_review.py` | <span class="rs-unreleased">Not in v0.7.0</span> Offline maintainer tool for [release advisory evidence](runbook.md#independent-advisory-review). Reads committed locks and a local review. No service or CI integration. |
| `config` | Typed `RELAY_SHELL_*` settings; invalid values fail fast at startup. <span class="rs-unreleased">Not in v0.7.0</span> Bound configured OAuth access, refresh and code lifetimes. Require HTTP and OAuth for legacy protocol sessions. |
| `util` | Time, hashing, byte-safe truncation (head-only, or head and tail for a failed call), the bounded output capture the executors share, id generation. |
| `patterns` | Version-pinned compiled regex tables for redaction and tier classification. <span class="rs-unreleased">Not in v0.7.0</span> Recognize additional package operations, global options before selected verbs and [Tier 3 deletion commands](runbook.md#storage-backup-and-guest-deletion). Additional credential formats and direct password input have matching positive and negative examples. |
| `redaction` | Mask recognized values, including command-specific password and cookie arguments. Preserve live shell syntax and report replacements and incomplete scans to the signature path. <span class="rs-unreleased">Not in v0.7.0</span> Use the shell lexer for standalone input readers. Report broad replacements in the signed effect fields. |
| `audit` | Rotation-safe append-only JSONL. Record output hashes only. Optional per-record hash chain, shared through an advisory lock beside the log (ADR 0019). `verify_chain` checks the record format and linkage (ADR 0007). |
| `policy` | Tier 0..3 classification with its basis (consumes `patterns`); `open`/`guarded`/`readonly` admission. <span class="rs-unreleased">Not in v0.7.0</span> Check each reading of session input independently. Optionally check the deny rule on logical lines and recognized nested commands. |
| `notices` | The `[NOTICE ...]` text for risky admitted calls and the standing `server_info.warnings` list (ADR 0013). <span class="rs-unreleased">Not in v0.7.0</span> Report both disabled OAuth registration gates independently and warn about retained HTTP sessions. |
| `broker` | Opt-in Tier-3 confirmation broker: single-use, TTL-bounded tokens bound to the operation (`sha256(tool \0 op_key)`) and to the planning client, gating IRREVERSIBLE ops behind a plan → arm → execute handshake ([ADR 0009](adr/0009-tier3-confirmation-broker.md)). |
| `binding` | Finds the local files a Tier-3 command runs or reads, hashes them within bounds and lists the references it cannot bind; the runner folds the result into the confirmation and re-checks it before the call runs ([ADR 0020](adr/0020-confirmation-content-binding.md)). |
| `shellsyntax` | Reads a shell text once and returns its logical lines of words: quotes, comments, line continuations, here-documents and command substitutions. `binding` finds files in them, and `policy` joins continued lines by the same rules. |
| `approval` | Opt-in operator approval of Tier-3 confirmations: the one-line challenge the operator signs and the SSHSIG verifier over an allowed-signers file loaded at startup ([ADR 0015](adr/0015-signed-operator-approval.md)). |
| `metrics` | In-memory Prometheus counter, gauge and histogram registry rendered at `GET /metrics` (HTTP only); call duration and execution-slot wait histograms ([ADR 0021](adr/0021-readiness-and-call-latency.md)). |
| `lanes` | The bounded FIFO execution lane for run-to-completion tools and its occupancy counters; control tools are outside it ([ADR 0017](adr/0017-bounded-execution-lane.md)). |
| `seccomp` | Isolated launcher for local PTYs (<span class="rs-unreleased">Not in v0.7.0</span>). Optional syscall auditing for local commands and PTY sessions on native `x86_64` Linux with `CAP_SYS_ADMIN`, and on `aarch64`. The kernel waits for the supervisor to answer CONTINUE. <span class="rs-unreleased">Not in v0.7.0</span> Filter 5 records the mount API and truncating opens. A live listener can transfer while the audit sink is busy. See [ADR 0006](adr/0006-seccomp-notify-audit-channel.md) for filter coverage and listener loss. |
| `errors` | Error types, including `OutcomeUnknownError` for a lost SSH command or transfer result ([ADR 0018](adr/0018-failure-output-and-unknown-outcomes.md)), and the uniform `[ERROR: ...]` formatter. |
| `outcome` | Per-call failure flag: the runner marks a refused, confirmation-pending, failed or timed-out call, and the server's `call_tool` sets `isError` on its result ([ADR 0016](adr/0016-protocol-error-flag.md)). |
| `sessions` | Local PTY transport, process group signalling, session registry and secret prompt detection from terminal state and recent output. <span class="rs-unreleased">Not in v0.7.0</span> The local child acquires its controlling terminal before exec ([ADR 0014](adr/0014-seccomp-launch-and-install-recovery.md)). Bounds local input waits and preserves unfinished UTF-8 output across reads. Keep the typed and edited session line within the configured limit. |
| `shelltools` | One-shot command and script execution, including process group cleanup. <span class="rs-unreleased">Not in v0.7.0</span> Split local argument lists in a worker for `shell_exec` without a shell and for `shell_spawn`. Finish a cancelled one-shot launch and its group cleanup in the same execution slot. |
| `inventory` | Lists literal SSH and JSON entries. <span class="rs-unreleased">Not in v0.7.0</span> Preserves the route for `user@alias` and reads selected options for a new SSH connection ([ADR 0024](adr/0024-first-contact-host-identity.md)). |
| `sshpool` | asyncssh connection cache, exec, SFTP deadlines and channel cleanup, forward destination checks and lifetimes tied to the owning connection, PTY adapter. <span class="rs-unreleased">Not in v0.7.0</span> Connections to mapped SSH aliases stay separate even with verification off. |
| `auth` | Package for the optional OAuth 2.1 surface (HTTP only); re-exports the provider and its builders. |
| `auth/oauth` | Optional file-backed OAuth 2.1 provider (HTTP only). <span class="rs-unreleased">Not in v0.7.0</span> Count and expire pending multi-client registrations when approval is required. Advertise the required scope, validate issuer and callback URLs and revoke a new grant in one replacement. Reserve HTTPS client IDs for separately approved imports. For legacy HTTP sessions derive an internal SDK subject per grant or, on older ledgers, per access token. |
| `auth/resource` | Checks the token `resource` parameter against the exact RFC 8707 binding. Applies the [optional per-route request limits](adr/0023-oauth-request-limits.md) before reading bodies. <span class="rs-unreleased">Not in v0.7.0</span> Advertise the [issuer metadata flag](auth.md#authorization-response-issuer) and emit exactly one issuer on the SDK's success and error redirects. Bound opt-in protocol sessions, close standalone GET and filter session IDs in the SDK transport logs. |
| `auth/admin` | Operator commands to list, approve and reject clients (`--auth-*`). <span class="rs-unreleased">Not in v0.7.0</span> Check [pending deadlines](auth.md#operator-approval) before approval. Validate and insert [reviewed web clients](auth.md#offline-client-import) offline under the same lock. |
| `verifier` | Drift-detection comparator powering `relay-shell --verify-deploy`. |
| `server` | `MCPServer` assembly with the package version, policy probes, audited runner, `call_tool` override for `isError`, health and metrics routes, tools, resources and prompts. <span class="rs-unreleased">Not in v0.7.0</span> Supplies the local write timeout. Check the input and the line before writing to a session. Set MCP Host and Origin checks explicitly for unauthenticated loopback HTTP. Wire legacy cancellation and report its setting and the SDK request revision in `server_info`. |
| `__init__` | Package marker; holds `__version__`. |
| `__main__` | Entrypoint; stderr-only logging; transport selection; `--check-config`, `--verify-deploy` (`--templates-dir`, `--install-prefix`), `--verify-audit` (`--audit-path`, `--segment`, `--json`) and `--auth-list` / `--auth-approve` / `--auth-reject` CLI flags. <span class="rs-unreleased">Not in v0.7.0</span> The parser rejects conflicting modes before dispatch, including `--auth-import-client`. The HTTP entry point drops query strings from Uvicorn access records. |

Zensical builds the documentation separately from the relay. The
Python 3.12 build uses `requirements-docs.in` and the reviewed wheel
hashes in `requirements-docs.txt`. After the strict build,
`scripts/check_docs_site.py` checks the HTML before upload
([lock maintenance](runbook.md#refresh-the-dependency-locks)).

The canonical list of registered tools lives in
`tests/test_server.py::_EXPECTED`; the MCP resources are registered in
`server.py` under `@mcp.resource("relay-shell://...")`. See
[`docs/tools.md`](tools.md) for the per-tool reference and the resources
section.

### Where the lifecycle maps in code

The main `Relay.run` steps above correspond to specific call sites in
`src/relay_shell/server.py`:

| Step | Where |
|------|-------|
| 1 Identify | `_ctx_ids(ctx)` (`request_id` from `Context`, `client_id` from `get_access_token()`); `redact_args(audit_args)` from `redaction`. |
| 2 Classify + admit | the `max_input` length check, then `policy.Policy.check(tool, policy_text, min_tier, scripts=..., opaque=...)`; for the local shell tools and inputs over 16 KiB, `Relay._classify` reads the scripts (`binding.read_scripts`) and classifies in a worker thread (ADR 0022). |
| 2a Confirm | `bind_content(...)` and `_confirm_op_key(...)` define the operation. `self.broker.consume(...)` checks for an armed token. A new signed plan must pass `_challenge_args(...)` and `render_challenge_args(...)` before `self.broker.plan(...)`. |
| 2b Queue | `await lane.acquire()` (from `lanes.ExecutionLane`) when `tool in EXECUTION_LANE_TOOLS`; `lane.release()` in the `finally` around steps 2c and 3. |
| 2c Re-check | a second `bind_content(...)` and `binding.changed(current)` when `confirm_action` is set and files were bound. |
| 3 Execute | the optional `action="intent"` record, then `await work()` - the per-tool coroutine captured by the wrapper. |
| 4 Flag and bound | `mark_failed()` for a work exception or a recognized tool failure. `truncate` or `truncate_keep_tail` in `util` enforce `self.clamp_output(max_output)`. |
| 5 Audit | The runner's `record` helper awaits `self.audit.record_async(...)` from `audit.AuditLogger`, then `self.metrics.inc_tool_call(...)` from `metrics.Metrics`. |
| 6 Notice | `call_notices(...)` and `attach_notices(...)` from `notices`. |
| `isError` | `mark_failed()` at each refusal, confirmation request and failure in `Relay.run`; `RelayMCPServer.call_tool` copies the result with `is_error=True`. |

Resource reads (`relay-shell://...`) and prompt fetches (`prompts/get`)
do not flow through `Relay.run`; they do not execute shell work or use its
command-admission path. Their serialized bodies are byte-safely truncated to
`app.clamp_output(cfg.max_output)` before hashing and return. An oversized JSON
resource can therefore contain a truncation marker rather than parseable JSON.
Successful reads/fetches are still audited with `tool="resource:<name>"` /
`tool="prompt:<name>"` and `tier=0` so the operator sees what context
the model is pulling in ([ADR 0008](adr/0008-operating-guidance-prompt.md)
covers the prompt surface). The `Relay.run` body, the resource handlers,
the prompt handlers, and (when `RELAY_SHELL_SECCOMP_NOTIFY` is enabled)
the seccomp-notify supervisor are the only places where audit records are
produced.

## Concurrency and resource model

- Async throughout; SSH is natively async (`asyncssh`), local one-shot
  execution uses `asyncio` subprocesses, local PTYs use a non-blocking master
  fd driven by the event loop (`loop.add_reader`).
- The session registry bounds the number of sessions and the per-session ring
  buffer, reaps idle sessions (`RELAY_SHELL_SESSION_IDLE_TIMEOUT`) and exited ones once
  their output is drained (there is no maximum lifetime), and sweeps opportunistically on
  create/list so there is no fragile always-on reaper task. Closing a local PTY sends
  SIGTERM, then SIGHUP after 0.5 s, then SIGKILL at 5 s to whatever is left of its process group
  ([ADR 0012](adr/0012-cancel-safe-session-teardown.md)). Closing an SSH session asks the server
  to send TERM, waits up to 5 s and closes the SSH channel
  (v0.6.0 leaves the channel open when the
  program ignores TERM). The relay also closes the channel of every `ssh_exec` that ends early.
  A remote program can outlive its channel, and OpenSSH counts its session until it ends.
- On insertion, the SSH pool evicts the least recently used unpinned connections to meet
  `RELAY_SHELL_MAX_CONNS` (default 256). Sessions, forwards and in-flight calls can pin
  enough connections to exceed this target. Releasing a pin makes the entry eligible for
  eviction on a later insertion or [idle sweep](deployment.md#7-ssh-credential-scoping).
  If the server opens no more channels on a connection, a new one replaces it, and the refused call
  runs there. The old one leaves the pool and
  closes after its last session, forward or call.
  `RELAY_SHELL_MAX_FORWARDS` (default 64) caps active forwards.
- `Relay.run()` admits run-to-completion calls through one FIFO execution lane of
  `RELAY_SHELL_MAX_CONCURRENT_CALLS` (default 32) slots after the policy and confirmation
  gates, with at most `RELAY_SHELL_MAX_QUEUED_CALLS` (default 64) waiters; the slot covers
  the content re-check, the intent record and `work()` only. Session, spawn, forward,
  listing, `server_info`, `audit_tail` and `operation_confirm` calls bypass the lane, so they
  answer while it is full
  ([ADR 0017](adr/0017-bounded-execution-lane.md)).
- One-shot command tools clamp timeouts and output to the configured limits.
  SFTP transfers default to `timeout=0` (no per-call deadline). <span class="rs-unreleased">Not in v0.7.0</span>
  A positive timeout covers SFTP setup and copying together after login. A refused
  channel consumes part of that budget. A lost copy is never retried by the pool.
  Persistent PTY lifetime is governed by explicit closure
  and idle reaping, not the one-shot command timeout. A remote timeout is not
  proof that remote effects stopped; reconcile before retrying mutations.
  Background/blocking filesystem work is offloaded with `asyncio.to_thread`.

### Large commands

Near `RELAY_SHELL_MAX_INPUT` (2,097,152 characters by default), classification
can delay other calls for seconds. A worker thread can still hold the Python
interpreter during a long scan. The relay checks the full input, including
the end of the command. The command timeout does not cover admission.
For a lower worst-case cost, choose a smaller input limit and account for
the resulting refusals. See [ADR 0017](adr/0017-bounded-execution-lane.md).

## Transports

- **stdio** (default): for local agents and desktop clients. Logging goes to
  stderr so stdout stays a clean JSON-RPC channel.
  <span class="rs-unreleased">Not in v0.7.0</span> SIGTERM cancels the stdio transport and unblocks its
  input even when the client keeps the pipe open. The relay closes sessions
  and SSH connections before leaving the serving event loop (ADR 0012).
- **streamable-HTTP**: binds loopback by design; terminate TLS and restrict by
  IP at a reverse proxy (see `deployment.md`). OAuth 2.1 is optional and only
  constructed for this transport. The HTTP transport also mounts a
  `GET /metrics` route (Prometheus text exposition) and the `GET /healthz` /
  `GET /readyz` liveness and readiness routes (ADR 0021); the routes bypass
  OAuth by design and are firewalled by the edge CIDR allowlist.

## Security model

See `SECURITY.md` and the ADRs ([index](adr/README.md)). In short: the
executor is deliberately unsandboxed (that is the capability); safety is
compensating controls plus deployment discipline.

For the procedure that audits these guarantees (deny list precedence,
audit-record shape, hash-not-body invariant, output bounds), see
[`runbook.md`](runbook.md) §2. The reproducible validation
pass against the upstream `mcp` / `asyncssh` / OAuth surfaces lives in
[ADR 0005](adr/0005-codebase-validation.md), which records the
methodology and the most recent pass outcome.
