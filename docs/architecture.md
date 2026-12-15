# Architecture

`relay-shell` is a single Python 3.12+ process exposing shell and SSH
operations as MCP tools. It is intentionally thin: the MCP SDK (`MCPServer`,
the v2 successor to FastMCP) owns the protocol and (optional) OAuth edge;
`asyncssh` owns SSH; the operating system owns execution. `relay-shell` owns
the parts that make that combination *safe to operate*: classification,
bounding, auditing, and session lifecycle.

```
MCP client (Claude / Inspector / SDK)
        |
        |  stdio  |  streamable-HTTP (+ optional OAuth 2.1, behind a TLS/CIDR proxy)
        v
   MCPServer (mcp>=2,<3)
        v
   Relay.run()  ── policy.check ──> tier + admit/deny      (size gate, then deny list)
        |        ── redaction ───> audit args
        |        ── lane ────────> wait for an execution slot (run-to-completion tools only)
        |        ── work() ──────> the actual operation
        |        ── truncate ────> output budget (a failed call keeps its tail)
        |        ── audit.record > one JSONL line (hash of output, never body)
        v        ── outcome ─────> isError on a refused/failed/timed-out result
   +-----------------------------+-----------------------------+
   | shelltools                  | sshpool (asyncssh)          |
   |  run_command / run_script   |  run / open_process / sftp  |
   | sessions.LocalPtyTransport  |  forwarding / connect cache |
   +-----------------------------+-----------------------------+
                 \                              /
                  \---- SessionRegistry -------/   (unified local + SSH PTYs)
```

Tier classification uses the shared pattern tables. Necessary-syntax gates skip
delete/format rule families only when their required syntax is absent. The full
Tier-3 regex remains the reference and replacement contract; replacing it disables
the built-in optimization. Privilege context is parsed only when a privilege
keyword is present. These optimizations do not truncate input or alter policy
precedence.

## Request lifecycle

Every tool body is identical in shape (`Relay.run`):

1. **Identify** - best-effort `request_id` from the MCP context; `client_id` only from the
   verified OAuth access token (empty without OAuth), never from request metadata.
2. **Classify + admit** - a policy text longer than `RELAY_SHELL_MAX_INPUT` is refused before
   any regex runs (`[DENIED tier N (NAME): input is X characters, over RELAY_SHELL_MAX_INPUT
   (Y)]`, audited as denied). Otherwise `policy.check(tool, text, min_tier)`: the deny list is
   applied first in every mode. `readonly` permits only Tier 0; `guarded` refuses
   Tier 2+ unless an allow pattern matches; `open` permits all but still
   classifies. A refusal is audited and returned as a `[DENIED ...]` string.
2a. **Confirm (opt-in)** - only when `RELAY_SHELL_CONFIRM_TIER3=true` and the
   admitted call is Tier 3 (IRREVERSIBLE). Without an armed confirmation the
   runner returns a single-use, TTL-bounded token (audited `action=confirm_plan`,
   no execution) and the caller must arm it via `operation_confirm` and re-issue
   the exact same call from the same authenticated client. The token also binds the content of the
   local files the command runs or reads ([ADR 0020](adr/0020-confirmation-content-binding.md)),
   which a confirmed call checks again after step 2b; a confirmed re-issue proceeds and is tagged
   `action=confirm_execute` ([ADR 0009](adr/0009-tier3-confirmation-broker.md)).
   Layered *after* the deny/mode check, never a bypass; default off skips the step entirely.
2b. **Queue** - a run-to-completion call (`shell_exec`, `shell_script`, `ssh_exec`,
   `ssh_fanout`, `ssh_check`, `ssh_keyscan`, `ssh_upload`, `ssh_download`) takes one of
   `RELAY_SHELL_MAX_CONCURRENT_CALLS` execution slots, waiting in arrival order when all are
   held. At most `RELAY_SHELL_MAX_QUEUED_CALLS` wait; a call past that is refused
   (`action=queue_full`) before anything of it is retained. Every other tool skips this step,
   so it never waits. A call cancelled while waiting is audited `action=cancelled_queued` and
   never runs. The slot is
   held through step 3 only ([ADR 0017](adr/0017-bounded-execution-lane.md)).
3. **Execute** - the work coroutine runs. `RelayError` and any other exception
   are converted to a bounded `[ERROR: ...]` string; nothing propagates into
   the transport.
   A client disconnect or MCP cancellation during this step terminates the work (the local
   process group is killed, a remote command is sent a terminate), is audited as
   `action=cancelled`, and the cancellation is then re-raised to the SDK; with `RELAY_SHELL_AUDIT_INTENT=true` an `action=intent` record is also
   written before the work starts, so a relay crash mid-command still leaves a trace
   (`deployment.md` §6a).
4. **Bound** - the body is truncated to the effective output budget (byte
   safe). A successful call keeps the start of its output. A call marked failed in
   step 7, or a command that exited non-zero, keeps the start and the end with one
   marker between them, since the cause of a failure is usually last
   ([ADR 0018](adr/0018-failure-output-and-unknown-outcomes.md)). An `[exit N]` prefix is
   added when an exit code is meaningful.
5. **Audit** - one JSON line: timestamp, tool, tier, denied flag, redacted and
   length-bounded args, SHA-256 of the final output, output byte length, exit
   code, plus `request_id`, `client_id` and an `action` marker (`intent`, `confirm_plan`,
   `confirm_execute`, `confirm_stale`, `cancelled`, `cancelled_queued`, `queue_full`) when
   set, and the file binding of a confirmed call (`content`, ADR 0020). The output body is never written. With
   `RELAY_SHELL_AUDIT_CHAIN=true` the line additionally carries `seq`/`prev`/`chain`
   for tamper-evidence ([ADR 0007](adr/0007-audit-hash-chain.md)); default off
   keeps the record byte-identical.
6. **Notice** - after auditing, an admitted Tier 2/3 call (or one with
   `known_hosts=ignore`) gets `[NOTICE ...]` information in its response; nothing
   is added to the audit record ([ADR 0013](adr/0013-open-by-default-with-unsafe-notices.md),
   `RELAY_SHELL_UNSAFE_NOTICES`). `ssh_fanout` keeps its response valid JSON by
   returning notices in a top-level `notices` field when the body is a JSON
   object; errors or truncated bodies fall back to trailing notice lines.
7. **Flag** - a call refused in step 2, answered with a confirmation token in step 2a,
   contained as `[ERROR: ...]` in step 3, or returned as a documented failure string
   (`[ERROR: ...]`, `[TIMEOUT after Ns]`) is marked failed, and the server's `call_tool`
   sets the MCP `isError` flag on its result. The text, structured content and audit
   record are unchanged; a completed call is never flagged, whatever its exit status
   ([ADR 0016](adr/0016-protocol-error-flag.md)).

The audit file handler validates its opened descriptor at initialization and every
rotation reopen. It uses nonblocking open to avoid FIFO stalls, rejects nonregular
sinks and hardens only the initial regular descriptor. Invalid initialization
falls back to stderr and skips chain-tail reads. Reopen failures mark audit health
degraded while tool calls continue; existing rotation-file modes are preserved.
Regular-file type checks alone do not prove storage durability or constrain an
operator-controlled path.

Handled tool failures, timeouts and denials return bounded text through the runner,
with the MCP `isError` flag set (step 7); a cancelled call is audited and then re-raised. This describes the normal handler
path, not guaranteed durable evidence after process loss or a degraded sink.
The optional intent record can expose an execution with no completion record.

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
the spawning call's `request_id` until the session closes. It never blocks a
syscall and is default off, so the lifecycle above is otherwise unchanged.

## Modules

| Module | Responsibility |
|--------|----------------|
| `config` | Typed `RELAY_SHELL_*` settings; invalid values fail fast at startup. |
| `util` | Time, hashing, byte-safe truncation (head-only, or head and tail for a failed call), the bounded output capture the executors share, id generation. |
| `patterns` | Version-pinned compiled regex tables for redaction and tier classification. |
| `redaction` | Scrub secrets from audited arguments (consumes `patterns`). |
| `audit` | Rotation-safe append-only JSONL; hash, never body. Optional tamper-evident per-record hash chain + `verify_chain` (ADR 0007), shared safely by several relay processes through an advisory lock beside the log (ADR 0019). |
| `policy` | Tier 0..3 classification with its basis (consumes `patterns`); `open`/`guarded`/`readonly` admission. |
| `notices` | The `[NOTICE ...]` text for risky admitted calls and the standing `server_info.warnings` list (ADR 0013). |
| `broker` | Opt-in Tier-3 confirmation broker: single-use, TTL-bounded tokens bound to the operation (`sha256(tool \0 op_key)`) and to the planning client, gating IRREVERSIBLE ops behind a plan → arm → execute handshake ([ADR 0009](adr/0009-tier3-confirmation-broker.md)). |
| `binding` | Finds the local files a Tier-3 command runs or reads, hashes them within bounds and lists the references it cannot bind; the runner folds the result into the confirmation and re-checks it before the call runs ([ADR 0020](adr/0020-confirmation-content-binding.md)). |
| `approval` | Opt-in operator approval of Tier-3 confirmations: the one-line challenge the operator signs and the SSHSIG verifier over an allowed-signers file loaded at startup ([ADR 0015](adr/0015-signed-operator-approval.md)). |
| `metrics` | In-memory Prometheus counter, gauge and histogram registry rendered at `GET /metrics` (HTTP only); call duration and execution-slot wait histograms ([ADR 0021](adr/0021-readiness-and-call-latency.md)). |
| `lanes` | The bounded FIFO execution lane for run-to-completion tools and its occupancy counters; control tools are outside it ([ADR 0017](adr/0017-bounded-execution-lane.md)). |
| `seccomp` | Opt-in, audit-only seccomp-notify channel: a version-pinned BPF filter + per-spawn supervisor that appends `syscall_notify` lines for a spawned child's syscalls, never blocking. Covers one-shot executors and local PTY sessions (the transport adopts the monitor for the session's lifetime). `CAP_SYS_ADMIN`-gated, Linux/`x86_64` ([ADR 0006](adr/0006-seccomp-notify-audit-channel.md)). |
| `errors` | Error types and the uniform `[ERROR: ...]` formatter. |
| `outcome` | Per-call failure flag: the runner marks a refused, confirmation-pending, failed or timed-out call, and the server's `call_tool` sets `isError` on its result ([ADR 0016](adr/0016-protocol-error-flag.md)). |
| `sessions` | Local PTY transport + transport-agnostic session registry. |
| `shelltools` | One-shot command/script execution (no PTY). |
| `inventory` | `~/.ssh/config` + JSON inventory parsing and resolution. |
| `sshpool` | asyncssh connection cache, exec, SFTP, forwarding, PTY adapter. |
| `auth/oauth` | Optional file-backed OAuth 2.1 provider (HTTP only). |
| `auth/resource` | Exact RFC 8707 resource binding and bounded validation of the OAuth token `resource` parameter (HTTP only). |
| `auth/admin` | Operator commands over the OAuth state: list, approve, reject clients (`--auth-*`). |
| `verifier` | Drift-detection comparator powering `relay-shell --verify-deploy`. |
| `server` | `MCPServer` assembly, the audited runner, all tool, resource + prompt definitions. |
| `__main__` | Entrypoint; stderr-only logging; transport selection; `--check-config`, `--verify-deploy`, `--verify-audit` (`--audit-path`, `--segment`, `--json`) and `--auth-list` / `--auth-approve` / `--auth-reject` CLI flags. |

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
| 1 Identify | `_ctx_ids(ctx)` (`request_id` from `Context`, `client_id` from `get_access_token()`). |
| 2 Classify + admit | the `max_input` length check, then `self.policy.check(tool, policy_text, min_tier)` from `policy.Policy.check`. |
| 2b Queue | `await lane.acquire()` (from `lanes.ExecutionLane`) when `tool in EXECUTION_LANE_TOOLS`; `lane.release()` in the `finally` around step 3. |
| 3 Execute | `await work()` - the per-tool coroutine captured by the wrapper. |
| 4 Bound | `truncate` or, for a failed call or non-zero exit, `truncate_keep_tail` (both from `util`), to `self.clamp_output(max_output)`. |
| 5 Audit | `self.audit.record(...)` from `audit.AuditLogger.record`. |
| 7 Flag | `mark_failed()` (from `outcome`) at each refusal, confirmation request and failure in `Relay.run`; `RelayMCPServer.call_tool` copies the result with `is_error=True`. |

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
  ([ADR 0012](adr/0012-cancel-safe-session-teardown.md)).
- The SSH connection cache holds at most `RELAY_SHELL_MAX_CONNS` (default 256) entries: a new
  connection evicts the least-recently-used entry not in use, and a cache whose entries are
  all in use (sessions, forwards, running calls) exceeds the cap briefly rather than drop a
  live connection. `RELAY_SHELL_MAX_FORWARDS` (default 64) caps active forwards.
- `Relay.run()` admits run-to-completion calls through one FIFO execution lane of
  `RELAY_SHELL_MAX_CONCURRENT_CALLS` (default 32) slots after the policy and confirmation
  gates, with at most `RELAY_SHELL_MAX_QUEUED_CALLS` (default 64) waiters; the slot covers
  `work()` only. Session, listing, diagnostic and confirmation tools
  bypass the lane, so they answer while it is full
  ([ADR 0017](adr/0017-bounded-execution-lane.md)).
- One-shot command tools clamp timeouts and output to the configured limits.
  SFTP transfers default to `timeout=0` (no per-call deadline); positive transfer
  timeouts are clamped. Persistent PTY lifetime is governed by explicit closure
  and idle reaping, not the one-shot command timeout. A remote timeout is not
  proof that remote effects stopped; reconcile before retrying mutations.
  Background/blocking filesystem work is offloaded with `asyncio.to_thread`.

## Transports

- **stdio** (default): for local agents and desktop clients. Logging goes to
  stderr so stdout stays a clean JSON-RPC channel.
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

For the operator-facing audit of the guarantees described above (deny
list precedence, audit-record shape, hash-not-body invariant, output
bounds), see [`runbook.md`](runbook.md) §2. The reproducible validation
pass against the upstream `mcp` / `asyncssh` / OAuth surfaces lives in
[ADR 0005](adr/0005-codebase-validation.md), which records the
methodology and the most recent pass outcome.

ASCII-only inputs also use equivalent ASCII regex variants for common Tier-3
and Tier-2 scans. Inputs containing any non-ASCII character retain the original
Unicode regexes; replacing a published table disables its optimized variant.
Differential tests cover both paths.

Audit-tail reads (plain and gzip) and chain-verification opens use the same
regular-descriptor validation. This also prevents a regular-to-FIFO replacement
from blocking between a path check and the actual read. Invalid paths and an
unavailable home directory degrade initialization through the existing fallback.
