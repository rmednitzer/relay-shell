---
description: "Audit, review, validation and release procedures, and the backlog."
---

# Maintenance Runbook

The procedure for auditing, reviewing, enhancing, validating, and extending
`relay-shell`. [`AGENTS.md`](https://github.com/rmednitzer/relay-shell/blob/main/AGENTS.md) and
[`CLAUDE.md`](https://github.com/rmednitzer/relay-shell/blob/main/CLAUDE.md) define the operating contract; this is
the step-by-step playbook for executing against it.

Anything that touches the audit pipeline, the policy layer, redaction, or a
tool's externally observable response shape needs the full loop. Cosmetic
docs/README edits do not.

---

## 0. How to use this document

Each major section is a phase that runs end-to-end on its own:

| Phase    | When to run                                          | Time budget |
|----------|------------------------------------------------------|-------------|
| Audit    | First contact, quarterly health check, post-incident | 60-90 min   |
| Review   | Every PR (yours or external)                         | 15-30 min   |
| Validate | Before every push                                    | 5-10 min    |
| Enhance  | Designated cleanup window                            | 1-3 hours   |
| Extend   | New tool / new transport / new posture               | 2-8 hours   |

[`BACKLOG.md`](https://github.com/rmednitzer/relay-shell/blob/main/BACKLOG.md) starts
with the open findings of all audit passes. §7 holds the longer-term queue and the ledger of
closed work. §8 lists the documentation conventions that keep the `.md` files consistent
with the code.

---

## 1. Orientation - the 10-minute flyover

Read these in order:

1. `README.md` and `SECURITY.md` for intended authority and trust boundaries.
2. [Architecture](architecture.md#request-lifecycle) for the call lifecycle.
3. [Full access](adr/0002-no-sandbox-full-access.md) and
   [tiered authority](adr/0003-tiered-authority.md) for the operating model.
4. `src/relay_shell/server.py` for dispatch, policy, auditing and result flags.
5. `tests/test_stdio_e2e.py` and `tests/test_server.py` for transport and
   catalog checks. Read each changed module alongside its focused tests.

For maintenance, use [NIST SSDF 1.1](https://csrc.nist.gov/pubs/sp/800/218/final)
PW.4.4 to review third-party components (§6.6) and PW.8.2 to design, run and
record security tests (§§2–4). Record the revision, environment, results,
skips and remaining risks. These references guide the review. They do not
establish conformance.

---

## 2. Audit pass

Goal: confirm the system still behaves as the docs and ADRs say, and surface drift.

### 2.1 Inventory

```bash
git status --short --branch
git diff --stat
git diff --cached --stat
git ls-files | sort
wc -l src/relay_shell/*.py src/relay_shell/auth/*.py tests/*.py
```

Check the module table in [Architecture](architecture.md) against the
implementation. Review new public files for local settings, host identifiers,
credentials, raw logs and private paths. Inspect untracked files separately
because `git diff` omits them.

### 2.2 Capability surface

```bash
pytest -v tests/test_server.py
```

This compares registered tools with the catalog in `docs/tools.md`, the
capability tables in `README.md` and `_EXPECTED` in the test. It also checks
the catalog over both [HTTP protocol flows](tools.md#mcp-clients), including
client errors before dispatch. A catalog change needs the full checklist in §6.1.

### 2.3 Audit-the-audit

Use the development environment from §4.1. The stdio test launches
`python -m relay_shell` with a private temporary audit path. It reads
`server_info` and runs a harmless shell expression. The output marker exists
only after shell expansion, so the test distinguishes a logged argument
from a leaked output body. It checks the byte length and digest of each
response against its JSONL record.

```bash
pytest -v tests/test_stdio_e2e.py tests/test_audit.py tests/test_cancellation_audit.py
```

An audit write can fail and a process can exit before it records completion.
Check the deployed sink and independent evidence as well (§2.9).

Check each **tool-call** record for `ts`, `tool`, `tier`, `denied`, `args`,
`output_sha256`, `output_len` and `exit_code`. `request_id` and `client_id`
depend on the request context. Additional syscall observations and overflow
markers have a separate schema and carry no output digest (ADR 0006).

The relay can replace `request_id` with `[REDACTED]`.
Use short, non-sensitive correlation IDs. A masked ID cannot distinguish
two calls. Correlate with tool, time, verified client and sequence where
available. Redaction is heuristic. Continue to restrict access to all logs,
including earlier records.

| When | Expected marker |
|---|---|
| A confirmation is planned, consumed or refused | `action` can be `confirm_plan`, `confirm_execute`, `confirm_stale`, `confirm_full` or, for signature approval, `confirm_too_large`. `content` describes any local file binding. |
| A caller cancels during the session input or signature lookup | `cancelled` with empty `args`, base tier and the digest of `[CANCELLED - not started]`. No input was sent or token armed. |
| A caller cancels or the queue is full | `cancelled`, `cancelled_queued` or `queue_full`. For either queue outcome, a previously consumed token stays spent and the record includes `confirm_consumed: true`. |
| Write-ahead logging is enabled | `action=intent` precedes execution. Look for a separate completion record. |
| A record contains an undecodable filename or another lone surrogate | `escaped: true` marks the reversible escapes described in [ADR 0007](adr/0007-audit-hash-chain.md). |

For a deployment with `RELAY_SHELL_AUDIT_CHAIN=true`
([ADR 0007](adr/0007-audit-hash-chain.md)), verify the active file and the
independently retained copy. Select each path explicitly. Use `--segment`
only for a known rotation segment that starts after genesis.

```bash
relay-shell --verify-audit --audit-path "${AUDIT:?set AUDIT to the file to verify}" --json
```

On an installed host, run it as the service account as shown in
[Deployment §6a](deployment.md#6a-tamper-evident-chain-optional).

Exit 0 means the chain passed the requested check. Exit 2 includes missing,
empty, malformed and inconsistent evidence. Check `server_info.audit` for
`chain=true`, `format=jsonl` and `chain_lock=true`.

Several relay processes may write one chained log; they serialize through the advisory lock
`.audit.jsonl.lock` beside it ([ADR 0019](adr/0019-shared-audit-chain.md)). A chained logger
that could not open the lock reports `chain_lock: false`: treat that as a finding when more
than one process writes the log.

Investigate any failed check. `broken_at` identifies the first broken
line when available. A valid local prefix cannot establish that the tail
survived. Compare sequence numbers and hashes with independently retained
records and check for shipping delays before concluding that history is
complete.

If the deployment runs with `RELAY_SHELL_SECCOMP_NOTIFY=true`
([ADR 0006](adr/0006-seccomp-notify-audit-channel.md)), confirm the
syscall-notify channel actually engaged; an enabled-but-inactive channel is a
silent audit gap on the child side. `server_info.seccomp.supported` must be
`true` (a `false` carries a `reason`, most often "requires CAP_SYS_ADMIN"), and
one real `shell_exec` should leave at least one `syscall_notify` line behind:

```bash
jq -r 'select(.tool=="syscall_notify") | .syscall' "${AUDIT:?set AUDIT to the active log}" | sort -u
```

Correlate the new `execve` event with that call. An old event on its own
does not establish that the current process is recording. If support is
unavailable, record the gap and review the deployment separately. Enabling
a host capability changes the service's authority.

### 2.4 Policy posture

```bash
pytest -v tests/test_policy.py tests/test_notices.py tests/test_execution_lane.py
```

Check both sides of the contract. With the default `open` policy no operation
is refused for its meaning. Explicit deny rules take precedence in every mode,
including over an allow pattern. `guarded` requires an allow match for Tier 2
and above. `readonly` permits only Tier 0. Check the service's actual settings
through the intended client. Keep policy text and allowlists private.

### 2.5 Secret redaction

Check CR/LF Enter equivalence with the explicit terminal fields `data` and `line`.
In `command` and `script`, CR is an ordinary character. Input without a declared
context may be read both ways, so retain key and command-visibility checks there
without assuming the two line endings mean the same thing. Use paired examples
that keep a literal-CR program visible and mask the terminal interpretation.

```bash
pytest -v tests/test_patterns.py tests/test_redaction*.py tests/test_session_secret_audit.py
pytest -v tests/test_confirm_signature.py
pytest -m fuzz -v
```

Use synthetic values. Pair each secret with a similar argument that must
remain visible, such as a cookie and a cookie filename, or a password and a
username. Check for retained commands, redirects and substitutions. Exercise
the audit cap and both signature limits. See the
[redaction scope and response procedure](https://github.com/rmednitzer/relay-shell/blob/main/SECURITY.md#what-redaction-covers).
Do not paste audit records or approval lines into public reports.

When refreshing curl coverage, compare the `aliases` table in
[curl's option parser](https://github.com/curl/curl/blob/curl-8_14_1/src/tool_getparam.c)
with the version in use. Check which short flags can be grouped and which
options take a value. Include `--expand-` forms. In a local fixture, check
the destination and cookie received by the server separately from the
audit record and the unapproved plan. Keep the fixture off public networks.

### 2.6 Resource bounds and timeouts

Call `server_info` through the actual client. Compare `limits` with the
approved configuration, especially input length, timeout, output cap, session
and connection limits, and running and queued calls. `execution` shows current
occupancy. A locally constructed server cannot establish those values for a
deployment. Record the reason for an override in the private configuration.

Check [HTTP cancellation](deployment.md#6a-i-cancelled-calls-and-the-write-ahead-record)
with the same client and proxy. Read `server_info.protocol_version`.
For `2026-07-28`, cancel a bounded, harmless test call in a disposable
environment and check its audit outcome. For older revisions, set a
tool timeout and expect the call to continue on disconnect. If the
revision changes between requests, check the actual call before
retrying. Never infer cancellation from a missing response.

If `server_info.http_legacy_sessions` is true, use two initialized
sessions and overlap the same request ID on each. Send a cancellation
on only one. Expect one `cancelled` audit outcome and one completion.
A different grant for the same client must get 404. Check the client,
relay and proxy logs privately for session header disclosure. Run
`tests/test_http_sessions.py` and `tests/test_http_cancel.py` after SDK
updates. If isolation or cleanup fails, drain and revert the setting.

### 2.7 SSH posture

Review `server_info.ssh.known_hosts_default`, `allow_weaker_known_hosts` and
`inventory_hosts` through the intended client. Compare with the expected
inventory privately. Fetch candidate keys only for authorized targets and
[verify their fingerprints independently](deployment.md#7-ssh-credential-scoping).

For production: `ssh_known_hosts` should be `strict` and
`ssh_allow_weaker_known_hosts` `false`, so a caller cannot pass `known_hosts=ignore` per
call. `accept-new` is trust-on-first-use and is fine for dev. With v0.6.0 it can also accept a
changed key ([Deployment §7](deployment.md#7-ssh-credential-scoping)). `ignore` outside tests is a
finding.
An inventory entry may still set its own `known_hosts` (it is operator-written); the audit
record shows the mode actually used.

### 2.8 Edge / OAuth (HTTP transport only)

For an authorized edge using the shipped Caddyfile, test from outside the
source allowlist. Expect 403 for `/mcp`. If OAuth is enabled, the public
protected-resource metadata for `/mcp` should return 200. Check TLS with
the intended trust store. Use `--cacert` for a private CA.

```bash
edge="https://${RELAY_SHELL_EDGE_DOMAIN:?set the authorized edge domain}"
curl --silent --show-error --max-time 10 -o /dev/null -w '%{http_code}\n' "$edge/mcp"
curl --silent --show-error --max-time 10 -o /dev/null -w '%{http_code}\n' \
  "$edge/.well-known/oauth-protected-resource/mcp"
```

Use the approved client on the allowed route for the positive test. Metadata
access alone proves neither authentication nor authorization to invoke tools.

`scripts/healthcheck.sh` is the local liveness probe: a non-zero exit is
alertable; any HTTP response (including 401/403/404) means the listener is up.
`scripts/healthcheck.sh --ready` is the readiness probe: it requires `GET /readyz`
to answer 200, so a degraded audit sink or an unusable OAuth state directory
fails it ([ADR 0021](adr/0021-readiness-and-call-latency.md)). `GET /healthz` is the
equivalent liveness route for a probe that wants a fixed path.

### 2.9 Audit-log hygiene

Configure a regular audit file. Device/FIFO sinks are unsupported: initialization
degrades to stderr without changing their permissions or waiting for a reader.
Each rotation reopen also validates the actual descriptor; failure marks runtime
audit health degraded. Initial regular-file hardening is best effort (append-only
files may refuse chmod), and existing operator-created rotation-file modes remain
unchanged. New files use mode 0600. Do not interpret a regular-file check as a
proof of durable persistence.

For the default log path, use the [non-mutating checks](deployment.md#6-audit).
If the optional evidence verifier is installed, check its timer and local
anchor privately.

```bash
systemctl is-active relay-audit-evidence.timer
sudo jq '{valid, generated_at, latest_seq, retention_pruned_head}' \
  /var/log/relay-shell/latest-anchor.json
```

Check that `valid` is true and `generated_at` is recent for the configured
schedule. If either check fails, inspect the verifier's latest run and its
`chain-verification.jsonl` privately. A timer or local anchor cannot confirm
delivery. Verify the newest retained record at the destination too.
Alert on `server_info.audit.degraded`, the `relay_shell_audit_degraded` gauge
or HTTP 503 from `/readyz` (ADR 0021). Calls can continue while evidence is
missing.

### Audit descriptor validation (v0.5.2)

Audit-tail reads (plain and gzip) and chain-verification opens use the same
regular-descriptor validation. This also prevents a regular-to-FIFO replacement
from blocking between a path check and the actual read. Invalid paths and an
unavailable home directory degrade initialization through the existing fallback.

---

## 3. Review pass

Use for every PR, your own or external.

### 3.1 Pre-review checklist

- [ ] CI is green on the PR head commit (lint, type-check, tests, documentation
      build, release rehearsal, CodeQL, dependency-review, pip-audit, gitleaks).
- [ ] No new file is undocumented in `docs/architecture.md` module table.
- [ ] No new tool is missing from `docs/tools.md`,
      `tests/test_server.py::_EXPECTED`, `_TOOL_HINTS` and `_INSTRUCTIONS` in `server.py`,
      and the README capability tables; a run-to-completion tool is added to
      `EXECUTION_LANE_TOOLS` (ADR 0017).
- [ ] No new MCP resource is missing from `docs/tools.md` §Resources (including its
      audit-tool-name column) and the README resources paragraph (resource reads are
      audited; the `tool` field must stay stable so cardinality stays bounded and
      redaction can run on user-controlled parts).
- [ ] No new env var is missing from `.env.example`, `Settings`, and
      `docs/deployment.md`.
- [ ] A new setting whose permissive value widens what a caller can do has a matching entry in
      `notices.config_warnings`, and nothing here makes the default configuration refuse a
      command (ADR 0013, `tests/test_notices.py`).
- [ ] Dependency changes justify the addition in the PR body, align
      `pyproject.toml`, `requirements.txt` and the matching `requirements/*.in`
      scope, and regenerate all affected runtime/development/tooling hash locks
      for both qualified profiles (see §6.6 and `requirements/README.md`).
- [ ] No new metric is undocumented in `docs/deployment.md` §9a and the
      README observability paragraph (HTTP transport adds metric blocks
      to the `/metrics` exposition).

### 3.2 Per-module focus areas

| Module               | First thing to check                                                                              |
|----------------------|---------------------------------------------------------------------------------------------------|
| `server.py`          | Every new tool goes through `Relay.run()`. No tool ever raises into the transport. `/healthz`, `/readyz` and `/metrics` stay HTTP-only, unauthenticated by design and free of paths or detail; `readiness()` reports and never refuses a call (ADR 0021). |
| `lanes.py`           | `EXECUTION_LANE_TOOLS` holds only run-to-completion tools; nothing that inspects or stops work (`session_*`, `server_info`, `audit_tail`, `operation_confirm`, forward close) joins it. In `Relay.run()` admission stays after every policy and confirmation gate, and `release()` stays in the `finally` around the content re-check, the intent record and `work()`; auditing and truncation run outside the slot (ADR 0017). |
| `outcome.py`         | Every `Relay.run()` path that refuses, plans a confirmation, contains a failure or returns a documented failure string marks the call failed, and no completed call does; `RelayMCPServer.call_tool` only flips `is_error`, never the content (ADR 0016). |
| `broker.py`          | Tokens stay single-use, TTL-bounded and bound to `sha256(tool \0 op_key)` and the planning `client_id`; the gate stays after the deny list and mode check; with a signature verifier, only `arm_signed` arms a token (ADR 0009, ADR 0015). |
| `binding.py`         | Local file references are hashed within `MAX_REFERENCES` / `MAX_FILE_BYTES` / `MAX_TOTAL_BYTES`; anything not hashed (remote, variable, glob, over a bound) is listed as unbound, never dropped; parsing never fails a call. Text that the scan cannot settle makes the result `parsed: false`. A change that leaves something out must list it or say so in one of these two ways. The runner re-checks the binding after the execution lane (ADR 0020). |
| `shellsyntax.py`     | Follows the lexical rules of `bash` and of a plain `sh`, which is `dash` on Debian and Ubuntu. Where the two read a text differently, or the text does not hold the program, it reports that instead of a guess. One pass with its own stack, so no text makes it recurse, and linear time. Try a new rule in both shells before you write its test in `tests/test_binding_syntax.py`. The tier patterns match its logical lines, so a change to them needs a new `PATTERNS_VERSION` (ADR 0020, ADR 0022). |
| `util.py`            | `truncate` and `truncate_keep_tail` stay byte safe and keep at most `limit` bytes of the body (plus the marker); `CaptureBudget` holds at most 1.25 times its cap while a command runs, so a failed call can keep its tail (ADR 0018). |
| `patterns.py`        | The single home for `TIER2_PATTERN` / `TIER3_PATTERN` / `PRIV_ESC_PATTERN` and the redaction tables. Any change bumps `PATTERNS_VERSION`. Paired tests in `tests/test_patterns.py`. |
| `policy.py`          | Consumes `patterns`; deny list is still the first gate; `_READ_ONLY_TOOLS` / `_MUTATING_TOOLS` membership intact. Check all session probes before a send. For `confirm_ambiguous` inspect the session, close it when safe and start fresh. Never send a key to clear it. |
| `audit.py`           | Output body never written, only `sha256` + `len`. `degraded` path still degrades, not crashes, and a runtime write failure (not just a bad path at start-up) sets `degraded`, and so does a seccomp-notify monitor that fails open (`mark_degraded`, first reason kept; ADR 0006). With `audit_chain` on, `seq`/`prev`/`chain` are appended under `_chain_lock` and the `flock` of `.<log name>.lock`, after `_sync_chain` picks up other processes' records, and `verify_chain` round-trips (ADR 0007, ADR 0019); the lock file's name never matches `audit.jsonl*`; the default-off path is byte-identical. |
| `redaction.py` | Apply positional rules to shell text before the generic rules. Keep live operators, typed control characters, the line after a keyword and the command after an assignment or a redirect visible, and verify both masked and visible examples. After a typed key nothing counts as quoted, except after Ctrl-C, Ctrl-U or a paste mark on an empty line. The same holds behind every place where shells do not agree on which quotes are a pair (ADR 0015, SC-16 and SC-17), so try a new rule in `bash`, `dash`, `zsh`, `ksh` and `mksh` before you write its test. An incomplete effect scan must never reach signature planning. Check counts, field limits and timing in `tests/test_redaction*.py`, `tests/test_confirm_signature.py` and `tests/test_fuzz.py`. |
| `sessions.py`        | Lost-wakeup invariant: `recv` clears the event under the buffer lock before awaiting. The local PTY launcher claims the controlling terminal in either audit mode (ADR 0014, §3.3 below). PTY spawn adopts the active seccomp monitor; the transport stops it in `aclose()`, on the failure path too (B-026). A session that has left the registry (`close`, `_sweep`, `shutdown`) is torn down by its own shielded task, so a cancelled caller cannot strand it (ADR 0012, with the STPA trace); `LocalPtyTransport.aclose` sends SIGKILL if cancelled during the SIGTERM grace wait. `_termios_reads_secret` and the prompt patterns decide whether `session_send` withholds its input: a change needs both kinds of tests in `tests/test_session_secret_audit.py`, a secret that stays out of the log and a command that is recorded (ADR 0015). `_advance_keys` decides where the signed `line` begins: an Enter that a program can take for something else must not count. If a policy or the confirmation is set, the pending line is kept whole up to `RELAY_SHELL_MAX_INPUT`, and `send` compares the line with the one that was checked, under the lock that also keeps two texts apart. After a failed or cancelled write the line holds only what the transport took. `LocalPtyTransport.write` stops when the program or the session has ended, and a closed terminal number is not used again (ADR 0015, SC-14 and SC-15). |
| `sshpool.py`         | `known_hosts` arg is validated and, when `RELAY_SHELL_SSH_ALLOW_WEAKER_KNOWN_HOSTS=false`, may not weaken the server default. `accept-new` judges first contact by the name and port that asyncssh passes to `_FirstContactClient`, from the snapshot of `known_hosts` that asyncssh verified against (ADR 0024). An entry under the name the relay dials counts while the verified name has none. An entry for the address counts only in `strict` mode, and only while neither name has one. The connection cache key includes the host, user, port (an unset port stays unset), verification mode, identity key, jump host and the `ssh_config` alias; a failed or cancelled connect always releases its single-flight slot. `L:`/`D:` forwards listen on loopback only. Forwards leak-free: a listener that opens after its caller has left is closed, and a closed `L:`/`D:` forward releases its connection when nothing runs through it any more, an `R:` one when the server has answered, also if the call that closes it is cancelled. The same holds for a cancel between opening an `ssh_spawn` channel and its transport owning it. Never wait for a listener to close while holding the lock of the pool, because a login needs that lock to finish. Every way out of a call or session closes its channel, and a channel confirmed after its caller left is closed before the command is requested. Only a refused channel, never a refused or lost request, is tried once more on a new connection. The old connection stays in the cache until the new one is there, and open until its last user is gone (ADR 0012). A caller-supplied host, user and jump hop must be a plain token (`_check_ssh_tokens`): they are substituted into the operator's `ProxyCommand`, so whitespace or a leading `-` would add local argv. In `run`, only `ChannelOpenError` is a definite failure: any other connection error once the exec request could have been sent raises `OutcomeUnknownError`, and output is captured through `util.CaptureBudget` (shared head within the cap, bounded tail per stream) with a timeout's `[TIMEOUT after Ns]` text first (ADR 0018). |
| `auth/oauth.py`      | File modes (0o700 dir / 0o600 files), atomic save (unique temp, fsync, rename; ownership of the state dir kept when run as root), approval written before the client, lazy expiry, single-client lockdown intact, refusals raised as `RegistrationError`/`TokenError` (never a bare exception), every grant bound to the configured resource. |
| `auth/resource.py` | Preserve the token resource check and SDK request limits. [Qualify each installed client](auth.md#qualify-an-oauth-client) and run `tests/test_oauth_client.py`. On success and error redirects replace any SDK issuer fields with one exact copy of the metadata issuer. Reject duplicate fields at the client before exchange. Invalid callbacks get a direct error. Exercise mounted routes, existing query fields, approval, PKCE and CORS in `tests/test_oauth_resource.py` and `tests/test_oauth_approval.py`. |
| `auth/admin.py` | Check the named client's registration and approval. Run `tests/test_oauth_import.py` for [offline client import](auth.md#offline-client-import). Check ID and callback provenance before approval and contain access before rejection. Rejection reads all four stores strictly and removes grants first. Verify removal separately. |
| `shelltools.py`      | `start_new_session=True` preserved (so `killpg` works). Env overlay does not propagate JSON errors. Output is captured through `util.CaptureBudget`; a successful command returns its head only, and a timeout keeps the `[TIMEOUT after Ns]` prefix first (ADR 0018). |
| `inventory.py`       | Wildcard `Host *` patterns are skipped in the flat listing. `resolve()` passthrough behavior holds. The raw ssh_config parse is retained so `ssh_config_aliases()` reports aliases that an inventory entry overrides. The selected options of a mapped alias, including `HostKeyAlias`, come from asyncssh's own reader (`_AliasReader`), limited to those options and their selectors. Check the effective verification mode for both `name` and `user@name`. Do not replace it with a reader of our own: its value overrides the one asyncssh finds, so any difference can accept a changed key (ADR 0024). |
| `metrics.py`         | Counter / gauge label cardinality stays bounded. The `tool` label on resource reads is the STABLE name, never a user-controlled string. Hand-rolled exposition stays compliant (HELP + TYPE per metric, label escaping). The `syscall` label on the seccomp counters comes from the fixed `NOTIFIED_SYSCALLS` set. The duration histogram carries only `tool` and `outcome`, the wait histogram no labels, and both use fixed buckets (ADR 0021). |
| `seccomp.py`         | Opt-in, default-off, `CAP_SYS_ADMIN`-gated; **never** latches `no_new_privs` (preserves set-uid/`sudo`). The supervisor answers CONTINUE. The kernel waits for that answer. Check handoff to the detached server when the sink stalls and a job survives `stop()`. Test listener loss and the handoff limit separately (ADR 0006). `SECCOMP_FILTER_VERSION` bumps on any filter / notified-set change. `syscall_notify` events carry raw scalar register args only (no buffer dereference). Paired tests in `tests/test_seccomp.py`; the privileged paths are `seccomp`-marked. |
| `verifier.py`        | Template lookup tries packaged `_deploy` first, then source-tree `deploy/`. Each pair in `DEFAULT_PAIRS` has a stable `name`; new pairs must be reflected in `docs/deployment.md` §10. |

### 3.3 Security-sensitive diffs

Trigger an extra review pass if the diff touches:

- `patterns.py`, `audit.py`, `redaction.py`, `policy.py`
- The `Relay.run()` body in `server.py` or any resource handler
- `auth/oauth.py` (any TTL, store, or token-shape change), `auth/admin.py` (approval and
  removal of a client, its codes and its tokens) and `auth/resource.py` (resource binding,
  request limits and the checks before the SDK's token handler)
- `metrics.py` (label-cardinality and label-value-escaping invariants are part of the trust boundary - a model that controls a label could otherwise smuggle data into the exposition)
- `seccomp.py` (the BPF filter, the notified-syscall set, the `CAP_SYS_ADMIN` gate, or the never-`no_new_privs` / always-CONTINUE invariants - a change here can alter the audit shape or the no-sandbox posture)
- `broker.py` (ADR 0009 Tier-3 confirmation broker: the plan->execute token identity/binding, its TTL, and the always-*after*-the-deny/mode-check layering - a change here can weaken the friction on irreversible operations or, if it ran before the deny/mode check, turn a safeguard into a bypass)
- `binding.py` (ADR 0020 confirmation content binding: which references are found, how they are resolved and hashed, and the re-check before execution - a change here can let a file change between approval and execution unnoticed, or hide an unbound reference from the approver)
- `shellsyntax.py` (the shell reader under `binding.py` and the classifier: where words, quotes, comments, here-documents and substitutions begin and end - if it loses its place, the plan silently misses a file or binds another one than the shell runs)
- `approval.py` (ADR 0015 signed operator approval: the namespace check, the exact-challenge comparison, the strict allowed-signers loading and the challenge content - a change here can let the client approve its own irreversible operations, or show the operator something other than what runs)
- `deploy/evidence/*` (the audit-evidence verifier and sync: a change that relaxes what counts as a valid anchor stops the anti-tail-truncation control working) and `.github/workflows/release.yml` / `sbom.yml` / `requirements-build.txt` / `requirements-sbom.txt` (the jobs that build, sign and publish: privileges must stay separate from package installs)
- `sshpool.py` (host-key verification, the connection-cache key, forwards)
- `verifier.py` (the `relay-shell --verify-deploy` drift comparator: a change that silently widens the byte-for-byte comparison, or the single-leader-line strip it allows, could report `OK` for a hand-edited systemd unit or Caddyfile - the same class of hardening-regression the comparator exists to catch)
- `deploy/install*.sh` (anything that writes a systemd unit / EnvironmentFile)
- `deploy/Caddyfile` (CIDR matcher or header changes)

In Claude Code, the bundled `/security-review` skill scans the current diff
in one pass. Otherwise walk the diff against this checklist:

- audit-record fields unchanged (`ts, tool, tier, denied, args,
  output_sha256, output_len, exit_code`), output body still hashed only;
- if `audit_chain` is enabled, the `seq`/`prev`/`chain` fields are
  *additive only* (the default-off record stays byte-identical) and
  `relay-shell --verify-audit` passes on a freshly written log;
- Keep seccomp-notify opt-in and gated by `CAP_SYS_ADMIN`. Never latch
  `no_new_privs` (preserve set-uid and `sudo`). The supervisor only answers
  CONTINUE. No `syscall_notify` event carries a dereferenced buffer. With the
  channel off, keep the per-call record byte-identical and the direct one-shot
  launch unchanged. Install no filter or listener.
- Check local PTYs with syscall auditing both off and on
  ([ADR 0014](adr/0014-seccomp-launch-and-install-recovery.md), SC-16 to SC-18).
  The isolated launcher runs as the new session leader and claims only its
  inherited slave as the controlling terminal before exec. A failed claim
  must stop the launch without retry. Require bounded confirmation.
  Check foreground Ctrl-C, failed setup and cleanup in `tests/test_seccomp.py`,
  and a direct `/dev/tty` reader with echo off in `tests/test_session_secret_audit.py`.
  Its input must stay out of both terminal output and the audit log.
- Check [client qualification](auth.md#qualify-an-oauth-client)
  with synthetic state. Require one published issuer on each redirect, separate
  approval for a local import and isolation of distinct grants. Test cancellation
  with the intended protocol revision and confirm the execution slot is released.
  Inspect Caddy and Uvicorn access records for synthetic query and session values.
  Preserve request routing while checking the logs.
- `policy_text` passed to `Relay.run()` covers every byte the executor
  will see (command + stdin + env_json + script body);
- redaction patterns have paired over-scrub / under-scrub tests;
- `O_APPEND | O_CREAT` preserved in `audit.AuditLogger.__init__`;
- OAuth store files still written with `0o600` and the state dir with
  `0o700` regardless of umask;
- `deploy/install-edge.sh` still refuses to clobber an unmanaged
  `/etc/caddy/Caddyfile` without `RELAY_SHELL_EDGE_FORCE=1`;
- `deploy/Caddyfile` security headers (HSTS, X-Content-Type-Options,
  X-Frame-Options, Referrer-Policy) and the CIDR `@blocked` matcher
  still present.

### 3.4 Common review failures (seen in past PRs)

Check these explicitly:

1. **New tool added but `tests/test_server.py::_EXPECTED` not updated** -
   the count assertion catches it, but the message is confusing if
   `len(names) == 22` was not bumped.
2. **Redaction pattern that eats the next argv token** - quoted/escaped
   values are tested; if you change `REDACTION_PREFIX_PATTERNS` in
   `patterns.py`, run `tests/test_redaction.py`,
   `tests/test_redaction_structure.py` and `tests/test_patterns.py` and re-read
   every existing assertion. A value must end where the shell ends the word:
   never let it run across `;`, `&`, `|`, `<`, `>`, `(`, `)`, a backtick or `$(`.
3. **Policy text not including stdin/env in `shell_exec`** - regression
   path: the deny list must see the same text the executor sees. The
   `policy_text` argument to `Relay.run()` is the contract.
4. **`O_APPEND | O_CREAT` collapsed to plain `open()`** - breaks
   `chattr +a` audit files. Test `test_audit_precreate_uses_o_append`
   guards this; do not remove it.
5. **Check Caddy validation and routing.** After a template change, use a
   disposable Linux environment with a synthetic [edge configuration](deployment.md#4-network-edge-http-transport).
   From the repository root, run `RELAY_SHELL_EDGE_DRY_RUN=1 bash deploy/install-edge.sh`
   as root there. Expect the template on stdout. With the same exported
   settings, run `caddy validate --config deploy/Caddyfile --adapter caddyfile`
   separately. Stop on a validation error.

    As a regular user with the development environment active, export
    `CADDY_BINARY` pointing to the version pinned in `ci.yml`. Run
    `python -m pytest -rs tests/test_edge_routing.py` from the repository
    root and check for skips. The loopback fixture tests both sides of the
    allowlist, bodies of 64,000 and 64,001 bytes and redirect log filtering.
    Two more cases use HTTPS with Caddy's local CA
    and a synthetic upstream. One client must fail without that CA.
    With the test CA, check HSTS and discovery from both sources.
    Only the allowed source may reach `/mcp`. Keep the test CA private
    to the fixture. Verify public certificates, renewal and site-specific
    rate limits separately.

---

## 4. Validate (the quality gates)

### 4.1 Local loop (the canonical sequence)

```bash
# Ubuntu 24.04 / CPython 3.12 example; use python3.14 and the
# development-py3.14.txt lock together on Ubuntu 26.04.
python3.12 -m venv .venv && . .venv/bin/activate
python -m pip install --only-binary=:all: --require-hashes -r requirements-bootstrap.txt
python -m pip install --only-binary=:all: --require-hashes -r requirements/development-py3.12.txt
python -m pip install --no-deps --no-build-isolation -e ".[dev]"
python -m pip check

ruff check .
ruff format --check .
mypy
pytest -q
```

A green local loop is the bar before pushing. If a failure appears only in CI,
compare the source revision, dependency locks, OS/interpreter, privileges and
isolation before assigning the cause. Fix the reproduced defect without weakening
the check.

When invoking tests through a running Relay server, the test process may inherit
`RELAY_SHELL_*` configuration and an outer seccomp filter. Use a clean test-process
environment; do not edit the production environment to make tests pass. Inspect
`Seccomp` / `Seccomp_filters` in `/proc/self/status` and the effective capabilities.
A nested seccomp handshake failure is not sufficient evidence that the deployed
server's own syscall audit channel is broken.

For live seccomp acceptance, use a separate test process with the documented
`CAP_SYS_ADMIN` prerequisite, outside the already-filtered tool child. Keep this
privilege scoped to the test job rather than changing service or host policy.
A capability-free run may skip those cases: report skips separately from passes.
Reconcile both environments against the same source and dependency profile.
Timing-test failures also require workload/context comparison; preserve their
thresholds and do not dismiss them solely because a rerun passes.

### 4.1a Hosted development and dependency ownership

The Copilot setup workflow installs `pip` from
`requirements-bootstrap.txt` with wheel hashes before installing dependencies.
Changes to the bootstrap lock also trigger the setup check.

The Copilot setup workflow installs the complete hash-locked development profile,
then the editable project without resolving dependencies. It checks dependency consistency,
linters and representative stdio/SSH test discovery without contacting a fleet.
Runtime/development profiles lock the full dependency closure separately for
Python 3.12 (Ubuntu 24.04 LTS) and 3.14 (Ubuntu 26.04 LTS); the direct constraints remain regeneration inputs.
Copilot can continue
when setup fails; report that failure and do not claim validation from setup alone.
Privileged seccomp and Caddy routing acceptance remain in the existing CI matrix.

Renovate policy is self-contained in renovate.json5; no other project supplies
its policy. Renovate owns dependency PRs. GitHub vulnerability alerts remain enabled as
remediation input; Dependabot security-update PRs are disabled to avoid competing
branches. The pip-compile manager owns the generated build, SBOM, audit,
bootstrap and documentation locks and the runtime/development profiles,
including their recorded uv regeneration commands. Direct
pip_requirements edits to those generated outputs are disabled, and complete
tooling refreshes require review rather than automerge. A custom manager also
tracks the embedded Caddy release pin used by the real edge-routing tests; the
Go module checksum verification remains in force. Renovate also tracks the
Gitleaks binary in the secret-scan workflow. Its updates require review of the
upstream release, checksum manifest and a successful scan before merge.
Renovate groups updates for artifact download,
provenance and PyPI publication separately, with automatic merge off.
Check the proposed digest, upstream changes and the action's use of
credentials before approving. Inspect the actual group and merge state,
including existing proposals, after a rule change. A successful pull
request check does not exercise those privileged jobs.

Generated hashes must be reviewed
with their inputs using section 6.6. A version edit alone does not refresh hashes.

The dependency audit also checks the Python 3.12
development lock, including all runtime pins, with strict collection.
It reads the hashed requirements directly. The Python 3.14 audit still
checks the installed profile. Only scheduled and manual runs on `main`
also check the latest public release. Expect that job to skip on pull
requests and pushes.
A missing or stale feed can leave an advisory out of both reports.
Follow [the release gate](#47-the-release-gate).

The profile commands use `requirements/runtime.in` and
`requirements/development.in`. These mirror the corresponding `pyproject.toml`
dependency scopes, with alignment enforced by the release-workflow tests. The
development input includes the runtime and build inputs. Keeping the scopes
separate lets Renovate extract runtime locks without expecting optional
development packages in them. Use `--option=value` in recorded compile commands;
Renovate's parser rejects separated option arguments. Keep the library manifest,
scope inputs, direct constraints and all affected hashed profiles aligned.

The required ci-success aggregate polls all pages of check results once per cycle.
It accepts only GitHub Actions checks for the requested PR head and selects the
latest check ID for each required name. Missing/in-progress work remains pending;
failures, cancellations and unexpected skips refuse the merge. API/parse failures
fail closed. The gate does not replace source review of workflows that define
those names. Roll back through a reviewed PR, preserving the ci-success name.
Which checks the `main` ruleset requires directly, and how that differs from the
aggregate's own list, is recorded under
[Release CodeQL disposition and merge enforcement](#release-codeql-disposition-and-merge-enforcement).

### 4.2 Targeted runs

```bash
# A single module's tests:
pytest -q tests/test_redaction.py

# Only the SSH integration suite (in-process asyncssh server):
pytest -q tests/test_ssh_integration.py

# Only the end-to-end stdio test (real subprocess + real MCP client):
pytest -q tests/test_stdio_e2e.py

# Force serial + verbose (for hangs):
pytest -x -vv -s
```

`pytest-asyncio` mode is `auto` (see `pyproject.toml`); coroutines need no marker.

If the test command is itself launched through a running Relay instance whose
seccomp-notify channel is enabled, the live `seccomp` tests inherit the outer
tool call's listener. Linux permits only one user-notify listener in a filter
hierarchy, so the nested install returns `EBUSY` and is an environment artifact,
not a product failure. Run that marked suite from a fresh PID 1 child instead:

```bash
sudo systemd-run --wait --pipe --collect \
  --uid="$(id -un)" --gid="$(id -gn)" \
  --working-directory="$PWD" --setenv=PYTHONPATH=src \
  -p AmbientCapabilities=CAP_SYS_ADMIN \
  -p CapabilityBoundingSet=CAP_SYS_ADMIN \
  "$PWD/.venv/bin/pytest" -q -m seccomp tests/test_seccomp.py
```

Keep the transient unit scoped to `CAP_SYS_ADMIN`; do not disable the running
Relay channel or relax its service posture just to execute the tests.

<!-- The site and GitHub generated different IDs for the former heading. -->
<a id="43-coverage-ci-floor-90-last-measured-96-lines-95-branches"></a>
<a id="43-coverage-ci-floor-90-last-measured-96-lines--95-branches"></a>

### 4.3 Coverage

The project enforces a 90% floor with branch coverage enabled. Use a fresh
data directory so a previous run cannot mask missing coverage.

```bash
(
  set -eu
  report_dir=$(mktemp -d)
  export COVERAGE_FILE="$report_dir/.coverage"
  COVERAGE_PROCESS_START="$PWD/pyproject.toml" coverage run -m pytest -ra
  coverage combine --keep
  coverage report
)
```

The locked coverage package installs a startup hook. `COVERAGE_PROCESS_START`
enables it for subprocesses such as the real stdio server. Check that the
combine step found those files and that the CLI lines in `__main__.py`
were measured. The configuration selects the installed
package by name. The stdio test resolves the data file in the parent
directory before starting the server in a temporary directory. Inspect skips separately, especially for
the privileged seccomp tests and host-specific rotation checks. Keep
coverage files private. They can contain source paths.

The disposable Python 3.14 CI runner also runs
the two append-only logrotate tests under `sudo` in an isolated Python
process. They use a temporary log, a forced rotation and a failed
compression. A missing `logrotate`, `chattr` or filesystem capability
must fail this step. Both test calls must pass. If either skips,
correct the runner or filesystem before retrying. Keep this privileged
check on an ephemeral runner with read-only permissions and no secrets.

### 4.4 Type-checking notes

`mypy` checks package sources in strict mode with narrow exceptions in
`pyproject.toml` for SDK wiring and `asyncssh` imports. On an SDK update,
check the installed API and run `mypy` before editing type annotations.
Avoid expanding ignores or relaxing project-wide checks.

### 4.5 Manual smoke (stdio)

```bash
pytest -v tests/test_stdio_e2e.py
```

The test starts the real entry point, negotiates with the locked SDK, checks
the implementation version and catalog, calls two tools and verifies the
audit digests (§2.3). No client configuration or deployed service is needed.

### 4.6 Manual smoke (HTTP)

First check both protocol versions against the actual ASGI application,
including denial, a routing-header mismatch and a degraded audit sink.

```bash
pytest -v tests/test_server.py tests/test_tool_error_flag.py tests/test_readiness_latency.py
```

For a socket check use an isolated, trusted development host, a fresh shell
without deployment variables and a free loopback port. An unauthenticated
listener gives local callers the account's full authority. In the first
terminal, from the activated development environment, run

```bash
(
  set -eu
  cd "$(mktemp -d)"
  export RELAY_SHELL_AUDIT_PATH="$PWD/audit.jsonl"
  export RELAY_SHELL_SSH_CONFIG="$PWD/no-ssh-config"
  export RELAY_SHELL_TRANSPORT=http RELAY_SHELL_HTTP_HOST=127.0.0.1
  export RELAY_SHELL_HTTP_PORT=18080
  relay-shell --check-config
  exec relay-shell
)
```

Confirm that this process owns the listener. In a second terminal at the
repository root, activate the same environment. Check readiness and compare
the [discovery response](tools.md#mcp-clients) to the local executable.

```bash
(
  set -euo pipefail
  export RELAY_SHELL_HTTP_HOST=127.0.0.1 RELAY_SHELL_HTTP_PORT=18080
  export NO_PROXY=127.0.0.1 no_proxy=127.0.0.1
  expected=$(relay-shell --version)
  scripts/healthcheck.sh
  scripts/healthcheck.sh --ready
  curl --fail --silent --show-error --max-time 5 http://127.0.0.1:18080/mcp \
    -H 'Accept: application/json, text/event-stream' \
    -H 'MCP-Protocol-Version: 2026-07-28' -H 'Mcp-Method: server/discover' \
    --json '{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{
      "io.modelcontextprotocol/protocolVersion":"2026-07-28",
      "io.modelcontextprotocol/clientCapabilities":{},
      "io.modelcontextprotocol/clientInfo":{"name":"local-check","version":"1"}}}}' |
    jq -e --arg expected "$expected" '.result | (.resultType == "complete") and
           (._meta["io.modelcontextprotocol/serverInfo"] |
             .name == "relay-shell" and (.name + " " + .version == $expected)) and
           (.supportedVersions | index("2026-07-28") != null)'
)
```

Expect both probes to succeed and `jq` to print `true`. Stop the foreground
test server with Ctrl+C and confirm it exits. Keep the temporary audit
directory private and dispose of it under the local retention policy.

### 4.7 The release gate

Before tagging a release:

- [ ] `CHANGELOG.md` `[Unreleased]` section moved under the version + date.
- [ ] `pyproject.toml` `version` bumped and matches `__init__.__version__`.
- [ ] Update the README version and website overview release version/link/date
      in the same PR. `tests/test_release_documentation.py` checks version alignment.
- [ ] Remove the "Not in vX.Y.Z" labels for everything the release contains, in the guides,
      `README.md` and `SECURITY.md` (`grep -rn "ot in v" docs/ README.md SECURITY.md`). The same
      test fails while a label, Get started, the overview or the dependency note in deployment §2
      names another version. Remove a note on the old dependency locks that no longer holds.
- [ ] Read maintainer advisories for every runtime pin, including transitive
      packages, for both the candidate and latest signed release. Record
      both commits, the profile hashes, review date, upstream advisory links,
      affected versions, fixed versions or verified backports, reachability,
      owner and next review. Track new upstream notices between releases.
      Stop for missing evidence or conflicting results. A blank PyPI feed
      alone cannot clear a dependency (`A24-D16` in `BACKLOG.md`).
- [ ] Full local loop green on a clean checkout.
- [ ] Reproduce the current-tag build path in §6.6: locked development profile
      constrained by the workflow-revision build lock, no-dependency editable
      install, full tests, `python -m build --no-isolation` and `twine check`.
      The wheel and sdist must install cleanly and expose the `relay-shell` CLI.
      Run the non-publishing release rehearsal from a committed checkout.
- [ ] ADRs that informed the release are linked from the changelog entry.
- [ ] `git tag -s vX.Y.Z` (annotated, SSH-signed with the key in
      `deploy/release-signing.pub`; see §6.6) and `git push origin vX.Y.Z`.

The daily and manual `pip-audit` runs on `main`
independently check the latest public release. The job verifies the tag
with the signers on `main`, requires the tagged commit to be an
ancestor of the run revision, checks nine profile files against that
commit and compares the returned pins with the input. It never installs
the released packages. GitHub serves public release metadata and locks.
PyPI receives public package names and versions. A missing profile,
unsupported format, skipped package or changed release needs review.
Rerun on a trusted revision after resolving it. Keep the upstream
review above even if both jobs succeed.

When the tag lands, `.github/workflows/release.yml` builds and publishes to
PyPI via OIDC trusted publishing (verify → build → attest/sbom → publish →
github-release; procedure and one-time PyPI / `pypi`-environment setup in §6.6).
Its sbom job calls `.github/workflows/sbom.yml`, which generates a CycloneDX SBOM
(JSON + XML) for the package's runtime environment and
attests its build provenance; the final github-release job attaches both files
when it creates the GitHub release, only after the PyPI publication succeeded.
<span class="rs-unreleased">Not in v0.8.0</span> Future preparation pins
CycloneDX 1.7 in both encodings; published v0.8.0 assets retain 1.5. Review
the [format decision and qualification gaps](release-trust.md#sbom-format-review-2026-12-29)
before adopting a future release SBOM. Both workflows install their
tooling from the hash-locked `requirements-build.txt` / `requirements-sbom.txt`
(regeneration in §6.6). B-005 (PyPI publish automation) closed in 0.1.0 with
`release.yml`.

#### Independent advisory review

Run `scripts/check_advisory_review.py` from a trusted checkout.
Refresh `origin/main` first. Independently confirm the latest public release on
[GitHub](https://github.com/rmednitzer/relay-shell/releases/latest), its tag object
and the exact candidate commit. The offline tool cannot discover a newer release.
Set `CANDIDATE` and `TAG_OBJECT` to the two full object IDs and `RELEASE` to the
published tag name. Supply a new private filename outside the checkout for `REVIEW`.

```bash
set -eu
umask 077
review_pins() {
    python -I scripts/check_advisory_review.py --candidate "$CANDIDATE" \
        --release "$RELEASE" --tag-object "$TAG_OBJECT" "$@"
}
(set -C && review_pins > "$REVIEW")
```

The tool verifies the annotated tag with the SSH signer list on `origin/main`.
The released commit must be in the history of both main and the candidate. It
reads Git objects only, including the 3.12 and 3.14 runtime locks at each commit.
It ignores local changes in the working tree. A new commit, a moved ref or a
different profile requires a fresh record. Keep the `inventory` unchanged.

1. Fill in the review `owner`, `reviewed_on` and `next_review`. Use UTC dates
   (YYYY-MM-DD). The review expires at the start of `next_review`.
2. Check each pin on each revision, even if the versions match. The application
   can reach a dependency differently. Record the maintainer's HTTPS advisory
   page in `source` and explain applicability, any backport and remaining risk
   in `assessment`. Use public links without credentials or query strings.
   For example, [the AnyIO review](release-trust.md#dependency-review-2026-12-28)
   distinguishes the affected launch form from the SDK paths in use.
   Ruff checks direct references only. Recheck transitive callers and any
   new upstream fix on the actual candidate.
3. Set `outcome` to `none` when there are no relevant notices and leave
   `notices` empty. For `reviewed`, list the checked notices with `url`,
   `affected` and `fix`. State explicitly if there is no published fix.
   Use `hold` for an unresolved item, including a conflict between sources.

After editing, confirm the release identity again and run
`review_pins --check "$REVIEW"` in the same shell. Exit 1 means a recorded
hold. Exit 2 means invalid or incomplete inputs. Stop on any failure. A zero
exit checks the structure and inventory only. It cannot verify the signer's
operational authority, the reviewer's judgement or the completeness of an
upstream feed. Continue to monitor notices between releases. Keep the record
private and follow the other release and artifact checks in this section.

---

## 5. Enhance (consolidation and cleanup)

Low-risk improvements that leave the public surface unchanged and the code
smaller and clearer; no refactor for its own sake.

### 5.1 Consolidation candidates

None open. Closed items (C-001..C-005: SSH idle reaper, tool-contract drift
tests, `connect_kwargs` timeout, `_INSTRUCTIONS` coverage test, `Inventory`
naming) are recorded in `CHANGELOG.md` and pinned by tests; new entries land here
when an audit pass finds a consolidation opportunity.

### 5.2 Refactor candidates

- **R-001 Extract a `ToolDef` table.** `server.py` is mostly identical
  `@mcp.tool()` wrappers. A small table-driven registration
  (tool name, default tier override, work function, audit-args extractor)
  would cut the file in half and make adding a tool a one-line change.
  Risky if rushed - keep one PR per row migrated.
- **R-004 OAuth store backend interface.** `_Store` is hard-coded to JSON
  files. Promote it to a `Protocol` so an operator could plug in a
  Redis-backed store without touching `FileOAuthProvider`. Only worth
  doing if a second store is genuinely on the roadmap.

Closed: **R-002** (one `_policy_text_<tool>` builder per tool, pinned by
`tests/test_tool_wrappers.py::test_policy_text_builders_include_every_executor_visible_part`)
and **R-003** (`Relay.register_session` is the single registry-add path and closes the
transport when the registry refuses).

### 5.3 Tests to add (gap analysis)

Open gaps are the `A24-T*` rows in `BACKLOG.md`. The coverage gaps the 2026-10-14 pass
found (auth expiry / `client_id` mismatch branches, `verify_chain` `prev` mismatch,
`session_kill` signal parsing, `ssh_spawn` / transfer success wrappers) were closed by
`tests/test_a14_t1_gaps.py` (A14-T1 in `BACKLOG.md`).

---

## 6. Extend (recipes for new capability)

A new transport, auth provider or policy category, or a change to the
audit-record shape, needs an ADR under `docs/adr/` before code lands; the
[ADR index](adr/README.md) documents the criteria and the next free number.

### 6.1 Add a new tool

1. Decide the tier. If it can mutate local or remote state, it is at least
   Tier 1. If the failure mode is hard to roll back, Tier 3.
2. Pick the right module:
    - Local one-shot -> add a helper in `shelltools.py`.
    - SSH-bound -> extend `sshpool.py`.
    - PTY-bound -> extend `sessions.py` (rarely needed; the session API is
      transport-agnostic).
3. Register the tool in `server.py` as `@mcp.tool(annotations=_tool_annotations("<name>"))`,
   with a row in `_TOOL_HINTS` (a missing row fails `build_server`). The wrapper must:
    - clamp its timeout/output budget via `app.clamp_timeout` / `app.clamp_output`;
    - call `app.run(...)` with `policy_text` covering **every** byte the
      executor will see (command + stdin + env_json + script body; for an SSH tool
      also the destination host and any jump host);
    - return only through `app.run`, never raise; report a failure as a documented
      `[ERROR: ...]` or `[TIMEOUT after Ns]` string so the call gets `isError` (ADR 0016).
4. Update, in the same PR:
    - `tests/test_server.py::_EXPECTED` (and the `len()` assertion).
    - `policy._READ_ONLY_TOOLS` (Tier 0) or `policy._MUTATING_TOOLS` (Tier 2) when the
      default tier is not Tier 1.
    - `lanes.EXECUTION_LANE_TOOLS` and `tests/test_execution_lane.py` if the tool runs a
      command or a transfer to completion; a tool that inspects or stops work stays out
      (ADR 0017).
    - `docs/tools.md` table with the default tier and parameters.
    - README capability tables.
    - `_INSTRUCTIONS` string near the end of `server.py`.
5. Add tests:
    - Unit test of the underlying helper (in `tests/test_shell.py`,
      `tests/test_ssh_integration.py`, or a new module).
    - A wiring test that calls the tool through the `MCPServer` instance and
      asserts the audit record is correct.

### 6.2 Add a new transport

The MCP SDK's `MCPServer` supports `stdio` and streamable HTTP (`RELAY_SHELL_TRANSPORT`
`stdio` or `http`). Adding a third
(e.g. a unix socket transport) means:

1. Validate value in `Settings._v_transport` and `_TRANSPORTS`.
2. Branch in `__main__.main()` on `settings.transport`.
3. Document it in `.env.example`, `docs/deployment.md`,
   `docs/architecture.md`, and `docs/adr/0001-runtime-and-sdk.md`
   (Consequences section).
4. Add an e2e test analogous to `test_stdio_e2e.py`.

### 6.3 Add a new auth provider

`FileOAuthProvider` is the only provider today and is constructed only when
`auth_enabled=true` and `transport=http`. To add another (e.g. a
JWT-static-keys provider for service-to-service):

1. Implement the `OAuthAuthorizationServerProvider` contract under
   `src/relay_shell/auth/<name>.py`.
2. Export it from `auth/__init__.py`.
3. Add a settings field (e.g. `auth_provider: str = "file"`) and switch
   on it in `server.build_server()` where `make_oauth_provider` is called.
4. Write an offline test that exercises the full token lifecycle, as
   `tests/test_oauth.py` does for the file provider.
5. Write an ADR documenting the trade-off (file simplicity vs the new
   provider's complexity).

### 6.4 Add a new policy heuristic

Anything you add to `TIER2_PATTERN` / `TIER3_PATTERN` / `PRIV_ESC_PATTERN`:

1. Edit `src/relay_shell/patterns.py` (the single source). Bump
   `PATTERNS_VERSION` if the addition changes classification semantics.
2. Add a paired test in `tests/test_patterns.py`: one *positive* case
   (classifies as expected) and one *negative* near-miss case (a form the
   start anchor rejects: the keyword sitting mid-token, so `(?<![\w])`
   for TIER2/TIER3, or `\b` for `PRIV_ESC_PATTERN`, does not fire).
3. Document the addition in `docs/adr/0003-tiered-authority.md` if the
   heuristic represents a new category (not just another verb).
4. A heuristic never replaces the deny list as a security control. The heuristics
   are advisory in `open` mode (they drive the audit tier and the `[NOTICE]` text, ADR 0013);
   deny patterns match text, not shell semantics, and provide no containment guarantee.
   A new classification pattern must not make `open` refuse anything.
5. Keep the pattern linear. The classifier runs before the deny list, on the event loop for
   short inputs (script tools and inputs over 16 KiB run in a worker thread, ADR 0022), so bound every repetition (`{0,N}` rather than `*`/`+` on a class that can
   match whitespace or the pattern's own separator) and never put two adjacent quantifiers
   over overlapping classes. Add a time-ceiling test with a 20-100 KB adversarial payload
   (whitespace runs, repeated `dd `/`rm `) next to the positive/near-miss pair, and run
   `pytest -m fuzz -v` (the fuzz inputs are short, so they do not replace that test).
6. `policy.classify` matches the logical lines of `shellsyntax.logical_text`: a continued line is
   joined where the shell joins it, in the command and in every script that is read (patterns
   version 22, ADR 0022). It also ignores a privilege wrapper that only appears in a read-only
   segment (`grep sudo ...`, `PRIV_ESC_READER_SEGMENT`). A new command-name rule belongs in
   command position (`_CMD`)
   so that `man <command>` does not trigger it; add the near-miss to
   `tests/test_classifier_v16.py`.

#### Classifier scan gates (patterns version 17)

Tier-3 matching partitions common rules from delete rules requiring whitespace
followed by a dash/slash, and format rules requiring a colon. Necessary-syntax
gates skip only families that cannot match; the complete regex is assembled from
the same sources and retained as a differential-test reference. Privilege-context
parsing runs only when the original text contains a privilege keyword. Reader
replacement removes whole command segments and cannot introduce such a keyword.
No command text is truncated, no flags are normalized and no policy mode, denial,
confirmation or audit behavior changes. Keep the existing absolute timing limits
and run the complete test suite plus fuzz tests when modifying these gates.

ASCII-only inputs also use equivalent ASCII regex variants for common Tier-3
and Tier-2 scans. Inputs containing any non-ASCII character retain the original
Unicode regexes; replacing a published table disables its optimized variant.
Differential tests cover both paths.

#### Control planes, HTTP APIs and hidden code (patterns version 18)

ADR 0022 added Tier-3 and Tier-2 rules for cloud and platform CLIs (by verb), `kubectl
delete` of namespaces, volumes, CRDs and nodes, and HTTP methods, and an opaque floor
(`RELAY_SHELL_POLICY_OPAQUE_TIER`, default 2) for commands whose effect the text does not
show. `patterns.OPAQUE_PATTERNS` names those forms; each has a literal gate in
`patterns.opaque_matches` so that an input without the gate token skips its
command-position scan. Scripts and local programs come from `binding.code_references`
(the ADR 0020 parser, limited to the first 64 KiB of the command); `binding.read_scripts`
reads the local ones for the classifier.

When adding a form:

- Put the new reason in `OPAQUE_PATTERNS` with a gate in `_OPAQUE_GATES`.
- Add a positive and a near-miss case to `tests/test_classifier_v18.py`
  (`test_hidden_code_is_named`, `test_visible_commands_have_no_opaque_reason`).
- Add a repeated unit to `test_new_patterns_stay_linear`.

A new control-plane CLI goes in `_CONTROL_PLANE_CLIS`. Check that its read verbs stay
Tier 1 (`test_reading_commands_stay_tier1`).

#### Command position and read stops (patterns version 19)

`patterns._CMD` defines where a command runs; every command-position rule, the new
privilege names and the opaque patterns share it. An assignment word before a command
(`patterns._ASSIGN`) is taken possessively and may hold at most four separator characters:
an unbounded value made every separator in a long word rescan it (quadratic). Keep any new
start or wrapper alternative bounded the same way, and add a repeated unit to
`tests/test_classifier_v19.py::test_new_rules_stay_linear`. The HTTP and `rm` rules
match anywhere on purpose (an HTTP client runs under more wrappers than `_CMD` lists);
do not anchor them. A classifier change must not lower a tier version 18 gave, except
for a read listed in `_LOWERED_ON_PURPOSE` in
`test_no_tier_is_lower_than_v18_except_the_listed_reads`.
For control-plane CLIs, `_CP_READ` lists the read subcommands that end the verb search and
`_CP_NAMED` the options whose value is a name; a word that is also a service or group name
(`logs`, `search`) must not be a read stop.

#### Global options before a verb

For the package, Git, container and infrastructure
rules in `patterns._before_verb`, use the program's option names that
consume a value. Include a read with the verb as that value and a write
behind the same option. Check that the bounded prefix stops at command
breaks. Service manager options use `_SYSTEMCTL_OPT`. Keep the fast and
full tables equivalent. See [ADR 0003](adr/0003-tiered-authority.md).

#### Storage, backup and guest deletion

The rules introduced in patterns version 29 assign Tier 3 to these commands
in command position (A24-C4).

- `btrfs subvolume delete` and `btrfs subvol delete`
- `restic forget` and `restic prune`
- `borg delete`, `borg repo-delete` and `borg compact`
- `rclone purge`
- `qm destroy`, `pct destroy` and `virsh vol-delete`

Test with text only. Pair each rule with a read and a quoted example.
Check the full and fast matchers, including a verb used as an option
value. The option scan applies to Btrfs, restic, Borg, rclone and virsh.
It stops after six options. Unrecognized options, wrappers and dynamic
arguments can change the result. A dry run can still rate Tier 3. The
tier tells you nothing about whether data is recoverable. Review allow
rules and outstanding confirmations before switching versions.

#### Nested command strings

When changing the command reader, also run
`tests/test_policy.py` with the checks for `RELAY_SHELL_POLICY_DENY_LOGICAL`.
Check raw matches in every mode, an opt-in nested match, quoted data,
the original allow probes, and a pending session line. Keep expressions
simple. Check the deployment's patterns on synthetic input before enabling
the switch. Reverting to `false` keeps the original probes.

Test the same text as a command string and as
literal data. Check the original tier and each nested tier separately.
For PowerShell include both newline spellings and an escaped backtick.
Review allow rules for commands now rated higher. See
[ADR 0022](adr/0022-classifier-modern-surface.md).

#### Programs read from another source

Pair each indirect program input with the same
redirection to a reader of data. Check `scan_code` and `read_scripts`
with the actual input argument. The reason is part of the configured
opaque floor. See [ADR 0022](adr/0022-classifier-modern-surface.md).

### 6.5 Add a new redaction rule

For a new name or provider shape, check the substring
hints in `redaction.py`, including the case-insensitive path. For a direct
reader such as `sudo -S`, test the audit copy and signed line, the next
input record, a similar command that does not read a credential and a
literal nested command with escaped quotes. Use synthetic values.

1. Put the compiled pattern in `src/relay_shell/patterns.py` and bump
   `PATTERNS_VERSION` for a semantic change. Use `REDACTION_PREFIX_PATTERNS`
   to keep a non-secret prefix or `REDACTION_PATTERNS` to replace a whole
   match. For positional credentials, recognize the program at a live command
   boundary and select the specific argument. Reuse the shell lexer and
   preserve the target, options and following commands.
2. Anchor on structure (PEM markers, `Bearer `, `--password `, URL
   `://user:pass@`) rather than on the secret's character class - the
   character class evolves, the structure does not.
3. Add the over-scrub and under-scrub test as a pair in
   `tests/test_patterns.py` (or `tests/test_redaction.py` for higher-
   level scenarios). The `test_redact_cli_flag_does_not_eat_next_flag`
   family is the model.
4. Redaction runs on every audit record on the event loop: keep the rule linear (bounded
   repetitions, no nested quantifiers) and add a time-ceiling test with a 10-20 KB payload that
   would trigger the worst case (for example `-1` repeated), as in
   `test_cli_flag_redaction_is_not_quadratic_on_hyphen_digit_runs`.
5. The `COMMAND_SCOPED_PREFIX_PATTERNS` table holds flags that are only secrets for one
   command (`redis-cli -a`, `unzip -P`, `ldapsearch -w`, `aws configure set`). Add a
   command-scoped rule there rather than a bare `-x` rule, and a near-miss for the same flag
   on another command.
6. An unquoted value stops at an unquoted shell control operator (`;`, `&`, `|`), shared as
   `_VALUE_RUN` in `patterns.py` (v15), so a command glued to a secret is not swallowed;
   tests in `tests/test_redaction_operators.py` pin both directions. Copy that behaviour
   into any new rule with a bare value.
7. Verify that a direct shell reader keeps following
   commands visible. Test the same input as data and as a quoted
   here-document. Check that `mask_warning` is part of the signed line
   only for broad replacements in the effect fields.
8. For terminal input, exercise editing keys inside
   arithmetic and parameter expansion strings. Check visible commands and
   masked values on both sides of the key. Test the same text in literal
   script fields, where the character stays data. Keep the nightly property
   assertions and include a deterministic regression case.
9. Test a credential that crosses the audit scan limit and a command at the
   signature scan limit. The audit copy can be shortened. Signed effect
   fields must be fully scanned and fit the rendered bound. Exercise the
   refusal, check for no token or side effect, and verify a shorter retry.

For session prompts, also run `tests/test_session_secret_audit.py` with fish
installed. Confirm that the reader actually displays the prompt, the record
and signing prompt withhold the answer and its digest, and the next command
is visible again. Use synthetic input only. Include a redraw split across
reads and a mask longer than the output kept for the check.

### 6.6 Cut a release (PyPI via OIDC trusted publishing)

`.github/workflows/release.yml` runs on any `v*` tag push (and on
`workflow_dispatch` with an existing tag as input; a dispatch run is only
trusted from `main`). It has six gated jobs, in this order:

  1. **verify** - the tag matches `vX.Y.Z` and the `[project] version` in
     `pyproject.toml` at the tagged commit, is annotated, its commit is an ancestor of
     protected `main`, and `git tag -v` accepts its SSH signature against
     `deploy/release-signing.pub` read from `main` (not from the tag's checkout;
     GitHub's "Verified" badge plays no part). A lightweight, unsigned, GPG-signed or
     retired-key tag fails here, before anything is built
     ([`release-trust.md`](release-trust.md)).
  2. **build** - on Python 3.14, install pip from the workflow revision's
     `requirements-bootstrap.txt`, then install the tagged
     `requirements/development-py3.14.txt` with hashes and binary-only dependencies,
     constrained by the independently fetched workflow-revision
     `requirements-build.txt`; install the checkout with `--no-deps --no-build-isolation`.
     Run dependency consistency, the full test suite, `python -m build --no-isolation`
     and `twine check`. Disagreement with the build lock fails. Direct constraints
     from `requirements.txt` are only the compatibility fallback for historical
     tags predating complete profiles. The job holds a read-only token and no OIDC.
  3. **attest** - downloads the dist artifact and signs the SLSA build-provenance
     attestation. It installs nothing, so the `id-token` / `attestations` permissions
     never share a job with package installs.
  4. **sbom** - after verify *and* build passed, calls `sbom.yml` as a reusable
     workflow: a read-only job generates the runtime CycloneDX SBOM and a job that
     installs nothing attests it (see below). The runtime, wheel builder and
     generator environments each use the same bootstrap lock as **build**.
  5. **publish** - runs in the `pypi` GitHub environment; uses OIDC
     (`pypa/gh-action-pypi-publish`) to upload to PyPI. No long-lived
     token. The environment has a required reviewer, so a human approves
     between tag push and PyPI publish.
  6. **github-release** - `contents: write`, installs nothing. Needs verify, sbom
     and publish, and creates the immutable GitHub release with the SBOM assets in
     its single creation request.

Ordering guarantee (SC-2): no GitHub release exists before the tag verified, the
full test suite passed, the `pypi` environment was approved and the PyPI upload
succeeded. With immutable releases a release cannot be withdrawn or given late
assets, so a tag that fails verification or tests, or whose approval is refused,
must never get one; earlier, `sbom.yml` ran on its own tag trigger and created
the release regardless. `sbom.yml` no longer has a tag trigger and never creates
or edits a release; `tests/test_release_workflows.py` pins that only
`release.yml`'s `github-release` job does.

Preconditions (verify external settings before publishing):

- PyPI trusted-publishing form configured at
  https://pypi.org/manage/account/publishing/ with
  `project=relay-shell`, `owner=rmednitzer`, `repository=relay-shell`,
  `workflow=release.yml`, `environment=pypi`.
- GitHub repo Settings -> Environments -> `pypi` exists with a required
  reviewer rule (an unauthorized push followed by a signed tag still needs
  a human approval).

#### Refresh the dependency locks

Edit the direct inputs and regenerate the affected outputs from the repository
root. Keep the command in each generated header. Renovate's
[pip-compile manager](https://docs.renovatebot.com/modules/manager/pip-compile/)
uses it to identify inputs and repeat the resolution. Use `--option=value` for
options that take a value.

```bash
uv pip compile requirements-docs.in --generate-hashes --python-version=3.12 --output-file=requirements-docs.txt
uv pip compile requirements-build.in --generate-hashes --python-version=3.14 --constraint=requirements.txt --output-file=requirements-build.txt
uv pip compile requirements-sbom.in --generate-hashes --python-version=3.14 --output-file=requirements-sbom.txt
uv pip compile requirements-bootstrap.in --generate-hashes --python-version=3.14 --output-file=requirements-bootstrap.txt
uv pip compile requirements-audit.in --generate-hashes --python-version=3.14 --constraint=requirements.txt --output-file=requirements-audit.txt
uv pip compile requirements/runtime.in --generate-hashes --python-version=3.12 --constraint=requirements.txt --output-file=requirements/runtime-py3.12.txt
uv pip compile requirements/runtime.in --generate-hashes --python-version=3.14 --constraint=requirements.txt --output-file=requirements/runtime-py3.14.txt
uv pip compile requirements/development.in --generate-hashes --python-version=3.12 --constraint=requirements.txt --constraint=requirements-build.txt --output-file=requirements/development-py3.12.txt
uv pip compile requirements/development.in --generate-hashes --python-version=3.14 --constraint=requirements.txt --constraint=requirements-build.txt --output-file=requirements/development-py3.14.txt
pytest -q tests/test_release_workflows.py   # pins shared with requirements.txt must agree
```

For documentation changes, review the artifact hashes against the package
index, then follow the [isolated build instructions](https://github.com/rmednitzer/relay-shell/blob/main/CONTRIBUTING.md#documentation-build).
Run `pip check`, `zensical build --config-file mkdocs.yml --clean --strict`
and `python -I scripts/check_docs_site.py` in the same environment. The audit job scans
the docs lock with `pip-audit --disable-pip --require-hashes --strict -r requirements-docs.txt`.
If the lock or a wheel fails verification, stop the build. Restore the last reviewed
input and lock together or correct them in the same change.

The release build and SBOM tooling locks are fetched by SHA (`gh api .../contents/<lock>?ref=$GITHUB_SHA`) from the
commit the workflow runs at, not from the release checkout, so re-running a failed release
from `main` still works for a tag that predates the lock files (a dispatch is only trusted
from `main`). A tag signed with a retired key fails verify by design; do not replay
historical tags through the publisher ([`release-trust.md`](release-trust.md)). The SBOM
spec version is pinned with `--sv 1.7` for future preparation, following
ECMA-424 second edition. The locked `cyclonedx-bom` 9.0.2 defaults to 1.6;
neither invocation relies on that default.

`sbom.yml` is split the same way: a read-only `sbom` job builds the wheel in
`.sbom-builder` using the workflow-revision build lock, then installs only the
tagged `requirements/runtime-py3.14.txt` and that wheel into `.sbom-venv`.
The hash-locked `cyclonedx-bom` runs in a separate tool venv so it cannot pollute
that runtime inventory. Historical tags without a runtime profile retain the
documented direct-constraint fallback. A separate `attest` job (OIDC +
attestations, no installs) attests the SBOM. Called from `release.yml`, the
calling job's permissions are the ceiling and the installing job still drops to
`contents: read`. A manual `workflow_dispatch` of `sbom.yml` from `main` (backfill
for an existing tag) yields the attested SBOM as a workflow artifact only.

**Before upload**, check both the [CycloneDX 1.7 JSON](https://github.com/CycloneDX/specification/blob/1.7.2/schema/bom-1.7.schema.json)
and [XML](https://github.com/CycloneDX/specification/blob/1.7.2/schema/bom-1.7.xsd)
inventories. Pip records
[local installation sources](https://packaging.python.org/en/latest/specifications/direct-url/).
The installed Relay Shell component moves to
`metadata.component` as the application root. Keep its original
`bom-ref` and verified distribution hash. The root must
occur once in each document. Check the root as well as `components`
when counting the inventory. A missing or ambiguous identity, or a
different root dependency list between formats, stops the job.

For a locked wheel install, check the direct dependencies against the
wheel's `Requires-Dist` entries on the runner. The install selects no extras.
A dependency that only a development extra requires directly can also
be installed through a runtime dependency. Keep its component and its
other links. Drop only the inactive link from the application. A missing,
incompatible or unexplained direct dependency stops the job. Historical
directory installs retain the generator's links. The check covers the
application root only. The [format review](release-trust.md#sbom-format-review-2026-12-29)
records the remaining A24-D15 consumer and content work. Qualify actual
JSON and XML importers separately: schema validation and a paired
inventory do not establish compatibility or complete BSI coverage.

The generator can copy the build directory into a distribution URL even
with `--output-reproducible`. The workflow keeps the raw files in runner
temporary storage. It compares component names and versions across formats
and checks each project wheel digest against the wheel built in the SBOM job.
It replaces the project URL with the relative wheel filename. For a historical
directory install, it omits the checkout reference. An unexpected file URL,
a remaining checkout path or a failed schema check stops the job before upload.
Rebuild from the verified source after fixing the cause. Never edit an attested
file in place. Check the published distribution's own provenance separately.

#### Offline importer and content qualification

<span class="rs-unreleased">Not in v0.8.0</span>

The [local follow-up](release-trust.md#local-importer-and-content-follow-up-2026-12-29)
records the maintained private reference build, bounded delivery profiles and
remaining adoption limits. Requalify the actual consumer build before adopting
future release SBOMs.
Use reviewed, pinned tools in a disposable offline environment without operator
credentials or private workspaces. The local reference uses CLI 0.33.1 source with
.NET 10.0.16 and an XML dependency update, labeled as a private build. Preserve
its source patch, lock, runtime configuration, advisory check and binary hashes.
It is not a new project dependency or an official upstream release.

For a qualified reader exposing the tested CycloneDX CLI interface, validate
the exact version and write conversions to new scratch files:

```bash
cyclonedx --version
cyclonedx validate --input-file candidate.cdx.json --input-format json --input-version v1_7 --fail-on-errors
cyclonedx validate --input-file candidate.cdx.xml --input-format xml --input-version v1_7 --fail-on-errors
cyclonedx convert --input-file candidate.cdx.json --input-format json --output-format xml --output-version v1_7 --output-file scratch/converted.cdx.xml
```

Validate the output too. Compare populated fields, graph nodes/edges, hashes,
license terms, creator/time fields and BSI properties. Account explicitly for
the optional schema locator and empty defaults; do not normalize away lost
populated values or duplicate entries. Check graph closure independently of
schema validation, then assess delivery scope and completeness separately.
Verify attestations against the original downloaded bytes. A converted file
does not inherit their byte-bound verification.

For delivery qualification, build new candidates without replacing release
assets. Census all regular files; check mandatory executable/archive coverage,
member hashes and actual delivered LICENSE/NOTICE bytes. Keep any adapted
source template and its MIT notice together. Record all component creators from
reviewed declarations and an actual SBOM compilation event. Reassess notices
and attribution after file or upstream changes; do not reuse an old conclusion
for changed bytes.

Check active wheel requirements against the selected lock, identify the actual
CPython profile and source build backend, and distinguish them from shipped
files. Preserve an explicit unknown dependency assertion for unqualified
helpers or dynamic programs. Complete assembly coverage and a closed declared
package graph do not establish complete host/runtime coverage. Retest a missing
file, changed hash/license/creator, omitted external dependency and unjustified
completeness as failure cases. Keep the 33-distribution inventory's original
artifact binding separate from newly generated delivery SBOMs.

#### Delivery profiles in the CI draft

This section describes the unreleased CI path.
[#353](https://github.com/rmednitzer/relay-shell/pull/353) records adoption
and hosted checks; published v0.8.0 remains unchanged.

<span class="rs-unreleased">Not in v0.8.0</span>

The [local CI draft](release-trust.md#local-ci-adoption-draft) uses the release
build artifact directly. Do not rebuild its wheel and describe the second build
as the published one. Run `tests/test_sbom_profiles.py` with the locked SBOM tool,
a clean no-extra runtime and the exact distribution directory. The dedicated
Python 3.14 CI step sets `RELAY_SBOM_TOOL_PYTHON`, `RELAY_SBOM_RUNTIME_PYTHON` and
`RELAY_SBOM_DISTRIBUTIONS`; a partial or invalid configuration must fail. Without
these variables the normal suite reports the locked-tool integration as skipped;
the dedicated step must execute it successfully.

Expect the runtime pair, two delivery pairs, two file censuses and one receipt
for an opted-in source tree. Verify all eight output digests in the receipt and
both artifact digests. Check that the signed source, release build artifact,
runtime wheel reference and receipt agree before approving publication. The
separate attestation job covers the nine new bytes; conversion cannot inherit
an older file's attestation. Keep the existing two-file historical path for
source trees that predate the helper, and never replace published v0.8.0 assets.

After a runtime lock or package-floor change, rebuild the unpublished candidate,
install that exact wheel with the matching runtime lock and regenerate all nine
outputs. Recheck declared creators, delivered notices, archive censuses, receipt
digests and active requirements. Repeat both schema checks and the qualified
reader's JSON/XML imports; retain populated-value comparisons and negative
fixtures. A previous inventory cannot qualify new package bytes. The
[2026-12-30 dependency draft](release-trust.md#dependency-qualification-draft-2026-12-30)
applies this procedure to AnyIO 4.17.0 and MCP/mcp-types 2.4.1. Keep the optional
reference reader out of CI and leave released artifacts unchanged.

The [local edge follow-up](release-trust.md#local-edge-follow-up-2026-12-30)
records raw-protocol CLI/Caddy evidence on these profiles. Keep an abrupt
transport loss distinct from an orderly TLS close notification and an explicit
legacy cancellation request. Observe child exit, cancellation audit outcome and
reuse of the execution slot; do not infer them from a client exception alone.
Use only a private test CA and loopback fixtures, retain the failed probes, and
qualify the operator's actual client separately. Such checks do not qualify
public TLS or live recovery.

If generation fails, preserve runner evidence and fix the source, metadata or
profile mismatch. Do not remove the failed assertion or mark unknown dependencies
complete. A PyPI publish now waits for this gate as well as package provenance.
Re-running a failed generation uses fresh staging; publication/release recovery
still follows the existing immutability procedure.

After publication, append the verified tag/artifact evidence to
`docs/release-trust.md` and merge it through the normal review path. Verify the
Pages deployment job for that main revision, then inspect the public overview
and release-trust page. A successful PR documentation build is not a deployment.

Per-release procedure:

```bash
# 1. Bump the version in pyproject.toml and src/relay_shell/__init__.py
#    (e.g. 0.4.0 -> 0.4.1).
# 2. Update CHANGELOG.md: rename `[Unreleased]` to `[0.4.1] - YYYY-MM-DD`
#    and start a fresh empty `[Unreleased]` block above it. Update the
#    README.md version line and the docs/index.md release version, link and
#    date (the same date as in CHANGELOG.md), and remove the "Not in vX.Y.Z"
#    labels in docs/, README.md and SECURITY.md for what the release contains.
#    Then update the other statements that name the last release:
#    - docs/getting-started.md: change the tag in the `git checkout` sentence.
#      Update or remove the note on the dependency lock.
#    - docs/deployment.md section 2: update or remove the same note.
#    - docs/index.md, "Released and unreleased": change the version in the label
#      example. Update or remove the clause on dependency fixes.
# 3. Commit + open PR + land it via the normal review path. Check the
#    resulting main commit against section 4.7, including a fresh independent
#    advisory review for that commit. Stop on missing evidence or a hold.
# 4. After the bump is on main, sign-tag from main with the SSH key listed in
#    deploy/release-signing.pub (git config gpg.format ssh; user.signingkey <that key>):
git tag -s v0.4.1 -m "Release v0.4.1"
git push origin v0.4.1
# 5. The release workflow starts. Approve the `pypi` environment when
#    GitHub asks. Watch the run; when publish turns green the wheel
#    + sdist appear at https://pypi.org/project/relay-shell/, and then
#    github-release creates the GitHub release with the SBOM assets.
#    Refusing the approval (or any failed job) leaves no GitHub release.
# 6. For findings that require publication, record the release and closing
#    PR in the table of their audit pass in BACKLOG.md. Never delete a row.
```

If the workflow fails mid-flight (e.g. PyPI is briefly down), first use
**Re-run failed jobs** on the original tag run. GitHub allows this for 30 days.
It keeps the same tag and commit, and reuses the built `dist` artifact if the
build job had succeeded. Use `workflow_dispatch` from `main` with the same tag
only if a re-run cannot work, for example when the fix needs a workflow change
(the current release only; see above for historical tags). A dispatch rebuilds
the files. Its attestations name `main` and its commit, not the tag, and the
rebuilt digests can differ. Compare them with PyPI and record the result in
[`release-trust.md`](release-trust.md). The publish step passes `skip-existing: true` to
`pypa/gh-action-pypi-publish`, so a file that already landed on PyPI is skipped
instead of failing with "file already exists" (PyPI enforces version
immutability). The same re-run creates the GitHub release if it is still missing;
an existing release is left untouched.

Yank a release from the PyPI project page; there is no yank automation because
yanks are rare and the manual click is the appropriate friction.

### Release preparation and recovery rehearsal

`release-rehearsal` runs on PRs and main with a read-only repository token
and no signing or publishing rights. Its package and recovery jobs check
the [Actions cache mode](#release-codeql-disposition-and-merge-enforcement)
immediately after checkout. `scripts/rehearse_release.py` archives the
committed source into a disposable directory and executes the named release
install/build/distribution-check and SBOM preparation/generation shell steps
verbatim. It uses Python 3.14 and the same workflow-revision tooling locks.
For the new delivery profiles (not in v0.8.0), it stages the trusted helper
and supplies the exact wheel and source archive already built, verifies their
hashes are unchanged and refuses an unexpected SBOM rebuild. It retains all
nine SBOM outputs alongside both distributions; missing or extra outputs fail
the rehearsal. Historical checkouts without delivery profiles retain the
explicit runtime JSON/XML pair.
The receipt's `bootstrap_pip` records the pip version checked in the build
and SBOM environments against the generated inventory. The receipt reports
`release_build_artifacts_reused` only for the locked wheel-install path;
historical source installs report `false`. Neither path qualifies a live deployment.
The release and CI workflows keep Hypothesis storage under the runner temporary
directory so pre-build test runs cannot add generated caches to the source
distribution. The source build also excludes the local `.hypothesis/` cache.
The normal two-profile Ubuntu/Python CI matrix runs the full test suite; the rehearsal does
not run it again. Package and actual installer/recovery rehearsals run on both
Ubuntu 24.04 and 26.04, using each host's native Python for the installed runtime. The
receipt binds source, interpreter, distribution/SBOM hashes and the restoration results. Workflow artifacts retain the receipt and outputs.

To repeat without publishing, from a committed checkout with the hashed development
profile installed, run:

```bash
python scripts/rehearse_release.py --output /tmp/relay-release-rehearsal-result
```

Choose a new output directory. The rehearsal snapshots the complete runtime venv,
removes MCP to model partial dependency replacement, requires dependency failure,
and restores the snapshot at the original absolute path. It checks every saved
file and symlink before verifying dependencies and importing the server. Venvs
are not generally relocatable. This script establishes disposable package-environment
recovery only: no service account, systemd activation, configuration, audit state,
live requests, cross-host restore or atomic installer rollback is qualified. The workflow
also runs `scripts/rehearse_install.py` and `scripts/rehearse_upgrade.py`; see
[Deployment §11a](deployment.md#11a-upgrade-recovery-qualification).
An operator must still preserve and restore deployment-specific state before
activation; failed installation must not be treated as permission to restart.

**Bootstrap drift (A14-D7).** Runner images can seed different pip versions.
An SBOM that silently omits pip or reflects the runner's seed can mislead
operators assessing the installed runtime. Both workflows fetch the bootstrap
lock by workflow commit, including when a historical checkout lacks it. Each
environment reinstalls the hashed wheel before other package installs. The
SBOM job requires one matching pip component and equal JSON and XML inventories
before upload. On a mismatch, stop before attestation, check the selected
workflow revision and rerun preparation with the corrected inputs. Never edit
the inventory to fit a pin. A historical backfill describes the environment
rebuilt today. It cannot establish what an earlier installation used.
`tests/test_release_workflows.py` checks the install order and
`tests/test_release_admission.py` checks refusal of inconsistent evidence.

Release tag admission is exercised independently using ephemeral SSH keys and
local Git remotes. Tests execute the workflow's actual resolver and verifier:
trusted signed main ancestry is accepted; unsigned/lightweight tags, foreign
signers (including a substituted checkout trust file), outside-main commits,
checkout/tag mismatch and multiline output injection are refused. SBOM generation
also refuses a component/tag version mismatch using normalized package versions;
it no longer publishes after merely warning about that identity failure. All generated
keys and tags are synthetic and local; no release tag is created by these tests.

### Release CodeQL disposition and merge enforcement

GitHub issues cache credentials separately from the repository token.
A job that runs checked-out code with cache write access could affect later
builds even when no step uses `actions/cache`. Release, SBOM and release
rehearsal each set [`cache-mode: none`](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#cache-mode).
GitHub scopes the cache token to deny reads and writes. This applies to
the reusable SBOM workflow and to its standalone dispatch. Distribution
and receipt uploads use workflow artifacts, a separate service.

Check **Set up job** for `Cache mode: none` in both Ubuntu rehearsals and
the cross-version run. Immediately after the pinned checkout, a local
JavaScript action checks `ACTIONS_CACHE_MODE` and stops the job if the
value is missing or differs from `none`. The [runner](https://github.com/actions/runner/blob/v2.338.2/src/Runner.Worker/Handlers/NodeScriptActionHandler.cs)
passes the mode to JavaScript actions. Ordinary shell steps do not receive
it. Setting the variable by hand cannot restrict the token.
If the check fails, hold
the release, verify [runner support and job overrides](https://docs.github.com/en/actions/reference/workflows-and-actions/dependency-caching#controlling-cache-access-with-cache-mode)
and repeat the rehearsal on the corrected revision. A rehearsal does
not run the signing or publication jobs. Check their setup logs separately
when reviewing an authorized release.

Review [CodeQL cache findings](https://codeql.github.com/codeql-query-help/actions/actions-cache-poisoning-poisonable-step/)
against both token scope and source admission. The
[2.27.7 query library](https://github.com/github/codeql/blob/codeql-cli/v2.27.7/actions/ql/lib/codeql/actions/security/CachePoisoningQuery.qll)
infers default-branch cache writes from the trigger, including manual
dispatch. It does not evaluate `cache-mode`. Track
[upstream support](https://github.com/github/codeql/issues/23006) and
recheck the query version when triaging reports. A clean PR scan alone
cannot establish the effective permissions of the release workflow.

The source admission path restricts dispatch to main, validates one canonical tag,
requires an annotated SSH signature against the independently fetched protected-main
signer file, binds the checked-out commit to that tag and requires main ancestry.
Within the canonical workflow, only the resulting immutable commit reaches the
build job. Real signature and negative-path fixtures test these conditions; they
do not prove that a tag-controlled workflow cannot replace its own verifier.

The independent outer control was observed through the GitHub ruleset API on
2026-10-20: `release-tag-creators` (24913638) actively restricts creation of
`refs/tags/v*` to the repository owner alone (one explicit User bypass actor).
`release-tag-integrity` (24913096) actively refuses updates and deletion of those
tags with no bypass actors. Ordinary repository writers and workflow tokens are
not release-tag creators. Thus tag-push workflow authority depends on the trusted
owner, not on self-validation of arbitrary collaborator-created tags. Main-only
dispatch instead executes the protected-main workflow and admits the selected
release commit through its verifier. These are separate trust arguments. The tag
rules do not themselves enforce main ancestry or a signature, and the fixture
tests do not establish server-side tag-rule rejection. The main-only `if:` in
`release.yml` and `sbom.yml` is read from the dispatched ref. An edited branch
can remove it, so it guards against mistakes and does not restrain a writer.
For publishing, the outer control is the `pypi` environment. Check that its
deployment policy allows only `main` and `v*` tags, and check the run's ref
before approving. Owner error/compromise or
changes to the outer rules can invalidate the tag-push argument. The owner must
verify the target and canonical workflow before creating a release tag.

The historical classification of alerts 4, 5 and 6 as false positives
concerned the **untrusted revision** path through the install, test and
build steps. Review each new report independently. Recheck cache scope,
source admission, signer custody, tag rules, dispatch guards and checkout
identity when any of them changes. Reviewed code and hashed dependencies
can still be harmful. Workflow tests cannot enforce external repository rules.

Verified through the GitHub API on 2026-12-29, the main ruleset directly requires
the two qualified Python checks, gitleaks, pip-audit, dependency review, both CodeQL
jobs, the `CodeQL` results check and release-rehearsal alongside ci-success.
The workflow checks are bound to the GitHub Actions app (15368), and the results
check to the CodeQL app (57789). Strict freshness is enabled; no bypass actor is
configured. The analysis jobs report completion separately from the required
results check. A failing CodeQL result now blocks a merge. Read new alerts and
their disposition before merging; no separate code scanning rule is configured.
The aggregate remains a convenience, not the authority for which dependencies are
required. Its `REQUIRED_CHECKS` list in `.github/workflows/ci-gate.yml` differs from
the ruleset's direct list (pinned by `tests/test_ci_gate.py`):
it also names `Build documentation`, which the ruleset requires only through
ci-success, and it omits `release-rehearsal` and `CodeQL`, which the ruleset
requires directly. The aggregate's 25-minute polling deadline does not depend on
the slowest installer rehearsal or on a separate app's result. Change either list only together with this paragraph. This prevents
an aggregate-only edit from removing required coverage; it does not make PR-edited
workflows immutable or establish independent human review. Zero required approvals and CODEOWNERS enforcement remain separate policy
choices. The owner explicitly retained the current code-owner policy on
2026-12-29 because the sole current owner cannot approve their own pull request.
Revisit independent review when another qualified owner is available.

The same API verification confirmed that the `pypi` environment permits only
the `main` branch and `v*` tags, retains the owner as required reviewer and
refuses administrator bypass. Self-review remains allowed under the existing
single-owner policy. These are repository settings, not controls enforced by an
in-tree test. Recheck the live environment and effective main rules before each
release. Restore settings only from a reviewed prior ruleset and environment
snapshot, preserving check identity, reviewer requirements and administrator
bypass policy. Reverting documentation does not revert those external settings;
removing an aggregate is not an equivalent rollback.

### Locked installation and recovery (2026-10-20)

The installer selects the existing venv interpreter, or system Python for a new
installation, probes a service-owned interpreter only as the service account,
and requires its qualified runtime lock before account/environment
changes. It builds the wheel as the service account in a disposable venv using
hash-locked build tools. It installs the pip version pinned in the hash-locked
`requirements-bootstrap.txt` in both environments. The service venv then receives the
matching runtime closure and the built wheel, and other distributions (except pip) are
removed. There is no unpinned upgrade, dependency resolution or source-build fallback. The
owned temporary builder is removed on exit. The service is not
started by installation. Interpreter/profile mismatch or absent wheels fail.

The installation remains an in-place operator procedure, not an atomic deployment.
The later failure/interruption recovery decisions in
[ADR 0014](adr/0014-seccomp-launch-and-install-recovery.md) supersede manual-only
recovery: with the service stopped, the installer snapshots managed targets and
restores them on ordinary failure or handled termination. An unresolved pending
transaction blocks new installation; use the validated `deploy/install.sh --recover`
procedure in [Deployment §11d](deployment.md#11d-recovery-after-an-interrupted-installer).
Do not bypass the pending record. Preserve the complete runtime and state recovery
set before an upgrade; OAuth/SSH/audit state is outside installer rollback, and
live-host recovery remains separately qualified. These procedures do not authorize
a service deployment.
Existing package compatibility ranges remain available to library consumers;
this installer claims only the explicitly qualified locked profiles.

Current release builds use the tagged complete development profile, constrained
against the independently selected workflow build-tool lock. Disagreement fails
rather than silently replacing hashed build tools. SBOM creation builds in a
separate locked builder and inventories only the complete runtime environment.
Historical signed tags predating profiles retain their documented direct-constraint
fallback; their old evidence is not relabeled as fully locked. A future backfill
with incompatible historical/current tooling requires explicit review.

Losses at this boundary include executing unreviewed dependency bytes and losing
a usable runtime during replacement. Unsafe actions are selecting the wrong
interpreter closure, bypassing hash/wheel checks, mixing build tools into runtime,
or restarting after partial installation. Constraints are explicit profile
selection before mutations, hashed binary-only dependency installation, separate
builder/tool environments and operator-controlled recovery before activation.
The scope remains package preparation; transport authority, audit and no-sandbox
runtime posture are unchanged. CI covers profile installation, packaging and
preflight refusal; operational restore acceptance remains deployment-specific.

---

## 7. Backlog

**Start with the open table in
[`BACKLOG.md`](https://github.com/rmednitzer/relay-shell/blob/main/BACKLOG.md).** It holds
the findings of every audit pass that are not fixed, by severity. This section keeps the
longer-term queue. Priorities: P0 blocks the next release; P1 should land in
the next milestone; P2 is good-to-have; P3 is a nice idea with no commitment. Each
subsection lists its **open** items in full, then a ledger of **closed** items. A
closed entry keeps its ID, closing PR or ADR and residual caveats; the full write-up
lives where the ledger points: [`BACKLOG.md`](https://github.com/rmednitzer/relay-shell/blob/main/BACKLOG.md)
(audit-pass register), the ADR, [`CHANGELOG.md`](https://github.com/rmednitzer/relay-shell/blob/main/CHANGELOG.md),
or the dated `audit/` pack.

Record relay implementation, client compatibility and deployment acceptance
separately. Use the official SDK for protocol behavior
([ADR 0001](adr/0001-runtime-and-sdk.md)) and qualify each supported client/proxy
profile. Proposed ADRs and conditional backlog items retain their adoption
triggers. The automatic rollback gap in A24-T3 concerns deployment recovery;
command rollback remains deferred under BRK-2.

### 7.1 Capability

Open:

- **BRK-2 (P3)**: rollback/verify pairing for the confirmation broker
  (`rollback_command` / `verify_command` / `auto_rollback`), the part of the common
  confirmation-broker pattern deferred from ADR 0009. [ADR 0010](adr/0010-rollback-verify-broker.md)
  (**Proposed**) specifies the design and the seven invariants a build must satisfy
  (chiefly: rollback/verify are themselves fully deny-list/tier-gated, never a policy
  bypass; bound into the confirmation identity; three distinct audit records;
  bounded, non-recursive loop) and **defers** it until a concrete trigger: an
  autonomous or unattended deployment, or an operator ask for operation-bound
  remediation that survives the issuing turn. In the attended case a model can
  already sequence verify/rollback itself. Move ADR 0010 to Accepted with the
  implementing PR when a trigger is real.

Closed:

| ID | What | Record |
|----|------|--------|
| F-6 (P2) | `ssh_upload` / `ssh_download` take `timeout=` (clamped to the server max; `0`, the default, disables the per-call cap) | CHANGELOG; `audit/2026-05-27-engagement.md` §8.2 |
| L1 confirmation broker (P1) | Opt-in, default-off Tier-3 confirmation (`RELAY_SHELL_CONFIRM_TIER3`, `operation_confirm`); single-use, TTL-bounded token bound to `sha256(tool \0 op_key)` (the policy text plus the full audited arguments) and to the planning client, layered after the deny/mode check, never a bypass; tool contract 21 → 22 | [ADR 0009](adr/0009-tier3-confirmation-broker.md) |
| WIN-1 | Windows targets over OpenSSH with PowerShell 7. The classifier and redactor cover common commands and credential flags. A positional password in `net user` can still appear in the audit log. See [§8b](deployment.md#windows-over-ssh) for encoding and PTY limits. | [ADR 0011](adr/0011-windows-openssh-powershell.md) |

### 7.1a 2026-10-04 audit pass (register)

Evidence: the PR descriptions of #189-#197 (no `audit/` pack was archived for this
pass; H = high, M = medium, L = low). Every finding was reproduced by running code
before it was fixed; each fix landed with paired tests that fail against the old
code. The 2026-10-14 pass is recorded in `BACKLOG.md` and `audit/2026-10-14-engagement.md`;
the 2026-12-15 pre-release pass for 0.6.0 in `BACKLOG.md` and `audit/2026-12-15-engagement.md`;
the 2026-12-24 pass in `BACKLOG.md` and `audit/2026-12-24-engagement.md`.

| ID | Finding | Status |
|----|---------|--------|
| H1 | Cancelled / disconnected calls were not audited and the command kept running | **Closed** (#190): `action=cancelled` record, process group killed, remote terminated; opt-in `RELAY_SHELL_AUDIT_INTENT` write-ahead record covers a relay crash |
| H2 | `accept-new` disabled host-key verification on every connect | **Closed** (#189): known hosts verified, a changed key refused, canonical `[host]:port` persistence, fail closed on a corrupt entry |
| H3 | SSH connection-cache key ignored `known_hosts` / `key_path` / `jump` | **Closed** (#189) |
| H4 | OAuth: no authentication step, first registrant won, corrupt `clients.json` reopened registration | **Closed** (#192): operator approval (`--auth-list` / `--auth-approve` / `--auth-reject`), fail closed on an unreadable store |
| H5 | `session_send` input audited verbatim (typed sudo passwords) | **Closed** (#191): withheld at a secret prompt; `RELAY_SHELL_AUDIT_SESSION_INPUT=hash` |
| M1 | Redaction missed quoted multi-word values, hyphenated secret flags, `curl -u`, `sshpass -p`, `docker login -p`, `openssl -pass`, URL passwords with `@` | **Closed** (#191, `PATTERNS_VERSION` 12). A URL password containing `/` is not distinguishable from a path and stays unredacted |
| M2 | Tier classifier false positives (read-only commands at Tier 3) and false negatives | **Closed** (#194, version bump to 13 in #197) |
| M3 | A command split across `session_send` calls bypassed classification | **Closed** (#194): the line being typed is classified |
| M4 | Admission scans unbounded input synchronously | **Closed** (#195): `RELAY_SHELL_MAX_INPUT` |
| M5 | Unauthenticated HTTP accepted on a non-loopback address | **Closed** (#195): refused unless `RELAY_SHELL_ALLOW_UNAUTH_NETWORK=true` |
| M6 | Transfer / forward / spawn audit records omitted the connection identity | **Closed** (#191) |
| M7 | `ssh_check` was Tier 0 for any host | **Closed** (#195): Tier 1 for hosts outside the inventory |
| M8 | OAuth tokens stored raw, files unbounded, per-request read on the event loop | **Closed** (#193): hashed at rest, purged on write, read off the loop. No in-memory cache (it would need cross-process invalidation) |
| L1, L2, L3, L5, L6, L7, L9 | Unretrieved future, lingering channel reported as timeout, raw traceback on a bad deny regex, audit docstring, UTF-8 split in `session_recv`, `.env` from the working directory, `ProxyJump none` | **Closed** (#196) |
| L4 | Seccomp launch, syscall coverage and async cleanup | **Closed in current source**: fresh-process launcher, filter v3 creat/openat2 coverage and off-loop cleanup; ADR 0014 records tests and residual listener availability limits |
| L8 | Missing transitive locks and external Renovate preset | Release and SBOM tooling were locked in 0.4.0 (A14-D7/D8). Both qualified runtime/development profiles, bootstrap and audit tools have separate locks. Renovate policy lives in this repository. SC-4 (2026-12-15) is addressed in source by the Python 3.12 docs lock, binary-only install and strict audit (§6.6). Historical signed tags retain their documented recovery path. |

**Re-examined on 2026-12-24.** Three fixes held only in part in v0.6.0 and were completed in the
same pass: H1 (`A24-R1`: over HTTP no client could cancel a call), H2 (`A24-S2`, `A24-S8`: some ways
of naming a host and some `known_hosts` entries) and H5 (`A24-S1`: input typed at an interactive
`bash` was withheld as well). HTTP clients of a protocol revision before 2026-07-28 still cannot
cancel a call in v0.7.0. `BACKLOG.md` tracks that as `A24-R9`.
[Protocol sessions](deployment.md#6a-i-cancelled-calls-and-the-write-ahead-record)
are available for older clients that send cancellation notifications.

Classification and redaction remain heuristic (ADR 0003). An unrecognised
prompt can leave sensitive input in the log unless `hash` mode is on.
The OAuth CLI and server share no lock in v0.7.0.
The local directory lock serializes changes. A busy store can refuse a
request and a rejection still replaces multiple files. [Check registration
changes](auth.md#operator-approval) and verify revocation before restoring access.

### 7.2 Quality + automation

Closed:

| ID | What | Record |
|----|------|--------|
| A14-X1 | Public environment template covers every server setting/default; SSH override, timeout and audit-verification guidance reconciled; parsed-template CI drift check | Current source |
| A14-D12 | Underlying CI dependencies are required directly by the main ruleset, independently of the PR-owned aggregate; Actions app binding and strict freshness retained | 2026-10-20 settings verification |
| A14-D14 / L8 | Complete runtime/development locks and repository-owned Renovate policy; no external project preset remains | PR #238 |
| B-022 | sshpool fault-injection tests; coverage floor 90% (baseline ~92%) | CHANGELOG |
| QUAL-1 | Observable asserts on the five seccomp termination tests (PR #89) | `BACKLOG.md` (2026-06-12) |
| REL-1 | `/metrics` tests moved from `starlette.testclient` to httpx `ASGITransport`; default suite at zero warnings (PR #92) | `BACKLOG.md` (2026-06-12) |
| QUAL-2 (P3) | `ssh_forward` raises a bounded error on a malformed spec | `BACKLOG.md` (2026-06-21) |
| FMT-1 (P3) | LEEF formatter emits the mandatory LEEF 2.0 delimiter field | `BACKLOG.md` (2026-06-21) |
| FMT-2 (info) | CEF header-field escaping (`_cef_header_escape`, PR #111); structural insurance, output bytes unchanged | `BACKLOG.md` (2026-06-21) |
| CONN-1 (P2) | `RELAY_SHELL_MAX_CONNS` (default 256) bounds the `SshPool._conns` cache with LRU eviction of unpinned entries | `BACKLOG.md` (2026-08-04); `audit/2026-08-04-engagement.md` |
| CONN-2 (P2) | `SshPool.run()` output cap is one budget shared by stdout and stderr | as CONN-1 |
| EDGE-3 (P2) | The edge Caddyfile proxies `/revoke` before the CIDR gate, so a remote OAuth client can self-revoke (RFC 7009) | as CONN-1 |
| EVID-1 (P2) | Evidence verifier orders segments by first-record `ts` and tolerates one torn trailing record (`torn_tails`), removing false failures that suppressed the off-host sync | `BACKLOG.md`; `audit/2026-08-04-backlog-followup.md` |
| PERF-4 (P2) | Single-host exec paths bound buffered output to `max_output_hard`; a later pass also capped `ssh_keyscan` and `ssh_check` (`_SSH_CHECK_PER_HOST_OUTPUT_CAP`, 4 KiB), which a remote sshd could otherwise flood even in `readonly` mode | as EVID-1 |

### 7.3 Operations + observability

Open:

- <a id="spiffe-1"></a>**SPIFFE-1 (P3)** — Qualify [SPIFFE interoperability at an opt-in gateway](deployment.md#4b-opt-in-spiffe-gateway)
  with a real workload issuer and proxy in a disposable environment. Record
  their versions, exact identity checks, rotation, outage and rollback results.
  Verify that no alternate route bypasses the gateway and that OAuth client
  attribution survives. Native support is deferred until a concrete requirement
  for workload identity inside the relay cannot be met at the edge.
- **OPS-2 (L4, P3)**: layer KEV/EPSS exploit-prioritization signal on top of the
  existing `pip-audit` gate (advisory only; `pip-audit` already fails on every advisory
  that its feed lists, see `A24-D16`). Low value for the small pinned set; revisit if it grows.

Closed:

| ID | What | Record |
|----|------|--------|
| B-014 | `RELAY_SHELL_AUDIT_FORMAT` with `jsonl` / `cef` / `leef` formatters (PR #47) | `audit/2026-05-27-engagement.md` |
| PERF-1 | Optional ordered tool audit writes. Hold an append, cancel both the writer and a waiting caller, then check order, terminal outcomes and chain continuity. Check content binding after intent in both modes. | [Deployment §6a-i](deployment.md#6a-i-cancelled-calls-and-the-write-ahead-record), `tests/test_cancellation_audit.py`, `tests/test_confirm_content_binding.py`, [original review](https://github.com/rmednitzer/relay-shell/blob/main/audit/2026-07-15-adversarial-engagement.md) |
| PERF-2 | A repeated SSH lookup checks its own connection without polling every peer. Test both sides of the next sweep deadline. A closed or idle-expired target must never be reused. An active holder must prevent idle eviction. | [Deployment §7](deployment.md#7-ssh-credential-scoping), `tests/test_sshpool_unit.py` |
| PERF-3 | Sessions discard overflow before appending and decode the retained slice directly. Check that a partial drain followed by a read larger than the cap preserves the newest bytes, counts only lost output and keeps the prompt visible to the registry after a drain. | `tests/test_sessions.py::test_session_overflow_keeps_the_unread_suffix_and_prompt` |
| AUD-1 (L2, P2) | Split disposition: **shipped** read-only `audit_tail` filters (`tool`/`tier`/`denied`); **declined** in-band chain verify (stays `--verify-audit`; the audited model must not drive verification of its own trail, ADR 0007); correlate-by-input-hash **N/A** (only output is hashed) | `BACKLOG.md` |

### 7.4 Docs and contribution

**DOC-7 · Generator migration.** Zensical reads the existing
[`mkdocs.yml` configuration](https://zensical.org/docs/compatibility/mkdocs/migration/).
The previous build required `ghp-import` and `mergedeep`, which both fell
below the OpenSSF Scorecard warning threshold on 2026-12-23. MkDocs NG
still pulled in both packages. Zensical removes both. The generator and
UI had no published scores at review time. An absent score provides no
assurance about project practices.

For a generator or UI update, verify the PyPI attestations against the
[generator](https://github.com/zensical/zensical/releases) and
[UI](https://github.com/zensical/ui/releases) release commits. Check the
native wheel's CycloneDX inventory and `Cargo.lock` against Rust advisories.
Review the UI release's `package-lock.json` for dependencies bundled into
the site and for upstream build tools. The Python audit covers neither set.
The [Disco client and worker](https://github.com/zensical/ui/tree/v0.0.46/src/assets/javascripts/components/search/client)
in UI 0.0.46 are already minified. Rebuilding the outer bundles cannot
identify their internal dependencies. Review note (2026-12-29):
[zensical/ui#359](https://github.com/zensical/ui/issues/359) is closed. The maintainer
states that Disco has no external runtime dependencies, but declined source
publication at this time. That statement is not a source or build record bound
to the two shipped files. The provenance gap remains. Reassess it when matching
source and build records become available. Verify both inputs against the shipped
files before treating their dependency inventory as complete.

The site check compares the generated JavaScript files with the SHA-256
digests in the installed UI wheel's `RECORD`. It checks the bundle and
worker URLs on every page, including the project prefix on the 404 page.
It also checks the [search index format](https://github.com/zensical/ui/blob/v0.0.46/src/assets/javascripts/components/search/schema/index.ts),
requires an entry for each guide and resolves section results to a single
rendered ID. These checks detect missing or changed output. They cannot
establish what went into the prebuilt Disco components.

Run the [site checks](https://github.com/rmednitzer/relay-shell/blob/main/CONTRIBUTING.md#documentation-build)
with a fresh lock and an offline wheel cache. Compare rendered paths,
navigation and heading IDs with the published site. Keep standard page
loads enabled. With instant navigation, the browser sometimes returned
to the top after following a bookmarked section. If a check fails, keep
the current site and restore the last reviewed build configuration,
lock input and lock together.

Closed:

| ID | What | Record |
|----|------|--------|
| DOC-7 | Switch to Zensical, preserve old bookmarks and validate local targets in the generated site. | PR #326, `scripts/check_docs_site.py` and `tests/test_release_workflows.py` |
| SC-4 | Python 3.12 builds the site from a separate hash-locked set of wheels. Renovate tracks the input and lock, and pip-audit checks the lock. | L8, §6.6 and `tests/test_release_workflows.py` |
| DOC-6 (L3, P2) | `docs/deployment.md` §3a documents host file-integrity and config-drift monitoring (etckeeper / AIDE / fail2ban / lynis) as detection compensating for the intentionally partial systemd confinement (ADR 0002) | `BACKLOG.md` |
| ENV-1 (P3) | `RELAY_SHELL_CONFIRM_TIER3` / `RELAY_SHELL_CONFIRM_TTL` added to `.env.example` (PR #129) | `BACKLOG.md` |

### 7.5 Security hardening (incremental, no posture change)

Accepted:

- **A14-A11b (residual)**: `client_secret` is stored as the SDK compares it (raw). Hashing
  it needs SDK support (none in `mcp` 2.4.0, checked 2026-12-24).

Closed:

| ID | What | Record |
|----|------|--------|
| AU-6r | Mask positional passwords and inline cookies in simple shell commands. Preserve curl destinations when an option value looks like a flag. Signature planning refuses incomplete effect scans. | Patterns versions 20 and 21, [ADR 0015](adr/0015-signed-operator-approval.md), §2.5 |
| A14-D10 | Optional per-route OAuth request limits, off by default. The operator sets the rate. Test the four SDK routes, body limits and redirect log filtering after SDK or edge changes. Per-client and cross-process limits belong at the edge. | [ADR 0023](adr/0023-oauth-request-limits.md), [deployment checks](deployment.md#public-oauth-request-limits) |
| B-025 (P3) | Native little-endian AArch64 syscall notifications in filter version 4. Verified on a live Linux arm64 guest with emulated hardware. Review an existing opt-in before upgrading. | [ADR 0006](adr/0006-seccomp-notify-audit-channel.md), [deployment](deployment.md#6b-syscall-level-audit-channel-optional) |
| B-021 (P3) | Opt-in syscall auditing defaults to off. Requires `CAP_SYS_ADMIN`, never sets `no_new_privs` and depends on a live listener. | [ADR 0006](adr/0006-seccomp-notify-audit-channel.md) |
| B-024 (P3) | `prctl` notified for privilege-relevant options only (`PRCTL_NOTIFIED_OPTIONS`); `SECCOMP_FILTER_VERSION` 2 | ADR 0006 |
| B-026 (P3) | Local PTY sessions adopt the per-call monitor (lifetime follows the session; the cap bounds events per session). Correction 2026-10-14 (A14-RS): asyncssh honours `ProxyCommand` and `Match exec` from the operator's `ssh_config`, which start a local process this channel does not observe; the caller-supplied host, user and jump values that reach those tokens are validated (§3.2, `sshpool.py`) | ADR 0006; CHANGELOG |
| B-023 (P2) | Opt-in tamper-evident audit hash chain (`RELAY_SHELL_AUDIT_CHAIN`) with `relay-shell --verify-audit`; closes the in-record integrity gap G-1 | [ADR 0007](adr/0007-audit-hash-chain.md) |
| SEC-1 (P3) | `ssh_keyscan` targets reach `RELAY_SHELL_POLICY_DENY` (PR #89), closing the one gap in the R-002 policy-text contract. Accepted tradeoff: the same text feeds the classifier, so a host name with a destructive word can over-classify (bites only `guarded`; `RELAY_SHELL_POLICY_ALLOW` is the escape hatch) | `BACKLOG.md` (2026-06-12) |
| TOOL-1 + TOOL-3 (P3) | gitleaks scan (`.gitleaks.toml` allowlists five rules, each scoped to the synthetic fixtures in `tests/*.py`, A14-D12; `.github/workflows/gitleaks.yml` on push, PR and daily), PRs #89/#90; also closes the P1-2 gate from `audit/2026-06-01-engagement.md` §7.2 | `BACKLOG.md` (2026-06-12) |
| SEC-2 (P3) | `dependency-review` runs with no checkout and no persisted token (PR #91) | `BACKLOG.md` (2026-06-12) |
| F-G2 | Branch protection on `main` resolved 2026-06-12 via the `main-protection` ruleset, including `required_signatures` (closing P2-3) and the four checks required at that time. *Historical row*: the current required-check set (ci-success plus the checks it names) is the 2026-10-20 ruleset observation in [Release CodeQL disposition and merge enforcement](#release-codeql-disposition-and-merge-enforcement); re-verify it with `GET /repos/rmednitzer/relay-shell/rules/branches/main` | `BACKLOG.md` |
| 2026-06-21 full pass | SEC-3, TOOL-4, SEC-4, SEC-6, SEC-7, SEC-8, CI-1, CI-2 closed. **SEC-5** (`/metrics` auth) accepted as designed by operator decision (default `127.0.0.1` plus the Caddy firewall). Info-only CI-3 / DOC-5 were closed later (#113, #116) | `BACKLOG.md` (2026-06-21); `audit/2026-06-21-engagement.md` |
| 2026-06-21 adversarial pass | RED-1 and AUTH-1 (HIGH), POL-1 and RED-2 (MED), DOC-1, DOC-2 closed in the engagement PR (`PATTERNS_VERSION` 5 → 6); the MEDIUM/LOW deferrals (AUTH-2, SSH-1/2/3, SSRF-1, RED-3/4/5, CFG-1, OBS-1, DEP-1/2, EDGE-1/2) closed in follow-ups. No P0/critical, no remote unauthenticated RCE, no auth bypass without a secret | `BACKLOG.md` (2026-06-21 adversarial); `audit/2026-06-21-adversarial-engagement.md` |

---

## 8. Documentation conventions

The per-file cross-checks that keep the Markdown consistent with the code. Label
numbers (8.9, 8.12a, 8.18, 8.20, 8.21, 8.23) are kept because ADRs and the changelog
cite them.

- **Capability tables.** The tool set in `README.md`, `docs/tools.md`, the server
  `_INSTRUCTIONS` and `tests/test_server.py::_EXPECTED` must agree (pinned by tests).
  Each tool's default-tier note must match `policy.py`; each "Tests:" line must name a
  file under `tests/`. The README status line must name the real version, qualified
  Python minors, transports and MCP SDK range. Dated validation evidence belongs
  in ADR 0005 and the frozen engagement reports, not an undated status claim.
- **Settings.** An added or removed `RELAY_SHELL_*` setting changes `Settings`,
  `.env.example` and `docs/deployment.md` together; `auth_*` settings also change
  `docs/auth.md` and `SECURITY.md`. The OAuth state files are `clients.json`,
  `approvals.json`, `codes.json`, `tokens.json`; list all four wherever state is described.
- **`SECURITY.md`.** Check the supported-versions statement each release.
- **Unreleased features.** The site is built from `main`. Where a guide describes something no
  release contains yet, add `<span class="rs-unreleased">Not in vX.Y.Z</span>` with the version
  in `pyproject.toml`. In `SECURITY.md` and `README.md` write "not in vX.Y.Z". Remove the label
  in the release that ships it (§4.7).
- **`CHANGELOG.md`.** Keep-a-Changelog; one block per category per release; cut
  `[Unreleased]` at release time.
- **8.9 ADR 0001 pin movement.** When `mcp` or `asyncssh` is bumped, add a one-line
  Consequences entry to ADR 0001 and sync the README compatibility matrix and
  `docs/architecture.md`.
- **8.12a ADR 0005 validation record.** Append a dated outcome paragraph and findings
  table per validation pass (file + line of each drift, the resolving PR); never overwrite
  an earlier date; refresh the ADR index subject.
- **8.18 ADR index.** `docs/adr/README.md` lists every ADR (number, title, status, date,
  one-line subject) and the next free number; a superseded ADR carries a `Superseded by`
  line.
- **8.20 Engagement packs.** `audit/<date>-engagement.md` is a frozen point-in-time
  record: never retro-edit a landed pack; add a new one per engagement; every fixed
  finding names its closing PR; findings left open reappear in the next pack. The one
  exception is a privacy redaction (names or details of private systems), marked in
  the pack with its date; findings, dispositions and evidence stay as they were.
- **8.21 `BACKLOG.md`.** The register of audit-pass deferrals. Add a row per deferred
  finding; close rows by naming the PR, never delete them. A row in the open table moves to
  the closed table of its pass when it is closed. Longer-term queue items live in §7 here.
- **8.23 Docs site.** Add each guide to `nav` in `mkdocs.yml` and to
  `docs/index.md`, with a one-line `description` in its front matter. Keep previous
  section IDs when headings change. Styles live in `docs/stylesheets/site.css`; the site
  check refuses any script besides the theme's bundle. The
  [repository partial](https://github.com/rmednitzer/relay-shell/blob/main/docs/.overrides/partials/source.html)
  keeps the link without fetching GitHub statistics on page load.
  Strict mode can miss broken navigation entries and download links.
  `scripts/check_docs_site.py` checks the generated HTML, JavaScript and
  [search index](#74-docs-and-contribution) before `docs.yml` can upload to Pages. Repeat the
  [browser checks](https://github.com/rmednitzer/relay-shell/blob/main/CONTRIBUTING.md#documentation-build)
  after theme changes because scripts can initiate requests even when every
  asset in the HTML is local.
- **Mirrored checklists.** If §3.1 or §3.3 of this runbook changes, mirror it in
  `CONTRIBUTING.md` and `.github/PULL_REQUEST_TEMPLATE.md`. The local loop in
  `CONTRIBUTING.md` must match §4.1.

---

## 9. Appendix - useful one-liners

```bash
# Local loop after the locked installation in §4.1.
ruff check . && ruff format --check . && mypy && pytest -ra

# Inspect field names without printing arguments from an authorized JSONL copy.
jq -nc 'first(inputs | keys)' "${AUDIT:?set AUDIT to the file to inspect}"

# Check the documented example edge values without installing or starting Caddy.
RELAY_SHELL_EDGE_DOMAIN=relay.example.org RELAY_SHELL_EDGE_ACME_EMAIL=admin@example.org \
  RELAY_SHELL_EDGE_VALIDATE_ONLY=1 bash deploy/install-edge.sh
```

Use §2.2 for the catalog and §2.6 for runtime settings. Do not print entire
environments, paths, request arguments or response bodies into shared logs.

## 10. OAuth resource binding migration

Bearer/resource validation is enabled explicitly. New authorization codes, access tokens and refresh tokens preserve the configured resource; code/refresh exchange uses the stored grant, never caller-supplied scopes or audience. The token endpoint also rejects explicit foreign or duplicate resource parameters, because the SDK token handler does not pass that field to the provider. Missing request parameters select this server's sole configured resource; missing stored bindings fail closed.

`RELAY_SHELL_AUTH_RESOURCE_URL` can name a separate public MCP resource. Empty preserves the existing issuer-based resource identifier so discovery identifiers do not silently change during upgrade. New deployments should set the exact public MCP endpoint. There is no automatic grandfathering or timed fail-open mode.

Existing local opaque grants are reauthorized: a grant without a stored resource binding fails closed, and a client signs in again. The offline rebind script (`scripts/bind-legacy-oauth.py`) was removed on 2026-10-14 (A14-A5): it could not bind records once the current version had started, because tokens are hashed and the `token` field is dropped, and the migration window it served is over. The last version that shipped it is in the git history. Never upload token stores or backups to source control.

Deploy from an independently supervised transaction with the previous complete runtime retained and an automatic rollback deadline. Synthetic registration/PKCE/refresh/wrong-resource tests precede cutover; verify an actual existing connector afterwards before cancelling rollback. A rollback selects the prior runtime but must not restore token-store snapshots over newer grants or audit records. Additive resource fields are ignored by the previous runtime. Do not change issuer/resource identifiers at the same time as this migration.
