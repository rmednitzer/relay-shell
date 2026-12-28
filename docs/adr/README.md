---
description: "All architecture decision records with status, date and subject."
---

# Architecture Decision Records

These decisions shape the trust boundary, the runtime, and the
operator-facing posture of `relay-shell`. Read them in order the first time;
revisit one when its subject area changes.

Following [Michael Nygard's ADR format](https://cognitect.com/blog/2011/11/15/documenting-architecture-decisions),
each record explains the context, decision and consequences. Put `Status`
and `Date` at the top. See [How to write one](#how-to-write-one) for the
full procedure.

| Status      | Meaning                                                  |
|-------------|----------------------------------------------------------|
| Proposed    | Drafted, not yet adopted.                                |
| Accepted    | Adopted; the codebase reflects the decision.             |
| Superseded  | Replaced by a later ADR; see `Superseded by` line.       |
| Deprecated  | No longer applicable; kept for history.                  |

## By subject

The site navigation uses the same groups.

| Area | Decisions |
|------|-----------|
| Posture and foundations | [0001](0001-runtime-and-sdk.md) runtime and SDK, [0002](0002-no-sandbox-full-access.md) unsandboxed, full-access posture, [0005](0005-codebase-validation.md) codebase validation, [0013](0013-open-by-default-with-unsafe-notices.md) open by default, with unsafe notices |
| Tiers and confirmation | [0003](0003-tiered-authority.md) tiered authority, [0009](0009-tier3-confirmation-broker.md) confirmation broker, [0010](0010-rollback-verify-broker.md) rollback and verify (proposed), [0015](0015-signed-operator-approval.md) signed operator approval, [0020](0020-confirmation-content-binding.md) confirmation content binding, [0022](0022-classifier-modern-surface.md) control planes, HTTP APIs and hidden code |
| Audit | [0006](0006-seccomp-notify-audit-channel.md) syscall audit channel, [0007](0007-audit-hash-chain.md) audit hash chain, [0014](0014-seccomp-launch-and-install-recovery.md) fresh-process syscall auditing, [0019](0019-shared-audit-chain.md) shared audit chain |
| Calls and sessions | [0012](0012-cancel-safe-session-teardown.md) cancel-safe session teardown, [0016](0016-protocol-error-flag.md) `isError` flag, [0017](0017-bounded-execution-lane.md) bounded execution lane, [0018](0018-failure-output-and-unknown-outcomes.md) failure output and unknown outcomes |
| Edge, targets and operations | [0004](0004-edge-tls-automation.md) automated TLS, [0008](0008-operating-guidance-prompt.md) operating-guidance prompt, [0011](0011-windows-openssh-powershell.md) Windows targets, [0021](0021-readiness-and-call-latency.md) readiness and latency, [0023](0023-oauth-request-limits.md) OAuth request limits, [0024](0024-first-contact-host-identity.md) host identity on first contact |

## Index

<div class="rs-records" markdown>

| ADR | Title | Status | Date | Subject |
|-----|-------|--------|------|---------|
| [0001](0001-runtime-and-sdk.md) | Runtime, SDK, and SSH library | Accepted | 2026-05-19 | Why Python 3.12+ with the official `mcp` SDK and `asyncssh`, with the alternatives that were rejected (the TypeScript SDK, shelling out to system `ssh`, `paramiko`). Pin movements are listed in the ADR. |
| [0002](0002-no-sandbox-full-access.md) | Unsandboxed, full-access posture | Accepted | 2026-05-19 | Why the executor runs without a meaningful internal sandbox: the project exists to give an MCP client real administrative power, so the safety story is compensating controls (audit, tier policy, redaction, bounds, deployment discipline). 2026-10-06 clarification: the full-root execution contract for host-administrator deployments. 2026-10-14 addendum: the caller is told what is unsafe (ADR 0013). |
| [0003](0003-tiered-authority.md) | Tiered authority | Accepted | 2026-05-19 | The four-tier classification (read-only / reversible / stateful / irreversible) plus `open` / `guarded` / `readonly` admission modes that consume it. The deny list is enforced first in every mode. 2026-10-14 update (A14-C9, `PATTERNS_VERSION` 16): classifier tuning, both directions, still heuristic. 2026-11-02: equivalent scan gates (`PATTERNS_VERSION` 17). Amended by ADR 0011 (PowerShell patterns), ADR 0013 (notices) and ADR 0022 (control planes, HTTP APIs, opaque floor; `PATTERNS_VERSION` 18). 2026-12-15: audit corrections (`PATTERNS_VERSION` 19): linear assignment scan, `rm` flag order, `su`/`run0`/`runuser` privilege. 2026-12-24: continued lines (`PATTERNS_VERSION` 22, ADR 0022). |
| [0004](0004-edge-tls-automation.md) | Automated TLS at the edge | Accepted | 2026-05-20 | Why `deploy/install-edge.sh` provisions Caddy + ACME (Let's Encrypt) for the HTTP transport, and why certbot+cron and native TLS in the Python service were rejected. The installer now keeps the values in `/etc/relay-shell/relay-shell-edge.env`. |
| [0005](0005-codebase-validation.md) | Codebase validation against known-good sources | Accepted | 2026-05-24 | See the [2026-12-24 review](0005-codebase-validation.md#validation-outcome-2026-12-24) and the [2026-12-28 follow-up](0005-codebase-validation.md#validation-outcome-2026-12-28) on upgrade guidance, aliases, listener availability and advisory coverage. |
| [0006](0006-seccomp-notify-audit-channel.md) | Syscall-level audit channel via seccomp-bpf notification mode | Accepted (Proposed 2026-05-24) | 2026-06-02 | An audit-only seccomp-bpf channel (the kernel waits for CONTINUE) that closes the audit gap on the child side of `asyncio.create_subprocess_*` without re-introducing a sandbox. Shipped in `src/relay_shell/seccomp.py` (pure `ctypes`, no new deps): opt-in via `RELAY_SHELL_SECCOMP_NOTIFY` (default off), `CAP_SYS_ADMIN`-gated so set-uid/`sudo` posture is preserved, native little-endian `x86_64` or `aarch64` on Linux ≥ 5.5, additive `syscall_notify` / `syscall_notify_overflow` audit lines (extend the ADR 0007 chain) plus two bounded `/metrics` counters. Proposed 2026-05-24; accepted with the implementing PR (runbook §7.5 B-021). Follow-ups landed 2026-06-09 (filter version 2): `prctl` notified for privilege-relevant options via an eq-any predicate (B-024) and coverage extended to local PTY sessions, whose transport adopts the monitor for the session lifetime (B-026). 2026-10-14 correction (A14-R4): a closed listener makes the kernel fail notified syscalls with `ENOSYS`, not allow them, so a stopped monitor now hands its listener to a detached server that keeps answering CONTINUE while a backgrounded process still holds the filter. Amended by ADR 0014 (fresh-process launcher, filter version 3). B-025 added the native AArch64 table in filter version 4. The 2026-12-28 note covers filter 5 and handoff during a stalled audit write. |
| [0007](0007-audit-hash-chain.md) | Tamper-evident audit log via per-record hash chaining | Accepted | 2026-06-01 | An opt-in (`RELAY_SHELL_AUDIT_CHAIN`, default off), additive per-record hash chain (`seq`/`prev`/`chain`) that makes edits, insertions, reorders, and interior deletions of the on-disk audit log detectable by recomputation; the fail-closed `relay-shell --verify-audit` also rejects a missing / empty / head-truncated log by default (`--segment` for a rotation segment; tail-truncation needs the off-host copy), closing the integrity gap left by `chattr +a` + off-host shipping against the ADR 0002 residual-risk attacker. `jsonl` only; a CLI verb, not an MCP tool. Amended by ADR 0019 (several relay processes share one chain). |
| [0008](0008-operating-guidance-prompt.md) | Operating-guidance MCP prompt, audited like a resource read | Accepted | 2026-06-08 | Adds one MCP prompt (`operating_guide`) as the canonical home for detailed "when to use which tool" guidance (one-shot vs PTY session, the spawn+`session_*` workflow, fleet/transfer entry points), beyond the concise `instructions` string and per-tool descriptions. A fetch is a model-context pull, so it is audited (tier 0, stable `tool="prompt:<name>"`) and bounded by the same `max_output` cap, bypassing `Relay.run` as resource reads do; `prompts/list` returns metadata only and does not audit. No audit-record-shape change, only a new `prompt:` `tool` namespace alongside `resource:` / `syscall_notify`. |
| [0009](0009-tier3-confirmation-broker.md) | Opt-in two-step confirmation broker for Tier-3 operations | Accepted | 2026-07-15 | Adapts a plan → authorize → execute broker into `Relay.run`: an opt-in (`RELAY_SHELL_CONFIRM_TIER3`, default off), additive gate that makes a Tier-3 (IRREVERSIBLE) call return a single-use, TTL-bounded token instead of running, requiring an `operation_confirm(token)` arm step then a re-issue of the exact same call to execute. Bound to the exact operation, `sha256(tool \0 op_key)` where `op_key` is the policy text plus the full audited argument set (target and connection identity; transfers, forwards and `ssh_spawn` carry `user`/`port`/`key_path`/`jump` since 0.4.0), so the central gate covers every present/future Tier-3 tool with no per-wrapper param; layered *after* the deny list + mode check (never a bypass); audited `confirm_plan` / `confirm_execute` via a new optional `action` field (default-off byte-identical). Adds one tool (`operation_confirm`, 21 → 22) and `src/relay_shell/broker.py`. Rollback/verify-command pairing deferred to ADR 0010. 2026-10-14 follow-up (A14-C10b): tokens are also bound to the planning OAuth `client_id`, so a second client cannot arm or consume another client's token (STPA trace in the ADR). Amended by ADR 0015 (signed operator approval) and ADR 0020 (local-file content binding). |
| [0010](0010-rollback-verify-broker.md) | Rollback / verify pairing for the confirmation broker (BRK-2) | Proposed | 2026-07-15 | The other half of the broker pattern deferred from ADR 0009: pairing a Tier-3 op with a bound `verify_command` / `rollback_command` and auto-rollback on verify failure. **Decision: defer.** Specifies the design and the seven invariants any build must satisfy (chiefly: rollback/verify are themselves fully deny-list/tier-gated, never a policy-bypass channel; bound into the confirmation identity; three distinct audit records; bounded non-recursive loop), plus the concrete triggers (an autonomous/unattended deployment; operator-requested operation-bound remediation) that would move it to Accepted. Marginal value over a model sequencing verify/rollback itself is low until a trigger is real; no code. 2026-12-14 note: still deferred, not obsolete; ADRs 0015, 0017, 0018 and 0020 bear on any build. |
| [0011](0011-windows-openssh-powershell.md) | Windows targets via OpenSSH + PowerShell 7 | Accepted | 2026-07-15 | Adopts Windows-over-OpenSSH-with-`pwsh` as a first-class target class. Execution + SFTP already work (asyncssh passes the raw command to the remote's own shell, no POSIX wrapping); the gap was that the tier classifier (`patterns.py`) was POSIX-only, so pwsh destructive cmdlets (`Remove-Item -Recurse -Force`, `Clear-Disk`, `Stop-Computer`, `Remove-Service`, …) under-classified as Tier 1 and escaped `guarded`/`readonly` mode and the ADR 0009 broker. Increments A (pwsh-aware Tier-2/3 + priv-esc patterns; same anchoring/ReDoS discipline, POSIX byte-identical, `PATTERNS_VERSION` 9→10, paired FP tests) + B (docs §8b) landed with this ADR; increment C (PowerShell `-Credential`/`-AsPlainText` redaction, `PATTERNS_VERSION` 10→11) landed later; encoding/PTY (D/E) are documented caveats (pwsh is UTF-8). No translation layer, no new transport/tool. Classification stays heuristic. Tracked as WIN-1. |
| [0012](0012-cancel-safe-session-teardown.md) | Cancel-safe session teardown | Accepted | 2026-10-14 | Sessions removed from the registry (`close`, idle sweep, `shutdown`) are torn down by their own shielded, concurrent task, and `LocalPtyTransport.aclose` SIGKILLs on cancel, so a cancelled caller can no longer strand a live child, PTY fd or monitor thread. Since 0.4.0 a close sends SIGTERM, SIGHUP after 0.5 s (interactive shells ignore SIGTERM; closing one went from 5.01 s to 0.50 s) and SIGKILL at 5 s, and also kills what is left of the session's process group once the leader has exited. Carries the STPA trace (losses, hazards, constraints, UCAs, causal scenarios, tests). Amended 2026-12-24: every SSH channel is closed when its session or call ends, and a connection on which the server opens no more channels is replaced. Residuals: a child that leaves the process group, loop shutdown mid-teardown, a remote program that outlives its closed channel. |
| [0013](0013-open-by-default-with-unsafe-notices.md) | Open by default, with notices about what is unsafe | Accepted | 2026-10-14 | The default policy admits every command (pinned by tests); the caller is told, in a trailing `[NOTICE ...]` line, when an admitted call ran as Tier 2/3 or with host-key verification off, and `server_info` reports the permissive settings. Audit records are unchanged. Carries the STPA trace. Residual: the classifier is a heuristic, and a command without a notice is not thereby safe. |
| [0014](0014-seccomp-launch-and-install-recovery.md) | Fresh-process syscall auditing and installer recovery qualification | Accepted | 2026-10-20 | A separate launcher installs the optional filter. The 2026-12-27 refinements cover controlling terminals with or without the filter and recovery before publishing an installer transaction. |
| [0015](0015-signed-operator-approval.md) | Operator approval of Tier-3 confirmations with SSH signatures | Accepted | 2026-11-23 | With `RELAY_SHELL_CONFIRM_APPROVAL=signature`, an allowed operator key outside the relay must sign the server-issued challenge to arm a token. The relay refuses a plan if it cannot scan and display the complete redacted operation. Includes the 2026-12-23 amendment on positional credentials and scan limits. Amended 2026-12-24: what the log and the signed line show of session input and of a command next to a masked value, how much of that input is checked, and that texts for one session are sent one after the other. |
| [0016](0016-protocol-error-flag.md) | Failed calls carry the MCP `isError` flag | Accepted | 2026-12-14 | A refused, confirmation-pending, failed or timed-out call sets `isError: true` on its result; the text, structured content, audit record and metrics are unchanged. A completed call never does, whatever its exit status. The flag does not mean "no effect" (STPA trace in the ADR). |
| [0017](0017-bounded-execution-lane.md) | Bounded execution lane, with control tools that never wait | Accepted | 2026-12-14 | At most `RELAY_SHELL_MAX_CONCURRENT_CALLS` (32) run-to-completion calls run at once; more wait in FIFO order after every policy and confirmation gate, up to `RELAY_SHELL_MAX_QUEUED_CALLS` (64) waiters, past which a call is refused `queue_full` without running. Session, listing, diagnostic and confirmation tools are outside the lane, so the operator can always inspect and stop work. A call cancelled while waiting is audited `cancelled_queued` (never started). Amended 2026-12-24: closing the HTTP connection cancels a call for clients of protocol revision 2026-07-28. Carries the STPA trace. |
| [0018](0018-failure-output-and-unknown-outcomes.md) | Failed calls keep the end of their output; lost SSH outcomes are named | Accepted | 2026-12-14 | A failed call or non-zero exit keeps a bounded tail of its output (head + tail marker), a timeout returns what was printed, the executors keep a rolling tail while capturing, and an SSH connection lost after the command was requested is reported as `OutcomeUnknownError` instead of a plain error or `UNREACHABLE`. Success output is unchanged. |
| [0019](0019-shared-audit-chain.md) | Several relay processes can share one chained audit log | Accepted | 2026-12-14 | With `RELAY_SHELL_AUDIT_CHAIN=true`, chained writers serialize on an advisory `flock` of `.<log name>.lock` and continue from the log's tail when another process appended, so the processes stdio clients start no longer fork the chain. Unchained logs are unchanged; `server_info.audit.chain_lock` reports the lock. |
| [0020](0020-confirmation-content-binding.md) | Tier-3 confirmations bind the local files a command runs or reads | Accepted | 2026-12-14 | Under the opt-in broker, the scripts, `source` files, programs run by path and `dd if=` inputs a Tier-3 command names are hashed into the token's operation key, listed in the plan and the signed challenge (unbound references with the reason), re-checked before the call runs (`confirm_stale` on change) and recorded in a `content` audit field. Broker off: unchanged. Amended 2026-12-24: the scan follows the lexical rules of the shell, and the plan says when it did not read the command in full (A24-C1). |
| [0021](0021-readiness-and-call-latency.md) | Readiness endpoint and call-latency metrics | Accepted | 2026-12-14 | HTTP `GET /healthz` (liveness) and `GET /readyz` (200/503; audit not degraded, OAuth state directory usable; booleans only, never refuses calls), `healthcheck.sh --ready`, `relay_app_ready` in the host collector, call-duration and execution-wait histograms, and timeouts counted as `outcome="error"`. |
| [0022](0022-classifier-modern-surface.md) | Control planes, HTTP APIs and code the classifier cannot see | Accepted | 2026-12-14 | Patterns version 18: delete-family verbs after cloud and platform CLIs, `kubectl delete` of namespaces/volumes/CRDs/nodes and HTTP `DELETE` are Tier 3; create/update verbs and HTTP writes are Tier 2. A command whose effect its text does not show (inline code, `eval`, computed command name, piped program, unread script) is raised to `RELAY_SHELL_POLICY_OPAQUE_TIER` (default 2); local scripts are read (bounded) and classified. `open` refuses nothing new. 2026-12-15 (`PATTERNS_VERSION` 19): IaC/SQL/git/rsync deletes, read-subcommand and name-option exemptions; HTTP rules stay unanchored (no tier lower than v18). Amended 2026-12-24 (`PATTERNS_VERSION` 22): the patterns see the logical lines of the shell, in every script that is read too. |
| [0023](0023-oauth-request-limits.md) | Optional request limits on OAuth endpoints | Accepted | 2026-12-24 | Separate rolling one-minute limits for registration, authorization, exchange and revocation. Off by default. A caller can exhaust one route for all clients of a server. The later notes cover pending registrations, store recovery, callback checks and issuer handling. |
| [0024](0024-first-contact-host-identity.md) | `accept-new` judges a host by the name that asyncssh verifies | Accepted | 2026-12-24 | One reading of `known_hosts` decides both the verification and whether a host is new, under the name and port that asyncssh resolves from `ssh_config`. An entry that v0.6.0 recorded still counts. The relay passes on the `HostKeyAlias` of an alias, as asyncssh's own reader finds it. The first contact itself is still trusted. The 2026-12-27 update covers user-prefixed aliases, identity selection and jump hosts. |

</div>

## When to write an ADR

Any of the following needs an ADR before code lands:

- A new transport (e.g. unix-socket alongside `stdio` / `streamable-http`).
- A new auth provider (e.g. JWT static-keys alongside the file-backed OAuth 2.1).
- A change to the audit-record shape or to the no-sandbox posture.
- A new policy category (not just another verb in the existing
  `TIER2_PATTERN` / `TIER3_PATTERN`; see `docs/runbook.md` §6.4).

Routine additions (a new tool, a new redaction pattern, a tightened test)
do not need an ADR; they go through the normal review loop. The runbook §6 has
recipes per case.

## How to write one

1. Number sequentially. Next free number is **0025**. Add the record to the index,
   to its subject group above and to the same group in `mkdocs.yml`.
2. Filename pattern: `NNNN-short-slug.md`.
3. Required header:

    ```
    # ADR NNNN: <Title>

    - Status: Accepted
    - Date: YYYY-MM-DD
    ```

    The status may carry its history in parentheses (ADR 0006:
    `Accepted (Proposed 2026-05-24)`).

4. Sections: `Context`, `Decision`, `Consequences`, and the alternatives
   (`Rejected alternatives`, `Alternatives considered`, or `Rejected` in the early ADRs).
   A decision that moves authority, admission or the audit record carries an STPA
   section (as ADRs 0012-0024 do). A decision implemented in the same PR may close with a
   dated `Validation outcome`.
5. Do not rewrite a decision. A later change is recorded as a dated section at the end
   and as one short line under `Date`:
   `- Amended by ADR NNNN (YYYY-MM-DD): ...` for a later ADR that changes or extends it,
   `- See also ADR NNNN ...` for one that builds on it, and `- Note (YYYY-MM-DD): ...`
   for a renamed or moved code reference. The date is the later ADR's date, or the
   note's. A replaced ADR gets `Status: Superseded` and a `Superseded by` line.
6. Cite an ADR by its number (`ADR 0009`) in code and docs; the number is the
   canonical handle. In Markdown, link the number to the file.

## Cross-references

- `docs/architecture.md` - request lifecycle, module table, and how
  the ADRs map onto the runtime.
- `docs/runbook.md` §6 - extension recipes that may require an ADR
  before code lands.
- `SECURITY.md` - the threat model and how ADRs 0002 / 0003 constrain it.
