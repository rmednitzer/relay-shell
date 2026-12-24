---
title: Overview
---

# relay-shell documentation

A [Model Context Protocol](https://modelcontextprotocol.io) server for **complete shell and
SSH operation**: local commands and scripts, interactive PTY sessions, fleet operation over
SSH, SFTP transfers and port forwards. Current release: **[v0.6.0](https://github.com/rmednitzer/relay-shell/releases/tag/v0.6.0)** (2026-12-15).

**Full host administration is intentional.** The reference service runs under
a dedicated account and uses host-authorized `sudo` for root operations.
The installer grants no additional privileges. The default policy is `open`
and there is no internal sandbox. Treat access to an administrator relay as
root access. A narrower account, command restrictions and confirmation are
operator choices. Start with the [deployment guide](deployment.md) and
[verify effective access](deployment.md#3-systemd) from the client.

- **Per-call audit:** one JSON line with the redacted arguments, the output's SHA-256
  and length (never its body), the exit code, the client and the assessed tier; an optional
  hash chain makes the log tamper-evident, and several relay processes can share one chained
  log ([ADR 0019](adr/0019-shared-audit-chain.md)).
- **Risk notices:** an admitted Tier 2 (changes state) or Tier 3 (irreversible)
  call, or an SSH call with host-key checking off, ends with a `[NOTICE ...]` line, and
  `server_info.warnings` lists the permissive settings in effect. The tier comes from a regex
  heuristic, and a command whose effect its text does not show counts as at least Tier 2
  ([ADR 0022](adr/0022-classifier-modern-surface.md)): a call without a notice is not
  thereby safe.
- **Refusal is opt-in:** `guarded` and `readonly` modes, a deny list and a Tier-3
  confirmation step are available and all off by default. The confirmation can require the
  operator's SSH signature ([ADR 0015](adr/0015-signed-operator-approval.md)), and it binds
  the content of the local files the command runs or reads, so a file changed after approval
  needs a new one ([ADR 0020](adr/0020-confirmation-content-binding.md)).
- **Clear failures:** a refused, timed-out or failed call is returned with the MCP `isError`
  flag ([ADR 0016](adr/0016-protocol-error-flag.md)); a failed command's output keeps its
  last lines, where the cause usually is, and an SSH connection lost mid-command is reported
  as an unknown outcome rather than a failure
  ([ADR 0018](adr/0018-failure-output-and-unknown-outcomes.md)).
- **Resource bounds:** input and output caps, session and forward limits, a cap on
  concurrently running one-shot calls (further calls wait, up to a bounded queue past which
  a call is refused without running) and one-shot command timeouts. Persistent sessions have no maximum lifetime; SFTP transfers default to
  no per-call deadline. The SSH connection cache can exceed its cap briefly when every cached
  connection is in use. See the [resource model](architecture.md#concurrency-and-resource-model)
  and [ADR 0017](adr/0017-bounded-execution-lane.md).
- **Observability:** over HTTP, `/metrics` serves Prometheus counters, gauges and
  call-latency histograms, and `/healthz` / `/readyz` answer liveness and readiness; a relay
  whose audit sink degraded answers 503 on `/readyz` but keeps running calls
  ([ADR 0021](adr/0021-readiness-and-call-latency.md)).

Audit records describe completed, denied and cancelled calls; a process crash can leave an
execution without a completion record, and opt-in `RELAY_SHELL_AUDIT_INTENT=true` writes an
intent record before each execution. A failing audit sink marks the relay degraded while calls
continue. The hash chain is keyless and cannot stop a writer from recomputing it; integrity
needs independently retained [off-host evidence](audit-shipper.md).

This site is generated from the
[`docs/`](https://github.com/rmednitzer/relay-shell/tree/main/docs) folder. For
the project overview and install steps see the
[README](https://github.com/rmednitzer/relay-shell#readme); for the threat model
and supported versions see
[`SECURITY.md`](https://github.com/rmednitzer/relay-shell/blob/main/SECURITY.md); for
what changed in each release, and what is merged but not yet released, see the
[`CHANGELOG`](https://github.com/rmednitzer/relay-shell/blob/main/CHANGELOG.md).

## Guides

- [Architecture](architecture.md): the request lifecycle, the module map, and the trust boundary.
- [Tool reference](tools.md): every MCP tool, resource, and prompt, with tiers and tests.
- [Deployment](deployment.md): service account, network edge (Caddy + ACME), OAuth, audit shipping, health probes and metrics.
- [Authentication](auth.md): the OAuth 2.1 lifecycle. OAuth is opt-in (off by default); once on, new clients need operator approval by default, and unauthenticated HTTP is refused off loopback.
- [Audit shipping](audit-shipper.md): Vector, Fluent Bit, and `systemd-journal-remote` recipes.
- [Release trust](release-trust.md): how release tags are verified, the signing evidence per release, and what a signature does and does not establish.
- [Maintenance runbook](runbook.md): the audit / review / validate / enhance / extend procedures and the backlog.

## Architecture Decision Records

The [ADR index](adr/README.md) records every decision with its status and date. The ones
that shape how the server behaves:

| Area | Decisions |
|------|-----------|
| Posture | [unsandboxed, full-access posture](adr/0002-no-sandbox-full-access.md) (0002), [tiered authority](adr/0003-tiered-authority.md) (0003), [open by default, with unsafe notices](adr/0013-open-by-default-with-unsafe-notices.md) (0013), [control planes, HTTP APIs and hidden code](adr/0022-classifier-modern-surface.md) (0022) |
| Audit | [syscall audit channel (seccomp notify)](adr/0006-seccomp-notify-audit-channel.md) (0006), [tamper-evident audit hash chain](adr/0007-audit-hash-chain.md) (0007), [fresh-process syscall auditing](adr/0014-seccomp-launch-and-install-recovery.md) (0014), [shared audit chain](adr/0019-shared-audit-chain.md) (0019) |
| Tier-3 confirmation | [confirmation broker](adr/0009-tier3-confirmation-broker.md) (0009), [signed operator approval](adr/0015-signed-operator-approval.md) (0015), [confirmation content binding](adr/0020-confirmation-content-binding.md) (0020) |
| Results and execution | [cancel-safe session teardown](adr/0012-cancel-safe-session-teardown.md) (0012), [`isError` flag on failed calls](adr/0016-protocol-error-flag.md) (0016), [bounded execution lane](adr/0017-bounded-execution-lane.md) (0017), [failure output and unknown outcomes](adr/0018-failure-output-and-unknown-outcomes.md) (0018) |
| Operations | [automated TLS at the edge](adr/0004-edge-tls-automation.md) (0004), [operating-guidance prompt](adr/0008-operating-guidance-prompt.md) (0008), [Windows targets over OpenSSH + PowerShell 7](adr/0011-windows-openssh-powershell.md) (0011), [readiness and call latency](adr/0021-readiness-and-call-latency.md) (0021) |

---

*Source: [github.com/rmednitzer/relay-shell](https://github.com/rmednitzer/relay-shell) · Apache-2.0 licensed.*
