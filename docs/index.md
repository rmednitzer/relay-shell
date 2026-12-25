---
title: Overview
description: "relay-shell is an MCP server that gives an authorized client a shell on hosts you administer, and records each call."
---

# relay-shell documentation

relay-shell is a [Model Context Protocol](https://modelcontextprotocol.io) server for
**complete shell and SSH operation**: local commands and scripts, interactive terminals,
one command across a fleet, SFTP transfers and port forwards.
Current release: **[v0.6.0](https://github.com/rmednitzer/relay-shell/releases/tag/v0.6.0)** (2026-12-15).

<div class="rs-access" markdown>

**Access to an administrator relay is root access.** Full host administration is
intentional. The default policy is `open` and there is no internal sandbox. The reference
service runs under a dedicated account and uses host-authorized `sudo`. The installer grants
no additional privileges. A narrower account, command restrictions and confirmation are
operator choices.

</div>

## What do you want to do?

<div class="rs-tasks" markdown>

- **[Try it locally](getting-started.md)**<br>
  Install from a checkout, connect a client over stdio and check the first call.
- **[Deploy it as a service](deployment.md)**<br>
  Account, systemd, network edge and audit. Then [verify effective access](deployment.md#3-systemd).
- **[Connect a remote client](deployment.md#4-network-edge-http-transport)**<br>
  HTTP behind a TLS edge, with [OAuth](auth.md). See the [protocol revisions](tools.md#mcp-clients).
- **[Look up a tool](tools.md)**<br>
  [Tiers](tools.md#policy-and-tiers), [sessions](tools.md#sessions-local-pty-and-ssh-pty-unified),
  [results and errors](tools.md#errors), [settings](deployment.md#8c-settings-reference).
- **[Investigate a call](tools.md#audit_tail)**<br>
  Read the audit log and follow the [request lifecycle](architecture.md#request-lifecycle).
- **[Maintain and release](runbook.md)**<br>
  [Quality gates](runbook.md#4-validate-the-quality-gates),
  [releases](runbook.md#66-cut-a-release-pypi-via-oidc-trusted-publishing) and
  [release trust](release-trust.md).

</div>

## What a call returns

With the default policy an irreversible command runs, and its result says so:

```text
[exit 0]
...command output...
[NOTICE tier 3 (IRREVERSIBLE), matched an irreversible-operation pattern. It may not be undoable and ran with no confirmation step; verify the target and take a backup or snapshot first. Classification is a heuristic, not a boundary]
```

A notice informs. It blocks nothing, and a call without one is not thereby safe
([ADR 0013](adr/0013-open-by-default-with-unsafe-notices.md)).

## What the server does

- **Records each call.** One JSON line with the redacted arguments, the exit code, the client,
  the assessed tier, and the hash and length of the output, never its body. An optional
  [hash chain](adr/0007-audit-hash-chain.md) makes edits detectable.
- **Classifies risk.** A regex heuristic assigns [tiers 0 to 3](tools.md#policy-and-tiers). It
  drives the notices and the opt-in controls. It is not a boundary.
- **Refuses only if you ask it to.** `guarded` and `readonly` modes, a deny list and a Tier-3
  confirmation are [off by default](deployment.md#8-policy-posture). The confirmation can require
  an operator's SSH signature.
- **Reports failures clearly.** Failed calls carry the MCP `isError` flag, keep the end of their
  output, and say when the [outcome is unknown](adr/0018-failure-output-and-unknown-outcomes.md).
- **Bounds resources.** Limits on input, output, command time, sessions, forwards and
  [concurrent calls](architecture.md#concurrency-and-resource-model). A session has no maximum
  lifetime and an SFTP transfer no deadline by default. The SSH connection cache can exceed its
  target while every connection in it is in use.
- **Shows its health.** Over HTTP, [`/healthz`, `/readyz`](deployment.md#9-health) and
  [`/metrics`](deployment.md#9a-prometheus-metrics).

### Limits of the audit record

Audit records describe completed, denied and cancelled calls. A process crash can leave an
execution without a completion record. Opt-in `RELAY_SHELL_AUDIT_INTENT=true` writes an intent
record before each execution. A failing audit sink marks the relay degraded while calls
continue. The hash chain is keyless and cannot stop a writer from recomputing it. Integrity
needs independently retained [off-host evidence](audit-shipper.md).

## Released and unreleased

This site is built from the `main` branch, so it can describe changes that no release contains
yet. Such text carries the label <span class="rs-unreleased">Not in v0.6.0</span>. The
[changelog](https://github.com/rmednitzer/relay-shell/blob/main/CHANGELOG.md) lists every
unreleased change, including the dependency fixes that came after v0.6.0.

## Guides

- [Get started](getting-started.md): a local install and the first call.
- [Deployment](deployment.md): service account, network edge (Caddy and ACME), policy, audit,
  health probes, metrics, backup and incident response.
- [Authentication](auth.md): the OAuth 2.1 lifecycle. OAuth is off by default. Once on, new
  clients need operator approval by default. HTTP without OAuth is refused off loopback.
- [Audit shipping](audit-shipper.md): recipes for Vector, Fluent Bit and
  `systemd-journal-remote`.
- [Tool reference](tools.md): every MCP tool, resource and prompt, with tiers and results.
- [Architecture](architecture.md): the request lifecycle, the module map and the resource model.
- [Maintenance runbook](runbook.md): audit, review, validation and release procedures.
- [Release trust](release-trust.md): how release tags are verified, and what a signature does and
  does not establish.

## Architecture Decision Records

The [ADR index](adr/README.md) lists every decision with its status and date, grouped by
subject. Start with [0002](adr/0002-no-sandbox-full-access.md) (unsandboxed, full-access
posture), [0003](adr/0003-tiered-authority.md) (tiered authority) and
[0013](adr/0013-open-by-default-with-unsafe-notices.md) (open by default).

For the project overview see the
[README](https://github.com/rmednitzer/relay-shell#readme). For the threat model, the supported
versions and how to report a vulnerability see
[`SECURITY.md`](https://github.com/rmednitzer/relay-shell/blob/main/SECURITY.md).
