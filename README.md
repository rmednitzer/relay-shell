# Relay Shell

v0.8.0 · Python 3.12 / 3.14 · transports `stdio` and `streamable-http` · MCP SDK
`mcp>=2.4.1,<3` · Apache-2.0

[Documentation](https://rmednitzer.github.io/relay-shell/) ·
[Get started](https://rmednitzer.github.io/relay-shell/getting-started/) ·
[Changelog](CHANGELOG.md) · [Security](SECURITY.md)

This README describes `main`. For a released installation use the
[v0.8.0 guides](https://github.com/rmednitzer/relay-shell/tree/v0.8.0/docs).
Before upgrading, compare the [v0.8.0 changes](CHANGELOG.md#080---2026-12-29)
and the [dependency review](docs/release-trust.md#dependency-review-2026-12-29).
The unreleased dependency update uses AnyIO 4.17.0 and MCP 2.4.1; see its
[local qualification](docs/release-trust.md#dependency-qualification-draft-2026-12-30).
These updates are not in v0.8.0.

`relay-shell` gives an authorized [Model Context Protocol](https://modelcontextprotocol.io)
client a shell on hosts you administer. It runs local commands and scripts, keeps
interactive terminals open, and supports SSH, SFTP and port forwarding.

**Full host administration is intentional.** The default policy is `open`.
Commands run without a sandbox and can use all the privileges of the account
that starts the relay. The reference service uses a dedicated account with
host-authorized, noninteractive `sudo` for root operations. The installer
does not grant sudo or change remote SSH privileges. Treat access to such a
relay as root access to the host. See the [deployment checks](docs/deployment.md#3-systemd).

**Command restrictions are opt-in.** The default configuration records calls,
warns about risk and enforces resource limits. No command is refused for what
it does.

- **Per-call audit:** one JSON line with the redacted arguments, the output's SHA-256 and
  length (never its body), the exit code, the client and the assessed tier. An optional hash
  chain makes the log tamper-evident, and several relay processes can share one chained log
  ([ADR 0019](docs/adr/0019-shared-audit-chain.md)).
- **Risk notices:** an admitted Tier 2 (changes state) or Tier 3 (irreversible) call, or an
  SSH call with host-key checking off, ends with a `[NOTICE ...]` line, and
  `server_info.warnings` lists the permissive settings in effect. The tier comes from a regex
  heuristic, and a command whose effect its text does not show counts as at least Tier 2
  ([ADR 0022](docs/adr/0022-classifier-modern-surface.md)): a call without a notice is not
  thereby safe.
- **Refusal is opt-in:** `guarded` and `readonly` modes, a deny list and a Tier-3
  confirmation step are available and all off by default. The confirmation can require the
  operator's SSH signature ([ADR 0015](docs/adr/0015-signed-operator-approval.md)), and it
  binds the content of the local files the command runs or reads, so a file changed after
  approval needs a new one ([ADR 0020](docs/adr/0020-confirmation-content-binding.md)). Check
  that the plan lists every file you rely on; an unlisted file is not bound.
- **Clear failures:** a refused, timed-out or failed call is returned with the MCP `isError`
  flag ([ADR 0016](docs/adr/0016-protocol-error-flag.md)); a failed command's output keeps its
  last lines, where the cause usually is, and an SSH connection lost mid-command is reported as
  an unknown outcome rather than a failure
  ([ADR 0018](docs/adr/0018-failure-output-and-unknown-outcomes.md)).
- **Resource bounds:** input and output caps, session and forward limits, a cap on
  concurrently running one-shot calls (further calls wait, up to a bounded queue past which a
  call is refused without running) and one-shot command timeouts. HTTP cancellation
  uses disconnects with revision `2026-07-28`. Older clients
  can send a cancellation notification with [opt-in OAuth sessions](docs/deployment.md#6a-i-cancelled-calls-and-the-write-ahead-record).
  Cancellation or timeout signals the local process group even after its shell exits.
  A remote command or a process that left the group can keep running.
  SFTP has no deadline by default. After SSH login a positive `timeout` covers setup
  and copying together. See
  [Default behaviour](#default-behaviour).
- **Observability:** over HTTP, `/metrics` serves Prometheus counters, gauges and call-latency
  histograms, and `/healthz` / `/readyz` answer liveness and readiness; a relay whose audit
  sink degraded answers 503 on `/readyz` but keeps running calls
  ([ADR 0021](docs/adr/0021-readiness-and-call-latency.md),
  [`docs/deployment.md`](docs/deployment.md) §9).

Audit records describe completed, denied and cancelled calls; a process crash can leave an
execution without a completion record, and opt-in `RELAY_SHELL_AUDIT_INTENT=true` writes an
intent record before each execution. For slow storage, [optional audit offloading](docs/deployment.md#6a-i-cancelled-calls-and-the-write-ahead-record)
lets the event loop serve other requests while each tool waits for its write.
A failing audit sink marks the relay degraded while calls continue.
The hash chain is keyless and cannot stop a writer from recomputing it. Integrity
needs independently retained off-host evidence. See the
[audit lifecycle](docs/architecture.md#request-lifecycle) and
[`docs/audit-shipper.md`](docs/audit-shipper.md).

## Tools

| Local shell | Purpose |
|------|---------|
| `shell_exec` | Run a command with timeout and output caps, cwd, env overlay and stdin. |
| `shell_script` | Run a multi-line bash, sh or python script, optionally under `set -euo pipefail`. |
| `shell_spawn` | Start a persistent PTY session (REPLs, TUIs, prompts, long jobs). |

| SSH | Purpose |
|------|---------|
| `ssh_exec` | Run a command on a remote host (jump host, key or agent, known-hosts policy). |
| `ssh_spawn` | Start an interactive remote PTY session. |
| `ssh_upload` / `ssh_download` | SFTP transfer, recursive supported. |
| `ssh_forward` | Local (`L`), remote (`R`) or dynamic SOCKS (`D`) forward; `L`/`D` listen on loopback only. |
| `ssh_forward_list` / `ssh_forward_close` | List or close active forwards. |
| `ssh_check` | Probe connectivity across the inventory or a host list. |
| `ssh_fanout` | Run one command on many hosts in parallel; per-host exit codes in one JSON. |
| `ssh_keyscan` | Fetch candidate host keys. Verify fingerprints independently before trusting them. |
| `ssh_hosts` | Show the resolved inventory (`~/.ssh/config` plus the inventory file). |

| Sessions (local and SSH PTY) | Purpose |
|------|---------|
| `session_send` | Send input, optionally followed by Enter. |
| `session_recv` | Read buffered and new output, with a short wait. |
| `session_resize` | Resize the PTY. |
| `session_kill` | Signal a session and, by default, close and reap it. |
| `session_list` | List active sessions. |

| Diagnostics | Purpose |
|------|---------|
| `server_info` | Version, limits, execution-lane occupancy, policy mode, audit state and warnings. Also reports this call's MCP revision and the legacy HTTP session setting. |
| `audit_tail` | Read recent audit records, filterable by `tool`, `tier` and `denied`. |
| `operation_confirm` | Arm a Tier-3 confirmation token when that opt-in step is enabled. |

The server also exposes three read-only MCP resources (`relay-shell://inventory`,
`relay-shell://inventory/{host}`, `relay-shell://ssh-config`) and one prompt,
`operating_guide`, with guidance on which tool to use when; resource reads and prompt fetches
are audited too. Full reference, with tiers, parameters and the result grammar:
[`docs/tools.md`](docs/tools.md).

## Quickstart

Qualified host profiles are Ubuntu 24.04 LTS with CPython 3.12 and Ubuntu 26.04 LTS
with CPython 3.14. Use the matching hashed dependency profile. The package minimum
is CPython 3.12; other interpreter/OS combinations are not qualified.
[Get started](docs/getting-started.md) explains each step and the client setup.

```bash
git clone https://github.com/rmednitzer/relay-shell.git && cd relay-shell
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install --only-binary=:all: --require-hashes -r requirements-bootstrap.txt
python -m pip install --only-binary=:all: --require-hashes -r requirements/development-py3.12.txt
python -m pip install --no-deps --no-build-isolation -e ".[dev]"
python -m pip check
relay-shell --version

# Local use. Keep the audit log outside the checkout.
umask 077
export RELAY_SHELL_AUDIT_PATH="${XDG_STATE_HOME:-$HOME/.local/state}/relay-shell/audit.jsonl"
mkdir -p "$(dirname "$RELAY_SHELL_AUDIT_PATH")"
relay-shell --check-config
```

The example uses Ubuntu 24.04 / CPython 3.12. On Ubuntu 26.04, use
`python3.14` and `requirements/development-py3.14.txt` instead. For a service
installation using the runtime-only lock and an isolated builder, follow the
[deployment guide](docs/deployment.md#2-install).

`--version` prints the version of the selected executable without loading
settings. Run `--check-config` separately to validate the configuration.
For a running service, check `server_info` through the intended MCP client.

For the default stdio transport, let the MCP client start the server. Launch
the client from this environment or set the absolute executable and audit paths
in its private configuration. This example assumes the client inherits the
environment and can find `relay-shell` on its search path.

```json
{ "mcpServers": { "relay-shell": { "command": "relay-shell" } } }
```

For a local HTTP client, run `RELAY_SHELL_TRANSPORT=http relay-shell` in
the prepared shell and use `http://127.0.0.1:8080/mcp`. Any process that
can reach this unauthenticated listener has the relay's authority. Use it
only on a trusted host. See [HTTP deployment](docs/deployment.md#4-network-edge-http-transport)
before exposing a service.

`RELAY_SHELL_*` variables override a `.env` file in the process working directory.
Choose a trusted working directory and keep real settings out of version control.
See [`.env.example`](.env.example) and the [deployment guide](docs/deployment.md).

## Default behaviour

With the default configuration every command on every tool is admitted, including `rm -rf /`,
`mkfs`, `dd` to a block device, `shutdown`, `curl | sh` and `sudo` (pinned by
`tests/test_notices.py`). The call is classified and audited, and a risky one ends with a
notice:

```text
[exit 0]
...command output...
[NOTICE tier 3 (IRREVERSIBLE), matched an irreversible-operation pattern. It may not be
undoable and ran with no confirmation step; verify the target and take a backup or snapshot
first. Classification is a heuristic, not a boundary]
```

The classifier is a regex heuristic over the command text, not a parse of the shell language.
A command whose effect the text does not show (a script, inline code, `eval`, a command name
built from a variable, a program piped into a shell) counts as at least Tier 2; the relay
reads the local scripts a command runs and classifies what they hold
([ADR 0022](docs/adr/0022-classifier-modern-surface.md)). A call without a notice is not
thereby safe, and a notice does not block anything.

Open mode controls command admission; it does not bypass argument validation,
SSH host verification, transport authentication or resource limits. With the
default policy, a command is not refused because of its meaning. Important bounds
and startup checks include:

| Bound | Setting (default) | Behaviour |
|-------|-------------------|-----------|
| Input size (command, stdin, script, env) | `RELAY_SHELL_MAX_INPUT` (2,097,152 characters) | refused before classification to bound the work per call |
| One-shot command timeout | `RELAY_SHELL_MAX_TIMEOUT` (900 s) | SIGKILL to the original local process group, even after the shell exits. Remote termination is best effort. Use `shell_spawn` / `ssh_spawn` for longer work. |
| Live sessions / forwards | `RELAY_SHELL_MAX_SESSIONS` (64), `RELAY_SHELL_MAX_FORWARDS` (64) | a new one is refused at the cap |
| Run-to-completion calls at once (`shell_exec`, `shell_script`, `ssh_exec`, `ssh_fanout`, `ssh_check`, `ssh_keyscan`, `ssh_upload`, `ssh_download`) | `RELAY_SHELL_MAX_CONCURRENT_CALLS` (32), `RELAY_SHELL_MAX_QUEUED_CALLS` (64) | further calls wait their turn; past 64 waiters a call is refused without running; every other tool (sessions, spawns, forwards, listings, diagnostics) never waits ([ADR 0017](docs/adr/0017-bounded-execution-lane.md)) |
| Output returned | 64 KiB for commands and scripts (`shell_exec` accepts `max_output`); `RELAY_SHELL_MAX_OUTPUT` (64 KiB) sets it for `ssh_fanout`, `ssh_keyscan`, `audit_tail` and resources | truncated, not refused |
| HTTP without OAuth on a non-loopback address | `RELAY_SHELL_ALLOW_UNAUTH_NETWORK` | refused at startup unless set |

Session output buffers are also bounded, and idle sessions (`RELAY_SHELL_SESSION_IDLE_TIMEOUT`,
1800 s) and exited, drained sessions are reaped. Persistent sessions have no
maximum lifetime. SFTP transfers default to `timeout=0` (no per-call deadline);
set a positive transfer timeout when needed. A timeout during setup
says `no copy requested`. A timeout or connection loss after a command or copy was
requested reports `outcome unknown`
([ADR 0018](docs/adr/0018-failure-output-and-unknown-outcomes.md)).
Check the destination before retrying, including local files on download.

### Making it stricter

Every option below is opt-in and they combine:

| Want | Setting |
|------|---------|
| Refuse state-changing calls unless allow-listed | `RELAY_SHELL_POLICY_MODE=guarded` + `RELAY_SHELL_POLICY_ALLOW` |
| Observe only | `RELAY_SHELL_POLICY_MODE=readonly` |
| Refuse specific text (checked first, in every mode) | `RELAY_SHELL_POLICY_DENY` |
| Include logical lines and nested commands in that check | `RELAY_SHELL_POLICY_DENY_LOGICAL=true` |
| Two-step confirmation for Tier-3 calls ([ADR 0009](docs/adr/0009-tier3-confirmation-broker.md)) | `RELAY_SHELL_CONFIRM_TIER3=true` |
| Tier-3 calls approved only by an operator's SSH signature ([ADR 0015](docs/adr/0015-signed-operator-approval.md)) | also `RELAY_SHELL_CONFIRM_APPROVAL=signature` + `RELAY_SHELL_CONFIRM_ALLOWED_SIGNERS` |
| Verified SSH host keys, no per-call downgrade | `RELAY_SHELL_SSH_KNOWN_HOSTS=strict`, `RELAY_SHELL_SSH_ALLOW_WEAKER_KNOWN_HOSTS=false` |
| Tamper-evident audit | `RELAY_SHELL_AUDIT_CHAIN=true`, plus the off-host sync in `deploy/evidence/` |
| Authenticated HTTP transport | `RELAY_SHELL_AUTH_ENABLED=true` (OAuth 2.1) behind the Caddy edge |
| Silence the `[NOTICE]` lines | `RELAY_SHELL_UNSAFE_NOTICES=false` |

A Tier-3 confirmation token is single-use, expires after `RELAY_SHELL_CONFIRM_TTL` (120 s),
and is bound to the exact call, the client it was issued to and the content of the local
files the command runs or reads ([ADR 0020](docs/adr/0020-confirmation-content-binding.md)).
The confirmation runs after the deny list and mode check: it adds a step, never an admission.
See [`docs/deployment.md`](docs/deployment.md#8a-tier-3-confirmation-broker-optional) §8a.

## Security

Run the service on a trusted administrative host, restrict who can reach it
and retain audit evidence independently. For a narrower deployment, limit the
account's host grants and SSH credentials. See the
[deployment guide](docs/deployment.md).
[`SECURITY.md`](SECURITY.md) has the threat model and how to report a vulnerability.

Besides the audit record, notices and bounds above:

- **Audit integrity:** the relay opens the log for append only, with a rotation-safe handler;
  make the file append-only on disk (`chattr +a`, kept by the bundled logrotate config). The
  optional hash chain makes edits, insertions, reorders and interior deletions detectable with
  `relay-shell --verify-audit` (fail-closed); detecting tail truncation needs the off-host copy.
- **Redaction:** audited arguments are scrubbed of tokens, keys and `Authorization` material.
  Heuristic; tested with synthetic secrets.
- **Syscall visibility (optional):** `RELAY_SHELL_SECCOMP_NOTIFY` records a spawned child's
  `execve`, privilege, namespace, mount, write-`open` and privilege-relevant `prctl` syscalls.
  The kernel waits for the listener, which answers CONTINUE. Losing all listeners
  can cause a notified syscall to fail. The filter requires `CAP_SYS_ADMIN`.
  [Filter 5](docs/deployment.md#6b-syscall-level-audit-channel-optional)
  covers more mount operations and truncating opens.
- **OAuth 2.1 (optional, off by default):** dynamic client registration behind an operator
  approval gate, PKCE and rotating refresh tokens with reuse detection.
  [Qualify the client](docs/auth.md#qualify-an-oauth-client)
  for issuer checks and grant revocation. An operator can also
  [import reviewed metadata](docs/auth.md#offline-client-import) from a local file.
  Approval is a separate step.
- **Edge:** the Caddy config from `deploy/install-edge.sh` restricts the MCP endpoint, and the
  unauthenticated `/metrics`, `/healthz` and `/readyz` routes, to known CIDRs, adds security
  headers, caps public OAuth request bodies, keeps authorization codes out of the access log
  and automates TLS via ACME. The reference edge also filters
  OAuth state and MCP session headers from access logs. The relay's HTTP entry
  point omits query strings from Uvicorn access logs. Check any other log sinks.
  The systemd unit applies resource caps.
  Sites with workload identities can use an [opt-in SPIFFE gateway](docs/deployment.md#4b-opt-in-spiffe-gateway)
  for automated HTTP clients while retaining OAuth.

## Compatibility

| Surface | Supported | Notes |
|---------|-----------|-------|
| Python | 3.12 / 3.14 | Full CI on the corresponding Ubuntu LTS; 3.13 is not a maintained profile. |
| Host OS | Ubuntu 24.04 / 26.04 LTS | 24.04 uses Python 3.12; 26.04 uses Python 3.14. Both run full tests and installer/recovery rehearsals. macOS is development-only. |
| Windows | SSH target only | Over OpenSSH with PowerShell 7; not supported as a host (no PTY contract, no systemd). |
| Transports | `stdio`, `streamable-http` | stdio is the default; HTTP binds loopback and needs a TLS edge. |
| MCP SDK | `mcp>=2.4.1,<3` (pinned 2.4.1 in the unreleased update) | Public-client revocation is retained. The update also bounds modern JSON decoding and SDK log formatting. Revalidate each SDK update. |
| SSH library | `asyncssh>=2.25.0,<3` (pinned 2.25.0) | Native async; no shell-out to the system `ssh` (only `ssh_keyscan` runs `ssh-keyscan`). |

## Development

```bash
ruff check . && ruff format --check .
mypy
pytest
```

Layout: `src/relay_shell/` (server and modules), `deploy/` (systemd unit, Caddyfile, logrotate,
installers, off-host audit sync, monitoring), `docs/` (start at
[`docs/index.md`](docs/index.md)), `tests/` (unit and integration; an in-process SSH server,
no network).

[`CONTRIBUTING.md`](CONTRIBUTING.md) covers scope, branch naming, the local loop and review of
security-sensitive changes; [`docs/runbook.md`](docs/runbook.md) holds the audit, review and
validation procedures, and [`BACKLOG.md`](BACKLOG.md) lists the open findings. In the guides,
a "Not in vX.Y.Z" label marks what the latest release does not contain. AI agents follow
[`AGENTS.md`](AGENTS.md) (with [`CLAUDE.md`](CLAUDE.md) for Claude). Participation is governed by
the [Code of Conduct](CODE_OF_CONDUCT.md).

## License

Project code is Apache-2.0. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
The source-only Zensical template override additionally retains its upstream
MIT notice at `docs/.overrides/LICENSE`. The wheel does not ship that override.
The notice-delivery correction is not in v0.8.0.
