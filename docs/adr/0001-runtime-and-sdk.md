# ADR 0001: Runtime, SDK, and SSH library

- Status: Accepted
- Date: 2026-05-19
- Note (2026-12-24): since the `mcp` v2 migration (2026-08-12) the SDK server class is
  `MCPServer`, not FastMCP. See the pin list under Consequences.

## Context

`relay-shell` must speak the Model Context Protocol reliably, run arbitrary local
commands and interactive PTYs, and perform full SSH operations (exec, PTY,
SFTP, port forwarding, jump hosts). The choice affects protocol correctness,
type safety, and how much transport/auth code we own versus delegate.

## Decision

- **Python 3.12+** and the **official `mcp` SDK (FastMCP)**, initially pinned
  to `mcp==1.27.1` (validated by the test suite), with the surrounding stack
  pinned in `requirements.txt`. FastMCP provides the protocol, stdio and
  streamable-HTTP transports, and an OAuth 2.1 hook. The pin moves on a
  deliberate, tested bump; the *current* pins are the ones in `requirements.txt`
  (tested) and `pyproject.toml` (supported range), and each bump is listed under
  Consequences below, not on this line.
- **`asyncssh`** for all SSH. It is pure-Python, asyncio-native, and covers
  the entire required surface (exec, interactive PTY, SFTP, local/remote/
  dynamic forwarding, agent, `ProxyJump`/tunnels, `known_hosts`, keepalive)
  with one dependency and no system `ssh` shelling.
- **Local execution** uses `asyncio` subprocesses and a non-blocking PTY
  master driven by the event loop (executor fallback, removed in 0.4.0 as dead code,
  A14-X3) - stdlib only.

## Consequences

- One protocol dependency, one SSH dependency; both typed. `ssh_config`
  semantics (including `ProxyJump`) come free via asyncssh's config support.
- Pinning a known-good SDK version trades newest features for reliability;
  upgrades are deliberate and tested.
- No reliance on a system `ssh` binary or its version quirks; behaviour is
  reproducible across hosts.
- Pin movement (one line per validated bump; the runbook §8.9 trigger):
    - `mcp` 1.27.1 → 1.27.2 (PR #66, 2026-06-04). Validated by the full test
      suite plus the ADR 0005 step-3 upstream-symbol check (FastMCP/`Context`
      kwargs and the nine OAuth provider methods resolve unchanged); recorded in
      the [ADR 0005](0005-codebase-validation.md) 2026-06-12 outcome.
    - `mcp` 1.27.2 → 1.28.1 and `asyncssh` 2.23.1 → 2.24.0 (shipped in v0.3.0,
      2026-07-15; `pyproject.toml` / `requirements.txt`). The living docs
      (README status line and compatibility matrix, `docs/architecture.md`) were
      reconciled to the same pins (CHANGELOG DOC-1); the release pipeline runs
      the full test suite as its build gate.
    - `mcp` 1.28.1 → the v2 line, moving off the exact pin to `mcp>=2,<3` (PR
      #164/#165, 2026-08-12). `mcp.server.fastmcp.FastMCP` is now
      `mcp.server.mcpserver.MCPServer`; `host`/`port`/`stateless_http`/
      `json_response` moved from the constructor to per-transport `run()`
      kwargs (`http_transport_kwargs()` in `server.py`), and `call_tool` now
      returns a `CallToolResult` instead of a `(content, structured)` tuple.
      No change to `policy`, `redaction`, `audit`, `patterns`, `broker`, or the
      `Relay.run` body; the trust boundary is untouched. Validated by the full
      test suite (450 passed), `ruff check`/`ruff format --check`, and `mypy
      --strict` across 20 source files; the living docs (README status line and
      compatibility matrix, `docs/architecture.md`) were reconciled to the same
      range.
    - Tested pins `mcp` 2.2.0 → 2.3.0 and `asyncssh` 2.24.0 → 2.24.1 (shipped in
      v0.4.0, 2026-10-15; `requirements.txt`, the `dev` extra and the pre-commit hook
      in lockstep). The supported ranges stay `mcp>=2,<3` and `asyncssh>=2.23.0,<3`.
    - Tested pin `asyncssh` 2.24.1 → 2.24.2 (recorded 2026-12-14; a Renovate update of
      `requirements.txt` and the hashed profile locks under `requirements/`). `mcp` stays at
      2.3.0 and the supported ranges are unchanged. Since v0.5.0 the qualified interpreters
      are Python 3.12 and 3.14; 3.13 was retired.
    - Tested pins `mcp` 2.3.0 → 2.4.0 and `asyncssh` 2.24.2 → 2.25.0 (recorded
      2026-12-22). `asyncssh.validate_sshsig()` now accepts only the `file` namespace
      unless given another, so signed approval passes its own; older releases lack that
      argument, and the supported range moves to `asyncssh>=2.25.0,<3`. `mcp` stays at
      `>=2,<3`.
    - On 2026-12-24 the supported range moves to `mcp>=2.4.0,<3`. The tested
      pin stays at 2.4.0. SDKs 2.2.0 and 2.3.0 return HTTP 400 when a public
      client omits the client secret on revocation. Check both the response
      and token removal in `tests/test_oauth_resource.py` on each SDK update.

## Rejected

- TypeScript MCP SDK: diverges from the Python execution/SSH ecosystem here.
- Shelling out to system `ssh`/`scp`: brittle parsing, version-dependent
  behaviour, weaker error semantics than `asyncssh`.
- `paramiko`: synchronous core; bridging to async for PTY/forwarding is more
  code and more failure modes than `asyncssh`.

## 2026-12-28 · Unauthenticated loopback HTTP (A24-A2)

The relay recognizes the full IPv4 loopback range,
local IPv6 and case variants of `localhost`. The pinned SDK 2.4.0
activates automatic header checks for three literal bind strings. A
browser can send requests to local services. L-HTTP is unintended
execution. H-HTTP is an unauthenticated MCP route that trusts the
wrong authority. UCA-A2 is omitting the Host and Origin checks when
the operator selects another accepted spelling. CS-A2 is a stale
assumption that a loopback listener itself authenticates requests.

SC-A2. Pass the SDK an explicit loopback allowlist before serving
unauthenticated MCP requests. Keep the usual loopback names and the
configured literal. Test a valid ping, foreign and duplicate headers,
and a request without Origin through the ASGI application. Exercise
the same transport options that the CLI passes at startup. Check
that an OAuth-enabled edge and explicit network override retain their
configuration. A header check is per request, so duration does not
apply. It cannot authenticate native clients or protect custom health
routes. Keep the edge restrictions in place. If an upstream proxy
sends the wrong host, correct it before routing traffic. During a
rollback use a standard loopback bind and restrict reachability.

## Implementation note, 2026-12-28 · OAuth callbacks

The SDK asks the registered client to select a redirect
URI on authorization, including when it constructs an error response.
An HTTP callback outside loopback can expose the code to a network observer.
A native client using a loopback IP may need a port chosen by the OS
([RFC 8252 §7.3](https://www.rfc-editor.org/rfc/rfc8252#section-7.3)).
Only the port may vary, only for that literal IP and only at authorization.

The provider refuses ineligible callbacks on registration and selection.
The SDK compares the submitted URL to the one stored in the authorization
code at exchange, including the port. The provider also checks this binding.
Both operate on the URL the SDK has parsed. A mismatch must yield no tokens.
The in-process HTTP tests in `tests/test_oauth_resource.py` exercise those
three decisions, including an error response and a second port at exchange.

This exception does not authenticate the native application or the user.
The lack of user login on the authorization route remains material for a
public client. Review the [residual risk](../auth.md#residual-approval-gates-the-client-not-each-authorization)
and the edge allowlist before admitting a client. Restoring older code does
not revoke credentials already issued.

## Dependency qualification draft · 2026-12-30

The private draft deliberately moves MCP 2.4.0 to 2.4.1 and its supported floor
to `mcp>=2.4.1,<3`, with the SDK's exact `mcp-types==2.4.1` dependency. AnyIO
moves from 4.16.0 to 4.17.0, with floor `>=4.17.0,<5`. No other selected lock
version changes. The accepted runtime, execution and SSH decisions above stand.
Matching SDK source and signatures retain registration, transport, Context and
the nine OAuth provider methods. Callback selection and client authentication
are byte-identical to 2.4.0; this is not a remedy for separate client defects.

The [dated qualification](../release-trust.md#dependency-qualification-draft-2026-12-30)
records bounds, cancellation, advisories and limits. Relay still launches local
programs through its asyncio helpers, and Ruff still flags direct AnyIO process
launch. The SDK and Codex client work remains separate. These private changes
do not alter v0.8.0, a live deployment or a published compatibility claim.

## Dependency adoption note · 2026-12-30

[#353](https://github.com/rmednitzer/relay-shell/pull/353) merged the qualified
MCP/mcp-types 2.4.1 and AnyIO 4.17.0 update as
`ec721a852d8e890af3996f044d9cd0b5f3742cf7`. The earlier draft note remains
historical. The runtime, SDK ownership and asyncio execution decisions stand;
SDK and Codex client patches are separate. Main adoption and successful CI
do not clear the [AnyIO package-release hold](../release-trust.md#merged-dependencies-and-release-hold-2026-12-30)
or change published v0.8.0 or a running deployment.

## Release disposition note · 2026-12-30

The owner accepted the remaining advisory metadata uncertainty for the
qualified AnyIO 4.17.0 upgrade and directed release preparation to proceed.
The [dated disposition](../release-trust.md#owner-release-disposition-2026-12-30)
supersedes the preceding metadata hold for this candidate. Accepted runtime
and execution decisions, reviewed caller scope and future upgrade checks
remain unchanged. The package patch version is 0.8.1; no SDK/Codex source
patch or live relay deployment is included.
