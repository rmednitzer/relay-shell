---
title: Get started
description: "Install relay-shell from a checkout, check the configuration, connect an MCP client and verify the first call."
---

# Get started

Run the relay locally over stdio and connect one MCP client. For a service on a host, HTTP or
remote clients, use the [deployment guide](deployment.md).

<div class="rs-access" markdown>

**The relay runs commands with all the privileges of the account that starts it.** The default
policy is `open` and there is no sandbox. Calls are recorded and risky ones carry a notice, but
none is refused for what it does. Connect only clients you trust with that account.

</div>

## Before you start

- A qualified profile: Ubuntu 24.04 LTS with CPython 3.12, or Ubuntu 26.04 LTS with
  CPython 3.14. Other combinations are not qualified.
- The `git` and `python3-venv` packages.
- An MCP client that can start a stdio server or reach a local HTTP URL.

## 1. Install

The commands use Ubuntu 24.04 and CPython 3.12. On Ubuntu 26.04, use `python3.14` and
`requirements/development-py3.14.txt` instead.

`git clone` gives you the `main` branch, which can have changes that no release
contains yet. To run the release, add `git checkout v0.7.0` after the first line. Read the
[changelog](https://github.com/rmednitzer/relay-shell/blob/main/CHANGELOG.md) before you choose.

<span class="rs-unreleased">Not in v0.7.0</span> The locks on `main` use
`python-dotenv` 1.2.5. The release pins 1.2.4. Check the
[advisory and affected uses](release-trust.md#dependency-review-2026-12-28).
Record `git rev-parse HEAD` in the checkout used to install the package.
The package version alone cannot identify an unreleased checkout.

```bash
git clone https://github.com/rmednitzer/relay-shell.git && cd relay-shell
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install --only-binary=:all: --require-hashes \
  -r requirements-bootstrap.txt
python -m pip install --only-binary=:all: --require-hashes \
  -r requirements/development-py3.12.txt
python -m pip install --no-deps --no-build-isolation -e ".[dev]"
python -m pip check
```

## 2. Set the audit path and check the configuration

Keep the audit log outside the checkout.

```bash
umask 077
export RELAY_SHELL_AUDIT_PATH="${XDG_STATE_HOME:-$HOME/.local/state}/relay-shell/audit.jsonl"
mkdir -p "$(dirname "$RELAY_SHELL_AUDIT_PATH")"
relay-shell --check-config
```

`RELAY_SHELL_*` variables override a `.env` file in the process working directory. Choose a
trusted working directory and keep real settings out of version control.

`relay-shell --version` prints the version without loading settings.

## 3. Connect a client

### stdio (default)

Let the MCP client start the server. Launch the client from the same environment, or set the
absolute executable and audit paths in its private configuration. This example assumes the
client inherits the environment and finds `relay-shell` on its search path.

```json
{ "mcpServers": { "relay-shell": { "command": "relay-shell" } } }
```

If the client does not inherit your shell, give both paths. Many clients accept them like this.
Replace the example paths with your own.

```json
{ "mcpServers": { "relay-shell": {
  "command": "/home/you/relay-shell/.venv/bin/relay-shell",
  "env": { "RELAY_SHELL_AUDIT_PATH": "/home/you/.local/state/relay-shell/audit.jsonl" }
} } }
```

### Local HTTP

Start the server in the prepared shell and connect to `http://127.0.0.1:8080/mcp`.

```bash
RELAY_SHELL_TRANSPORT=http relay-shell
```

Any process that can reach this unauthenticated listener has the relay's authority. Use it only
on a trusted host. Read [network edge](deployment.md#4-network-edge-http-transport) before you
expose a service.

<span class="rs-unreleased">Not in v0.7.0</span> On unauthenticated loopback
HTTP the MCP route checks `Host` and, when present, `Origin`. If a local client
is refused, check the exact address and port it sends. Keep the listener
on loopback while diagnosing the failure.

## 4. Verify

1. Call [`server_info`](tools.md#server_info) through the client. Check the version, the policy
   mode, `warnings` (the permissive settings in effect) and that `audit.degraded` is false.
2. Call `shell_exec(command="df -h")`. The result starts with `[exit 0]`.
3. Call [`audit_tail`](tools.md#audit_tail). Both calls are in the log. The record for `df -h`
   has the command, the exit code and the hash of the output, but not the output.

<span class="rs-unreleased">Not in v0.7.0</span> For HTTP, inspect
`protocol_version` and `http_legacy_sessions` on that `server_info` response.
A successful connection alone does not establish that the client can
[cancel a running call](deployment.md#6a-i-cancelled-calls-and-the-write-ahead-record).

## Next steps

| You want to | Go to |
|-------------|-------|
| Run it as a systemd service | [Deployment](deployment.md) |
| Refuse or confirm some calls (all opt-in) | [Policy posture](deployment.md#8-policy-posture) |
| Require authentication over HTTP | [Authentication](auth.md) |
| Keep audit evidence off the host | [Audit shipping](audit-shipper.md) |
| Choose between one-shot and session tools | [Choosing a tool](tools.md#choosing-a-tool) |
