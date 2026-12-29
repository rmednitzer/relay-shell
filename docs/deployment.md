---
description: "Install and run the relay as a service: account, systemd, TLS edge, OAuth, audit, policy, health, backup and incident response."
---

# Deployment

The reference deployment is a **full host administrator**. A dedicated
service account runs the daemon. Host-authorized `sudo` lets a command run as
root, and the default `open` policy imposes no command restrictions. Keep
the service on a trusted host and restrict access to its clients accordingly.
For local stdio use, [get started](getting-started.md) without a service.
HTTP, an external edge, SSH credentials and extra policy controls are separate choices.

Qualified host profiles are Ubuntu 24.04 LTS / Python 3.12 and Ubuntu 26.04 LTS /
Python 3.14. CI tests both OS/interpreter pairs and rehearses the actual installer
and recovery on each. Python 3.13 has no maintained installer lock. Preserve an
existing installation for rollback and rebuild its venv with a qualified interpreter;
do not replace the interpreter in place. Package metadata's `>=3.12` floor does not
qualify other host profiles.

## 0. Pre-flight checklist

Choose the deployment scope before installing. Verify the resulting files
and privileges before enabling the service.

- [ ] **Authority.** Identify who can invoke the relay and which local and
      remote accounts their calls can use. Keep an independent recovery route.
- [ ] **Audit storage.** Plan space and retention for `/var/log/relay-shell`.
      Check filesystem support for append-only files. Arrange independent
      off-host retention before accepting production calls (§6).
- [ ] **HTTP only.** Decide how callers authenticate and which clients can
      reach the listener. Prefer loopback behind the TLS edge (§4). Loopback
      alone trusts every process that can connect locally.
- [ ] **Public ACME HTTP-01 only.** Verify DNS and inbound TCP port 80 for
      issuance and renewal. The HTTPS edge uses 443. Local stdio and private
      loopback HTTP do not require a public domain or inbound ports.
- [ ] **SSH only.** Identify the service account's credentials and obtain
      trusted host fingerprints independently before enrolling keys (§7).

## 1. Service account

`deploy/install.sh` creates the `relay-shell` system account with home
`/var/lib/relay-shell` and a non-login shell if it is absent. If the account
already exists, verify its identity, group and home first. The installer,
systemd unit and rotation policy use these names.

For the administrator deployment, host policy must already authorize, or the
operator must separately provision, noninteractive sudo for arbitrary commands.
A typical grant is `relay-shell ALL=(ALL:ALL) NOPASSWD: ALL`. Keep any such
declaration root-owned, mode 0440, and validate it with `visudo -c`. The
installer never grants sudo. Local elevation has no effect on a remote
account's permissions.

For a narrower deployment, omit that grant or scope it explicitly. Verify
the expected operations in the service context. The relay's optional policy
and confirmation features do not isolate an account from its host privileges.

## 2. Install

Use a trusted, reviewed checkout on a qualified host. Do not
install v0.6.0 or older: their locks pin versions with published security advisories
([changelog](https://github.com/rmednitzer/relay-shell/blob/main/CHANGELOG.md)).

<span class="rs-unreleased">Not in v0.7.0</span> The dependency locks of v0.7.0
include `python-dotenv` 1.2.4. The current profiles use 1.2.5. Read the
[dependency review](release-trust.md#dependency-review-2026-12-28), including
the open AnyIO advisory. Record the approved commit and the matching profile
before stopping the service. Check the effective settings in a protected
environment if the service reads a `.env` file.

The `relay-shell` account must be able to read the checkout, because the installer builds as
that account. Ubuntu home directories are mode 0750, so do not keep the checkout in one. Use
a root-owned path such as `/opt/relay-shell-src` (mode 0755).

The installer needs the Python venv package, which Ubuntu cloud images do not
include.

```bash
sudo apt-get install -y python3-venv
```

For an upgrade, first retain and verify the complete recovery set in
[§11](#11-backup-and-restore). Stop the service and prevent other actors from
starting it until installation or recovery is complete. An enabled unit starts
again at boot, even on a partly installed runtime, so disable it as well. Skip
this command on a fresh host.

```bash
sudo systemctl disable --now relay-shell
```

From the checkout root:

```bash
sudo bash deploy/install.sh
```

The installer creates the service account and venv, selects the matching hashed
`requirements/runtime-py3.12.txt` or `runtime-py3.14.txt` profile, and builds the
wheel separately with locked build tools. Dependencies require hashes and binary
wheels; the built project wheel is installed without resolving dependencies.
It reconciles the dedicated runtime distribution inventory and verifies it.
An existing venv selects its own interpreter; unsupported profiles fail before
runtime mutation. Keep operator tools out of this venv.

Installation never starts or enables the service. Ordinary failures restore the
managed runtime/configuration from a root-private transaction snapshot; an
interrupted transaction blocks another install until reviewed recovery.
OAuth, SSH trust and audit state are outside that rollback. See
[installer failure recovery](#11c-installer-failure-recovery) and
[interruption recovery](#11d-recovery-after-an-interrupted-installer).
Review the unit and effective configuration before activation.

<span class="rs-unreleased">Not in v0.7.0</span> If the transaction driver fails before publishing a
pending record, the installer reports the preparation failure and retains
the snapshot. It has not yet changed the managed targets. Check the original
error before retrying. An interrupted begin with a pending record still
requires restoration, as does a failure after mutation starts.

### Validate the service configuration

On a fresh install, edit `/etc/relay-shell/relay-shell.env` before starting.
**Set `RELAY_SHELL_TRANSPORT=http` for the systemd HTTP service.** The
installer copies `.env.example`, which selects `stdio`. systemd's
[`EnvironmentFile=`](https://man7.org/linux/man-pages/man5/systemd.exec.5.html)
overrides the unit's `Environment=` values. Review any `.env` in the working
directory too. It supplies settings missing from the process environment.
Never source an environment file as shell code.

Check the standard layout in a transient unit with the same account,
working directory and configuration file. Adapt the check if local drop-ins
change that context. Keep diagnostics private.

```bash
sudo systemd-run --wait --pipe --collect \
  --property=User=relay-shell --property=Group=relay-shell \
  --property=WorkingDirectory=/var/lib/relay-shell --property=UMask=0077 \
  --setenv=RELAY_SHELL_TRANSPORT=http \
  --property=EnvironmentFile=/etc/relay-shell/relay-shell.env \
  /var/lib/relay-shell/venv/bin/relay-shell --check-config
```

<span class="rs-unreleased">Not in v0.7.0</span> Use a separate invocation for each of `--check-config`,
`--verify-deploy`, `--verify-audit`, `--auth-list`, `--auth-import-client`, `--auth-approve` and
`--auth-reject`. Combining modes exits with status 2 before performing any
of the requested actions. Use `--version` alone.

`--check-config` loads the settings, builds the server and checks the audit
sink without starting a transport. It can create audit and OAuth state.
Expect exit 0, `transport=http`, the chosen policy and the intended audit path.
An initialization failure or degraded sink returns 2. Resolve a mismatch
before starting. This check does not exercise the listener, client or sudo.

## 3. systemd

`deploy/systemd/relay-shell.service` plus the `relay-shell.service.d/hardening.conf`
drop-in. This is a resource envelope, not a containment boundary. Resource
caps (`MemoryMax`, `CPUQuota`, `TasksMax`), restart limits and umask 0077 remain.
`TasksMax=128` counts every process and thread in the unit, the commands' children
included; raise it together with `RELAY_SHELL_MAX_SESSIONS` and
`RELAY_SHELL_MAX_CONCURRENT_CALLS` (defaults 64 and 32) if a busy relay reaches it.
`MemoryMax=1024M` covers the same processes together. In v0.7.0 the manager's
default OOM policy applies, so one command running out of memory can cost every
session. Raise the limit before you run memory-heavy work through the relay.

<span class="rs-unreleased">Not in v0.7.0</span> The drop-in sets `OOMPolicy=continue`. When the kernel kills
only a child, systemd leaves the relay and other sessions running. The limit
still applies to the whole unit. If the relay itself dies, `Restart=on-failure`
still applies subject to the start limit. A whole-cgroup kill can still end
all sessions. Check `systemctl show relay-shell -p OOMPolicy -p MemoryMax` and
the journal on the installed host. Check the command's effects before retrying.

The host capability set and filesystem view are preserved explicitly. In
particular, `ProtectClock`, `ProtectKernelLogs` and `ProtectKernelModules` remove
capabilities even from later sudo processes; `PrivateTmp` creates a separate
mount namespace. They are disabled for the administrator execution contract.
Authentication, auditing and tool admission policy remain unchanged. Optional
systemd credentials are independent of these settings.

The installer installs the unit and drop-in and reloads systemd. Review
local overrides, SSH trust, audit retention and the network boundary before
activation. When ready, enable and start the service.

```bash
sudo systemctl enable --now relay-shell
systemctl is-active relay-shell
systemctl show relay-shell --property=MainPID,User,Group,FragmentPath,DropInPaths
```

### Verify the running service

1. Check both `/healthz` and `/readyz` (§9). Call `server_info` through the
   intended client and check the version, policy, warnings and audit state.
   Confirm that the call has a corresponding record at the intended sink.
2. Match the service's current `MainPID` to its actual launch path. The
   `/proc` executable link may resolve to the base interpreter. In the
   standard layout,
   `sudo -u relay-shell /var/lib/relay-shell/venv/bin/relay-shell --version`
   identifies the installed code
   without loading settings. Compare it with `server_info`. A running process can still
   have an older version loaded. Check the distribution metadata against the reviewed lock and
   deployment receipt, then recheck the PID.
   Do not copy command lines, environment dumps or raw tool responses to an issue.
3. For the administrator deployment, run the following read-only check as
   one `shell_exec` call through that client. This compares the elevated
   process with PID 1 on the intended host. It prints only pass/fail fields.

```bash
sudo -n /usr/bin/python3 -I -B -c '
import os, sys
def status(pid):
    with open(f"/proc/{pid}/status", encoding="utf-8") as f:
        return {k: v.strip() for k, v in (line.split(":", 1) for line in f)
                if k in {"NoNewPrivs", "CapEff", "CapBnd"}}
own = status("self")
host = status(1)
checks = {
    "uid_gid": os.getresuid()[:2] == os.getresgid()[:2] == (0, 0),
    "no_new_privs_clear": own["NoNewPrivs"] == "0",
    "capabilities": own["CapEff"] == own["CapBnd"] == host["CapBnd"],
    "namespaces": all(os.path.samefile(f"/proc/self/ns/{ns}", f"/proc/1/ns/{ns}")
                      for ns in ("user", "mnt")),
}
print(checks)
sys.exit(0 if all(checks.values()) else 1)
'
```

Expect `[exit 0]` and four true values. Check the exit code even if MCP
reports no tool error. A completed check can return `[exit 1]` with
`isError` false ([ADR 0016](adr/0016-protocol-error-flag.md)).
A failed comparison or inaccessible `/proc` leaves the full-root
contract unverified. Confirm the target, then independently check the
effective sudo policy, unit overrides and host namespaces. Do not broaden
grants automatically. A local login test cannot establish what a client
can do through the service. In a container, PID 1 may itself be isolated
from the host. See
[ADR 0002](adr/0002-no-sandbox-full-access.md).

### 3a. Host integrity + config-drift monitoring (recommended)

The systemd confinement above is deliberately partial (ADR 0002): the executor
is unsandboxed by design, so the deploy host cannot *prevent* the service
account from touching the filesystem, and in privileged posture (root/sudo) it
can touch `/etc`, the unit files, even the relay binary. Where prevention is
intentionally absent, **detection** is the compensating control, as the audit
chain (§6a) is for the log. These are host-admin tools, not part of the relay;
configure them on the host, outside the service.

- **`etckeeper`**: put `/etc` under version control (git + a package-manager
  hook) so every config change is diffable and revertable. A privileged edit
  through the relay of `/etc/sudoers.d`, a systemd unit, or `sshd_config`
  then shows up as a committed diff instead of a silent mutation. Pair with a
  periodic `etckeeper vcs log` review or an off-host push of the `/etc` repo.
- **`AIDE`** (or Tripwire): a file-integrity baseline over the things that
  should *not* change between deploys: the relay binary / venv
  (`/var/lib/relay-shell/venv`), the systemd unit + `hardening.conf` drop-in, the
  `EnvironmentFile` under `/etc/relay-shell/`, and the OAuth state dir's
  permissions. A timer-driven `aide --check` alerts on an unexpected change (a
  swapped binary, a loosened unit, an altered drop-in). **Exclude the live audit
  log** from the baseline (it grows by design); its integrity is the §6a hash
  chain's job, not AIDE's. Re-baseline (`aide --update`) as part of the release
  procedure so a legitimate upgrade is not a false positive.
- **`fail2ban`**: watch `sshd` and the TLS edge (repeated Caddy 401/403 from
  outside the CIDR allowlist, §4) and ban brute-force sources. The relay's own
  SSH is *outbound*, but the host still runs `sshd` for admin and exposes the
  HTTP edge; fail2ban bounds credential-guessing against both.
- **`lynis`**: a periodic host hardening audit (run on a timer, track the score
  across runs). It surfaces drift in the host's own posture (kernel params, PAM,
  file perms) that sits underneath everything the relay depends on.

None of these is installed by `deploy/`; host hardening is the operator's
domain and the right tool set varies by distro and fleet-management stack. An
unsandboxed, possibly-privileged service raises the value of host-level
integrity and config-drift monitoring, so pair the in-app controls (audit chain,
redaction, tiered policy) with host-level detection.

## 4. Network edge (HTTP transport)

<span class="rs-unreleased">Not in v0.7.0</span> With OAuth disabled, the MCP route checks `Host`
and any supplied `Origin` for every accepted loopback bind, including
addresses such as `127.5.5.5`. It accepts the configured literal and the
SDK's usual loopback names, with HTTP origins and numeric ports. Clients
can omit port 80. The SDK rejects a foreign host with 421 and a foreign
origin with 403. Native clients can supply their own headers. Keep the
listener and the separate health and metrics routes behind the edge.

The HTTP transport binds `RELAY_SHELL_HTTP_HOST:RELAY_SHELL_HTTP_PORT`, which
defaults to `127.0.0.1:8080` (loopback by design), so a reverse proxy (below)
is the only thing that should face the network. You can retarget the bind (a
different loopback port, a container's internal interface), but do **not** bind
a non-loopback address without the edge protections here: the service stands up
no TLS or source-IP filtering of its own. Terminate TLS and restrict by source
IP at a reverse proxy. `deploy/Caddyfile` is shipped parameterized through
environment variables and provides:

- automatic TLS via ACME from the configured directory (`RELAY_SHELL_EDGE_ACME_CA`,
  Let's Encrypt production by default),
- an `@blocked` matcher that returns 403 to sources outside the allowlisted
  CIDRs on routes other than the public OAuth paths,
- HSTS / `X-Content-Type-Options` / `X-Frame-Options` / `Referrer-Policy` /
  `Content-Security-Policy` (`default-src 'self'; frame-ancestors 'none'; base-uri 'none'`),
  and the `Server` header removed,
- a [request body limit](https://caddyserver.com/docs/caddyfile/directives/request_body)
  of 64,000 bytes (`64KB`) on the public OAuth paths,
- an access log that drops the `Location` response header, which carries the authorization
  code on the `/authorize` redirect,
- `reverse_proxy` to the loopback MCP port.

<span class="rs-unreleased">Not in v0.7.0</span> The access log filter also removes the OAuth `state` query
parameter from request URIs and parseable `Referer` URLs, and removes
`Mcp-Session-Id` from both request and response headers. This applies only
to Caddy's access log. Clients and upstreams still receive these fields.
Query filtering can reorder other parameters in the log. Treat access logs
as sensitive. They still contain addresses, `client_id`, other request
headers and potentially malformed input. Review retention and access for
earlier records and other log destinations separately.

<span class="rs-unreleased">Not in v0.7.0</span> The relay's HTTP entry point also removes the entire
query string from Uvicorn access records. It keeps the method, path and
status. Requests and OAuth callbacks are unchanged. If the access log
format changes, the relay reports a warning and omits the request details.
Check that access records still show the path and status after an upgrade.
Keep secrets out of paths. Review earlier records, proxy logs, error logs
and tracing separately. If you embed the ASGI app, configure your own
server's logging.

Set the allowlist to the CIDRs of your MCP client only. The OAuth browser
endpoints (`/authorize`, `/.well-known/oauth-authorization-server`,
`/.well-known/oauth-protected-resource*`, `/register`, `/token`, `/revoke`)
are publicly reachable for the OAuth flow; every other path (`/mcp`, `/metrics`, `/healthz`,
`/readyz`, other `/.well-known/` paths) is CIDR-restricted. MCP tool traffic is
CIDR-restricted, including when upstream OAuth is disabled. The default loopback-only allowlist
denies remote MCP clients with 403. Enabling OAuth does not bypass this gate;
allowlist the client's source CIDRs. Do not use an all-address allowlist while
upstream authentication is disabled.

Restrict inbound web traffic at the host firewall to ports 80 and 443.
Keep the proxy CIDR check, OAuth and the relay's policy and audit controls.

### Public OAuth request limits

The template's body limit applies to the public paths above, including for
allowlisted clients. [Caddy 2.11.8](https://github.com/caddyserver/caddy/releases/tag/v2.11.8)
introduced immediate HTTP 413 responses for a declared `Content-Length`
above the limit. Without a declared length, Caddy enforces the limit as
the body is read. Check the installed version and any vendor backports
before relying on early rejection.

The rule does not cover `/mcp`. The relay checks `RELAY_SHELL_MAX_INPUT`
**after parsing**, counting characters in a tool call's policy text.
It cannot bound the HTTP body or the number of requests.

**Optional OAuth request limits (A14-D10).**
With HTTP and OAuth enabled, `RELAY_SHELL_AUTH_REQUESTS_PER_MINUTE` sets a separate
rolling limit on each of the four [OAuth routes](auth.md#optional-request-limits). The
default is `0` (off). Choose a rate from observed bursts, including sign-in and
refresh after reconnects. A single client can exhaust one route for
everyone. Each relay process has its own budget and a restart resets it.
The limit does not protect the network, discovery endpoints or `/mcp`.

The shipped Caddyfile has no
request-rate limiter. Caddy's [rate limit module](https://caddyserver.com/docs/modules/http.handlers.rate_limit)
is an optional extension. Limiting new connections at the firewall still
allows multiple requests on one [HTTP/2 connection](https://www.rfc-editor.org/rfc/rfc9113#section-5).

Test the relay and any edge limits in an isolated environment before
enabling them. Use a trusted edge for per-client or fleet-wide limits.

1. Use [per-route limits](https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/)
   based on normal bursts and shared client addresses. Keep capacity for
   `/revoke` when registration or token traffic is busy.
2. Verify the source address at the edge. The template's
   [`remote_ip` matcher](https://caddyserver.com/docs/caddyfile/matchers#remote-ip)
   sees the direct peer. Placing another proxy in front changes that peer.
   Never use a caller-supplied forwarding header as proof of identity.
3. Use synthetic requests against a test upstream. Check that normal requests
   pass, excess requests receive [HTTP 429](https://www.rfc-editor.org/rfc/rfc6585#section-4)
   with `Retry-After` and requests pass again after the window. Verify
   that a registration burst leaves revocation available. Keep `/mcp` and health routes
   blocked from outside the allowlist. Record status and counts only.
4. If normal use or revocation fails, restore the previous limit policy.
   Apply relay setting changes with a planned restart and repeat the
   access checks. Keep OAuth, CIDR restrictions and body limits in place.

### Site-specific public `/mcp` exception (not the default template)

A deployment may deliberately place `handle /mcp` **before** the `@blocked`
CIDR matcher to support OAuth-authenticated clients without fixed source IPs.
This is a material exposure change: any Internet source can reach the relay's
MCP authentication boundary. It is **not** implemented by the shipped template
or `install-edge.sh`, and `relay-shell --verify-deploy` must report Caddyfile
drift for such a deployment. Treat the deviation as an explicitly owned,
reviewed site override, not as a reason to disable drift checks or copy the
exception into all installations.

**Never use this exception with the built-in public-client flow**
(`token_endpoint_auth_method=none`): client approval is not user authentication,
and the built-in `/authorize` flow has no login/consent step (see `docs/auth.md`).
Require an independently authenticating identity-aware proxy/IdP, or verified
confidential-client authentication with protected client secrets, before
allowing Internet reachability of `/mcp`. Treat approval of a public client
or loss of the stronger authentication boundary as an immediate revocation or
route-closure trigger. Reapprove the exception at least every 90 days and
whenever the OAuth configuration, approved clients, reverse proxy, or threat
model changes. Identify an owner and record an expiry date in the operational
change record; do not assume this documentation grants blanket approval.

Before retaining or reapplying this override, independently verify that OAuth
is enabled at the *actual upstream*, that unauthenticated and malformed bearer
requests to the public `/mcp` route receive HTTP 401, that a valid client
credential is accepted only with the intended audience/scopes, and that
revoked/expired/wrong-audience tokens fail. Check both IPv4 and IPv6 entry
paths and confirm the public discovery endpoints remain reachable. HTTP 401
alone proves only rejection; it does **not** establish authenticated tool
authorization. Do not put bearer tokens in terminal history, proxy access
logs, CI artifacts, or issue reports. Use short-lived credentials from a
protected test client for positive-path checks.

Back up the live Caddyfile and the associated EnvironmentFile before changing
this exception. Validate a candidate with the same environment as the service,
then reload Caddy and retest the negative and positive authentication paths.
Restoring the previous files and reloading Caddy is the configuration rollback.
A non-disruptive rollback-path rehearsal on 2026-10-22 used an isolated Caddy
instance derived from the shipped restricted template. With a loopback-only
test listener, temporary log path, disabled ACME/admin endpoints, and a test
allowlist excluding the request source, `/mcp` returned HTTP 403 before any
upstream authentication. This verifies the restricted template's denial
mechanism, **not** a live reload/rollback or public-origin network path.
Do not run the edge installer over an approved site override without first
reconciling the intended route: its managed template is CIDR-restricted.

After approval, establish a separately protected checksum/config-management
baseline of the **effective** Caddyfile, including the route exception, and
alert on any deviation from that approved baseline. One way is a root-owned checksum of
the file checked by a read-only, timer-driven systemd service; this repository ships no
such unit. Such a check detects changes but does not reload Caddy, rotate the baseline or
deliver alerts; configure notification routing separately.
The baseline is a recorded observation, not approval of the exception. The stock
`--verify-deploy` will continue to report `DRIFT` against the canonical
CIDR-restricted template; do not suppress that check without substituting a
site-specific check that detects *subsequent* unauthorized changes. Keep the
stock drift report as a documented exception until equivalent verification is
operational. Preserve the previous config and test rollback on a candidate:
restore the CIDR-restricted route, validate under the actual Caddy service
environment, and verify a source outside the allowlist receives HTTP 403
(or another explicit edge denial) for `/mcp`, not merely HTTP 401 from the
upstream authentication handler. Then restore the intended approved candidate
without disturbing the live service during rehearsal. An inability to prove
route closure blocks approval of the exception.

### 4a. Automated TLS (Caddy + Let's Encrypt)

`deploy/install-edge.sh` is the supported turnkey path. It installs Caddy
from the official apt repository (if missing), validates the parameterized
Caddyfile as a candidate and only then replaces the live one (keeping the previous file as
`/etc/caddy/Caddyfile.bak`; a candidate that fails validation leaves the live file
untouched), writes a systemd environment drop-in, and starts the service. Renewal is driven by Caddy's built-in ACME
scheduler, without cron or certbot.

Prerequisites: a public DNS A/AAAA record for the chosen hostname pointing
at this host, and TCP/80 + TCP/443 reachable from the internet (port 80 is
required for the HTTP-01 challenge).

```bash
# Set these in /etc/relay-shell/relay-shell.env. Explicitly exported EDGE values
# take precedence over that file; review the environment passed through sudo.
# Set at minimum:
#   RELAY_SHELL_EDGE_DOMAIN=relay-shell.example.org
#   RELAY_SHELL_EDGE_ACME_EMAIL=admin@example.org
#   RELAY_SHELL_EDGE_CLIENT_CIDRS="203.0.113.0/24 198.51.100.0/24"
sudo deploy/install-edge.sh
```

| Variable | Purpose |
|---|---|
| `RELAY_SHELL_EDGE_DOMAIN` | Public hostname presented in the TLS certificate. |
| `RELAY_SHELL_EDGE_ACME_EMAIL` | Contact email for the ACME account. |
| `RELAY_SHELL_EDGE_CLIENT_CIDRS` | Space-separated source CIDR allowlist (defaults to loopback only; remote clients get 403 until you set this). |
| `RELAY_SHELL_EDGE_UPSTREAM` | Loopback target (default `127.0.0.1:8080`). |
| `RELAY_SHELL_EDGE_ACME_CA` | ACME directory override; set to `https://acme-staging-v02.api.letsencrypt.org/directory` for dry runs against LE staging. |
| `RELAY_SHELL_EDGE_OPEN_FIREWALL` | Set to `1` to `ufw allow 80,443/tcp` if `ufw` is present. |
| `RELAY_SHELL_EDGE_VALIDATE_ONLY` | Set to `1` to check every value above against a strict shape (fully qualified domain, `user@host` email, `https://` ACME URL, `host:port` upstream with a valid port, IPv4/IPv6 addresses or CIDRs) and exit without needing root. The installer always runs this check first: a `}`, quote or space in a value would otherwise change the Caddyfile or the systemd environment file. A `0.0.0.0/0` or `::/0` CIDR is accepted but warned about, because it removes the source gate. |
| `RELAY_SHELL_EDGE_DRY_RUN` | Set to `1` as root to print resolved values and the parameterized Caddyfile, then exit before installation or Caddy validation. Keep this output private. `RELAY_SHELL_EDGE_VALIDATE_ONLY=1` exits earlier. Caddy substitutes the `{$RELAY_SHELL_EDGE_*}` placeholders at service start. |
| `RELAY_SHELL_EDGE_FORCE` | Set to `1` to overwrite an existing `/etc/caddy/Caddyfile` that this installer did not write. Without it, the installer refuses to clobber a Caddyfile that may serve other sites on the host. |
| `RELAY_SHELL_EDGE_CADDY_GPG_FPR` | Pin the Caddy apt repo signing key: the installer fails closed if the fetched key's fingerprint does not match (DEP-1). The key is fetched over TLS but otherwise trust-on-first-use; the installer always logs the observed fingerprint, so set this to that value (after confirming it at <https://caddyserver.com/docs/install>) to enforce it. Unset = unpinned, with a warning. Only used when the installer provisions Caddy via apt. The key is dearmored non-interactively, so the installer also works without a terminal (cloud-init, CI, `ssh` without `-t`); a failed download, an empty or unreadable key stops it with a `FATAL` message and no temporary key is left behind. |

The installer validates the Caddyfile as the `caddy` account that runs the service.
A Caddyfile or an access log that this
account cannot use stops the installation before the live file changes.

**If Caddy does not start after an installation with v0.6.0 or older**, look for
`opening log writer` in `sudo journalctl -u caddy`. That installer validated as root, which
could create the access log with root as its owner. Run the current installer again to repair
the owner, or do it by hand:

```bash
sudo chown caddy:caddy /var/log/caddy/relay-shell-access.log
sudo systemctl restart caddy
```

Explicitly exported `RELAY_SHELL_EDGE_*` variables override the operator file,
including an explicitly empty value (which fails validation when invalid).
Unset unintended exported overrides before applying file changes. Prefer explicit
`sudo --preserve-env=NAME,...` for the specific variables you intend to pass.

The installer is idempotent: re-run it after editing the env file to push
changes. Both installers create `/etc/relay-shell` as `0750`
(`root:relay-shell`, or `root:root` on an edge-only host without the `relay-shell` group),
not world-listable; systemd reads the EnvironmentFiles
as root, so the service is unaffected. The drop-in at
`/etc/systemd/system/caddy.service.d/relay-shell-edge.conf` is static and
references a managed `EnvironmentFile=/etc/relay-shell/relay-shell-edge.env`,
so user-supplied values never land inside systemd unit syntax. Cert state
persists under Caddy's data directory across restarts. See
[`docs/adr/0004-edge-tls-automation.md`](adr/0004-edge-tls-automation.md)
for the design rationale and rejected alternatives.

Operators running a non-Caddy edge (nginx, HAProxy, an upstream LB with
its own ACME integration) can still use the relay-shell service; the
loopback-bind contract and CIDR/header expectations described above are
all that matter.

### 4b. Opt-in SPIFFE gateway

Use this pattern for an automated HTTP client that already has a
[SPIFFE workload identity](https://spiffe.io/docs/latest/spiffe-about/spiffe-concepts/).
An operator-managed gateway checks the calling workload with mutual TLS.
The relay still checks the client's OAuth access token. The shipped Caddy
template and relay have no SPIFFE switch. Native support is deferred
([SPIFFE-1](runbook.md#spiffe-1)). Stdio, SSH host
verification, command policy and full host administration stay unchanged.

**Prepare a dedicated endpoint.** Use a disposable instance for the first
run. Keep a separate administration path and save the current gateway and
firewall configuration. Substitute your own domain and workload ID.

1. Use the [§5 HTTP and OAuth settings](#5-oauth-21-optional) with the
   default loopback upstream `127.0.0.1:8080`. Keep single-client lockdown
   and operator approval. Set the issuer to `https://relay-shell.example.org`
   and the resource to `https://relay-shell.example.org/mcp`.
2. Register the client workload with your existing issuer (for example,
   SPIRE). Give only that workload the ID `spiffe://example.org/ops/mcp-client`.
   Have the client obtain and renew its X.509-SVID (workload certificate)
   through the [Workload API](https://spiffe.io/docs/latest/spiffe-specs/spiffe_workload_api/).
   Keep the client's key, agent socket and issuer signing keys outside the
   relay's administrative reach. Trust only local processes you would allow
   to connect directly to the loopback upstream.
3. Use a SPIFFE-aware gateway on the relay host as the only network edge
   for this instance. Configure it to refresh the trust bundle from your
   trusted issuer. Use a server certificate the client validates for the
   public hostname. Request a client certificate during the TLS handshake.
   The HTTP path is known only afterwards, so allow a missing certificate
   for the browser flow and require a verified peer on every MCP request.

**Set the gateway routes.** Keep the [§4 protections](#4-network-edge-http-transport),
including source CIDRs, security headers, OAuth body limits and log redaction.
Apply these rules before forwarding to the loopback upstream.

| Route | Gateway policy |
|---|---|
| `/mcp`, all methods | Require an allowed source address **and** a valid [X.509-SVID](https://spiffe.io/docs/latest/spiffe-specs/x509-svid/) under the configured `example.org` trust bundle. Match the single URI SAN exactly to `spiffe://example.org/ops/mcp-client`. Reject other IDs even in that domain. |
| OAuth discovery, `/register`, `/authorize`, `/token`, `/revoke` | Preserve the public routes in §4 without requiring a workload certificate. Never rewrite them to `/mcp`. |
| `/healthz`, `/readyz`, `/metrics` | Restrict to monitoring sources. |
| Anything else | Deny. |

Set upstream `Host` to `127.0.0.1:8080`. Strip caller-supplied identity headers.
Pass the client's `Authorization` header unchanged. Never substitute a shared
gateway token or a JWT-SVID. [Approve the intended client](auth.md#operator-approval)
after registration and use the authorization code flow with PKCE. Audit
records and confirmations use the verified OAuth `client_id`. The two checks
do not bind the bearer token to the certificate or isolate
[shared sessions](auth.md#residual-sessions-and-forwards-are-shared-between-clients).

**Verify before switching traffic.** Keep secrets out of commands and logs.

- From an allowed source, use a valid token with a missing, expired or
  wrong-identity certificate. Expect TLS or gateway rejection before the
  upstream, even with a claimed identity header. Check IPv4 and IPv6 for a
  second listener, public `/mcp` exception or direct upstream access.
- With the expected certificate, a missing or revoked bearer must return
  HTTP 401. With both credentials, call `server_info` and check its audit
  record for the approved client ID. Test discovery and revocation without
  a client certificate.
- Rotate the certificate and trust bundle. Check that replacement credentials
  work and that peers lose access on expiry or removal of their trust anchor,
  including on reused connections. Set a maximum age for trust data and deny
  MCP requests if it is missing or stale. Never fall back to bearer-only access
  on gateway failure.

If a check fails, keep the machine route closed. Restore the last approved
gateway and firewall configuration. Reopen only after both denial and success
checks pass. Reconcile any interrupted commands before retrying them.

## 5. OAuth 2.1 (optional)

Authentication is **opt-in and off by default** (`RELAY_SHELL_AUTH_ENABLED`
defaults to `false`) and applies only to the HTTP transport. A fresh install
stands up no network listener unless you choose the HTTP transport; once you
do, enable OAuth for any exposure beyond a trusted loopback + edge.

```bash
RELAY_SHELL_TRANSPORT=http
RELAY_SHELL_AUTH_ENABLED=true             # default false; opt in explicitly
RELAY_SHELL_AUTH_ISSUER=https://relay-shell.example.org
RELAY_SHELL_AUTH_STATE_DIR=/var/lib/relay-shell/oauth
RELAY_SHELL_AUTH_SINGLE_CLIENT=true       # lock DCR after the first client registers
RELAY_SHELL_AUTH_REQUIRE_APPROVAL=true    # default: a new client stays pending until you approve it
RELAY_SHELL_AUTH_RESOURCE_URL=https://relay-shell.example.org/mcp  # exact public MCP endpoint tokens are bound to
```

`RELAY_SHELL_AUTH_RESOURCE_URL` (RFC 8707) defaults to the issuer URL when empty, so an upgrade does
not change the identifier already advertised; set it explicitly in a new deployment. Tokens issued
before resource binding existed are refused until re-authorized ([`auth.md`](auth.md#9-resource-binding-rfc-8707)).
The TTL settings (`RELAY_SHELL_AUTH_ACCESS_TTL` / `_REFRESH_TTL` / `_CODE_TTL`) are in the defaults
table in [`auth.md`](auth.md#defaults-at-a-glance).

**Approve your client.** A new registration is pending. The operator must
approve the expected client before it can authorize. Check the client ID and
redirect URLs through a trusted channel. Run the administration commands
against the service's actual state directory. They read their own environment.
For the default layout, list registrations with the following command.

```bash
sudo -u relay-shell env -C /var/lib/relay-shell \
  RELAY_SHELL_AUTH_STATE_DIR=/var/lib/relay-shell/oauth \
  /var/lib/relay-shell/venv/bin/relay-shell --auth-list
```

`env -C` sets the working directory. The command looks for a `.env` file there, and the
account cannot search your home directory.

After verification, replace `--auth-list` with `--auth-approve CLIENT_ID`,
substituting the verified ID. List the registrations again to check the result.
Single-client lockdown blocks additional registrations once one client exists.
<span class="rs-unreleased">Not in v0.7.0</span> With lockdown off and approval on, up to 128 pending
registrations are admitted. Approve a verified client within 24 hours.
Review any registration marked as carried over. Without `approvals.json` the
provider treats an unmarked store as predating the gate. A pending timestamp
or imported HTTPS ID prevents carry-over of the whole store. Restore the
matching state files and check [operator approval](auth.md#operator-approval).

<span class="rs-unreleased">Not in v0.7.0</span> For [offline client import](auth.md#offline-client-import)
use the complete service environment as in the `--check-config` example.
The list command above passes only the state path. Confirm the effective
lockdown and approval settings before importing a client.

A plain install includes the HTTP dependencies. The `[http]` extra remains
an empty alias. The state directory contains `clients.json`, `approvals.json`,
`codes.json` and `tokens.json`. The relay stores authorization codes and
access and refresh tokens by hash. Refresh tokens rotate on use and expiry
is checked on read.
**A confidential client's secret can be present in clear text in `clients.json`.**
Protect the entire directory and its backups. See the [OAuth lifecycle](auth.md).

<span class="rs-unreleased">Not in v0.7.0</span> Give the service a dedicated local directory without
symlinks or `..` path components. The service and CLI need advisory file
locking. With HTTP and OAuth enabled, run `relay-shell --check-config`
as the service user before reopening access. It constructs the provider
and can perform existing migrations. Back up all four files together first.

## 6. Audit

The installer creates the default `/var/log/relay-shell/audit.jsonl` only
when absent, attempts `chattr +a` and installs the logrotate policy. It warns
if append-only could not be set. Verify the actual file before accepting calls.

```bash
sudo stat -c '%U:%G %a %F' /var/log/relay-shell/audit.jsonl
sudo lsattr /var/log/relay-shell/audit.jsonl
sudo logrotate --debug /etc/logrotate.d/relay-shell
```

Expect a regular file owned by `relay-shell:relay-shell`, mode 0600, with
`a` in its attributes. Never initialize an existing log from `/dev/null`.
If `RELAY_SHELL_AUDIT_PATH` differs, align the directory, rotation policy,
shipper and verifier. Debug mode checks the rotation plan without rotating.
Check a real rotation and the off-host copy separately.

`RELAY_SHELL_AUDIT_FORMAT` controls serialization for downstream SIEM ingest:
`jsonl` (default), `cef`, or `leef`.

The bundled logrotate policy rotates daily and keeps 90 dated archives
(`audit.jsonl-YYYYMMDD`). The newest stays uncompressed. Older ones use
gzip. `firstaction` clears the append-only bit to allow compression and
renaming. `postrotate` attempts to restore it on the new active file.
`lastaction` covers the archives and active file, including after a failed
rotation. The flag offers no protection while clear. Verify the attributes
after rotation and investigate failures. **Ship the log off-host** and
alert on gaps. Root on the relay can rewrite local evidence.
[`docs/audit-shipper.md`](audit-shipper.md) has worked examples for
Vector, Fluent Bit, and `journalctl` → `systemd-journal-remote`.

### 6a-i. Cancelled calls and the write-ahead record

A relay that shuts down cancels the calls it is running. Whether a client can cancel a call
depends on how it is connected:

| Client | How it cancels a call |
|---|---|
| stdio | `notifications/cancelled`, or by closing the input |
| HTTP, protocol revision `2026-07-28` | By closing the connection |
| HTTP, an older revision, default settings | The client cannot cancel the call |
| HTTP, an older revision, optional protocol sessions | <span class="rs-unreleased">Not in v0.7.0</span> `notifications/cancelled` on the same session |

A call cancelled during execution is audited with `action=cancelled` (output hash of
the fixed marker `[CANCELLED]`, `exit_code` null) and counted on `/metrics` as
`outcome="cancelled"`. The relay sends SIGKILL to the local command's process group
and requests remote termination. <span class="rs-unreleased">Not in v0.7.0</span> The local signal reaches the original
group even after the shell exits. A process that left the group or a remote command may
continue. Reconcile the outcome before retrying a mutation.

<span class="rs-unreleased">Not in v0.7.0</span> Cancelling a local one-shot launch keeps its execution
slot while the relay waits for the process handle, signals the group and
waits up to three seconds for cleanup. A stalled launch can still hold a
slot. The control tools stay available. Check the target before retrying.

A call cancelled while it still waited for an execution slot never started: it is audited with
`action=cancelled_queued` and no `intent` record, and counted as `outcome="cancelled_queued"`
([ADR 0017](adr/0017-bounded-execution-lane.md)).

**Over HTTP the protocol revision decides.** Under `2026-07-28` a closed connection
[is the cancellation](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/cancellation).
A client that gives up, a proxy timeout and a network failure all look the same to the relay,
and each one stops the call. Give the client and every proxy a timeout that covers the wait for
an execution slot and the command, or run long work in a session or a `systemd` unit, which a
disconnect does not stop. If the client disconnects while a session is starting, look for the
session in `session_list`. A client that sends more data on the connection before it has the
answer, such as a second request, hides a later disconnect: that call runs to its end.

Under an older revision a disconnect
[is not a cancellation](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports).
By default HTTP is stateless. The relay cannot match an older client's
`notifications/cancelled` to a call. Set a `timeout` that fits the work.
The call can run to completion even if nobody reads the result.

Check the **request revision** before relying on cancellation.
<span class="rs-unreleased">Not in v0.7.0</span> Call `server_info` through the intended client and
inspect `transport` and `protocol_version`. Over stateless HTTP each
request stands alone. The field describes that call only. An absent
version header selects the SDK's legacy default (`2025-03-26` in 2.4.0).
A missing field or `null` gives no assurance. An advertised revision
alone cannot tell you whether the client uses it or the proxy forwards
a disconnect.

In loopback tests with the default settings, the Python MCP SDK 2.4.0
negotiated `2025-11-25` with `initialize()` and
`2026-07-28` with `discover()`. Cancelling one client task let its command
finish in the first case and stopped it in the second. The other client's
command finished in both. Set the tool's `timeout` separately from the
client's read timeout. If a reply is lost, check the audit record and the
target state before repeating an operation.

<span class="rs-unreleased">Not in v0.7.0</span> **Optional legacy sessions.** For a client that sends a
cancellation notification, set `RELAY_SHELL_HTTP_LEGACY_SESSIONS=true`
with `TRANSPORT=http` and `AUTH_ENABLED=true` under the same prefix.
Keep a single relay process. Check `server_info.http_legacy_sessions`
after restarting. Revision `2026-07-28` still uses disconnects. Older
clients must initialize, return the `Mcp-Session-Id` response header with
each subsequent request and send `notifications/cancelled` with the
original request ID. A disconnect alone still leaves the call running.

- Forward session headers over TLS in both directions. Exclude them from
  proxy, client and tracing logs. Verify the [OAuth grant binding](auth.md#legacy-http-sessions).
  Keep DELETE available for closing a session and a separate connection
  available for cancellation. The relay returns 405 for a standalone GET
  event stream. It keeps no replay store.
- Each process has 32 legacy protocol slots, separate from `MAX_SESSIONS`
  for interactive shells. All clients share the slots. An active HTTP
  request holds its session open. An idle session expires after five
  minutes. A full pool returns 503 on new sessions. Close unused sessions
  and check for stalled calls or clients before retrying initialization.
- A cancellation notification can return 202 before cleanup finishes.
  Check the audit and target state. DELETE closes the whole protocol
  session and can interrupt its other calls. After 404 or a restart,
  initialize a new session. Never replay a mutation on that basis alone.
- To disable, reconcile outstanding work, drain the clients, set the flag
  to `false` and restart. In-memory protocol sessions disappear. Verify
  the new setting and keep timeouts on older clients.

`ssh_upload` and `ssh_download` have no deadline unless you pass `timeout`.
<span class="rs-unreleased">Not in v0.7.0</span> A positive timeout covers SFTP setup and copying after SSH login.
A late channel is closed without starting a copy. Once copying starts, check the
destination for partial files on a timeout or lost connection. See the
[transfer limits](tools.md#ssh_upload-ssh_download) for login and cleanup time.

**After a lost connection, a missing record does not prove that the call did not run.** The
completion record is written when the call ends, so the call can still be waiting or running.
With `RELAY_SHELL_AUDIT_INTENT=true` a call also writes an `intent` record when it starts, but
not while it waits for a slot. Look the call up with `audit_tail` and check the target. Repeat
it only when you know that the first call can no longer run.

The completion record is written when the work returns, so a crash or SIGKILL of
the relay itself mid-command leaves no record of a command that may have run. Set
`RELAY_SHELL_AUDIT_INTENT=true` to also append an `action=intent` record (same
`args`, `exit_code` null) *before* the work starts; the completion record
follows. Default off keeps one record per call and every record byte-identical.
`server_info.audit.intent` reports the live state. Count the terminal record
once per call. An intent alone cannot tell you whether the command started.
When confirmation binds files, the relay checks them again after the intent
append. A change produces `confirm_stale`
and requires fresh confirmation.

**Slow audit writes.**
Set `RELAY_SHELL_AUDIT_OFFLOAD=true` to let the event
loop handle unrelated work during a tool append. The default is `false`.
Check `server_info.audit.offload` for the configured mode. At most one tool
append per logger is submitted to the executor. Other tool callers wait in
arrival order and retain their own requests and results. This does not limit
incoming traffic. Keep the execution and transport limits appropriate for
the host. A stuck disk or lock can still delay replies and shutdown.

The relay waits for each append attempt, including on cancellation. A caller
cancelled during intent never starts work and gets a `cancelled` record.
If work already finished, the terminal record keeps its actual outcome even
when the client misses the response. A consumed confirmation stays spent.
Reconcile effects before retrying. If the executor is unavailable, the relay
marks the audit sink degraded and attempts the append synchronously. Check
the worker pool and storage, then verify the log. To return to synchronous
writes, unset the option or set it to `false` on the next planned restart.

### 6a-ii. Input typed into sessions

`session_send` often carries a secret without a keyword, such as a `sudo`
password. At a secret prompt the audit record replaces `data` with a fixed
marker and withholds its digest. A signed confirmation shows the same marker.
The relay recognizes a secret prompt by either sign:

- **The text.** The last output line reads like `[sudo] password for bob:`,
  `Enter passphrase for key ...:` or `Verification code:`.
- **The terminal**, in local sessions only. Echo is off, and the other terminal
  settings are those of a program that reads a password.

<span class="rs-unreleased">Not in v0.7.0</span> The text check ignores a wider range of terminal control
sequences when reading a prompt or a masked answer. A missing, unfamiliar
or delayed prompt can still leave input in a record or a signed line.

Input typed at the prompt of an interactive `bash`, `zsh`, `fish` or `python3` is
recorded. These programs also turn echo off, because they show the typed
characters themselves, so v0.6.0 withholds every command typed there. With v0.6.0, use
`shell_exec` or `shell_script` where the record must name each command, or start the
session with `/bin/sh`.

A line can be typed in several calls, and only the last one sends Enter. If that call needs a
signature, the plan shows its text as `data` and everything sent since the last Enter as `line`
(v0.6.0 shows only the text of the last call).
Keys that edit the line are shown as they were sent, for example `\u0017` for Ctrl-W, because their
effect depends on the program that reads them. An Enter directly behind a control character that the
relay does not model, for example Tab or Esc, or behind an unfinished escape sequence, may not have
submitted the line. The plan then still shows what came before it.

<span class="rs-unreleased">Not in v0.7.0</span> With signature approval the relay also refuses a
Tier 3 send if a key could change earlier text and the input or line
contains a masked or withheld value. This applies in hash mode too.
The audit record says `confirm_ambiguous`. No token is issued or used.
A refusal leaves earlier input at the terminal. Check the program before
closing the session. Do not send Enter to clear it.

If both do not fit into the 4,096 characters of a plan, the call is refused. Shorter calls do not
help then, because they add to the same line. Close the session with `session_kill`, start a new one
and send a shorter line. Do not clear the line with a key such as Ctrl-U: the program can keep the
line, and the next Enter then runs it.

If the policy mode is not `open`, or if a deny pattern or the confirmation is set, the relay checks
the whole line, however many calls type it (v0.6.0 checks
only the last 4,096 characters). It refuses a line over `RELAY_SHELL_MAX_INPUT`. Closing the
session is the way out there too.

Texts for one session are sent one after the other.
With a policy or the confirmation, a call also fails with `nothing was sent` if the unfinished line
of the session is no longer the one that it was checked behind. Look at the output of the session,
then issue the call again.

With `RELAY_SHELL_AUDIT_SESSION_INPUT=hash` the plan shows `line_sha256`. If an earlier part may be a
secret, `line` is the marker. Of a loop or another command typed over several lines, the plan shows
only the last one. Use `shell_script` for such a command.

At a prompt that only its text identifies, as over SSH, the rest of a secret that arrives in
several calls stays withheld until Enter submits the line or other output follows.
A line break alone does not count as other
output, because the masked echo of a long secret can wrap.

**Commands the log does not name.** Some local programs pass the terminal through: `ssh` with
a remote terminal, `tmux`, `screen`, `script` and a shell that `sudo` started. The relay cannot
see whether something behind them reads a password, so it withholds everything typed there,
commands included. The same holds for full-screen programs such as `less` and `vim`. An approver
then sees the marker instead of the command and should not sign it. Use `ssh_exec` or
`ssh_spawn` instead of a local `ssh`, and `shell_exec` where the record must name the
command.

**What can still reach the log.** Other input uses pattern redaction by default. A secret is
recorded when the relay sees neither sign:

- The prompt text is unknown, and it is an SSH session. The relay cannot read the terminal
  settings there.
- The prompt text is unknown, and the program reads the secret like a line editor. Examples
  are `read -s` in `fish`, with its default prompt too, `read -e -s` in `bash`, and a Node.js
  program that uses `setRawMode`. v0.6.0 withholds these.
- Such a program masks the secret with another character than `*`, `•` or `●`, and the secret
  arrives in several calls. The first call is withheld if the prompt text is known, the others
  are not.
- The secret is sent before the prompt appears, for example in the same call as the command.

A password on a command line is masked only up to a correction such as Backspace. What follows the
key is recorded, because it could be a command (v0.6.0 masks it). On the rest of that
line, and behind a typed comment that the redactor cannot close, such as `# don't`, a quoted
password is masked only up to its first blank or shell operator. The security policy lists
[every secret that stays visible](https://github.com/rmednitzer/relay-shell/blob/main/SECURITY.md#what-redaction-covers).

Send a secret in a call of its own, after the prompt is on the screen.

`RELAY_SHELL_AUDIT_SESSION_INPUT=hash` records `data_len` and `data_sha256`
for other input. Protect hashes too, especially for short or predictable values.
`server_info.audit.session_input` reports the active setting.

`data_len` counts characters in the supplied text, before `enter` adds a
newline. The reply counts the UTF-8 bytes sent to the terminal, including
the optional newline (v0.6.0 counts characters).

### 6a. Tamper-evident chain (optional)

`chattr +a` and off-host shipping protect the log, but neither makes a
*single altered record* detectable, and the shipper has a flush window. Set
`RELAY_SHELL_AUDIT_CHAIN=true` (requires `RELAY_SHELL_AUDIT_FORMAT=jsonl`) to
add a per-record hash chain ([ADR 0007](adr/0007-audit-hash-chain.md)): each
record carries `seq`, the previous record's `prev` hash, and its own `chain`
hash. Default off keeps the record byte-identical; `server_info.audit.chain`
reports the live state.

**Several relay processes can share one chained log**
([ADR 0019](adr/0019-shared-audit-chain.md)). Every stdio client starts its own relay
process, and a stdio client can run next to the HTTP service. Chained writers serialize on an
advisory `flock` of `.<log name>.lock` beside the log (`.audit.jsonl.lock` for the default
path; mode 0600, opened without following symlinks, created on first use) and continue from
each other's last record. The leading dot keeps the lock file out of every `audit.jsonl*`
match: logrotate, rotated-sibling discovery, and the evidence verifier and sync (§6c) never
treat it as a log segment. Do not rename it or widen those patterns. The directory must let
the service create the file (the installer makes it owned by the service account), and every
process sharing the log must run as that account: the log and the lock file are both mode
0600, and a lock file created by another user (root included) leaves the service without the
lock. `server_info.audit.chain_lock` is `true` while the lock file is held open. If it
cannot be opened (an unwritable directory, a symlink or a non-regular file at that path), the
logger keeps the single-process behaviour and a second concurrent writer forks the chain,
which `--verify-audit` reports as a break. All processes sharing a log must use the same
`RELAY_SHELL_AUDIT_CHAIN` and `RELAY_SHELL_AUDIT_FORMAT`; an unchained writer's records end
the chain. The lock is advisory and coordinates relay processes only: anything else appending
to the file breaks the chain, as before. If the log cannot be written, the chain still
advances in memory and the missing record shows up as a `seq` gap on verification.

**What the chain proves, and what it does not.** From a single file the chain
detects any **edit, insertion, reorder, or interior deletion** by recomputation,
including from the shipped copy, without trusting the relay host.
**Head-truncation** (excising leading records) is caught by the genesis anchor.
**Tail-truncation** (dropping the newest records) leaves a shorter but valid
prefix and is *not* detectable from the file alone; catch it by comparing
against the off-host copy, which has the later records. This split is by design
(ADR 0007 delegates durability/truncation defense to off-host shipping).

`--verify-audit` is **fail-closed**: it exits 0 only when the file exists,
carries a chained record, verifies clean, and is genesis-anchored; a missing /
empty / unchained log, a broken chain, or a non-genesis start (head-truncation)
exits 2. A line that is not JSON is a break anywhere in the file, before the
first chained record too: there it is usually the fragment of a first append cut
short by a crash or a full disk, whose record is lost. Unchained JSON records
before the chain are skipped. Enable chaining on a **freshly rotated** log so the
chain runs from genesis (a log that still holds CEF or LEEF lines before its
chain fails verification).

<span class="rs-unreleased">Not in v0.7.0</span> Both verifiers require UTF-8 JSON objects with unique field
names, finite numbers and at most 512 levels of objects and arrays. A record
with any chain field needs all three. The sequence is a non-negative integer,
both hashes have 64 lowercase hexadecimal digits and the timestamp needs an
offset and must convert to UTC. The off-host check reports a malformed line
ending in a newline even at the end of the live log. Preserve failing files
and check them against an independent copy before trusting the trail.

On the relay host, run the check as the service account, because the log is private to it. The
installer puts no `relay-shell` on the search path. With a non-default audit path, pass
`--audit-path`. The second command checks a rotation segment. It reads plain text only, so
first decompress a `.gz` segment to a private copy that the service account can read.

```bash
RS=/var/lib/relay-shell/venv/bin/relay-shell
sudo -u relay-shell env -C /var/lib/relay-shell "$RS" --verify-audit
sudo -u relay-shell env -C /var/lib/relay-shell "$RS" --verify-audit \
  --audit-path /var/log/relay-shell/audit.jsonl-20260601 --segment --json
# exit 0 = clean, genesis-anchored chain; exit 2 = missing/empty log, a record
# edited / reordered / inserted / deleted from the interior, or a non-genesis
# start. Pass --segment when the file legitimately starts at seq > 0 (a rotation
# segment); a missing/empty log and a broken chain fail regardless.
```

**Rotation.** While the process keeps running, rotation preserves the chain:
the in-memory anchor follows the file (`WatchedFileHandler` reopens, or
`copytruncate` keeps the fd), so the new file continues the same `seq`/`chain`.
If a restart finds the active file empty, the logger resumes from the newest
dateext- or numeric-named rotated sibling, including a gzip-compressed one.
A missing, unchained, or unparseable tail creates a visible genesis seam
instead; a non-empty malformed active tail is never bypassed with older
history. Verify cross-file seams against the ordered off-host stream, which
remains authoritative for tail-truncation and durability.

### 6b. Syscall-level audit channel (optional)

The audit record covers *what the model asked for* and the SHA-256 of the
output, but not what a spawned child does after `exec` returns. Set
`RELAY_SHELL_SECCOMP_NOTIFY=true` to add an audit-only seccomp **user-notify**
channel ([ADR 0006](adr/0006-seccomp-notify-audit-channel.md)):
locally-spawned children (one-shot: `shell_exec` / `shell_script` /
`ssh_keyscan`; and local PTY sessions: `shell_spawn`) get a BPF filter that
traps a small, high-signal syscall set (`execve`, the `set[re|res]?[ug]id`
family, `mount`/`umount2`, `unshare`/`setns`, `chroot`/`pivot_root`,
`ptrace`, write-`open`/`openat`, `creat`, every `openat2`, and `prctl` for privilege-relevant options
such as `PR_SET_SECUREBITS` / `PR_CAP_AMBIENT` / `PR_SET_NO_NEW_PRIVS`), and
a supervisor appends one `syscall_notify` line per observed call to the same
JSONL stream (it extends the §6a hash chain when that is on). It never intentionally denies a syscall: the supervisor answers CONTINUE.
The kernel still waits for that answer; losing all listeners produces ENOSYS,
and the detached-listener cap remains finite. This is an audit aid, not an
availability-independent observer or a sandbox. For a PTY session the filter rides the
session child (and everything it forks) for the session's whole life, and
events carry the spawning call's `request_id`. SSH sessions have no local
child (`asyncssh` runs in-process), so nothing is observed (or missed)
on that path.

The opt-in path uses a fresh isolated Python launcher (`-I -S`) before target
exec, rather than a threaded-parent Python `preexec_fn`. Monitor shutdown runs
off the event loop. Since filter version 3, the channel observes every
`openat2` call. Its flags are behind a user pointer, so these events do
not establish write intent.
See [ADR 0014](adr/0014-seccomp-launch-and-install-recovery.md).

<span class="rs-unreleased">Not in v0.7.0</span> Local PTY sessions also use the isolated launcher with
syscall auditing disabled. It claims the controlling terminal before starting
the requested program. No new capability or filter is required.

**Upgrading an AArch64 host.**
Filter version 4 can activate an existing
`RELAY_SHELL_SECCOMP_NOTIFY=true` setting that previously had no effect.
To keep the previous behavior, set it to `false` before upgrading. The
default remains off. On AArch64, libc implements `creat()` through `openat`.
Version 4 left the x86-64 filter unchanged.

<span class="rs-unreleased">Not in v0.7.0</span> Filter version 5 changes both native programs. It adds
`open_tree`, `open_tree_attr`, `move_mount`, `fsopen`, `fsconfig`, `fsmount`,
`fspick`, `mount_setattr` and `O_TRUNC` even with `O_RDONLY`. These events
report attempts. Check the version in `server_info` and watch for overflow
under your workload. The event cap and the default off setting stay the same.

At shutdown a stalled log callback no longer delays handing a live listener
to the shared thread. A response already in progress finishes first. After
handover the relay continues calls without recording them. A blocked kernel
request can still stall progress. Check for degradation and surviving jobs.
Let those jobs finish before stopping or replacing the relay.

**Activation is gated, by design.** A seccomp filter installs with
`CAP_SYS_ADMIN` *or* by latching `no_new_privs`; the latter would silently
disable set-uid escalation in the child (`sudo` would break). To preserve the
privileged-admin posture verbatim, the channel installs **only** with
`CAP_SYS_ADMIN` (e.g. running as root) and never latches `no_new_privs`. It
also requires Linux ≥ 5.5, a native little-endian 64-bit process on
`x86_64` or `aarch64` and a
matching notify ABI. If a prerequisite is missing, local spawns
are byte-identical to the off path, and `server_info.seccomp.supported` is
`false` with a `reason` (also logged once at startup). There is no system
package to install: the channel is pure `ctypes`.

**The shipped unit does not meet this gate.** It runs as `relay-shell` without
`CAP_SYS_ADMIN`, so there the setting alone adds no `syscall_notify` records.

`RELAY_SHELL_SECCOMP_NOTIFY_CAP` (default 256, range 1..65536) bounds the
event volume per spawned child, counted per call for the one-shot executors and per
session for `shell_spawn` (a long-lived interactive session runs many
commands under one filter, so size the cap for the session, not the
command): beyond it, one `syscall_notify_overflow` line is written
and emission stops while the child still runs to completion. Watch
`relay_shell_seccomp_notify_overflow_total` (§9a) and raise the cap if a
legitimate workload trips it. A process that outlives its call (a backgrounded job or daemon) keeps running
normally: its listener is kept open and answered, but its syscalls are no longer audited once the
call has ended, and each such listener holds one file descriptor until that process exits (ADR 0006,
2026-10-14 correction). The events ride the same off-host shipper as the
rest of the log (`docs/audit-shipper.md`), which routes on the `tool` field.

### 6c. Audit evidence verifier and off-host sync (optional)

`deploy/evidence/` ships a timer-driven verifier and an rsync wrapper that make the off-host
copy of the audit log trustworthy. Each run recomputes every retained record's hash, checks
sequence and `prev` continuity inside every segment and across rotation seams (a genesis reset
that follows an older retained segment needs an exact entry in a root-owned approval ledger; a
chain that starts at genesis in the oldest segment needs none), writes `chain-verification.jsonl`,
`latest-anchor.json` and `retained-checkpoints.json`, and only then does the wrapper publish the
segments and, last, the anchor as the commit marker. A failed verification publishes nothing and
exits non-zero. The rsync run on the destination is plain `rsync` (`RELAY_AUDIT_RSYNC_PATH`,
default since 0.4.0); an installation that relied on the former `sudo -n /usr/bin/rsync`
default (root on the backup host) must now set it explicitly. It needs `RELAY_AUDIT_RSYNC_DEST` and, if logrotate keeps other than 90 rotated
segments, `RELAY_AUDIT_RETAIN_SEGMENTS`; after logrotate prunes the oldest segment the verifier
accepts the shortened history when it continues a checkpointed record (and hosts that rotated
before checkpoints existed need one reviewed `approved_heads` entry). Before publishing, the wrapper
pulls the remote anchor (capped at 64 KiB) and refuses (exit 4) a local chain that is behind it
or that differs from it at the same sequence number, since the sync is a mirror. A chain that
is ahead is accepted without proving the remote anchor is its ancestor. <span class="rs-unreleased">Not in v0.7.0</span>
Changing epochs in pull mode needs an `approved_epoch_changes` entry for the current remote
`latest_chain` and the new local `latest_epoch`. Review the backup snapshot before adding
the pair to the root-owned ledger. Rerun verification and sync together. Invalid anchors
stop the run. Keep snapshots since the mirror replaces files of the same name. A missing anchor on the
first sync is skipped; any other pull failure stops the run, and write-only destinations must
set `RELAY_AUDIT_REMOTE_CHECK=off` explicitly (any value other than `pull` or `off` is refused).
<span class="rs-unreleased">Not in v0.7.0</span> The first sync in pull mode requires rsync to report a successful
empty file list with no diagnostics (`--ignore-missing-args --stats`). Check both
rsync versions and read access if the pull fails. Do not ignore a partial transfer.
<span class="rs-unreleased">Not in v0.7.0</span> The hourly service limits a run to 45 minutes plus a 30-second
stop grace. Each SSH connection uses a 30-second connection timeout and encrypted
keepalives after 30 seconds of silence (`ServerAliveCountMax=3`). A responsive
SSH server can still stall the copy. A manual run needs its own overall deadline.
Watch the age of the last anchor. After a timeout compare both copies with the
last independent snapshot before retrying.

<span class="rs-unreleased">Not in v0.7.0</span> The verifier requires regular segment files and rejects symbolic
links. Every archive must contain chained records. An empty live log after rotation
is allowed. Only the first retained genesis can have a legacy prefix in its file.
Preserve and review any unchained archives separately before upgrading the verifier
([ADR 0007](adr/0007-audit-hash-chain.md#retained-segments-at-the-publication-gate-2026-12-27)).

The verifier and the sync read the `audit.jsonl*` files in `RELAY_AUDIT_LOG_DIR`, so the log
must keep the name `audit.jsonl`; the chain lock `.audit.jsonl.lock` (§6a) is neither verified
nor copied. Install steps, the ledger
format and the limits of that check are in
[`deploy/evidence/README.md`](https://github.com/rmednitzer/relay-shell/blob/main/deploy/evidence/README.md);
host metrics and the anchor health check are in
[`deploy/monitoring/README.md`](https://github.com/rmednitzer/relay-shell/blob/main/deploy/monitoring/README.md).
It complements, and does not replace, the shipper recipes in `audit-shipper.md`.

## 7. SSH credential scoping

The realized credential surface is whatever keys the service account can use.
Prefer one key per role/scope, revocable independently, over one all-powerful
key. `RELAY_SHELL_SSH_KNOWN_HOSTS` defaults to `accept-new` (trust on first use);
for `strict` verification, pre-populate `~/.ssh/known_hosts` for the service
account. `ssh_keyscan` returns candidate public keys. Verify each fingerprint
against a trusted console or independently maintained inventory before trusting
it, including after a key rotation. See the
[OpenSSH guidance](https://man.openbsd.org/ssh-keyscan#DESCRIPTION).

**Use `strict` for every host whose identity matters.** `strict` refuses every key that is not
already trusted. `accept-new` trusts the key that a new host shows on first contact, and refuses
a changed or revoked key after that
([ADR 0024](adr/0024-first-contact-host-identity.md)).

With v0.6.0, `accept-new` can accept a changed key. It looks for an entry only under the host name
and port that the relay resolved itself, and these can differ from what asyncssh uses. That
happens when `ssh_config` sets them through `Include`, a `Host` pattern or `HostKeyAlias`. An entry
that only revokes a key does not count there, and a new host is not recorded when its key is
already in the file under another name. In v0.6.0, `strict` and `accept-new` also accept a key
that `known_hosts` lists only for the address of a host, although the name has another key. Remove
entries for addresses that now belong to another host.

**`HostKeyAlias`.** For an `ssh_config` alias with this option, the `known_hosts` entry under that
name decides, as in `ssh`. The relay and `ssh`
write the entry the same way, without a port, so one entry covers every port of the host. While
there is none, an entry under the name that v0.6.0 used still counts, so nothing has to be recorded
again after an upgrade. That name is the `HostName` if the relay reads it from the alias's own
`Host` block, otherwise the alias itself. A host certificate must name the `HostKeyAlias` as a
principal.

<span class="rs-unreleased">Not in v0.7.0</span> `user@name` preserves the inventory route and verification
mode of `name`. An exact alias still wins. Recheck the selected account,
port, first identity file, jump host and expected host key before upgrading.
When an alias maps to another hostname, the relay reads its selected options
before connecting to that hostname. The extra pass can run `Match exec`,
even if host key checks are disabled. Keep the configuration trusted.
Restart the relay after editing its inventory or SSH configuration so a
previously cached connection cannot keep the old route. If a mapped alias
loses its `HostName`, the relay refuses a new connection. `ProxyJump none`
cancels a jump inherited from the address. With no identity left after
`IdentityFile none`, the relay disables client keys for that alias. A
per-call key or jump still takes precedence.

Provide a JSON inventory via `RELAY_SHELL_INVENTORY` for hosts not in `ssh_config`. It is one
object keyed by host alias:

```json
{"web1": {"hostname": "web1.example.org", "user": "ops", "port": 22,
          "identity_file": "/etc/relay-shell/keys/web", "jump": "bastion",
          "known_hosts": "strict"}}
```

Every key is optional; `hostname` defaults to the alias. `jump` is `[user@]host[:port]`, with
commas between hops. Each hop names a host or an `ssh_config` alias, never an inventory alias.
A file that cannot be read or parsed is treated as empty without an error, so check the result
with `ssh_hosts`. Pass the alias itself as `host`: `user@alias` does not use the entry or its
settings.

The SSH tools that take connection parameters (`ssh_exec`, `ssh_spawn`, `ssh_upload`,
`ssh_download`, `ssh_forward`) also accept a per-call `known_hosts` argument, so by default a
caller can pass `ignore` against a `strict` server default. Set
`RELAY_SHELL_SSH_ALLOW_WEAKER_KNOWN_HOSTS=false` to refuse any per-call mode weaker than
`RELAY_SHELL_SSH_KNOWN_HOSTS` (strength order `strict` > `accept-new` > `ignore`) with a
bounded error; a stronger per-call mode is always allowed, and a `known_hosts` entry in the
operator-written inventory is honoured as written. The audit record's `known_hosts` field
is always the mode actually used (per call, then inventory, then the server default), and
`server_info.ssh.allow_weaker_known_hosts` reports the setting. The default is `true`
(historical behaviour); use `false` wherever the server default is `strict`.

The SSH pool reuses connections only when the resolved host, user,
port, host-key verification mode, identity file, jump host and
`ssh_config` alias match.
Every lookup checks the requested connection. An active session, forward
or in-flight operation protects its connection from idle eviction.
`RELAY_SHELL_SSH_IDLE_TIMEOUT` defaults to 1800 seconds. The first lookup
after an unpinned connection exceeds that idle time drops it. Set `0` to
disable idle eviction. Keep it enabled for large inventories.

OpenSSH allows [10 sessions per connection](https://man.openbsd.org/sshd_config#MaxSessions) by
default. A program that outlives its call, for example because it ignores the signal, uses one of
them until it ends. If the server refuses another one, the relay opens a new connection and runs the
call there (in v0.6.0 every later call to the host
fails until the old connection closes). The old connection closes after its last session, forward or
call. The relay does not limit how many such programs collect on a host, so check the host after
timeouts and cancellations.

A lookup for a new key checks the entire pool. Repeated hits also check
the entire pool on the first lookup after one second or an earlier idle
deadline (v0.6.0 checks it on every
lookup). An unrelated closed entry can stay cached until that check.
Requesting its key discards it immediately, even with idle eviction off.
There is no background reaper.

## 8. Policy posture

The default is `open` with no deny list and no confirmation step, so **no command is refused
because of what it does** ([ADR 0013](adr/0013-open-by-default-with-unsafe-notices.md)). The
server tells the caller instead: an admitted Tier 2 or Tier 3 call, or one using SSH with
host-key verification off, ends with a `[NOTICE ...]` line, and `server_info.warnings` plus the
startup log list the permissive settings (root, open policy, `accept-new`/`ignore` host keys,
per-call weaker host keys, HTTP without OAuth, audit chain off). `RELAY_SHELL_UNSAFE_NOTICES=false`
removes the trailing lines; the audit record is the same either way. A notice is information,
not a block, and a call without one is not thereby safe, because the classifier is a heuristic.
Open mode does not bypass argument validation, SSH host verification, transport
authentication or resource bounds (`RELAY_SHELL_MAX_INPUT`, session and forward
caps). Those checks can refuse a request independently of the command's meaning.
The execution lane (`RELAY_SHELL_MAX_CONCURRENT_CALLS`) can delay a run-to-completion call
until a slot is free, and `RELAY_SHELL_MAX_QUEUED_CALLS` refuses one when that many calls
already wait ([ADR 0017](adr/0017-bounded-execution-lane.md)).

- `open` - full access, every call still classified and audited. The
  default.
- `guarded` - Tier 2+ refused unless `RELAY_SHELL_POLICY_ALLOW` matches; set an
  allowlist of sanctioned change patterns. The pattern is an unanchored `re.search`
  over `<tool> <policy text>`, and a match admits the whole call, so anchor the start
  (`(?s)^shell_exec systemctl restart nginx\b`) rather than naming a word that could
  appear anywhere in a longer command. SSH and transfer tools append host, jump and IP
  lines after the command, so do not end-anchor with `$`; the per-tool shapes are in
  [`tools.md`](tools.md).
- `readonly` - only Tier 0. Useful for an observation-only client.

`guarded` relies on the classifier. <span class="rs-unreleased">Not in v0.7.0</span> More package changes
and commands with global options are rated Tier 2 or 3. Check allow rules
before upgrading. The classifier recognizes selected verbs and up to six
options for the [new rules](adr/0003-tiered-authority.md). Other spellings
can still read too low. Where a command must not run, use OS permissions or
`readonly`, which refuses every shell command.

A command whose effect its text does not show counts as at least
`RELAY_SHELL_POLICY_OPAQUE_TIER` (default 2), so `guarded` refuses it unless an allow
pattern matches ([ADR 0022](adr/0022-classifier-modern-surface.md)). That covers inline
code (`python3 -c`, `node -e`, `perl -e`), `eval`, a command name built from a variable,
a program piped into a shell or interpreter, and a script or program outside the system
directories that the relay could not read. For `shell_exec`, `shell_spawn` and a shell
`shell_script`, the relay reads the local shell scripts that it finds in the command text (at
most 32, 512 KiB each and 1 MiB in all) and classifies what they hold, so `bash ./cleanup.sh`
takes the tier of `cleanup.sh`. It can miss a script. A script for another interpreter
(`python3 job.py`, or a program whose `#!` line names one) is not read and keeps the floor. A
script run over SSH is never read. To admit a sanctioned script in `guarded`, allow it by name
(`^shell_exec \./scripts/deploy\.sh\b`).
`RELAY_SHELL_POLICY_OPAQUE_TIER=1` restores the behaviour before patterns version 18, and
`3` puts such commands behind the Tier-3 confirmation.

Cloud and platform CLIs and HTTP APIs are classified by verb: a delete-family verb after
`aws`, `gcloud`, `az`, `gh`, `helm`, `vault` and similar CLIs is Tier 3, a create or update
verb is Tier 2, and a read verb is Tier 1; an HTTP `DELETE` is Tier 3 and a `POST`, `PUT`
or `PATCH` is Tier 2. These rules read command text. A client that holds cloud
credentials can still act through an SDK or a program the relay does not read, so give an
AI client credentials scoped to what it needs.

<span class="rs-unreleased">Not in v0.7.0</span> For `session_send` the relay checks the new input
and the line it continues, as sent and as edited. A program may have
consumed the previous input without waiting for Enter. The highest tier
applies. A deny on one view refuses the call. In guarded mode check
that each view at Tier 2 or 3 matches the allow rule. The input limit
also covers text an editing key would erase.

Interactive PTY sessions are classified per input: each `session_send` payload
is run through the same tier scan as a one-shot command (so a destructive
keystroke payload like `rm -rf /` is Tier 3 and refused under `guarded`, not
waved through at the Tier-1 keystroke default). The scan covers the **line being
typed**, not just the latest payload: text sent since the last Enter, Ctrl-C or
Ctrl-U is carried forward, so `r` followed by `m -rf /x` is classified as
`rm -rf /x` and refused. That closes plain fragmentation, but it is still text
matching: a line built with shell obfuscation, a script written to disk and run, or
an editor / REPL inside the session evades it the same way obfuscation evades the
deny list. If a `guarded` deployment must
prevent Tier-2+ actions inside an interactive shell, deny the spawn tools
(`^shell_spawn` / `^ssh_spawn`) outright, run `readonly`, or rely on OS/network
controls; do not treat the `guarded` ceiling as airtight against a live shell.

`RELAY_SHELL_POLICY_DENY` is a regex evaluated first in **every** mode, against
the probe text `"<tool> <command>"` (the tool name is prepended, so anchor with
`\b`/substrings rather than `^command`; you can also deny a whole tool, e.g.
`^ssh_keyscan`). Use it as an always-on first-line filter, but treat it as
**defence in depth, not an absolute prohibition**: it matches command *text*, so
a determined caller can evade it with shell obfuscation (extra whitespace,
quoting like `r''m`, `${IFS}`, `$(...)`, base64 `| sh`) or alternate encodings.
`ssh_keyscan` normalizes any *literal* IP in its target list into the probe, so
an IP deny (e.g. on the cloud metadata address) is not dodged by a
decimal/hex/octal/IPv4-mapped spelling of the same address (SSRF-1), but this
cannot help for hostnames (no DNS is resolved in the policy path; a DNS or
rebinding answer can differ from the one the connection dials). Enforce hard
prohibitions with OS/network controls, such as an egress firewall (DNS-rebinding-proof),
seccomp/AppArmor, a restricted service account or `readonly`/`guarded` mode, not
the deny list alone. See ADR 0003.

<span class="rs-unreleased">Not in v0.7.0</span> To check more spellings of a command, set
`RELAY_SHELL_POLICY_DENY_LOGICAL=true` as well as a deny expression. For
example, `^shell_exec printf report$` then matches `sh -c 'printf report'`
inside `shell_exec`. The original probes still run first. The additional
probes cover logical lines and recognized nested commands, each with
the same tool prefix. `ALLOW` still sees only the original probes.

Test the expression on representative input first. Text that is data can
also match. The [reader](tools.md) has limits and cannot predict runtime
expansions. Reading a local script for its tier does not make that file
a deny probe. The switch defaults to `false` and has no effect without
`RELAY_SHELL_POLICY_DENY`. Remove the switch before downgrading.

### 8a. Tier-3 confirmation broker (optional)

`open` runs Tier-3 (IRREVERSIBLE) commands on the first request (with a trailing notice);
`guarded` refuses them wholesale. For the middle ground (*permit irreversible admin work, but
require a deliberate second step per call*), set `RELAY_SHELL_CONFIRM_TIER3=true`
([ADR 0009](adr/0009-tier3-confirmation-broker.md)). When on, a Tier-3 call that
passed the deny list and mode check does not run on first request: it returns a
single-use, TTL-bounded token (audited `action=confirm_plan`, no side effect),
and the caller must arm it with the `operation_confirm` tool then re-issue the
exact same call (audited `action=confirm_execute`). Tokens are bound to the
exact operation, including the content of the local scripts and input files that the plan
lists ([ADR 0020](adr/0020-confirmation-content-binding.md)), and expire after
`RELAY_SHELL_CONFIRM_TTL` seconds (default 120, range 5..3600). The relay finds file names by
reading the command text. The plan says when it could not read all of it, but
the relay does not know every program that starts another one, so it can still miss a file. A
missed file is not bound. A missed script is also not classified by its content, so the call can
run without a confirmation. Check that the plan lists every file the command uses ([what the scan covers](tools.md#operation_confirm)).

A confirmed run-to-completion call then waits for an execution slot like any other (§8c); the
bound files are hashed again just before the work starts, and a change refuses the call (audited
`action=confirm_stale`; the token stays consumed). This is an added safeguard, never a bypass (the
deny list and mode policy still run first), so it composes with any mode. Default off keeps the
audit record byte-identical.

One client holds at most 64 pending tokens (the server at most 256); when its share is all armed,
a further Tier-3 call is refused (`action=confirm_full`) until those calls run or expire.
`server_info.confirm` reports the live posture (`tier3`, `ttl`, `pending` token count,
`approval`, `signers`).

By default the client that received a token arms it itself (ADR 0009): friction, not a
human approval. To require the operator, set `RELAY_SHELL_CONFIRM_APPROVAL=signature` and
point `RELAY_SHELL_CONFIRM_ALLOWED_SIGNERS` at an OpenSSH allowed_signers file
([ADR 0015](adr/0015-signed-operator-approval.md)). The file is root-owned, mode 0644, one
line per operator key, for example:

```text
operator@example namespaces="relay-shell-confirm" sk-ssh-ed25519@openssh.com AAAA... operator
```

and the environment file sets:

```text
RELAY_SHELL_CONFIRM_TIER3=true
RELAY_SHELL_CONFIRM_TTL=600
RELAY_SHELL_CONFIRM_APPROVAL=signature
RELAY_SHELL_CONFIRM_ALLOWED_SIGNERS=/etc/relay-shell/confirm-signers
```

A Tier-3 plan then returns a line starting `relay-shell-confirm v1`. The operator saves
that line to a file on their own machine, reads it (it names the tool, the redacted
arguments, what runs and where first and in full, and the expiry; other arguments may be
cut, marked), signs it with
`ssh-keygen -Y sign -n relay-shell-confirm -f <key> <file>`, and hands the contents of
`<file>.sig` back to the client, which passes them to
`operation_confirm(token=..., signature=...)` and re-issues the call. Keep the
line private. If a masked value affects the decision, decline and re-plan.
<span class="rs-unreleased">Not in v0.7.0</span> A signed `mask_warning` flags replacements that span
whitespace or shell syntax in the operation or target. A hidden word
can also change the effect. Ask for an inspectable script if in doubt.

A redacted operation too large to display produces `action=confirm_too_large`
without issuing a token. So does a command or target that is longer than the
redaction scan.
See the [challenge limits](tools.md#operation_confirm). Split the work or use a
reviewed local script bound by hash (ADR 0020). For a line typed into a session, shorter calls add to
the same line: close the session with `session_kill`
([session input](#6a-ii-input-typed-into-sessions)). Keep the signing key
off the relay (a hardware `-sk` key adds touch). The file is read once at startup; any
unparsable line, wildcard principal, `cert-authority` entry or group/other-writable file
refuses startup (`relay-shell --check-config` reports it), and so does `signature` without
`RELAY_SHELL_CONFIRM_TIER3=true` or without a signers file. Sign with a key listed in the
file itself, not with a certificate for it: a signature whose embedded key is not listed is
refused before any cryptography. A service account with root can
still replace the file and restart the service, so cover the file with AIDE or the drift
check and compare `server_info.confirm.signers` fingerprints after restarts.

<!-- The two renderers handle the plus sign in the heading differently. -->
<a id="windows-over-ssh"></a>

### 8b. Windows targets over OpenSSH + PowerShell 7

Administering **Windows hosts over OpenSSH with PowerShell 7 (`pwsh`) as the
`DefaultShell`** is supported ([ADR 0011](adr/0011-windows-openssh-powershell.md)).

- **Execution and file transfer work as-is.** `ssh_exec` / `ssh_spawn` /
  `ssh_fanout` pass the command straight to the remote's own shell (no POSIX
  wrapping), so `pwsh` interprets it; SFTP paths (`ssh_upload` / `ssh_download`)
  pass through opaquely, so a caller uses `C:\...` remote paths as the server
  expects. There is no command- or path-translation layer; the caller supplies
  PowerShell-appropriate syntax.
- **The tier classifier covers common Windows/pwsh destructive operations**
  so `guarded` / `readonly` mode and the Tier-3 confirmation broker apply to
  Windows targets, not just POSIX ones. Tier 3 (irreversible): `Remove-Item
  -Recurse`/`-Force`, `Clear-Disk`, `Format-Volume`, `Stop-Computer` /
  `Restart-Computer`, `Remove-Service`, `Remove-LocalUser`, `Clear-EventLog`,
  plus native `del /s`, `rd /s`, `format <drive>`, `diskpart`, `vssadmin delete
  shadows`, `bcdedit`, `cipher /w`, `reg delete`, `sc delete`, `wevtutil cl`.
  Tier 2 (stateful): `Stop-`/`Set-Service`, `sc`/`net stop`, `Install-Module`/
  `-Package`, `choco`/`winget install`, `Remove-`/`Disable-NetFirewallRule`,
  `netsh advfirewall`, `reg add`, `New-LocalUser`, `Register-ScheduledTask`,
  `Set-ExecutionPolicy`. Privilege escalation: `runas` and `Start-Process -Verb
  RunAs` (the same tier bump as `sudo`).
- **Classification stays heuristic, with a sharper caveat for PowerShell.** pwsh
  parameters are case-insensitive, abbreviatable (`-Recurse` → `-rec` → `-r`),
  and `:`-bindable, and cmdlets have aliases (`ri`, `del`, `rd`); a pipeline
  form (`Get-ChildItem -Recurse | Remove-Item`) hides the recursion from the
  `Remove-Item` token. Fully-abbreviated or aliased destructive forms can still
  under-classify, exactly as shell obfuscation evades the deny list (ADR 0003).
  Configured deny patterns take precedence in all modes. Both pattern
  matching and the tier checks in `readonly` and `guarded` can miss an
  equivalent command. The target account's privileges determine what it can do.
- **Secret redaction.** Audited command *arguments* redact the PowerShell
  credential shapes (`-Credential` / `credential=`, and the
  `ConvertTo-SecureString 'plaintext' -AsPlainText` inline-secret idiom) as
  well as the shared `-Password`/`-Token`/`-ApiKey` forms. A password in
  `net user <name> <pass>` can still appear in the audit log. Use a protected
  credential source on the target and keep plaintext out of command arguments.
- **Output encoding.** `pwsh` 7 defaults to **UTF-8**. A legacy native `.exe`
  can emit bytes in an OEM code page. If the returned text contains replacement
  characters (`�`), verify the encoding before relying on it. The audit log
  records output length and hash, never the output body.
- **Interactive sessions (`ssh_spawn`).** Modern Windows OpenSSH + pwsh 7 handle
  the ConPTY-backed PTY and window resize. On older Windows OpenSSH builds the
  SSH `signal` request may be unimplemented. `session_kill` then drops the session in the
  relay, but the remote program can keep running until the SSH connection closes.

### 8c. Settings reference

The authoritative list of `RELAY_SHELL_*` settings, with types, defaults and ranges, is the
`Settings` class in
[`src/relay_shell/config.py`](https://github.com/rmednitzer/relay-shell/blob/main/src/relay_shell/config.py);
[`.env.example`](https://github.com/rmednitzer/relay-shell/blob/main/.env.example) is the
annotated template. Every setting, with its default:

| Setting (`RELAY_SHELL_` +) | Default | Values | Where |
|---|---|---|---|
| `TRANSPORT` | `stdio` | `stdio`, `http` | §4, §5 |
| `HTTP_HOST` | `127.0.0.1` | host or address | §4 |
| `HTTP_PORT` | `8080` | 1..65535 | §4 |
| `HTTP_LEGACY_SESSIONS` | `false` | bool, requires HTTP and OAuth | §6a-i |
| `ALLOW_UNAUTH_NETWORK` | `false` | bool | below |
| `MAX_OUTPUT` | `65536` | 1024..16777216 bytes | below |
| `MAX_OUTPUT_HARD` | `1048576` | 4096..134217728 bytes | below |
| `MAX_INPUT` | `2097152` | 1024..134217728 characters | below |
| `DEFAULT_TIMEOUT` | `60` | 1..86400 s | below |
| `MAX_TIMEOUT` | `900` | 1..86400 s | below |
| `MAX_SESSIONS` | `64` | 1..1024 | below |
| `MAX_FORWARDS` | `64` | 1..1024 | below |
| `MAX_CONNS` | `256` | 1..4096 | below |
| `MAX_CONCURRENT_CALLS` | `32` | 1..1024 | below, §9a |
| `MAX_QUEUED_CALLS` | `64` | 0..4096 | below, §9a |
| `SESSION_IDLE_TIMEOUT` | `1800` | 10..86400 s | below |
| `SESSION_BUFFER_BYTES` | `262144` | 4096..16777216 bytes | below |
| `POLICY_MODE` | `open` | `open`, `guarded`, `readonly` | §8 |
| `POLICY_DENY` | empty | regex | §8 |
| `POLICY_DENY_LOGICAL` | `false` | bool | §8, <span class="rs-unreleased">Not in v0.7.0</span> |
| `POLICY_ALLOW` | empty | regex | §8 |
| `POLICY_OPAQUE_TIER` | `2` | 1-3 | §8 |
| `UNSAFE_NOTICES` | `true` | bool | §8 |
| `CONFIRM_TIER3` | `false` | bool | §8a |
| `CONFIRM_TTL` | `120` | 5..3600 s | §8a |
| `CONFIRM_APPROVAL` | `client` | `client`, `signature` | §8a |
| `CONFIRM_ALLOWED_SIGNERS` | empty | allowed_signers path | §8a |
| `AUDIT_PATH` | `/var/log/relay-shell/audit.jsonl` | path | §6 |
| `AUDIT_STDERR` | `false` | bool | below |
| `AUDIT_FORMAT` | `jsonl` | `jsonl`, `cef`, `leef` | §6 |
| `AUDIT_SESSION_INPUT` | `redacted` | `redacted`, `hash` | §6a-ii |
| `AUDIT_CHAIN` | `false` | bool (needs `jsonl`) | §6a |
| `AUDIT_INTENT` | `false` | bool | §6a-i |
| `AUDIT_OFFLOAD` | `false` | bool | §6a-i |
| `SECCOMP_NOTIFY` | `false` | bool | §6b |
| `SECCOMP_NOTIFY_CAP` | `256` | 1..65536 | §6b |
| `SSH_CONFIG` | `~/.ssh/config` | path | below |
| `INVENTORY` | empty | JSON inventory path | §7 |
| `SSH_KNOWN_HOSTS` | `accept-new` | `strict`, `accept-new`, `ignore` | §7 |
| `SSH_ALLOW_WEAKER_KNOWN_HOSTS` | `true` | bool | §7 |
| `SSH_CONNECT_TIMEOUT` | `10` | 1..120 s | below |
| `SSH_KEEPALIVE` | `30` | 0..600 s (`0` off) | below |
| `SSH_IDLE_TIMEOUT` | `1800` | 0..86400 s (`0` off) | §7 |
| `AUTH_ENABLED` | `false` | bool | §5 |
| `AUTH_ISSUER` | `https://localhost:8080` | URL | §5 |
| `AUTH_RESOURCE_URL` | empty (the issuer URL) | URL | §5 |
| `AUTH_STATE_DIR` | `/var/lib/relay-shell/oauth` | path | §5 |
| `AUTH_SINGLE_CLIENT` | `true` | bool | §5 |
| `AUTH_REQUIRE_APPROVAL` | `true` | bool | §5 |
| `AUTH_REQUESTS_PER_MINUTE` | `0` (off) | 0..60000 | [`auth.md`](auth.md#optional-request-limits) |
| `AUTH_ACCESS_TTL` | `3600` | 60–86400 s (upper limit <span class="rs-unreleased">Not in v0.7.0</span>) | [`auth.md`](auth.md#defaults-at-a-glance) |
| `AUTH_REFRESH_TTL` | `2592000` | 300–7776000 s (upper limit <span class="rs-unreleased">Not in v0.7.0</span>) | [`auth.md`](auth.md#defaults-at-a-glance) |
| `AUTH_CODE_TTL` | `300` | 30–600 s (upper limit <span class="rs-unreleased">Not in v0.7.0</span>) | [`auth.md`](auth.md#defaults-at-a-glance) |

The shipped systemd unit sets `TRANSPORT=http`, `HTTP_HOST=127.0.0.1`, `HTTP_PORT=8080` and
`AUDIT_PATH` explicitly; values in `/etc/relay-shell/relay-shell.env` override them.
Notes on the settings marked "below":

- **Output:** `RELAY_SHELL_MAX_OUTPUT` is the result budget of `ssh_fanout`, `ssh_keyscan`,
  `audit_tail` and the resources. `shell_script` and `ssh_exec` return at most 64 KiB whatever
  it says. `shell_exec` returns at most 64 KiB by default and takes a per-call `max_output` of up
  to `_MAX_OUTPUT_HARD`. `_MAX_OUTPUT_HARD` is the ceiling on what
  one call buffers while it runs (a failed call keeps a bounded tail as well, so up to 1.25 times
  that; [ADR 0018](adr/0018-failure-output-and-unknown-outcomes.md)).
- **Timeouts:** `RELAY_SHELL_DEFAULT_TIMEOUT` is used when a `shell_exec` / `ssh_exec` caller
  omits the timeout; `_MAX_TIMEOUT` clamps every call (other tools keep their own documented
  defaults).
- **Session and forward limits** come from `RELAY_SHELL_MAX_SESSIONS` and `_MAX_FORWARDS`.
  On insertion the SSH pool evicts the least recently
  used unpinned entries to meet `_MAX_CONNS`. If too many connections are in use, the
  cache can exceed this target until a later insertion, idle sweep or closure. A full connection that
  was replaced ([§7](#7-ssh-credential-scoping)) no longer counts.
  `_SESSION_IDLE_TIMEOUT` reaps idle PTY sessions and `_SESSION_BUFFER_BYTES` bounds
  each session's output buffer.
- **Execution lane:** `RELAY_SHELL_MAX_CONCURRENT_CALLS` bounds how many run-to-completion
  calls (`shell_exec`, `shell_script`, `ssh_exec`, `ssh_fanout`, `ssh_check`, `ssh_keyscan`,
  `ssh_upload`, `ssh_download`) run at once. Further calls wait in arrival order;
  `RELAY_SHELL_MAX_QUEUED_CALLS` bounds how many wait, since a waiter holds its arguments, and
  a call past that is refused `queue_full` without running (`0`: a call never waits). Session I/O, `session_kill`, listings, forward closing, `server_info`, `audit_tail`
  and `operation_confirm` never wait for a slot, and spawns and forwards have their own caps
  ([ADR 0017](adr/0017-bounded-execution-lane.md)). A `session_send` can wait for its program and for an
  earlier text to the same session ([§6a-ii](#6a-ii-input-typed-into-sessions)).
  <span class="rs-unreleased">Not in v0.7.0</span> The two waits on a local terminal share the default
  command timeout, capped at the maximum. Inspect the session after a
  timeout because the terminal may have accepted a prefix.
  `server_info.execution` and the §9a gauges
  and histograms show occupancy and waits.
- **Input size.** `RELAY_SHELL_MAX_INPUT` bounds the combined [policy
  text](tools.md#policy-and-tiers) in characters. The runner denies oversized
  requests before scanning the text for command patterns. A prefix alone
  could miss a command at the end. Local script inspection and classification
  of large inputs run in a worker. Raising the cap increases the work a
  single request can require.
- **Unauthenticated HTTP:** the server refuses to start with
  `RELAY_SHELL_TRANSPORT=http` on a non-loopback `RELAY_SHELL_HTTP_HOST` (anything
  other than `localhost` or a loopback address) unless `RELAY_SHELL_AUTH_ENABLED=true`
  or `RELAY_SHELL_ALLOW_UNAUTH_NETWORK=true`. The override is for deployments where an
  authenticating proxy is the only route to the port; `/metrics`, `/healthz` and `/readyz`
  are outside OAuth by design, so they are exposed to whoever can reach the port.
- **SSH:** `RELAY_SHELL_SSH_CONFIG` and `RELAY_SHELL_INVENTORY` (JSON inventory) say where
  hosts come from; `RELAY_SHELL_SSH_KNOWN_HOSTS` and
  `RELAY_SHELL_SSH_ALLOW_WEAKER_KNOWN_HOSTS` set host-key verification (§7). The server
  honours `ProxyCommand` and `Match exec` in that file, which start local processes under the
  service account without a per-call audit record; use `ProxyJump` instead and keep the file
  operator-owned and not writable by the service account. Caller-supplied hosts, users and
  jump hops are restricted to plain tokens so they cannot add arguments to a `ProxyCommand`.
- **SSH connect tuning:** `RELAY_SHELL_SSH_CONNECT_TIMEOUT` is the dial timeout and
  `_SSH_KEEPALIVE` the keepalive interval; `_SSH_IDLE_TIMEOUT` for the pool reaper is in §7.
- **Audit sink:** `RELAY_SHELL_AUDIT_STDERR` also mirrors audit lines to stderr.

A `RELAY_SHELL_*` name that no setting reads (a typo such as `RELAY_SHELL_POLICY_MOD`,
in the environment or in `.env`) is ignored and the default stays in force, so the server
logs `ignoring unknown setting ... (did you mean ...?)` at startup. Read the start-up log
after changing a setting; `RELAY_SHELL_EDGE_*` names belong to the edge installer and are
not reported.

To check the effective bounds against the deployment posture, see [`runbook.md`](runbook.md) §2.6.

## 9. Health

`scripts/healthcheck.sh` checks the local HTTP port (`RELAY_SHELL_HTTP_HOST` and
`RELAY_SHELL_HTTP_PORT`; an IPv6 bind host such as `::1` is bracketed in the URL):
any HTTP answer means the listener is up (liveness). `scripts/healthcheck.sh --ready` instead requires
`GET /readyz` to return 200. For stdio, liveness is the supervising client's
concern. `server_info` reports effective limits and whether the audit sink is
degraded (a degraded audit sink is an alert).

The HTTP transport serves two unauthenticated probe routes
([ADR 0021](adr/0021-readiness-and-call-latency.md)), behind the same edge CIDR
gate as `/metrics`:

| route      | answer |
|------------|--------|
| `/healthz` | `200 {"status":"ok"}` while the process serves HTTP. |
| `/readyz`  | `200` or `503` with `{"ready": bool, "checks": {"audit": bool, "auth_state": bool}}`. `audit` is false when the audit sink is degraded; `auth_state` (present only with OAuth on) is false when the token-store directory is missing, not private (mode wider than 0700) or not usable by the service account. |

Readiness reports and never refuses: a relay that answers 503 still runs calls
(ADR 0013). Alert on it rather than restarting on it. The host health collector
(`deploy/monitoring`) reads `/readyz` on the relay host and exports
`relay_app_ready`.
The manual HTTP smoke (start the transport, run both probes, send one
`server/discover` request, stop it) is in [`runbook.md`](runbook.md) §4.6.

### 9a. Prometheus metrics

The HTTP transport exposes a `GET /metrics` endpoint in Prometheus text
exposition format (no auth: the route bypasses OAuth by design, so scope it
via the Caddy CIDR allowlist). The audit log is the source of truth;
metrics are for dashboards only and reset on restart.

| metric                                       | type    | meaning                                                             |
|----------------------------------------------|---------|---------------------------------------------------------------------|
| `relay_shell_tool_calls_total`               | counter | One per tool call. Labels: `tool`, `tier`, `mode`, `outcome`.       |
| `relay_shell_seccomp_notify_events_total`    | counter | One per observed syscall when the §6b channel is on. Label: `syscall` (bounded set). |
| `relay_shell_seccomp_notify_overflow_total`  | counter | One per tool call that hit `RELAY_SHELL_SECCOMP_NOTIFY_CAP`.         |
| `relay_shell_execution_queued_total`         | counter | One per run-to-completion call that joined the execution-lane queue, counted on arrival whether it was later admitted or cancelled (ADR 0017). |
| `relay_shell_tool_call_duration_seconds`     | histogram | Seconds from admission to result, including any slot wait. Labels: `tool`, `outcome`. Buckets 5 ms to 1 h (ADR 0021). |
| `relay_shell_execution_wait_seconds`         | histogram | Seconds each run-to-completion call waited for an execution slot (0 when one was free). Buckets 10 ms to 5 min (ADR 0021). |
| `relay_shell_active_sessions`                | gauge   | Live local + SSH PTY sessions.                                      |
| `relay_shell_active_forwards`                | gauge   | Live SSH port forwards.                                             |
| `relay_shell_audit_degraded`                 | gauge   | 1 if the audit sink is degraded, 0 otherwise. Should always be 0.   |
| `relay_shell_execution_in_flight`            | gauge   | Run-to-completion calls holding an execution slot (at most `RELAY_SHELL_MAX_CONCURRENT_CALLS`). |
| `relay_shell_execution_queued`               | gauge   | Run-to-completion calls waiting for a slot. Sustained non-zero means the limit is too low for the load. |

`outcome` is one of `ok` (work returned, a non-zero exit included), `denied`
(refused without running: the policy, `RELAY_SHELL_MAX_INPUT`, a stale Tier-3
confirmation, or too many pending confirmations), `error` (the call ran but did not complete: its work raised, it timed out, or an SSH
connection was lost after the command was sent, an "outcome unknown" result; such a call also
carries the `isError` flag; ADR 0016, ADR 0018, ADR 0021),
`cancelled` ([the client cancelled the call](#6a-i-cancelled-calls-and-the-write-ahead-record),
or the relay shut down),
`cancelled_queued` (cancelled while it waited for an execution slot, so it never started;
ADR 0017), `queue_full` (refused because `RELAY_SHELL_MAX_QUEUED_CALLS` calls already
waited, so it never started; ADR 0017), or `confirm_required` (a Tier-3 call returned a
confirmation token instead of running; only emitted when the Tier-3
confirmation broker is on, §8a). Combine `mode + tier + outcome` for the
classic "denied tier-3 calls per minute" panel, or alert on a rising
`confirm_required` rate to see irreversible operations being challenged. Use
`histogram_quantile` over `relay_shell_tool_call_duration_seconds_bucket` for
per-tool latency, and over `relay_shell_execution_wait_seconds_bucket` to see
whether `RELAY_SHELL_MAX_CONCURRENT_CALLS` is too low for the load.

The stdio transport does not expose `/metrics`, `/healthz` or `/readyz`; the routes
are gated on `RELAY_SHELL_TRANSPORT=http`.

## 10. Drift detection

After install, and on a periodic schedule in production, run:

```bash
sudo -u relay-shell /var/lib/relay-shell/venv/bin/relay-shell --verify-deploy
```

It compares each shipped template against the file the installer placed:

| name              | install path                                             |
|-------------------|----------------------------------------------------------|
| systemd-unit      | `/etc/systemd/system/relay-shell.service`                |
| systemd-hardening | `/etc/systemd/system/relay-shell.service.d/hardening.conf` |
| logrotate         | `/etc/logrotate.d/relay-shell`                           |
| caddyfile         | `/etc/caddy/Caddyfile` (marker line is stripped)         |

The comparison preserves line endings. Only the exact optional marker line
written by `install-edge.sh` is ignored, including its single trailing LF.
Extra blank lines after it and changes from LF to CRLF are drift
(v0.6.0 accepts both).

Exit 0 means every managed pair matched. Exit 2 reports at least one
`DRIFT`, `MISSING` or `ABSENT_TEMPLATE`. With `--json`, inspect each row.
An intentionally absent Caddy edge also reports `MISSING`. Compare that
finding to the chosen deployment profile before taking action. The check
covers file contents, not ownership, running versions, local overrides or
effective privileges. Alert on unexpected rows and on missing reports.

## 11. Backup and restore

Preserve the running revision, configuration and host trust alongside the
state below. Stop the service and coordinate other writers, including log
rotation, before taking a consistent snapshot. Adapt paths to the effective
configuration. Never publish archives, directory listings or state files.

| What to retain | Default location | Recovery consideration |
|---|---|---|
| OAuth registrations, approvals, codes and tokens, if enabled | `/var/lib/relay-shell/oauth/` | Restore the files together. Restoring old state can revive revoked access. |
| Service and optional edge settings | `/etc/relay-shell/` | Preserve ownership and modes, including those of the EnvironmentFiles. |
| Audit log, rotated segments and local evidence | `/var/log/relay-shell/` | Check continuity against independently retained off-host evidence. |

This example uses GNU tools and all three default directories. Omit an
unused directory only after checking the deployment. Each run creates a
new private file. A failed run can leave a partial archive. Keep it separate
from verified backups.

```bash
(
  set -eu
  backup_dir=/root/relay-shell-backups
  sudo install -d -m 700 "$backup_dir"
  archive=$(sudo mktemp --suffix=.tar.gz "$backup_dir/relay-shell-state.XXXXXXXX")
  sudo tar -C / -czf "$archive" etc/relay-shell var/lib/relay-shell/oauth var/log/relay-shell
  sudo tar -tzf "$archive" >/dev/null
  printf 'Readable archive: %s\n' "$archive"
)
```

Expect directory mode `0700` and archive mode `0600`. Listing checks that
the archive can be read. Test restoration separately in isolation. Keep
the service stopped, restore the original owners and modes (`0700` for
the OAuth directory and `0600` for its JSON files), and recheck append-only
flags before restarting. Inspect [template drift](#10-drift-detection)
and follow the [upgrade recovery checks](#11a-upgrade-recovery-qualification).

- Retain the complete stopped venv for rollback at the **same absolute path**.
  To rebuild, retain the exact source revision, interpreter, locked build and
  runtime profiles and matching artifacts. An unpinned install can differ.
- If using Caddy, include its configuration and assess the need to recover
  its protected data directory, including TLS keys and account state.
- Retain the service account's SSH configuration, `known_hosts` and inventory.
  Keep separately managed credentials in their protected store. Revalidate
  host keys through a trusted channel before accepting changes.

### Emergency

- Contain access at the edge and stop the affected service. Check for other
  relay processes, existing sessions and remote jobs independently.
- Preserve evidence. For OAuth, use [`--auth-reject`](auth.md#operator-approval)
  against the correct state directory to remove the affected registration,
  approvals, codes and tokens. Removing the last client reopens registration.
  Verify the result before reopening access.
- Revoke affected SSH access on targets. Compare local audit history with
  the off-host copy and investigate gaps before recovery.

### 11a. Upgrade recovery qualification

Stop the service before taking or restoring a consistent upgrade snapshot. Retain
the complete original-path venv, OAuth state, EnvironmentFiles, systemd unit and
drop-ins, logrotate configuration, SSH trust/configuration and audit segments.
Preserve ownership, restrictive modes and symlinks. Preserve separately managed
credentials/inventories in their existing protected store. Verify the backup
before starting an in-place upgrade. The installer provides bounded failure
recovery for its managed targets ([§11c](#11c-installer-failure-recovery)), not an
atomic swap or a full-state rollback after the service has run. Its managed-target
snapshots alone are not a complete recovery set.

The required release rehearsal runs the actual installer on an empty disposable
hosted VM. It checks fresh/repeat installation, replacement of deliberately changed
installed module bytes at the same package version, injected partial dependency
replacement, complete original-path snapshot restoration, dependency consistency,
synthetic OAuth token loading, MCP shell execution and continued audit chaining.
`scripts/rehearse_install.py` refuses existing relay-shell paths/accounts and is
not an operator-host recovery tool. Only its source-bound receipt is uploaded.

Before restarting after a real restore, compare state/environment identities,
run `pip check`, verify audit segments against retained off-host anchors, restore
filesystem append-only flags where supported, and review unit/template drift.
Then test authentication and representative tool execution under the restored
identity. A valid local audit prefix alone does not establish that no tail was
lost. Live-host recovery, cross-version state migration beyond the
[§11b](#11b-cross-version-migration-and-rollback-limits) fixture, OAuth with a real client,
edge TLS, off-host custody and full-host disaster recovery are not covered by the rehearsal.
Qualify them separately.

<span class="rs-unreleased">Not in v0.7.0</span> The [loopback edge tests](runbook.md#33-security-sensitive-diffs)
use a temporary CA to check certificate trust and the source allowlist
with a synthetic upstream. They do not contact an ACME service. Before
cutover, verify the public name, certificate chain and renewal, then
[qualify each OAuth client](auth.md#authorization-response-issuer) through the edge.

### 11b. Cross-version migration and rollback limits

The required release rehearsal qualifies the signed v0.3.0 fixture with its
frozen SDK 1.x closure to current source on Ubuntu 26.04, with an explicit
Python 3.12 interpreter. <span class="rs-unreleased">Not in v0.7.0</span>
A second fixture starts at signed v0.7.0 with its frozen SDK 2.x closure.
The required aggregate waits for both isolated runners. Their receipts record
tag/source, wheel and lock identities and compare every installed runtime
source module with the admitted target. These fixtures are separate from the
two native host profiles. They do not establish the dependencies on a historical
operational installation.

Current code hashes legacy token storage, carries existing client approval forward,
and rejects old grants without resource binding. The operator must reauthorize;
do not add an audience to old grants merely to avoid that security transition.
The fixture exercises authenticated MCP over loopback HTTP, PKCE, reauthorization,
resource refusal, refresh rotation/replay refusal and token revocation.
The recent fixture already stores hashes and resource-bound grants. It checks
that an existing bound access token and refresh grant survive upgrade and that
a wrong-resource refresh is refused. It does not claim another raw-token
migration.

A snapshot rollback is not automatically state-preserving. The fixture retains
all accepted audit records, restores the old runtime/configuration together, clears
access/refresh grants and pending codes before restart, and verifies fresh
reauthorization and continued audit chaining. It confirms backed-up credentials
are not revived. Other state/policy changes after a real snapshot need their own
review and reconciliation while external access remains stopped. Blindly restoring
old tokens can undo revocations; restoring an older log can discard accepted audit
history. Binary-only downgrade and automatic rollback of a running,
state-changing deployment remain unqualified.

This does not recommend deploying the old release or qualify arbitrary versions,
operational clients, TLS/edge configuration, full-host recovery or all newer policy
semantics under old software. The historical fixture's advisory disposition is
scoped in [its README](https://github.com/rmednitzer/relay-shell/blob/main/tests/fixtures/upgrade-v0.3/README.md); current-runtime
security gates are unchanged.

The installer owns the dedicated `/var/lib/relay-shell/venv` distribution graph.
After installing the target lock and wheel, it removes distributions outside
that graph (except bootstrap pip) and verifies all installed versions. Do not
install unrelated operator tools in this service venv. Removal or validation
failure stops installation; use the documented full snapshot recovery procedure.

### 11c. Installer failure recovery

Stop `relay-shell.service` before running `deploy/install.sh`, and prevent external
starts until installation or recovery is complete. The installer refuses an active
unit and a concurrent cooperating installer; it never stops or starts the service.
It builds first, then snapshots its venv, `/etc/relay-shell`, systemd unit/drop-in
and logrotate configuration in a root-private directory under
`/var/backups/relay-shell-installer/` before replacing runtime files.

An ordinary command failure or handled HUP/INT/TERM restores those targets and
reloads systemd, returns failure, and leaves the service stopped. It preserves the
snapshot and prints its path. OAuth/SSH/audit stores are never rolled back. Verify
the prior runtime, configuration and audit continuity before starting the service;
remove the retained snapshot only after recovery is verified. Snapshots may contain
configuration secrets and require root-only access and operator-managed retention.
Successful installation deletes only its own transaction snapshot.

Separately, when a managed unit, drop-in or logrotate file differs from the shipped
template (a local edit or an older release), the installer keeps a copy of the
previous file before replacing it, in
`/var/backups/relay-shell-installer/preinstall/` (root-owned, 0700; one new file
per copy, never overwritten). Earlier releases wrote these copies to
`/var/lib/relay-shell/preinstall-backups/`, inside the service account's home:
because the installer runs as root, a symlink planted there by the service account
could redirect that write onto any file (SC-1). The installer now refuses a
symlinked or foreign-owned backup directory. Review and then remove an old
`/var/lib/relay-shell/preinstall-backups/` directory by hand; do not follow links
in it as root.

This is failure recovery, not an atomic installation or power-loss guarantee.
SIGKILL does not execute rollback handlers. After SIGKILL, power loss or an
incomplete rollback, keep the service stopped and follow
[§11d](#11d-recovery-after-an-interrupted-installer). Do not restart normal
installation blindly. The sealed manifest binds the ordered target mapping and
original absence of entries; a missing backup must never be interpreted as
original absence without validating that manifest. External service starts,
unrelated processes and storage corruption remain outside this guarantee.


### 11d. Recovery after an interrupted installer

A pending record under `/var/backups/relay-shell-installer/` blocks a new install
before it probes the service Python or mutates installation state. Keep the service
stopped. Run `sudo systemctl disable relay-shell` so that a later reboot does not start it.
Inspect the reported interruption and the private snapshot; do not delete
or edit `pending.json` to bypass the guard. If the service has run since the
interruption, review auth/state compatibility and use full-state recovery instead.

With the service continuously stopped, run `sudo bash deploy/install.sh --recover`
from trusted source supporting this transaction format. The command validates the
root-private record and every sealed snapshot entry before touching managed paths,
restores the fixed runtime/configuration set, verifies exact content/mode/owner/link
identity, reloads systemd, synchronizes state, and clears the pending record. It
retains the snapshot and leaves the service stopped. Verify runtime, auth and audit
postconditions before restarting or attempting another installation. A failure
retains the pending record; investigate and retry recovery against the same intact
evidence. Do not retry normal installation until recovery is complete.

Malformed, missing, corrupt or escaped snapshot metadata refuses recovery. Restore
from independently retained full backups if the transaction evidence is damaged.
Neither root-private hashes nor filesystem synchronization prove protection from
malicious root, real power failure, disk/controller failure or host loss. Those
require separately qualified storage, backups and operational recovery exercises.
