# ADR 0004: Automated TLS at the edge

- Status: Accepted
- Date: 2026-05-20
- Note (2026-12-14): `install-edge.sh` now writes the values to
  `/etc/relay-shell/relay-shell-edge.env`, and the drop-in only names that file
  (`EnvironmentFile=`). Since v0.5.0, exported `RELAY_SHELL_EDGE_*` values take precedence
  over `/etc/relay-shell/relay-shell.env`.
- See also ADR 0021 (2026-12-14): `/healthz` and `/readyz` sit behind the edge's
  client-CIDR gate, like `/metrics`.
- See also ADR 0023 (2026-12-24): the edge serves the OAuth paths before the client-CIDR
  gate. The relay can limit the request rate of registration, authorization, token and
  revocation requests. The limit is off by default.
- Note (2026-12-24): the standalone validation command under "Operational notes" needs the
  edge settings, which the installed Caddyfile reads from its environment:
  `sudo caddy validate --envfile /etc/relay-shell/relay-shell-edge.env --config
  /etc/caddy/Caddyfile --adapter caddyfile`. Run as root, it creates a missing access log with
  root as its owner, and Caddy then does not start. [Deployment guide](../deployment.md) §4a
  has the repair. `install-edge.sh` itself validates as the `caddy` account since v0.7.0
  (A24-D2).
- Note (2026-12-14): the shipped Caddyfile always sets `acme_ca` (Let's Encrypt unless
  `RELAY_SHELL_EDGE_ACME_CA` says otherwise), and a global `acme_ca` replaces Caddy's
  default issuer pair (Let's Encrypt with ZeroSSL fallback) with that one CA. The
  ZeroSSL fallback named in the decision below therefore does not apply; a
  Let's Encrypt outage delays renewal until it recovers, inside the 30-day margin.

## Context

The HTTP transport binds `127.0.0.1` by design (ADR 0001, `docs/architecture.md`).
A reverse proxy in front terminates TLS and enforces the CIDR allowlist,
security headers, and access logging. Until now the deployment guide pointed
at a reference Caddyfile that operators had to hand-edit for their domain,
email, and CIDRs; the install path stopped at the Python service. Two
frictions followed:

1. Bootstrapping the TLS edge (CA contact, ACME directory, loopback upstream,
   security headers, log paths) was a manual checklist with no validation step.
2. There was no documented automated-renewal story. Operators familiar with
   certbot tend to reach for a cron + reload pattern that adds moving parts
   we do not need.

## Decision

Adopt **Caddy's built-in ACME client** as the supported automated-TLS path,
and ship it as a turnkey installer:

- `deploy/Caddyfile` is now parameterized via Caddy's native `{$VAR:default}`
  env substitution: `RELAY_SHELL_EDGE_DOMAIN`, `RELAY_SHELL_EDGE_ACME_EMAIL`,
  `RELAY_SHELL_EDGE_CLIENT_CIDRS`, `RELAY_SHELL_EDGE_UPSTREAM`, and
  `RELAY_SHELL_EDGE_ACME_CA`. The same file works for every deployment; the
  config is the environment, not a fork.
- `deploy/install-edge.sh` installs Caddy from the official Cloudsmith apt
  repository when absent, writes a systemd drop-in
  (`/etc/systemd/system/caddy.service.d/relay-shell-edge.conf`) carrying
  those variables (since moved to an environment file; see the note above),
  validates the Caddyfile, and starts the service. It is idempotent and
  re-running it picks up edits to
  `/etc/relay-shell/relay-shell.env`.
- Let's Encrypt is the default ACME CA; `RELAY_SHELL_EDGE_ACME_CA` switches
  to the LE staging directory for dry runs, or to ZeroSSL / an internal CA
  if the deployment requires it. Caddy's existing ZeroSSL fallback on
  Let's Encrypt outage remains in effect.
- Renewals are driven by Caddy's internal scheduler (well before the 30-day
  threshold), not by cron. Certificates and account keys persist under
  Caddy's data directory across restarts.

## Consequences

- The supported edge becomes "install Caddy, set three env vars, run the
  script"; no line-by-line Caddyfile reading.
- No new code paths inside the Python service: TLS termination stays at the
  edge, the server still binds loopback, and the audit/policy layer is
  unchanged. The posture in ADR 0002 and ADR 0003 is preserved verbatim.
- Operators using a non-Caddy edge (nginx, HAProxy, an internal load
  balancer) are not constrained. The Caddyfile is the reference and the
  automated path; alternative proxies remain supported, with the operator
  responsible for their own ACME integration.
- The default CIDR allowlist in the rendered Caddyfile is loopback only.
  The installer warns when it is unchanged, so a misconfigured deployment
  fails closed (clients get a 403) rather than silently exposing the tool
  surface to the internet.

## Rejected

- **certbot + cron + reload**: more moving parts (separate package, hook
  scripts, a reload race during renewal) for a problem Caddy solves in
  process. Renewal failures would surface only at expiry, not at the next
  request.
- **Native TLS in the Python server**: would require key/cert lifecycle
  code inside the service, contradicts the loopback-bind architecture, and
  duplicates capability the edge proxy already owns. The proxy also handles
  CIDR allowlisting and security headers, which would otherwise migrate
  into the application.
- **Manual cert installation**: workable for a one-off deploy but loses the
  automated-renewal property the task requires.

## Operational notes

Two commands cover day-to-day operation. They live here rather than in
`deployment.md` so the troubleshooting context stays next to the decision.

- **Cert issuance / renewal troubleshooting.** Caddy logs ACME activity
  to its systemd journal stream. The most useful first look:

    ```bash
    sudo journalctl -u caddy -n 200 --no-pager
    sudo journalctl -u caddy -f          # follow during an issuance attempt
    ```

    ACME failures usually show as `obtain: ...` or `solve: ...` errors;
    the message names the failing challenge (HTTP-01) and the upstream
    reason (rate limit, DNS, port 80 unreachable). Switch to the LE
    staging directory via `RELAY_SHELL_EDGE_ACME_CA` (see
    `deployment.md` §4a) while reproducing; production rate limits are
    unforgiving.

- **Caddyfile drift / validation.** A misconfigured Caddyfile fails
  closed at service-start. Validate before pushing:

    ```bash
    sudo caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
    ```

    `install-edge.sh` runs this before swapping the file; run it standalone
    after a later config change (a new CIDR, a header edit). Pair with
    `relay-shell --verify-deploy` (see `deployment.md` §10) for a byte-for-byte
    comparison against the shipped template when the question is whether someone
    hand-edited the file.

## Access log correlation data (2026-12-27, A24-D6)

<span class="rs-unreleased">Not in v0.7.0</span> The edge forwards OAuth state and MCP session IDs. A log
reader should not learn those values from the request query or session
headers (L-LOG, unwanted disclosure or correlation). H-LOG is persisting
them through a successful or rejected request. UCA-LOG includes dropping
them from forwarded traffic and breaking the protocol. SC-LOG limits the
change to the access log encoder. Keep the existing redirect filter and
remove the state parameter from URI and Referer queries and remove the
request and response session headers. Check
the real edge with repeated and encoded query keys and mixed-case headers.
Keep all logging destinations restricted. Other headers and request fields
can still hold sensitive data and changing the filter does not erase existing
logs.
