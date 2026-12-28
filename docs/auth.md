---
description: "The OAuth 2.1 lifecycle: registration, operator approval, tokens, refresh, revocation and request limits."
---

# Authentication (OAuth 2.1)

> **Opt-in; disabled by default.** `relay-shell` runs with **no
> authentication** unless you turn it on. The OAuth 2.1 layer applies **only**
> to the HTTP transport and **only** when `RELAY_SHELL_AUTH_ENABLED=true`
> (default `false`, [`config.py`](https://github.com/rmednitzer/relay-shell/blob/main/src/relay_shell/config.py) `auth_enabled`).
> The stdio transport has no network surface, so it has no auth layer; the
> transport itself is the trust boundary there.

This document explains how a client authenticates and **how a single client
stays authenticated over time**. Enable steps (env vars, the Caddy edge) are in
[`deployment.md` §5](deployment.md); the threat model is in
[`SECURITY.md`](https://github.com/rmednitzer/relay-shell/blob/main/SECURITY.md).

## Opt-in by default, and what "off" means

| `transport` | `auth_enabled` | Result |
|-------------|----------------|--------|
| `stdio` (default) | (ignored) | No OAuth layer; the local transport is the boundary. |
| `http` on a loopback `HTTP_HOST` (default `127.0.0.1`) | `false` (default) | HTTP served **without** auth; you are relying entirely on the network edge (loopback bind + the Caddy CIDR allowlist in [`deployment.md` §4](deployment.md)). |
| `http` on a non-loopback `HTTP_HOST` | `false` | Refused at startup, unless `RELAY_SHELL_ALLOW_UNAUTH_NETWORK=true` (for a deployment where an authenticating proxy is the only route to the port). |
| `http` | `true` | OAuth 2.1 enforced: every tool call needs a valid bearer access token. |

The provider is constructed only when both conditions hold
([`server.py`](https://github.com/rmednitzer/relay-shell/blob/main/src/relay_shell/server.py): `if cfg.transport == "http" and
cfg.auth_enabled`), so authentication is never on implicitly. If you expose the
HTTP transport beyond loopback, enable it.

For an automated HTTP client, an [opt-in SPIFFE gateway](deployment.md#4b-opt-in-spiffe-gateway)
can also verify the peer's workload certificate. OAuth still supplies the
client identity used for audit and confirmation. The relay does not read
SPIFFE IDs from request headers.

## The provider

`FileOAuthProvider` ([`auth/oauth.py`](https://github.com/rmednitzer/relay-shell/blob/main/src/relay_shell/auth/oauth.py)) is an
OAuth 2.1 **authorization server**: dynamic client registration (DCR) with
optional single-client lockdown, PKCE (the SDK enforces the challenge),
short-lived authorization codes, and **rotating** refresh tokens. State is
four JSON files under `RELAY_SHELL_AUTH_STATE_DIR` (`clients.json`,
`approvals.json`, `codes.json`, `tokens.json`), the directory created `0o700` and the files
written `0o600`. The provider tightens an existing directory to `0o700` where it can and
**refuses to start** if it is still group/other-accessible (SEC-8). No database.

When HTTP and OAuth are enabled, `GET /readyz` includes the `auth_state` check.
It returns HTTP 503 with `auth_state` false if the directory is missing,
accessible to the group or others, or the service account cannot read,
write and search it
([ADR 0021](adr/0021-readiness-and-call-latency.md); [`deployment.md` §9](deployment.md)).
Readiness only reports; it refuses nothing.

## Lifecycle

### 1. Register once → a persistent identity

The client registers once and reuses the `client_id` stored in `clients.json`.
By default the registration stays pending until [operator approval](#operator-approval).
If the operator removes it, the client must register again.

<span class="rs-unreleased">Not in v0.7.0</span> Register an HTTPS URL for a remote web client. HTTP
callbacks must use loopback, with no user information or fragment. Native
clients using an HTTP loopback **IP address** can choose a local port at
authorization. The address, path and query must match the registration.
`localhost` still requires its registered port. At exchange, repeat the
callback used at authorization, including the chosen port, or omit it
if it was omitted originally. The SDK compares parsed URLs. Review older
registrations before upgrading. An ineligible URI cannot receive new codes.
Revoke existing grants separately and register a suitable replacement.

### 2. Authorize with PKCE → a short-lived, one-shot code

`authorize` mints an authorization code bound to the client's
`code_challenge`, valid for `auth_code_ttl` (**default 300 s**). It is consumed
on first use (`exchange_authorization_code` deletes it), so it is single-use per
RFC 6749.

#### Authorization response issuer

<span class="rs-unreleased">Not in v0.7.0</span> The authorization server advertises
`authorization_response_iss_parameter_supported: true` in its metadata.
On both success and error redirects, `/authorize` includes one `iss` query
parameter ([RFC 9207](https://www.rfc-editor.org/rfc/rfc9207)).
The relay replaces any issuer fields the SDK generated, including repeated
or encoded names, with the published value. An invalid client or callback
still gets a direct error.

Before exchanging a code, check `state` and compare the decoded `iss`
exactly with the expected server's published `issuer`, including its
path and any trailing slash. Reject a missing, repeated or different
issuer. Do the same check before accepting an error. Never choose a
token endpoint from a callback. Keep using the original `redirect_uri`
at exchange.

Use an HTTPS issuer without user information, a query or a fragment.
The SDK also accepts HTTP on loopback for local testing. Check existing
registrations before switching versions. A callback with a fragment or
an `iss` query parameter can no longer receive a response or redeem an
outstanding code. Register a suitable URL and start a fresh flow.
Existing tokens remain valid under their usual rules.

#### Qualify an OAuth client

Use a disposable relay and a fresh client profile with synthetic data.
Keep approval enabled. Record the client build, registration method,
transport, outcomes and counts. Keep callback URLs, credentials, codes,
state and client identifiers out of the report.

1. Check discovery against a trusted server address. The challenge and
   protected resource metadata must agree on `mcp:tools`. Use dynamic
   registration or a [pre-registered web client](#offline-client-import).
   The relay does not fetch Client ID Metadata Documents.
   Check the pending client's identity and exact callback before approval.
2. Complete an S256 flow. Check the callback on success and on a denied
   request. Decode query names once and count `iss` **before** converting
   the pairs to a map. Expect exactly one, with the value and state
   checked [above](#authorization-response-issuer).
3. In separate test flows, supply a missing, blank, wrong or second issuer,
   including the same value twice and a name spelled `%69ss`. Change state
   in another flow. Check for rejection before token exchange and for
   absence of new credentials. Check the rejection reason on error
   callbacks. A failed login alone cannot prove which field was checked.
4. List tools, restart the client and relay with their test stores intact,
   let the access token expire and list tools again. Verify a refresh
   exchange and a successful protected read without another registration
   or consent prompt. Repeat for every profile you intend to support.
5. [Revoke the grant](#8-revocation). Check the old credentials fail and
   another grant still works. Removing credentials locally may leave
   server tokens valid. Discard both test stores afterwards.

`tests/test_oauth_client.py` exercises the locked SDK against the relay in
memory. Check each operator client separately, including any front end
that parses or rewrites callbacks.

### 3. Exchange the code → access + refresh tokens

`_issue` mints two bearer tokens:

- an **access token**, lifetime `auth_access_ttl` (**default 3600 s = 1 h**);
- a **refresh token**, lifetime `auth_refresh_ttl` (**default 2 592 000 s =
  30 days**), stored under a `refresh:` key prefix.

### 4. Each request carries the access token

<span class="rs-unreleased">Not in v0.7.0</span> The HTTP 401 challenge advertises `scope="mcp:tools"`
alongside the protected resource metadata URL. It is the same scope
listed in the metadata and required on the token. This adds no scope
or permission.

Every MCP call over HTTP sends `Authorization: Bearer <access-token>`; the SDK
calls `load_access_token` to validate it. These guards matter there:

- a `refresh:`-prefixed string is **rejected** as an access token, so a refresh
  token cannot be replayed as an access token (token-type confusion, AUTH-1);
- expiry is enforced **lazily on read**: an expired token is deleted and the
  call gets `None` → 401. There is no background sweeper, so expired records that
  are never presented are dropped whenever a new token or authorization code is
  written, which bounds the files;
- the provider **hashes tokens and codes**. The keys in `tokens.json` and
  `codes.json` are `sha256:<hex>` or `refresh:sha256:<hex>` for refresh tokens.
  Protect the whole directory and its backups. `clients.json` can
  contain raw client secrets. A token outside plain URL-safe base64 (for example a
  stored `sha256:...` key replayed as a token) is refused before any lookup. Files
  from before hashing are rewritten on the next start; a record that carries no
  matching `resource` binding (issued before resource binding, see below) is refused
  rather than honoured;
- the whole-file read that backs each authenticated request runs on a worker
  thread, so it does not block the event loop.

### 5. Staying authenticated past one hour: the rotation loop

This is the core of "how a single client stays authenticated." The access
token lives only an hour. When it expires, the client presents its **refresh
token** to `exchange_refresh_token`:

- the presented refresh token is **consumed** (rotation is single-use: the old
  one is deleted);
- a **brand-new** access + refresh pair is issued.

So the client rolls forward indefinitely as long as it refreshes at least once
per refresh-TTL window; **each rotation resets the 30-day window** on the new
refresh token. The client must persist the *latest* refresh token; if two
requests race a refresh, one wins and the other gets `invalid_grant`
(single-use is enforced by deleting the record before issuing).

In order, with the default lifetimes:

1. **Once:** register, then authorize with PKCE and exchange the code for an access token
   (1 hour) and a refresh token (30 days).
2. **Every call:** send the access token, until a call answers 401 because it expired.
3. **Refresh:** present the refresh token. It is consumed, and the client gets a new access
   token (1 hour) and a new refresh token (30 days).
4. **Repeat** steps 2 and 3. After 30 days without a refresh, start again at the authorization.

#### Reuse of a rotated-out refresh token

Rotation leaves a marker in `tokens.json` keyed by `sha256:spent:<hash>`.
In v0.7.0 the provider keeps up to 64 markers per client. After a
10-second grace period, replay by the same client revokes all its tokens
if the marker remains.

<span class="rs-unreleased">Not in v0.7.0</span> Each new authorization creates a grant family. Its
access tokens, refresh tokens and spent markers carry the same random
identifier. The client continues to receive opaque tokens. Rotation
updates the spent markers and replaces the pair in one write.

- Within 10 seconds a replay is refused (`invalid_grant`). A retry or a
  concurrent request can arrive in that window. No grant is revoked.
- Later replay by the same client revokes the access and refresh tokens
  from that authorization. An unrelated authorization keeps working,
  even for the same client. A different client cannot revoke the family.
- Old records have no family identifier. For each client, those records
  and their descendants share a legacy family. New authorizations are
  separate. The change cannot recover markers already discarded.
- Markers last as long as the longest-lived token in the family. After
  4,096 rotations the provider refuses further refreshes. Start a fresh
  authorization. This bounds evidence per grant, not total storage.

STPA trace (authority handover). Losses: L-1 a stolen refresh token keeps minting access
tokens, L-2 a legitimate client is locked out by a false alarm. Hazards: H-1 a token that was
rotated away is still useful to its holder, H-2 revocation fires on a benign race.
Constraints: SC-1 a spent token cannot extend a session unnoticed, SC-2 a race inside the
grace window never revokes, SC-3 one client's alarm never touches another client's tokens.
Unsafe control actions: UCA-1 not provided, reuse is not detected (tests:
`test_replayed_refresh_token_after_the_grace_window_revokes_one_family`); UCA-2 provided
unsafely, a race revokes (`test_replay_inside_the_grace_window_is_refused_but_revokes_nothing`);
UCA-3 provided unsafely, a replay by client B revokes client A
(`test_a_replay_by_another_client_id_does_not_revoke_the_owner`). Scenario CS-1: the thief
refreshes first and the real client's next refresh is the replay, so the thief's family is
revoked together with the client's (the client re-authorizes, which is the intended outcome).
Limits: reuse detection needs a retained marker and a replay outside the grace window.
<span class="rs-unreleased">Not in v0.7.0</span> `tests/test_oauth_reuse.py` checks replay across restart after more
than 64 rotations, refusal at the family limit and isolation of a second grant. A rollback
to older readers restores client-wide revocation and can discard evidence. Contain access,
revoke affected grants and authorize again before reopening access.
It cannot attribute a replay to a person. `client_secret` values are stored as the SDK compares them (raw) in
`clients.json` (0600, state dir 0700).

### 6. Persistence across restarts

Token state is file-backed, so a server restart does **not** log the client
out: the access and refresh tokens are still valid on disk. (The state dir is
`0o700`, fail-closed.)

<span class="rs-unreleased">Not in v0.7.0</span> Use a dedicated directory, without parent references
(`..`) or links. Startup checks the four JSON stores before migration.
A damaged store requires operator repair. A failed refresh replacement
leaves the old grant on disk. A successful rotation followed by a lost
response still requires reconciliation. Never restore an older token file
to recover a grant. If a code was consumed before a failed token write,
begin authorization again.

### 7. When a full re-authentication is required

The client must repeat the PKCE authorization flow (step 2) when its refresh
grant expires after **30 days without refreshing by default**, is revoked (including
reuse detection), or no longer has the configured resource binding. Migration
or recovery can also invalidate grants. Restart alone preserves valid grants.
If the registration remains, the client reuses its persistent `client_id`;
operator rejection removes that registration too, requiring onboarding again.

### 8. Revocation

In v0.7.0 revocation removes only the presented token. The other token
can still work. In particular a refresh token can issue another pair.

<span class="rs-unreleased">Not in v0.7.0</span> Revoking a current access or refresh token for a new
authorization removes that grant's access tokens, refresh token and spent
markers together. This includes earlier access tokens after rotation.
Other authorizations keep working, even for the same client. A refresh
that races with revocation cannot preserve the new pair once the server
has loaded the active refresh token for revocation. This follows the
recommendation in [RFC 7009 §2.1](https://www.rfc-editor.org/rfc/rfc7009#section-2.1).

Old tokens and their descendants lack a distinct family identifier.
Explicit revocation still removes only the presented token for those
grants. [Replay detection](#reuse-of-a-rotated-out-refresh-token) has a
separate rule. Use a fresh authorization to get grant-wide revocation.

An unknown, expired or already used token can receive the same HTTP 200
as a successful revocation. Check that the current tokens no longer work.
A storage failure can return 503. Reconcile before retrying. Never restore
an old token file to undo a revocation. Authorize again if access is needed.

A public client can revoke its tokens without a client secret.

To remove a registration and its grants, follow the
[operator procedure](#operator-approval). During an incident,
[contain access first](deployment.md#emergency). Revoking a token cannot
stop a running command or close an existing terminal.

### 9. Resource binding (RFC 8707)

Every authorization code, access token and refresh token is bound to **this server's
resource identifier**: `RELAY_SHELL_AUTH_RESOURCE_URL`, or the issuer URL when that is
empty (so upgrading does not change the identifier discovery already advertises). Set it
to the exact public MCP endpoint in a new deployment.

- A request with no `resource` parameter is bound to the configured resource; a `resource`
  that names anything else is refused (`invalid_target` on `/authorize` and `/token`), and
  so is a repeated `resource` parameter at the token endpoint (a small middleware checks it
  because the SDK parses but does not pass it on).
- Code and refresh exchange use the **stored** grant (scopes and resource), never
  caller-supplied scopes or audience, and `load_access_token` validates the bound resource
  of every bearer token (`validate_token_resource`).
- A stored record whose `resource` is missing or different fails closed: an access token
  answers 401, a refresh or code exchange answers `invalid_grant`. There is no automatic
  grandfathering and no timed fail-open mode, so grants issued before this binding existed
  must be re-authorized: the client signs in again. (The offline rebind script,
  `scripts/bind-legacy-oauth.py`, was removed in 0.4.0; see [`runbook.md` §10](runbook.md).)
  Do not change the issuer or resource identifier in the same step as that migration.

## Operator approval

Dynamic client registration is open to whoever can reach `/register` (the Caddy
template exposes it so a remote MCP client can onboard itself), and the
authorization endpoint has no login step: it issues a code to any *registered*
client that presents a valid PKCE challenge and its registered `redirect_uri`.
Registration alone therefore used to be enough to obtain a token, which is shell
execution as the service user: the first party to register won, and a client store
that read as empty (a missing or corrupt `clients.json`) reopened the race.

When OAuth is enabled, `RELAY_SHELL_AUTH_REQUIRE_APPROVAL=true` by default.
New clients are **pending**. Registration succeeds, but `/authorize`
returns `access_denied` until an operator approves the client.

Run the CLI on the host that owns the state, with the service's actual
`RELAY_SHELL_AUTH_STATE_DIR`. See [the systemd example](deployment.md#5-oauth-21-optional).
Check the client ID and every redirect URI against the client you intended
to register. A server log or a pending entry alone cannot establish identity.

```bash
relay-shell --auth-list
```

Choose one action. Replace `CLIENT_ID` with the verified identifier.

| Decision | Command | Expected result |
|---|---|---|
| Admit the client | `relay-shell --auth-approve CLIENT_ID` | The next `/authorize` can proceed without a restart. |
| Remove the client | `relay-shell --auth-reject CLIENT_ID` | Removes the registration, approval, codes and tokens. Removing the last client **reopens registration** under single-client lockdown. |

Run `--auth-list` again to verify the registration status. The list alone
cannot verify token removal. In v0.7.0 the CLI and server can race, and
a rejection can appear to succeed if a grant file is unreadable.

<span class="rs-unreleased">Not in v0.7.0</span> The server and CLI coordinate changes through a
nonblocking lock on the local state directory. A busy or damaged store
can prevent an operation. A rejection reads all four files before writing,
removes tokens and codes first, then the approval and finally the client.
Each replacement is atomic. An interrupted rejection can leave a subset
of the changes. Keep access contained, inspect all four files privately,
and retry the rejection if the registration is still present. Verify that
no grants remain before restoring access. Use one server for the directory.

- **Upgrading and restoring.** If `approvals.json` is absent on provider
  startup, older unmarked registrations are carried over as approved. Restore
  the state files together. Review entries marked "carried over".
  <span class="rs-unreleased">Not in v0.7.0</span> A pending timestamp or imported HTTPS ID anywhere in
  the client store prevents automatic carry-over for the entire store.
  Restore the matching approval file and check each registration.
- **Unreadable state.** `--auth-list` reports an error for malformed
  client or approval JSON. An unreadable client store blocks registration.
  With approval required, an unreadable approval store grants no approvals.
- **Opting out.** `RELAY_SHELL_AUTH_REQUIRE_APPROVAL=false` removes the approval
  step for dynamic registrations. Do that only where the edge authenticates the caller (a client
  certificate or an identity-aware proxy in front of `/register` and `/authorize`).
  <span class="rs-unreleased">Not in v0.7.0</span> HTTP with OAuth now warns at startup and in
  `server_info.warnings` for each disabled gate, including
  `RELAY_SHELL_AUTH_SINGLE_CLIENT=false`. Imported clients still need approval.
  Check the effective settings before exposing the listener.

### Offline client import

<span class="rs-unreleased">Not in v0.7.0</span> Use this option only for a public web client that can
take a pre-registered ID. An operator can import a reviewed local subset
of a Client ID Metadata Document. The relay neither fetches documents
nor advertises automatic discovery. A client requiring automatic lookup
will still fail.

1. Independently confirm the expected ID, who controls the document and
   each callback, and how the client protects the returned code. Anyone
   can know the ID. The relay has no user login step. Reject open
   redirects, shared callback handlers without verified state, and
   domains that can change hands. No DNS or ownership check runs here.
2. Stage a regular UTF-8 JSON file in a trusted local directory. Limit it
   to 16 KiB, with no links, duplicate keys, secrets or extra fields.
   Use the four required fields in this example.

```json
{
  "client_id": "https://client.example.org/metadata.json",
  "client_name": "Example web client",
  "redirect_uris": ["https://client.example.org/oauth/return"],
  "token_endpoint_auth_method": "none"
}
```

The name must be printable, nonblank and at most 128 characters. Use one
to eight distinct callbacks. Use canonical HTTPS URLs of at most 2,048
characters for the ID and callbacks. Use a lowercase dotted DNS name and
a nonempty path of slash-separated letters, digits or `._~-` in ASCII.
Omit credentials, query, fragment and the default port. IP literals,
localhost and native callbacks are excluded. The only optional fields
are `application_type` (`web`), `scope` (`mcp:tools`), `response_types`
(`["code"]`) and `grant_types` (both `authorization_code` and `refresh_token`).
Omission selects those values.

Run the following as the service user with the service's complete
settings and an initialized state directory. HTTP, OAuth and operator
approval must be enabled. Supply the verified ID separately and exactly.
Use public identifiers only. They can appear in process listings and logs.

```bash
relay-shell --auth-import-client https://client.example.org/metadata.json reviewed.json
relay-shell --auth-list
```

Expect a new pending row. Compare its ID and **every** callback with
the trusted source before running `--auth-approve` separately. Imported
IDs always need explicit approval, even after disabling the general
gate. Single-client lockdown and the multi-client pending limit apply.
Import leaves existing clients intact, including expired entries. If the
queue is full, inspect it and reject stale registrations individually.

On failure or interruption inspect the state before retrying. An
interrupted insert can leave a pending flag without a client. Once the
store is healthy a retry can finish it. To change the document, retire
the client or roll back to an older server, contain access, reject the
ID and check that all its grants are gone. Removing the last client
reopens registration. A replacement needs a new review, approval and
authorization. Changes to the online document have no effect here.

### Residual: approval gates the client, not each authorization

Approval is a one-time decision about a *client*. For an approved client the
authorization endpoint still has no login step. The
[OAuth 2.1 draft](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1) requires the
authorization server to authenticate the resource owner first (section 3.1). The built-in
provider does not meet that requirement. In addition, the Caddy template leaves `/authorize`,
`/register`, `/token` and `/revoke` public (EDGE-1) so remote connectors can onboard. Anyone
who can reach `/authorize` and presents the `client_id`, a PKCE challenge and an
accepted `redirect_uri` receives a code, and `/token` redeems it. A confidential client
(`client_secret_*`) additionally needs its secret. A *public* client
(`token_endpoint_auth_method=none`) with a loopback redirect such as
`http://localhost:PORT/cb` is the weak case: whoever holds its `client_id` can run their own
listener on that port and obtain a token. A `client_id` is not a secret; it appears in
authorize URLs and in the edge access log (the access log does not record the redirect's
`Location` header, which carries the authorization code). In v0.7.0 the provider also accepts HTTP callbacks outside
loopback. Reject such clients. <span class="rs-unreleased">Not in v0.7.0</span> With an HTTP loopback IP
registration the requester can choose a different listening port. Never
rely on ownership of a specific port as proof of client identity.

What bounds this (accepted, 2026-10-14, A14-A2): the MCP endpoint and every other operational
path stay behind the edge CIDR gate (`RELAY_SHELL_EDGE_CLIENT_CIDRS`), so a token minted from
outside the allowlist cannot be used from there. The exposure that remains is hosts *inside*
the allowlist, and any deployment whose allowlist is broad (a whole VPN range, or
`0.0.0.0/0`), where the approval gate is then the only control. Therefore:

- keep `RELAY_SHELL_EDGE_CLIENT_CIDRS` to the specific hosts that run MCP clients;
- approve only clients you recognise, and `--auth-reject` anything else (it also revokes its
  codes and tokens);
- for a machine-only deployment with no browser flow, move the `/authorize` handle below
  `@blocked` in the Caddyfile (see the EDGE-1 comment) so it is CIDR-gated too;
- treat the `client_id` of a loopback-redirect public client as sensitive.

### Legacy HTTP sessions

<span class="rs-unreleased">Not in v0.7.0</span> With [optional legacy cancellation](deployment.md#6a-i-cancelled-calls-and-the-write-ahead-record),
the relay checks OAuth on each request. The SDK binds the protocol
session to the client and an internal identifier for the grant. A
different grant for the same client receives 404. Rotation within a new
grant keeps the binding. For old records without a distinct family, the
binding lasts only for that access token. Initialize again after refresh.

Protect the session ID even inside the same grant. Revocation prevents
new requests with revoked credentials. It does not recall work already
admitted. Check active calls before revocation when time permits.
Protocol sessions provide no isolation for interactive terminals.

### Residual: sessions and forwards are shared between clients

Approval admits a client to the whole tool surface. `shell_spawn` / `ssh_spawn` sessions and
`ssh_forward` listeners carry no owner, so with several approved clients each one sees all
sessions in `session_list` and can `session_send`, `session_recv` and `session_kill` any of
them by id (accepted 2026-10-14, A14-RS). A second client could open its own shell anyway, so
the exposure is cross-client visibility of one operator's terminal output (including anything
typed at a secret prompt), not extra capability. Where clients must not see each other's
terminals, run a separate instance per trust domain.

## Single-client lockdown

With `RELAY_SHELL_AUTH_SINGLE_CLIENT=true` (**the default**), DCR is frozen
once the first client registers:

- a **new** `client_id` is refused (`Dynamic client registration is closed`);
- the **existing** client cannot be **modified**; in particular its
  `redirect_uri` cannot be overwritten, which would otherwise let someone who
  learned the `client_id` steer the next authorization code to their own URL
  (AUTH-2);
- every `/register` call is minted a fresh `client_id` by the SDK, so under
  lockdown a repeated registration is always a *new* client and is refused with
  an RFC 7591 `400 invalid_client_metadata` (it used to surface as an HTTP 500).
  The provider itself still treats a byte-identical re-registration of an
  existing `client_id` as a no-op.

Set it to `false` for a multi-client deployment, where ordinary DCR (including
metadata updates) applies. Restrict `/register` at the edge to the sources
you trust. A caller can fill the available slots repeatedly.

<span class="rs-unreleased">Not in v0.7.0</span> With approval required in multi-client mode, the relay
accepts up to 128 pending registrations. At capacity, a new ID gets HTTP
400 `invalid_client_metadata`. Check the registration list before retrying.
Approval frees a slot. The relay checks the original registration time on
approval. After 24 hours, `--auth-list` shows `expired` until cleanup.
An expired ID cannot be approved. Register again and verify the new ID.
Provider updates keep the original deadline. Each HTTP registration gets
a fresh ID. Single-client registrations have no new deadline.

The next registration removes expired pending clients unless a live
code or token needs them. Retained entries still occupy a slot. Approved
clients and grant files are left in place. The limit does not apply when
approval is disabled. On upgrade, older pending entries use the SDK issue
time if available. Undated entries get one 24-hour grace period. A backlog
over 128 blocks new admissions until enough slots become free. Check the
server clock and use one service process per state directory. See
[ADR 0023](adr/0023-oauth-request-limits.md).

## Optional request limits

Set `RELAY_SHELL_AUTH_REQUESTS_PER_MINUTE` to an integer from 1 to 60,000
to cap each of `/register`, `/authorize`, `/token` and `/revoke` separately.
For example, with a value of 30, the relay admits up to 30 token requests
in any 60 seconds. Those requests leave all 30 revocation slots available.
Code exchange and refresh share the token budget. All clients share each
route, including callers that fail authentication.

The default is `0` (off). With HTTP and OAuth enabled, the startup log and
`server_info.warnings` flag an unlimited relay. Check any limits at the edge
separately. Each server process keeps its own windows and starts empty.
The relay counts admissions before reading the body. Browser preflights
without an Authorization header are free. Other OPTIONS requests can reach
the SDK and count. Discovery, health and MCP calls do not use these budgets.

On **HTTP 429**, the relay has declined this attempt before processing it.
Wait at least the number of seconds in `Retry-After` before retrying.
Another caller can take the next slot. A refused revocation leaves the
token unchanged. Verify revocation and investigate repeated refusals.
A timeout on an earlier exchange is different. That exchange may have
succeeded, so resolve its outcome before reusing a refresh token.
See [deployment checks](deployment.md#public-oauth-request-limits) and
[ADR 0023](adr/0023-oauth-request-limits.md).

## Defaults at a glance

| Setting | Env var | Default | Meaning |
|---------|---------|---------|---------|
| Enabled | `RELAY_SHELL_AUTH_ENABLED` | `false` | Master switch (HTTP transport only). |
| Single client | `RELAY_SHELL_AUTH_SINGLE_CLIENT` | `true` | Freeze DCR after the first client. |
| Require approval | `RELAY_SHELL_AUTH_REQUIRE_APPROVAL` | `true` | A new client is pending until `relay-shell --auth-approve`. |
| Requests per minute | `RELAY_SHELL_AUTH_REQUESTS_PER_MINUTE` | `0` (off) | Per route and process, shared by all clients. |
| Access TTL | `RELAY_SHELL_AUTH_ACCESS_TTL` | `3600` (1 h) | Bearer access-token lifetime. |
| Refresh TTL | `RELAY_SHELL_AUTH_REFRESH_TTL` | `2592000` (30 d) | Refresh-token lifetime (resets on each rotation). |
| Code TTL | `RELAY_SHELL_AUTH_CODE_TTL` | `300` (5 min) | Authorization-code lifetime (single-use). |
| State dir | `RELAY_SHELL_AUTH_STATE_DIR` | `/var/lib/relay-shell/oauth` | `clients.json` / `approvals.json` / `codes.json` / `tokens.json` (`0o700`/`0o600`). |
| Issuer | `RELAY_SHELL_AUTH_ISSUER` | `https://localhost:8080` | Advertised issuer URL. |
| Resource URL | `RELAY_SHELL_AUTH_RESOURCE_URL` | empty (= the issuer URL) | The exact public MCP endpoint that tokens are bound to (RFC 8707). |

<span class="rs-unreleased">Not in v0.7.0</span> The maximum lifetimes in seconds are 86,400
for access tokens, 7,776,000 for refresh tokens (90 days per rotation)
and 600 for single-use authorization codes. Defaults are unchanged.
Run `relay-shell --check-config` before upgrading. A setting over the
limit fails validation even if OAuth is disabled. A shorter lifetime
applies on the next issuance and leaves existing expiry dates intact.
Revoke existing grants separately if needed.

## Security model: why opt-in

`relay-shell` executes commands with the full privileges of its service
account (ADR 0002). The OAuth layer is one of the *compensating controls*, not
a sandbox. It is opt-in because the supported deployment shapes differ:

- **stdio** (e.g. a local MCP client): no network surface, no auth needed.
- **HTTP behind a trusted edge**: the Caddy CIDR allowlist + loopback bind may
  be the operator's chosen boundary; OAuth adds defence in depth.
- **HTTP exposed more widely**: enable OAuth; it is required, not optional, in
  that posture.

The default transport is stdio and `auth_enabled` defaults to `false`, so a
fresh install never stands up a network listener: you choose HTTP, and you
choose whether to authenticate it. HTTP without OAuth on a non-loopback address is refused at
startup unless you also set `RELAY_SHELL_ALLOW_UNAUTH_NETWORK=true`, and `server_info.warnings`
lists HTTP without OAuth as a permissive setting. When you expose HTTP beyond a trusted
loopback and edge, [`deployment.md`](deployment.md) §4 and §5 treat the edge controls **and**
OAuth as required.

## References

- Operational setup: [`deployment.md` §5](deployment.md) (enable) and §4 (edge).
- Threat model and trust boundary: [`SECURITY.md`](https://github.com/rmednitzer/relay-shell/blob/main/SECURITY.md).
- Runtime/no-sandbox posture: [ADR 0002](adr/0002-no-sandbox-full-access.md).
- Adding another provider: [`runbook.md` §6.3](runbook.md).
- RFCs: OAuth 2.1 (draft), PKCE (RFC 7636), token revocation (RFC 7009),
  resource indicators (RFC 8707), bearer usage (RFC 6750).
