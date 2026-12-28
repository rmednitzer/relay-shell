# ADR 0023: Optional request limits on OAuth endpoints

- Status: Accepted
- Date: 2026-12-24

## Context

Registration, authorization, token exchange and revocation are public in
the [edge template](../deployment.md#public-oauth-request-limits). Request
size limits bound individual bodies. Several small requests on one connection
can still keep the relay busy parsing forms or updating OAuth state (A14-D10).
Operators need to pick a rate that accommodates their clients' normal bursts.

## Decision

With HTTP and OAuth enabled, `RELAY_SHELL_AUTH_REQUESTS_PER_MINUTE=N`
allows up to N admissions in any rolling 60 seconds **per route**. Zero
disables the limit. Each server instance owns its counters. The CLI starts
one server per process. The setting accepts 0 through 60,000, bounding
storage at four queues of at most 60,000 monotonic timestamps each.

Check the SDK's routes before serving. Match requests as the router does,
before authentication, body reads or provider work. Count failed attempts
too. Exempt browser preflights that the CORS layer handles without an
Authorization header. Other OPTIONS requests can reach a handler. Keep
discovery, health checks and MCP traffic outside these budgets.

At capacity, return [HTTP 429](https://www.rfc-editor.org/rfc/rfc6585#section-4)
without a redirect or any OAuth state change. Set `Cache-Control: no-store`
and round [Retry-After](https://www.rfc-editor.org/rfc/rfc9110#section-10.2.3)
up to the next whole second. Rejections never extend the window.

## STPA and threat analysis

The operator sets the limit. Middleware decides admission and returns
feedback to clients. Existing authorization checks still decide whether
an admitted request succeeds. The scope ends at entry to the SDK.

| Loss and hazard | Unsafe action and scenario | Constraint and verification |
|---|---|---|
| L-1, service unavailable. H-1, unchecked OAuth work. | UCA-1, omit or delay the check. CS-1, a mounted path, a different method or an SDK change escapes accounting. | SC-1, require all four routes, use the SDK route match and check before reading a body. Exercise mounted paths, preflights, route drift and a body that must never be read. |
| L-2, lost access or a grant remains active. H-2, unrelated traffic prevents refresh or revocation. | UCA-2, refuse the wrong request. CS-2, a registration burst consumes a shared counter. | SC-2, separate the four queues. Exhaust each in turn and check the other routes, including revocation. |
| L-1 or L-2. H-3, early readmission or prolonged refusal. | UCA-3, race a second admission, or extend refusal with each retry. CS-3, workers check stale counts or trust wall time. | SC-3, serialize the clock sample, check and append. Test concurrent callers and both sides of the 60-second boundary with a controlled clock. |

Any caller can consume a route's budget repeatedly. A 429 on revocation
leaves the grant unchanged. Retry after the indicated delay, confirm the
outcome and intervene at the edge if traffic keeps the route saturated.
A timeout on an earlier attempt leaves its outcome unknown. Reconcile
before retrying a one-shot operation such as refresh.

## Consequences

The limiter retains no addresses, credentials or request bodies. Spoofed
forwarding headers cannot add capacity. A restart resets the windows and
additional processes multiply capacity. The limit cannot bound connections,
concurrent work or traffic before it reaches the application. Keep edge
protections. To roll back, restore the previous setting and restart through
the normal maintenance procedure. Admitted work can still complete.

## Alternatives considered

An edge policy can share capacity across workers and apply trusted client
identity. The stock proxy lacks a built-in request limiter. Per-address
state in the relay would require proxy trust rules, retain identifiers and
penalize clients sharing an address. Fixed calendar windows admit two bursts
across a boundary.

### 2026-12-28 · Pending registrations (A24-A1)

<span class="rs-unreleased">Not in v0.7.0</span> The request budget ends at the SDK. It cannot bound the
number of records on disk. A reachable caller could keep adding clients,
crowding out the operator. With approval required and single-client
lockdown off, admit up to 128 pending clients. The provider timestamps
each new pending record. Only the local approval command can approve it,
before 24 hours have elapsed. A repeated provider call cannot renew the
deadline. The SDK assigns each HTTP registration a new ID.

| Loss and hazard | Unsafe action and scenario | Constraint and evidence |
|---|---|---|
| L-1, H-1 | UCA-4, admit one too many or let a retry extend a deadline. CS-4, two calls see the last slot or a caller supplies a timestamp. | SC-4, check and save under the provider lock and a nonblocking lock on the private state directory. Count pending IDs. Use server time. Test the final slot, retries, restart and HTTP refusal. |
| L-2, H-2 | UCA-5, expire an approved client or invalidate a grant. CS-5, the CLI approves during cleanup, the clock moves back, or a store is unreadable. | SC-5, serialize registration and operator edits. Skip approved clients, retain clients with live grants, and refuse cleanup on ambiguous state. Check both grant stores, clock rollback and contention. |
| L-2, H-3 | UCA-6, approve too late or resurrect a dropped record. CS-6, a stale listing, an interrupted save or a missing approval file misleads the operator. | SC-6, recheck the timestamp when approving. Record approval state before adding a client and drop expired client records before removing their pending flags. Test the exact boundary, a failed write and restart. |

The marker belongs to private state and must never reach an SDK response.
Registration, approval and expiry share a directory lock on a filesystem
with advisory locking. It cannot make several files atomic or provide a
cluster-wide limit. Use one server for the state directory. An operator
must check redirects independently before approval.
A clock jump forward can expire entries early. A stale or wrong clock
requires intervention before further registrations. A busy directory or
uncertain state blocks admission. Check the files before retrying.

Requests can still occupy every available slot. Restrict registration at
the edge. Approve only verified clients or remove unwanted entries after
checking for existing grants. The limit covers pending records, not bytes,
approved clients or registrations with approval disabled. Reverting code
cannot restore expired records. Re-register and review them. Never restore
an old grant store merely to recover a pending request.

## Implementation note, 2026-12-28 · State integrity

<span class="rs-unreleased">Not in v0.7.0</span> Rate limits cannot serialize a request with an operator
removing a client. Losing a grant (L-2) or leaving one active (H-2) can
follow an unreadable approval file, a stale client lookup, or an interrupted
write. A failed lookup must never be treated as an empty file. The server
rechecks client metadata at authorization and serializes changes with the
CLI using a nonblocking lock on the directory. A worker owns the lock
through the final replacement even if the request is cancelled.

`tests/test_oauth_store.py` checks linked paths, invalid state, competing
writers, a failed rotation and each step of rejection. The old refresh
grant, spent marker and replacement are reconciled in one file write.
Failure after an authorization code is consumed can require reauthorization.
A lock coordinates cooperating local writers only. It cannot provide a
transaction across files, prove power-loss durability, or recover an omitted
file from a backup. Keep access restricted until an operator verifies state.

## Implementation note, 2026-12-28 · Authorization response issuer (A24-A8)

<span class="rs-unreleased">Not in v0.7.0</span> MCP 2.4 builds the two [authorization responses](../auth.md#authorization-response-issuer)
in different places. The provider constructs a successful redirect. The
SDK can send an error before the provider runs. Apply RFC 9207 on the SDK
authorization route after callback validation. Use its metadata builder
and advertise support only alongside that route. Fail startup if either
route is missing or ambiguous. Keep the existing admission order, body
limits and CORS rules.

SC-A8.4 addresses a client confusing two issuers (UCA-A8.4). In CS-A8.4a
the callback supplies its own issuer. Reject such a registration and
recheck stored URLs. In CS-A8.4b an untrusted request host or a second
resource suggests a different authority. Use the exact metadata issuer.
The client must check it before exchanging a code. Exercise both branches,
state and rejected requests in `tests/test_oauth_resource.py` and
`tests/test_oauth_approval.py`.

A stale discovery document during rollout or rollback (CS-A8.4c) can
leave a client expecting an issuer from an older server. Keep all workers
on the same revision. On a mismatch, pause new authorizations, verify the
served metadata, refresh caches and start over. The SDK advertises a
one-hour cache lifetime. Revert discovery and callbacks together.

## Implementation note, 2026-12-28 · Repeated response issuers (A24-A8)

<span class="rs-unreleased">Not in v0.7.0</span> If the SDK starts adding its own issuer (CS-A8.4d),
appending another can leave clients with different interpretations of
the same response. Apply SC-A8.4 at the last relay step before sending
the redirect. Remove every query field whose name decodes to `iss` and
write the metadata issuer once. Keep the other fields in their original
order and encoding. Continue to reject a registered callback that
supplies `iss` itself. The [client check](../auth.md#qualify-an-oauth-client)
also covers changes made downstream of the relay.
