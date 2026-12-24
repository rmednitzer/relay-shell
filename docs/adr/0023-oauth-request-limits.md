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
