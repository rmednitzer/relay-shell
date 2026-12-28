# ADR 0021: Readiness endpoint and call-latency metrics

- Status: Accepted
- Date: 2026-12-14

## Context

Two questions an operator asks of a running relay had no direct answer.

**Is it ready, not just up?** `scripts/healthcheck.sh` passes when the HTTP listener
answers anything: a 401, 403, 404 or 503 all count as healthy. That is the right liveness
test, but it cannot say whether the relay is doing its job. The condition that matters most
is a degraded audit sink (ADR 0006): calls keep running (audit failure never breaks a call)
but are no longer recorded. Today it shows only in `server_info` (an authenticated MCP call)
and as the `relay_shell_audit_degraded` gauge on `/metrics`, which needs a Prometheus server
to notice. The host health collector (`deploy/monitoring`) checks the edge, TLS and the
retained audit evidence, but not the running application. With OAuth on, a token-store
directory that became unusable (wrong mode, removed) fails every sign-in, and nothing reports
it before a client tries.

**How long do calls take?** `/metrics` counts calls by tool, tier, mode and outcome, and
ADR 0017 added the execution-lane occupancy gauges, but nothing measures time. Whether
`RELAY_SHELL_MAX_CONCURRENT_CALLS` is too low shows only as a non-zero `queued` gauge at
scrape time; how long calls wait, and how long each tool takes, is invisible.

Separating liveness from readiness is a common pattern in MCP control planes: a readiness
view that is false when a core dependency (the audit writer among them) is not usable, an
HTTP status that says so, and low-cardinality request duration metrics that never record
arguments or bodies.

## Decision

1. **`GET /healthz`** (HTTP transport only) returns `200 {"status":"ok"}` whenever the
   process serves HTTP: a liveness answer with no dependency in it.
2. **`GET /readyz`** (HTTP transport only) returns `{"ready": bool, "checks": {...}}`, with
   status 200 when every check passes and 503 otherwise. The checks are booleans only:
    - `audit`: the audit sink is open and not degraded;
    - `auth_state` (only with OAuth on): the token-store directory is a real directory, not
      group- or world-accessible, that the relay can read, write and search. This is the
      condition the store itself fails closed on, checked on the path the store opens (`~`
      expanded as the store expands it).

    Checks are computed on each request; they are a few attribute reads and one `lstat`.

3. Both routes are mounted like `/metrics`: outside OAuth, behind the edge's client-CIDR gate
   (they are not among the edge's public OAuth paths). Their bodies carry no paths, versions,
   reasons or counts; `/metrics` already exposes the degraded state.
4. **Readiness reports; it never refuses.** A 503 changes nothing about how calls are
   admitted (ADR 0013). It is a signal for a probe, a load balancer or an alert.
5. **`scripts/healthcheck.sh --ready`** probes `/readyz` and requires 200. Without the flag
   the script is the liveness probe it was.
6. **The host health collector** reads `/readyz` on the relay host
   (`RELAY_MONITOR_READY_URL`, default `http://127.0.0.1:8080/readyz`) and exports
   `relay_app_ready` (1 or 0).
7. **Histograms on `/metrics`:**
    - `relay_shell_tool_call_duration_seconds{tool,outcome}`: from admission to result, for
      every call through the runner, including the wait for an execution slot. Buckets
      5 ms to 1 h.
    - `relay_shell_execution_wait_seconds` (no labels): the wait of each run-to-completion
      call for an execution slot, 0 when one was free. Buckets 10 ms to 5 min.

    Labels are bounded (tool names and the fixed outcome set); `tier` and `mode` stay on the
    counter only, so the duration histogram adds 15 series (13 buckets including `+Inf`,
    `_sum` and `_count`) per tool and outcome seen.

8. **A timed-out call counts as `outcome="error"`**, matching the `isError` flag (ADR 0016).
   Before, only a call whose work raised counted as an error and a timeout counted as `ok`.
   A non-zero exit is still the command's result and counts as `ok`.

## Consequences

- An alert on `relay_app_ready == 0`, or a `--ready` probe, sees a degraded audit sink or an
  unusable OAuth store within one collection interval.
- Dashboards can show per-tool latency percentiles and the distribution of lane waits, the
  evidence for tuning `RELAY_SHELL_MAX_CONCURRENT_CALLS`.
- Panels or alerts that counted timeouts under `ok` now see them under `error`.
- An older relay has no `/readyz`: the collector reports `relay_app_ready 0` until the relay
  is upgraded. Upgrade the relay before the collector, or expect that reading.
- Exposure is unchanged in kind: who can reach `/metrics` can reach `/readyz`.

## STPA

Controlled process: the operator's monitoring of a running relay. Controllers: the probe,
the host health collector, the operator. Feedback: `/healthz`, `/readyz`, `/metrics`.

- **Losses.** L-1: calls that run unrecorded for longer than needed (a degraded audit
  sink nobody sees). L-2: a sign-in outage noticed only by clients. L-3: an execution limit
  tuned without evidence.
- **Hazards.** H-1: liveness reports healthy while the audit sink is degraded (→ L-1).
  H-2: monitoring cannot tell an unusable OAuth store from a healthy one (→ L-2).
  H-3: wait and duration are unobservable (→ L-3). H-4: the new endpoints disclose
  deployment detail to whoever can reach them.
- **Unsafe control actions.**
    - UCA-1 (provided unsafely): readiness says ready while audit is degraded (H-1).
    - UCA-2 (provided unsafely): readiness says ready while the OAuth store directory is
      unusable (H-2).
    - UCA-3 (provided unsafely): readiness turns into refusal of calls (violates ADR 0013).
    - UCA-4 (provided unsafely): an endpoint body includes a path or detail (H-4).
    - UCA-5 (provided unsafely): latency labels grow with user input.
- **Constraints.**
    - SC-1 (UCA-1): `audit` is false when the sink is degraded; status 503. Verified by
      `tests/test_readiness_latency.py::test_degraded_audit_is_not_ready`.
    - SC-2 (UCA-2): `auth_state` follows the directory's existence, mode and access, at the
      path the store opens. Verified by `test_auth_state_check_follows_the_store_directory` and
      `test_auth_state_check_expands_the_home_directory`.
    - SC-3 (UCA-3): calls run while not ready. Verified by `test_degraded_audit_is_not_ready`.
    - SC-4 (UCA-4): bodies carry booleans only. Verified by
      `test_readiness_body_carries_no_paths`.
    - SC-5 (UCA-5): histogram labels are the tool name and the fixed outcome set. Verified by
      `test_histogram_buckets_are_cumulative`, `test_wait_histogram_has_no_labels` and
      `test_runner_observes_duration_and_wait`.
    - SC-6 (H-3): the runner observes every call's duration and every lane wait. Verified by
      `test_runner_observes_duration_and_wait` and `test_timeout_counts_as_error`.
- **Causal scenarios.** CS-1: the audit disk fills, the sink degrades, calls keep running
  unrecorded and the liveness probe stays green (UCA-1, prevented by SC-1). CS-2: the
  token-store directory is made group-readable or removed, and every sign-in fails until a
  client reports it (UCA-2, prevented by SC-2).
- **Residuals.** Readiness does not prove that a record reached disk (a degraded flag is set
  on the failure the sink sees); off-host evidence remains the integrity check
  (`docs/audit-shipper.md`). The stdio transport has no endpoints; its supervisor watches
  the process. Duration includes time the client spent before cancelling.

## Alternatives considered

- **Make the existing liveness probe fail on a degraded audit sink.** A liveness failure
  makes supervisors restart the process, which does not fix a full disk and drops sessions.
  Readiness is the right signal for "up but not doing its job".
- **Refuse calls while not ready.** A default-on refusal, contrary to ADR 0013; operators who
  want that can already choose `readonly`.
- **A background supervisor that caches readiness.** The checks are cheap enough to run per
  request; a cache adds staleness and a thread for no gain.
- **Labels `tier` and `mode` on the histogram.** Multiplies series for little analytic value;
  the counter carries them.

## A record can fail before the handler sees it (2026-12-27)

<span class="rs-unreleased">Not in v0.7.0</span> A24-R3 extends SC-1 to record preparation. If the formatter
raises before handing the line to the file handler, a handler error callback
cannot tell the operator that the observation is missing (CS-3, H-1 → UCA-1
→ L-1). The emitting logger must mark itself degraded before returning. Keep
the first reason and use a fixed message since the exception could include
record fields (H-4, UCA-4). Calls and liveness continue (UCA-3).

Do not advance the chain for an unformatted record or clear an earlier
failed-append flag. A subsequent valid chain alone cannot reveal an omitted
record. Alert on readiness, preserve independent evidence and reconcile the
affected interval before restarting. A successful later append leaves the
warning in place. `tests/test_readiness_latency.py` injects a formatter
failure and checks the call, health signals and subsequent append.

## Malformed HTTP replies (2026-12-27, A24-D7)

<span class="rs-unreleased">Not in v0.7.0</span> A malformed status line or a truncated chunked reply can
abort a collection and leave the last good sample on disk. A faulty or
untrusted endpoint can hide other failures (L-1/L-2, H-1/H-2) or inject text
into the journal (H-4). The unsafe action is omitting fresh feedback or
copying a reply into a diagnostic. Apply the collector's SC-7 to all five
HTTP probes. Count the error, keep that probe's result at zero, identify
the error class without its payload and continue. The deployment tests
exercise every probe, stale data and recovery. Keep the age alert since
collector or filesystem failures can still leave an old sample.

## Exporter network counters (2026-12-27, A24-D3)

<span class="rs-unreleased">Not in v0.7.0</span> L-3, H-3. A successful scrape can hide absent network
traffic and neighbour counts. Blocking local netlink sockets caused the ARP
and network device collectors to fail while other collectors succeeded. The
unsafe action is relying on that partial result to assess capacity or
diagnose an outage. Allow `AF_NETLINK` only in the node exporter drop-in.
This exposes additional kernel interfaces to the exporter. The family
restriction cannot limit the type of netlink request. Keep its non-root
identity, empty capabilities, no-new-privileges setting and private listener.
This change does not add a remote destination. Verify the unit contract and
compare collector success, interface counters and a known neighbour in an
isolated guest. Alert on failed collectors even if the scrape succeeds.
