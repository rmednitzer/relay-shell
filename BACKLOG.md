# Backlog

This register holds the findings of the audit passes since 2026-06-12.

- [Open findings](#open-findings): not fixed yet, by severity.
- [Accepted risks](#accepted-risks): known and left as they are, with the condition for
  another look.
- [History by audit pass](#history-by-audit-pass): what each pass found and which pull
  request closed it.

Planned capabilities and the longer-term queue are in
[runbook §7](docs/runbook.md#7-backlog).

**Rules for this file**

- A finding that a change does not fix gets a row in the open table.
- When it is fixed, move the row to the table of its pass and name the pull request. Rows are
  never deleted.
- Keep the exploit detail of an unfixed vulnerability out of this public file. Report it as
  [`SECURITY.md`](SECURITY.md) describes.

`[V]` means reproduced by running code, `[R]` means verified by reading. Effort is a rough size
from XS to L. IDs that start with `A14-` and `A24-` come from the passes of 2026-10-14 and
2026-12-24. The letter names the area: A OAuth, HTTP and settings, R call runner, S sessions and
SSH, C classification, redaction and confirmation, E evidence and syscall audit, D deployment,
CI and dependencies, T tests, X documentation.

## Open findings

Checked on 2026-12-24 against `36bc25e`
([`audit/2026-12-24-engagement.md`](audit/2026-12-24-engagement.md)).

**Suggested order.** Publish a patch release first (A24-D1): `main` already pins the fixed
dependency versions, and [runbook §6.6](docs/runbook.md#66-cut-a-release-pypi-via-oidc-trusted-publishing)
has the steps. Then fix the other high rows, one pull request each, with a regression test that
fails on the old code.

### High

| ID | Area | Finding | Next step | Effort | Owner |
|----|------|---------|-----------|--------|-------|
| A24-D1 | Release | The v0.6.0 dependency profiles and SBOM pin `starlette` 1.10.0, `asyncssh` 2.24.2 and `python-multipart` 0.0.34. Advisories for all three appeared from 2026-12-17 to 2026-12-19, after the release: [Starlette](https://github.com/Kludex/starlette/security/advisories/GHSA-g2cf-gvmv-xqv6), [python-multipart](https://github.com/Kludex/python-multipart/security/advisories/GHSA-qj86-fwff-p8c8), [asyncssh](https://github.com/ronf/asyncssh/security/advisories) `[R]`. `pip-audit` does not report them (A24-D16). | Publish v0.6.1 from `main`, which pins fixed versions. Until then, install from a reviewed `main` checkout to get them. | S | repo owner |
| A24-R1 | Runner | Over HTTP a client cannot stop a running or queued call. Neither a disconnect nor `notifications/cancelled` reaches it, and it runs until it ends or times out `[V]`. | Turn on the SDK's cancel-on-disconnect for `2026-07-28` requests, test it over real HTTP, and decide how clients of older revisions cancel. | M | maintainer |
| A24-S1 | Sessions | Input typed at the prompt of an interactive local `bash`, or of another program that edits the line itself, is withheld from the audit record and from the signed confirmation, because the editor turns echo off `[V]`. | Treat echo-off as a secret prompt only while the terminal reads whole lines. Test with a real `bash -i`. | S | maintainer |
| A24-S2 | SSH | `accept-new` looks a host up under the name and port that the relay resolved. These can differ from what asyncssh verifies, so a changed key can be accepted, or a known host refused `[V]`. | Take the lookup from asyncssh's resolved options and record the same entry. Until then use `strict`. | M | maintainer |
| A24-S3 | SSH | Closing an SSH session or cancelling an SSH command sends SIGTERM and does not close the channel. A program that ignores the signal keeps running and holds the channel until the connection closes `[V]`. | Close the channel after a bounded wait, as the timeout path does. | S | maintainer |
| A24-C1 | Confirmation | Content binding and script reading can miss a local file, depending on how the command is written. The plan does not list a missed file, so its content can change after approval `[V]`. | Fix the scanner with paired tests. Until then, check that the plan lists every file. | M | maintainer |
| A24-D2 | Edge | On a first installation `install-edge.sh` validates the Caddyfile as root. This can leave the access log owned by root, and Caddy then does not start `[V]`. | Create the log with Caddy's owner before the validation. The [deployment guide](docs/deployment.md#4a-automated-tls-caddy--lets-encrypt) has a workaround. | S | maintainer |

### Medium

| ID | Area | Finding | Next step | Effort | Owner |
|----|------|---------|-----------|--------|-------|
| A24-R2 | Runner | A background process that outlives its shell also survives a timeout, a cancel and a signal sent with `session_kill` `[V]`. | Signal the process group by the ID kept from the start. | S | maintainer |
| A24-C2 | Classification | Some package-manager commands, and commands with options before the verb, read one tier or more too low `[V]`. | Allow a bounded run of options before the verb. Add positive and near-miss tests and a new `PATTERNS_VERSION`. | M | maintainer |
| A24-C3 | Redaction | Some named secret settings, options and token formats are not masked in the audit record. A password given to `sudo -S` without a pipe is one of them `[V]`. | Add the names and formats with paired tests. | M | maintainer |
| A24-E1 | Evidence | The check against the off-host anchor does not compare a new chain epoch, approved or not. Files from such an epoch then replace the off-host files of the same name `[V]`. | Refuse an epoch change that the approval ledger does not list. | M | maintainer |
| A24-E2 | Evidence | The verifier skips a segment without chained records even if it follows chained ones, and it follows symbolic links `[V]`. | Report both as errors. | S | maintainer |
| A24-A1 | OAuth | With `RELAY_SHELL_AUTH_SINGLE_CLIENT=false`, pending registrations have no cap and no expiry `[V]`. | Cap and expire pending entries. | M | maintainer |
| A24-S4 | SSH | Some `ssh_config` options and inventory entries do not apply, depending on how the host is named. In one case a call reuses a cached connection to another port `[V]`. | Let asyncssh resolve the alias, pass only explicit overrides, and key the cache on the resolved target. | M | maintainer |
| A24-S5 | SFTP | The transfer `timeout` does not cover opening the SFTP channel. A connection lost during a transfer is reported as an error, not as an unknown outcome `[V]`. | Put both steps under one deadline and use `OutcomeUnknownError`. | S | maintainer |
| A24-S8 | SSH | Under `accept-new`, a host whose only `known_hosts` entry revokes a key is treated as new, so the revoked key is accepted. A new host is not recorded when its key is already in the file `[V]`. | Count every entry of the host, and always record its name. Until then use `strict`. | S | maintainer |
| A24-D3 | Monitoring | The exporter drop-in blocks netlink sockets, so network and ARP metrics are missing `[R]`. | Add `AF_NETLINK`. | XS | maintainer |
| A24-D4 | Deployment | When the kernel kills any child command for lack of memory, systemd stops the whole service and every session with it `[R]`. | Set `OOMPolicy=continue`. | XS | maintainer |
| A24-D16 | CI | The dependency audit reads PyPI's advisory feed, and only for the locks on `main`. On 2026-12-24 the feed listed nothing for the versions in A24-D1, days after their projects had published the advisories. OSV, the other source of `pip-audit`, gave the same result `[V]`. | Watch the advisories of the runtime dependencies, transitive ones included, and read them before each release ([runbook §4.7](docs/runbook.md#47-the-release-gate)). Audit the locks of the latest release too. | S | repo owner |
| A24-D13 | Agent settings | `.claude/settings.json` denies the tracked template `.env.example` together with real `.env` files, and its pre-approved install command is not the documented one `[R]`. | Owner decision. It is a permission change. | XS | repo owner |

### Low and informational

| ID | Area | Finding | Next step | Effort | Owner |
|----|------|---------|-----------|--------|-------|
| A24-R3 | Audit | A cancel before a call starts, or a formatting error, can leave no audit record. The record of a confirmed call that was cancelled does not name its confirmation `[V]`. | Record these cases and mark the sink degraded on a formatting error. | S | maintainer |
| A24-R4 | Runner | Some malformed host values raise before the audited runner. Nothing runs, but no record is written `[V]`. | Check the characters and the length first. | XS | maintainer |
| A24-R5 | Audit | The request ID that a client chooses is recorded without a length limit or redaction `[V]`. | Shorten and redact it. | XS | maintainer |
| A24-R6 | Runner | A stdio relay that receives SIGTERM ends only when its input closes or a second signal arrives `[V]`. | Exit after the shutdown steps. | S | maintainer |
| A24-R7 | Runner | Classifying input near `RELAY_SHELL_MAX_INPUT` stalls other calls for seconds `[V]`. | Classify up to a smaller size and treat longer text as opaque, or document the latency. | M | maintainer |
| A24-R8 | Confirmation | An `operation_confirm` call that arms nothing, for example because the token expired, does not carry the `isError` flag that ADR 0016 asks for `[V]`. | Mark the outcome as failed and test each refusal. | XS | maintainer |
| A24-A2 | HTTP | With OAuth off, Host and Origin checks cover only the usual spellings of a loopback address `[V]`. | Set the checks for every accepted loopback address. | S | maintainer |
| A24-A3 | OAuth | Damaged state files are handled unevenly: a new registration can overwrite approvals, a rejection can stay incomplete, a failed write during a refresh can cost the client its tokens, and some errors show a traceback. An empty or linked state directory is accepted `[V]`. | Load every file strictly and check the directory at startup. | M | maintainer |
| A24-A4 | Settings | `server_info.warnings` does not name an approval gate or a single-client lockdown that is off. Token lifetimes have no upper bound `[V]`. | Add both warnings and the bounds. | S | maintainer |
| A24-A5 | OAuth | Reuse detection keeps 64 markers per client, so it does not recognize an older refresh token after many rotations `[V]`. | Track a grant family instead of a fixed number of markers. | M | maintainer |
| A24-A6 | CLI | Of several mode flags on one command line only one runs, without a message `[V]`. | Make the modes mutually exclusive. | XS | maintainer |
| A24-A7 | OAuth | Registration accepts `http` redirect URIs for hosts other than loopback, and a loopback redirect must match the registered port exactly `[V]`. | Refuse the first. Allow any port for loopback, as RFC 8252 asks. | S | maintainer |
| A24-A8 | OAuth | Missing parts of current specifications: the issuer in the authorization response (RFC 9207), Client ID Metadata Documents, revoking the paired token, and `scope` in the 401 challenge. No real client has been qualified `[R]`. | Follow the MCP SDK. Qualify one real client. | M | maintainer |
| A24-S6 | Sessions | When two sends block on a terminal that does not read, the first can wait forever. A multi-byte character split between two reads is replaced `[V]`. | Serialize writes with a deadline and hold back an incomplete character. | S | maintainer |
| A24-S7 | SSH | A forward whose connection dropped stays listed and counts toward the limit. A cancel in a very short window at first contact leaves a connection open `[V]`. | Drop closed handles and close the connection on that path. | S | maintainer |
| A24-E3 | Evidence | Both verifiers stop with an exception on some damaged lines and accept some lines that the relay would not write `[V]`. | Report such lines as invalid. | S | maintainer |
| A24-E4 | Syscall audit | A stalled supervisor can leave a surviving process without its listener. Newer mount calls and read-only opens that truncate a file are not recorded `[V]`. | Hand the listener over in every case and extend the filter with a new version. | M | maintainer |
| A24-E5 | Evidence | The off-host sync has not been exercised over SSH (rest of A14-D9). | Test it between two disposable hosts. | S | maintainer |
| A24-E6 | Evidence | The off-host sync has no network timeout, so a stalled destination blocks later runs `[R]`. | Set `TimeoutStartSec=` and SSH keepalives. | XS | maintainer |
| A24-C4 | Classification | Irreversible commands of tools without a rule read as Tier 1 `[V]`. | Add rules for the tools that matter to operators. | M | maintainer |
| A24-C5 | Policy | Deny patterns match the text as it was sent, so another spelling of the same command avoids them (rest of A14-C9) `[V]`. `SECURITY.md` says so. | Optional: match the normalized text as well. | S | maintainer |
| A24-D5 | Installer | An installation that fails before it changes anything still reports an incomplete restoration `[R]`. | Check for the pending transaction first. | XS | maintainer |
| A24-D6 | Edge | The access log keeps the OAuth `state` value and the MCP session ID `[V]`. The guide calls the log sensitive. | Filter both fields. | S | maintainer |
| A24-D7 | Monitoring | The health collector stops without new metrics when a probe gets a malformed HTTP reply `[V]`. | Catch that error in every probe. | XS | maintainer |
| A24-D8 | CI | `pip-audit` does not check the Python 3.12 runtime and development locks `[R]`. | Add the 3.12 development lock, which contains the runtime set. The SC-5 test takes any mention of a lock for an installation, so it needs to look at `pip install` only. | XS | repo owner |
| A24-D9 | CI | Comments in `release.yml` claim SLSA build levels that the workflow does not establish `[R]`. | Remove the level from the comments. | XS | repo owner |
| A24-D10 | CI | Renovate merges updates of actions that run only in privileged release jobs. No pull request check executes them `[R]`. | Turn automerge off for these actions. | XS | repo owner |
| A24-D11 | CI | The Copilot setup workflow skips the hash-locked `pip` bootstrap `[R]`. | Install it first, as in `CONTRIBUTING.md`. | XS | repo owner |
| A24-D12 | Repository settings | Three settings need a decision: limit the `pypi` environment to `main` and `v*`, let code scanning alerts block a merge, and require code owner review (rest of A14-D12) `[R]`. | Owner decision. | S | repo owner |
| A24-D14 | Dependencies | An installation without a lock can resolve versions below the fixed `python-multipart` 0.0.35 and PyJWT 2.13.0 `[R]`. The locks pin fixed versions. | Decide whether to declare minimum versions. | XS | maintainer |
| A24-D15 | Supply chain | SBOMs use CycloneDX 1.5 and name no root component. Pre-commit hooks are pinned to tags `[R]`. | Move to a current CycloneDX version, add the root component, and freeze the hook revisions. | S | maintainer |
| A24-T1 | Tests | `asyncio_default_fixture_loop_scope` is not set, so `pytest -W error::DeprecationWarning tests/test_metrics.py` ends with an internal error `[V]`. | Set it in `pyproject.toml`. | XS | maintainer |
| A24-T2 | Tests | The logrotate test with append-only files needs root and `chattr`, so it skips on an unprivileged CI runner (rest of A14-D15) `[R]`. | Run it once under `sudo`, like the syscall audit tests. | S | maintainer |
| A24-T3 | Tests | Not qualified by any test: recovery on a live host, power loss, a full rebuild, automatic rollback, edge TLS and a real OAuth client. The upgrade test starts at v0.3.0 `[R]`. | Qualify them in a disposable environment and move the baseline to a newer release. | L | maintainer |
| A24-T4 | Tests | Several linearity tests compare the time for one input with a fixed limit. Two of them exceeded 3 s while the other cores were busy and passed alone, so a slow runner can fail a correct change `[V]`. The `curl` input of `test_new_alternatives_stay_linear_on_adversarial_input` has the least room: 1.5 to 2.3 s alone on CPython 3.14. Its time grows linearly. | Compare the times for two input sizes. CPU time is no way out: it doubled as well. | S | maintainer |
| A24-X1 | Documentation | The site describes `main` only. Labels mark what the latest release does not contain. | Publish one version per release if readers need it. | M | maintainer |
| OPS-2 | CI | `pip-audit` has no signal for known or likely exploitation (KEV, EPSS). It already fails on every advisory that its feed lists (A24-D16). | Revisit if the dependency set grows. | S | maintainer |

## Accepted risks

| ID | Accepted | Why | Look again when |
|----|----------|-----|-----------------|
| A14-A2 | An approved public OAuth client gets tokens with its `client_id` and registered redirect URI, because `/authorize` has no login step. | The edge CIDR gate keeps the tokens unusable from outside the allowlist ([`docs/auth.md`](docs/auth.md)). | The allowlist is broad, or client registration moves to Client ID Metadata Documents. MCP `2026-07-28` deprecates dynamic registration. |
| A14-A11b | `client_secret` is stored as the SDK compares it, in clear text with mode 0600. | The SDK offers no hook to verify a hash (`mcp` 2.4.0, checked 2026-12-24). | The SDK adds one. |
| A14-RS | All approved clients share sessions and forwards. | Owner decision for one trust domain ([`SECURITY.md`](SECURITY.md)). | Clients from different trust domains share a relay. |
| SEC-5 | `/metrics`, `/healthz` and `/readyz` answer without authentication. | The relay binds loopback by default and the edge limits them to known networks ([ADR 0021](docs/adr/0021-readiness-and-call-latency.md)). | Proposed: the HTTP port is reachable without the edge. |
| TOOL-2 | The `ruff` version is pinned in several files and can differ for a short time. | Renovate updates them together. All pins agreed on 2026-12-24. | A `ruff` release changes lint results within one update cycle. |
| A14-T2 | Some tests pin exact deployment values. | They guard against drift on purpose. | They cause repeated churn. |

The design limits of the model itself are not listed here: no sandbox, an open default and
heuristic classification. They are in [`SECURITY.md`](SECURITY.md) and ADRs
[0002](docs/adr/0002-no-sandbox-full-access.md), [0003](docs/adr/0003-tiered-authority.md) and
[0013](docs/adr/0013-open-by-default-with-unsafe-notices.md).

## History by audit pass

Newest first. On 2026-12-24 pull request numbers were added, and statements that no longer held
were updated.

### 2026-12-24 audit pass

Full audit of the runtime, deployment, CI, documentation and this register
([`audit/2026-12-24-engagement.md`](audit/2026-12-24-engagement.md)). The pass changed
documentation, instruction files and tests of the documentation. It changed no runtime source,
deployment file or workflow. Its open findings are the `A24-*` rows above.

Closed in the pass:

| ID | Area | Finding | Resolution |
|----|------|---------|------------|
| A24-X2 | Guides | Several documented commands failed on a standard Ubuntu host: a missing package, a checkout the service account could not read, missing `sudo`, a missing directory and steps that were not listed `[V]` | Commands and prerequisites corrected in the deployment, OAuth and log-shipping guides and in both `deploy/*/README.md` files. |
| A24-X3 | Guides | The guides promised more than the code does for cancellation over HTTP, process groups, session input, host keys, file binding and off-host evidence `[V]` | Each limit is stated where the feature is described. The code findings are the open rows above. |
| A24-X4 | Register | Closed rows named no pull request ("this PR", "follow-up PR"), and open and closed findings were mixed `[R]` | Every pull request number was checked on GitHub. Open findings and accepted risks now come first. |
| A24-X5 | Site | No first-steps page, no page descriptions, long pages without a map, and contrast and focus problems `[V]` | New [Get started](docs/getting-started.md) page, overview, stylesheet and descriptions. |
| A24-X6 | Agent instructions | The instruction files repeated each other and left out the merge rules, the test commands and the site check `[R]` | `AGENTS.md` is the one contract. `CLAUDE.md` and the Copilot file point to it. `CONTRIBUTING.md` lists the merge rules. |
| A24-X7 | Release | A new release could leave "not in this release" labels behind `[R]` | `tests/test_release_documentation.py` fails while a label names another version. |

### 2026-12-15 audit pass

Pre-release audit for 0.6.0 ([`audit/2026-12-15-engagement.md`](audit/2026-12-15-engagement.md)).
The engagement records the fixes made during that pass. The rows below
track the two deferrals and their subsequent disposition. `[V]` means
reproduced by running code, `[R]` means verified by reading.

| ID | Sev | Item | Effort | Why deferred / approach | Owner role |
|----|-----|------|--------|-------------------------|------------|
| SC-4 | MED | The documentation build resolved transitive dependencies without hashes `[V]` | S | **Closed** (#326). The direct pin now lives in `requirements-docs.in`. Its generated Python 3.12 lock keeps the existing `requirements-docs.txt` install path. The build requires hashed wheels in a fresh environment. Renovate refreshes the lock and pip-audit checks it. See runbook L8 and `tests/test_release_workflows.py`. | maintainer |
| AU-6r | LOW | Positional passwords and inline cookies could appear in audit records `[V]` | M | **Closed** (#326). Patterns version 20 covers common `htpasswd -b`, `sudo -S`, `chpasswd`, `wpa_passphrase` and `curl -b` forms. Version 21 distinguishes curl option values from cookie flags. See [limits](SECURITY.md#what-redaction-covers), runbook §7.5 and the paired audit and approval tests. Further `sudo -S` forms are open as A24-C3. | maintainer |

### 2026-10-20 cross-version recovery qualification

#244: the release rehearsal now covers the explicitly admitted v0.3.0 fixture to
current source on Ubuntu 24.04/Python 3.12. It does not generalize to arbitrary
versions or historical installations. Raw-token hashing, legacy grant refusal,
client approval continuity and actual authenticated route behaviour are checked.
Rollback preserves post-snapshot audit records and resets grants/codes before
reauthorization. Operational TLS/clients, broader state-policy reconciliation,
binary-only downgrades, automatic rollback and live-host recovery remain open.

**Runner update, 2026-11-07:** the current cross-version job now runs on
Ubuntu 26.04 with an explicit legacy Python 3.12 interpreter. The paragraph above
records the initial qualification; the native qualified profiles remain
Ubuntu 24.04/Python 3.12 and Ubuntu 26.04/Python 3.14.

#### Installer rollback qualification (2026-10-20)

#245: implemented automatic restoration for ordinary installer errors and handled
termination, with stopped-service admission, installer serialization and retained
root-private failure snapshots. Hosted acceptance covers partial pip failure,
TERM and late managed-file failure, plus active/concurrent refusal. SIGKILL still
requires explicit snapshot recovery; preserve that separate qualification. This
is not atomic commit, power-loss recovery or live-host recovery evidence.

#### Interrupted installer custody (2026-10-21)

#246: implement a root-private pending transaction and explicit verified recovery.
Qualification covers actual SIGKILL, blocked retry, corrupt/escaped evidence
refusal without managed-state mutation, exact restoration and subsequent install.
The service must remain stopped; mutable auth/SSH/audit state is not rolled back.
Real power-loss and live-host recovery remain separate qualification gaps.

### 2026-10-20 seccomp and installer recovery

The deferred L4 seccomp work (2026-10-04 pass, runbook §7.1a) is closed (#243): no threaded-parent
Python preexec callback, async stop/join off the event loop, and filter v3
creat/openat2 coverage. ADR 0014 defines the scoped hazard/threat analysis.
The required release rehearsal adds actual disposable-VM installation, repeat
upgrade, injected partial runtime replacement and complete service-state recovery.
Live-host qualification, real OAuth flows, edge TLS, off-host custody, full-host
rebuild and atomic/automatic rollback remain separate work.

### 2026-10-14 audit pass

Full audit and streamlining pass ([`audit/2026-10-14-engagement.md`](audit/2026-10-14-engagement.md),
PR #211). The reproduced findings were fixed in the pass (IDs `A14-*`, listed there). Everything
below was **not** fixed, with the reason. `[V]` = reproduced by running code, `[R]` = verified by
reading, `[S]` = suspected only.

| ID | Sev | Item | Effort | Why deferred / approach | Owner role |
|----|-----|------|--------|-------------------------|------------|
| A14-D3 | MED | **Closed** (#212). The evidence verifier required the oldest retained segment to start at genesis, so after `rotate 90` it failed permanently and off-host sync stopped `[V]` | M | Accepts a pruned head that continues a checkpoint from an earlier valid run while `RELAY_AUDIT_RETAIN_SEGMENTS` rotated segments remain; exact root-approved `approved_heads` bootstrap for hosts already past the window. 7 tests in `tests/test_evidence_deploy.py`. Residual: whole-segment head deletion at exactly the retention boundary is indistinguishable from rotation locally (off-host copy remains authoritative); the segment-count guard is a file count that a writer of the log directory can pad by splitting a segment (owner accepted this documented limit in the PR #212 review; boundary-aware counting not built) | maintainer |
| A14-A2 | INFO | **Accepted and documented** (#212, owner decision). An approved public OAuth client obtains tokens with only its `client_id` and registered redirect URI because `/authorize` is public and has no login step `[V]`; the edge CIDR gate keeps such tokens unusable from outside the allowlist | S | Residual risk recorded in `docs/auth.md` and `SECURITY.md`. Revisit (gate `/authorize` or refuse `none` clients) if the allowlist is broad or browser/connector flows are retired. Revisit also with the client registration changes in MCP `2026-07-28`, which deprecates Dynamic Client Registration in favour of Client ID Metadata Documents. | repo owner |
| A14-R3 | MED | **Closed** (#213). Any MCP caller could pass `known_hosts=ignore` against a `strict` server default; the audit recorded `known_hosts or settings.ssh_known_hosts`, ignoring an inventory override `[V]` | S | New `RELAY_SHELL_SSH_ALLOW_WEAKER_KNOWN_HOSTS` (default `true` = historical behaviour; `false` refuses a caller-supplied mode weaker than the server default at `SshPool.connect`; inventory entries and stronger modes unaffected). The audit records the effective mode. Tests in `tests/test_sshpool_unit.py`. `.env.example` not updated (outside session permissions): add the variable (done later: `.env.example` carries it, A14-X1) | maintainer |
| A14-R4 | MED | **Closed** (#214). With the seccomp channel on, `stop()` closed the notify listener when the call ended, so surviving filtered processes failed notified syscalls with ENOSYS `[V]` (root + CAP_SYS_ADMIN) | M | Listener handed to a shared `_DetachedServer` that answers CONTINUE until POLLHUP (unaudited after the call; cap 1024). Live reproducer `test_background_process_keeps_working_after_the_call_ends` plus portable server tests. ADR 0006 correction appended (a missing listener gives ENOSYS, not ALLOW). CI runs the live test once under `sudo` (#223) | maintainer |
| A14-R8b | LOW-MED | **Closed** (#214). SSH `[TIMEOUT after Ns]` did not say the outcome is unknown `[V]` | S | Every SSH exec/transfer timeout string now continues `outcome unknown: ... verify the remote state before retrying a mutation`; the prefix is unchanged. Tests in `tests/test_sshpool_unit.py`, `tests/test_ssh_integration.py` | maintainer |
| A14-R10 | LOW | **Closed** (#217). Cancelling `close()`, `_sweep` or `shutdown` part-way stranded sessions already popped from the registry (open children and fds), and a cancel during the SIGTERM grace wait skipped SIGKILL `[V]` | S | Teardown of unregistered sessions now runs as its own shielded task (concurrent, strong-referenced), and `LocalPtyTransport.aclose` SIGKILLs on `CancelledError`. Analysis and trace: ADR 0012. Guards: `tests/test_sessions_cancel.py` (all four failed on the old code). Not changed: `SshProcessTransport.aclose` still relies on `terminate()`. Correction 2026-12-24: it does not close the channel (open as A24-S3) | maintainer |
| A14-RS | LOW-MED | **Closed** (#216), one item by decision. (1) `on_degraded` was never wired, so a seccomp monitor that failed open left `audit.degraded` false: now `AuditLogger.mark_degraded` (first reason kept). (2) Cancellation windows: an `ssh_spawn` channel was orphaned if the call was cancelled while pinning, and an `ssh_forward` listener stayed bound, untracked, if cancelled before registration: both released now. (3) Per-client session ownership: **accepted and documented** (owner decision, keep the shared design): SECURITY.md, `docs/auth.md`, `docs/tools.md`. (4) `ProxyCommand` / `Match exec`: asyncssh substitutes the caller's host, user and jump into `ProxyCommand` tokens and splits the result into argv, so `host="x -oProxyCommand=..."` injected local arguments `[V]` (reproduced with `SSHClientConnectionOptions`; reachable through Tier-0 `ssh_check`): caller-supplied host, user and jump hops are now validated as plain tokens (also closes a `known_hosts` line injection under `accept-new`). Residual: operator-written `ProxyCommand` / `Match exec` still run unaudited local processes; documented, prefer `ProxyJump` | M | Guards: `tests/test_a14_rs.py`. Not live-tested against a real `ProxyCommand` | maintainer |
| A14-C3b | LOW | **Closed** (#218, `PATTERNS_VERSION` 14 -> 15). `x=1 token=a;rm -rf /srv` was audited as `token=[REDACTED] -rf /srv`: the unquoted value ran on past the `;`, so the next command's name vanished from the record `[V]` | S | Unquoted values of the keyword, AWS, CLI-flag, `ConvertTo-SecureString`, `curl -u`, `sshpass`, `docker login`, `openssl -pass` and MySQL `-p` rules now stop at an unquoted `;`, `&`, `&&`, `\|`, `\|\|` and keep an escaped one; a keyword value closed by a quote with no whitespace (`echo 'DB_PASSWORD=ab;cd'`) is still consumed whole. Decision: the backlog's open trade-off is taken in favour of shell semantics (an unquoted `;` cannot be part of a shell word); an unquoted secret that really contains one is cut at the first, tail visible, documented in SECURITY.md. Differential run on 60,000 random operator-free inputs: identical output to v14. Guards: `tests/test_redaction_operators.py`, `pytest -m fuzz` | maintainer |
| A14-C8b | LOW | **Closed** (#221, `PATTERNS_VERSION` 15 -> 16). Remaining redaction misses: unterminated PEM header leaks up to 500 chars; `password := X` and `password => X`; `https://TOKEN@host` userinfo without a colon; `aws configure set aws_secret_access_key X`; short secret flags beyond the MySQL family (`redis-cli -a`, `unzip -P`, `ldapsearch -w`) `[V]` | M | All reproduced and fixed: `:=` / `=>` separators; unterminated PEM (header, `Proc-Type`/`DEK-Info` lines and the base64 body lines collapse; a following command stays visible, a final body line under 16 characters is not consumed); web-scheme `TOKEN@host` user-info (12+ characters, so `ssh://git@host` and short names stay); `aws configure set` secret keys; `redis-cli -a/--pass`, `unzip\|zip -P`, `ldap* -w`. Guards: `tests/test_redaction_v16.py` (paired near-misses, linear-time ceilings under 2 s; measured under 20 ms). Command-scoped values also consume an unterminated quote to end of line (the missing or out-of-window closing quote). Not added: a generic short-flag rule, which the overloaded flags rule out | maintainer |
| A14-C9 | LOW | **Closed** (#221, `PATTERNS_VERSION` 15 -> 16). Classifier tuning: `rm \<newline>-rf`, `sudo -u root reboot`, `nice -n 10 reboot`, `timeout 5 reboot` under-classify; `systemctl start/enable`, `useradd`, `iptables -A`, `kubectl exec/drain`, `redis-cli FLUSHALL`, and `>`/`tee` outside `/etc` (including `~/.ssh/authorized_keys`) are Tier 1 and so permitted by `guarded`; read-only commands (`crontab -l`, `docker compose ps`, `grep sudo auth.log`) over-classify `[V]` | L | Every listed case fixed with a positive test and near-misses (`tests/test_classifier_v16.py`): line continuations removed first, wrappers with arguments (`sudo -u`, `nice`, `timeout`, ...), the Tier 2/3 additions, `crontab -l` / `docker compose ps` / `grep sudo` lowered. Differential on 60,000 random commands: no Tier 3 downgrade except where a continuation joins lines. Heuristic only (ADR 0003 update 2026-10-14); quoting, `eval`, indirection and unnamed commands stay Tier 1. Residual: the deny-list probe still sees the raw text (a continuation is not removed there), open as A24-C5 | maintainer |
| A14-C10b | LOW | **Closed** (#218). Confirmation tokens were not bound to `client_id`: another authenticated client issuing the identical call within the TTL consumed an armed token `[V]` | S | The broker records the planning client's verified `client_id`; `arm` and `consume` require the same one (foreign arm = unknown token, foreign consume leaves the owner's token intact). Unauthenticated deployments share the empty identity, unchanged. STPA trace in ADR 0009 (2026-10-14 follow-up). Guards: `tests/test_broker_client_binding.py` (the two-client wiring test failed on the old code) | maintainer |
| A14-C11 | INFO | **Closed** (#217). (1) `default_timeout` was reported by `server_info` but never applied: `shell_exec` and `ssh_exec` now take `timeout=0` meaning the server default (60 s unless set), still clamped to `max_timeout`; `shell_script` (120), `ssh_fanout` (30) and the others keep their own documented defaults; an explicit `timeout=0` used to clamp to 1 s. (2) Unknown `RELAY_SHELL_*` names in the environment or `.env` (a typo like `POLICY_MOD`) are logged once at startup with a close-match hint; `RELAY_SHELL_EDGE_*` installer names are exempt. (3) `RELAY_SHELL_POLICY_ALLOW` / `_DENY` semantics are documented (unanchored `re.search` over `<tool> <text>`; an allow match admits the whole call) `[R]` | S | Guards: `tests/test_config_hygiene.py`. Warn-only by decision of the backlog row; a strict mode that refuses to start is not added | maintainer |
| A14-A5 | LOW | `scripts/bind-legacy-oauth.py` can no longer bind records after the current version has started once (tokens are hashed and the `token` field dropped) `[V]` | XS | **Closed** (#223, 2026-10-14, on the owner's request to implement the remaining items; Inferred: the migration window is over). `scripts/bind-legacy-oauth.py`, `tests/test_oauth_resource_migration.py` and the runbook §10 rebind instructions are removed; legacy grants are reauthorized, and a grant without a stored resource binding still fails closed. The last version that shipped the script is in git history. | maintainer |
| A14-D6 | LOW | `install-edge.sh`: env values are not validated before Caddyfile substitution (a `}` in a domain or CIDR alters the config); a `0.0.0.0/0` CIDR gets no warning; the NUL test never fires `[R]` | S | **Closed** (#222). `install-edge.sh` now validates every value with a strict shape before anything is written (domain, email, https ACME URL, `host:port`, IPv4/IPv6 CIDRs), warns on `0.0.0.0/0` and `::/0`, and tests control characters with `[[:cntrl:]]` (bash strings cannot hold a NUL, so the old NUL test never fired). `RELAY_SHELL_EDGE_VALIDATE_ONLY=1` checks the values without root. Guards: `tests/test_install_edge_validation.py`. | maintainer |
| A14-D7 | MED-LOW | **Closed** (#213; successor #239). Release and SBOM jobs installed unpinned tooling while holding OIDC / `attestations: write` / `contents: write`; `workflow_dispatch` on `release.yml` had no ref guard `[R]` | M | Hash-locked `requirements-build.txt` / `requirements-sbom.txt`; build with `--no-isolation`; build/attest and sbom/publish split so privileged jobs install nothing; dispatch trusted only from `main`; pip-audit covers the locks. Guards: `tests/test_release_workflows.py`. Real releases have exercised the workflows since, most recently v0.6.0. 2026-10-20 successor: complete hashed runtime/development profiles close the current-source L8 gap; historical signed tags retain their explicit legacy dependency path. A non-publishing release/SBOM and complete-environment recovery rehearsal now exercises the actual preparation steps separately from signing/publication. | maintainer |
| A14-D8 | LOW-MED | **Closed** (#213) with A14-D7: the SBOM is generated from a runtime-only environment by a hash-locked, separately installed generator, and the false "hashes" claim was removed from the header `[R]` | S | See A14-D7 | maintainer |
| A14-D9 | LOW-MED | The evidence sync is a mirror, not append-only: a rewritten local chain that still verifies overwrites the remote copy; default `RSYNC_PATH="sudo -n /usr/bin/rsync"` gives the audited host root-equivalent write on the backup host `[R]` | M | **Closed as far as the sender can** (#222, #223). Done: the sync pulls the remote `latest-anchor.json` (size-capped) and refuses (exit 4) an anchor that is behind it or has forked at the same sequence (`RELAY_AUDIT_REMOTE_CHECK=pull`, default; a different epoch is not compared; a missing first-sync anchor skips the check; any other pull failure, an oversized anchor or an unknown mode stops the run); README recipe for a forced-command `rrsync -wo` destination and snapshots; `RELAY_AUDIT_RSYNC_PATH` now defaults to plain `rsync` (the old `sudo -n /usr/bin/rsync` is opt-in). Verified end to end with real rsync 3.2.7 against a local destination (first sync, same anchor, regression). Guards: `tests/test_evidence_deploy.py`. Not solvable from the audited host: an append-only destination needs the backup host's own controls (forced command, snapshots, object lock); the over-the-wire path over ssh was not exercised (open as A24-E5). | maintainer |
| A14-D10 | LOW | Public OAuth request limits and redirect log privacy `[R]` | S | **Closed for the relay** (#223, #329, #333). Caddy filters the redirect `Location` header. Routing tests check known-length bodies at 64,000 and 64,001 bytes on both sides of the allowlist. [ADR 0023](docs/adr/0023-oauth-request-limits.md) adds opt-in limits per OAuth route and process. Rate selection, per-client fairness and shared limits remain [site decisions](docs/deployment.md#public-oauth-request-limits). | maintainer |
| A14-A11b | LOW | OAuth: no refresh-token reuse detection (old access token valid until expiry); `client_secret` stored in plaintext (the SDK compares it raw); `_SECRET_RE` uses `$` (accepts a trailing newline); the constructor default `require_approval=False` is fail-open if the setting is absent `[R]` | M | **Closed except `client_secret` hashing** (#222, #223). Done: refresh-token reuse detection (spent marker kept one refresh lifetime past the latest rotation, at most 64 per client, 10 s grace, client-wide revocation, STPA in `docs/auth.md`); `_SECRET_RE` ends in `\Z`; the constructor and `make_oauth_provider` default `require_approval` to true. Guards: `tests/test_oauth_reuse.py`. **Accepted and documented** (2026-10-14): `client_secret` is stored raw in `clients.json` (0600, state dir 0700) because the MCP SDK's `ClientAuthenticator` compares the presented secret with `client.client_secret` from `get_client` using `hmac.compare_digest`, so a hashed value cannot be compared without replacing the SDK's token and revoke handlers; revisit when the SDK supports a verifier hook (none in `mcp` 2.4.0, checked 2026-12-24). | repo owner |
| A14-D12 | LOW | `ci-gate.yml` runs from the PR head, so a PR can edit `REQUIRED_CHECKS`; `.gitleaks.toml` allowlists whole files for every rule; the `(missing)` branch of the gate is dead; no `persist-credentials: false` on 8 workflows; CodeQL does not scan the Actions workflows; CODEOWNERS enforcement depends on repo settings `[R]` | M | **Closed except what needs repository settings** (#222, #223; successor #239). Done: `persist-credentials: false` on every checkout; the gate's `(missing)` branch fires; `.gitleaks.toml` uses `[[allowlists]]` scoped to the five rules whose synthetic fixtures live in `tests/*.py` (full history scanned with gitleaks 8.30.1: no leaks; a `github-pat` in a test file is still flagged; the docs and audit-note path entries were not needed and are gone); CodeQL scans the workflows in a separate job `Analyze (actions)` so the required `Analyze (python) (python)` name is unchanged. Guards: `tests/test_workflow_hygiene.py`. `Analyze (actions)` is in the `ci-success` gate list. 2026-10-20 successor: the live main ruleset directly requires all three Python checks, gitleaks, pip-audit, dependency review and both CodeQL jobs in addition to ci-success, bound to GitHub Actions with strict freshness and no bypass actors. This closes removal of dependencies through the PR-owned aggregate. It does not make workflow files immutable or require independent human approval; CODEOWNERS enforcement remains a distinct owner decision (open as A24-D12). Checked 2026-12-24: the ruleset requires `ci-success`, `check (py3.12)`, `check (py3.14)`, gitleaks, pip-audit, dependency-review, both CodeQL jobs and `release-rehearsal`, with strict freshness and no bypass actor. | repo owner |
| A14-D13 | LOW | `.claude/settings.json` allows `python:*`, `uvx`, `pipx run`, `just`, `bats`, which run arbitrary code or fetch from the network and conflict with the AGENTS.md rule on unreviewed downloads; `just`, `bats` and `uv` are not used in the repo `[R]` | XS | **Closed** (#223, 2026-10-14, on the owner's request). `.claude/settings.json` no longer allows `uv`, `uvx`, `pipx run`, `just` or `bats` (not used, fetch or run arbitrary code), and `python:*` / `python3:*` are narrowed to the module forms the loop uses (`-m pytest`, `-m mypy`, `-m ruff`, `-m pip install -e`). | repo owner |
| A14-D14 | LOW | Dependency metadata: the `[http]` extra (`PyJWT`, `cryptography`) is redundant with `mcp>=2`'s own dependencies; declared floors (`pydantic>=2.11`, `anyio>=4.6`) are below what `mcp` requires and are never tested; `install.sh` and the deployment docs install without constraints; `nightly-fuzz.yml` installs without `-c requirements.txt`; the external Renovate preset was not reviewed `[R]` | M | **Closed** (#222, #238, #239). Done: floors raised to what `mcp` required then (`pydantic>=2.12`, `anyio>=4.10`; raised further in #335); `http` is an empty alias; `install.sh`, the deployment docs and `nightly-fuzz.yml` install with `-c requirements.txt`. Guards: `tests/test_dependency_floors.py` compares the floors with the installed `mcp`, `pydantic-settings` and `asyncssh`. Closed on 2026-10-20: Renovate policy is self-contained in this repository, the external preset is retired, and installer/nightly/CI preparation use complete hashed profiles. Direct constraints remain regeneration inputs. | maintainer |
| A14-D15 | LOW | Packaging and ops: the wheel force-includes all of `deploy/` (host-specific addresses and topology text under `monitoring/`, plus `evidence/`) though `verifier.py` uses 4 templates; logrotate `prerotate` can leave archives without `+a`; `relay-health-metrics.py` writes a `*.prom` temp file that node_exporter can read half-written; the monitoring probe may see 403 from the host itself; `install.sh` overwrites local edits to the unit and `hardening.conf` `[R]` | M | **Closed** (#222, #223). Done: the wheel force-includes only the four templates the verifier compares; the health collector writes its temp file as `.tmp`; `install.sh` saves a copy of a differing unit, drop-in or logrotate file before replacing it; the logrotate config now keeps the archives append-only too: `firstaction` drops `+a` on the active file and every archive (logrotate compresses the previous archive before `prerotate`, so `prerotate` was too late), `postrotate` restores it on the active file, `lastaction` on every archive. Reproduced with logrotate 3.21.0 as root: before, archives lost `+a` at their first rotation; a naive `prerotate`/`postrotate` version aborted the rotation (rc 1, the gzip of an append-only file fails). The monitoring probe counts the edge's 403 (the host probing itself outside the CIDR allowlist) as a rejection and exports `relay_mcp_probe_http_status`. Guards: `tests/test_deploy_packaging.py`, `tests/test_logrotate_config.py` (the behavioural test needs root and `chattr +a`, so it skips on most CI runners, open as A24-T2). | maintainer |
| A14-T1 | LOW | Test gaps: OAuth expired-code / expired-refresh / `client_id`-mismatch branches; `verify_chain` `prev` mismatch; `session_kill` signal parsing; `ssh_spawn`, `ssh_upload`, `ssh_download`, `ssh_forward` wrapper success paths; `AUDIT_STDERR`; `branch = true` is off so branch gaps are hidden; the seccomp live tests do not run in CI (no `CAP_SYS_ADMIN`) | M | **Closed** (#222, #223). Done: OAuth load/exchange expiry and client-mismatch branches, the `prev`-mismatch branch of `verify_chain`, `session_kill` signal parsing, the success paths of `ssh_spawn`, `ssh_upload`, `ssh_download`, `ssh_forward`, `AUDIT_STDERR`; `branch = true` (measured with subprocess collection: 96% lines, 95% with branches, above `fail_under = 90`); CI runs the seccomp end-to-end tests once under `sudo` on one matrix leg (now py3.14) (they still skip themselves if the runner kernel lacks the notify channel). Guards: `tests/test_a14_t1_gaps.py`, `tests/test_workflow_hygiene.py`. | maintainer |
| A14-T2 | INFO | Brittle drift-guard tests pin exact values (`MemoryMax=1024M`, `CPUQuota=80%`, `ci-gate.yml` indentation) | S | **Accepted** (#211). Deliberate guards; revisit if they cause churn | maintainer |
| A14-X1 | INFO | Public environment template drift | XS | **Closed** (#241). Reconciled all server settings/defaults, added the SSH weaker-override switch, corrected audit CLI guidance and timeout scope; CI now compares the parsed template with the settings model without loading private configuration. | maintainer |
| A14-X2 | INFO | `docs/_config.yml` (legacy Jekyll) can be deleted once Pages is on the Actions source (repo setting) | XS | **Closed** (#223). Inferred: the Pages source is already "GitHub Actions" because the `docs` workflow's `deploy-pages` job succeeded on every run through #222 (50 runs; the deploy action fails on a branch-source site). `docs/_config.yml` and its `exclude_docs` entry in `mkdocs.yml` are removed. If the site stops updating, check Settings -> Pages -> Source. | repo owner |
| A14-X3 | INFO | Dead or duplicated code left in place: `sessions.py` `_thread_read_loop` and the `NotImplementedError` branch (POSIX-only module), per-session `asyncio.Lock`s, near-identical `sftp_put`/`sftp_get`, the repeated host-token split and `audit_args` blocks in `server.py` (runbook R-001), `metrics.py` triplicated metric tables, single-arch seccomp tables, `util.utf8_len` (tests only), `broker._Entry.tool` | M | **Closed** (#222, #223), with two items kept on purpose. Removed earlier: the thread PTY reader fallback and its `NotImplementedError` branch, `util.utf8_len`, `broker._Entry.tool`. Now: `metrics.py` derives its HELP, TYPE and ordering tables from one `_METRICS` table; `sshpool.sftp_put` / `sftp_get` share `_sftp_transfer`; the five single-host SSH tools build their connection-identity audit fields through `Relay.ssh_target_audit` (same keys, same order). Kept: the per-session `asyncio.Lock` (a documented invariant if the reader ever leaves the event loop; removing it saves nothing) and the single-architecture seccomp tables, until #332 added the AArch64 table. | maintainer |

### 2026-09-13 audit pass

A trust-boundary-focused audit (`policy`/`redaction`/`audit`/`patterns`/
`broker`/`Relay.run` and the SSH/session/shelltools/oauth/seccomp runtime)
found the 2026-08-04 backlog follow-up's PERF-4 fix had not been applied to
every single-host exec call site. One MEDIUM gap, closed in the engagement PR.

Closed (engagement PR, #175):

| ID | Sev | Title | Resolution |
|----|-----|-------|------------|
| PERF-4b | MED | PERF-4's "bound buffered output to a cap" fix missed two call sites: `ssh_keyscan`'s `run_command()` and `ssh_check`'s `SshPool.run()` both still passed no cap (`cap is None`, unbounded). `ssh_check` is Tier 0 (permitted even in `readonly` mode, unlike `ssh_keyscan`) and both take a caller-chosen `hosts` argument, so a malicious/compromised remote sshd could stream unbounded data back regardless of mode or of what the fixed `echo ok` probe asked for | **Closed** (#175). `ssh_keyscan` now passes `output_cap=max_output_hard` to `run_command`, matching `shell_exec`/`shell_script`. `ssh_check` now passes `max_output_bytes=_SSH_CHECK_PER_HOST_OUTPUT_CAP` (4 KiB, generous for a probe that only ever inspects the `"ok"` substring) to `SshPool.run`, applied per concurrent probe (bounded by `_SSH_CHECK_CONCURRENCY`=8). Returned output unchanged in the non-adversarial case; only relay memory is bounded. 2 tests (`tests/test_ssh_keyscan_tool.py`, `tests/test_tool_wrappers.py`). |

### 2026-08-04 audit + gap-analysis pass

Findings from the 2026-08-04 in-depth repo audit + adversarial review
([`audit/2026-08-04-engagement.md`](audit/2026-08-04-engagement.md)), covering
the trust-boundary core, the SSH/session/seccomp runtime, the OAuth/edge
surface, and the newest deploy tooling (the 2026-07 evidence + host-monitoring
additions, least-audited in the tree). No P0/P1. Four MEDIUM defence-in-depth /
correctness gaps: three fixed in the engagement PR, one deferred with a design.

Closed (engagement PR, #159, unless a row names another):

| ID | Sev | Title | Resolution |
|----|-----|-------|------------|
| CONN-1 | MED | `SshPool._conns` connection cache unbounded (only opportunistic idle eviction), unlike its `max_sessions`/`max_forwards` siblings | **Closed** (#159). `RELAY_SHELL_MAX_CONNS` (default 256, `ge=1, le=4096`); `connect()` evicts the LRU **unpinned** entry before caching (`_select_conn_evictions`); a pinned in-use connection is never evicted. Surfaced in `server_info.config.max_conns`. Runbook §7.2. Tests: cap-enforced-and-LRU-closed, pinned-never-evicted, upper-bound rejected. |
| CONN-2 | MED | `SshPool.run()` output cap applied per-stream → up to 2×`max_output_bytes` transient memory | **Closed** (#159). One shared `kept` budget across stdout+stderr; the read/write of the budget has no `await` between them so the concurrent drains never interleave. Test: both streams over cap → combined kept ≤ cap. |
| EDGE-3 | MED | Edge Caddyfile omitted `/revoke` from the pre-CIDR allowlist though the provider advertises `revocation_endpoint` | **Closed** (#159). `handle /revoke` before the `@blocked` CIDR gate, mirroring `/token`; RFC 7009 makes public reachability safe. Drift test: `/revoke` handled before `@blocked`. |

Closed in the 2026-08-04 backlog follow-up (`audit/2026-08-04-backlog-followup.md`):

| ID | Sev | Title | Resolution |
|----|-----|-------|------------|
| EVID-1 | MED | Audit-evidence verifier ordered segments by filesystem mtime (logrotate `delaycompress` inverts it) and read the live `audit.jsonl` `errors="strict"`, so a torn write / mtime inversion marked the run `valid:false` → `relay-audit-evidence-sync` silently suppressed the off-host copy (anti-tail-truncation control, ADR 0007) | **Closed** (#160). Two-phase restructure: `verify_segment()` verifies each segment independently, then phase 2 orders by the first record's `ts` (chain-authoritative chronological order, immune to mtime inversion; robust across approved genesis resets where `first_seq`=0 recurs) for the seam checks. A parse failure on the *last* non-empty line of the live segment is deferred and tolerated as a torn append (`torn_tails` counter for visibility); anywhere else, or on any rotated segment, stays a hard error. 4 verifier tests in `tests/test_evidence_deploy.py` (out-of-mtime-order verifies clean; torn final line stays valid; malformed interior line fails; torn tail on a rotated segment fails). |
| EVID-2 | MED | Audit-evidence verifier checkpointed the live segment's tail on every valid hourly run into a list capped at 512 by insertion order; once full, valid runs evicted the oldest rotation boundaries, so the next logrotate prune failed every later run and stopped the off-host copy (observed 2026-12-08) | **Closed** (#305). Only rotated segments' last records are checkpointed, and a valid run rewrites the file with exactly those plus the anchor of a pruned head. 3 tests in `tests/test_evidence_deploy.py` (live tail not checkpointed; anchor kept across runs; a file filled with 512 stale entries survives two consecutive prunes, which fails on the old code with the production error). |
| PERF-4 | info→MED | Single-host exec buffered unbounded output before truncation: `shell_exec`/`shell_script` (`communicate()`) and `ssh_exec` (`SshPool.run` with `max_output_bytes` unset → `cap is None`), a memory DoS reachable by a Tier-1 command `guarded` mode permits | **Closed** (#160). `shelltools._drive` now drains stdout/stderr to EOF keeping at most `output_cap` bytes (a shared budget), feeding stdin concurrently so a large stdin cannot deadlock; the server passes `max_output_hard`. `ssh_exec` passes `max_output_bytes=max_output_hard` to use `SshPool.run`'s bounded drain. Child runs to completion (exit code + true count preserved); returned output byte-identical after truncation. 7 tests in `tests/test_shell.py` (bounded buffer, exit-code preserved, stdin works, large-stdin no-deadlock, shared budget, unbounded default, `run_script`). Upgraded from info to MED on review: it crosses the `guarded` boundary. |

### 2026-07-15 adversarial + performance pass

Findings from the red-team + profiling pass
([`audit/2026-07-15-adversarial-engagement.md`](audit/2026-07-15-adversarial-engagement.md)),
prompted by "is everything lean, secure, performant?".

Closed (engagement PR, #130, unless a row names another):

| ID | Sev | Title | Resolution |
|----|-----|-------|------------|
| RED-6 | HIGH | JSON-quoted-key secret leak in redaction | Quote-tolerant separator + linear char-class value run on the generic + AWS `secret_access_key` rules (`PATTERNS_VERSION` 8). Paired JSON-shape over/under-scrub tests. **Closed** (#130). |
| RED-6a | HIGH | ReDoS introduced by the first RED-6 draft (lookahead O(n²)) | Replaced with a linear char-class matcher; 1 MB scan 165 s → 196 ms. Linearity regression test. **Closed** (#130). |
| P1 | MED | Redaction scanned the full untruncated arg on the event loop | `_scrub_str` bounds the scan to `max_len + 16 KiB`; 1–4 MB arg now constant ~12 ms. Bounded-scan test. Lossless for every truncation-safe pattern; see RED-8 for the one quoted-value edge the original "lossless" claim missed. **Closed** (#130). |
| POL-2 | MED | `TIER3_PATTERN` missed non-obfuscated `rm` long options | Bounded (`{0,16}`) long-option `rm` alternative; positive/negative + ReDoS-ceiling tests. **Closed** (#130). |
| SSH-4 | MED | Deny-list blind to host for `ssh_exec`/`ssh_spawn`/`ssh_fanout`/`ssh_check` | Fold the destination host (canonical-IP widened) into their deny probes; wiring test. **Closed** (#130). |
| BRK-3 | MED | Broker binding omitted SSH identity (`user`/`port`/`key_path`) | Added to `ssh_exec`/`ssh_spawn` audit_args → op-key binding + audit visibility; ADR 0009 follow-up; binding test. **Closed** (#130). |

Closed (post-engagement follow-up review):

| ID | Sev | Title | Resolution |
|----|-----|-------|------------|
| RED-8 | MED | P1 scan-window leaked the tail of a quoted secret past the window | The CLI-flag rule's quoted-value branches required a closing quote and were length-unbounded, so a `--password="…"` value longer than `max_len + 16 KiB` lost its close quote to truncation → the quoted branch failed, the greedy bare fallback stopped at the first internal space, and the post-space tail leaked into the audit record (full-string redaction still caught it, so a P1 regression). Added unterminated-quote fallback branches consuming to end-of-line (`PATTERNS_VERSION` 9); well-formed values byte-identical. Authorization rule verified unaffected (its `$` branch already tolerates truncation). PoC + `test_red8_*` regressions + linearity check. **Closed** (#141). |
| AUTH-3 | LOW | OAuth `exchange_*` re-checked `client_id` but not `expires_at` | `exchange_authorization_code` / `exchange_refresh_token` enforced expiry only via their `load_*` gate, not atomically at exchange: a record valid at load could lapse in the load→exchange window (or a caller could reach exchange without load) and still mint a token (PoC: an expired code and an expired refresh both minted access tokens). Added an `expires_at` re-check after the existing `client_id` re-check in both paths (raise `invalid_grant`, drop the stale record), mirroring the file's defense-in-depth pattern. Not exploitable in the normal SDK flow (load runs first); closes the TOCTOU window. Paired `test_exchange_*_refuses_expired_*` regressions. **Closed** (#142). |

Performance follow-up (measure before acting):

| ID | Item | Sev | Effort | Rationale | Owner role |
|----|------|-----|--------|-----------|------------|
| PERF-1 | A synchronous tool audit append can stall the event loop | low | S | **Closed as opt-in** (#338). The default stays synchronous. A synthetic 200 ms chain lock delayed a callback by about 190 ms. With `RELAY_SHELL_AUDIT_OFFLOAD=true` the loop stayed available while each caller waited for its write. [ADR 0019](docs/adr/0019-shared-audit-chain.md) | maintainer |
| PERF-2 | SSH lookups polled every cached connection under one lock | low | S | **Closed** (#328). A synthetic hit in a 4096-entry cache made 4097 health checks. Between full sweeps a hit checks only the requested connection. New keys and idle deadlines still trigger a full sweep. | maintainer |
| PERF-3 | Temporary copies on session overflow and drain | low | S | **Closed** (#327). Discard overflow before appending, retain only the needed prompt suffix and decode each slice directly. A synthetic 64 KiB read with a 4 KiB cap lowered peak traced allocations from about 129 KiB to 8 KiB. Keep the bounded bytearray. | maintainer |

### 2026-07-15 full audit + design-pattern comparison pass

Findings and lessons from the 2026-07-15 pass
([`audit/2026-07-15-engagement.md`](audit/2026-07-15-engagement.md)). The
scanner battery (pip-audit, trivy vuln+secret, bandit, semgrep, actionlint,
shellcheck) was clean and no pinned dependency carries a known CVE; there were
no P0/P1 findings. The pass compared `relay-shell` with patterns common in MCP
control planes and turned the highest-value lesson (L1) into shipped code.

Closed (engagement PR, #128, unless a row names another):

| ID | Title | Resolution |
|---|---|---|
| L1 (broker) | No per-call confirmation for irreversible ops | **Closed** (#128). Implemented the opt-in Tier-3 confirmation broker: [ADR 0009](docs/adr/0009-tier3-confirmation-broker.md), `src/relay_shell/broker.py` (100% covered), `operation_confirm` tool (contract 21 → 22), `action=confirm_plan`/`confirm_execute` audit markers, `server_info.confirm` block. Default-off byte-identical; layered after the deny/mode check. |
| DOC-1 (2026-07-15) | Living docs named the superseded pin (`mcp==1.27.2` / `asyncssh` 2.23.1) after Renovate moved it to `mcp==1.28.1` / `asyncssh==2.24.0` | **Closed** (#128). Reconciled the README status line + compatibility matrix and the `docs/architecture.md` diagram; "last validated" → 2026-07-15. Frozen ADRs / prior engagement records left intact per convention. |
| ENV-1 | `.env.example` missing `RELAY_SHELL_CONFIRM_TIER3` / `RELAY_SHELL_CONFIRM_TTL` | **Closed** (PR #129). Added the two commented vars mirroring `docs/deployment.md` §8a (this session couldn't edit `.env*` paths; done in a follow-up). |
| DOC-6 (L3) | No deploy-host HIDS / config-drift guidance | **Closed** (#135). `docs/deployment.md` §3a "Host integrity + config-drift monitoring" documents etckeeper / AIDE / fail2ban / lynis as detection compensating for the intentionally-partial systemd confinement. Docs only. |
| AUD-1 (L2) | No in-band audit verify / correlate tool | **Closed as a split disposition** (#137), after evaluating the lesson against ADR 0007 + the actual audit schema. **Shipped:** read-only triage filters on `audit_tail` (`tool`/`tier`/`denied`, Tier 0, tool contract unchanged), the operator-diagnostic use case that already justifies `audit_tail`. **Declined:** in-band chain-*verify* stays the CLI `--verify-audit` (ADR 0007: the audited model must not drive verification of its own trail). **N/A:** correlate-by-input-`sha256`: relay-shell hashes the *output*, not the input, so there is no input hash to correlate on. |

OPS-2 (lesson L4) is still open: see [Open findings](#open-findings).

### 2026-06-21 adversarial (red-team) pass

Findings from the extremely-adversarial follow-up review
([`audit/2026-06-21-adversarial-engagement.md`](audit/2026-06-21-adversarial-engagement.md)),
which actively attacked the trust boundary (get a secret into the audit log,
forge audit integrity, bypass the deny/tier policy, SSRF, path traversal, OAuth
token confusion, DoS the audit path) with runnable PoCs. No P0/critical, no
remote-unauthenticated RCE, no auth-bypass-without-a-secret. Two HIGH (a
secret-leak and a token-type confusion), both fixed in the engagement PR; the
rest are MEDIUM/LOW hardening, auditability, DoS-footgun, deploy hygiene, and
doc accuracy.

Headline: a single Python `\b` word-boundary mistake (it only fires at a
word↔non-word boundary, so it never matches when the adjacent token char is
preceded by another word char incl. `_`) independently broke **two**
trust-boundary controls: redaction (RED-1) and tier classification (POL-1).

Closed (engagement PR):

| ID | Sev | Title | Resolution |
|---|---|---|---|
| RED-1 | **HIGH** | Compound `*_PASSWORD=`/`*_SECRET=`/`*_TOKEN=` secrets leaked to the audit log | **Closed** (#104). Dropped the leading `\b` from the `key=value` redaction prefix in `patterns.py`; the trailing `\s*[:=]\s*\S+` still gates it to assignment shapes (no over-match on plain words). `PATTERNS_VERSION` 5→6. Paired over/under-scrub tests in `tests/test_patterns.py` (no FP on `description=`/`--color=auto`/`count=`). |
| AUTH-1 | **HIGH** | OAuth token-type confusion: `Bearer refresh:<tok>` authenticated as an access token for the refresh TTL | **Closed** (#104). `load_access_token` now rejects any bearer string carrying the `refresh:` key prefix before the store lookup. Test `test_load_access_token_rejects_refresh_prefixed_bearer`. |
| POL-1 | MED | Tier dead-patterns: disk-wipe-via-redirect (`> /dev/sda`), fork bomb, `>/etc/` classified Tier 1 in `guarded` | **Closed** (#104). `TIER2_PATTERN`/`TIER3_PATTERN` anchor switched `\b(` → `(?<![\w])(` so alternatives starting with a non-word char fire at shell-token starts. Controls (`rm -rf`, `dd of=/dev/sda`) unchanged; no new FP (`> /dev/null`, `charm`). Pinned by `tests/test_patterns.py`. |
| RED-2 | MED | ReDoS on the synchronous audit path via the PEM matcher (`.*?` → O(n²) on many unterminated `BEGIN` markers) | **Closed** (#104). Length-bounded the PEM body (`[\s\S]{0,8192}?`); still matches a real key block. 6400-marker input 7.6s → ~1.0s; regression timing guard in `tests/test_patterns.py`. |
| DOC-1 | overclaim | `SECURITY.md` implied `--verify-audit` detects in-place tamper without the keyless / off-host caveat | **Closed** (#104). Reworded to state the chain is keyless (ADR 0007) and a write-capable attacker recomputes a valid chain; the off-host copy is the real control, required not optional where audit integrity is load-bearing. |
| DOC-2 | overclaim | `docs/deployment.md` called the deny list "absolute prohibitions"; probe-format footgun undocumented | **Closed** (#104). Reworded to defence-in-depth (not a sandbox); documents the `"<tool> <command>"` probe shape and that a regex over that text is shell-obfuscation/encoding-evadable and `^command` anchors silently miss. |

Closed in follow-up PRs (2026-06-21 adversarial backlog work):

| ID | Sev | Title | Resolution |
|---|---|---|---|
| SSH-1 | MED | `known_hosts="ignore"` (per-call MITM downgrade) not recorded in `audit_args` | **Closed** (#106). The 5 SSH tools (`ssh_exec`/`ssh_spawn`/`ssh_upload`/`ssh_download`/`ssh_forward`) now record the effective per-call host-key verification mode (`known_hosts or settings.ssh_known_hosts`) in `audit_args`, so a per-call `ignore` downgrade is visible in the audit trail. Test `test_ssh_tools_record_known_hosts_in_audit`. |
| SSH-2 | MED | `ssh_check` has no host cap and runs sequentially | **Closed** (#106). Added a per-call host cap (`_SSH_CHECK_MAX_HOSTS=100`, bounded error like `ssh_fanout`) and bounded-concurrency probing (`_SSH_CHECK_CONCURRENCY=8`, output order preserved). Test `test_ssh_check_caps_host_count`. |
| SSH-3 | MED | `SshPool._forwards` unbounded: repeated `ssh_forward` exhausts fds/ports | **Closed** (#106). Added `RELAY_SHELL_MAX_FORWARDS` (default 64, `ge=1, le=1024`, mirroring `max_sessions`); `add_forward` pre-checks before dialling and re-checks under the lock (closing the just-opened listener on a lost race) so the cap is never exceeded and nothing leaks. New `ForwardError`; surfaced in `server_info.config.max_forwards`. Test `test_add_forward_enforces_cap`. |
| SSRF-1 | MED | `ssh_keyscan` deny gate evadable by hex/decimal/octal/IPv4-mapped IP encodings | **Closed** (#107). `_policy_text_ssh_keyscan` now appends the canonical dotted/colon form of any literal IP in the target list (`_canonical_ips` / `_augment_probe_with_ips`, via `inet_aton` + `ipaddress`, **no DNS**), so an IP-based `RELAY_SHELL_POLICY_DENY` catches every spelling of the same address. Purely additive to the probe. `deployment.md` updated: hostnames/DNS-rebinding still need an egress firewall. Tests in `tests/test_ssh_keyscan_tool.py`. |
| AUTH-2 | MED | Single-client lockdown bypass via re-registration of the existing `client_id` (overwrites `redirect_uri`) | **Closed** (#108). `register_client` previously refused only a *new* `client_id` under lockdown (`cid not in clients`), so the existing client could be re-registered with an attacker `redirect_uri`. Now any registration that would create *or modify* a client under lockdown is refused (`clients.get(cid) != incoming`); a byte-identical re-registration stays a harmless no-op so a client re-running DCR is not broken. Tests `test_single_client_lockdown_refuses_redirect_uri_overwrite` / `_allows_identical_reregistration` / `test_non_lockdown_still_allows_client_update`. |
| RED-3 | MED | Redaction coverage gaps (AWS secret access key, Azure conn-string/SAS, Slack webhooks, GCP creds) | **Closed** (#110). New structure-preserving prefixes: AWS `*_SECRET_ACCESS_KEY=` (phrase-anchored on `secret_access_key` for FP control, since the keyword is mid-name), Azure `AccountKey=`/`SharedAccessKey=`, and Azure SAS `?…&sig=` (anchored on `[?&]` + 20-char floor). New whole-match: Slack incoming-webhook URLs (distinct from `xox*`). GCP service-account creds need no new rule: their only secret is the `private_key` PEM block, already collapsed by the PEM rule (matches a JSON-embedded block with escaped `\n` too). `PATTERNS_VERSION` 6→7; `redaction.py` docstring + `SECURITY.md` updated. Paired over/under-scrub tests in `tests/test_redaction.py`; `redact` idempotency/no-leak fuzz still green. |
| RED-4 | LOW | `bytes` args bypass `_scrub` (`else: return value`) | **Closed** (#110). `_scrub` now decodes `bytes` (utf-8, `errors="replace"`, never raises) and scrubs it as a string, so a future caller cannot smuggle a secret past redaction as raw bytes. Test `test_red4_bytes_args_are_decoded_and_redacted`. |
| RED-5 | LOW | Dict **keys** not scrubbed (only values) | **Closed** (#110). `_scrub` now redacts dict keys as well as values: a nested, caller-supplied dict could carry a secret in a key. Test `test_red5_dict_keys_are_scrubbed`. |
| CFG-1 | LOW | `max_output[_hard]` / `*_timeout` / `session_buffer_bytes` had `ge=` but no `le=` upper bound | **Closed** (#111). Added generous `le=` caps to `max_output` (16 MiB), `max_output_hard` (128 MiB), `default_timeout` / `max_timeout` / `session_idle_timeout` (24 h), and `session_buffer_bytes` (16 MiB), so an absurd env value is rejected at load instead of yielding a clamp that never bites. Test `test_limit_upper_bounds_reject_absurd_values`. |
| OBS-1 | LOW | `RELAY_SHELL_AUDIT_PATH=/dev/null` silently discarded audit with `degraded=False` | **Closed** (#111). `AuditLogger` now flags `degraded=True` (with a reason) when the sink is not a regular file (`/dev/null`, a device, a FIFO), so the `relay_shell_audit_degraded` gauge and `server_info.audit` surface "audit goes nowhere" instead of reporting healthy. The sink still points where configured. Test `test_audit_degrades_on_non_regular_sink`. |
| DEP-1 | LOW | `install-edge.sh` added the Caddy GPG key trust-on-first-use | **Closed** (#112). The repo key is now dearmored to a temp file; the installer logs its fingerprint and, if `RELAY_SHELL_EDGE_CADDY_GPG_FPR` is set, **fails closed** unless it matches before apt trusts the key. No default fingerprint is shipped (Caddy/cloudsmith publish no canonical one to verify against), so the operator pins the value they confirm at caddyserver.com/docs/install; unset = unpinned with a warning. `deployment.md` env-var table updated. |
| DEP-2 | LOW | `/etc/relay-shell` created `0755` (world-listable) | **Closed** (#112). Both installers now `install -d -m 0750 -o root -g relay-shell /etc/relay-shell` (edge installer falls back to `0750 root:root` on an edge-only host without the group). systemd reads the EnvironmentFiles as root, so dropping the world bit does not affect the service. |
| EDGE-1 | info | Caddy `/authorize` + `/.well-known/*` reachable from any IP (before the CIDR rule) | **Closed** (#112; documented as intended). Expanded the Caddyfile comment: the browser OAuth redirect + RFC 8414 discovery must be reachable pre-token, `/authorize` still needs a registered client + PKCE, and tool traffic + `/token` stay CIDR-gated. Documents how to move the three handles below `@blocked` for a machine-only (no-browser) deployment. Superseded detail: the current Caddyfile serves `/register`, `/token` and `/revoke` before the CIDR block as well; MCP, metrics and health stay behind it. |
| EDGE-2 | info | No `Content-Security-Policy` on the `/authorize` HTML | **Closed** (#112). Caddyfile header block now sets `Content-Security-Policy "default-src 'self'; frame-ancestors 'none'; base-uri 'none'"`. CSP only affects HTML rendering (inert for JSON tool/token responses); a comment notes how to relax it for a customized authorize page. Drift guard `test_caddyfile_sets_content_security_policy`. |
| SSRF-2 | LOW | IP-encoding bypass also applied to the other host-bearing deny probes | **Closed** (#114). Extracted a shared `_with_canonical_ips(text, *hosts)` helper (SSRF-1's keyscan path now delegates to it) and applied it to `_policy_text_ssh_upload`/`_ssh_download` (the `host` arg) and `_policy_text_ssh_forward` (the `L:/R:` dhost, via a lenient `_forward_dhost`). An IP-based `RELAY_SHELL_POLICY_DENY` now catches a decimal/hex/octal/IPv4-mapped destination on the transfer/forward tools too, not just `ssh_keyscan`. Tests in `tests/test_tool_wrappers.py`. |

Open deferrals (severity order; smaller effort first):

_(none; all adversarial-pass deferrals closed.)_

Verified BY-DESIGN / not a bug (challenged, held up; no action): audit
hash-chain "forgery" (keyless by ADR 0007; off-host seam is the control;
only the SECURITY.md wording overclaimed → DOC-1); deny/tier heuristic
bypass via shell obfuscation / alternate encodings (defence-in-depth, not a
sandbox; policy.py / ADR 0003; wiring is sound, residual is inherent to
text-matching → DOC-2); wide-open outbound / SSRF baseline (intended fleet
posture, ADR 0002); TOFU `accept-new` known_hosts default (documented;
`ignore` per-call is the SSH-1 auditability gap, not the default);
single-token revocation (intentional, **tested** opt-out from the
[RFC 7009 recommendation](docs/auth.md#8-revocation)); `/metrics` unauthenticated (SEC-5,
operator-accepted); MCP resources/prompts bypassing `Policy.check` (documented;
expose only Tier-0 host metadata); no injection in the non-shell tools
(`asyncssh` protocol, stdin, `shlex.quote` + `--`); log/format injection
(formatters escape `\n`/`\r`/`|`/`=`/`\t`; constant keys); empty `client_id` /
PKCE / code-replay / refresh single-use / lazy expiry (PoC-confirmed safe).

### 2026-06-21 full audit pass

Findings from the 2026-06-21 full validation + security audit
([`audit/2026-06-21-engagement.md`](audit/2026-06-21-engagement.md)). The scanner
battery (pip-audit, trivy, bandit, semgrep, actionlint, shellcheck, gitleaks) was
clean and no pinned dependency carries a known CVE; there were no P0/P1 findings.

Closed (engagement PR + 2026-06-21 follow-up PRs):

| ID | Title | Resolution |
|---|---|---|
| SEC-3 | `pyproject.toml` dependency lower bounds below patched minimums | **Closed** (#99). Floors raised: `asyncssh>=2.23.0` (GHSA-g794-3fmp-753h), `starlette>=1.3.0` (BadHost GHSA-86qp-5c8j-p5mr / GHSA-jp82-jpqv-5vv3), `PyJWT>=2.13.0` (HMAC confusion GHSA-xgmm-8j9v-c9wx), `cryptography>=48.0.1` (GHSA-537c-gmf6-5ccf). The pinned set was already safe; this codifies minimum-safe transitive versions, mirroring PR #97's `pydantic-settings` floor. Installed/tested set unchanged; gate green. Update 2026-12-24: the `[http]` extra has been empty since #222, so the package declares no minimum PyJWT version (open as A24-D14). The locks pin 2.15.1, and nothing in `src/` imports PyJWT. |
| TOOL-4 | CODEOWNERS required review on a non-existent `/.github/dependabot.yml` | **Closed** (#99). The repo uses Renovate; reference corrected to `/renovate.json5`. |
| SEC-4 | Add Anthropic `sk-ant-` + HuggingFace `hf_` redaction shapes | **Closed** (#100). Added whole-match patterns to `patterns.py` (`sk-ant-[A-Za-z0-9_-]{20,}`, `hf_[A-Za-z0-9]{34,}`), bumped `PATTERNS_VERSION` 4→5, added paired over/under-scrub tests in `tests/test_patterns.py`, and updated the `redaction.py` docstring + `SECURITY.md`. Gate green incl. the `redact` idempotency fuzz. |
| CI-1 | `release.yml` verify job persisted the workflow token unnecessarily | **Closed** (#101). `persist-credentials: true` → `false`; no git-auth step runs after checkout (the tag signature is verified via the REST API with an explicit `GH_TOKEN`). actionlint clean. |
| CI-2 | `sbom.yml` shell interpolation + workflow-wide `contents: write` | **Closed** (#101). Event/tag values now pass through env vars instead of `${{ }}` in `run:`; the workflow token defaults to `contents: read` with a job-level `contents: write` escalation. actionlint clean. Superseded detail: #213 moved the write permission to a separate job, and #314 removed it from `sbom.yml`; release creation now runs in `release.yml`. |
| SEC-6 | `oauth.load_refresh_token` read without the per-provider lock | **Closed** (#101). Wrapped the read in `async with self._lock` like every other store access; verified no lock-holding path calls it (no nested-acquire deadlock). |
| SEC-7 | OAuth RFC 8707 `resource` not forwarded to the SDK `AuthorizationCode` | **Closed** (#101). `_build_auth_code` now forwards `resource` (the field exists in mcp 1.27.2); `.get` keeps back-compat. Test `test_authorization_code_forwards_resource`. |
| FMT-1 | LEEF formatter omitted the mandatory LEEF 2.0 delimiter field | **Closed** (#101). `_format_leef` now emits `…\|audit\|x09\|<ext>`; `tests/test_audit.py` updated. |
| QUAL-2 | `ssh_forward` spec parse leaked a raw `ValueError` | **Closed** (#101). Extracted `SshPool._parse_forward_spec` (validated before connecting) raising a bounded message; paired unit test. |
| DOC-4 | `CHANGELOG.md` `[Unreleased]` duplicate `### Security` / `### Changed` blocks | **Closed** (#101). Consolidated to one block per category (Added/Changed/Fixed/Security) via a content-preserving regroup; Keep a Changelog 1.1.0. |
| SEC-8 | OAuth token-dir `chmod(0o700)` was best-effort | **Closed** (#103). `_Store` now creates the dir with `mode=0o700` (private at creation; umask can only tighten 0o700), still tightens a pre-existing dir best-effort, and then **fails closed only if the dir remains group/other-accessible**. An exposed token store is refused, while a correctly-`0o700` dir owned by another uid (which we cannot chmod) still passes, so the earlier deferral's false-break concern does not arise. Test `test_state_dir_permission_enforcement` covers both the refuse and accept paths; `test_state_dir_and_files_are_private` still green. |
| FMT-2 | CEF header field values not passed through an escaper | **Closed** (#111). `_format_cef` now builds the header (`vendor\|product\|version\|sig\|name\|severity`) via a new `_cef_header_escape` (escapes `\` and the `\|` separator, not `=`). The fields are constants so the bytes are byte-identical (pinned by `test_audit_cef_format`); the escape is structural insurance against a future dynamic header field splitting a record. Test `test_cef_header_escape_neutralizes_pipe_and_backslash`. |
| CI-3 | `sbom.yml` artifacts not SLSA-attested | **Closed** (#113). `sbom.yml` gained (in the separate `attest` job since #314) `id-token: write` + `attestations: write` and an `actions/attest-build-provenance` (SHA-pinned v4) step over both `.cdx.{json,xml}` files, mirroring `release.yml`'s wheel attestation. Each SBOM now carries a Sigstore-signed in-toto provenance record in the public transparency log (verify with `gh attestation verify`). actionlint clean. |
| DOC-5 | `CHANGELOG.md` lacks Keep-a-Changelog version-compare links | **Closed** (#116; verified 2026-10-14 in #211). |

Open deferrals: none left.

Accepted as-designed / operator discretion (no action): **SEC-5** (`/metrics`
OAuth bypass), operator decision (2026-06-21, #102): keep the documented design
(default `http_host=127.0.0.1` bind + Caddy-edge firewall), not gated in-app, so
the standard unauthenticated Prometheus-scrape model is preserved; pre-commit
hooks pinned
to tags (Renovate-managed; TOOL-2 rationale); hygiene bumps `cryptography` 49 /
`anyio` 4.14 / `mcp` 1.28 (Renovate); `RestrictSUIDSGID` absent from the systemd
hardening drop-in (ADR 0002 full-capability posture; operator call); the ADR 0006
hybrid status string and ADR 0005's frozen "next free 0006" line
(no-retro-edit-of-decision-records).

### 2026-06-12 audit pass: closed follow-up work

Resolved in the backlog-work PRs that followed the 2026-06-12 audit pass.
Do not re-add.

| ID | Title | Resolution |
|---|---|---|
| SEC-1 | `ssh_keyscan` target hosts bypass `RELAY_SHELL_POLICY_DENY` | **Closed** (PR #89). Added `_policy_text_ssh_keyscan(hosts)` and wired it into the wrapper so the deny list gates scan targets; the call is audited `denied=True` on a match. The tier-over-classification tradeoff was accepted (only bites `guarded` mode; `open` is advisory, `readonly` already refuses Tier 1; `POLICY_ALLOW` is the escape hatch; consistent with the transfer tools) and is documented in the builder docstring. Tests: deny-gates-host, non-denied-host-runs, classifier-tradeoff pin, and the R-002 builder-contract line. |
| QUAL-1 | A few `seccomp` termination tests assert via "does not hang" | **Closed** (PR #89). Added explicit observable asserts to the five control-flow tests (`m._count == 0` after a drain break, `== 1` after isolated dispatch, `is None` for the suppressed-ioctl `_respond_continue`). Test-only. |
| TOOL-1 | gitleaks flags synthetic redaction fixtures as secrets | **Closed** (PR #89). Added a tightly-scoped `.gitleaks.toml` (extends the default ruleset) allowlisting only `tests/*.py`, `docs/runbook.md`, and `audit/*.md`. Validated: history scan drops from 13 leaks to 0, while a canary key planted under `src/` is still caught. The CI job that consumes it landed as TOOL-3. Narrowed later to five named rules that apply to tests only (A14-D12, #223). |
| TOOL-3 | A CI secret-scan job (gitleaks) | **Closed** (PR #90). Added `.github/workflows/gitleaks.yml` (push to main, PRs, daily, `workflow_dispatch`). Self-contained, supply-chain careful: pinned gitleaks 8.30.1 installed by discovering the exact asset name from the release's own checksums file and verifying the tarball before extracting (no hardcoded checksum, no third-party action / license endpoint); `permissions: contents: read`; `gitleaks detect -c .gitleaks.toml` fails the job on any finding. Validated: YAML parses, the detect command runs clean on the tree, the install asset-discovery + checksum-verify pipeline was dry-run (match OK, tamper FAILS), and both first live runs (PR #90 and the post-merge push to `main`) concluded `success`. The required-check decision was made and applied on 2026-06-12: `gitleaks (secret scan)` is now a required status check on `main` via the `main-protection` ruleset (see the F-G2 row below). |
| SEC-2 | `dependency-review.yml` re-enables `persist-credentials` | **Closed** (PR #91). Removed the checkout step from the job entirely. Source-verified at the pinned action SHA (`a1d282b`, v5.0.0): for `pull_request` events the action takes base/head SHAs from the event payload (`src/git-refs.ts`) and calls the Dependency Graph compare API (`src/main.ts`); it spawns no git process and never reads the working tree unless a local `config-file` input is used (none is). The recorded "shells out to `git fetch`" rationale does not match this version's source. No checkout means no persisted token and no repo bytes on disk. Self-validated: the change runs on its own PR's `dependency-review` check. |
| REL-1 | Starlette `TestClient` deprecation in `tests/test_metrics.py` | **Closed** (PR #92). The "install httpx2" warning came from `starlette.testclient`, not from needing httpx 2; re-checked this session: driving `/metrics` through httpx's own `ASGITransport` (already pinned, httpx 0.28.1) returns the identical response with **zero** warnings, and the `/metrics` custom route needs no lifespan context. Migrated the four HTTP `/metrics` tests off `starlette.testclient.TestClient` to a small `_http_get` ASGITransport helper. Suite now reports 0 warnings (was 1); `pytest -W error::DeprecationWarning tests/test_metrics.py` passes. No httpx2 bump, no dependency change. The earlier "blocked on upstream" disposition was wrong. |
| TOOL-2 | ruff pin skew across `requirements.txt` / `.pre-commit-config.yaml` / the `dev` extra resolve | **Closed** (PR #93; accepted as designed, evidence-verified; a disposition, no code change). `renovate.json5` enables the `pre-commit` manager and groups `pip_requirements` updates on the weekly schedule, and the history shows it updating both pinned locations in practice (#83 pre-commit ruff `v0.15.16`, #84 python dependencies, #85 pre-commit `v6`). The skew window is therefore bounded by the weekly Renovate cadence, both versions lint the tree identically, and a manual pin would only fight the bot. No change needed; re-open only if a ruff release ever splits lint behavior inside one cadence window. |

### Carried forward from prior engagement packs (operator action)

| ID | Item | Severity | Effort | Rationale | Owner role |
|---|---|---|---|---|---|
| F-G2 | Branch protection on `main`: **fully resolved** (#94) (rules enumerated and hardened) | high (governance), now closed | S (done) | Prior packs (`audit/2026-06-01-engagement.md` §7.1) carried this as an open HIGH item ("`main` accepts direct pushes"). Resolved in two steps. 2026-06-12 (audit pass): the branches API reports `protected: true` [V]. 2026-06-12 (follow-up, via an operator-held `gh` credential): protection comes from ruleset `main-protection` (id 17307996; classic protection is unset), which enforced pull_request (0 approvals), non_fast_forward, deletion, and required_linear_history [V]. With operator confirmation (a Tier-3 change under the operator's change contract), the ruleset gained `required_status_checks`: `check (py3.12)` / `check (py3.13)` / `check (py3.14)` / `gitleaks (secret scan)`, all bound to GitHub Actions, strict=false, and `required_signatures` (closing the prior pack's deferred **P2-3**). Verified effective post-change via `GET /repos/rmednitzer/relay-shell/rules/branches/main` [V]. pip-audit / dependency-review / CodeQL were advisory by operator choice at that date; `ci-gate.yml`'s `ci-success` aggregate has since added them, and whether `ci-success` is a required ruleset status must be verified against the live ruleset (not visible in-tree). The check list and `strict=false` above describe 2026-06-12. Checked 2026-12-24: strict; required are `ci-success`, `check (py3.12)`, `check (py3.14)`, `gitleaks (secret scan)`, `pip-audit (CVE scan)`, `dependency-review`, both CodeQL jobs and `release-rehearsal`; 0 approvals; signatures still required. | repo owner (executed with operator confirmation) |
