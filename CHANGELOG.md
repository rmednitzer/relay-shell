# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); this project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Documentation

- Record v0.8.1 publication, signed-tag identity, package and nine SBOM asset
  digests, provenance, independent content/importer checks and installed-entry-point
  verification. Reconcile the backlog with the published release while retaining
  the scoped AnyIO disposition and outstanding qualification work.

## [0.8.1] - 2026-12-30

### Security

- Qualify AnyIO 4.17.0 and MCP 2.4.1 with the required matching
  `mcp-types` 2.4.1. Raise the supported floors and refresh all four runtime
  and development locks without other version changes. AnyIO fixes PathLike
  process launch and worker cancellation; MCP bounds modern JSON decoding,
  elicitation lists and formatted SDK logs. Keep the AnyIO launch guard and
  independent maintainer-advisory review (A24-D17/D16).

- Require HTTPX2 2.18.4 and update its matching HTTPCore2 in both locked
  profiles. This fixes [GHSA-7px4-cqxm-cg2p](https://github.com/pydantic/httpx2/security/advisories/GHSA-7px4-cqxm-cg2p),
  which affects response text decoding in the dependency. The source-qualified
  relay server does not use that decoding path. Separate HTTP client users
  need their own applicability review.

### Tests

- Rehearse the release-to-SBOM handoff with the exact wheel and source archive
  already built, stage the trusted helper and retain all nine SBOM outputs.
  Reject missing or unexpected outputs instead of rebuilding release inputs.
  Keep generated Hypothesis caches outside CI's checkout and exclude them from
  local source builds; verify this with a compressed cache fixture.

- Record private qualification of the real Relay Shell CLI behind Caddy 2.11.9
  with the updated dependency profiles: abrupt transport loss, modern parsing,
  legacy grant isolation/cancellation, header rejection, audit/log protection
  and normal cleanup. Exercise the cached edge routing and masked-getpass cases
  that the ordinary local suites skipped. Operator clients remain separate.

- Exercise native worker cancellation, bounded modern HTTP errors and request
  identity, elicitation-list boundaries and SDK logging with synthetic data.
  Reconcile A24-D15's artifact-bound inventories against the updated locks;
  prior SBOM evidence does not qualify changed package bytes.

- Check CR/LF Enter equivalence in declared terminal fields, while retaining
  key and command visibility checks for ambiguous input. Add regressions for
  literal carriage returns in scripts. Production redaction is unchanged.

### Documentation

- Reconcile the merged dependency/SBOM adoption with the remaining AnyIO
  review. Record the owner’s decision to proceed with qualified 4.17.0,
  retaining unresolved advisory metadata and the separate deployment boundary.

- Record private A24-D15 remediation: reviewed creator declarations, actual
  compilation time, separate wheel/source delivery profiles and maintained
  reference-reader tests. Distinguish declared dependency coverage from unknown
  helper/host dependencies. Keep the tool outside project dependencies and CI.

- Clarify client/proxy acceptance checks and the separate deployment and
  command rollback decisions. Update the docs UI source-request status.

### Changed

- Adopt A24-D15 CI validation for future releases: use the exact release build
  artifacts for delivery SBOMs and censuses, retain creator/time and explicit coverage assertions, and
  gate PyPI publication on SBOM checks and attestation. Keep historical release
  assets unchanged and the reference reader outside CI dependencies.

- Include NOTICE with LICENSE in future wheels. Attribute the source-only
  Zensical template override and retain its MIT notice. Add an actual archive
  build regression for notice delivery (A24-D15). Published v0.8.0 is unchanged.

- Generate future release SBOMs as CycloneDX 1.7 JSON and XML (ECMA-424,
  second edition) using the existing locked tooling. Preserve published
  v0.8.0 assets. Document the remaining consumer and content qualification
  under A24-D15; schema validation does not establish BSI conformance.

The release follows ADRs [0001](docs/adr/0001-runtime-and-sdk.md) and
[0005](docs/adr/0005-codebase-validation.md). The [dated AnyIO disposition](docs/release-trust.md#owner-release-disposition-2026-12-30)
retains the upstream metadata limitations and the owner’s bounded decision.

## [0.8.0] - 2026-12-29

### Added

- Release rehearsals now require upgrades and explicit rollback from both
  signed v0.3.0 and v0.7.0 fixtures. The recent case checks retained bound
  grants and exact installed source identity (A24-T3).

- `server_info.protocol_version` reports the MCP revision of that call.
  Check it before relying on HTTP cancellation (A24-R9).
- `RELAY_SHELL_HTTP_LEGACY_SESSIONS=true` lets older OAuth clients cancel
  a call using its protocol session and request ID. The default remains
  stateless. [Review session limits and proxy handling](docs/deployment.md#6a-i-cancelled-calls-and-the-write-ahead-record)
  before enabling it (A24-R9).
- `--auth-import-client CLIENT_ID FILE` stages a reviewed public HTTPS web
  client for separate approval. This is [offline registration](docs/auth.md#offline-client-import).
  Automatic metadata discovery remains off (A24-A8).
- OAuth discovery now advertises RFC 9207. Successful and error callbacks
  carry the published `iss` exactly once, even if the SDK supplies it too.
  Check older callback URLs for a fragment or any `iss` query parameter
  before upgrading (A24-A8).
- `RELAY_SHELL_POLICY_DENY_LOGICAL=true` also checks deny expressions on
  logical shell lines and recognized nested commands. It defaults to off.
- Added an offline check of maintainer advisory reviews for the candidate and latest
  release. It verifies the release tag and compares both Python profiles on each commit.

### Fixed

- The repository now requires the CodeQL results check. The PyPI environment
  accepts only main and release tags and retains its approval and bypass
  protections. The single-owner review policy remains unchanged (A24-D12).

- Editing keys inside nested quoted values now keep following commands
  visible in audit records and signed descriptions (A24-S14). Literal
  script fields retain their existing reading.
- Selected Btrfs, restic, Borg, rclone, Proxmox and libvirt deletion
  commands now read as Tier 3 (A24-C4). Review guarded allow rules and
  optional confirmation before upgrading. Open mode still admits them.
- Cancelling a local command during launch now keeps its execution slot through
  process group cleanup. A second cancellation cannot skip that cleanup.
- Revoking an active token from a new OAuth grant invalidates the whole
  grant. Legacy tokens retain single-token revocation. The HTTP 401
  challenge now includes the existing `mcp:tools` scope.
- The optional syscall audit now keeps answering surviving jobs when the
  audit callback stalls at shutdown. Filter 5 covers the Linux mount API
  and truncating opens even without write access.
- An SFTP timeout now covers opening the channel and copying, after SSH login.
  A connection lost during a copy reports an unknown outcome. Check the destination
  for partial files before retrying (A24-S5).
- Losing the SSH channel before the command reply now reports an unknown
  outcome even if the connection stays open. Check the target before retrying
  (A24-S10).
- Local timeouts, cancellation and `session_kill` now signal the original process group
  even after its shell has exited. Processes that leave the group can still run (A24-R2).
- The off-host evidence verifier rejects unchained archives, gaps after chaining
  begins, symbolic links and special files. Check retained logs before updating
  the verifier. A failed check stops the sync (A24-E2).
- The evidence mirror in pull mode refuses an epoch change unless the ledger
  lists the remote tip and new local epoch in `approved_epoch_changes` (A24-E1).
  Existing local reset approvals still apply. Invalid anchors stop publication.
- An audit record that fails to format marks the sink degraded and makes
  `/readyz` return 503. Calls continue and liveness stays up (A24-R3).
- A refused `operation_confirm` now sets MCP `isError` and counts as an error
  on `/metrics`. The response text stays the same (A24-R8).
- When the SSH connection closes, its forwards leave the active list, the
  metrics count and the forward limit. Reopen them explicitly if needed (A24-S7).
- Both audit verifiers report malformed JSON and invalid chain fields by line
  number. A damaged last line ending in a newline now fails the off-host
  check. Review existing logs before updating (A24-E3).
- Malformed SSH host tokens now reach the audit log. Key scans and port
  forwards reject host names longer than 255 characters before opening a
  connection or listener (A24-R4).
- The first audit sync can start an empty mirror even when rsync used to report
  a broken pipe alongside the missing anchor. The check now requires a successful
  pull with zero source files. A partial transfer still stops publication.
- The hourly audit evidence job times out after 45 minutes. SSH now checks
  for unresponsive peers on the pull and both pushes. Inspect the mirror after
  an interrupted run before relying on its contents (A24-E6).
- A program started with `shell_spawn` can open `/dev/tty` and receive
  terminal signals without an intermediate interactive shell. If the
  terminal cannot be attached, the launch fails (A24-S9).
- `user@alias` keeps the inventory entry's port, key, jump host and
  host verification. Mapped SSH aliases honour tabs, quotes and matching
  blocks for the six documented options. Check the effective route before
  upgrading. Resolving it may run a configured `Match exec` even in
  `ignore` mode (A24-S4).
- `session_send` bounds local input waits by the server's default
  command timeout. A timeout can leave a partial input. `session_recv`
  preserves UTF-8 characters split across reads (A24-S6).
- A stdio relay now exits after one SIGTERM even when the client keeps its input open. Session and SSH cleanup runs on the serving event loop (A24-R6).
- The systemd drop-in keeps unrelated sessions running when the kernel kills only a child for lack of memory (A24-D4).
- The CLI rejects conflicting checks and OAuth administration modes with exit status 2 before running any action (A24-A6).
- The health collector reports malformed HTTP replies as probe failures and still writes current metrics (A24-D7).
- The installer distinguishes failure before a transaction is published from an incomplete restoration (A24-D5).
- Pytest starts with deprecation warnings treated as errors. Async fixtures use a function-scoped event loop (A24-T1).
- The node exporter drop-in permits `AF_NETLINK` for the ARP and network device collectors (A24-D3).
- Session input at a recognized password prompt stays out of the audit record
  and signing prompt across more terminal redraws. Prompt detection remains
  a heuristic.
- The runner masks oversized, non-printing or sensitive request IDs in audit records while preserving the original JSON-RPC reply ID (A24-R5).
- The Caddy access log filters OAuth state from URI and Referer queries and drops MCP session headers in both directions (A24-D6).
- Cancellation during session input preparation or signature checking now produces an audit record before the call exits (A24-R10).
- Split argument lists for local `shell_exec` without a shell and for
  `shell_spawn` in a worker. Classification of very large inputs can still
  delay other calls (A24-R7).

### Security

- The HTTP entry point omits query strings from Uvicorn access logs.
  This keeps OAuth state out of these records (A24-D6).
- Wheel installs require PyJWT 2.15.0 and python-multipart 0.0.36 or later
  (A24-D14). The locked versions are unchanged.
- With OAuth approval required and single-client lockdown off, admit up to
  128 pending registrations and refuse approval after 24 hours. Existing
  undated pending entries get one grace period on upgrade (A24-A1).
- Recognize more package changes and state-changing commands with
  options before the verb. Review guarded mode allow rules and Tier 3
  confirmations before upgrading (A24-C2).
- Check each session input and the line it continues before and after edits.
  A signature cannot approve a send that combines a masked value with
  an editing key (A24-C6).
- Update `python-dotenv` in the locked runtime and development profiles
  to 1.2.5. CVE-2026-142609 affects shell output from the separate
  `dotenv list` command. Relay Shell loads settings through Python.
- Mask additional credential names and token formats, direct `sudo -S` input and quoted values in simple literal shell commands (A24-C3).
- Preserve commands in direct shell input and sign a `mask_warning` when a replacement covers whitespace or shell syntax in the operation or target (A24-C8).
- Check Host and Origin on the MCP route for every unauthenticated loopback HTTP bind (A24-A2).
- Warn when OAuth approval or single-client lockdown is off. Cap access at 24 hours, refresh at 90 days per rotation and codes at 10 minutes. Check settings before upgrading (A24-A4).
- OAuth rejects non-loopback HTTP callbacks. Native clients can choose a port on the registered HTTP loopback IP at authorization. Exchange still requires the selected URL.
- OAuth refuses damaged or linked state. Refresh rotation replaces the token store once. Rejection checks all files first and keeps the registration until grants have been removed.
- Refresh reuse after the grace window revokes the matching grant family. Each grant accepts up to 4,096 rotations before a new authorization is needed. Older grants share one legacy family per client.
- Apply tier and hidden-code checks to nested shell programs and
  PowerShell continuations. Review guarded rules and confirmations
  before upgrading (A24-C7).
- Apply the configured opaque tier when the reader sees a shell
  program supplied by another command or a partially consumed input.
  Review guarded rules and confirmations before upgrading (A24-C9).

### Changed

- [Review the upgrade checklist](docs/index.md#released-and-unreleased)
  against the installed revision. The site follows `main` and links to the
  [v0.7.0 documentation](https://github.com/rmednitzer/relay-shell/tree/v0.7.0/docs).
- The dependency audit checks Python 3.12 as well as 3.14. Scheduled and
  manual runs on `main` also inspect the latest public release locks.
  [Maintainer review](docs/runbook.md#independent-advisory-review) remains
  separate (A24-D8, A24-D16).
- Ruff flags direct process launch through AnyIO. The pinned version
  remains under [advisory review](docs/release-trust.md#dependency-review-2026-12-28)
  (A24-D17).
- Release-only action updates require review. The development setup
  uses the locked pip bootstrap and the agent template no longer
  preapproves arbitrary editable installs (A24-D10, A24-D11, A24-D13).
- The stdio subprocess contributes branch coverage on both Python versions.
  The threshold remains 90% (OPS-3).
- The CycloneDX 1.5 inventory identifies Relay Shell in `metadata.component`.
  Include the root when counting components. Its graph ID and distribution
  hash stay with the application. For wheel installs, only active requirements
  of the wheel count as direct dependencies. A package pulled in by another
  component stays in the inventory (A24-D15).

## [0.7.0] - 2026-12-25

A pre-1.0 minor release with behaviour changes (see Changed and Security). It updates
dependencies with published advisories, so upgrade from every older version. It contains the
fixes of the 2026-12-24 audit ([audit pack](audit/2026-12-24-engagement.md)): the plan of a
confirmation follows the shell more closely, `accept-new` refuses changed host keys, SSH channels
are closed, HTTP clients can cancel a call, and commands typed into a session are recorded.
`guarded` refuses more calls. 0.6.x receives no further fixes. Before an upgrade, read these points:

- A client or proxy timeout over HTTP now stops the command (protocol revision 2026-07-28).
- A host with another key under its name in `known_hosts` is refused in `strict` and `accept-new`.
- The audit record shows some secrets that v0.6.0 masked, where the text could as well be a command
  ([list](SECURITY.md#what-redaction-covers)).
- On `aarch64`, an existing `RELAY_SHELL_SECCOMP_NOTIFY=true` takes effect
  ([deployment](docs/deployment.md#6b-syscall-level-audit-channel-optional)).

Decisions in this release:

- [ADR 0023](docs/adr/0023-oauth-request-limits.md): optional OAuth request limits
- [ADR 0024](docs/adr/0024-first-contact-host-identity.md): host identity on first contact
- Dated sections in ADR [0012](docs/adr/0012-cancel-safe-session-teardown.md),
  [0015](docs/adr/0015-signed-operator-approval.md),
  [0017](docs/adr/0017-bounded-execution-lane.md),
  [0019](docs/adr/0019-shared-audit-chain.md),
  [0020](docs/adr/0020-confirmation-content-binding.md) and
  [0022](docs/adr/0022-classifier-modern-surface.md)

### Added

- [Get started](docs/getting-started.md): install the relay on one machine, connect a
  client over stdio, make the first call and read its audit record.
- [Release trust](docs/release-trust.md) shows how to verify a release yourself. It also
  records that v0.5.0 was published by a dispatch from `main`, so the check of its source
  distribution against the tag is refused.
- Tests check that the settings reference in the deployment guide lists every setting with
  its default, and that "Not in vX.Y.Z" labels and the install pages name the latest release.
- Operator guide for an [opt-in SPIFFE gateway](docs/deployment.md#4b-opt-in-spiffe-gateway)
  in front of OAuth-protected HTTP. Native SPIFFE support remains deferred.
- Set `RELAY_SHELL_AUDIT_OFFLOAD=true` to move tool audit writes off the
  event loop (PERF-1). Each caller waits for its append attempt in order.
  The default is synchronous. See [audit settings](docs/deployment.md#6a-i-cancelled-calls-and-the-write-ahead-record).
- Optional per-route OAuth request limits (A14-D10). Set
  `RELAY_SHELL_AUTH_REQUESTS_PER_MINUTE` to enable them. The default is
  `0` (off). HTTP servers with OAuth now warn when the relay has no rate
  limit. See [request limits](docs/auth.md#optional-request-limits).
- `relay-shell --version` and `python -m relay_shell --version` identify the
  local package without loading settings or opening the audit log. Run
  version and validation commands separately.
- Release-trust evidence for v0.6.0: tag object, target commit and signer, the
  first release run under the SC-2 job order, PyPI digest checks, package and SBOM
  attestations, and a byte-identical local rebuild of both distributions
  ([release trust](docs/release-trust.md)). A test checks that every versioned
  verification update records the evidence its policy names.

### Changed

- The guides, `README.md` and `SECURITY.md` were checked against the source, and the
  commands that a container allows were run (2026-12-24 audit pass,
  [`audit/2026-12-24-engagement.md`](audit/2026-12-24-engagement.md)). They now state limits
  that were missing, for example SFTP transfers without a deadline, processes that outlive
  their shell and what the off-host evidence check compares.
- Over HTTP, closing the connection now cancels a running or queued call of a client that
  uses protocol revision 2026-07-28 (A24-R1). Up to v0.6.0 the call ran to its end and held
  its slot. A client or proxy timeout and a network failure now also stop a command that used
  to finish. Set these timeouts above the `timeout` of the command, or run long work in a
  session. Clients of earlier revisions keep the old behaviour. See
  [cancelled calls](docs/deployment.md#6a-i-cancelled-calls-and-the-write-ahead-record).
- The website has a new overview, a page description for every guide and its own stylesheet.
  Existing page and section links keep working. Links to a single line of a code block
  (`#__codelineno-…`) do not, because each one was an empty stop for keyboard users. Nested lists
  show as nested lists. Before, all their items stood on one level, so the numbers of the steps in
  the runbook and in some decision records were wrong. A test checks the indentation.
- `BACKLOG.md` starts with one table of open findings, followed by the accepted risks. Each
  closed row names the pull request that closed it.
- `AGENTS.md` is the one contract for coding agents. `CLAUDE.md` and the Copilot
  instructions refer to it instead of repeating it. `CONTRIBUTING.md` lists what `main`
  requires for a merge.
- The documentation build checks generated JavaScript against the installed
  UI wheel and verifies search worker URLs, guide coverage and result links.
- Filter version 4 adds opt-in syscall auditing on native little-endian
  AArch64 Linux (B-025). An existing opt-in can now take effect on upgrade.
  The default stays off and the x86-64 filter program is unchanged.
- Clarified the public OAuth request body limit and added routing checks
  at 64,000 and 64,001 bytes (A14-D10). Only comments changed in the
  Caddyfile. `--verify-deploy` can report this as drift. Review the diff
  before replacing a local file.
- Repeated SSH lookups skip unnecessary checks of unrelated connections.
  The pool still checks the requested connection on every lookup and
  reaps idle connections on the first lookup after expiry (PERF-2).
- Interactive sessions copy fewer bytes on large reads. The output cap,
  order of unread bytes and dropped-byte count stay the same (PERF-3).
- `asyncssh>=2.25.0` is now required (was `>=2.23.0`). Signed approval passes its SSHSIG
  namespace to `validate_sshsig()`, which from 2.25.0 rejects any namespace but `file` by
  default. asyncssh 2.25.0 also changes what operators may notice:
  - SHA-1 RSA (`ssh-rsa`) signatures are off by default. A host that supports nothing newer
    needs `ssh-rsa` listed first in the SSH config the relay reads, for example
    `HostKeyAlgorithms ^ssh-rsa` and `PubkeyAcceptedAlgorithms ^ssh-rsa`.
    The `Host` line must match the address in `HostName`, because the relay resolves an
    alias before asyncssh reads the config: write `Host legacy 192.0.2.10`, not
    `Host legacy`.
  - OpenSSH certificates with no principals, or signed with SHA-1 RSA or DSA, are rejected.
  - An allowed-signers line with an unknown or repeated option stops startup, and doubled
    backslashes in options must become single ones.
  - Two kinds of line now stop connections to every host, not only the one they name: a
    `Match` condition written with `=` in the SSH config (write `Match host foo`, not
    `Match host=foo`), and a `known_hosts` host pattern containing `/` that is not a valid
    network, such as `10.0.0.5/8`. Check both files before upgrading.
  - A recursive `ssh_upload` or `ssh_download` fails on a tree of more than 128 directory
    levels and leaves the part already copied at the destination
    ([tools](docs/tools.md)).
- Development requires `cryptography>=51.0.1,<52` (was `>=50.0.0,<51`).
- Refreshed tested pins: `mcp` 2.3.0 to 2.4.0, `asyncssh` 2.24.2 to 2.25.0, `starlette`
  1.10.0 to 1.11.2, `uvicorn` 0.55.0 to 0.58.0, `cryptography` 50.0.2 to 51.0.1, `ruff`
  0.17.6 to 0.17.8 and `mypy` 2.4.1 to 2.5.0, with every hashed lock regenerated.
- Zensical now builds the documentation from the existing Markdown and
  `mkdocs.yml`. This removes `ghp-import` and `mergedeep` from the build.
  Pages use standard navigation to preserve bookmarks. The build also
  checks the rendered navigation, downloads and section links (DOC-7).
- The installation guide distinguishes root access through host grants from
  the service account that starts the relay. The installer now points out
  the transport setting to check before starting the HTTP service.
- The SSH warning now calls for independent fingerprint verification. The
  logrotate template clarifies the append-only gap during rotation. That
  comment change alone will show as drift against the previous template.

### Fixed

- A `shell_exec` that is cancelled while its process starts now kills the whole process group.
  Up to v0.6.0, what the shell had already started could run on.
- Closing an SSH session and cancelling an `ssh_exec` now close the SSH channel, as a timeout
  already did (A24-S3). Before, a remote program that ignored SIGTERM kept the channel open, and
  ten of them blocked every later call to that host. A command that is cancelled or times out
  while its channel opens is no longer sent. `ssh_upload` and `ssh_download` with a `timeout` now
  also return when the server has stopped answering.
- Programs that outlive their calls no longer block an SSH host (A24-S3). OpenSSH counts a session
  until its program ends, also when its channel is closed. If the server refuses a new channel, for
  that reason or because too many are in use, the relay can log in once more and run the call there.
  It had not sent the command yet, so nothing runs twice. The login is not counted in the `timeout`.
  See [ADR 0012](docs/adr/0012-cancel-safe-session-teardown.md#ssh-channels-added-2026-12-24).
- An SSH server that never answers a request to open a channel no longer collects waiting tasks of
  calls that were cancelled or timed out (A24-S21). After ten of them the next call gets a new
  connection, and the old one closes with the last session, forward or call on it.
- An `ssh_forward` that finds the limit reached after its listener was opened no longer holds up other
  SSH calls while that listener closes.
- A cancelled `ssh_forward` no longer leaves its port open, on the relay host or on the remote one,
  without an ID that could close it (A24-S20). `ssh_forward_close` for a local or SOCKS forward
  returns at once. Up to v0.6.0 it waited for every connection through the forward, and if the client
  gave up, the SSH connection stayed open for good. New connections are refused, and those that
  already run go on.
- On Python 3.14, a call that is cancelled while it waits for the SSH login of another call no longer
  leaves a traceback in the log if that login fails.
- A call that names no port and a call for port 22 no longer share a connection (part of
  A24-S4). `ssh_config` can set another port for the first one.
- A comment behind a value in `ssh_config` is no longer read as part of it (A24-S11). Up to v0.6.0,
  `Host db  # replaced web` gave the alias `web` the address of `db`, and `Port 2222 # container`
  meant port 22. A `Host` line written with a tab now ends the block before it.
- A call that is cancelled inside the audited runner leaves one final record, also when the
  cancellation arrives before the command starts. A call that the policy refuses is recorded as
  denied even if its client has already gone. The record of a confirmed call says that its
  confirmation was used (part of A24-R1).
- `install-edge.sh` validates the Caddyfile as the `caddy` account that runs the service
  (A24-D2). It used to validate as root, which could create the access log with root as its
  owner. Caddy then did not start after a first installation. The installer also gives such a
  log back to `caddy`, and a log that the account cannot write now stops the installation
  before the live Caddyfile changes.
- Commands in the deployment, OAuth, log-shipping, evidence and monitoring guides that
  failed on a standard Ubuntu host: a missing `python3-venv` or `acl` package, a checkout
  that the service account cannot read, missing `sudo -u relay-shell`, a directory that does
  not exist yet and timers that were never enabled.
- Correction to the 0.2.0 entry on build provenance: it says that the attestation reaches
  SLSA Build Level 3 and that trusted publishing already gave Level 2. No SLSA level has been
  assessed. Trusted publishing authenticates the upload and is not provenance.
- Confirmed operations that use write-ahead logging recheck bound files
  after the intent append in both writer modes.
- Release builds and SBOMs now use the installer's hash-locked pip version
  across runner images. Both CycloneDX formats must include it exactly once.
- Each audit logger keeps its own file, stderr routing and write-failure
  status when multiple relay instances run in one process.
- MCP discovery and legacy initialization now report the same package
  version as `server_info`.
- `session_send` reports the UTF-8 bytes sent, including any appended
  newline. The audit field `data_len` still counts input characters.
- `--verify-deploy` reports changed line endings and malformed Caddyfile
  markers as drift. Only the exact installer marker line is optional.
- The installer permission test now exercises its intended directory mode
  even under a restrictive umask.

### Security

- `accept-new` refuses a changed key for every host that has an entry under the name and port
  that asyncssh resolves (A24-S2). Up to v0.6.0 it could accept one when `ssh_config` set the
  name or port through `Include`, a `Host` pattern or `HostKeyAlias`. It also refuses a key that
  `known_hosts` revokes, and records a new host whose key is already in the file under another
  name (A24-S8). A revocation without a port now holds for every port, in `strict` mode too. A
  `known_hosts` file that cannot be read, or a damaged entry for the host, refuses the connection.
  For an `ssh_config` alias with `HostKeyAlias`, an entry under that name now decides, as in `ssh`,
  and a host certificate must name it. While there is no such entry, the one that v0.6.0 recorded
  still counts. See [ADR 0024](docs/adr/0024-first-contact-host-identity.md).
- An entry in `known_hosts` for the address of a host no longer vouches for a name that has
  another key, in `strict` and `accept-new` mode (A24-S12). A host that connected only because of
  such an entry is now refused. Verify its key and correct the entry of the name.
- Content binding and script reading follow the lexical rules of the shell (A24-C1). Up to v0.6.0
  they could miss a local file, or take another one, when the command used continued lines,
  here-documents, command substitutions, some forms of quoting or a program on standard input. The
  same happened with `shell_spawn` and `use_shell=false`, whose command no shell reads, and with many
  options of other interpreters: for `node --env-file .env server.js` the plan named `.env`. The plan
  did not say so, and the file could change after the approval. The plan now lists the file or says that
  part of the command could not be parsed, apart from the limits that the decision record names. It
  quotes file names that hold a line break or another character that does not print, and it follows
  the shell where a `~` is quoted or stands behind an option. See
  [ADR 0020](docs/adr/0020-confirmation-content-binding.md#reading-the-command-as-the-shell-does-2026-12-24).
- The tier patterns match the lines that the shell runs (patterns version 22). Up to v0.6.0 a
  comment that ended with a backslash hid the next line, and a continued line in a script that the
  relay reads was not joined. A shell that a pipe feeds now counts as hidden code also when another
  program starts it or when it stands in a group, a subshell or a loop, as in `curl … | env sh` or
  `curl … | (cd /tmp && sh)`. Up to v0.6.0 only plain forms such as `curl … | sh` did. So does a
  program from a process substitution behind a redirection, as in `bash < <(curl …)`. Such calls can
  now have a higher tier, so `guarded` mode can refuse them. In the other direction, an argument that
  follows a process substitution, as in `diff <(sort a) ./b.txt`, no longer counts as a program. See
  [ADR 0022](docs/adr/0022-classifier-modern-surface.md#2026-12-24-patterns-version-22).
- Commands in `${ command; }` are seen (A24-C10). `bash` 5.3, which Ubuntu 26.04 ships, runs them as
  it runs `$(command)`. Up to v0.6.0 `echo ${ reboot; }` was Tier 1, the plan did not name a script in
  such a command, and the audit record and the plan to be signed could mask the command inside
  quotes. It has its tier now, and the plan says that part of the command could not be parsed. A
  script inside such a command is still not listed. The plan also lists the files of `source -p`,
  another new form, and the library that `enable -f` loads by a path with a slash. The cost: behind
  such a command, if it is more than plain words and strings, most of a quoted secret is recorded. See
  [ADR 0022](docs/adr/0022-classifier-modern-surface.md#2026-12-24-patterns-version-22) and
  [SECURITY.md](SECURITY.md#what-redaction-covers).
- The redactor no longer takes a command for a part of a quoted secret where shells do not agree on
  which quotes are a pair (part of A24-C8), for example behind a quote in `"${x#...}"` or in `(( ))`,
  or behind a `case` in `$( )`. Up to v0.6.0 the audit record and the plan to be signed could mask such
  a command. The cost: from such a place on, most of a quoted secret is recorded. See
  [ADR 0015](docs/adr/0015-signed-operator-approval.md#session-input-in-the-approval-view-2026-12-24),
  SC-17, for the list.
- More calls count as hidden code: code for an interpreter in every spelling, for example with
  `lua -e 1`, `Rscript -e 1` or `deno eval 1`, a program that `pwsh -Command -` reads from a pipe, a
  library that `enable -f` loads by a path with a slash, and a script for an interpreter with a version
  in its name, such as `node24`. `guarded` mode can therefore refuse such a call.
- The audit record and the signed confirmation name a command typed at the prompt of an
  interactive local `bash`, `zsh`, `fish` or `python3` (A24-S1). Up to v0.6.0 both showed
  `[REDACTED: secret prompt]` instead. A secret sent in several calls now stays withheld until
  Enter, also over SSH. One case is worse than before: a program that reads a secret like a line
  editor, such as `read -s` in `fish`, needs a prompt that the relay knows, or the secret is
  recorded. See [session input](docs/deployment.md#6a-ii-input-typed-into-sessions).
- A plan to be signed for input typed into a session shows everything that was sent since the last
  Enter, including the keys that edit the line (A24-S13). Up to v0.6.0 it showed only the text of
  the last call, also when earlier calls had typed the beginning of the command. If the earlier text
  and the call do not fit into the plan together, the call is refused, and closing the session is the
  way out ([session input](docs/deployment.md#6a-ii-input-typed-into-sessions)). See
  [ADR 0015](docs/adr/0015-signed-operator-approval.md).
- If the policy mode is not `open`, or if a deny pattern or the Tier-3 confirmation is set, the relay
  checks all of a line that is typed into a session (A24-S17). Up to v0.6.0 it checked only the last
  4,096 characters, so a command at the beginning of a longer line could run without the refusal or
  the confirmation. A line over `RELAY_SHELL_MAX_INPUT` is now refused, also when several calls type
  it.
- Two `session_send` calls to one session at the same time no longer mix their texts (A24-S18). With a
  policy or the confirmation, a call also sends nothing if the unfinished line is no longer the one
  that it was checked behind. It returns an error and can be issued again. A text that the program did
  not get, or got only in part, no longer changes the line that the next call is checked behind. See
  [session input](docs/deployment.md#6a-ii-input-typed-into-sessions).
- A `session_send` that waits for its program ends with an error when the session is closed or when
  no process has its terminal open any more (A24-S18). Up to v0.6.0 it could wait for ever, use a
  whole processor core and make the next local session unusable. A text for a session that has ended
  is an error too, not reported as sent. Over SSH a call returns an error if the session ends while
  it waits, because a part of the text may be lost. While a local program runs and does not read, the
  call still waits (A24-S6).
- `session_send` over SSH is refused while more than 1 MiB of earlier input waits to be sent (A24-S19).
  The limit came with v0.4.0 but never took effect, so the relay kept in memory whatever a remote
  program did not read. See [Sessions](docs/tools.md#sessions-local-pty-and-ssh-pty-unified).
- Text that looks like a secret no longer hides a command that follows it after a control
  character typed into a session or passed in `stdin`, such as Ctrl-U (A24-S14). Up to v0.6.0 the
  audit record and the plan to be signed showed `[REDACTED]` for both. The cost: what follows such a
  key is recorded, for example the rest of a password that was typed with a correction in it, and
  most of a quoted password later on that line. The same holds behind a typed comment that the
  redactor cannot close, such as `# don't`, and for some quoted passwords in a here-document or in a
  command for PowerShell. [SECURITY.md](SECURITY.md#what-redaction-covers) lists all cases. See also
  [ADR 0015](docs/adr/0015-signed-operator-approval.md#session-input-in-the-approval-view-2026-12-24).
- In text for a shell, the redactor follows the lines of a command (A24-S15). Up to v0.6.0 a
  keyword at the end of a line, such as `TOKEN=` or `Authorization:`, hid the beginning of the next
  line, which is a command. A password after an option on a continued line, such as `curl \` followed
  by `-u alice:...`, was not masked. The cost: a value on the line after its keyword is now recorded,
  for example in a YAML file that a here-document or `stdin` holds. See
  [ADR 0015](docs/adr/0015-signed-operator-approval.md#session-input-in-the-approval-view-2026-12-24).
- Text that looks like a secret no longer hides the command behind an assignment or a redirect
  (A24-S16). Up to v0.6.0 `GITHUB_TOKEN= gh auth status` was shown as
  `GITHUB_TOKEN= [REDACTED] auth status`, and an empty value in `env_json` hid the variable after it.
  The cost: a secret that a blank separates from `NAME=` is now recorded, because a shell takes it
  for the next word. In `stdin`, in a here-document, and in an argument or a variable that another
  program runs, a masked value can still cover a part of a command (A24-C8). See
  [ADR 0015](docs/adr/0015-signed-operator-approval.md#session-input-in-the-approval-view-2026-12-24).
- Installs without the repository locks now require MCP 2.4.0, Pydantic
  2.14.2 and AnyIO 4.14.2 or later within their existing major versions
  (SEC-3). MCP 2.4.0 accepts revocation requests from public clients
  without a client secret. The new minimums also cover fixes for
  [HTTP body limits](https://github.com/modelcontextprotocol/python-sdk/security/advisories/GHSA-fmmv-w9g8-j3gc),
  [JSON validation](https://github.com/pydantic/pydantic/security/advisories/GHSA-qpmf-fgh3-ff25)
  and [TLS hostnames](https://github.com/agronholm/anyio/security/advisories/GHSA-82r6-8w77-94w6).
  Both tested profiles already meet these requirements.
- Both profiles pin `httpx2` and `httpcore2` 2.18.2. This brings the `httpx2` fixes for
  [trailing data after a compressed body](https://github.com/pydantic/httpx2/security/advisories/GHSA-wwwj-544w-g5v6)
  and [UTF-7 in streamed lines](https://github.com/pydantic/httpx2/security/advisories/GHSA-h5wf-h55x-73m2),
  published on 2026-12-24. The MCP SDK brings the package in, and the relay sends no
  request with it.
- `anyio` 4.16.0 has an advisory without a fixed version
  ([GHSA-g36m-r6gw-cj73](https://github.com/agronholm/anyio/security/advisories/GHSA-g36m-r6gw-cj73)).
  The relay does not start programs through `anyio` (A24-D17).
- The v0.6.0 locks and SBOM pin versions with advisories that were published after that
  release: `starlette` 1.10.0, `python-multipart` 0.0.34
  ([boundary scanning](https://github.com/Kludex/python-multipart/security/advisories/GHSA-qj86-fwff-p8c8))
  and `asyncssh` 2.24.2. The locks of this release pin fixed versions. See the Starlette
  and asyncssh entries below.
- The package now requires Starlette `>=1.11.2,<2` (SEC-3), and both tested
  profiles pin 1.11.2. This brings the fixes for
  [multipart parsing](https://github.com/Kludex/starlette/security/advisories/GHSA-g2cf-gvmv-xqv6)
  and [route matching](https://github.com/Kludex/starlette/security/advisories/GHSA-r9ph-x68w-rx5r)
  to locked and unlocked installs. Version 1.11.2 also fixes
  [compound route matching](https://github.com/Kludex/starlette/security/advisories/GHSA-c375-xmjr-3hg8)
  and [static file handling on Windows](https://github.com/Kludex/starlette/security/advisories/GHSA-x93w-7jmp-whwp).
  The relay uses fixed HTTP paths and does not mount `StaticFiles`.
- Release, SBOM and release rehearsal jobs now deny GitHub Actions cache
  reads and writes. The package and cross-version rehearsals check the
  runner's effective cache mode immediately after checkout.
- Patterns version 20 masks common positional passwords and inline cookies
  in audit records and approval challenges (AU-6r). See the [limits](SECURITY.md).
  Classification, default open access and host privileges are unchanged.
- Patterns version 21 keeps curl destinations visible when a value looks
  like a cookie flag and still masks a following inline cookie.
- Patterns version 22 also applies these password and cookie rules behind shell words such as
  `do`, `then`, `{` and `!` (part of A24-C3).
- Opt-in signature approval refuses a plan before issuing a token if any
  command, input or target exceeds the redaction scan window. A long masked
  value could previously conceal an unscanned tail. Token-only confirmation
  is unchanged ([ADR 0015](docs/adr/0015-signed-operator-approval.md)).
- The documentation build now installs only hash-verified wheels from a separate
  Python 3.12 lock. Renovate tracks the lock and the dependency audit checks it
  independently of the runtime (SC-4).
- The documentation site keeps its repository links without requesting
  GitHub statistics on page load. The build checks for that request trigger,
  copied theme templates and broken section links (DOC-7).
- CycloneDX release inventories now use a relative wheel name. Both formats
  retain the checked wheel digest. An unexpected local file URL or a failed
  schema check stops the SBOM job before upload.
- asyncssh 2.25.0 fixes eleven advisories. Those that touch the client side include
  mixed-case host names bypassing negated host patterns (GHSA-c7x7-m4m3-wvxj), invalid CIDR
  host patterns being ignored (GHSA-hf67-vj7r-xhvm) and repeated token expansion across
  config files (GHSA-98p7-9rc8-4xcp).

## [0.6.0] - 2026-12-15

A pre-1.0 minor release with behaviour changes (see Changed and Security): `guarded` refuses
more destructive commands and more hidden code, a failed call sets the MCP `isError` flag,
run-to-completion calls share a bounded execution lane, and redaction never hides shell
structure. It includes every fix of the 2026-12-15 pre-release audit
([audit pack](audit/2026-12-15-engagement.md)). 0.5.x receives no further fixes.
Decisions in this release:

- [ADR 0015](docs/adr/0015-signed-operator-approval.md): signed operator approval
- [ADR 0016](docs/adr/0016-protocol-error-flag.md): the MCP error flag
- [ADR 0017](docs/adr/0017-bounded-execution-lane.md): the bounded execution lane
- [ADR 0018](docs/adr/0018-failure-output-and-unknown-outcomes.md): failure output and unknown outcomes
- [ADR 0019](docs/adr/0019-shared-audit-chain.md): the shared audit chain
- [ADR 0020](docs/adr/0020-confirmation-content-binding.md): confirmation content binding
- [ADR 0021](docs/adr/0021-readiness-and-call-latency.md): readiness and call latency
- [ADR 0022](docs/adr/0022-classifier-modern-surface.md): the classifier's modern surface

### Added

- Redaction of more secret shapes: `*_PASS=`, `pass=` and `"pass":` (also in
  `--from-literal=` and `ansible_become_pass=`), `scheme://:PASSWORD@host`, `Cookie:` and
  `Set-Cookie:` headers, `?key=` query parameters, AWS `Signature=` / `X-Amz-Signature=`,
  `.netrc` `password`, `nmcli ... password|psk`, `smbclient -U user%PASSWORD`,
  `openssl -k|-K`, `ssh-keygen -N|-P`, `keytool -storepass|-keypass`, `az login -p`,
  Vault `hvs.`/`hvb.`/`hvr.` tokens and Discord webhook URLs.
- Classifier rules for control planes, HTTP APIs and hidden code (patterns version 18,
  [ADR 0022](docs/adr/0022-classifier-modern-surface.md)):
  - Tier 3 for a delete-family verb after a cloud or platform CLI (`aws`, `gcloud`, `az`,
    `gh`, `helm`, `vault` and others); Tier 2 for a create or update verb. Read
    subcommands of a command group (`gh release view`, `gh run list`) stay Tier 1.
  - Tier 3 for `kubectl delete` of namespaces, volumes, CRDs or nodes, or with `--all`.
  - Tier 3 for `dropDatabase(`, `drop schema` and an HTTP `DELETE` (curl, xh, HTTPie,
    wget, `gh api`, PowerShell); Tier 2 for an HTTP `POST`, `PUT` or `PATCH`.
- An opaque floor, set by `RELAY_SHELL_POLICY_OPAQUE_TIER` (1-3, default 2), for a command
  whose effect its text does not show. Its basis names the reason. The reasons are:
  - inline interpreter code, a here-document program or a `python` `shell_script`;
  - `eval`, or a command name built from an expansion;
  - a program piped or process-substituted into a shell or interpreter, or `sh -c $VAR`;
  - a script or program it runs that the relay did not read.
- The local shell tools read the shell scripts a command runs (at most 32, 512 KiB each,
  1 MiB in all, text only, opened non-blocking) and classify what they hold with the
  command. A script for another interpreter, or a program whose `#!` line names one, stays
  opaque. Reading, and the scan of an input over 16 KiB, run in a worker thread. `server_info` reports `policy_opaque_tier` and
  `patterns_version`.

- Readiness endpoint and call-latency metrics (ADR 0021). The HTTP transport serves
  `GET /healthz` (liveness) and `GET /readyz` (200 or 503 with boolean checks: the audit
  sink is not degraded and, with OAuth on, the token-store directory is usable, `~` expanded
  as the store expands it). Readiness
  never refuses a call. `scripts/healthcheck.sh --ready` probes it, and the host health
  collector exports it as `relay_app_ready` (`RELAY_MONITOR_READY_URL`). `/metrics` gains
  `relay_shell_tool_call_duration_seconds{tool,outcome}` and
  `relay_shell_execution_wait_seconds` histograms.
- Tier-3 confirmations bind the local files a command runs or reads (ADR 0020). Under
  `RELAY_SHELL_CONFIRM_TIER3`, the script of an interpreter, the file of `source`/`.`, a
  program run by path and the `if=` input of `dd` are hashed into the token's operation key,
  so a file changed after the plan needs a new confirmation. The plan lists the bound files
  and the references that could not be bound (with the reason), the signed challenge adds a
  `files` field when there are any, and a confirmed call whose bound file changed while it
  waited for an execution slot is refused (`action: "confirm_stale"`). The plan, execute and
  stale records carry a `content` field, whose names are redacted like the audited arguments.
  Files are opened non-blocking and read only to their admitted size. With the broker off
  nothing changes.
- Opt-in operator approval for Tier-3 confirmations (ADR 0015):
  `RELAY_SHELL_CONFIRM_APPROVAL=signature` with `RELAY_SHELL_CONFIRM_ALLOWED_SIGNERS`.
  A plan returns a one-line challenge naming the tool, the redacted arguments, the
  operation hash and the expiry. Only an SSH signature over that line
  (`ssh-keygen -Y sign -n relay-shell-confirm`) by an allowed operator key arms the
  token, passed as the new optional `signature` argument of `operation_confirm`. The
  service account cannot approve its own calls this way, which a host-side approval verb
  could not prevent. Verification uses asyncssh's SSHSIG support. The arm record adds
  `approver` and `signature_sha256`, and `server_info.confirm` adds `approval` and
  `signers`. The default (`client`) is unchanged.
- Every tool advertises MCP `ToolAnnotations` (`readOnlyHint`, `destructiveHint`,
  `idempotentHint`, `openWorldHint`) so clients can auto-allow read-only diagnostics and
  prompt for the rest. `readOnlyHint` is derived from the policy's Tier-0 set;
  `operation_confirm` is advertised as not read-only so arming a Tier-3 token reaches the
  client's approval prompt. Hints only: admission, classification and audit are unchanged.
  See `docs/tools.md` (Tool annotations).
- The server instructions and the `operating_guide` prompt state that returned content
  (command output, files, banners, session output, audit records) is untrusted data, not
  instructions. Guidance only; no output is filtered.

### Changed

- `guarded` refuses more by default: control-plane and HTTP writes, inline code, `eval`,
  piped programs and scripts the relay cannot read are now Tier 2 or 3.
  `RELAY_SHELL_POLICY_OPAQUE_TIER=1` restores the earlier treatment of hidden code; an allow
  pattern admits a sanctioned script by name. In `open`, nothing new is refused, but more
  results carry a `[NOTICE ...]` line, and the audit and metrics tiers are higher for these
  commands.
- Audit packs (`audit/`) no longer name or describe private systems; each redacted pack
  says so, and runbook §8.20 allows such marked privacy redactions.
- The monitoring templates (`deploy/monitoring/`) use documentation addresses
  (`192.0.2.10` for the exporter bind, `192.0.2.20` for the scraper) and a placeholder
  interface instead of one deployment's addresses; set your own before installing.
- A tool call that did not do what was asked now sets the MCP `isError` flag on its
  result (ADR 0016): a policy refusal (deny list, mode or `RELAY_SHELL_MAX_INPUT`), a
  Tier-3 confirmation request, a contained `[ERROR: ...]` and a `[TIMEOUT after Ns]`.
  The result text, structured content and audit record are byte-for-byte unchanged. A
  completed call never sets it, whatever the command's exit status, and the output a
  `session_recv` passes through is never read as a failure string. The flag does not mean
  "no effect": verify state before retrying a mutation.
- A timed-out or otherwise failed call (one returned with the `isError` flag) now counts as
  `outcome="error"` on `relay_shell_tool_calls_total`, not `ok` (ADR 0021). A non-zero exit
  still counts as `ok`.
- At most `RELAY_SHELL_MAX_CONCURRENT_CALLS` (new, default 32, range 1..1024)
  run-to-completion calls run at once (ADR 0017): `shell_exec`, `shell_script`, `ssh_exec`,
  `ssh_fanout`, `ssh_check`, `ssh_keyscan`, `ssh_upload` and `ssh_download`. Further calls
  wait in arrival order after the policy and confirmation gates, up to
  `RELAY_SHELL_MAX_QUEUED_CALLS` (new, default 64, range 0..4096) of them; a call past that
  is refused without running (`[REFUSED - not started: ...]`, audited
  `action: "queue_full"`, `outcome="queue_full"`), because a waiter holds its arguments.
  Before, nothing bounded how many such calls (each buffering up to
  `RELAY_SHELL_MAX_OUTPUT_HARD`) ran in parallel. Session, spawn, forward, listing,
  `server_info`, `audit_tail` and `operation_confirm` calls never wait. A call cancelled
  while waiting is audited once with `action: "cancelled_queued"` and counted with
  `outcome="cancelled_queued"`; it never ran. `server_info` adds
  `limits.max_concurrent_calls`, `limits.max_queued_calls` and `execution`; `/metrics` adds
  `relay_shell_execution_in_flight`, `relay_shell_execution_queued` and
  `relay_shell_execution_queued_total` (counted as a call joins the queue).
- A failed call or a command that exits non-zero keeps the end of its output as well as
  the start (ADR 0018): the truncation marker becomes `[TRUNCATED - N bytes total, H head +
  T tail shown]`, three quarters head and one quarter tail. Successful output is unchanged.
  The executors keep a rolling tail per stream while capturing, so output past
  `RELAY_SHELL_MAX_OUTPUT_HARD` no longer loses its end on failure (a `[... K bytes not kept
  ...]` line marks the gap); peak capture memory per call is 1.25 times that cap.
  `ssh_fanout` applies the same rule per host.
- A timeout returns the output printed before the deadline after its `[TIMEOUT after Ns]`
  line (and the SSH `outcome unknown` text), instead of dropping it.
- An SSH connection that fails after the command was requested is reported as
  `[ERROR: OutcomeUnknownError: ...]` with the same `outcome unknown` guidance as an SSH
  timeout, and `ssh_fanout` no longer labels that host `UNREACHABLE`. A refused channel
  (`ChannelOpenError`: the command did not start) stays an ordinary error.
- Session and forward ids carry 128 random bits (`sh-`/`ssh-`/`fwd-` plus 32 hex
  characters) instead of 48. Defence in depth: every approved client can already list
  them, so this is not a fix for a reachable guessing attack. Clients that parsed the old
  12-character form need no change beyond accepting the longer id.
- Release workflow order (SC-2): the GitHub release is now created by the last job of
  `release.yml`, only after the signed tag verified, the full test suite passed, the `pypi`
  environment was approved and the PyPI upload succeeded; the SBOM files are attached in
  the same request. Before, `sbom.yml` ran on its own on every tag push and created a
  permanent (immutable) release even when verification or tests failed or the approval was
  refused. `sbom.yml` is now called by `release.yml` and never creates a release; a manual
  run from `main` produces an attested SBOM workflow artifact only (runbook §6.6).
- The release and SBOM tooling installs are binary-only as well as hash-locked
  (`--only-binary=:all:`, SC-6), and the cross-version rehearsal provisions its Python 3.14
  build interpreter from the 3.14 development profile (SC-5).
- `relay-audit-evidence.service` has the same sandboxing as the metrics unit (SC-9):
  `PrivateDevices`, `ProtectClock`, `ProtectHostname`, `RestrictNamespaces`,
  `MemoryDenyWriteExecute`, `SystemCallArchitectures=native` and an empty
  `AmbientCapabilities`. Reinstall the unit and run `systemctl daemon-reload`. A
  hardware-backed ssh key (`sk-*`) for the sync no longer reaches its device; use a key file.

### Fixed

- Audit records never contain a lone surrogate (AU-2, ADR 0007). A Tier-3 content binding
  that resolved a non-UTF-8 file name, or a client argument with a lone `\udcff` escape,
  used to write a record the relay's `--verify-audit` accepted but the off-host evidence
  verifier could not read, so every evidence run failed until that segment was pruned. Such
  characters are now written as backslash escapes (an undecodable byte as `\xNN`, any
  other lone surrogate as `\uDXXX`); in such a record every backslash is also written as
  `\\`, so a file named with the literal text `\xff` stays a different entry from one whose
  name ends in the undecodable byte, and the record carries `"escaped": true`. The chain
  hash is computed over strict UTF-8, so it binds the exact text. Records without a lone
  surrogate, and their chain hashes, are unchanged byte for byte. A record an older relay
  wrote this way is named as such by both verifiers.
- The evidence verifier reports each bad line (not UTF-8, not JSON, a hash it cannot
  compute) and keeps checking the segment instead of stopping with a read error; a torn
  line is reported once, not followed by a sequence and a previous-hash break.
- With `RELAY_SHELL_AUDIT_CHAIN=true`, truncating the audit log under a running relay, or a
  record written between logrotate's copy and truncate, no longer goes unnoticed (AU-3,
  ADR 0019). The relay used to continue from the shorter log and reuse the lost records'
  `seq` values, so both verifiers passed. It now keeps its own position, so verification
  shows the gap, and marks the audit sink degraded (`audit log truncated`). Other relay
  processes and a normal rotation are unaffected.
- With the chain on, an append cut short by a crash or a full disk no longer swallows the
  next record (AU-5). Before the next record the relay ends the partial line with a newline
  and marks the audit sink degraded; after a restart it continues the chain from the last
  complete record, so the fragment is one invalid line rather than a genesis reset.
  `--verify-audit` fails on a line that is not JSON anywhere in the log, before the first
  chained record too, so a first append cut short on a fresh log (after which the chain
  starts at genesis) is reported instead of being skipped as history from before the
  chain. Unchained JSON records before the chain are still accepted; a log with CEF or LEEF
  lines before its chain now fails and is verified from its next rotation segment.
- `audit_tail` over large records is no longer quadratic: 32 records of 1 MB took about
  26 s (AU-4). One call now reads at most the last 8 MiB of the log; when the requested
  records do not fit, it returns the newest whole records that do.
- With `RELAY_SHELL_CONFIRM_APPROVAL=signature`, a crafted signature can no longer stall
  the server (ADR 0015). `operation_confirm` verified every signature twice on the event
  loop, trying each accepted encoding for each listed principal, and did the public-key
  work with whatever key the signature carried before checking it against the allowed
  signers; a key chosen to be slow held every other call for most of a second. A signature
  whose key is not in `RELAY_SHELL_CONFIRM_ALLOWED_SIGNERS` is now refused before any
  cryptography, an allowed key's signature is verified at most once per accepted encoding,
  and `operation_confirm` verifies once, in a worker thread. A signature that carries an
  SSH certificate is now refused even when the certificate's key is listed: sign with the
  listed key itself.
- With `RELAY_SHELL_CONFIRM_TIER3` on, one client can no longer fill the store of pending
  confirmation tokens (ADR 0009). A client that armed 256 tokens left every later Tier-3
  call, from any client, with a `[CONFIRM REQUIRED ...]` token that had already been
  dropped, until the armed tokens expired. One client (one OAuth identity; without OAuth
  all callers share one) now holds at most 64 pending tokens, and its further plans replace
  its own oldest un-armed token. A token that cannot be kept is never handed out: the call
  is refused with `[REFUSED tier 3 (IRREVERSIBLE): too many pending confirmations, all
  already confirmed; ...]`, the `isError` flag, and an audit record with `denied: true` and
  `action: "confirm_full"`.
- A confirmed Tier-3 call refused because the execution queue was full, or cancelled
  while it waited, now says that its confirmation was used (ADR 0017). The refusal text
  ends `its Tier-3 confirmation was used; re-issue it later and confirm again` instead of
  `retry later`, and the `queue_full` or `cancelled_queued` record adds
  `confirm_consumed: true` and the call's file binding (`content`). Records and text of
  calls that used no confirmation are unchanged.
- Classifier corrections from the 0.6.0 pre-release audit (patterns version 19, ADR 0003
  and [ADR 0022](docs/adr/0022-classifier-modern-surface.md)). Still a heuristic, not a
  boundary. In `open` nothing new is refused; `guarded` refuses the newly escalated forms
  unless allowed.
  - A long word of repeated assignments (`;a=;a=...`) no longer makes classification
    quadratic. It took 2.6 s for 24 KB and stalled the event loop; it is now linear, and
    newline-separated input costs no more than `;`-separated input.
  - Now Tier 3: `rm` whose recursive or force flag follows another flag (`rm -v -rf`,
    `rm --verbose -r`, `rm -vr`); `terraform`/`tofu apply -destroy`, `state rm` and
    `workspace delete`; `pulumi stack rm` and `state delete`; `rsync --delete` (and
    `--delete-*`, `--del`); `DELETE FROM` and `TRUNCATE` through a SQL client (`psql`,
    `mysql`, `sqlite3`, ...) or at the start of a statement; MongoDB `.drop()`,
    `.deleteMany()`, `.deleteOne()`, `.remove()`; `git push --delete`, `-d` or `:ref`.
  - Now Tier 2: `git branch -D|-d`, `git stash clear|drop`, `git checkout -- <path>`,
    `-f` or `.`, `git switch --discard-changes|-f`, `git restore` (except `--staged`
    alone), `chmod <mode> -R`, `ufw reset|delete|insert|...`, `gh pr checkout --force`.
  - `su`, `run0`, `runuser` and `machinectl shell` count as privilege escalation (Tier 2)
    where they run, and what `su -c '...'`, `run0`, `runuser`, `pkexec`, `ssh host`,
    `kubectl exec ... --`, `docker exec`, `watch`, `nsenter`, `systemd-run`, `chroot`,
    `flock`, `find -exec`, `then`/`do`/`!` and `A="x y"` run is classified as a command:
    `su -c 'reboot'` and `pkexec reboot` are Tier 3. `ssh host` and `docker`/`podman`/
    `kubectl exec` count where they run, under any wrapper (`firejail ssh host reboot`,
    `sg grp -c 'ssh host reboot'` are Tier 3), but not as words printed or searched by
    `echo`, `printf`, `grep` or `man` (`echo ssh host reboot` is Tier 1).
  - The argument scans of `rm`, `git push`, `git branch` and `git checkout` stop at a
    newline that is not escaped, so a flag on the next line belongs to the next command.
  - No longer over-classified: a name after a read subcommand (`gh pr view
    add-login-page`, `helm status uninstall-hook`, `gcloud run services describe
    deploy-bot`) or given to a name option (`--function-name delete-old`, `--label
    remove`); `gh pr checkout` and `gh repo clone` (local, Tier 1); `| python3 -m
    json.tool`; `curl -G` with data (but not when `--next` or `-:` starts another
    transfer in the same command); a `gh api graphql` query (not a mutation). Text
    that only names an HTTP write or `rm -rf` (`grep -rn 'curl -X DELETE' docs/`) is
    still escalated: those rules match anywhere, so a write run by any wrapper is seen.
- Tier-3 confirmations bind the file the shell actually runs (ADR 0020). A relative or `~`
  reference after a directory change (`cd ../x && ./deploy.sh`, `pushd`, `sudo -i`,
  `systemd-run`) was bound against the call's working directory although a different file
  ran; it is now listed as not bound (`after a directory change`). A plain absolute `cd`
  is followed only where what runs next depends on it succeeding (`cd /srv && ./deploy.sh`,
  `cd /srv || exit`, or `cd /srv;` after `set -e`): a failed `cd` leaves the shell where it
  was, so `cd /srv; ./deploy.sh` alone is not bound. `~` uses the `HOME` set in `env_json`,
  and the file of `. deploy.sh` is looked up on the effective `PATH` before the working
  directory, as the shell does. A file loaded before inline code (`node --require
  ./hook.js -e ...`) and the startup file of `bash --rcfile`/`--init-file` are bound as
  well. Review plans that list new unbound references before approving them.
- The hidden-code check and the confirmation binding find more of the scripts a command runs
  (patterns version 19, ADR 0022): after `if`/`then`/`do`/`{`/`!`, inside `bash -c`,
  `sh -c`, `env -S` and `su -c` strings, behind `xargs`, `find -exec`, `busybox`,
  `taskset`, `flock`, `watch`, `strace`, `runuser`, `run0`, `systemd-run` and
  `builtin source`, with `sudo -iu`/`--user`, `pwsh -File` and `awk -f`; through a local
  link to an installed shell or interpreter (`./b evil.sh`); through a `/usr/../` path; in
  the file of `bash --rcfile`/`--init-file` (read and classified: `bash --rcfile ./rc -i -c
  true` was Tier 1 whatever `rc` held); in what `node --require`/`--import`, `ruby -r`,
  `bun --preload` and `php -z` load, also before inline code; and in `fish -C` text.
  Option values such as `python -W ignore` or `bash -o errexit` are no longer taken for the
  script, and `a#b` is not a comment. In `guarded` mode such commands are now refused as
  hidden code unless allowed, as other hidden code already was; `open` only adds the notice.
- New hidden-code reasons (ADR 0022): programs a read script runs (named, not read), an
  interpreter that reads its program from standard input (`python3`, `python3 -`,
  `shell_spawn node`), and a variable that makes a program load code, set inline or in
  `env_json` (`BASH_ENV`, `LD_PRELOAD`, `PYTHONPATH`, `NODE_OPTIONS`, `GIT_CONFIG_*`, a
  `PATH` with a directory outside the system directories, and others), and the matching
  interpreter options (`ruby -I`, `perl -I`/`-Mlib=`, `php -c`, `php -d
  auto_prepend_file=`) when a path is outside the system directories. A command held in
  `PROMPT_COMMAND`, `GIT_SSH_COMMAND`, `PAGER` or `EDITOR` is classified as a command.
- `env_json` is classified decoded as well as raw, so a JSON escape (`"\u0072m -rf /srv"`)
  no longer hides a command from the tier tables or `RELAY_SHELL_POLICY_DENY`. Deny patterns
  now also see `NAME=value` lines for the overlay. An overlay too deeply nested to decode is
  hidden code (`an env_json overlay that could not be decoded`); the call is audited and
  fails in the runner as before.
- `session_send` is classified as the line editor submits it: Backspace/DEL, Ctrl-W,
  Ctrl-U and Ctrl-C are applied first, so `rX<DEL>m -rf /srv` is Tier 3 and matches a deny
  pattern for `rm -rf /srv`. Other control or escape bytes (Tab, arrow keys) and history
  expansion (`!!`, `!-2`, `^old^new`) are hidden code. With the Tier-3 broker on, the plan
  lists files named in session input as not bound (`session: cwd unknown`).
- A NUL byte or a lone surrogate in a file reference no longer makes a Tier-3 plan fail; the
  reference is listed as `invalid path`, and any unexpected error while binding plans the
  call with `parsed: false` instead of failing it.
- Binding a long command is bounded: a 1 MB command took several seconds to scan and now
  takes milliseconds (the scan stops at 256 KiB with `parsed: false`). Names in the plan
  and in the audit `content` field are capped at 512 characters with a `(+N)` count.
- With the opt-in Tier-3 confirmation on, the notice on a confirmed Tier-3 call said it
  "ran with no confirmation step". It now says it ran after its Tier-3 confirmation.
- With `RELAY_SHELL_AUDIT_CHAIN=true`, several relay processes appending to one audit log
  (every stdio client starts its own) no longer fork the hash chain (ADR 0019). Chained
  writers serialize on an advisory `flock` of `.<log name>.lock` beside the log (mode 0600,
  outside the `audit.jsonl*` set the evidence tools read) and continue from the log's tail
  when another process appended. A record that failed to write is never covered over: the
  writer's next record keeps its own anchor, so `--verify-audit` reports the break where it
  went missing. `server_info.audit.chain_lock` reports whether the lock is held; if it cannot
  be opened the logger behaves as before. Unchained logs are unchanged.
- The audit-evidence verifier no longer evicts the rotation boundaries it needs (EVID-2).
  Every valid hourly run merged the live segment's last record into
  `retained-checkpoints.json`, capped by insertion order at `MAX_CHECKPOINTS` (512). Once
  the file was full, a valid run dropped the oldest boundaries first, and the next prune
  failed with "not genesis-anchored and does not continue a verified checkpoint" on every
  later run, which also stopped the off-host copy. A valid run now rewrites the file with
  exactly the last record of every retained rotated segment, plus the checkpoint that
  anchored a pruned head. A host that already lost its boundary needs one reviewed
  `approved_heads` entry (deploy/evidence/README.md).
- `deploy/install.sh` keeps its copies of locally edited unit, drop-in and logrotate files
  in `/var/backups/relay-shell-installer/preinstall/` (root-owned, 0700), one new file per
  copy (SC-1). They were written as root into `/var/lib/relay-shell/preinstall-backups/`,
  in the service account's home, where a planted symlink could redirect the write onto any
  file. The installer refuses a symlinked or foreign-owned backup directory. Review, then
  remove the old directory by hand.
- `deploy/install-edge.sh` installs the Caddy apt key without a terminal (cloud-init, CI,
  `ssh` without `-t`) (SC-3). `gpg --dearmor` asked on the terminal whether to overwrite its
  temporary file and, with none, failed without a message. It now runs with `--batch --yes`;
  a failed download or an empty or unreadable key stops the installer with a `FATAL` message,
  and the temporary key is removed on every exit.
- `relay-health-metrics` no longer crashes when the OAuth metadata, the audit anchor or
  `/readyz` is valid JSON but not an object (SC-7); it records a collection error and writes
  `relay_monitor_collection_success 0` as for any other failed check.
- `scripts/healthcheck.sh` brackets an IPv6 `RELAY_SHELL_HTTP_HOST` such as `::1` in the
  probe URL (SC-8); it reported a running service as unhealthy because curl rejected the
  URL.
- Output cut by the capture cap is always marked (ADR 0018). When a successful command printed
  more than `RELAY_SHELL_MAX_OUTPUT_HARD` and the call's output budget was at least that large
  (`shell_exec`, `shell_script`, `ssh_exec`, `ssh_keyscan`, and each `ssh_fanout` host), the
  result was cut with no marker at all. It now ends with `[TRUNCATED - N bytes total, M shown]`
  naming what the command printed, and with `merge_stderr=false` the marker also names stderr
  the capture could not keep (`; stderr: K of N bytes not kept`) instead of dropping it
  silently.
- `ssh_fanout` always returns valid JSON within `RELAY_SHELL_MAX_OUTPUT`. Each host's share is
  now counted as its JSON-encoded string, so output full of newlines, control or non-ASCII
  characters (which JSON escaping enlarges) no longer pushes the object past the limit, where
  it was cut mid-string and failed to parse. A call with so many hosts that each would get
  less than 128 bytes of the budget (only with a very small `RELAY_SHELL_MAX_OUTPUT`) returns
  `[ERROR: ...]` before anything runs.
- An SSH command that ran but sent no exit status (or whose channel stayed open past the wait
  for it) returns `[exit unknown]` followed by its output, for `ssh_exec` and in each
  `ssh_fanout` host's `output`. Before, the output went out unprefixed, and remote output that
  began with `[ERROR: ` or `[TIMEOUT after ` was flagged `isError` as if the relay had written
  it (ADR 0016).
- The execution lane no longer refuses a call as `queue_full` when a slot has just been freed:
  the slot now goes straight to the first waiter, which stops counting as queued at once
  (ADR 0017).
- `session_recv` no longer loses output that does not decode as UTF-8. It consumed up to
  `max_bytes` raw bytes, but each undecodable byte becomes a three-byte U+FFFD, so the text
  could exceed the limit and its end was cut although it had already left the buffer. It now
  consumes only the bytes whose text fits `max_bytes`; the rest wait for the next call.
- `ssh_check` and `ssh_fanout` with no hosts (none passed and no inventory) and `ssh_keyscan`
  with an empty `hosts` now return `[ERROR: no hosts ...]` with the `isError` flag, as a call
  that did no work should (ADR 0016); they returned `[no hosts ...]` as a success.

### Security

- Redaction no longer hides shell structure (patterns version 19). A bare
  `Authorization:` header value ran to the end of the line, so
  `curl -H Authorization:x http://h/;rm -rf /srv` was recorded, and shown in a signed
  confirmation challenge, as `curl -H Authorization:[REDACTED]`; other values ran across
  `>`, `$(`, backticks and `)`, and any text between two private-key markers counted as a
  key. A redacted value now ends where the shell ends the word, the redactor checks each
  span against the command's quoting and keeps every operator, redirect and substitution,
  and a key block must look like one. A quoted value that is only a command substitution
  (`--password "$(cat f)"`) is shown as it is. This applies to the arguments a shell runs
  (`command`, a `bash`/`sh` `script`, `stdin`, session `data`); every other argument
  (`env_json`, a `python` script) is data, and a secret value in it is replaced whole, a
  `$(` or backtick included. A backslash-escaped character is part of a `curl -u user:PW`,
  `smbclient -U user%PW` or `?key=` value, and a quoted `Authorization` or `Cookie` value
  is replaced up to its closing quote at any length.
- The signed confirmation challenge (`RELAY_SHELL_CONFIRM_APPROVAL=signature`) shows what
  runs and where (host, command, script, interpreter, stdin, session data, working
  directory, transfer paths) first and in full, then the other arguments in key order, each
  cut at the audit record's 500 characters, so padding in `env_json` can no longer push the
  command out of the 4096-character line. A Tier-3 call whose command or script does not
  fit in the line is refused (`[REFUSED tier 3 ...]`, audited `action=confirm_too_large`)
  instead of being offered for signature cut; split it or run it as a local script file.
  The line carries `"redacted": N` when redaction replaced N spans of what the operator
  signs. The token-only broker and open mode are unchanged.

## [0.5.3] - 2026-11-12

### Fixed

- Restrict rotated audit-log selection to the configured log basename so unrelated
  streams cannot supply the restart chain anchor.

- Align quickstart/deployment instructions with locked profiles and installer recovery;
  clarify audit, timeout and resource/prompt limits, edge-variable precedence and
  OAuth reauthorization. Refresh release-signature evidence through v0.5.2.
- Correct the Vector shipping configuration, package-source guidance and parser
  error handling; document protocol and rotation/backfill limits.
- Use system fonts for the documentation site to avoid third-party font requests.

- Give Renovate separate runtime/development lock inputs with manifest alignment
  checks, and normalize the bootstrap regeneration command's option arguments.
  This preserves runtime scope while allowing all hashed profiles to be extracted.

## [0.5.2] - 2026-11-02

### Fixed

- Validate the actual audit descriptor before initial permission hardening and on
  rotation reopens. Unsupported devices/FIFOs now degrade to stderr without
  metadata changes or blocking; regular append sinks retain their behavior.
- Validate regular descriptors for audit-tail and verification reads;
  handle invalid paths and unavailable home directories through audit fallback.
- Report rotation-open failures through audit health and preserve the first
  degraded reason. Skip chain-tail reads after sink initialization fails.
- Preserve operator-created rotation-file modes; newly created files remain
  private. See [ADR 0007](docs/adr/0007-audit-hash-chain.md#audit-sink-descriptor-validation-2026-11-02).

## [0.5.1] - 2026-11-02

### Performance

- Avoid unnecessary delete/format scans and privilege-context parsing; use an
  ASCII fast path while preserving Unicode input and published-table overrides.
  Keep classification semantics and timing thresholds unchanged. See
  [ADR 0003](docs/adr/0003-tiered-authority.md#2026-11-02-equivalent-scan-gates-patterns-version-17).

### Security

- Hash-pin and audit installer pip independently; upgrade both the disposable
  builder and transaction-protected runtime before installing dependency closures.

### Changed

- Refresh Ruff, virtualenv development tooling and pinned GitHub Actions.

### Fixed

- Keep release Hypothesis caches outside package source inputs.

## [0.5.0] - 2026-10-22

- Change edge-installer precedence: explicitly exported `RELAY_SHELL_EDGE_*` values override the operator environment file; explicitly empty optional values now fail validation instead of selecting defaults. Review exported values before reinstalling the edge.


- Validate the documentation site before merge, include it in the CI aggregate,
  and restrict Pages artifact publication/deployment to main. Index ADR 0014 and
  correct contributor guidance about policy limits and CI-only failures.

- Qualify Ubuntu 24.04/Python 3.12 and Ubuntu 26.04/Python 3.14 with full CI and
  installer/recovery rehearsals. Retire Python 3.13 locks and installer admission;
  keep Caddy routing and privileged seccomp coverage on the Python 3.14 leg.

- Block installation retries after unresolved interruption and add explicit
  `install.sh --recover` with sealed snapshot verification and retained evidence.


- Restore the prior installer runtime and managed configuration after ordinary
  installation failures or handled termination; require a stopped service and
  serialize installers. Preserve explicit recovery for SIGKILL/host loss.


- Reconcile the dedicated installer runtime with the complete target dependency
  lock, removing obsolete distributions left by earlier releases.


- Require a signed v0.3.0-to-current cross-version fixture with complete hashed dependency admission, authenticated PKCE/resource/refresh/revocation checks and explicit snapshot rollback that resets grants and preserves accepted audit history.
- Retain the legacy SDK session-advisory finding with a source/live stateless-only disposition; fail on unknown or incomplete audit findings without changing current-runtime gates.

- Explicitly reinstall the locally built wheel so same-version source upgrades replace stale package bytes; exercise this with a changed-module control.

- Replace optional seccomp Python preexec callbacks with an isolated fresh-process launcher; preserve exec errors and move monitor cleanup off the event loop.
- Add creat and all openat2 notifications (filter v3), without decoding pointer arguments; require actual privileged coverage.
- Qualify the actual installer and complete service-state restoration after an injected partial-runtime interruption on a guarded disposable hosted VM; retain source-bound receipts.

- Refresh certifi to 2026.10.19 in build and development closures after GHSA-6q48-6c7w-9gw2; retain hashed installation and advisory enforcement.

- Reconcile the public environment template with every server setting and its defaults; document SSH override control and actual audit-verification flags, with CI drift coverage.

- Coalesce initial PR validation, isolate manual reruns, and preserve non-PR verification evidence.
- Use complete lock files for wheel-cache invalidation and reject malformed check snapshots immediately.
- Use HTTP/1.1 for the CI Caddy download/build client after repeated checksum-service HTTP/2 stream errors; retain TLS and module checksum verification.

- Require underlying CI checks directly in repository settings and add a read-only,
  non-publishing release/SBOM and complete-runtime recovery rehearsal.
- Test signed-tag admission with real synthetic signatures; reject multiline tag
  inputs and require checkout/tag identity before admitting release code. Require
  the SBOM component version to match its release tag, including pre-release normalization.
- Record individual release CodeQL dispositions and reconcile closed lock/policy gaps.

- Add complete hashed runtime/development profiles for Python 3.12–3.14 and use
  them in CI, Copilot, installer and current release/SBOM preparation.
- Isolate and hash-lock the audit tool environment; retain fresh advisory queries.

- Make Renovate policy self-contained in this repository, preserving local update rules and removing cross-repository policy inheritance.

### Fixed

- Prepare Copilot with constrained dependencies and verified test discovery.
- Evaluate required CI checks from one paginated snapshot per poll, accepting only
  GitHub Actions checks for the requested head and the latest check attempt.

- Keep release, SBOM and auxiliary tooling on tested Python 3.14; constrain Renovate
  interpreter updates below 3.15 until CI coverage and hashed tooling locks are ready.

## [0.4.0] - 2026-10-15

### Fixed

- Include Hatchling's `editables` backend requirement in the hash-locked build tooling so
  the release workflow's clean `--no-build-isolation` editable install succeeds.

- Closing an interactive shell session (`session_kill` with its default `close=true`, the idle
  sweep, shutdown) no longer waits out the whole 5 s SIGTERM grace. Interactive shells ignore
  SIGTERM, so every close ended in SIGKILL after 5.01 s. `LocalPtyTransport.aclose` now sends SIGHUP if the child is
  still running 0.5 s after SIGTERM (5.01 s to under 1 s, measured on `sh -i` and `bash -i`);
  SIGKILL at 5 s is unchanged. Once the leader has exited, the close also SIGKILLs any process
  still running in its group at the 5 s deadline; before, descendants that ignored SIGTERM and
  SIGHUP outlived their session whenever the leader itself ended on SIGTERM. SSH session
  transports are unchanged. ADR 0012.

### Removed

- `scripts/bind-legacy-oauth.py` and its test (A14-A5): it could no longer bind records once the
  current version had started, and the migration window is over. Legacy grants are reauthorized.
- `docs/_config.yml` (the legacy Jekyll config; Pages deploys from Actions, A14-X2).

### Added

- **Open by default, with notices about what is unsafe (ADR 0013).** The default policy
  (`open`, no deny list, no confirmation step) already admitted every command; that is now a
  tested contract (`tests/test_notices.py`) and the caller is told what is risky. An admitted
  Tier 2 or Tier 3 call, or one that used SSH with `known_hosts=ignore`, ends with a
  `[NOTICE ...]` line naming the tier and why (`policy.assess()` returns the basis). The audit
  record is unchanged. `server_info.warnings`, the startup log and `--check-config` list the
  permissive settings (running as root, open policy, `accept-new`/`ignore` host keys, per-call
  weaker host keys, HTTP without OAuth, audit chain off). `RELAY_SHELL_UNSAFE_NOTICES=false`
  turns the lines off. The classifier stays a heuristic: a call without a notice is not safe.
  Clients that match a whole result against a fixed string must tolerate the suffix.
- **Edge (A14-D10).** The access log drops the `/authorize` redirect `Location` (it carries the
  authorization code); the public OAuth handles cap the request body at 64 KB. CI builds Caddy
  2.11.7 on one leg so the routing tests run, and also runs the seccomp end-to-end tests under
  `sudo`.
- **`RELAY_SHELL_MAX_CONNS`** (default 256): a hard ceiling on the live SSH
  connection cache (`SshPool._conns`), mirroring `max_sessions` / `max_forwards`
  for the cache that sits underneath them (CONN-1, 2026-08-04 audit pass). Idle
  eviction (`ssh_idle_timeout`) is opportunistic and unbounded in count, so a
  caller varying the target or per-call `user`/`port`/`key_path` across many
  reachable hosts could accumulate live SSH sessions between sweeps. When the
  cache is full a new connect evicts the least-recently-used **unpinned** entry
  (a connection in active use, i.e. a session, forward, or in-flight run, is never
  evicted, so the cap is transiently exceeded rather than dropping a live
  connection). Surfaced in `server_info.config.max_conns`.

- **`RELAY_SHELL_MAX_INPUT`** (default 2097152 characters) and
  **`RELAY_SHELL_ALLOW_UNAUTH_NETWORK`** (default `false`); `server_info.limits.max_input`.
- **`RELAY_SHELL_AUTH_REQUIRE_APPROVAL`** (default `true`) and the `relay-shell
  --auth-list` / `--auth-approve` / `--auth-reject` operator commands (see Security).
- **`RELAY_SHELL_AUDIT_SESSION_INPUT`** (`redacted` default, or `hash`): how
  `session_send` input is recorded (see Security). Surfaced in
  `server_info.audit.session_input`.
- **`RELAY_SHELL_AUDIT_INTENT`** (default off): write-ahead audit: append an
  `action=intent` record before a call's work starts, so a crash or SIGKILL of the
  relay mid-command no longer leaves an executed command with no record. Default off
  keeps one record per call. Surfaced in `server_info.audit.intent`.

### Changed

- **README rewritten for focus.** One statement per fact, no ADR references; the tool tables,
  default behaviour, opt-in controls and compatibility are kept. The README, `SECURITY.md` and
  the `sessions.py` docstring no longer claim "lifetime" session reaping: sessions are reaped
  when idle (`RELAY_SHELL_SESSION_IDLE_TIMEOUT`) or exited and drained; there is no maximum
  lifetime.
- **Runbook §7 consolidated.** Open items stay in full; each closed item is one ledger row
  (ID, closing PR or ADR, residual caveats) pointing to its record in `BACKLOG.md`, the ADR,
  this changelog or the `audit/` pack. Every 7.x heading is kept, so existing `§7.x`
  references still resolve. Test comments tightened (no code or literal changed); em dashes
  removed from the living docs. Cross-references fixed: `BACKLOG.md` CONN-1 points to §7.2,
  and `docs/deployment.md` points bounds checking to runbook §2.6 instead of §7.
- **Documentation and comments tightened.** README, docs, ADRs, governance files and source
  comments are shorter and more precise; no code, tool description or decision changed. Doc
  drift corrected: `docs/tools.md` now lists the `shell_script` parameters and the `ssh_spawn`
  (`cols`/`rows`) and `ssh_keyscan` (`timeout`) defaults; runbook §4.3 states that branch
  coverage is enabled; `docs/audit-shipper.md` fixes the Vector service user, the logrotate
  `create` timing and the Fluent Bit `Skip_Long_Lines` description;
  `.github/copilot-instructions.md` gains the ADR 0013 open-by-default rule from `AGENTS.md`.
- **Evidence sync default (A14-D9).** `RELAY_AUDIT_RSYNC_PATH` defaults to plain `rsync`; the
  previous `sudo -n /usr/bin/rsync` (root on the backup host) is opt-in. Installations that
  relied on it set it explicitly.
- **Logrotate (A14-D15).** Rotated audit archives stay append-only: `firstaction` drops `+a`
  on the active file and every archive, `postrotate` restores it on the active file,
  `lastaction` on every archive. Before, each archive lost `+a` at its first rotation.
- **Monitoring (A14-D15).** The MCP probe counts the edge's 403 as a rejection and exports
  `relay_mcp_probe_http_status`.
- **Housekeeping (A14-X3, A14-T1, A14-D12).** `metrics.py` has one metric table; the SFTP
  upload and download share a body; single-host SSH audit fields come from
  `Relay.ssh_target_audit`; coverage measures branches; the gitleaks allowlist is scoped per
  rule; CodeQL also scans the workflows (`Analyze (actions)`, not yet a required check).
- **Packaging and dependency metadata (A14-D14, A14-D15).** The wheel ships only the four
  templates the verifier compares (not the installers, evidence tooling or monitoring
  package); `pydantic>=2.12` and `anyio>=4.10` match what `mcp` requires; the `http` extra is
  an empty alias; `nightly-fuzz.yml` installs with the constraints file. Tests keep the floors
  and the wheel list honest.
- **Removed dead code (A14-X3, part).** The thread-based PTY reader fallback, `utf8_len` and
  an unused broker field.
- **Seccomp-notify no longer breaks backgrounded jobs when the call ends** (A14-R4). `stop()`
  closed the notify listener as soon as the call returned (or a PTY session closed); a
  `nohup`/`&` job still carrying the filter then got `ENOSYS` for every notified syscall,
  because with no listener the kernel fails a `USER_NOTIF` syscall rather than allowing it
  (ADR 0006 had assumed the opposite; correction appended to the ADR). The listener is now
  handed to one shared daemon thread that keeps answering CONTINUE until the kernel reports
  hang-up, then closes it. A signal interrupting the RECV or the CONTINUE reply (`EINTR`) is retried instead of
  closing the listener or leaving the child blocked. Events after the call ends are not audited; each surviving listener
  holds one fd (cap 1024, oldest closed with a warning beyond that). Reproduced and fixed under
  root with `CAP_SYS_ADMIN`; the live test skips on hosts without it.
- **SSH timeouts say the outcome is unknown** (A14-R8b). `[TIMEOUT after Ns]` from `ssh_exec` /
  `ssh_fanout` / `ssh_check` and from `ssh_upload` / `ssh_download` now continues
  (transfers put it before the echoed paths so a long path cannot push it out of the truncated response)
  `outcome unknown: the remote side may still be running, may have completed, or may have applied
  part of the change; verify the remote state before retrying a mutation`. The `[TIMEOUT after
  Ns]` prefix is unchanged, so parsers that match it keep working; local `shell_exec` timeouts are
  unchanged (the process group is killed).

- **Release and SBOM jobs no longer install unpinned tooling while holding OIDC or write
  tokens** (A14-D7, A14-D8). `release.yml` is now verify -> build -> attest -> publish: `build`
  has a read-only token, installs tooling from the new hash-locked `requirements-build.txt`
  (`build`, `twine`, `hatchling`), runs the dev install with `--no-build-isolation` and the
  package build with `--no-isolation` (no unpinned backend is fetched), and uses no pip cache;
  `attest` signs provenance from the downloaded artifact and installs nothing. `sbom.yml` is
  split into a read-only `sbom` job and a `publish` job (contents: write + OIDC, no installs).
  The SBOM now describes a runtime-only environment (`pip install -c requirements.txt .`; the dev
  tools and the SBOM tool are not listed) built with the hash-locked `cyclonedx-bom`
  (`requirements-sbom.txt`; the generator moves from 5.x to 7.x). `workflow_dispatch` runs of
  both workflows are only trusted from `main`. `pip-audit.yml` also scans both lock files.
  The lock files are fetched by SHA from the commit the workflow runs at (so recovering or
  backfilling an older tag still works), and the SBOM spec version is pinned to CycloneDX 1.5
  (`--sv 1.5`, checked in the sanity step) because the 7.x generator defaults to 1.6.
  `tests/test_release_workflows.py` guards all of this. Residual: transitive runtime
  dependencies of the package itself are still resolved at build time (runbook L8).

- **Per-call `known_hosts` downgrade can be barred, and the audit states the mode used**
  (A14-R3). New `RELAY_SHELL_SSH_ALLOW_WEAKER_KNOWN_HOSTS` (default `true`, historical
  behaviour). When `false`, `SshPool.connect` refuses a caller-supplied `known_hosts` weaker
  than `RELAY_SHELL_SSH_KNOWN_HOSTS` (e.g. `ignore` against `strict`); a stronger mode and an
  operator-written inventory entry are unaffected. The audited `known_hosts` is now the
  effective mode (per call, inventory entry, then server default) instead of ignoring the
  inventory override; `server_info.ssh` reports the setting. **`.env.example` was not updated
  (outside the editing session's permissions): add
  `# RELAY_SHELL_SSH_ALLOW_WEAKER_KNOWN_HOSTS=true`.**

- **Audit-evidence verifier tolerates logrotate pruning** (A14-D3). After `rotate 90` deleted
  the oldest segment the verifier required genesis-anchoring and failed permanently, so
  `relay-audit-evidence-sync` silently stopped publishing off-host. It now also accepts a
  retained history whose oldest record continues a record checkpointed by an earlier valid run
  (`retained-checkpoints.json`) while at least `RELAY_AUDIT_RETAIN_SEGMENTS` (default 90)
  rotated segments remain (a guard against accidents and crude deletion, not against a writer of
  the log directory; the off-host copy stays authoritative); hosts already past the
  window bootstrap with an exact `approved_heads` entry in the root-owned ledger. New anchor
  fields `retention_pruned_head` and `first_retained_seq`; the sync also ships the checkpoint
  file. See `deploy/evidence/README.md` ("Retention and pruning").
- **OAuth residual risk documented** (A14-A2, accepted): approval gates a client, not each
  authorization; `docs/auth.md` and `SECURITY.md` state what the edge CIDR gate does and does
  not bound. No behaviour change.

- Consolidate Codex, Claude Code and Copilot guidance with repository-specific secure development, STPA traceability and private vulnerability reporting.

- **Audit records for `ssh_upload`, `ssh_download`, `ssh_forward` and `ssh_spawn` now
  carry the connection identity** (M6): `user`, `port`, `key_path`, `jump`, plus
  `recursive` for transfers (`ssh_spawn` gained `jump`). Additive `args` fields; the
  top-level record shape is unchanged. With the Tier-3 broker on, these fields are
  part of the confirmed operation, so a token no longer covers a different user,
  port, key or jump host.

- Refreshed tested pins: `mcp` 2.2.0 to 2.3.0, `asyncssh` 2.24.0 to 2.24.1,
  `mypy` 2.3.1 to 2.4.0, `ruff` 0.16.9 to 0.16.10 (kept in lockstep across
  `requirements.txt`, the `dev` extra, and the pre-commit hook). Lint, format,
  mypy strict, the full suite, and `pip-audit` pass on Python 3.13.
- **Migrated to the MCP Python SDK v2** and bound every dependency below its
  next major (PR #164, #165, 2026-08-12). `mcp.server.fastmcp.FastMCP` is now
  `mcp.server.mcpserver.MCPServer`; the `host`/`port`/`stateless_http`/
  `json_response` constructor kwargs moved to per-transport `run()` options
  (`http_transport_kwargs()` in `server.py`); `call_tool` now returns a
  `CallToolResult` instead of a `(content, structured)` tuple. The dependency
  moves off the exact pin `mcp==1.28.1` to the range `mcp>=2,<3` (v1 is
  upstream maintenance-mode only). No change to `policy`, `redaction`,
  `audit`, `patterns`, `broker`, or the `Relay.run` body; the trust boundary
  is untouched. See [ADR 0001](docs/adr/0001-runtime-and-sdk.md) pin
  movement. This pass also reconciled the README status line, the
  compatibility matrix, and `docs/architecture.md` to the new pin, which had
  drifted (still reading `mcp==1.28.1`) since the migration landed.

### Fixed

- **Smaller fixes from the audit backlog.** `session_kill` rejects an unknown signal name
  instead of sending TERM (and no longer resolves `SIG_IGN`/`SIG_DFL`); the health collector
  writes its temp file as `.tmp` so node_exporter cannot read a half-written `.prom`; the CI
  gate reports a missing required check as `(missing)`; every workflow checkout drops its
  token (`persist-credentials: false`); `install.sh` keeps a copy of a unit, drop-in or
  logrotate file it replaces and installs against `requirements.txt`.
- **Cancelling a session close no longer strands the session (A14-R10).** `close`, the idle
  sweep and shutdown unregistered sessions before tearing them down, so a cancel part-way
  left the rest running with no owner; teardown now runs as its own shielded task, and a
  local PTY child that ignores SIGTERM is SIGKILLed if the close is cancelled mid-wait
  (ADR 0012 carries the STPA trace).
- **`RELAY_SHELL_DEFAULT_TIMEOUT` now does something (A14-C11).** `shell_exec` and `ssh_exec`
  take `timeout=0` to mean the server default (60 s unless set); an explicit `timeout=0`
  used to clamp to 1 s. A mistyped `RELAY_SHELL_*` name (environment or `.env`) is logged at
  startup with a suggestion instead of silently leaving the default in force.
- **A seccomp-notify monitor that fails open now marks the audit sink degraded** (ADR 0006;
  `on_degraded` was never wired), so `relay_shell_audit_degraded` and `server_info` show the
  gap. A call cancelled while `ssh_spawn` pins its connection no longer orphans the remote
  PTY, and one cancelled while `ssh_forward` registers its listener no longer leaves it
  bound and unreachable by `ssh_forward_close` (A14-RS).
- An SSH command that hits its timeout now also closes its channel (not just SIGTERM).
- `known_hosts` appends no longer fuse onto an unterminated final line (which corrupted
  both entries and made `accept-new` repeat first-contact trust).
- `shell_spawn` / `session_resize` clamp the window size to 1..65535 (a larger value raised
  `struct.error` and leaked the pty descriptors); the audited `session_recv` timeout is the
  clamped, finite value (a bare `NaN` is not valid JSON).
- The shutdown path can now SIGKILL a local PTY child whose handle belongs to a closed loop.
- `~/.ssh/config` `Match` blocks are no longer merged into the preceding `Host`; a
  non-ASCII-digit `Port` is ignored instead of crashing inventory load.
- `shell_script(interpreter="sh")` with `strict` uses `set -eu` (dash has no `pipefail`).
- `--verify-deploy` reports a non-UTF-8 installed file as drift instead of raising.
- `install-edge.sh` validates the rendered Caddyfile before replacing the live one and keeps
  the previous file as `Caddyfile.bak`.

- The HTTP liveness script now fails on curl transport errors, including connection
  refusal and timeout. Its fallback previously turned curl's `000` into `000000`,
  falsely reporting an unreachable listener as healthy. HTTP error responses still
  count as live; regression tests distinguish liveness from application readiness.

- **Low-severity audit items (2026-10-04, L1/L2/L3/L5/L6/L7/L9).**
  A failed SSH connect with no concurrent waiter no longer logs asyncio's
  "Future exception was never retrieved" traceback. `ssh_exec` no longer reports
  `[TIMEOUT]` and discards the output when the command finished but the channel
  lingered past the 5 s close wait (the output is kept; the exit status may be
  unknown). An invalid `RELAY_SHELL_POLICY_DENY` / `_POLICY_ALLOW` regex is rejected
  at configuration load, and a server-assembly failure at startup exits 2 with a
  message instead of a raw traceback. `session_recv` no longer splits a multibyte
  UTF-8 character at `max_bytes` (both halves used to become permanent replacement
  characters). `ProxyJump none` in `ssh_config` or the inventory means no jump host
  rather than a host called `none`. Startup logs a warning when settings are being
  read from a `.env` in the working directory. The `AuditLogger._emit` docstring now
  states what actually happens when a write fails (the hash chain still advances and
  the gap shows as a `seq` break in `--verify-audit`) and that one relay process
  owns one chained log.

- Attribute audit client identities only to the SDK-validated OAuth access token,
  never caller-provided request metadata (#181). Preserve numeric request ID zero.
  Add authenticated HTTP, concurrent-client isolation and metadata-spoofing tests.

- `SshPool.run()`'s output cap is now a single budget **shared** across stdout
  and stderr, so the combined buffered bytes stay within `max_output_bytes`
  (CONN-2, 2026-08-04 audit pass). Previously each stream had its own counter,
  so peak transient memory per call was up to 2× the cap (the returned string
  was still correctly bounded, but `ssh_fanout`'s per-host sizing math assumes a
  footprint of `cap`, not 2×cap, across concurrent hosts).
- The single-host exec paths now **bound the output buffered in relay memory**
  to `max_output_hard` instead of accumulating the child's entire output before
  truncating (PERF-4, 2026-08-04 backlog follow-up). `shell_exec` / `shell_script`
  drained the local child via `communicate()`, and `ssh_exec` called
  `SshPool.run` with no cap (`cap is None`), so a high-volume producer
  (`cat /dev/zero`, a runaway build log) could grow the long-lived relay process
  without limit, a memory DoS reachable by a Tier-1 command that even `guarded`
  mode permits. The child still runs to completion (exit code + true byte count
  preserved) and the returned output is byte-identical after truncation; only
  peak relay memory changes. The interactive/PTY paths were already bounded by
  `session_buffer_bytes`, and `ssh_fanout` already passed a cap.
- The audit-evidence verifier (`deploy/evidence/relay-audit-evidence.py`) now
  orders retained segments by the **first record's timestamp** instead of file
  mtime, and tolerates a single **torn trailing record** on the live segment
  (EVID-1, 2026-08-04 backlog follow-up). logrotate `delaycompress` rewrites a
  rotated segment's mtime when it is compressed on a later cycle, which could
  invert the segment order and make the cross-segment seam check report a
  spurious "broken rotation seam"; and reading the concurrently-appended
  `audit.jsonl` `errors="strict"` turned a benign torn write into an "invalid
  JSON" failure. Either false failure made `relay-audit-evidence-sync` silently
  skip the off-host publish, the anti-tail-truncation control (ADR 0007). The
  evidence record gains a `torn_tails` counter for visibility.
- Two more local-exec paths now bound their buffered output the same way the
  PERF-4 pass bounded `shell_exec` / `shell_script` / `ssh_exec`, closing gaps
  the original pass missed:
  - **`ssh_keyscan`**'s `run_command()` call omitted `output_cap` entirely
    (`cap=None`, unbounded), so a caller-chosen host whose sshd streams an
    oversized banner before the handshake fails could grow relay memory
    without limit across a multi-host scan. Now passes
    `output_cap=max_output_hard`, matching every other local-exec tool.
  - **`ssh_check`**'s `SshPool.run()` call omitted `max_output_bytes` entirely.
    `ssh_check` is Tier 0 (permitted even in `readonly` mode, unlike
    `ssh_keyscan`) and its `hosts` argument is caller-chosen, so a malicious or
    compromised remote sshd could stream unbounded data back on the exec
    channel regardless of what the fixed `echo ok` probe asked for, up to
    `_SSH_CHECK_CONCURRENCY` (8) such streams concurrently. Now bounded to
    `_SSH_CHECK_PER_HOST_OUTPUT_CAP` (4 KiB), generous for a probe that only
    ever inspects the `"ok"` substring.

### Security

- **Refresh-token reuse is detected and fails closed (A14-A11b).** A rotated-out refresh
  token presented again more than 10 s after its rotation revokes all of that client's
  access and refresh tokens (and is logged); inside the window it is only refused. Secrets
  with a trailing newline no longer pass the format check, and `FileOAuthProvider` and
  `make_oauth_provider` default `require_approval` to true instead of false. STPA trace in
  `docs/auth.md`.
- **The edge installer validates its inputs (A14-D6).** Domain, email, ACME URL, upstream and
  client CIDRs must have a strict shape before they reach the Caddyfile or the systemd
  environment file; `0.0.0.0/0` and `::/0` are warned about; `RELAY_SHELL_EDGE_VALIDATE_ONLY=1`
  checks the values without root.
- **The evidence sync will not roll the off-host copy back (A14-D9).** It pulls the remote
  anchor first and refuses a local chain that is behind it or has forked at the same
  sequence (`RELAY_AUDIT_REMOTE_CHECK`, default `pull`, only `pull` or `off` accepted); the pull
  is size-capped and fails closed on anything but a missing first-sync anchor; the README
  documents a forced-command `rrsync -wo` destination. Refresh-token spent markers now live one
  refresh lifetime past the latest rotation (at most 64 per client), and the edge preflight
  parses IPv6 addresses instead of checking their characters.
- **Classifier tuning, both directions (A14-C9, `PATTERNS_VERSION` 16).** Now escalated:
  `rm \<newline>-rf`, `sudo -u root reboot`, `nice -n 10 reboot`, `timeout 5 reboot` and
  `redis-cli FLUSHALL` (Tier 3); `systemctl start|enable|reload`, `useradd`, `iptables -A`,
  `nft add`, `kubectl exec|drain|patch`, `docker-compose`, and `>`/`tee` into `~/.ssh/`,
  `authorized_keys`, shell rc files, `sudoers` and system directories (Tier 2). Now lower:
  `crontab -l`, `docker compose ps`, `grep sudo /var/log/auth.log`. Still heuristic
  (ADR 0003 update).
- **Redaction gaps closed (A14-C8b, `PATTERNS_VERSION` 16).** `password := X` and
  `password => X`, an unterminated PEM private-key block, `https://TOKEN@host` user-info,
  `aws configure set aws_secret_access_key X`, `redis-cli -a`, `unzip -P` and
  `ldapsearch -w`.
- **A Tier-3 confirmation token now belongs to the client that received it (A14-C10b).**
  Another authenticated OAuth client issuing the identical irreversible call inside the TTL
  used to consume the token the first client had armed. `arm` and `consume` now require the
  planning client's verified identity; unauthenticated deployments are unchanged.
- **A command glued to a redacted value stays in the audit record (A14-C3b,
  `PATTERNS_VERSION` 14 -> 15).** `token=a;rm -rf /srv` was recorded as `token=[REDACTED]
  -rf /srv`. Unquoted values now stop at `;`, `&`, `&&`, `|` and `||`; an unquoted secret
  that itself contains one of them is cut at the first (documented in `SECURITY.md`).
- **SSH host, user and jump values are validated (A14-RS).** asyncssh substitutes them
  into an `ssh_config` `ProxyCommand` (`%h`, `%n`, `%r`) and splits the result into argv,
  so a host such as `x -oProxyCommand=...` added arguments to a local command, reachable
  through Tier-0 `ssh_check`, and a host with a newline could add a `known_hosts` line under
  `accept-new`. A caller-supplied host, `user` and `jump` hop must now be a plain token
  (no whitespace, quotes or leading `-`); operator inventory and `ssh_config` aliases are
  trusted as written. Documented: `ProxyCommand` / `Match exec` in the operator's
  `ssh_config` still start unaudited local processes (prefer `ProxyJump`), and sessions
  are shared by all approved clients (owner decision).
- **Event-loop stalls from adversarial input are closed** (audit 2026-10-14,
  `PATTERNS_VERSION` 13 -> 14). The tier classifier ran super-linear on whitespace runs
  (400 newlines: 3.5 s, cubic) and on repeated `dd ` (quadratic), *before* the deny list;
  the CLI-flag redaction rule was quadratic on `-1-1-1...` runs and runs on every audit
  record; the canonical-IP widening of host lists was quadratic and ran before the host
  caps. All three are now linear/bounded (`dd ... of=/dev/` looks at most 256 characters
  ahead; the flag rule allows at most 6 hyphen-joined words). A 200,000-sample differential
  test found no classification change.
- **Audit-evasion and audit-loss fixes** (audit 2026-10-14). A bare `Authorization:`
  value no longer swallows the rest of the command line past `;` (a destructive command
  after it vanished from the record); a runtime audit write failure now sets the
  `degraded` flag and gauge instead of reporting healthy; U+2028/U+2029/U+0085 in a record
  no longer fragments `audit_tail` or resets the hash chain at the next start; an
  unencodable character (lone surrogate) no longer drops the record.
- **Redaction coverage:** `SECRET_KEY` / `DJANGO_SECRET_KEY` / `ENCRYPTION_KEY` /
  `PRIVATE_KEY` / `ACCESS_KEY` / `SIGNING_KEY` / `*_KEY_BASE` assignments and PGP private
  key blocks are redacted.
- **The jump host reaches the deny list** (audit 2026-10-14). `jump=` is dialled first
  but was not part of the `ssh_exec` / `ssh_spawn` / `ssh_upload` / `ssh_download` /
  `ssh_forward` policy probe, so a `RELAY_SHELL_POLICY_DENY` on an address was bypassable by
  routing through it; `ssh_forward` now also includes its destination host. Without a jump
  the probe is unchanged.
- **Broker:** an armed Tier-3 confirmation token is no longer the first entry evicted when
  the pending-token cap is hit.
- **`ssh_forward` `L:` and `D:` listeners bind to loopback only** (audit 2026-10-14).
  They passed an empty listen host, which asyncssh binds on every interface, so any
  host that could reach the relay got an unauthenticated TCP forward or SOCKS proxy
  into the SSH target's network. They now listen on `127.0.0.1`. **Upgrade:** a
  deployment that relied on reaching a forward from another host must front it
  explicitly (e.g. a reverse proxy); there is no non-loopback bind option.
- **A failed or cancelled `SshPool.connect` no longer poisons its single-flight slot**
  (audit 2026-10-14). An invalid `known_hosts` mode, a bad `key_path`, or a cancel
  during the `accept-new` lookup left the in-flight future unresolved, hanging every
  later connect to the same key; and cancelling the connect owner cancelled all its
  waiters (including a whole `ssh_fanout`). The slot is now always released and waiters
  retry when only the owner was cancelled.
- **`/register` refusals are RFC 7591 `400`s, not HTTP 500s** (audit 2026-10-14). The
  provider raised a bare `ValueError`, which the SDK handler does not catch, on every
  registration after the first under single-client lockdown (and on an unreadable
  store). It now raises `RegistrationError`.
- **OAuth state writes are crash- and race-safer** (audit 2026-10-14). The approval
  record is written before the client record (a crash between them could previously
  leave a client that the legacy migration auto-approves on restart); stores are written
  via a unique same-directory temp file, fsynced and renamed; and a root-run
  `--auth-approve` / `--auth-reject` keeps the state directory's ownership instead of
  leaving a root-owned file the service user cannot read.
- **`RELAY_SHELL_AUDIT_SESSION_INPUT=hash` no longer records a digest of a typed secret**
  (audit 2026-10-14): at a recognised secret prompt only `data_len` is written; an unsalted
  SHA-256 of a typed password is brute-forceable offline.
- **`ssh_spawn` input is back-pressured** (audit 2026-10-14): `session_send` to a remote
  that stops reading now fails with a bounded error once 1 MiB is pending instead of
  buffering without limit.
- **`known_hosts=accept-new` is now real trust-on-first-use** (audit 2026-10-04, H2).
  It previously connected with host-key verification disabled on every call, so a
  changed or substituted host key was accepted and then persisted. A host that
  already has a `known_hosts` entry is now verified strictly (a changed key is
  refused); only a first contact is accepted and recorded, in canonical OpenSSH
  form (`[host]:port` off port 22). An unreadable `known_hosts`, or a corrupt entry
  for the host itself, fails closed. Operators who relied on `accept-new` silently
  tolerating a re-keyed host must now update `~/.ssh/known_hosts` (`ssh-keygen -R`).
- **The SSH connection cache no longer crosses trust boundaries** (H3). The cache
  key now includes the verification mode, identity key path and jump host, so a
  `strict` call can no longer reuse a connection opened with `known_hosts=ignore`,
  and an explicit `key_path` / `jump` is honoured instead of being ignored on a
  cache hit.

- Bind opaque OAuth access and refresh grants to the configured resource, validate bearer audiences, and reject foreign or duplicate token-endpoint resource parameters. Existing unbound grants require an explicit offline migration or re-authorization.

- **Unauthenticated HTTP on a non-loopback address is refused at startup** (audit
  2026-10-04, M5). `RELAY_SHELL_TRANSPORT=http` with `RELAY_SHELL_HTTP_HOST=0.0.0.0` (or
  any host that is not `localhost` / a loopback address) and no OAuth handed shell and
  SSH access to every host that could reach the port, and `/metrics` is outside OAuth
  by design. Startup now fails with a clear message unless
  `RELAY_SHELL_AUTH_ENABLED=true` or the explicit `RELAY_SHELL_ALLOW_UNAUTH_NETWORK=true`
  is set. **Upgrade:** a deployment that binds a network address behind an
  authenticating proxy must now set `RELAY_SHELL_ALLOW_UNAUTH_NETWORK=true`.
- **`ssh_check` is no longer a free probe of arbitrary hosts in `readonly` mode** (M7).
  It stays Tier 0 for inventory hosts (and for the whole-inventory default) but is
  Tier 1 when any requested host is not in the inventory, since that dials a
  caller-chosen address with the relay's keys (the reach that already keeps
  `ssh_keyscan` out of `readonly`). `open` and `guarded` behave as before.
- **A single call can no longer stall the event loop with an enormous input** (M4). The
  tier classifier and deny regex scan the command, stdin, script and env text
  synchronously (about 0.5 s per MiB, 17 s at 32 MiB). A call over the new
  `RELAY_SHELL_MAX_INPUT` (default 2 MiB) is refused before any scan and audited as
  denied; it is not scanned partially, which would let padding hide a command.
- **Tier classification is sharper in both directions** (audit 2026-10-04, M2,
  `PATTERNS_VERSION` 12 to 13). Read-only commands that merely *named* a destructive
  word no longer reach Tier 3: `smartctl -a /dev/sda`, `lsblk /dev/sda`, `fdisk -l`,
  `git log --grep=reboot`, `journalctl -u shutdown.target`, `echo 'reboot required'`,
  `ip link show | grep down` and `cat /etc/passwd | head` were refused under
  `guarded`/`readonly` and forced a confirm round trip under the Tier-3 broker.
  `reboot|shutdown|halt|poweroff`, `init 0|6` and `passwd <user>` now match only in
  command position (after a separator, wrapper, `sudo`, `sh -c '` ...), and the
  partitioners exempt their listing flags. Conversely, commands that stayed at Tier 1
  are now classified: Tier 3 for `find -delete` / `-exec rm`, `zpool|zfs destroy`,
  `lvremove|vgremove|pvremove`, `blkdiscard`, `parted`, `mdadm --stop`,
  `cryptsetup luksFormat|erase`, `nvme format`, `terraform|tofu|pulumi destroy`,
  `systemctl reboot|poweroff`, `git push -f`, a write to `/proc/sysrq-trigger` and
  writes to nvme/vd/xvd/mmcblk devices; Tier 2 for `curl|wget ... | sh` (and
  python/perl/ruby/node), `kill -9`, `pkill`, `killall`, `truncate`,
  `docker|podman ... prune|rm`, `terraform|tofu apply`, `git clean -f`, `setenforce`.
  A host literally named `reboot.example.com` no longer trips the classifier in
  `ssh_keyscan` (a bare `reboot` still does).
- **A command split across `session_send` calls is classified whole** (M3). The policy
  now sees the line being typed (text since the last Enter / Ctrl-C / Ctrl-U) plus the
  new payload, so `r` then `m -rf /x` is refused as `rm -rf /x` under `guarded`
  instead of passing as two harmless fragments.

- **OAuth tokens and authorization codes are stored hashed** (audit 2026-10-04, M8).
  `tokens.json` and `codes.json` were keyed by the raw secret (and repeated it in a
  `token` / `code` field), so any copy of the state directory yielded usable bearer
  credentials. They are now keyed by `sha256:<hex>` with no raw value, a presented
  secret that is not plain URL-safe base64 is refused before any lookup (so a stored
  key cannot be replayed as a token), and existing files are rewritten on the next
  start without invalidating credentials already issued. Expired records that are
  never presented are purged whenever a new one is written (the files were
  previously unbounded), and the per-request token read runs off the event loop.
  **Downgrade note:** a hashed store is not readable by an older release.

- **OAuth clients need operator approval before they can obtain tokens** (audit
  2026-10-04, H4). Dynamic registration is open to whoever can reach `/register` and
  `/authorize` issued a code to any registered client with no login step, so the
  first party to register obtained a token (shell execution as the service user). A
  newly registered client is now *pending*; `/authorize` answers `access_denied` until
  the operator runs `relay-shell --auth-approve <client_id>` on the host
  (`--auth-list`, `--auth-reject` manage the rest). A `clients.json` that exists but
  cannot be parsed no longer reads as "no clients" (which reopened registration and let
  a caller replace the real client): `/register` refuses and leaves the file untouched,
  and an unreadable `approvals.json` approves nothing.
  **Upgrade:** clients already registered are carried over as approved. **New
  installs must approve their first client** or set
  `RELAY_SHELL_AUTH_REQUIRE_APPROVAL=false` (only where the edge authenticates callers).

- **Typed secrets no longer reach the audit log through `session_send`** (audit
  2026-10-04, H5). Input sent to a session at a secret prompt (`[sudo] password
  for bob:`, `passphrase`, a local terminal with echo off) is withheld from the
  record (`data` is replaced by a marker and `data_len`). New
  `RELAY_SHELL_AUDIT_SESSION_INPUT=hash` records only length and SHA-256 for every
  send. Ordinary input is recorded as before.
- **Redaction closes reproduced gaps** (M1, `PATTERNS_VERSION` 11 to 12): quoted
  multi-word values (`PASSWORD="a b c"`, JSON), hyphenated secret flags
  (`--client-secret V`, `--access-token V`, `--passphrase V`, `--secret-access-key
  V`), `curl -u user:pass`, `sshpass -p`, `docker login -p`, `openssl -pass
  pass:`, and URL passwords containing `@`. Over-scrub guards keep `docker exec -u
  1000:1000`, `ssh -p 22`, `--password-stdin`, `--no-password`, `--token-url` and
  `Get-Credential` unchanged.
- **A cancelled or disconnected tool call is now audited and no longer leaves its
  command running** (audit 2026-10-04, H1). `Relay.run` wrote the audit record only
  after the work returned and did not catch cancellation, and the executors killed
  their child only on timeout, so a client disconnect or MCP cancel produced an
  executed command with no audit record and an orphaned process. A cancelled call
  now writes an `action=cancelled` record (and `outcome="cancelled"` on `/metrics`),
  the local command's process group is killed, and a remote command is sent a
  terminate; the cancellation still propagates.

- The edge Caddyfile now proxies `POST /revoke` before the CIDR allowlist gate
  (EDGE-3, 2026-08-04 audit pass). The OAuth provider enables revocation
  (`RevocationOptions`), so `/revoke` is advertised in the discovery metadata; a
  remote client that obtained a token through the public flow could not
  self-revoke a leaked bearer token (the CIDR block returned a flat `403`).
  RFC 7009 requires presenting the token being revoked, so public reachability
  is safe, the same posture as `/token`.

## [0.3.0] - 2026-07-15

### Added

- **Documentation site** at <https://rmednitzer.github.io/relay-shell/>, built
  from `docs/` with MkDocs Material (dark theme) and deployed by the `docs.yml`
  workflow. The README, runbook, ADRs, tool reference, and deployment guide now
  render as a browsable site alongside the in-repo Markdown.
- **Deploy-host integrity + config-drift monitoring guidance** (`docs/deployment.md`
  §3a) — etckeeper / AIDE / fail2ban / lynis pointers as a detection layer that
  compensates for the intentionally-partial systemd confinement (ADR 0002).
- `audit_tail` gained read-only triage filters — `tool` (exact name), `tier`
  (`0`..`3`), and `denied` (`true`/`false`) — so an operator MCP client can
  narrow the scanned window (e.g. only denied calls, or only `shell_exec`)
  without shelling into the host. Tier 0, tool contract unchanged; an unfiltered
  call records the same `{"lines": N}` args as before. Actions the AUD-1
  comparison lesson as a split disposition: chain-*verification* stays the CLI
  `relay-shell --verify-audit` (ADR 0007 — the audited model must not drive
  verification of its own trail), and correlate-by-input-hash does not apply
  (relay-shell hashes the output, not the input).
- Opt-in **Tier-3 confirmation broker** ([ADR 0009](docs/adr/0009-tier3-confirmation-broker.md);
  `RELAY_SHELL_CONFIRM_TIER3`, default off). When enabled, a Tier-3
  (IRREVERSIBLE) call that already passed the deny list and mode check does not
  run on first request: `Relay.run` returns a single-use, TTL-bounded token
  (`RELAY_SHELL_CONFIRM_TTL`, default 120s) bound to `sha256(tool \0 policy_text)`
  and audited `action=confirm_plan` (no side effect); the caller arms it with the
  new `operation_confirm` tool then re-issues the exact same call, which executes
  and is audited `action=confirm_execute`. Adapts a plan → authorize → execute
  broker pattern; layered *after* the deny/mode check (never a bypass); the
  central gate covers every present/future Tier-3 tool with no per-wrapper
  parameter. New `src/relay_shell/broker.py` (100% covered). Tool contract 21 → 22.
- `operation_confirm` MCP tool (Tier 0) — arms a confirmation token for the
  broker above. Documented in `docs/tools.md`, the README capability tables, and
  `_INSTRUCTIONS`.
- **[ADR 0011](docs/adr/0011-windows-openssh-powershell.md) (Proposed)** — adopts
  **Windows targets over OpenSSH with PowerShell 7** as a first-class target
  class. Records that execution + SFTP already work (asyncssh passes the raw
  command to the remote's own shell — no POSIX wrapping), and that the real gap
  is a **safety** one: the tier classifier (`patterns.py`) is POSIX-only, so pwsh
  destructive cmdlets (`Remove-Item -Recurse -Force`, `Clear-Disk`,
  `Stop-Computer`, `Remove-Service`, …) under-classify as Tier 1 and escape
  `guarded`/`readonly` mode and the ADR 0009 confirmation broker. Decision: add
  pwsh-aware Tier-2/3 + priv-esc patterns (same anchoring/ReDoS discipline, POSIX
  byte-identical, `PATTERNS_VERSION` bump, paired false-positive tests) + docs as
  the first PR; `-Credential`/`-AsPlainText` redaction as a small follow-up;
  encoding/PTY reduced to documented caveats (pwsh is UTF-8 by default). No
  command/path translation layer, no new transport/tool; classification stays
  heuristic. Tracked as WIN-1 (runbook §7.1). Docs only; no code yet.
- **[ADR 0010](docs/adr/0010-rollback-verify-broker.md) (Proposed)** — design of
  record for the rollback/verify pairing (BRK-2) deferred from ADR 0009. Converts
  the vague "needs an ADR" backlog item into a concrete decision: **defer**,
  with the seven invariants any implementation must hold (chiefly: rollback and
  verify are themselves fully deny-list/tier-gated commands, never a policy-bypass
  channel; bound into the confirmation identity so a token can't execute with a
  swapped rollback; three distinct audit records; a bounded, non-recursive loop)
  and the concrete triggers — an autonomous/unattended deployment, or an operator
  ask for operation-bound remediation that survives the issuing turn — that would
  move it to Accepted. Rationale: a model in the attended case can already
  sequence verify/rollback as ordinary policy-checked, audited calls, so the
  marginal value is low until a trigger is real. Docs only; no code, no new tool,
  no audit-shape change. Indexed in `docs/adr/README.md`, `mkdocs.yml`, and
  runbook §7.1/§8.18.
- Regression coverage + operator guidance for **interactive-input classification**.
  `session_send`'s written bytes flow through the same tier scan as a one-shot
  command (via `_policy_text_session_send`), so a destructive keystroke payload
  (`rm -rf /`) is Tier 3 and refused under `guarded` — the interactive path is
  not a blind Tier-1 hole. This security-relevant invariant previously had no
  direct test; `tests/test_policy.py` now pins it (payload classification +
  guarded refusal). `docs/deployment.md` §8 documents the matching limitation:
  classification is per-call, so a payload fragmented across several
  `session_send` calls evades it like shell obfuscation evades the deny list —
  deny the spawn tools, use `readonly`, or rely on OS controls to make the
  `guarded` ceiling airtight against a live shell. Tests + docs only.

### Changed

- **Pinned dependency bump:** `mcp` 1.27.2 → 1.28.1 and `asyncssh` 2.23.1 →
  2.24.0 (`pyproject.toml` / `requirements.txt`). The living docs (README
  status line + compatibility matrix, `docs/architecture.md`) were reconciled to
  `mcp==1.28.1` / `asyncssh==2.24.0` in the same window (DOC-1); frozen ADR/older
  CHANGELOG bodies are left as-authored by convention.
- **Windows/PowerShell-7 tier classification** ([ADR 0011](docs/adr/0011-windows-openssh-powershell.md),
  WIN-1, now Accepted). `TIER3_PATTERN` / `TIER2_PATTERN` / `PRIV_ESC_PATTERN`
  gained Windows + `pwsh` alternatives so destructive operations on a Windows
  OpenSSH target classify at the right tier instead of falling through to Tier 1
  (which escaped `guarded`/`readonly` mode and the ADR 0009 confirmation broker).
  Tier 3: `Remove-Item -Recurse`/`-Force`, `Clear-Disk`, `Format-Volume`,
  `Stop-`/`Restart-Computer`, `Remove-Service`/`-LocalUser`/`-LocalGroup`,
  `Clear-EventLog`, and native `del /s`, `rd /s`, `format <drive>`, `diskpart`,
  `vssadmin delete shadows`, `bcdedit`, `cipher /w`, `reg delete`, `sc delete`,
  `wevtutil cl`. Tier 2: `Stop-`/`Set-Service`, `sc`/`net stop`,
  `Install-Module`/`-Package`, `choco`/`winget install`, firewall
  (`*-NetFirewallRule`, `netsh advfirewall`), `reg add`, `New-LocalUser`,
  `Register-ScheduledTask`, `Set-ExecutionPolicy`. Priv-esc: `runas` /
  `Start-Process -Verb RunAs`. Pure additions — **POSIX classification is
  byte-identical**; the bounded-gap rules mirror the RED-7 `{0,N}?` ReDoS ceiling
  (regression test included). `PATTERNS_VERSION` 9→10. Classification stays
  heuristic (pwsh abbreviation/aliases/pipeline forms can still evade — the deny
  list and modes remain the hard controls); `docs/deployment.md` §8b documents
  what works, the caveats, and the UTF-8/native-`.exe` and ConPTY notes. Paired
  positive/negative pattern tests in `tests/test_patterns.py`.
- **Windows/PowerShell-7 secret redaction** (ADR 0011 increment C, WIN-1).
  `credential` joined the generic keyword rule and the CLI-flag rule (covers
  `-Credential x`, `credential=x`, `"credential":"x"`), and a dedicated
  `ConvertTo-SecureString` rule collapses an inline plaintext operand
  (`ConvertTo-SecureString 'P@ss' -AsPlainText -Force`, positional / `-String` /
  after-switches) while leaving a `$var` handle or a bare switch untouched. A new
  `(?<![A-Za-z])` guard on the CLI-flag rule stops it over-scrubbing the token
  after a PowerShell `Verb-Noun` cmdlet (`Get-Credential -Message …`). The guard
  is subtractive for *every* keyword (`password`/`secret`/`token`/… as well as
  `credential`), but the only shape it stops matching is a letter glued directly
  to the dash (`foo-password …`), which is never a real flag token — a real
  secret flag is preceded by whitespace / start / `=` / a quote, and the `=`/`:`
  forms stay covered by the untouched generic keyword rule regardless. So it
  lowers false-scrub without lowering true redaction on any realistic input.
  `PATTERNS_VERSION` 10→11. Paired over/under-scrub + ReDoS-ceiling tests in
  `tests/test_redaction.py`. Positional secrets with no keyword (`net user bob
  P@ss`) remain unredactable — documented in `docs/deployment.md` §8b.
- The audit record gains one optional `action` field, written only under the
  confirmation broker (`confirm_plan` / `confirm_execute`); like
  `request_id`/`client_id` it is absent otherwise, so the default configuration's
  record is byte-identical. `server_info` gains a `confirm` block (`tier3`,
  `ttl`, live `pending` count). The `tool_calls_total` metric gains a bounded
  `confirm_required` outcome value.

### Fixed

- **AUTH-3: OAuth exchange paths now enforce token expiry atomically.**
  `exchange_authorization_code` and `exchange_refresh_token` re-validated the
  record's `client_id` as explicit defense-in-depth but did **not** re-check
  `expires_at`, leaning entirely on `load_authorization_code` /
  `load_refresh_token` having popped expired records first. That left a narrow
  gap: a code/token valid when loaded could lapse in the load→exchange window
  (or a future/alternate caller could reach exchange without load) and still
  mint a fresh token — confirmed by PoC (an expired code and an expired refresh
  token both minted access tokens at exchange). Both exchange paths now re-check
  expiry after the `client_id` check and raise `invalid_grant`, mirroring the
  existing ownership re-check and their `load_*` gates; the stale record is also
  removed. Defense-in-depth for the auth trust boundary — not exploitable in the
  normal SDK flow (which always loads first), but expiry, like client ownership,
  must gate token issuance atomically. Paired regression tests
  (`test_exchange_*_refuses_expired_*`).
- **RED-8: redaction scan-window could leak the tail of a long quoted secret.**
  The P1 scan-window optimization (`_scrub_str` redacts only the first
  `max_len + 16 KiB` of an argument, since the record keeps only `max_len`) rested
  on every redaction pattern being truncation-safe. The CLI-flag rule's
  quoted-value branches (`--password="..."` / `'...'`) were **not**: they required
  a closing quote and were length-unbounded, so a quoted secret longer than the
  scan window lost its closing quote to truncation — the quoted branch could not
  match and the greedy bare fallback stopped at the first internal space, leaking
  the value's post-space tail into the (length-bounded) audit record. Full-string
  redaction always caught it, so this was a regression introduced by P1, not a
  pre-existing pattern gap. Confirmed by PoC (a ~20 KiB `--password="a … "` value
  leaked its middle; the scrubbed record showed `--password=[REDACTED] …tail…`).
  Fixed by adding unterminated-quote fallback branches to the CLI-flag value
  (consume to end-of-line when the closing quote is absent), so a truncated or
  malformed quoted value still collapses whole; well-formed quoted values are
  byte-identical (the terminated branch is tried first). `PATTERNS_VERSION` 8→9.
  The `_scrub_str` margin rationale is corrected to state the truncation-safety
  invariant each pattern family relies on. Paired regression tests
  (`test_red8_*`) plus a linearity check confirm no ReDoS. The Authorization
  header rule was verified unaffected (its `$`-anchored branch already tolerates
  truncation). No behavior change for realistic arguments; audit posture only.
- **Idle reaper vs. in-use connection/session (concurrency).** The two
  opportunistic idle sweeps could tear down a resource that was actively in use
  but had simply not been *touched* recently, because "recently used" was
  tracked only at call entry:
  - **SSH connection pool (`sshpool.py`).** A long-lived holder — an
    `ssh_spawn` session, a port forward, or a `timeout=0` SFTP transfer —
    connects once and then drives the channel directly, never re-`connect()`ing,
    so its cache entry ages past `ssh_idle_timeout` while the holder is live.
    `_sweep_conns` then evicted and closed the connection out from under it.
    Connections now carry a `pins` count: `open_process`, `add_forward`, the
    SFTP transfers, and `run` pin their connection for the operation's lifetime
    (released in `aclose` / `close_forward` / on the operation's exit), and the
    sweep never idle-evicts a pinned entry. A *closed* connection is still purged
    regardless of pins. Pins are released in `finally`, so a failed close cannot
    leak a pin and wedge an entry alive forever. (`run` was initially left
    unpinned on the assumption that its clamped timeout stays below the idle
    window; that holds only at the default `max_timeout` (900s) < `ssh_idle_timeout`
    (1800s) — a valid config with a larger `max_timeout` or a smaller
    `ssh_idle_timeout` lets a long `ssh_exec` outlive the window and be evicted
    mid-drain, so `run` now pins like the other channel-driving operations.)
  - **Session registry (`sessions.py`).** `recv` refreshed `last_used` only on
    entry, so a long poll whose `timeout` exceeds the registry idle timeout let
    the session age into "idle" *while a client was blocked waiting on it*; a
    concurrent `_sweep` (fired by `list`) then reaped the session out from under
    the waiter. `recv` now counts live waiters (`_waiters`, refreshed on exit)
    and the sweep skips any session with `_waiters > 0`.
- 2026-07-15 adversarial + performance pass
  ([`audit/2026-07-15-adversarial-engagement.md`](audit/2026-07-15-adversarial-engagement.md)):
  - **RED-6a / P1 (ReDoS + hot path):** redaction no longer runs the regex table
    over the full untruncated argument — `_scrub_str` bounds the scan to
    `max_len + 16 KiB` (the record only keeps `max_len` chars, so nothing that
    could be redacted is dropped), taking a 1–4 MB argument from superlinear to
    a constant ~12 ms. The RED-6 value matcher is a linear char-class run, not an
    O(n²) lookahead. `TIER3_PATTERN`'s new `rm` long-option alternative is
    bounded (`{0,16}`) so `classify` stays linear on `rm rm rm …`.
  - **POL-2 (RED-7):** `TIER3_PATTERN` now catches non-obfuscated `rm` long
    options (`rm --recursive --force`, `--no-preserve-root`) that were
    under-classified below Tier 3 (permitted in `guarded`, skipped the broker).

### Security

- Adds deliberate, audited friction to irreversible operations without removing
  capability (ADR 0002 posture unchanged): an irreversible command can no longer
  run as an unbroken continuation of a single request when the broker is on,
  raising the bar against single-turn persuasion and improving forensics. The
  raw confirmation token is never written to the audit log (only a fingerprint).
- 2026-07-15 adversarial pass — redaction/policy/broker hardening (all
  compensating-control gaps, no posture change):
  - **RED-6 (HIGH):** JSON-quoted-key secrets (`"password": "x"`,
    `"AWS_SECRET_ACCESS_KEY": "x"`) were written **verbatim** to the audit log —
    the keyword rules were not quote-tolerant like the `Authorization` rule.
    Now redacted (`PATTERNS_VERSION` 7→8). `env_json` and JSON in
    `command`/`stdin` were the leak vectors; the AWS secret had no fallback.
  - **SSH-4:** `RELAY_SHELL_POLICY_DENY` now gates the destination host for
    `ssh_exec`/`ssh_spawn`/`ssh_fanout`/`ssh_check` (canonical-IP widened), not
    just the transfer/scan tools — the documented host-block no longer silently
    fails for the tools that grant remote execution.
  - **BRK-3:** the Tier-3 confirmation binding now includes the SSH identity
    (`user`/`port`/`key_path`, added to the audit_args), closing a
    confirm-as-readonly / execute-as-root confused-deputy and surfacing the
    credential in the `confirm_plan` record (ADR 0009 follow-up).

## [0.2.0] - 2026-06-21

### Added

- `docs/auth.md` — an authentication-lifecycle guide for the OAuth 2.1 layer:
  how a client registers (DCR), authorizes with PKCE, obtains tokens, and
  **stays authenticated via refresh-token rotation** (1 h access / rolling
  30 d refresh), plus lazy expiry, restart persistence, the re-auth ceiling,
  revocation, and single-client lockdown. States prominently that auth is
  **opt-in and off by default** (`RELAY_SHELL_AUTH_ENABLED=false`, HTTP
  transport only) — a fresh install never stands up an (un)authenticated
  listener implicitly. Cross-linked from the README OAuth bullet,
  `SECURITY.md`, and `deployment.md` §5; inventory entry added at runbook
  §8.22. Docs only.
- CI secret scanning via `.github/workflows/gitleaks.yml` (audit pass finding
  TOOL-3). Runs on push to `main`, PRs, and a daily schedule. Self-contained
  and supply-chain careful: a pinned gitleaks (8.30.1) is installed by
  discovering the exact release asset from the release's own checksums file
  and verifying the tarball before extracting — no hardcoded checksum, no
  third-party action or license endpoint; `permissions: contents: read`;
  `gitleaks detect -c .gitleaks.toml` fails the job on any finding. Making it
  a required check is a repo-owner branch-protection decision.
- `.gitleaks.toml` allowlist for the repository's synthetic secret fixtures
  (audit pass finding TOOL-1). This project is a redaction tool and ships fake
  secret-shaped values in `tests/`, the runbook redaction sample, and the
  audit evidence; the config (extending the default ruleset) allowlists only
  those documented locations so the `gitleaks` job above (and any local
  `gitleaks detect -c .gitleaks.toml`) is not drowned in known fixtures.
  `src/` is not allowlisted, so a real secret committed there still trips.
- Seccomp-notify follow-ups (`SECCOMP_FILTER_VERSION` 2; closes runbook
  §7.5 B-024 and B-026, recorded in
  [ADR 0006](docs/adr/0006-seccomp-notify-audit-channel.md) §"Follow-ups
  landed 2026-06-09"):
  - `prctl` joined the notified set, gated on privilege-relevant `option`
    values (`PR_SET_DUMPABLE`, `PR_SET_KEEPCAPS`, `PR_SET_SECCOMP`,
    `PR_CAPBSET_DROP`, `PR_SET_SECUREBITS`, `PR_SET_NO_NEW_PRIVS`,
    `PR_CAP_AMBIENT`) via a new eq-any BPF argument predicate, so
    high-volume benign options (`PR_SET_NAME`, glibc's `PR_SET_VMA`) never
    trap. Paired positive / near-miss tests run portably through a small
    classic-BPF interpreter in `tests/test_seccomp.py` (near-misses include
    the numerically-adjacent `GET` twins), plus a `seccomp`-marked live
    test; option values validated against a live host's `<linux/prctl.h>`.
  - The channel now covers local PTY sessions: `shell_spawn` children get
    the same filter, the session transport adopts the monitor for the
    session's lifetime (released in `aclose()`, on the failure path too),
    events keep the spawning call's `request_id`, and
    `RELAY_SHELL_SECCOMP_NOTIFY_CAP` bounds events per session. The
    "SSH-local half" deferred from B-021 was resolved as vacuous:
    `asyncssh` runs in-process and `sshpool` spawns no local child, so
    there is nothing local to observe on that path. The off path stays
    byte-identical; the audit-record shape is unchanged.
- Syscall-level audit channel (opt-in), implementing
  [ADR 0006](docs/adr/0006-seccomp-notify-audit-channel.md) (now Accepted).
  `RELAY_SHELL_SECCOMP_NOTIFY=true` installs a seccomp-bpf **user-notify**
  filter (`SECCOMP_RET_USER_NOTIF` + `SECCOMP_USER_NOTIF_FLAG_CONTINUE`) on
  locally-spawned children (`shell_exec` / `shell_script` / `ssh_keyscan`)
  and appends one additive `syscall_notify` audit line per observed syscall:
  `execve`, `execveat`, `ptrace`, `mount`, `umount2`, `unshare`, `setns`,
  `chroot`, `pivot_root`, the `set[re|res]?[ug]id` family, and `open`/`openat`
  gated on a write/create flag. It **never blocks** a syscall — the supervisor
  always answers CONTINUE — so ADR 0002's no-sandbox posture is preserved.
  The channel activates **only** when the process holds `CAP_SYS_ADMIN` and so
  installs the filter *without* latching `no_new_privs`: set-uid/`sudo`
  behaviour in audited children is unchanged. Linux / `x86_64` / kernel ≥ 5.5;
  anywhere else it cleanly no-ops and `server_info.seccomp` reports
  `supported=false` with a `reason`. `RELAY_SHELL_SECCOMP_NOTIFY_CAP`
  (default 256) bounds the per-call event volume — beyond it, one
  `syscall_notify_overflow` line is written and emission stops while the
  child still runs to completion. The events ride the same JSONL stream
  (and the ADR 0007 hash chain) as tool-call records, carry only raw scalar
  register arguments (no buffer dereference), and the per-call record stays
  byte-identical, so existing log shippers keep working. Two bounded
  `/metrics` counters added: `relay_shell_seccomp_notify_events_total{syscall}`
  and `relay_shell_seccomp_notify_overflow_total`. Implemented in pure
  `ctypes` — **no new runtime dependency**; default off keeps the spawn path
  byte-identical. The 21-tool contract is unchanged (this is an audit event,
  not a tool). Tests in `tests/test_seccomp.py` (portable BPF/parse/dispatch
  unit tests + `seccomp`-marked end-to-end tests that auto-skip without
  `CAP_SYS_ADMIN`), plus `tests/test_audit.py`, `tests/test_config.py`, and
  `tests/test_metrics.py`. Closes runbook §7.5 B-021. `prctl` option-filtering,
  `aarch64`, and PTY/SSH-local coverage are recorded follow-ups (runbook §7.5).
- `ssh_upload` / `ssh_download` gain an explicit `timeout=` parameter (clamped
  to the server max), mirroring `ssh_exec`. A hung SFTP transfer was previously
  bounded only by the connection-level keepalive; the per-call cap is threaded
  through `SshPool.sftp_put` / `sftp_get` via `asyncio.wait_for` and a
  timed-out transfer returns a `[TIMEOUT after Ns]` string. `0` (the default)
  disables the per-call cap, so existing callers are unaffected. The clamped
  value is recorded in `audit_args`. Wiring tests in
  `tests/test_sshpool_unit.py` assert the cap fires (put + get) and that
  `timeout=0` completes. Closes runbook §7.1 F-6.
- Tamper-evident audit log (opt-in). `RELAY_SHELL_AUDIT_CHAIN=true`
  (requires `RELAY_SHELL_AUDIT_FORMAT=jsonl`) appends a per-record hash
  chain — `seq`, the previous record's `prev` hash, and a `chain` hash
  over the canonical record body — so an edit, insertion, reorder, or
  interior deletion of the on-disk log is detectable by recomputation,
  including from a shipped-off-host copy. `--verify-audit` is fail-closed: a
  missing / empty log or a head-truncated chain (non-genesis start) exits 2
  by default (`--segment` accepts a rotation segment); tail-truncation and
  cross-file durability remain the off-host shipper's job, since a single
  file cannot prove its own newest record is the true end. The chain resumes across
  restarts and rotation while the process runs; a rotation immediately
  followed by a restart re-anchors at genesis (a visible seam, not a silent
  gap). Verify with `relay-shell --verify-audit [--audit-path PATH]
  [--segment] [--json]` (fail-closed: exit 0 only for a clean genesis chain;
  exit 2 for missing / empty / broken / head-truncated), mirroring
  `--check-config` / `--verify-deploy`; it is a CLI verb, not an MCP tool, so
  the 21-tool contract is unchanged. `server_info.audit` now also reports
  `format` and `chain`. Default off keeps the record byte-identical to prior
  releases. See [ADR 0007](docs/adr/0007-audit-hash-chain.md). Tests in
  `tests/test_audit.py` (chain emit/resume + `verify_chain` tamper /
  head-truncation / tail-truncation cases), `tests/test_config.py` (the
  `jsonl`-required validator), and `tests/test_main.py` (the fail-closed CLI, incl.
  `--segment` / missing / unchained). Closes runbook §7.5 B-023.
- `RELAY_SHELL_SSH_IDLE_TIMEOUT` (default 1800s) drops a cached SSH
  connection that has not been used for that many seconds the next
  time `SshPool.connect()` is consulted. Mirrors the shape of
  `SessionRegistry._sweep`: opportunistic sweeping on every connect,
  no always-on background task. A value of `0` disables idle eviction
  (closed connections are still purged on the next sweep so a
  re-connect attempt does not return a dead handle). Long-running
  deployments that fan out across a large host inventory should leave
  the reaper on so the pool does not accumulate idle handles to hosts
  it will not contact again. `server_info.ssh` now reports
  `connect_timeout`, `keepalive`, and `idle_timeout` alongside the
  existing `known_hosts_default` / `inventory_hosts` / `ssh_config`
  fields. Closes runbook §5.1 C-001.
- Property-based tests for `truncate` (UTF-8 boundary safety, prefix
  invariant, marker presence) live in `tests/test_util.py` next to
  the hand-picked cases; ~300 examples per property keeps the default
  `pytest` run under a second. Closes runbook §5.3 T-005.
- Regression tests pinning the `[session ... ended]` and
  `[session ... ended, exit=N]` marker shape that closed sessions
  return via `session_recv`. Client renderers grep for these markers;
  the tests freeze both branches so a future refactor cannot silently
  change either string. Closes runbook §5.3 T-003.
- Fault-injection test for `close_forward()` when the underlying
  listener's `close()` / `wait_closed()` raise: the pool's
  `contextlib.suppress(Exception)` swallows the failure and the tool
  still returns the structured `closed forward {fid}` message and
  drops the handle from the registry. Closes runbook §5.3 T-004.
- Drift-prevention tests asserting the registered tool set equals the
  set documented in `docs/tools.md`, the README capability tables,
  and the `_INSTRUCTIONS` string at the bottom of `server.py`. A
  missed update on any of the four fails a PR rather than ships
  silently. Closes runbook §5.1 C-002 / C-004.
- `.github/CODEOWNERS` routes review on trust-boundary paths
  (`audit.py`, `redaction.py`, `policy.py`, `patterns.py`, `server.py`,
  `verifier.py`, `metrics.py`, `auth/`), deployment artifacts
  (`deploy/install*.sh`, `Caddyfile`, `systemd/`), and CI/governance
  manifests to `@rmednitzer`. Advisory until paired with branch
  protection requiring CODEOWNERS review (follow-up).
- MCP resource reads (`relay-shell://inventory*`, `ssh-config`) now
  tick the `relay_shell_tool_calls_total` Prometheus counter with
  `tool=resource:<name>`, `tier=0`, `mode=<policy-mode>`,
  `outcome=ok`. Resource cardinality is bounded by the three
  registered URIs, so the counter stays low-cardinality; a flood of
  resource reads is now visible on `/metrics` instead of being
  audit-only. (Phase-2 F-13)

### Changed

- Documentation consistency sweep (all living `.md` + comments) after the
  2026-06-21 backlog run; docs only, no code/behavior change:
  - **B-005 reconciliation**: runbook §4.7 said "PyPI publish automation
    (B-005) is still open", contradicting §6.6 and the `[0.1.0]` "Closes B-005"
    entry — the `release.yml` OIDC trusted-publishing pipeline has existed since
    0.1.0. §4.7 now points to §6.6; the only remaining operator action is the
    one-time PyPI trusted-publisher claim (documented in §6.6).
  - `docs/deployment.md`: the §4 edge security-header list now includes
    `Content-Security-Policy` (EDGE-2); the §4a installer note records the
    `/etc/relay-shell` `0750` hardening (DEP-2) and the
    `RELAY_SHELL_EDGE_CADDY_GPG_FPR` key-pin (DEP-1).
  - `.github/PULL_REQUEST_TEMPLATE.md` + `CONTRIBUTING.md`: the
    security-sensitive-diff trigger list now matches runbook §3.3 (adds
    `patterns.py`, `metrics.py`, `seccomp.py`), and the PR-template CI checklist
    matches §3.1 (adds `pip-audit`, `gitleaks`).
  - runbook §2.6 limits snippet adds `RELAY_SHELL_MAX_FORWARDS` (the SSH-3
    cap, reported by `server_info`). Verified the rest is current: tool count
    21, `PATTERNS_VERSION` 7, `mcp==1.27.2`, ADR next-free 0009, the new
    redaction shapes and `docs/auth.md` cross-links. Frozen records
    (`audit/*.md`, ADR bodies, released CHANGELOG entries) left as authored.
- Validation pass (2026-06-21) recorded in
  [ADR 0005](docs/adr/0005-codebase-validation.md): re-ran the steps 1-4
  upstream-surface + behavior checks on the pinned `mcp==1.27.2` /
  `asyncssh==2.23.1` — `ruff` / `ruff format` / `mypy --strict` clean,
  `pytest` 342 passed (+13 fuzz), `coverage` 93% (floor 90%), 21 tools /
  3 resources / 1 prompt, audit-record schema and output-hash-only invariant
  intact. One documentation-drift finding (DOC-1): `docs/runbook.md` §8.18
  named the ADR next-free-number marker as "0008" while `docs/adr/README.md`
  has read "0009" since ADR 0008 landed; corrected §8.18 to match. Docs only.
- Backlog reconciliation: the canonical backlog (`docs/runbook.md` §7) now
  records the 2026-06-12 audit-pass closures where they belong — §7.2 gains
  the QUAL-1/REL-1 notes, §7.5 gains SEC-1, TOOL-1+TOOL-3 (which also closes
  the 2026-06-01 pack's deferred P1-2 gitleaks CI gate), SEC-2, and the
  F-G2-verified status note; §8 gains a per-file entry (§8.21) for
  `BACKLOG.md`. In `BACKLOG.md`, TOOL-2 (ruff pin skew) is closed as
  accepted-as-designed with evidence that Renovate manages both pinned
  locations (`renovate.json5` pre-commit manager + pip_requirements group;
  PRs #83/#84/#85), leaving no open in-repo deferral. Docs only.
- Tests: the four HTTP `/metrics` tests no longer use `starlette.testclient`
  (audit pass finding REL-1). That client warned `StarletteDeprecationWarning:
  ... install httpx2`; the tests now drive the in-process app through httpx's
  own `ASGITransport` (the already-pinned httpx, no httpx2 needed), which
  returns the identical response with no warning. The suite goes from one
  warning to zero, and `pytest -W error::DeprecationWarning` passes on that
  module. Test-only; no runtime or dependency change.
- Documentation: reconciled the `mcp` pin drift (the SDK moved
  1.27.1 → 1.27.2 in PR #66 but the living docs still named 1.27.1). The
  README status line + compatibility matrix and `docs/architecture.md` now
  read `mcp==1.27.2` (and `asyncssh` tested at 2.23.1); ADR 0001 gained a
  pin-movement Consequences line and ADR 0005 a 2026-06-12 validation
  outcome, closing the runbook §8.9 follow-through. Recorded as a full
  audit / validation pass under `audit/` (inventory, baseline, findings
  register, final report). No code, policy, redaction, or audit-record
  behavior changed.


- `server.py` admission-probe consolidation (closes runbook §5.2 R-002 and
  R-003, no behavior change): every tool with a non-empty policy surface
  now builds its `policy_text` through exactly one module-level
  `_policy_text_<tool>` function, so the "everything the executor sees,
  the policy sees" contract is greppable per tool and pinned by
  `tests/test_tool_wrappers.py`; `shell_spawn` / `ssh_spawn` register
  their transports through one shared `Relay.register_session` path
  (which also closes the spawn-leak fixed below).
- Documentation-consistency pass (runbook §8): added a "change a
  redaction/tier pattern" row to the `CONTRIBUTING.md` documentation-
  moves-with-code table (bump `PATTERNS_VERSION`, paired tests in
  `tests/test_patterns.py`); refreshed the ADR-index subject for ADR
  0005 in `docs/adr/README.md` to name both the 2026-05-24 and
  2026-05-31 validation passes; generalized the runbook §8.12a
  maintenance note so it stays self-maintaining across future passes;
  and aligned `CLAUDE.md`'s trusted-reference list with `AGENTS.md` by
  adding the OWASP Secrets Management Cheat Sheet (the canonical source
  behind the redaction control). Also fixed a pre-existing duplicate
  `### 6.4` heading in the runbook (the release recipe was renumbered to
  §6.6) so the §6.4 cross-references resolve unambiguously. No code or
  behavior change.
- Documentation-consistency follow-up (runbook §8): corrected a stale
  `fail_under=85` inline comment in the §4.3 coverage recipe to `90`
  (the floor moved to 90 in B-022 and the §4.3 header already read 90;
  only the recipe comment lagged), and added a runbook §8.20 inventory
  entry for the `audit/<date>-engagement.md` assurance packs.
  `audit/2026-05-27-engagement.md` had landed in #60 without the
  "a new `.md` file gets a §8 entry" cross-reference that
  `CONTRIBUTING.md` requires; §8.20 now records the frozen-record
  convention and how the packs relate to ADR 0005 validation passes.
  No code or behavior change.
- `Relay.connect_kwargs` accepts an optional `connect_timeout` keyword;
  the `ssh_check` and `ssh_fanout` wrappers no longer hand-roll the
  dict literal to inject the probe-level timeout. Zero / negative
  overlays are dropped so `SshPool.connect` falls back to
  `settings.ssh_connect_timeout` (the historical default). Closes
  runbook §5.1 C-003.
- `_INSTRUCTIONS` (the FastMCP server hint string) spells out
  `ssh_forward_list` / `ssh_forward_close` instead of the
  `ssh_forward(/list/close)` shorthand, so the C-004 drift-prevention
  test can see every registered tool by name. The protocol-level
  overview is otherwise unchanged.
- `Inventory` constructor parameter renamed from `ssh_config_path` to
  `ssh_config` so the field name matches `Settings.ssh_config` it is
  fed from. The `ssh_config_file` property (resolved-iff-exists) is
  unchanged in semantics and gained a docstring distinguishing the
  two views. Closes runbook §5.1 C-005.
- `build_server(settings)` attaches the constructed `Relay` to the
  returned `FastMCP` as `mcp.relay`. `__main__._check_config` now
  reads the audit-degraded flag from there instead of constructing a
  second `Relay` (which previously double-opened the audit file and
  double-loaded the inventory); the graceful-shutdown path in `main()`
  reads from the same attribute.

### Fixed

- A `shell_spawn` / `ssh_spawn` whose registry admission failed (most
  commonly the `RELAY_SHELL_MAX_SESSIONS` limit) leaked the already-spawned
  child: the tool returned its bounded error string while the local PTY
  process or remote SSH process kept running unsupervised, invisible to
  `session_list` and exempt from idle reaping. The shared
  `Relay.register_session` path now closes the transport (reaping the
  child and releasing any adopted seccomp monitor) before the error
  propagates. Regression test in `tests/test_sessions.py`.
- A failed local PTY spawn (e.g. a nonexistent binary) leaked the PTY
  master file descriptor: `LocalPtyTransport.spawn` closed only the slave
  end when `create_subprocess_exec` raised. Both ends are now released on
  the failure path; pinned by an fd-count regression test.
- `SshPool.connect` is now single-flight on the cache key: two
  concurrent callers for the same `user@host:port` await one
  underlying `asyncssh.connect` instead of dialling twice and
  silently leaking the losing connection. The in-flight future is
  cleared on success and on failure (including cancellation) so a
  retry after a transient error re-dials cleanly. Regression tests in
  `tests/test_sshpool_unit.py`.
- `SshPool.run` terminates the remote process on `TimeoutError` and
  bounds `proc.wait_closed()` with its own 5-second deadline (2s on
  the post-terminate cleanup). Previously a timeout left the remote
  `create_process` parked on the SSH connection until the connection
  itself died, and `wait_closed()` was unbounded.
- `FileOAuthProvider` now serializes every read-modify-write against
  `clients.json` / `codes.json` / `tokens.json` with an
  `asyncio.Lock`. Concurrent HTTP-transport register-client, token
  issuance, refresh rotation, and revoke no longer lost-update each
  other. The atomic `tmp+replace` in `_Store.save` already covered
  disk consistency for one writer; the lock closes cross-coroutine
  consistency. Regression test in `tests/test_oauth.py`.
- `__main__.main()` runs `relay.sessions.shutdown()` and
  `relay.ssh.close_all()` in a `finally` block after the transport
  exits. Long-running PTY sessions and SSH forwards are now reaped on
  `SIGTERM`/`KeyboardInterrupt` instead of relying on GC / process
  exit.
- `AuditLogger.__init__` closes the prior `WatchedFileHandler` before
  removing it from the process-global `relay_shell.audit` logger.
  Each re-init (`--check-config`, multi-AuditLogger tests) used to
  leak one open fd until the next GC pass. Regression test in
  `tests/test_audit.py`.
- `sessions.py` module docstring corrected: the lost-wakeup invariant
  is enforced by the single-threaded asyncio event loop, not by
  ``_sink`` acquiring the buffer lock (it never did). Documents the
  actual property and the condition under which it would no longer
  hold (reader moved off the event loop). (Phase-2 F-10)
- `verifier.verify_pair` now reads templates and installed files with
  explicit `encoding="utf-8"` and returns a structured `Finding`
  (status `MISSING`, detail `could not read: <err>`) if `read_text`
  raises after `is_file()` returned True. Closes a TOCTOU
  permission-denied window where `verify_deploy`'s "never raises"
  contract would have been violated. Regression test in
  `tests/test_verifier.py`. (Phase-2 F-14, F-R1)

### Security

- IP-encoding deny bypass closed on the transfer/forward tools too (SSRF-2,
  2026-06-21 backlog) — the follow-up to SSRF-1. A shared
  `_with_canonical_ips` helper (SSRF-1's `ssh_keyscan` path now delegates to it)
  is applied to the `ssh_upload`/`ssh_download` destination `host` and the
  `ssh_forward` `L:/R:` destination host, so an IP-based `RELAY_SHELL_POLICY_DENY`
  catches a decimal/hex/octal/IPv4-mapped destination on those tools, not only
  on `ssh_keyscan`. Still no DNS in the policy path (hostname/rebinding targets
  need an egress firewall). Additive to the probe; tests in
  `tests/test_tool_wrappers.py`.
- SBOM build-provenance attestation (CI-3, 2026-06-21 backlog). The `sbom`
  workflow now emits a Sigstore-signed in-toto build-provenance attestation for
  each generated SBOM (`.cdx.json` / `.cdx.xml`) via SHA-pinned
  `actions/attest-build-provenance` (`id-token: write` + `attestations: write`),
  mirroring `release.yml`'s wheel attestation. A consumer can verify an SBOM is
  the genuine output of this repo's CI — `gh attestation verify <file> --repo
  rmednitzer/relay-shell` — rather than a swapped artifact. actionlint clean; no
  change to the SBOM contents.
- Deploy / edge hardening follow-ups (2026-06-21 backlog):
  - **DEP-1**: `install-edge.sh` no longer trusts the Caddy apt repo signing
    key trust-on-first-use. It dearmors the fetched key to a temp file, logs
    the fingerprint, and — if `RELAY_SHELL_EDGE_CADDY_GPG_FPR` is set — fails
    closed unless it matches before apt trusts the key. No default fingerprint
    is shipped (Caddy/cloudsmith publish no canonical one to verify against), so
    the operator pins the value confirmed at caddyserver.com/docs/install;
    unset keeps the prior behavior but warns. (`deployment.md` env-var table
    updated.)
  - **DEP-2**: both installers create `/etc/relay-shell` as `0750
    root:relay-shell` instead of a world-listable `0755`; the edge installer
    falls back to `0750 root:root` on an edge-only host. systemd reads the
    EnvironmentFiles as root, so the service is unaffected.
  - **EDGE-1**: documented (in the Caddyfile) why `/authorize` and
    `/.well-known/*` are reachable before the CIDR `@blocked` rule — the browser
    OAuth redirect + RFC 8414 discovery need it, `/authorize` still requires a
    client + PKCE, and tool traffic / `/token` stay CIDR-gated — plus how to
    CIDR-gate them for a machine-only deployment.
  - **EDGE-2**: the edge Caddyfile now sets
    `Content-Security-Policy "default-src 'self'; frame-ancestors 'none';
    base-uri 'none'"` on its only HTML surface (the `/authorize` page); inert
    for JSON tool/token responses.

  Shell changes are shellcheck-clean; drift guards added in
  `tests/test_verifier.py` (CSP present, `/etc/relay-shell` not `0755`, the
  fingerprint-pin mechanism present).
- Config + audit hardening follow-ups (2026-06-21 backlog; no behavior change
  for valid configs):
  - **CFG-1**: every resource limit now carries an explicit `le=` upper cap —
    `max_output` (16 MiB), `max_output_hard` (128 MiB), `default_timeout` /
    `max_timeout` / `session_idle_timeout` (24 h), `session_buffer_bytes`
    (16 MiB). An absurd env value (e.g. a 1 TB output cap) is now rejected at
    load instead of producing a clamp that never bites — a self-inflicted
    memory/DoS footgun. The caps are far above any real config.
  - **OBS-1**: `AuditLogger` flags `degraded=True` (with a reason) when the
    audit sink is not a regular file (`RELAY_SHELL_AUDIT_PATH=/dev/null`, a
    device, a FIFO). Such a sink opens and accepts writes but stores nothing
    durable; the `relay_shell_audit_degraded` gauge and `server_info.audit` now
    surface "audit goes nowhere" instead of reporting a healthy trail. The sink
    still points where the operator configured it.
  - **FMT-2**: the CEF formatter's header fields now pass through a dedicated
    `_cef_header_escape` (escapes `\` and the `|` separator, not `=`). The
    fields are constants, so the output is byte-identical (pinned by
    `test_audit_cef_format`); the escape is structural insurance against a
    future dynamic header field splitting a record.

  Tests: `test_limit_upper_bounds_reject_absurd_values` (`tests/test_config.py`),
  `test_audit_degrades_on_non_regular_sink` +
  `test_cef_header_escape_neutralizes_pipe_and_backslash` (`tests/test_audit.py`).
- Redaction coverage + robustness follow-ups to the 2026-06-21 adversarial pass
  (`BACKLOG.md`; `PATTERNS_VERSION` 6→7; additive — audit-record shape
  unchanged):
  - **RED-3**: new secret shapes the prior set missed. Structure-preserving
    prefixes for AWS `*_SECRET_ACCESS_KEY=` (the `secret` keyword is mid-name so
    the generic `secret=` rule never fired — anchored on the full
    `secret_access_key` phrase for false-positive control), Azure
    connection-string `AccountKey=` / `SharedAccessKey=`, and Azure SAS
    `?…&sig=` (anchored on a `?`/`&` boundary + 20-char floor so `design=` /
    short `sig=` are left alone); plus a whole-match for Slack incoming-webhook
    URLs (`https://hooks.slack.com/services/…`, distinct from the `xox*` token
    rule). GCP service-account creds needed no new rule — their only secret is
    the `private_key` PEM block, already collapsed by the PEM rule (it matches a
    JSON-embedded block with escaped `\n` too).
  - **RED-4**: a `bytes` audit argument used to fall through `_scrub`
    unredacted; it is now decoded (utf-8, `errors="replace"`, never raises) and
    scrubbed like a string, so a future caller cannot smuggle a secret past
    redaction as raw bytes.
  - **RED-5**: `_scrub` now redacts dict **keys** as well as values — a nested,
    caller-supplied dict (e.g. a parsed JSON body) could carry a secret in a
    key, not only a value.

  `redaction.py` docstring and `SECURITY.md` updated to list the new shapes.
  Paired over/under-scrub tests in `tests/test_redaction.py` (each new shape
  has a negative that must NOT redact); the `redact` idempotency / no-leak fuzz
  invariants still pass.
- OAuth single-client lockdown can no longer be bypassed by re-registering the
  existing client (AUTH-2, adversarial pass). The lockdown guard previously
  refused only a *new* `client_id` (`cid not in clients`), so an attacker who
  learned the existing `client_id` and reached the (CIDR-allowed) registration
  endpoint could re-register it and overwrite its `redirect_uri`, steering the
  next authorization code to an attacker URL. `register_client` now refuses any
  registration that would create *or modify* a client while locked down
  (`clients.get(cid) != incoming`); a byte-identical re-registration stays a
  harmless no-op, so a client that re-runs DCR with the same metadata is not
  broken. With lockdown off, client updates still work. Tests in
  `tests/test_oauth.py` (`..._refuses_redirect_uri_overwrite`,
  `..._allows_identical_reregistration`, `test_non_lockdown_still_allows_client_update`).
- `ssh_keyscan` deny gate no longer dodged by IP-encoding (SSRF-1, adversarial
  pass). `RELAY_SHELL_POLICY_DENY` matches probe *text*, so a caller could spell
  a denied address another way the OS resolver still accepts — decimal
  (`2130706433`), hex (`0x7f000001`), octal (`0177.0.0.1`), dotted-short
  (`127.1`), or IPv4-mapped IPv6 (`::ffff:127.0.0.1`). The keyscan policy probe
  now appends the canonical dotted/colon form of any **literal** IP in the
  target list (`_canonical_ips` / `_augment_probe_with_ips`, via `inet_aton` +
  `ipaddress`), so an IP-based deny catches every spelling of the same address.
  No DNS is resolved in the policy path (it would block the event loop and a
  rebinding answer can differ from the dialled one), so hostname/DNS targets
  still need an egress firewall — documented in `docs/deployment.md`. The change
  is purely additive to the probe (a canonical form is appended only when it
  differs from what the caller wrote); plain literals and hostnames are
  untouched. Tests in `tests/test_ssh_keyscan_tool.py`. The same normalization
  for the other host-bearing probes (`ssh_upload`/`ssh_download`/`ssh_forward`)
  is tracked as SSRF-2 in `BACKLOG.md`.
- SSH-surface hardening — bounds + auditability follow-ups to the 2026-06-21
  adversarial pass (`BACKLOG.md`; no posture change, capability preserved):
  - **SSH-1**: the five SSH tools (`ssh_exec` / `ssh_spawn` / `ssh_upload` /
    `ssh_download` / `ssh_forward`) now record the effective per-call host-key
    verification mode in their audit args (`known_hosts` =
    the call's value, else the server default), so a per-call `known_hosts=
    "ignore"` MITM downgrade is visible in the audit trail instead of silent.
  - **SSH-2**: `ssh_check` gained a per-call host cap (100, bounded error like
    `ssh_fanout`) and runs its probes with bounded concurrency (8) instead of
    strictly sequentially, so a large/inventory-wide list cannot turn one call
    into a long-blocking sweep. Output order is unchanged.
  - **SSH-3**: active SSH port forwards are now capped by
    `RELAY_SHELL_MAX_FORWARDS` (default 64, mirroring `RELAY_SHELL_MAX_SESSIONS`).
    `SshPool.add_forward` pre-checks before dialling and re-checks under the lock
    — closing the just-opened listener on a lost race — so the cap is never
    exceeded and a refused forward leaks nothing. A new `ForwardError` returns a
    bounded message; `server_info.config` reports `max_forwards`.

  Tests: `test_ssh_tools_record_known_hosts_in_audit`,
  `test_ssh_check_caps_host_count` (`tests/test_tool_wrappers.py`), and
  `test_add_forward_enforces_cap` (`tests/test_sshpool_unit.py`). Audit-record
  shape is otherwise unchanged (the new `known_hosts` arg is additive).
- Adversarial (red-team) audit pass (2026-06-21) —
  `audit/2026-06-21-adversarial-engagement.md`; full register in `BACKLOG.md`
  (2026-06-21 adversarial section). A systemic Python `\b` word-boundary bug (it
  fires only at a word↔non-word boundary, so it never matched when the adjacent
  token char was preceded by another word char incl. `_`) independently broke
  **two** trust-boundary controls and was fixed in both:
  - **RED-1 (HIGH)**: compound `*_PASSWORD=` / `*_SECRET=` / `*_TOKEN=` secret
    values were written to the audit log verbatim because the `key=value`
    redaction prefix led with `\b` and the keyword was preceded by `_`. Dropped
    the `\b`; the trailing `\s*[:=]\s*\S+` still gates it to assignment shapes
    (no over-match on plain words). No FP on `description=` / `--color=auto` /
    `count=`.
  - **POL-1 (MED)**: `TIER2_PATTERN` / `TIER3_PATTERN` opened with `\b(`, so
    every alternative starting with a non-word char was dead code — `> /dev/sda`
    (disk wipe via redirect), the fork bomb `:(){ :|:& };:`, and `> /etc/passwd`
    classified **Tier 1** and were admitted in `guarded` mode. Anchor switched
    to `(?<![\w])(` so they fire at shell-token starts; the existing controls
    (`rm -rf`, `dd of=/dev/sda`) are unchanged and there are no new false
    denials (`> /dev/null`, `charm`).

  `PATTERNS_VERSION` 5→6. Also fixed **AUTH-1 (HIGH)** — OAuth token-type
  confusion: a refresh token presented as `Authorization: Bearer refresh:<tok>`
  authenticated as a full access token for the refresh TTL; `load_access_token`
  now rejects any bearer string carrying the `refresh:` key prefix before the
  store lookup. And **RED-2 (MED)** — the PEM private-key matcher's `.*?` drove
  O(n²) backtracking on an argument carrying many unterminated `BEGIN` markers
  (ReDoS on the synchronous audit path); the body is now length-bounded
  (`[\s\S]{0,8192}?`) and still matches a real key block (6400-marker input
  7.6s → ~1.0s). Two doc overclaims corrected: **DOC-1** (`SECURITY.md` —
  state the hash chain is keyless and the off-host copy, not `--verify-audit`,
  defends against a write-capable attacker) and **DOC-2** (`docs/deployment.md`
  — the deny list is defence-in-depth over a `"<tool> <command>"` probe, not an
  absolute prohibition, and a regex over that text is shell-obfuscation /
  encoding-evadable). Paired regression tests in `tests/test_patterns.py` and
  `tests/test_oauth.py`; the `redact` idempotency / no-leak fuzz still passes.
  No P0/critical, no remote-unauthenticated RCE, no auth-bypass-without-a-secret;
  the remaining MEDIUM/LOW hardening, auditability, DoS-footgun, and deploy
  items are deferred in `BACKLOG.md`. Additive — the audit-record shape is
  unchanged.
- OAuth token-store directory is now created `0o700` and the provider **fails
  closed** if its state dir remains group/other-accessible, rather than relying
  on a best-effort `chmod` (audit finding SEC-8). The secret files were already
  `0o600`; this closes the directory-exposure residual without rejecting a
  correctly-`0o700` dir owned by another uid (which we cannot `chmod`). Test
  `test_state_dir_permission_enforcement`.
- 2026-06-21 audit-pass P2/P3 follow-ups (`BACKLOG.md` 2026-06-21 section; no
  P0/P1). OAuth: **SEC-6** `load_refresh_token` now holds the per-provider lock
  so a concurrent revoke cannot surface a spurious `invalid_grant`; **SEC-7**
  the RFC 8707 `resource` indicator is forwarded into the SDK `AuthorizationCode`
  (was stored at authorize() then dropped). CI / supply chain: **CI-1**
  `release.yml` drops an unused `persist-credentials: true`; **CI-2** `sbom.yml`
  passes event/tag values through env vars instead of `${{ }}` shell
  interpolation and defaults its token to `contents: read` with a job-level
  `contents: write` escalation. Audit format & ergonomics: **FMT-1** the LEEF
  formatter emits the mandatory LEEF 2.0 delimiter field; **QUAL-2**
  `ssh_forward` raises a bounded error on a malformed spec instead of leaking a
  raw `ValueError`; **DOC-4** consolidated the duplicate `[Unreleased]` category
  blocks. SEC-5 (`/metrics` auth) and SEC-8 (token-dir fail-closed chmod) remain
  open with rationale in `BACKLOG.md`.
- Redaction now covers Anthropic API keys (`sk-ant-…`) and HuggingFace user
  access tokens (`hf_…`) — high-likelihood secrets in an AI-infrastructure
  tool's command arguments that the prior pattern set missed (audit pass
  finding SEC-4). Added as whole-match collapses in `patterns.py`
  (`PATTERNS_VERSION` 4→5) with paired over/under-scrub tests in
  `tests/test_patterns.py`; `redaction.py` docstring and `SECURITY.md` updated.
  Additive — the audit-record shape is unchanged and the `redact` idempotency
  fuzz still passes.
- Full validation + security audit pass (2026-06-21) —
  [ADR 0005](docs/adr/0005-codebase-validation.md) +
  `audit/2026-06-21-engagement.md`. Scanner battery (pip-audit, trivy, bandit,
  semgrep, actionlint, shellcheck, gitleaks) clean; steps 1-4 green; no pinned
  dependency carries a known CVE at its pinned version. **SEC-3**: raised
  `pyproject.toml` minimum-safe dependency floors — `asyncssh>=2.23.0`
  (GHSA-g794-3fmp-753h), `starlette>=1.3.0` (BadHost), `PyJWT>=2.13.0` (HMAC
  confusion), `cryptography>=48.0.1` (GHSA-537c-gmf6-5ccf) — so a cold
  `pip install` resolver cannot select a transitive version with a known
  advisory (the pinned/tested set was already safe; mirrors PR #97). **TOOL-4**:
  CODEOWNERS now references `renovate.json5` (the repo uses Renovate, not
  Dependabot). Remaining findings are P2/P3/info hardening + format-conformance,
  with no P0/P1; deferred to `BACKLOG.md`.
- Repository governance (GitHub-side, recorded here for the audit trail): the
  `main-protection` ruleset on `main` now additionally enforces
  `required_status_checks` — `check (py3.12)` / `check (py3.13)` /
  `check (py3.14)` / `gitleaks (secret scan)`, bound to GitHub Actions,
  strict=false — and `required_signatures`, alongside the existing
  pull_request / non_fast_forward / deletion / required_linear_history rules.
  Applied 2026-06-12 with explicit operator confirmation and verified
  effective via the rules API; closes the F-G2 residual and the 2026-06-01
  pack's deferred P2-3. pip-audit / dependency-review / CodeQL remain
  advisory by operator choice.
- The `dependency-review` CI job no longer persists the workflow token (audit
  pass finding SEC-2). The checkout step (which carried
  `persist-credentials: true`) was removed entirely: at the pinned action SHA
  (v5.0.0) dependency-review-action is API-only for `pull_request` events —
  base/head SHAs come from the event payload and the comparison runs through
  the Dependency Graph API — so the job needs neither the repository contents
  nor a credential helper. Verified against the action source at the pinned
  SHA; the change validates itself on every PR's `dependency-review` check.
- `ssh_keyscan` now feeds its caller-chosen target hosts to the policy layer,
  so `RELAY_SHELL_POLICY_DENY` can refuse a scan target (audit pass finding
  SEC-1). Previously the tool's policy probe text was empty, so the deny list
  never saw the hosts — a gap on the SSRF-shaped surface most worth gating by
  host, and inconsistent with `ssh_upload` / `ssh_download` / `ssh_forward`,
  which already name their host. A denied call short-circuits before any
  subprocess and is audited `denied=True`. Tradeoff: the same text feeds the
  tier classifier, so a host whose name embeds a `\b`-bounded destructive word
  (`reboot`, `sudo`, ...) over-classifies above Tier 1 and is refused in
  `guarded` mode — a conservative false-deny (`open` is advisory, `readonly`
  already refuses Tier 1, `RELAY_SHELL_POLICY_ALLOW` is the escape hatch),
  matching the transfer tools. No change to `open` mode's admission of a
  normally-named host. Tests in `tests/test_ssh_keyscan_tool.py`.


- Closed the audit log's in-record integrity gap. `chattr +a` and
  off-host shipping protect the file, but neither makes a *single altered
  record* detectable, and the shipper has a flush window the ADR 0002
  residual-risk attacker (service-account / root compromise) can exploit
  by clearing the append-only attribute, editing, and restoring it. The
  opt-in per-record hash chain above
  ([ADR 0007](docs/adr/0007-audit-hash-chain.md)) adds in-record
  tamper-evidence that does not depend on the filesystem attribute that
  attacker can clear; recomputation localizes the alteration even from the
  shipped copy. Surfaced as gap G-1 in the ADR 0005 2026-06-01 validation
  outcome.
- Argument redaction now collapses the common structurally-anchored
  provider secret shapes when they arrive *bare* in an audited argument
  (a JSON body, a log line, or a flag the CLI-flag prefix list does not
  name), closing the gap where only `--password`/`Bearer`-prefixed or
  GitHub/OpenAI/AWS/Slack tokens were scrubbed: Google API key (`AIza`),
  Google OAuth token (`ya29.`), Stripe `sk_`/`rk_` keys, GitLab
  `glpat-`, npm `npm_`, PyPI `pypi-`, and JWTs (`ey<hdr>.ey<payload>`).
  The OpenAI `sk-` shape was widened to also cover the
  `sk-proj-`/`sk-svcacct-`/`sk-admin-` prefixes whose internal hyphen
  previously broke the match. Anchors and length floors track the
  canonical secret-scanning rulesets (gitleaks / GitHub secret
  scanning); each shape is structure-anchored (prefix + length floor),
  never anchored on the value's character class. `PATTERNS_VERSION`
  bumped `"3"` → `"4"`. Paired over-scrub / under-scrub tests in
  `tests/test_patterns.py` and a bare-in-args scenario in
  `tests/test_redaction.py`; `redact` idempotency and the no-leak
  invariant verified on every new shape. Surfaced as finding F-004 in
  the ADR 0005 2026-05-31 validation outcome.
- `shell_script` and `shell_spawn` tool wrappers now include `env_json`
  in `policy_text` (mirroring `shell_exec`) and in `audit_args`. An
  operator `RELAY_SHELL_POLICY_DENY` pattern matching only env content
  (e.g. `LD_PRELOAD`) now denies the call; the audit record carries
  `env_json` through `redact_args`. Paired regression tests in
  `tests/test_tool_wrappers.py`.
- Documented (`SECURITY.md` §Scope) that MCP resource reads
  (`relay-shell://inventory*`, `relay-shell://ssh-config`) are
  audit-logged but not subject to `RELAY_SHELL_POLICY_MODE` /
  `RELAY_SHELL_POLICY_DENY`. The exposed data matches a Tier-0 tool's;
  admission-control the transport CIDR allowlist or refuse the resource
  list entirely if needed.
- Documented (`SECURITY.md` §Deployment requirements) that operator-
  supplied `RELAY_SHELL_POLICY_DENY` / `_ALLOW` patterns are compiled
  with stdlib `re` without timeout and run on the event loop; a
  catastrophic-backtracking pattern is a self-inflicted DoS. Operators
  should prefer simple anchored literals.
- All GitHub Actions across `ci.yml`, `codeql.yml`,
  `dependency-review.yml`, `nightly-fuzz.yml`, `release.yml`, and
  `sbom.yml` are now pinned by 40-character commit SHA with a trailing
  `# vN` comment indicating the semver tag at pin time. Removes the
  tag-rewrite class of supply-chain attack and aligns with the
  OpenSSF Scorecard `Pinned-Dependencies` check and the GitHub Actions
  security-hardening guide. `pypa/gh-action-pypi-publish` migrated
  from the `@release/v1` branch reference (which follows a moving
  branch) to the SHA of `v1.13.0`. Dependabot keeps updating SHA +
  comment together as new tags ship.
- `release.yml` build job now produces a Sigstore-signed in-toto
  build-provenance attestation via `actions/attest-build-provenance`
  (SHA-pinned). Closes the SLSA v1.2 Build Track L3 gap identified in
  the Phase-3 cross-check: PyPI OIDC trusted publishing already gave
  L2, and this step adds a verifier-checkable provenance record in
  Sigstore's public transparency log linking the workflow run +
  release commit to every artifact under `dist/`. Job-level
  `permissions: id-token: write, attestations: write, contents: read`
  was added with an explicit `contents: read` to avoid widening the
  inherited workflow scope.

## [0.1.0] - 2026-05-25

### Added

- ADR 0006 (Proposed) recording the design contract for a syscall-level
  audit channel via seccomp-bpf notification mode (`SECCOMP_RET_USER_NOTIF`
  with `SECCOMP_USER_NOTIF_FLAG_CONTINUE`). Notify-only, never blocking;
  opt-in via `RELAY_SHELL_SECCOMP_NOTIFY` (default `off`); Linux >= 5.5;
  narrow syscall set (`execve`, `openat` for write, `mount`, `setuid`,
  `unshare`, `prctl`, `ptrace`, ...); additive audit-record shape
  (`tool="syscall_notify"`, new overflow event) so existing log shippers
  keep working. Closes the audit gap on the child side of
  `asyncio.create_subprocess_*` without re-introducing a sandbox —
  ADR 0002's trust boundary stays verbatim. The runbook backlog entry
  B-021 now points at the ADR; promotion to Accepted is gated on the
  implementing PR and its ADR 0005 §"Decision" step 5 validation
  outcome. ADR README next-free marker bumped to **0007**;
  runbook §8.18 status updated.
- ADR 0005 documenting a repeatable validation pass against upstream
  known-good sources (the `mcp` SDK surface, `asyncssh.connect` kwargs,
  the OAuth provider contract, the audit-record schema, and canonical
  redaction / tier-classification samples). The ADR records the
  methodology, the 2026-05-24 outcome (all four steps green: 21 tools
  registered, 195 tests pass, 89% coverage with subprocess collection,
  every upstream symbol resolves on the pinned versions), and the
  three small documentation-drift findings the pass surfaced
  (`requirements.txt` pin staleness, runbook §4.3 coverage figure,
  runbook §3.4 obsolete tool-count reference). All three resolved in
  this PR. The next-free-ADR marker landed at **0006** in this entry
  and was bumped to **0007** by the ADR 0006 entry above.
- README "Status" line under the title (version, supported Python
  matrix, transports, MCP SDK pin, last-validation date with ADR
  pointer) and a "Compatibility matrix" block (Python / host OS /
  transport / SDK / SSH library). Runbook §8.1 status updated.
- `SECURITY.md` "Disclosure timeline" subsection under "Reporting a
  vulnerability" (acknowledge in 7 days, fix or mitigation plan in
  30 days of triage, public advisory + credit when shipped). The
  reporter can request a faster window in their initial report.
  Runbook §8.2 status updated.
- `docs/architecture.md` cross-link to ADR 0005 (and the existing
  runbook §2 pointer) in the security-model section so the
  validation methodology is one click away from the request-
  lifecycle diagram. Runbook §8.6 status updated.
- `docs/tools.md` per-tool "Tests: ..." lines for every registered
  tool (and the resources section), each pointing at the test
  file(s) that exercise it. File paths only — line numbers drift.
  Runbook §8.7 status updated and the cross-check list extended to
  cover the new lines.
- `docs/deployment.md` §0 "Pre-flight checklist" (service account
  name, audit-dir writability + filesystem support for `chattr +a`,
  DNS A/AAAA, ports 80/443, SSH keypair, off-host audit shipper),
  §11 "Backup and restore" subsection (OAuth state dir,
  `/etc/relay-shell/` EnvironmentFile, audit log + rotations), and
  a cross-link to runbook §4.6 from the §9 Health section.
  Runbook §8.8 status updated.
- `docs/adr/0004-edge-tls-automation.md` "Operational notes"
  appendix listing the `journalctl -u caddy` and
  `caddy validate --config /etc/caddy/Caddyfile` invocations
  operators reach for during ACME troubleshooting and Caddyfile
  drift checks. Runbook §8.12 status updated.
- `.github/workflows/release.yml` cuts a PyPI release on a signed `v*`
  tag push. Three gated jobs: **verify** (annotated + GPG/SSH-signed
  tag, verified by GitHub; tag matches `[project] version` in
  `pyproject.toml`, read from the tagged commit); **build** (dev
  install, full test suite, `python -m build` + `twine check`);
  **publish** uses `pypa/gh-action-pypi-publish` for OIDC trusted
  publishing (no long-lived `PYPI_TOKEN` secret) in the `pypi` GitHub
  environment, so a required-reviewer approval gates the actual upload.
  A `workflow_dispatch` input lets an operator re-run an existing tag
  if PyPI was briefly down; the publish step passes `skip-existing:
  true` so the re-run is idempotent. The per-release procedure
  (version bump + sign-tag + push) is documented in
  `docs/runbook.md` §6.6. Closes B-005.
- Property-based fuzz suite for `redact` and `classify` (the audit /
  policy primitives). 13 hypothesis-driven invariants: `redact` is
  idempotent, never raises, preserves text without secret shape, kills
  Bearer / URL-creds / CLI-flag / `key=value` markers; `classify` is
  total, escalates to IRREVERSIBLE on any tier-3 substring, keeps the
  read-only tools at tier 0 under any command, and stays at REVERSIBLE
  on tag-free random text. Lives behind the `fuzz` pytest marker so the
  default `pytest` run skips it (`addopts = "-q -m 'not fuzz'"`); a new
  `.github/workflows/nightly-fuzz.yml` runs the suite daily with
  `HYPOTHESIS_PROFILE=ci` (5000 examples per property, ~55s wall) so
  the security-sensitive primitives keep finding latent counterexamples
  without slowing PR CI. `hypothesis` added to dev extras. Closes B-010.
- Three MCP **resources** so clients that prefer resources to tools can
  list hosts the protocol-native way:
  `relay-shell://inventory` (flat host list, JSON),
  `relay-shell://inventory/{host}` (one host's resolved spec, JSON), and
  `relay-shell://ssh-config` (`{"path": "...", "aliases": [...]}` for the
  active ssh_config file). The data shape matches the `ssh_hosts` tool
  output so client renderers can be shared. Each read is audited as
  tier 0 with a STABLE `tool` field per resource
  (`resource:inventory`, `resource:inventory_host`, `resource:ssh-config`) -
  the host parameter for the templated read is carried in `args` so
  redaction runs and tool-name cardinality stays bounded for downstream
  audit consumers. Resource bodies are bounded by the same `max_output`
  cap tools observe through `Relay.run`. The ssh-config alias list comes
  from the raw ssh_config parse (inventory overrides do not suppress
  aliases the file declares). Documented in `docs/tools.md` and the
  README capability table. Closes B-004.
- `GET /metrics` endpoint on the HTTP transport, in Prometheus text
  exposition format. Four metric names:
  `relay_shell_tool_calls_total{tool,tier,mode,outcome}` (counter),
  `relay_shell_active_sessions`, `relay_shell_active_forwards`,
  `relay_shell_audit_degraded` (gauges, read live at scrape time).
  Gauges close over the underlying registries (`SessionRegistry.count()`,
  `SshPool.forward_count()`, `AuditLogger.degraded`) so the metric never
  disagrees with the source. Hand-rolled exposition (no
  `prometheus_client` dep). The route is registered via
  `FastMCP.custom_route`, bypasses OAuth by design (same posture as
  health checks), and is gated on `RELAY_SHELL_TRANSPORT=http` - stdio
  servers do not mount it. The audit log remains the source of truth;
  metrics are for dashboards and reset on restart. Documented in
  `docs/deployment.md` §9a. Closes B-012.
- `relay-shell --verify-deploy` CLI subcommand. Compares each shipped
  deploy template (systemd unit + drop-in, logrotate, Caddyfile) against
  the file the installer placed on the host (`/etc/systemd/system/...`,
  `/etc/logrotate.d/...`, `/etc/caddy/Caddyfile`) and exits 0 if every
  entry matches byte-for-byte or 2 if any `DRIFT`, `MISSING`, or
  `ABSENT_TEMPLATE` row is reported. The Caddyfile's
  `# relay-shell:install-edge:managed` marker line is stripped before
  comparison so a Caddyfile placed by `install-edge.sh` reads as OK.
  `--json` switches to machine-readable output for log shippers /
  cron-driven drift detection; `--templates-dir` and `--install-prefix`
  let the same logic run inside image-bake CI. Templates are shipped
  inside the wheel via a `[tool.hatch.build.targets.wheel.force-include]`
  mapping (`deploy/` → `relay_shell/_deploy`), with an editable-install
  fallback that walks up from the package file. Closes B-020.
- `ssh_fanout` MCP tool. Runs a command in parallel across hosts (or
  the whole inventory) with bounded concurrency (default 8, clamped
  to `[1, 32]`) and returns one JSON object with per-host `exit_code`
  and truncated `output`. The host list is capped at 100 per call to
  bound the outbound SSH burst. Tier classification reads `command`
  via `policy_text` like a regular `ssh_exec`, so the deny list and
  `guarded`/`readonly` modes see the same probe text - `ssh_fanout rm
  -rf /` is still Tier 3 and still refused. Closes B-002.
- `ssh_keyscan` MCP tool (Tier 1, REVERSIBLE). Shells out to
  `ssh-keyscan` to fetch each host's public key in known_hosts line
  format - useful for pre-populating `~/.ssh/known_hosts` so a service
  account can run `strict` without a manual `accept-new` seeding pass.
  Inputs are validated at the boundary (hostnames against
  `[A-Za-z0-9._\-\[\]:]+`, port in 1..65535, key types from the OpenSSH
  set, host count capped at 32 per call to bound the outbound TCP
  burst); every interpolated token is also `shlex.quote`d and a `--`
  separator precedes the host list. Documented in `docs/tools.md` and
  the README capability table. Closes B-001.
- `audit_tail` MCP tool (Tier 0, read-only). Returns the last N records
  from the audit log as JSONL, oldest first. `lines` defaults to 50 and
  is clamped to `[1, 1000]`. Opens a fresh read-only fd so the writer's
  append-only handle is untouched. Lets an operator MCP client debug a
  session without shelling into the host. The audit log's "output body
  never written" invariant is preserved end-to-end (regression test in
  `tests/test_audit_tail_tool.py`). Closes B-003.
- CI now runs the full check matrix on Python **3.12, 3.13, and 3.14**
  instead of 3.12 alone. The package floor stays `>=3.12` (declared in
  `pyproject.toml`); the matrix surfaces interpreter-specific
  regressions early. `fail-fast: false` keeps every entry's result
  visible so a single 3.14 wheel gap does not mask a 3.13 regression.
  Classifiers in `pyproject.toml` updated to advertise the three
  supported versions on PyPI. Closes B-009.
- `relay-shell --check-config` CLI flag. Loads `RELAY_SHELL_*` settings,
  constructs the server (audit sink, policy, inventory, OAuth if
  enabled) without starting a transport, and exits 0 on success or 2
  on any initialization failure - including a degraded audit sink.
  Intended for CI pipelines that bake an image so a misconfiguration
  fails the build rather than crashes the running service at start.
  Documented in `README.md` (Quickstart) and `docs/deployment.md` §2.
  Four `subprocess.run`-based tests in `tests/test_main.py` exercise
  the new flag and close T-001 (the previously-untested
  print-and-return-2 path in `__main__.main()`). Closes B-013.
- `CODE_OF_CONDUCT.md` adopting the Contributor Covenant 2.1. The file
  is a thin pointer to the canonical upstream URL so wording changes
  track automatically; it documents scope, the enforcement-reporting
  channel (private GitHub security advisory, same as vulnerability
  reports), and the Community Impact Guidelines link. Cross-linked
  from `README.md` and `CONTRIBUTING.md`.
- `docs/adr/README.md` indexing every ADR (number, title, status, date,
  one-line subject) and documenting when a new ADR is required, the
  filename convention, and the next free number. Cross-linked from
  `docs/architecture.md` and `docs/runbook.md` §6.
- `.pre-commit-config.yaml` mirroring the CI quality loop: `ruff`,
  `ruff format`, `mypy --strict` (local hook against the project's
  venv), plus standard hygiene hooks. A new banned-imports rule under
  `[tool.ruff.lint.flake8-tidy-imports.banned-api]` refuses to let
  `requests` or `urllib3` enter the codebase synchronously - they would
  block the event loop. `pre-commit` is in the dev extras;
  `CONTRIBUTING.md` documents the one-shot install.
- `.github/workflows/sbom.yml` generates a CycloneDX SBOM (JSON + XML,
  CDX spec 1.5) of the resolved Python environment on every `v*` tag
  push and attaches both files to the GitHub release. Cheap supply-
  chain signal; no runtime change. A `workflow_dispatch` input lets the
  workflow attach an SBOM to an existing tag after the fact. Closes B-006.
- `docs/audit-shipper.md` with one worked example each for Vector,
  Fluent Bit, and `journalctl` → `systemd-journal-remote`. Cross-linked
  from `SECURITY.md` and `docs/deployment.md` §6 so the "ship the log
  off-host" instruction now points at concrete configs that preserve
  the append-only posture and rotation behavior. Closes B-011.
- Coverage measurement in CI with subprocess collection enabled (the
  stdio e2e contributes). Configuration lives in `pyproject.toml`; the
  CI workflow drops a small `coverage_subprocess.pth` during install.
  See `docs/runbook.md` §4.3 for the local recipe. Closes B-007.
- `CONTRIBUTING.md` covering scope, branch naming, the local-loop
  recipe, the documentation-moves-with-code requirement, and the
  security-sensitive-PR review path. The runbook remains the canonical
  procedure; `CONTRIBUTING.md` is the entry point that links into it.
  Closes B-015.
- GitHub PR template and bug / feature / security issue templates under
  `.github/`. The PR template encodes the runbook §3.1 cross-reference
  checklist and the §3.3 security-sensitive-diff confirmations so they
  travel with every PR. Closes B-016.
- Maintenance runbook at `docs/runbook.md` covering audit, review,
  validate, enhance, and extend procedures, a prioritized backlog
  (capability, quality, ops, docs, security hardening), and a per-file
  `.md` update plan.
- Automated TLS at the edge: `deploy/Caddyfile` is now parameterized via
  env variables and `deploy/install-edge.sh` provisions Caddy with ACME
  (Let's Encrypt by default) for hands-off issuance and renewal.
- ADR 0004 documenting the edge-TLS automation choice and rejected
  alternatives (certbot + cron, native TLS in the Python service).
- Initial release: a Model Context Protocol server for shell and SSH
  operations, built on the official `mcp` SDK (FastMCP), `asyncssh`, and
  `pydantic-settings`.
- Local shell: `shell_exec`, `shell_script`, `shell_spawn`.
- SSH: `ssh_exec`, `ssh_spawn`, `ssh_upload`, `ssh_download`,
  `ssh_forward` (L/R/D), `ssh_forward_list`, `ssh_forward_close`,
  `ssh_check`, `ssh_hosts`.
- Unified session control for local and SSH PTYs: `session_send`,
  `session_recv`, `session_resize`, `session_kill`, `session_list`.
- `server_info` diagnostics tool.
- Append-only JSONL audit log with SHA-256 output hashing, argument
  redaction, and a rotation-safe handler.
- Tiered-authority policy layer (`open` / `guarded` / `readonly`) with
  always-on deny list and Tier 0..3 classification.
- Optional OAuth 2.1 provider for the HTTP transport: DCR with
  single-client lockdown, PKCE, file-backed rotating tokens, lazy expiry.
- stdio and streamable-HTTP transports.
- Deployment assets: systemd unit + hardening drop-in, reference Caddyfile,
  logrotate config, idempotent installer.
- Test suite: unit coverage plus an in-process `asyncssh` integration
  fixture (no network, no live credentials).
- Documentation: architecture, full tool reference, deployment guide, and
  three ADRs (runtime/SDK choice, no-sandbox posture, tiered authority).

### Changed

- Raised the CI coverage floor from 85% to 90% (`fail_under` in
  `pyproject.toml`). Closes backlog B-022. New fault-injection tests
  in `tests/test_ssh_integration.py` exercise port-forwarding
  (`L:` / `R:` / `D:` / invalid spec, plus `close_forward`),
  `accept-new` known-hosts persistence (single-write + idempotency
  on reconnect), `SshProcessTransport.resize` / `.signal` on a live
  remote process, `run()` timeout, `_known_hosts_arg` resolution
  in `strict` / `ignore` / `accept-new` modes, and the
  `keepalive` / `client_keys` / `ssh_config` connect-option
  branches. `sshpool.py` coverage lifted from ~69% to ~96%,
  overall from ~89% to ~92%. Runbook §4.3 and §7.2 status updated.
- `requirements.txt` pins refreshed to the actually-resolved set
  produced by `pip install -e ".[dev]"` against the pyproject.toml
  lower bounds (the previous file claimed `starlette==1.0.0` /
  `PyJWT==2.12.1` / `ruff==0.15.13` while pip resolved `1.1.0` /
  `2.13.0` / `0.15.14`; the file header now describes itself as
  validated against the development matrix rather than as a strict
  lockfile, and points at ADR 0005 for the validation date).
- `docs/runbook.md` §4.3 coverage figure refreshed from the stale
  "CI floor: 75%, current ~78%" to "CI floor: 85%, current ~89%"
  (matches `pyproject.toml`'s `fail_under = 85` and the measured
  subprocess-collected coverage). §3.4 "common review failures"
  obsolete `len(names) == 18` reference updated to `21` (matches
  `tests/test_server.py:36`).
- `docs/runbook.md` §8 status table updated: §8.1 (README), §8.2
  (SECURITY.md), §8.6 (architecture.md), §8.7 (tools.md), §8.8
  (deployment.md), §8.12 (ADR 0004) and a new §8.12a (ADR 0005)
  move their "still open" items into "done", with the validation-
  cadence note attached to §8.12a so each subsequent ADR-0005 pass
  appends a dated outcome paragraph instead of overwriting prior
  ones. §8.18 (ADR README) records the next-free-number bump to
  0006.
- `docs/adr/README.md` adds the ADR 0005 index row and bumps the
  next-free-number marker to **0006**.
- CI coverage floor raised to 85% (from the initial 75%). The new
  `tests/test_tool_wrappers.py` module calls every `@mcp.tool()` wrapper
  in `server.py` through `mcp.call_tool()` with arguments that produce
  either valid output or a structured error string - either way
  exercises the wrapper body, the audit path, the policy probe, and the
  truncate path for every tool. `server.py` coverage lifted from ~65%
  to ~95% and overall coverage to ~88%. Closes B-022 (partial; the
  remaining gap is concentrated in `sshpool.py` at ~68% and tracked as
  a follow-up in `docs/runbook.md` §7.2).
- Redaction and tier-classification regex tables moved into a dedicated
  `src/relay_shell/patterns.py` module. `redaction.py` and `policy.py`
  now consume the published `REDACTION_*` / `TIER*_PATTERN` /
  `PRIV_ESC_PATTERN` names; the executor bodies are unchanged.
  `PATTERNS_VERSION` is a monotonic counter that audit consumers can
  read to detect a pattern-set upgrade. `tests/test_patterns.py`
  anchors compile-time shape and provides paired over-scrub / under-
  scrub cases per family. No behavior change. Closes B-019.
- `.env.example` and `docs/deployment.md` document the new
  `RELAY_SHELL_EDGE_*` variables and the one-shot install flow.
- Bumped MCP SDK: `mcp` 1.26.0 → 1.27.1 (tracked by Dependabot, validated
  by the existing test suite). ADR 0001 and `docs/architecture.md`
  updated to match the actual pin.

### Fixed

- `Authorization:` redaction no longer leaks the bearer / Basic /
  Signature value. The pattern previously consumed only the first
  whitespace-delimited token after `:`/`=`, so
  `Authorization: Bearer <token>` collapsed to
  `Authorization: [REDACTED] <token>` and the value survived in the
  audit log. The widened pattern handles three input shapes uniformly:
  the bare HTTP header form (value runs to end-of-line), the quoted CLI
  flag form `-H "Authorization: ..."` (value stops at the surrounding
  closing quote), and the JSON dict literal form
  `{"Authorization": "..."}` (value stops at its own closing quote).
  The value class consumes past commas so AWS Signature v4 and Digest
  challenge-response schemes do not strand the trailing
  `Signature=<hex>` / `response="<hash>"` fields. `PATTERNS_VERSION`
  bumped to `"2"`. Regression tests in `tests/test_patterns.py` cover
  Bearer, Basic, SigV4, Proxy-Authorization, single-quoted CLI, JSON-
  dict, and multi-header inputs. Closes B-023.
- `shell_exec` no longer permits policy/audit bypass through `stdin` or
  `env_json`: the policy-text probe now includes both, so a deny pattern
  that matches a command also matches the same payload smuggled in via
  stdin or an environment variable.
- Audit log creation uses `O_APPEND | O_CREAT` so the sink opens
  successfully on files hardened with `chattr +a`; the pre-create no
  longer races a stat/chmod path that an append-only attribute would
  reject.
- Argument redaction now covers single-dash long-name CLI flags
  (`-token=val`, `-password val`) and dash-prefixed secret values
  (`--token -abc123`), with escape-aware quoted-value handling. Compact
  `-p<value>` is redacted only inside MySQL-family invocations to avoid
  over-redacting `-p22` (ssh), `-p1-1000` (nmap), and similar overloads.
- File OAuth provider writes its JSON store with explicit `0o700`
  directory and `0o600` file modes regardless of the caller's umask.

### Security

- Treat the audit log as evidence only until shipped off-host; the
  bundled logrotate config drops and restores the append-only attribute
  across rotation. See `docs/deployment.md` §6.

[Unreleased]: https://github.com/rmednitzer/relay-shell/compare/v0.8.1...HEAD
[0.8.1]: https://github.com/rmednitzer/relay-shell/compare/v0.8.0...v0.8.1
[0.8.0]: https://github.com/rmednitzer/relay-shell/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/rmednitzer/relay-shell/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/rmednitzer/relay-shell/compare/v0.5.3...v0.6.0
[0.5.3]: https://github.com/rmednitzer/relay-shell/compare/v0.5.2...v0.5.3
[0.5.2]: https://github.com/rmednitzer/relay-shell/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/rmednitzer/relay-shell/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/rmednitzer/relay-shell/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/rmednitzer/relay-shell/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/rmednitzer/relay-shell/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/rmednitzer/relay-shell/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/rmednitzer/relay-shell/releases/tag/v0.1.0
