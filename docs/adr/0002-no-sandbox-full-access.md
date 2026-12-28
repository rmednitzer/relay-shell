# ADR 0002: Unsandboxed, full-access posture

- Status: Accepted
- Date: 2026-05-19
- Amended by ADR 0013 (2026-10-14): the caller is told when a call ran as Tier 2/3 or with
  host-key verification off.
- Note (2026-12-23) on [deployment defaults](#deployment-defaults-2026-12-23).

## Context

`relay-shell` exists to give an MCP client genuine shell and SSH mastery over hosts
the operator administers. A meaningful internal sandbox (filesystem
confinement, dropped capabilities, a syscall allowlist, no-new-privileges)
contradicts that purpose: the tool's job is to run arbitrary commands, escalate
where the operator legitimately can, and reach other hosts. Half-sandboxing
yields a tool that is both less capable *and* not actually safe, while implying
a containment guarantee it does not provide.

## Decision

Run unsandboxed, with the privileges of the service account, by design. Do
not apply `ProtectSystem=strict`, `NoNewPrivileges`, `ProtectHome`, or a
restrictive `SystemCallFilter` to the service. Treat the **service account
and its credentials** - not an in-process sandbox - as the security boundary.

<!-- Preserve bookmarks to the former heading. -->
<a id="compensating-controls-mandatory-not-optional"></a>

## Controls and deployment choices

- Append-only, output-hashed audit of every call (body never logged).
- Tiered-authority classification with selectable admission modes
  (`open`/`guarded`/`readonly`). The deny list is empty by default.
  Configured denials take precedence in every mode (ADR 0003).
- Secret redaction of audited arguments.
- Strict timeout/output/session bounds; structured, non-propagating errors.
- Optional OAuth 2.1 edge and a TLS + IP-allowlisted reverse proxy.
- A dedicated service identity, host-authorized elevation for administration,
  role-specific SSH credentials, resource limits and independently retained
  audit evidence (see [Deployment](../deployment.md)).

## Full-root execution contract (2026-10-06 clarification)

For a host-administrator deployment, the account must have operator-authorized
noninteractive sudo for arbitrary commands. UID 0 alone is not sufficient:
execution must retain the host's capability bounding set and user/mount namespace.
The shipped service envelope explicitly avoids settings that clip those rights.
`ProtectKernelModules`, `ProtectKernelLogs` and `ProtectClock` are not harmless
hardening for this role; they remove capabilities and/or filter system calls.
`PrivateTmp` is also incompatible with an unmodified host filesystem view.

Keep the daemon's dedicated identity and elevate individual commands through
sudo. Resource limits, restrictive creation umask, network authentication, audit
logging and the tool's admission/confirmation policy remain in force. This does
not authorize changing unrelated application identities or disabling the tool's
own safeguards. A deployment without root authority must be described as such,
not reported as a full-root administrator because an `id` probe happens to pass.

After restart, run a read-only root probe through an actual relay tool call.
Check real/effective UID and GID, `NoNewPrivs`, `CapEff`, `CapBnd`, and the user
and mount namespace links against PID 1. Do not change clocks, load modules or
remount filesystems just to test privileges. A successful host-shell probe
outside the service does not substitute for an execution-path test.

## Consequences

- The tool is fully capable and honest about its posture.
- If the MCP client or transport is compromised, the attacker gains the
  service account's reach. This residual risk is stated plainly in
  `SECURITY.md` so it is designed around (scoping, isolation) rather than
  discovered. Re-evaluate if the host gains multi-tenant use or sensitive
  data, or if credential scoping per role is introduced.

## Rejected

- Full sandbox: breaks the capability; defeats the purpose.
- Partial sandbox presented as containment: misleading and still bypassable
  for the operations the tool must perform.

## Addendum 2026-10-14: telling the caller what is unsafe

The decision stands: no sandbox, full access by default. [ADR 0013](0013-open-by-default-with-unsafe-notices.md)
adds the missing counterpart: a notice to the caller when a call ran as Tier 2/3 or with
host-key verification off, and a `server_info.warnings` list of the permissive settings,
without refusing anything.

## Deployment defaults (2026-12-23)

Full host administration is the default deployment goal. The installer
does not grant root access. The operator supplies that authority on the
host. The original requirement for a dedicated account concerns the
service identity, which can still elevate through the host's sudo policy.

An always-checked deny list can be empty, as it is by default. Restricting
admission, requiring Tier-3 confirmation and enabling additional audit
channels are separate choices. See the [deployment guide](../deployment.md)
for the default settings and verification steps.

## Child out-of-memory events (2026-12-27, A24-D4)

<span class="rs-unreleased">Not in v0.7.0</span> The supervisor sees a kernel out-of-memory kill in the
unit and may have no evidence that the relay itself failed. Ending unrelated
operator sessions on this signal can interrupt repairs or leave remote
operations running without feedback (loss of control L-OOM, hazard H-OOM).
A heavy command can cause this denial of service accidentally or deliberately.

UCA-OOM is stopping a healthy relay when only a child died. SC-OOM keeps
the unit's shared memory and task limits, asks systemd to continue after
a child kill and retains restart on failure of the main process. The unit
contract tests check these settings together. This gives no per-command
isolation. If the kernel selects the main process or a policy kills the
entire cgroup, sessions can still be lost. An active unit also says nothing
about the outcome of an individual command. Check the journal, resource
pressure and the affected target before retrying.
