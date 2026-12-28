# ADR 0014: Fresh-process syscall auditing and installer recovery qualification

- Status: Accepted
- Date: 2026-10-20

## Context

The optional audit channel installs a filter in Python's `preexec_fn` while the
parent already has supervisor threads. CPython explicitly warns this can deadlock
before exec. Monitor shutdown also joins synchronously in async tool paths.
`creat` and `openat2` are absent from the filter. The installer mutates its venv
in place, while the existing rehearsal restores only that venv, not service state.

## Decision

Use an absolute copy of the installed `seccomp.py` as a fresh interpreter launcher
with `-I -S`, no site startup and no caller module search path. Pass exact target
argv and only the listener-handshake and exec-status descriptors. No Python
callback runs between the threaded parent's fork and exec. The launcher installs
the existing CAP_SYS_ADMIN-only filter and execs the target in the same process
and process group. The off path is unchanged. A close-on-exec error pipe preserves
missing/denied executable errors; a bounded startup failure kills/reaps the owned
launcher group. No retry can duplicate a target effect. Restore Python-modified
signal defaults before target exec. Installation refusal remains degraded auditing,
not refusal of the target. The service identity and full shell authority remain.

Move supervisor stop/join into an owned worker task and await its completion under
cancellation. Filter version 3 adds unconditional `creat` and `openat2` notifications.
`openat2` carries flags behind a pointer; never dereference them or claim these
notifications establish write intent. Read-only calls are also recorded. The
existing event cap still bounds emission; every notification receives CONTINUE.

Extend the required release rehearsal with the actual installer on a fresh
GitHub-hosted disposable VM, using synthetic configuration/OAuth/SSH/audit state.
Force reinstall the locally built wheel without resolving dependencies so a
same-version source change cannot silently retain old bytes. Test a repeat
installation after deliberately altering the installed module, inject partial
dependency loss at the runtime-install boundary, detect failure, restore complete
state at its original absolute paths, and verify dependency consistency, OAuth
token loading, MCP shell execution and continued audit chaining. Refuse
pre-existing paths/accounts and occupied ports. Only a source-bound receipt
leaves the job. No operational host is involved.

## Alternatives and consequences

- No change retains known deadlock/event-loop and audit-coverage gaps.
- A native compiled launcher could reduce startup overhead but adds compiler,
  platform and shipped-binary provenance requirements. The fresh interpreter is
  already a runtime dependency; accept its opt-in startup overhead.
- Disable the optional channel: simpler but removes useful capability; rejected.
- Atomic installer replacement and automatic rollback are separate designs.
  This change qualifies explicit recovery and does not claim atomicity.

Rollback is a source/workflow revert before deployment. An operational upgrade
still requires stopping the service and a retained consistent state/environment
snapshot. Hosted CI is not a live-host recovery qualification. Edge TLS, real
OAuth issuance/refresh, off-host anchors, full-host disaster recovery and restore
of physical append-only filesystem flags remain separate evidence.

## STPA and threat analysis

Extend ADR 0012's L-1 (unaccounted execution), L-2 (capacity loss), H-1/H-3 and
SC-1/SC-2/SC-4 with these scoped constraints:

| Constraint | Unsafe control action / causal scenario | Evidence |
| --- | --- | --- |
| SC-7: auditing must not strand spawn behind inherited Python locks | UCA-10: spawn provided with a Python post-fork callback in a threaded parent | `arm` exposes no preexec callback; actual launcher isolation and privileged command/PTY tests |
| SC-8: monitor cleanup must not block unrelated async work or disappear on cancellation | UCA-11: synchronous join delays all clients; cancelled cleanup loses ownership | async heartbeat/cancellation test plus existing PTY teardown and detached-listener tests |
| SC-9: newer open entry points must not silently evade declared coverage | UCA-12: notification omitted for creat/openat2; pointer flags misrepresented as write intent | BPF positive/foreign-arch controls and native syscalls with observed CONTINUE results |
| SC-10: recovery must restore the declared state before restart | UCA-13: restart after partial pip replacement with stale config/state | actual installer interruption, identical content/mode/owner/symlink snapshot comparison, dependency/OAuth/MCP/audit postconditions |

STRIDE: caller-controlled cwd/PYTHONPATH must not replace launcher imports (tampering,
privilege misuse); exact argv avoids shell reinterpretation; descriptors close at
exec/cleanup (disclosure/resource exhaustion); partial upgrades must not be reported
as successful (repudiation/integrity). Test data and receipts contain no real host
identifiers or credentials. The worker remains unsandboxed; same-UID mutation is
not prevented. The supervisor/listener is still availability-critical: loss of
all listener owners produces ENOSYS, and detached-listener capacity remains finite.
Those ADR 0006 residuals are not fixed by launch isolation.

## Primary contracts

- https://docs.python.org/3/library/subprocess.html#popen-constructor
- https://docs.kernel.org/userspace-api/seccomp_filter.html
- https://man7.org/linux/man-pages/man2/openat2.2.html

### Cross-version refinement (2026-10-20)

The separate `rehearse_upgrade.py` job extends SC-10 for one admitted v0.3.0
fixture (SDK 1.28.1) to current source on Ubuntu 24.04/Python 3.12. The signed source
and newly qualified frozen closure are distinct identities. Its package advisory
is handled by the fixture-specific source/live stateless checks described in the
fixture README; this does not alter current-runtime vulnerability gates.

- SC-11: missing audience binding is not repaired by silently trusting legacy
  grants. Hash migration preserves confidentiality improvement, but old access
  and refresh grants must be refused; an existing approved client reauthorizes
  through the actual HTTP PKCE/token routes. Wrong verifiers/resources, replayed
  refresh grants and revoked credentials must fail. UCA-14 is accepting an old
  grant merely because it survived on disk.
- SC-12: rollback must account for state accepted after the snapshot. Preserve the
  complete latest audit tail, restore the consistent baseline runtime/configuration,
  and reset authorization codes/access/refresh grants while stopped. Verify old
  and current credentials are refused before issuing a fresh baseline grant.
  UCA-15 is replaying snapshot credentials or discarding post-upgrade audit evidence.

Alternatives: no cross-version claim remains honest but leaves migration unknown;
binary-only downgrade can mix incompatible stores; blindly restoring every snapshot
file can revive revoked credentials and lose audit records. The chosen fixture
uses explicit consistent restoration plus declared grant invalidation and audit
retention. Its reauthorization is deliberate state loss, not transparent rollback.
It does not cover arbitrary versions, operational TLS/clients, new-client/revocation
policy reconciliation beyond this case, or automatic rollback. The old version's
security policy is not promoted to the current product policy.

Cross-version review refinement: SC-13 requires the complete installed target
distribution inventory, not only application/SDK identities or `pip check`.
UCA-16 is reporting an upgrade complete while legacy-only dependencies remain
importable. The dedicated venv is reconciled as the service UID; failures stop
installation and require snapshot recovery. Operator tools belong outside this
venv. The rehearsal independently checks the resulting inventory.

### Installer failure recovery decision (2026-10-20)

Extend SC-10/SC-13 with SC-14: an ordinary failed installation or handled
termination must restore the prior runtime and managed configuration before
returning failure, without starting a service or changing OAuth/SSH/audit state.
UCA-17 is leaving a partially replaced runtime after a detected installation
failure; CS-17 includes pip failure, managed-file installation failure and TERM.
UCA-18 is restoring a snapshot while a service writes state: require stopped
service feedback before mutation and restoration. Serialize cooperating installers.
The operator must prevent external service starts throughout installation.

No change preserves manual-only recovery. Atomic directory replacement needs
relocatable venv entry points and a separate commit protocol; defer it. Select
root-private snapshots of the venv and managed configuration, an EXIT rollback
handler and explicit signal exits. Build first without mutating the runtime.
Keep failure snapshots for intervention; success removes its own snapshot. Never
roll back audit records, OAuth stores or SSH trust. Reject symlinked top-level
managed targets. Root copies bytes but never executes the service-owned Python.
The service remains stopped after either outcome.

Rollback failure must retain evidence and report failure; it must not claim
recovery. SIGKILL, host loss, filesystem exhaustion/corruption, processes outside
the systemd unit and external starts are outside this automatic guarantee. Keep
full explicit snapshot recovery qualification for those cases. Root/service UID
compromise remains outside this maintenance transaction trust model. Revert the
installer/source before deployment to remove this behavior; never delete retained
failure snapshots until recovery is independently verified.

### Interrupted installation decision (2026-10-21)

SC-15: after an unresolved installer interruption, refuse a new installation
before probing or mutating the service runtime. UCA-19 is overwriting the only
recovery evidence after SIGKILL; CS-19 is a new installer seeing an unlocked but
partially replaced venv. Preserve a root-private pending record binding a sealed
snapshot manifest. An explicit `install.sh --recover` validates its full snapshot
inventory before any destructive restoration, restores the fixed target set,
verifies the restored inventory, reloads systemd and clears the pending record.
Repeated restoration after a recovery interruption uses the same immutable backup.

No change retains ambiguous retry behavior. Automatic boot recovery could restore
old code after the service or other actors had accepted newer state; reject it.
Choose operator-invoked recovery, preserving the stopped-service and exclusive
operator assumptions of SC-14. OAuth/SSH/audit data stay outside this transaction.
If the service ran after interruption, use reviewed full-state recovery instead.

The pending record is atomically replaced and synchronized after the snapshot;
clear it only after synchronizing installation/restoration and reloading systemd.
Snapshot content/modes/ownership/link targets must match the sealed manifest;
missing entries must never be interpreted as originally absent. Refuse malformed,
symlinked, escaped or modified transaction records. Root owns the custody boundary;
this detects corruption and ambiguity, not malicious root replacement. Real power
loss, storage failure, host rebuild and live operational recovery remain unqualified.
Revert before deployment to remove these commands; never bypass a pending record
or discard its evidence merely to allow a new installation.

Review refinement: the sealed manifest includes the ordered absolute target mapping;
recovery rejects even a same-sized reordered/replaced target contract. Apply the
reader's byte bound to serialized metadata before publication, so an oversized
snapshot cannot become an unresolved transaction that the reader can never admit.

### 2026-12-27 · Local controlling terminals (A24-S9)

<span class="rs-unreleased">Not in v0.7.0</span> The relay owns the PTY master. A fresh session leader starts
on its slave and claims that slave as its controlling terminal before target
execution, with or without syscall auditing. The kernel delivers terminal
signals to the foreground process group. A program may change the foreground
group, disable signals or restore echo. A PTY cannot guarantee secrecy.

Extend the launch constraints of this decision and ADR 0012.

- L-1 and H-1, unaccounted execution. UCA-14 and CS-14, a failed terminal
  setup or a delayed launch report leads to an unsupervised target or two
  attempts. SC-16 requires one launch, no fallback after a failed claim and
  bounded confirmation. A timeout or cancellation ends the owned group.
  Check the negative path with a pipe in place of the slave and exercise
  missing and denied executables with and without a monitor.
- L-2 and H-3, lost control or capacity. UCA-15 and CS-15, the relay accepts
  input before the program has a terminal, or a startup callback deadlocks
  after fork. SC-17 requires a fresh isolated interpreter, a close-on-exec
  status pipe and the original session leader through exec. Verify foreground
  ownership, Ctrl-C delivery and shutdown with real terminals. Terminal
  control lasts until hangup or reassignment, independently of monitor teardown.
- L-3, disclosure of interactive input. H-4, a reader falls back to echoing
  input. UCA-16 and CS-16, starting without `/dev/tty` leaves a reader unable
  to suppress echo. SC-18 requires a successful claim without stealing a
  terminal. Exercise a direct reader with echo off and check both the PTY
  output and the audit log. Clients must still wait for the intended prompt.

Use the installed launcher by absolute path with `-I -S`. Keep caller-controlled
working directories and Python imports out of setup and pass argv without
shell evaluation. The existing unsandboxed authority and filter refusal rules
remain. If startup reports an unknown result, inspect the target before any
retry. Reverting restores the need to run an interactive shell first. It
cannot recall output or stop processes which left the original group.

### Failure while preparing a transaction (2026-12-27, A24-D5)

<span class="rs-unreleased">Not in v0.7.0</span> SC-14/SC-15 still cover an interrupted begin that has
already published its pending record. UCA-17 would recur if the installer
assumed that a failed begin never published the record (for example after
rename but before directory sync). Conversely, reporting a failed restore
before publication sends an operator to recover a transaction that never
existed. The EXIT trap skips restoration only during preparation and only
when neither a pending entry nor a dangling link is visible. A later missing
record, a damaged record or a link still requires investigation. Preserve the
private snapshot and original failure code. The transaction tests inject
failures on both sides of publication and a signal in between. The boundary
is the managed target set. Account creation and build work can precede it.
