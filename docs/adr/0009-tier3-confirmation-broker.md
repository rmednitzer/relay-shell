# ADR 0009: Opt-in two-step confirmation broker for Tier-3 operations

- Status: Accepted
- Date: 2026-07-15
- Amended by ADR 0015 (2026-11-23): opt-in `RELAY_SHELL_CONFIRM_APPROVAL=signature`, in
  which only an operator's SSH signature over the challenge line arms a token.
- Amended by ADR 0020 (2026-12-14): the operation key also binds the hashes of the local
  files a Tier-3 command runs or reads, so a changed file needs a new confirmation
  (audited `confirm_stale` when the change is caught just before the call runs).
- See also ADR 0016 (a `[CONFIRM REQUIRED ...]` result sets the MCP `isError` flag) and
  ADR 0017 (`operation_confirm` is outside the execution lane, and a confirmed call waits
  for a slot only after this gate).
- 2026-12-15 follow-up (below): one client holds at most 64 pending tokens, and a token
  that cannot be kept is refused (`confirm_full`) instead of handed out evicted.

## Context

ADR 0002 makes the **service account**, not an internal sandbox, the trust
boundary, and ADR 0003 classifies every call into a tier. Tiered policy is a
**single-pass** admission decision (`policy.Policy.check`; modes in
[ADR 0003](0003-tiered-authority.md)): the deny list runs first in every mode,
then the mode narrows the envelope.

That leaves a gap for the highest-consequence class. A **Tier 3
(IRREVERSIBLE)** operation (`rm -rf`, `mkfs`, `dd of=/dev/…`, a destructive `>`
redirect) in the default `open` posture executes on first request with no
friction. `guarded` can refuse it wholesale, but that is all-or-nothing: an
operator who needs occasional irreversible admin work must either run `open`
(no gate) or maintain a `POLICY_ALLOW` regex. There is no *"permit, but require
a deliberate second step for this specific irreversible call"* middle ground.

A common pattern in MCP control planes is a **plan → authorize → execute**
operation broker: a privileged or destructive action is not run when first
requested; it returns a single-use, TTL-bounded authorization token, and only a
distinct second call presenting the token executes. That step forces a model
persuaded within a single turn to take a separate, auditable action before an
irreversible command runs. This ADR
adapts the pattern into `relay-shell`'s idiom.

## Decision

Add an **opt-in, additive** two-step confirmation broker for Tier-3 operations,
enforced in the one central runner (`Relay.run`) so it covers every tool
uniformly.

- **Opt-in, default off.** A new `RELAY_SHELL_CONFIRM_TIER3` setting (default
  `false`) turns it on; `RELAY_SHELL_CONFIRM_TTL` (default 120s, range 5–3600)
  bounds token lifetime. When off, `Relay.broker` is `None`, the gate block is
  skipped entirely, and the audit record is **byte-identical** to today, the
  same compatibility promise ADR 0006/0007 make.

- **A safeguard on top of policy, never a bypass.** The deny list and mode
  check in `Relay.run` run **first**, unchanged. The broker gate is consulted
  only *after* a call is already admitted, and only when
  `decision.tier == Tier.IRREVERSIBLE`. Confirmation never widens what policy
  allows; a denied call is still denied, and a `readonly`/`guarded`-refused
  Tier-3 call never reaches the broker.

- **Bound to the exact operation, not a per-tool parameter.** A token is bound
  to `sha256(tool \0 op_key)` (since ADR 0020 `op_key` also carries the hashes of the
  local files the command runs or reads), where `op_key` is built in `Relay.run` from the
  command/content probe (`policy_text`) **and** a canonical serialization of the
  full audited argument set (`audit_args`). `policy_text` fixes *what* runs
  (command + stdin + env + script body, via the `_policy_text_*` builders);
  `audit_args` fixes the operation's *target*: the `host` (SSH tools), `hosts`
  (`ssh_fanout`), `cwd` (shell tools), `session_id` (`session_send`),
  `local`/`remote` (transfer tools), which `policy_text` deliberately omits.
  Binding to both means a token armed for one target cannot be consumed against
  another (no confused-deputy replay), and the gate covers every current *and
  future* Tier-3-capable tool with **no per-wrapper token threading** and no
  risk of a new tool silently escaping it. It lives in one place, as the deny
  list and classifier already gate centrally.

- **The flow (three audited steps on the normal stream).**
    1. **plan**: a Tier-3 call with no armed confirmation returns
       `[CONFIRM REQUIRED tier 3 …: call operation_confirm(token="…") then
       re-issue this exact call within Ns.]` and is audited with
       `action=confirm_plan`. `work()` does **not** run, so there is no side effect.
    2. **arm**: a new `operation_confirm(token)` MCP tool marks that token
       armed. It is Tier 0 (it mutates only ephemeral broker state and authorizes
       nothing on its own); its audit record carries only a non-replayable token
       *fingerprint*, never the raw token.
    3. **execute**: re-issuing the *exact* same call finds the armed token,
       burns it (single-use), and proceeds to `work()`; the executed record is
       tagged `action=confirm_execute`.

- **Additive record shape.** The audit record gains one optional `action`
  field, written only when non-empty (exactly like `request_id`/`client_id`).
  Off-host parsers keep working; the default-off configuration produces a
  byte-identical record. `server_info` gains a `confirm` block (`tier3`, `ttl`,
  live `pending` count).

- **Ephemeral, process-local state.** Tokens live in an in-memory,
  lock-guarded, size-bounded, TTL-swept store. A restart drops all pending
  tokens (fail-safe: a dropped token simply re-plans), so nothing persists and
  there is no cross-restart replay. The lock guards against a second writer
  (e.g. the ADR 0006 supervisor thread), as in the audit logger; every caller
  runs on the event loop except ADR 0015 signature verification, which runs in a
  worker thread. The store holds at most 256 tokens and one client at most 64 of
  them (2026-12-15 follow-up below).

- **A tool, not a CLI verb (contrast ADR 0007).** Audit verification is an
  operator/forensic action kept *off* the tool surface; the confirm step is part
  of the model's own workflow, since the model that issued the Tier-3 call must
  take the deliberate second step. So `operation_confirm` is a registered MCP
  tool, moving the contract from 21 to **22 tools** (`tests/test_server.py::_EXPECTED`, `docs/tools.md`, README, and
  `_INSTRUCTIONS` updated in lockstep).

## What the confirmation gate provides (and what it does not)

It provides **deliberate, audited friction** for irreversible operations: an
irreversible command cannot run as an unbroken continuation of a single
request; a separate `operation_confirm` call, bound to that exact operation and
valid only briefly, must intervene, and both the intent (`confirm_plan`) and
the execution (`confirm_execute`) are on the audit trail.

It is **not** a capability reduction and not a sandbox. A client fully in
control can call `operation_confirm` itself and proceed; the value is that doing
so is a *distinct, logged, deliberate* act, raising the bar against single-turn
persuasion and leaving clearer forensics. It does not defend against a client
that has decided to destroy data and will take both steps; that residual risk is
the ADR 0002 posture, unchanged. Tier classification is heuristic (ADR 0003):
the gate is only as precise as the tier, so it is an *additional* guardrail
layered on the deny list, never a replacement for it.

## Consequences

- The audit-record schema grows one optional `action` field under
  `RELAY_SHELL_CONFIRM_TIER3=true`; documented in `docs/architecture.md`
  §"Request lifecycle" and `docs/runbook.md` §2.3. Default-off is byte-identical.
- `Relay.run` gains one gate block, skipped when the broker is `None`. The
  §3.3 security-sensitive checklist (runbook) gains the broker invariants
  (opt-in, default-off byte-identical, deny/mode-first, single-use/TTL,
  raw-token-never-logged).
- One new tool (`operation_confirm`) and one new module (`broker.py`, paired
  with `tests/test_broker.py`). `server_info` reports the live `confirm` block.
- The `inc_tool_call` metric gains a bounded `confirm_required` outcome value
  (a fixed constant, never user-controlled; the label-cardinality invariant
  holds).

## Rejected alternatives

- **Thread a `confirm` token through every Tier-3-capable tool wrapper.** Gives
  a two-call flow (no separate `operation_confirm`), but requires editing ~11
  wrappers and creates a standing footgun: any future tool that can classify
  Tier 3 but forgets the parameter would be permanently un-confirmable
  (fail-closed but broken) when the broker is on. The central gate is correct by
  construction for every tool, which for a security control outweighs saving one
  round-trip.
- **Make it a new policy *mode* (e.g. `confirm`).** Modes are a total order
  over tiers; confirmation is orthogonal (it can apply within `open` or
  `guarded`). Folding it into the mode enum would conflate "how much is
  permitted" with "what needs a second step" and complicate the four other
  places that switch on mode. A separate opt-in flag composes cleanly with any
  mode.
- **Rollback / verify commands (`rollback_command`, `verify_command`,
  `auto_rollback`) now.** Brokers of this kind often also pair an operation with
  a rollback and a post-verify command. That is a materially larger surface
  (executing *more* commands on the audited path, with their own policy/audit
  implications), deferred to the backlog (runbook §7.1) as a v2 built on this
  gate; see [ADR 0010](0010-rollback-verify-broker.md).
- **Persist tokens across restarts.** A persisted token is a replay surface, and
  losing pending tokens on restart is already fail-safe (re-plan).

## Validation outcome (2026-07-15)

Implemented and validated in the same PR (evidence in
`audit/2026-07-15-engagement.md`):

- `ruff check`, `ruff format --check`, `mypy --strict` clean. `pytest -q`:
  **391 passed / 13 deselected** (up from 374; +17 broker/wiring tests).
  `pytest -m fuzz`: 13 invariants pass. `coverage`: **94%** with subprocess
  collection (floor 90%); `broker.py` **100%**, `server.py` 96%.
- **22** MCP tools (was 21): `operation_confirm` added; `_EXPECTED`, the stdio
  e2e count, `docs/tools.md`, README, and `_INSTRUCTIONS` updated in lockstep.
- Behavior validation: default-off Tier-3 runs unchanged and the record carries
  **no** `action` field (byte-identical); enabled, a Tier-3 call is challenged
  (`confirm_plan`, no side effect; a target file survives the plan step),
  arming then re-issuing the exact call executes it (`confirm_execute`, the
  target is removed), a mismatched/expired/bad token re-challenges, a non-Tier-3
  call is unaffected, and the raw token never appears in the audit log.

### PR-review hardening

A security review of the diff (bundled `/security-review`) caught one HIGH:
the initial draft bound the token to `sha256(tool \0 policy_text)` only. Because
`policy_text` is the *command-content* probe and deliberately omits the target
(`host`, `cwd`, `session_id`, `hosts`), a token armed for one target could be
consumed against another: confirm `cwd=/tmp` then execute `cwd=/`, or confirm
one host then fan `ssh_fanout` out to the whole inventory, defeating the gate's
own "bound to the exact operation" promise. The fix widened the binding to
`op_key = policy_text \0 canonical(audit_args)` (`_confirm_op_key` in
`server.py`), since `audit_args` carries the target for every tool; the central
gate keeps the no-per-wrapper-param property. A regression test
(`test_on_token_bound_to_target_not_just_command`) pins that a token armed for
one `cwd` neither authorizes nor mutates a different `cwd`. Connection-only
modifiers that are not in the audit record (`user`/`port`/`key_path` for the SSH
tools) are not part of the binding: they change *how* the relay connects, not
*what* audited operation runs against *which* target, so a change to them alone
(same host + same command) is out of scope for the confirmation identity.

### 2026-07-15 follow-up: SSH identity folded into the binding (BRK-3)

The adversarial pass (`audit/2026-07-15-adversarial-engagement.md`) reversed the
"out of scope" call above. A concrete escalation makes it matter: confirm
`ssh_exec(host, "DROP DATABASE prod", user=readonly)`, arm, then re-issue with
`user=root`; same host+command, so the op-key matched and the token was
consumed against the escalated credential, invisible in the `confirm_plan`
record. The fix adds `user`/`port`/`key_path` to the `ssh_exec`/`ssh_spawn`
audit_args, which (since the op-key hashes `audit_args`) folds them into the
binding **and** surfaces the credential in the audit trail, a strictly better
outcome than the original scoping. Pinned by
`test_confirm_op_key_binds_ssh_identity`.

No change to policy admission, tier semantics, the no-sandbox posture, or any
existing tool's response shape. This pass added a compensating control on ADR
0003's classification; it did not move the trust boundary.

### 2026-10-14 follow-up: tokens bound to the planning client (A14-C10b)

The binding covered the operation but not who asked. Under multi-client OAuth, client B
issuing the identical call inside the TTL consumed the token that client A had planned and
armed, so B executed an irreversible operation on A's confirmation. Reproduced against the
previous code with two verified identities (`tests/test_broker_client_binding.py`).
The broker now records the verified `client_id` (the identity the audit record carries,
never request metadata; empty when there is none) when it plans a token. `arm` and
`consume` accept only the same `client_id`: a foreign `arm` is indistinguishable from an
unknown token, and a foreign `consume` neither executes nor burns the owner's token, so B
is challenged afresh and gets its own token. Unauthenticated deployments (stdio, auth off)
share the empty identity, so their behaviour is unchanged.

STPA trace (authority handover; an approval click alone is not the argument):

- L-1 An irreversible operation runs without the second step its issuer was shown.
  H-1 A confirmation granted for one requester is spent by another. SC-1 A token is usable
  only by the client it was issued to, for the operation it was issued for.
- UCA-1 (provided unsafely) `consume` releases a token to a client other than the planner.
  UCA-2 (provided unsafely) `arm` accepts a token from a client that did not plan it.
  UCA-3 (not provided) a foreign `consume` burns the owner's armed token (denial of the
  owner's confirmation); avoided because a mismatch leaves the entry untouched.
- CS-1 (UCA-1) A and B issue the same `rm`; B retries inside A's armed window. Test:
  `test_second_client_cannot_ride_the_first_clients_confirmation`. CS-2 (UCA-2) B obtains or
  guesses A's token (128-bit, so only by leak) and arms it. Test:
  `test_other_client_cannot_arm_a_token_it_did_not_plan`. CS-3 Feedback is stale across a
  restart: tokens are in-memory and die with the process (unchanged).
- Limits: this separates authenticated clients from each other; it does not stop one
  client from confirming its own operation, and an unauthenticated deployment has a single
  identity by construction. The broker remains a friction safeguard, not a sandbox
  (ADR 0002).

### 2026-11-23 follow-up: operator approval (ADR 0015)

The "a client fully in control can call `operation_confirm` itself" limit is now
addressable where it matters: [ADR 0015](0015-signed-operator-approval.md) adds an
opt-in mode in which only an SSH signature over the server-issued challenge line,
made with an allowed operator key, arms a token. The binding, TTL, single use and
client binding above are unchanged; the default (`client`) keeps this ADR's
behaviour and record shape.

### 2026-12-15 follow-up: one client cannot fill the store

Review found that the store bound (256 tokens, un-armed ones evicted first, soonest to
expire first) let one client hold every slot: a client that planned and armed 256
tokens left every later plan, from any client, evicted the moment it was minted, while
the plan still answered `[CONFIRM REQUIRED ...]` with that dead token and was audited
`confirm_plan`. That lasted until the armed tokens expired (up to the TTL).

- H-6 A client cannot confirm an operation because another client holds the whole
  store. UCA-9 (provided unsafely) `plan` hands out a token it has already evicted.
- SC-6 One client (one verified identity; unauthenticated callers share the empty one)
  holds at most 64 live tokens. Its plan past that replaces its own oldest un-armed
  token; another client's tokens are not touched for it. The store-wide rule is
  unchanged: un-armed tokens are evicted before armed ones, across clients.
- SC-7 A token that cannot be kept (the client's share, or the whole store, is all
  armed) is never handed out: the call is refused with `[REFUSED tier 3
  (IRREVERSIBLE): too many pending confirmations, all already confirmed; ...]`, the
  `isError` flag, an audit record with `denied: true` and `action: "confirm_full"`,
  and `outcome="denied"`. Nothing ran and nothing was stored. Completing the armed
  calls, or letting them expire, frees the share.
- CS-8 (UCA-9) A misbehaving or compromised OAuth client plans and arms tokens in a
  loop to lock the other clients out of Tier-3 work. With SC-6 it locks out only
  itself; SC-7 tells it why.
- Tests: `tests/test_confirm_bounds.py::test_one_client_cannot_fill_the_store`,
  `test_a_client_flood_evicts_its_own_oldest_unarmed_first`,
  `test_plan_refused_when_the_clients_share_is_all_armed`,
  `test_plan_refused_when_the_store_is_all_armed`,
  `test_unarmed_tokens_are_still_evicted_across_clients_before_armed_ones` and
  `test_server_refuses_a_plan_it_cannot_keep`.
- Limits: four clients that each arm 64 tokens still fill the store; a fifth is
  refused (not handed a dead token) until those calls complete or expire. An
  unauthenticated deployment has one identity, so its share is 64 tokens (from 256),
  still far above interactive use.
