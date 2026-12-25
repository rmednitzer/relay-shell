---
name: Feature request
about: Propose a new tool, transport, auth provider, or capability.
title: "[feature] "
labels: ["enhancement"]
---

<!--
Check `BACKLOG.md` and runbook §7 (planned capabilities) first. If the request
is already there, reference its ID (e.g. BRK-2) so the maintainer can link the
discussion to the existing item instead of treating it as a duplicate.

Runbook §6 has recipes for adding tools / transports / auth providers /
policy heuristics / redaction rules; skim the relevant one if you plan to
send the PR yourself.
-->

## Problem

<!-- The operational need this addresses. Not "add X" but "I cannot do
Y today because Z." -->

## Proposal

<!-- The change in one paragraph. Tool name (if applicable), default
tier, the parameters it takes, the shape of the response, the failure
modes. -->

## Capability impact

- [ ] Adds a new tool. Default tier: <!-- 0 / 1 / 2 / 3 -->
- [ ] Adds a new transport (`stdio` / `streamable-http` / other).
- [ ] Adds a new auth provider.
- [ ] Adds a new policy heuristic.
- [ ] Adds a new redaction rule.
- [ ] Adds a new env var (`RELAY_SHELL_*`).
- [ ] Adds a new metric or HTTP route.
- [ ] Adds a new runtime dependency.
- [ ] Changes the audit-record shape or the result grammar (`docs/tools.md`, Errors).

## Alternatives considered

<!-- Existing tools that almost solve this; why they fall short. If the
operator can already accomplish this via composition (e.g. `shell_exec`
plus a script) and the only ask is ergonomics, say so explicitly. -->

## Documentation and tests this will need (best guess)

<!-- Reference the runbook §6 recipe. A new transport, auth provider or
policy category, or a change to the audit-record shape, needs an ADR first.
For a new tool that is:
- an entry in `docs/tools.md` (tier, parameters, annotations row)
- an entry in `tests/test_server.py::_EXPECTED` plus the `len()` assertion
- a `_TOOL_HINTS` row and a mention in `_INSTRUCTIONS` in `server.py`
- a decision on `EXECUTION_LANE_TOOLS` (run-to-completion tools only, ADR 0017)
- an entry in the README capability tables
- a unit test of the underlying helper
- a wiring test that exercises the tool through `MCPServer` -->

## Out of scope

<!-- Anything related you do *not* want addressed in the same PR. -->
