<!--
Walk the runbook §3.1 checklist below. It enforces "documentation moves with
code": new tools, env vars and modules must be reflected in every
cross-referenced source in the same PR.

Run the local loop before pushing:

    ruff check . && ruff format --check . && mypy && pytest -q

Reference: docs/runbook.md
-->

## Summary

<!-- What changes and why, in one or two sentences. Name the backlog item
if applicable: "Closes A24-S4 (BACKLOG.md)". Move its row to the table of its
audit pass and name this pull request there. -->

## Type of change

- [ ] Bug fix
- [ ] New capability (tool / transport / auth provider)
- [ ] Security hardening
- [ ] Documentation
- [ ] Build, CI, or release automation
- [ ] Refactor / cleanup (no behavior change)

## Runbook §3.1 checklist

- [ ] CI is green on the PR head commit (lint, type-check, tests, documentation
      build, release rehearsal, CodeQL, dependency-review, pip-audit, gitleaks).
- [ ] No new file is undocumented in `docs/architecture.md` module
      table.
- [ ] No new tool is missing from `docs/tools.md`,
      `tests/test_server.py::_EXPECTED`, `_TOOL_HINTS` and `_INSTRUCTIONS` in `server.py`,
      and the README capability tables; a run-to-completion tool is added to
      `EXECUTION_LANE_TOOLS` (ADR 0017).
- [ ] No new MCP resource is missing from `docs/tools.md` §Resources and the README.
- [ ] No new env var is missing from `.env.example`, `Settings`, and
      `docs/deployment.md` §8c (`auth_*` also in `docs/auth.md` and `SECURITY.md`).
- [ ] No new metric is missing from `docs/deployment.md` §9a and the README.
- [ ] A new permissive setting has a matching entry in `notices.config_warnings`, and the
      default configuration still refuses no command (ADR 0013).
- [ ] Dependency changes justify the addition in the PR body, align
      `pyproject.toml`, `requirements.txt` and the matching `requirements/*.in`
      scope, and regenerate all affected runtime/development/tooling hash locks
      for both qualified profiles (runbook §6.6 and `requirements/README.md`).

## Security-sensitive diff (runbook §3.3)

Tick if this PR touches any of: `patterns.py`, `audit.py`, `redaction.py`,
`policy.py`, the `Relay.run()` body or a resource handler in `server.py`,
`auth/oauth.py`, `auth/admin.py`, `auth/resource.py`, `metrics.py`, `seccomp.py`,
`broker.py`, `binding.py`, `shellsyntax.py`, `approval.py`, `sshpool.py`, `verifier.py`,
`deploy/install*.sh`, `deploy/Caddyfile`, `deploy/evidence/*`,
or the release/SBOM workflows and their tooling locks. (Full list with rationale:
runbook §3.3.)

- [ ] This PR is security-sensitive.

If ticked, also confirm:

- [ ] `/security-review` was run on the diff (or the manual checklist
      in runbook §3.3 was walked).
- [ ] Audit-record fields unchanged (`ts, tool, tier, denied, args,
      output_sha256, output_len, exit_code`, plus the optional `request_id`,
      `client_id`, `action`, `content`, `confirm_consumed`, `escaped` and chain
      fields); output body still hashed only.
- [ ] For launch changes, syscall auditing off preserves the per-call record
      and direct one-shot launch. With auditing off and on, the isolated
      local PTY launcher claims only its inherited slave before exec.
      Checked bounded startup, failed claim without retry, cleanup, foreground
      Ctrl-C and a direct `/dev/tty` reader with echo off (ADR 0014).
- [ ] `policy_text` passed to `Relay.run()` covers every byte the
      executor will see (command + stdin + env_json + script body).
- [ ] Redaction patterns have paired over-scrub and under-scrub tests.

## Test plan

<!-- How was this verified locally? For behavior changes, name the new
test(s); for other server changes the full local loop is usually enough. -->

- [ ] `ruff check . && ruff format --check . && mypy && pytest -q`
      passes locally.
- [ ] New behavior has a paired test (under `tests/`).
- [ ] Classifier or redactor change: `pytest -m fuzz -v` passes.
- [ ] Docs change: the strict site build and `scripts/check_docs_site.py` pass.
- [ ] A user-visible change is under `[Unreleased]` in `CHANGELOG.md`.
- [ ] Every commit is signed.

## Risk and rollback

<!-- Skipped checks, remaining risks and how to roll back. For a change to
control, authority, recovery or isolation, link the STPA and threat analysis.
Otherwise say in one line why it does not apply. See AGENTS.md. -->
