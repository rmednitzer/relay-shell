# Contributing to relay-shell

`relay-shell` is a small, security-sensitive project; these rules keep it that
way without making contribution painful.

Participation is governed by the
[Code of Conduct](CODE_OF_CONDUCT.md) (Contributor Covenant 2.1).

This document is the entry point: scope, branch naming, the local loop, the
docs-with-code requirement, and how security-sensitive PRs are handled. The
step-by-step procedures live in [`docs/runbook.md`](docs/runbook.md); follow
the runbook section linked inline.

## Scope

`relay-shell` is operator infrastructure for shell and SSH operations
over MCP. We accept changes that:

- Add or improve **tools** (local shell, SSH, sessions, diagnostics).
- Add or improve **transports**, **auth providers**, or **policy
  heuristics**.
- Improve **auditability**, **redaction**, **bounds**, or **error
  containment**.
- Improve **deployment** (systemd, edge TLS, log shipping, packaging).
- Improve **documentation**, **tests**, or **release automation**.

We do **not** accept changes that reduce capability without an explicit
compensating control, hide execution paths from the audit pipeline,
weaken the deny list, or introduce an internal sandbox (see
[`docs/adr/0002-no-sandbox-full-access.md`](docs/adr/0002-no-sandbox-full-access.md)).

Before opening a non-trivial PR, check whether the change is already in
the backlog at [`docs/runbook.md`](docs/runbook.md) §7. If it is, the
PR description should reference the backlog item (e.g. "Closes F-6").
If not, consider opening an issue first. The repository ships a
feature-request issue template (under `.github/ISSUE_TEMPLATE/`) that
lists the questions a feature proposal should answer.

## Branch naming

- Develop on a fresh branch from `main` per logical change. Do not
  reuse a previous task branch.
- Use a short, descriptive slug: `claude/contributing-md`,
  `fix/audit-append-only`, `feat/ssh-keyscan`.
- One backlog item per branch unless two items are inseparable.

## Local loop

The canonical sequence matches `docs/runbook.md` §4.1; duration depends on the
host and enabled integration checks:

```bash
# Ubuntu 24.04 / CPython 3.12 example; use python3.14 and the
# development-py3.14.txt lock together on Ubuntu 26.04.
python3.12 -m venv .venv && . .venv/bin/activate
python -m pip install --only-binary=:all: --require-hashes -r requirements-bootstrap.txt
python -m pip install --only-binary=:all: --require-hashes -r requirements/development-py3.12.txt
python -m pip install --no-deps --no-build-isolation -e ".[dev]"
python -m pip check

ruff check .
ruff format --check .
mypy
pytest -q
```

Use CPython 3.12 on Ubuntu 24.04 LTS or CPython 3.14 on Ubuntu 26.04 LTS,
with the matching development lock. Other profiles are not qualified.

To exercise the rehearsal cache check locally, put Node.js 24 on `PATH`.
The action has no npm dependencies. Without Node.js, pytest skips its
execution test locally. GitHub Actions requires the test to run.

### Pre-commit

The repository ships a `.pre-commit-config.yaml` that mirrors the
local loop above (the ban on `requests` / `urllib3`, which would block the event loop,
is enforced by ruff's `TID` `banned-api` rule).
Install it once after the venv setup:

```bash
pre-commit install            # set up the git hook
pre-commit run --all-files    # one-time sweep
```

The hooks are advisory locally. CI runs the same ruff and mypy gates directly.

### Documentation build

Documentation validation runs on every PR and is required by the CI aggregate.
To reproduce the Pages build, use a fresh Python 3.12 environment at the
repository root, separate from the development profile.

```bash
python3.12 -m venv .venv-docs
.venv-docs/bin/python -m pip install --only-binary=:all: --require-hashes -r requirements-bootstrap.txt
.venv-docs/bin/python -m pip install --only-binary=:all: --require-hashes -r requirements-docs.txt
.venv-docs/bin/python -m pip check
.venv-docs/bin/zensical build --config-file mkdocs.yml --clean --strict
.venv-docs/bin/python -I scripts/check_docs_site.py
```

Zensical reads the existing `mkdocs.yml` and writes the site to `site/`.
Keep an `id` for the previous bookmark when renaming a heading. Run both
checks. The strict build validates Markdown links. The site check resolves
local links, navigation, downloads and fragments against the rendered files.
It also checks the repository link, the theme's automatic statistics hook
and copied templates. The same command compares generated JavaScript with
the installed UI wheel's file list and SHA-256 digests, checks the bundle
and search worker URLs on every page and resolves each search result.
Run it in the same environment as the build. It does not execute JavaScript.

After a theme or generator change, run
`.venv-docs/bin/zensical serve --config-file mkdocs.yml`. Open a
fresh browser profile with the network panel recording. Reload the overview,
search for `operation_confirm` and follow the result to the tool reference.
Check the mobile menu and the repository and edit link destinations.
Reopen a few old bookmarks several times from other pages. After the page
finishes loading, the heading should remain visible below the header.
Before following an external link, all page and search requests should stay
on the preview origin. Stop publication on any unexpected request or broken link.

If a wheel or hash is missing, check the lock against its input and upstream release.
See [the lock refresh procedure](docs/runbook.md#refresh-the-dependency-locks).
PR runs cannot upload or deploy Pages artifacts.

A green local loop is the bar before pushing. If a check fails only in CI,
compare the revision, locked dependencies, OS,
interpreter, privileges and test isolation before assigning the cause. Fix the
reproduced defect; do not weaken a check to obtain a green result. The
full validation phase (targeted runs, coverage, manual smokes) is in
[`docs/runbook.md`](docs/runbook.md) §4.

## Documentation moves with code

If a PR changes the externally observable surface, the documentation
changes in the same PR. The full cross-reference checklist lives in
[`docs/runbook.md`](docs/runbook.md) §3.1 and in the PR template; the
short version:

| If you change                | Also update                                                                            |
|------------------------------|----------------------------------------------------------------------------------------|
| Add or remove a tool         | `docs/tools.md`, `tests/test_server.py::_EXPECTED`, README capability tables, `_INSTRUCTIONS` and `_TOOL_HINTS` in `server.py`, `lanes.EXECUTION_LANE_TOOLS` and `tests/test_execution_lane.py` for a run-to-completion tool (runbook §6.1) |
| Add or remove an env var     | `.env.example`, `Settings`, `docs/deployment.md` (and `notices.config_warnings` if it widens access) |
| Add or change a module       | `docs/architecture.md` module table                                                    |
| Add or change a metric       | `docs/deployment.md` §9a, the README observability paragraph, `tests/test_metrics.py`  |
| Add a runtime dependency     | `pyproject.toml` bound, `requirements.txt` pin, `requirements/runtime.in`, all affected runtime/development hashed profiles, and a justification in the PR body |
| Change dependency/build/audit tooling | Matching `.in` inputs and all affected hashed outputs using their recorded commands (runbook §6.6), `tests/test_release_workflows.py` |
| Change audit-record fields   | `docs/architecture.md` request lifecycle, `tests/test_audit.py`, runbook §2.3          |
| Change a redaction/tier pattern | `src/relay_shell/patterns.py` (bump `PATTERNS_VERSION`), paired over-scrub/under-scrub (redaction) or positive/near-miss (policy) tests in `tests/test_patterns.py`, runbook §6.4 (policy heuristics) / §6.5 (redaction rules) |

If the PR adds a new `.md` file under `docs/`, add it to `mkdocs.yml` `nav:` and
`docs/index.md` (runbook §8).

## Tests

Every behavior change has a paired test. The recipes for the common
cases are in [`docs/runbook.md`](docs/runbook.md) §6. Two patterns
worth calling out explicitly:

- **Redaction patterns** require an over-scrub **and** an under-scrub
  test. The `test_redact_cli_flag_does_not_eat_next_flag` family is
  the model. Past PRs have repeatedly broken adjacent argv tokens.
- **Policy regexes** require a positive **and** a near-miss negative
  test. Deny patterns are enforced before mode admission, but match text rather
  than shell semantics and do not provide containment. Classification heuristics
  drive notices and audit tiers in `open` mode.

`pytest-asyncio` mode is `auto`; coroutines do not need a marker.

## Security-sensitive PRs

A PR is security-sensitive if it touches any of: `patterns.py`, `audit.py`,
`redaction.py`, `policy.py`, the `Relay.run()` body or a resource handler in
`server.py`, `auth/oauth.py`, `metrics.py`, `seccomp.py`, `broker.py`, `binding.py`,
`approval.py`, `sshpool.py`, `verifier.py`, `deploy/install*.sh`, `deploy/Caddyfile`, `deploy/evidence/*`, or the
release/SBOM workflows and their tooling locks (the canonical list, with per-file
rationale, is runbook §3.3). The PR-template checklist (under
`.github/`) has a section for these; tick it and walk the runbook §3.3
checklist before requesting review.

For PRs that touch the audit-record shape, the policy admission path,
or anything that writes systemd units / EnvironmentFiles, expect a
second reviewer and a slower merge cadence. That is the trade-off for
running unsandboxed by design.

For suspected vulnerabilities, **do not open a public issue with a
working exploit**. Open a private security advisory on the repository
(`Security` tab → `Report a vulnerability`) or open an issue without
exploit detail and request a private channel. The disclosure process,
scope and response targets are in [`SECURITY.md`](SECURITY.md).

## Architecturally significant changes

Adding a new transport, a new auth provider, or any change to the
audit format requires an ADR under `docs/adr/` before code lands.
The runbook §6.2-6.5 recipes describe what each new category needs.
A change to the no-sandbox posture is out of scope; open an issue for
discussion before writing the ADR.

## Reviewing your own PR

Before requesting review, read the diff as if it were someone else's:

- Does every new branch in `policy.py` / `redaction.py` have a test?
- Does the PR description say *why*, not just *what*?
- Is anything in `[Unreleased]` in `CHANGELOG.md`?
- If you added a tool, does `tests/test_server.py::_EXPECTED` reflect
  it and does the `len()` assertion still pass?

These recur in the runbook §3.4 "common review failures" list.

## Code style and discipline

- `ruff check . && ruff format --check .` must pass. The line length
  is 100, target version is `py312`.
- `mypy` is strict for the package and relaxed only for
  `relay_shell.server` (MCPServer) and `asyncssh` (no stubs). Prefer
  narrowing an override in `pyproject.toml` over `# type: ignore` in
  the file.
- No new runtime dependency without a justification in the PR body.
- Tests never write a deployment's audit log or OAuth state: `tests/conftest.py`
  fails any test that builds an `AuditLogger` or OAuth store under the default
  `/var/log/relay-shell` or `/var/lib/relay-shell`. Use `tmp_path` (the `settings`
  fixture does).
- Tools never raise into the transport. Always return a bounded string. A
  failure string a work function returns without raising must start with a
  documented prefix (`[ERROR: `, `[TIMEOUT after `) so `Relay.run` flags the
  result `isError` (ADR 0016); a new refusal path in the runner calls
  `outcome.mark_failed()`.

## License

By contributing you agree your contribution is licensed under
Apache-2.0, matching the rest of the project. See
[`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).


## Dependency automation

Renovate policy is owned by this repository in `renovate.json5`. It does not
inherit another project’s policy. Keep update grouping, release-age delays,
major-version review and lock-maintenance behavior explicit here. Built-in
Renovate presets supply standard defaults; repository-specific decisions remain
local. Review policy changes and actual dependency extraction before merging.


## CI run ownership

The PR-validation workflows coalesce first attempts for the same PR.
Manual reruns use separate run-ID/attempt groups, so rerunning an old revision
cannot cancel or replace current-head validation. Non-PR invocations also use
unique run-ID/attempt groups to preserve each revision's evidence.
GitHub does not guarantee chronological ordering of initial attempts: a late event
can still interrupt another initial attempt. Required checks bind to the current
head; a cancelled current-head check needs a successful rerun before merge.
Explicit diagnostic/publication serialization in other workflows remains separate. Reusable
workflows have distinct file prefixes to avoid cancelling a caller or sibling.
Cancelling an obsolete PR run is not a successful check; the current head still
needs all required results. Revision identity and signing gates remain separate.
Publication workflows keep their own serialization and cache isolation.
