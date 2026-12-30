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
[`BACKLOG.md`](BACKLOG.md) (findings) or [runbook §7](docs/runbook.md#7-backlog)
(planned capabilities). If it is, name the item in the PR description
(e.g. "Closes A24-S4"). If not, consider opening an issue first. The repository ships a
feature-request issue template (under `.github/ISSUE_TEMPLATE/`) that
lists the questions a feature proposal should answer.

## Branch naming

- Develop on a fresh branch from `main` per logical change. Do not
  reuse a previous task branch.
- Use a short, descriptive slug: `claude/contributing-md`,
  `fix/audit-append-only`, `feat/ssh-keyscan`.
- One backlog item per branch unless two items are inseparable.

## Commits and merging

The rules on `main` are enforced by GitHub:

- **Sign every commit** before you push. `main` accepts only verified signatures, and
  one unsigned commit on a branch can block the merge. To sign with an SSH key, set
  `git config gpg.format ssh`, `git config user.signingkey <path to your public key>` and
  `git config commit.gpgsign true`, and load the private key into `ssh-agent`. Add the
  public key to your GitHub account as a signing key.
- **Linear history.** The branch must be up to date with `main`. Force pushes to `main`
  and its deletion are blocked.
- **All required checks pass** on the current head, including the documentation build and
  the release rehearsal, and every review thread is resolved.

Without write access, work on a fork and open the pull request from it.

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

The repository ships a `.pre-commit-config.yaml` that runs the ruff and mypy
steps of the local loop above plus file hygiene checks. It does not run the
tests, so run `pytest -q` yourself. Ruff's `banned-api` rule flags `requests` and `urllib3`
to protect the event loop. It also flags direct uses of
`anyio.open_process` and `anyio.run_process`. Check indirect process launch
separately during [advisory review](docs/runbook.md#independent-advisory-review).
Install it once after the venv setup:

```bash
pre-commit install            # set up the git hook
pre-commit run --all-files    # one-time sweep
```

The hooks are advisory locally. CI runs the same ruff and mypy gates directly.
Keep remote hook revisions at full commit IDs. Check
the upstream tag and hook manifest before accepting a new ID from
`pre-commit autoupdate --freeze`. Match the frozen ruff tag to both
development profiles. The hook revision alone does not pin every tool
its installer can fetch.

### Distribution notices

Retain LICENSE and NOTICE in both package forms. For adapted third-party files,
retain their attribution and applicable notice beside the delivered source.
`tests/test_distribution_licenses.py` builds and inspects the actual wheel and
source archive; run it after changing package inclusion or notices. Keep source
files and wheel-only contents distinct when recording distribution licenses.

The SBOM delivery helper belongs to the separate `requirements-sbom.txt`
environment. Its archive/metadata policy tests use the development profile;
the dedicated Python 3.14 CI step runs the normal generation integration with
locked tool/runtime environments. Keep those tools out of the relay runtime.
Do not replace an unknown dependency assertion with a serializer's empty leaf.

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
Keep an `id` for the previous bookmark when renaming a heading.
Indent everything that belongs to a list item by four spaces: nested items,
paragraphs and code blocks. GitHub also nests with less, the site does not.
Leave a blank line before a list that follows a paragraph, and between a
paragraph in an item and the next item.
`tests/test_release_documentation.py` checks both.

Run both checks. The strict build validates Markdown links. The site check resolves
local links, navigation, downloads and fragments against the rendered files.
It also checks the repository link, the theme's automatic statistics hook
and copied templates. The same command compares generated JavaScript with
the installed UI wheel's file list and SHA-256 digests, checks the bundle
and search worker URLs on every page and resolves each search result.
Run it in the same environment as the build. It does not execute JavaScript.

After a theme, stylesheet or generator change, run
`.venv-docs/bin/zensical serve --config-file mkdocs.yml`. Open a
fresh browser profile with the network panel recording. Reload the overview,
search for `operation_confirm` and follow the result to the tool reference.
Check the mobile menu and the repository and edit link destinations.
Reopen a few old bookmarks several times from other pages. After the page
finishes loading, the heading should remain visible below the header.
Press Tab and Shift+Tab through a guide at desktop and phone width: the focus stays
visible and the header never covers it. In both colour schemes, normal text needs a
contrast of 4.5:1. The target is WCAG 2.2 AA. Do not claim conformance.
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
| Add or remove an env var     | `.env.example`, `Settings`, `docs/deployment.md` §8c (and `notices.config_warnings` if it widens access; `docs/auth.md` and `SECURITY.md` for `auth_*`) |
| Add or change a module       | `docs/architecture.md` module table                                                    |
| Add or change a metric       | `docs/deployment.md` §9a, the README observability paragraph, `tests/test_metrics.py`  |
| Add a runtime dependency     | `pyproject.toml` bound, `requirements.txt` pin, `requirements/runtime.in`, all affected runtime/development hashed profiles, and a justification in the PR body |
| Change dependency/build/audit tooling | Matching `.in` inputs and all affected hashed outputs using their recorded commands (runbook §6.6), `tests/test_release_workflows.py` |
| Change audit-record fields   | `docs/architecture.md` request lifecycle, `tests/test_audit.py`, runbook §2.3          |
| Move the `mcp` or `asyncssh` pin | ADR 0001 (one dated line), README, `docs/architecture.md` (runbook §8)     |
| Merge a feature before its release | A "Not in vX.Y.Z" marker where a guide describes it (runbook §8)                |
| Change a redaction/tier pattern | `src/relay_shell/patterns.py` (bump `PATTERNS_VERSION`), paired over-scrub/under-scrub (redaction) or positive/near-miss (policy) tests in `tests/test_patterns.py`, runbook §6.4 (policy heuristics) / §6.5 (redaction rules) |

If the PR adds a new `.md` file under `docs/`, add it to `mkdocs.yml` `nav:` and
`docs/index.md` (runbook §8). A new ADR also goes into `docs/adr/README.md`.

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

After a change to the classifier or the redactor, also run `pytest -m fuzz -v`. Plain
`pytest` leaves these tests out.

`pytest-asyncio` mode is `auto`; coroutines do not need a marker.

## Security-sensitive PRs

A PR is security-sensitive if it touches any of: `patterns.py`, `audit.py`,
`redaction.py`, `policy.py`, the `Relay.run()` body or a resource handler in
`server.py`, `auth/oauth.py`, `auth/admin.py`, `auth/resource.py`, `metrics.py`,
`seccomp.py`, `broker.py`, `binding.py`, `shellsyntax.py`, `approval.py`, `sshpool.py`, `verifier.py`,
`deploy/install*.sh`, `deploy/Caddyfile`, `deploy/evidence/*`, or the
release/SBOM workflows and their tooling locks (the canonical list, with per-file
rationale, is runbook §3.3). The PR-template checklist (under
`.github/`) has a section for these; tick it and walk the runbook §3.3
checklist before requesting review.

For launch changes, keep the per-call record byte-identical and one-shot
launches direct with syscall auditing off. Local PTYs
use the isolated launcher in both modes. Check that the fresh session leader
claims only the inherited slave before exec and that a failed claim stops
the launch without retry. Verify bounded startup, cleanup, foreground Ctrl-C
and a direct `/dev/tty` reader with echo off (ADR 0014, runbook §3.3).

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

Adding a new transport, a new auth provider or a new policy category, or any
change to the audit format, requires an ADR under `docs/adr/` before code lands.
The runbook §6.2-6.5 recipes describe what each new category needs.
A change to the no-sandbox posture is out of scope; open an issue for
discussion before writing the ADR.

## Reviewing your own PR

Before requesting review, read the diff as if it were someone else's:

- Does every new branch in `policy.py` / `redaction.py` have a test?
- Does the PR description say *why*, not just *what*, and name skipped checks,
  remaining risks and the rollback?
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

## Dependency automation

Renovate policy is owned by this repository in `renovate.json5`. It does not
inherit another project's policy. Keep update grouping, release-age delays,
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

## License

By contributing you agree your contribution is licensed under
Apache-2.0, matching the rest of the project. See
[`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
