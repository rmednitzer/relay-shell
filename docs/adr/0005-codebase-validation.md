# ADR 0005: Codebase validation against known-good sources

- Status: Accepted
- Date: 2026-05-24
- Note (2026-12-14): since the `mcp` v2 migration (ADR 0001, 2026-08-12) the step-3
  targets are `mcp.server.mcpserver.MCPServer` and its `Context`; `host`, `port`,
  `stateless_http` and `json_response` are `run()` keyword arguments
  (`http_transport_kwargs()` in `server.py`), not constructor arguments. The
  `mcp.server.auth.provider` and `mcp.shared.auth` targets are unchanged.
- Note (2026-12-23): for SDK 2.4, use the [current validation targets](#validation-outcome-2026-12-23)
  in place of the original FastMCP and client-identity checks below. The
  [2026-12-24 outcome](#validation-outcome-2026-12-24) confirmed them.

## Context

ADR 0002 makes the trust boundary the **service account**, not an internal
sandbox; ADRs 0003 and 0004 add the compensating controls (tiered authority,
audited execution, edge TLS). All three rest on a contract with upstream
sources: the `mcp` SDK (FastMCP, the OAuth provider interface, the resource
and tool decorators), `asyncssh` (the SSH semantics we expose), and
`pydantic-settings` (the configuration layer). If any of those drifts
silently (a renamed kwarg, a removed method, a relaxed default), the
documented guarantees stop being load-bearing.

The runbook §2 codifies the audit pass, but it had not been executed
end-to-end against the *actual upstream surfaces* on the pinned versions
since the original release. This ADR records the methodology, the result,
and the drift the pass surfaced.

## Decision

Treat a repeatable validation pass against the upstream APIs as a first-class
operating procedure, owned by the runbook §2 (Audit). The pass produces, in
this order:

1. **Code index.** `git ls-files`, line counts for every package and test
   file, the registered tool set (from `FastMCP.list_tools()`), and the
   registered resource URIs.
2. **Quality gates.** `ruff check`, `ruff format --check`, `mypy --strict`,
   `pytest -q`, and `coverage report` with subprocess collection wired
   (runbook §4.3) so the stdio e2e contributes.
3. **Upstream surface validation.** Import every dependency the code
   touches and assert that the symbols and signatures we rely on still
   exist on the pinned version:
    - `mcp.server.fastmcp.FastMCP.__init__` accepts the kwargs `build_server`
      passes (`instructions`, `host`, `port`, `stateless_http`,
      `json_response`, `auth`, `auth_server_provider`).
    - `mcp.server.fastmcp.Context` exposes `request_id` and `client_id`
      (the audit pipeline reads both best-effort).
    - `mcp.server.auth.provider.OAuthAuthorizationServerProvider` advertises
      the nine methods `FileOAuthProvider` implements (`authorize`,
      `exchange_authorization_code`, `exchange_refresh_token`, `get_client`,
      `load_access_token`, `load_authorization_code`, `load_refresh_token`,
      `register_client`, `revoke_token`).
    - `mcp.server.auth.provider.AuthorizationParams` exposes the fields the
      provider reads (`code_challenge`, `redirect_uri`,
      `redirect_uri_provided_explicitly`, `scopes`, `state`, `resource`).
    - `mcp.shared.auth.OAuthClientInformationFull` /
      `mcp.shared.auth.OAuthToken` carry the fields the provider sets.
    - `asyncssh.connect` accepts `known_hosts`, `username`, `port`,
      `client_keys`, `connect_timeout`, `config`, `tunnel`,
      `keepalive_interval`, the surface the pool relies on.
4. **Behavior validation.** Drive at least one real tool through
   `build_server(...).call_tool(...)`, then inspect the resulting audit
   record on disk and confirm:
    - the record schema (`ts`, `tool`, `tier`, `denied`, `args`,
      `output_sha256`, `output_len`, `exit_code`) is intact;
    - the output body is *not* present in the record (only its hash);
    - a sample of tier classifications matches the table in ADR 0003;
    - canonical redaction inputs (Bearer, AWS SigV4, MySQL `-p`, URL
      creds, PEM block, GitHub token, `--password "two words"`) all
      produce the documented redacted output and `ssh -p22` is *not*
      redacted (the well-known under-scrub regression).
5. **Findings**: any code/doc mismatch surfaced by steps 1-4 becomes a
   line item with a severity (P0 release-blocker through P3 nice-to-fix)
   and a resolution that lands in the same PR.

## Validation outcome (2026-05-24)

All four steps passed without code-level regressions:

- 21 MCP tools registered, matching `tests/test_server.py::_EXPECTED` and
  `docs/tools.md`.
- 3 MCP resources registered, matching `docs/tools.md` §Resources.
- `ruff check`, `ruff format --check`, `mypy --strict` clean.
- `pytest -q`: 195 passed, 13 deselected (the `fuzz` marker is
  nightly-only by design; see `pyproject.toml`).
- `coverage`: 89% with subprocess collection enabled (floor is 85%).
- Every upstream symbol in step 3 resolved on the pinned versions.
- The audit record schema and the redaction / tier samples in step 4
  match the documented behavior verbatim.

Three documentation-drift findings were surfaced and **fixed in the same
PR that lands this ADR**, so they do not survive past 0005:

| ID    | Severity | Subject                                                                                   | Resolution |
|-------|----------|-------------------------------------------------------------------------------------------|------------|
| F-001 | P2       | `requirements.txt` pinned `starlette==1.0.0` / `PyJWT==2.12.1` / `ruff==0.15.13` while `pip install -e ".[dev]"` resolved `1.1.0` / `2.13.0` / `0.15.14`; the file header claimed "validated build set" but the pins did not match reality. | Pins refreshed to the actually-tested set; header reworded to "validated against the current development matrix". |
| F-002 | P2       | `docs/runbook.md` §4.3 still said "CI floor: 75%, current ~78%". The floor moved to 85% in B-022 and measured coverage is 89%.                                                                | Header and body of §4.3 updated to "CI floor: 85%, current ~89%". |
| F-003 | P3       | `docs/runbook.md` §3.4 referenced the obsolete tool-count assertion `len(names) == 18`. Actual: `tests/test_server.py:36` asserts `21`.                                                       | Reference updated to `21`. |

No security findings, no capability regressions. The ADR 0002 boundary and
ADR 0003 admission semantics hold byte-for-byte against the current code.

## Validation outcome (2026-05-31)

Re-ran steps 1-4 against the same pinned surfaces. The gates and the
upstream contract are still green:

- 21 MCP tools registered, matching `tests/test_server.py::_EXPECTED`
  and `docs/tools.md`; 3 MCP resources registered.
- `ruff check`, `ruff format --check`, `mypy --strict` clean.
- `pytest -q`: 250 passed, 13 deselected (up from 195/244 as the
  redaction-coverage tests below landed; `fuzz` is nightly-only by design).
  `pytest -m fuzz`: 13 property invariants pass, including `redact`
  idempotency on the new shapes.
- `coverage`: 92% with subprocess collection (floor 90%);
  `patterns.py` and `redaction.py` at 100%.
- Every upstream symbol in step 3 still resolves on `mcp==1.27.1` /
  `asyncssh` 2.23.0 (FastMCP kwargs, `Context` ids, the nine OAuth
  provider methods, `AuthorizationParams` fields, the eight
  `asyncssh.connect` option kwargs, `OAuthToken` fields).

Step 4 surfaced one security finding against the *redaction* sample
set, fixed in the same PR:

| ID    | Severity | Subject                                                                                                                                                                                                                                  | Resolution |
|-------|----------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|------------|
| F-004 | P2       | The whole-match `REDACTION_PATTERNS` set covered GitHub / OpenAI(`sk-`) / AWS(`AKIA`) / Slack(`xox*`) but missed several of the most common structurally-anchored secret shapes when they arrive *bare* in an audited argument (a JSON body, a log line, a flag the CLI-flag prefix list does not name): Google API key (`AIza`), Google OAuth token (`ya29.`), Stripe `sk_`/`rk_` keys, GitLab `glpat-`, npm `npm_`, PyPI `pypi-`, and JWTs. The OpenAI `sk-` shape also missed the `sk-proj-`/`sk-svcacct-`/`sk-admin-` prefixes (an internal hyphen broke the run). Secret leakage into the audit log is in `SECURITY.md` §Scope. | Added the seven shapes and widened the OpenAI prefix in `src/relay_shell/patterns.py`; anchors and length floors track the canonical secret-scanning rulesets (gitleaks / GitHub secret scanning). `PATTERNS_VERSION` bumped `"3"` → `"4"`. Paired over-scrub / under-scrub tests in `tests/test_patterns.py` (lines under `test_openai_project_and_service_keys` through `test_registry_and_jwt_shapes_positive_and_negative`) and a bare-in-args scenario in `tests/test_redaction.py`. `redaction.py` docstring and `SECURITY.md` redaction bullet updated. |

PR review (Copilot + Codex) further hardened the F-004 fix before merge:
the provider-token bodies were made to run unbounded from their length
floor and to admit each token's full alphabet (Google OAuth `ya29.` dots,
OpenAI `sk-proj-`/`sk-svcacct-`/`sk-admin-` URL-safe separators), and the
JWT rule's payload/signature floor was lowered so a compact JWT with a
small claim set is still redacted. The intent in every case is the same:
a match must collapse the *whole* token, never leave a tail, and never
miss a valid-but-compact credential. Regression fixtures pinning each
edge live in `tests/test_patterns.py`.

No capability regressions; no change to policy admission, the audit
record schema, or any tool's response shape. The ADR 0002 boundary and
ADR 0003 tier semantics are unchanged: this pass hardened a compensating
control, it did not move the boundary.

## Validation outcome (2026-06-01)

Re-ran steps 1-4. This pass also landed [ADR 0007](0007-audit-hash-chain.md)
(tamper-evident audit hash chain), so step 4 was extended to cover the chain.
The broader engagement is recorded in
[`audit/2026-06-01-engagement.md`](https://github.com/rmednitzer/relay-shell/blob/main/audit/2026-06-01-engagement.md).

- 21 MCP tools and 3 resources registered, matching
  `tests/test_server.py::_EXPECTED` and `docs/tools.md`. ADR 0007 adds a
  **CLI verb** (`--verify-audit`), not a tool, so the tool contract is
  unchanged.
- `ruff check`, `ruff format --check`, `mypy --strict` clean.
- `pytest -q`: 277 passed, 13 deselected (up from 250; +27 tests for the
  chain emit/resume, the `verify_chain` tamper / head-truncation /
  tail-truncation cases, the config cross-field validator, and the
  fail-closed `--verify-audit` CLI incl. `--segment`). `pytest -m fuzz`:
  13 invariants pass.
- `coverage`: 92% with subprocess collection (floor 90%); `config.py`
  99%, `audit.py` 95%, `patterns.py` / `redaction.py` / `policy.py` 100%.
- Every upstream symbol in step 3 still resolves on `mcp==1.27.1` /
  `asyncssh` 2.23.0; `pydantic` `model_validator(mode="after")` (the new
  cross-field `audit_chain`→`jsonl` guard) resolves on the pinned
  `pydantic>=2.11`.
- Step 4 audit-record schema: the default-off record is byte-identical to
  the 2026-05-31 pass; with `RELAY_SHELL_AUDIT_CHAIN=true` it gains exactly
  `seq`/`prev`/`chain` and `verify_chain` confirms a clean chain and flags
  edit / forgery / deletion / reorder / garbage-line / non-genesis-anchor.

| ID    | Severity | Subject                                                                                                                                                                                                 | Resolution |
|-------|----------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|------------|
| F-005 | P3       | `docs/runbook.md` §5.1 still listed **C-005** (`Inventory` field naming) as an open consolidation candidate. It was closed in PR #57 (`Inventory(ssh_config=...)` ctor + `ssh_config_file` resolved-iff-exists property), as recorded in `audit/2026-05-27-engagement.md` §2.2/§3 and `CHANGELOG.md`. The code carries no `ssh_config_path`; the runbook entry was the last stale reference. | Moved C-005 to the §5.1 "Closed (do not re-add)" block with the resolution note. |
| G-1   | (gap)    | The audit log (ADR 0002's first compensating control) had no in-record tamper-evidence; integrity rested solely on `chattr +a` + off-host shipping, both defeatable by the documented residual-risk attacker in the pre-ship window. Not a regression against the docs (the docs never claimed in-record integrity), recorded as a hardening gap. | Closed by [ADR 0007](0007-audit-hash-chain.md): opt-in, additive per-record hash chain + `relay-shell --verify-audit`. Default-off keeps every existing deployment byte-identical. |

No security or capability regressions. The ADR 0002 boundary and ADR 0003
tier semantics are unchanged. The audit-record schema change is additive and
opt-in (default off), so off-host parsers built against the prior shape keep
working.

## Validation outcome (2026-06-12)

Re-ran steps 1-4 as part of a full audit / validation / hardening pass
(evidence pack under `audit/00-inventory.md`, `audit/01-baseline.md`,
`audit/02-security-findings.md`, `audit/03-final-report.md`). It also
reconciled the `mcp` pin drift (D-001 below). All gates green; the upstream
contract holds on the bumped pin.

- 21 MCP tools registered, equal to `tests/test_server.py::_EXPECTED` and
  `docs/tools.md`; 3 MCP resources; 1 prompt (`operating_guide`, ADR 0008).
- `ruff check`, `ruff format --check`, `mypy --strict` clean (19 source
  files).
- `pytest`: **339 passed, 13 deselected** (the `fuzz` marker is
  nightly-only by design); `pytest -m fuzz`: **13** property invariants
  pass. Runtime ~36 s.
- `coverage`: **93%** with subprocess collection (floor 90%);
  `patterns.py` / `redaction.py` / `policy.py` / `metrics.py` 100%,
  `audit.py` 94%, `server.py` 95%, `seccomp.py` 97%.
- Step 3 upstream surface now resolves on **`mcp==1.27.2`** (the pin moved
  1.27.1 → 1.27.2 in PR #66, 2026-06-04) / `asyncssh` **2.23.1**: FastMCP
  kwargs, `Context` ids, the nine OAuth provider methods,
  `AuthorizationParams` / `OAuthToken` fields, and the `asyncssh.connect`
  option kwargs all resolve unchanged; `pydantic` `model_validator` resolves
  on the pinned `pydantic>=2.11`.
- Step 4 behavior: audit-record schema intact (`ts, tool, tier, denied,
  args, output_sha256, output_len, exit_code`); a sentinel present only in
  command *output* does not reach the audit log; `--verify-audit` confirms a
  freshly chained log (`anchored=True`); tier classification and the
  redaction sample set match ADR 0003 / `SECURITY.md`. External scanners
  (semgrep, bandit, pip-audit, trivy) reported zero findings.

| ID    | Severity | Subject                                                                                                                                                                                                                          | Resolution |
|-------|----------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|------------|
| D-001 | low (docs) | The `mcp` pin moved 1.27.1 → 1.27.2 in PR #66 (2026-06-04), but the README status line (`README.md:6`) + compatibility matrix (`README.md:151`) and `docs/architecture.md:15` still named 1.27.1, and no ADR 0001 Consequences entry / ADR 0005 outcome had recorded the bump (the runbook §8.9 trigger was missed). | Synced the living docs to 1.27.2 + asyncssh 2.23.1 (this pass); added the ADR 0001 Consequences pin-movement line; recorded this outcome paragraph. Frozen ADR bodies and prior dated outcomes left intact. |

No security or capability regressions. The ADR 0002 boundary and ADR 0003
tier semantics are unchanged; this pass corrected documentation drift and did
not touch executor, policy, redaction, or audit behavior.

## Validation outcome (2026-06-21)

Re-ran steps 1-4 on the pinned upstream surfaces. No dependency change since
2026-06-12; this is a documentation-drift pass whose single finding (DOC-1) is
a stale cross-reference, fixed in the same PR. All gates green; the upstream
contract holds.

- 21 MCP tools registered, equal to `tests/test_server.py::_EXPECTED` and
  `docs/tools.md`; 3 MCP resources (2 static + the `inventory/{host}`
  template); 1 prompt (`operating_guide`, ADR 0008).
- `ruff check`, `ruff format --check`, `mypy --strict` clean (19 source
  files).
- `pytest`: **342 passed, 13 deselected** (the `fuzz` marker is nightly-only
  by design); `pytest -m fuzz`: **13** property invariants pass.
- `coverage`: **93%** with subprocess collection (floor 90%);
  `patterns.py` / `redaction.py` / `policy.py` / `metrics.py` 100%,
  `config.py` 99%, `seccomp.py` 97%, `server.py` / `sshpool.py` 95%,
  `audit.py` 94%.
- Step 3 upstream surface resolves on **`mcp==1.27.2`** / `asyncssh`
  **2.23.1**: `FastMCP.__init__` kwargs, `Context` ids, the nine OAuth
  provider methods, `AuthorizationParams` / `OAuthToken` fields, and the
  `asyncssh.connect` option kwargs all resolve unchanged; `pydantic`
  `model_validator` resolves on the pinned `pydantic>=2.11`.
- Step 4 behavior: a real `shell_exec` call writes an audit record carrying
  the intact schema (`ts, tool, tier, denied, args, output_sha256,
  output_len, exit_code`) with the command output referenced by SHA-256 and
  length only; no raw output-body field. Tier classification and the
  redaction sample set are exercised green by the suite.

| ID    | Severity | Subject | Resolution |
|-------|----------|---------|------------|
| DOC-1 | info (docs) | `docs/runbook.md` §8.18 described the ADR next-free-number marker as "currently **0008**", but `docs/adr/README.md` (the authoritative marker) has read **0009** since ADR 0008 landed (2026-06-08). | Corrected the §8.18 parenthetical to **0009** to match `docs/adr/README.md`, and appended this pass to the ADR 0005 index subject. Frozen ADR bodies and prior dated outcomes were left intact; the "next free ... 0006" line in this ADR's own Consequences is the 2026-05-24 record, not a live marker. |

No security findings or capability regressions. The ADR 0002 boundary and
ADR 0003 tier semantics are unchanged; this pass corrected documentation drift
and did not touch executor, policy, redaction, or audit behavior.

## Validation outcome (2026-06-21, full audit pass)

A full validation and security audit, run the same day as the doc-drift pass above;
evidence pack:
[`audit/2026-06-21-engagement.md`](https://github.com/rmednitzer/relay-shell/blob/main/audit/2026-06-21-engagement.md).
Steps 1-4 were re-run on a clean venv at the pinned `mcp==1.27.2` / `asyncssh==2.23.1`
(a `semgrep`-into-the-project-venv `mcp` downgrade to 1.23.3 was caught and the
venv rebuilt clean, with `semgrep` thereafter run isolated via `uvx`), plus an
external scanner battery and reviews of the trust boundary, the CI supply chain,
and structure-vs-spec conformance against trusted external sources.

- Gates green: `ruff` / `ruff format` / `mypy --strict` clean (19 files);
  `pytest` **342 passed, 13 deselected**; `pytest -m fuzz` **13**; `coverage`
  **93%** (floor 90%). 21 tools / 3 resources / 1 prompt; upstream surface
  resolves; the audit-record output-hash-only invariant holds.
- Scanner battery all clean: pip-audit (OSV/PyPA), trivy fs
  (vuln/secret/misconfig), bandit (0 medium+; 12 benign Low), semgrep (0
  findings, 183 rules), actionlint, shellcheck, gitleaks. No pinned dependency
  carries a known CVE at its pinned version.

| ID | Severity | Subject | Resolution |
|----|----------|---------|------------|
| SEC-3 | P2 | `pyproject.toml` lower bounds sat below the patched minimum for `asyncssh` (GHSA-g794-3fmp-753h), `starlette` (BadHost GHSA-86qp-5c8j-p5mr / GHSA-jp82-jpqv-5vv3), `PyJWT` (HMAC confusion GHSA-xgmm-8j9v-c9wx), and `cryptography` (GHSA-537c-gmf6-5ccf), so a cold `pip install` resolver could pick a vulnerable transitive version, though the *pinned* set was already safe. | Floors raised to `asyncssh>=2.23.0`, `starlette>=1.3.0`, `PyJWT>=2.13.0`, `cryptography>=48.0.1` (mirrors PR #97's `pydantic-settings` floor bump). Installed/tested set unchanged; gate green. |
| TOOL-4 | info | `.github/CODEOWNERS` required review on a non-existent `/.github/dependabot.yml`; the repo uses Renovate. | Reference corrected to `/renovate.json5`. |

The remaining findings are incremental hardening and format conformance with no
P0/P1 (SEC-4, Anthropic `sk-ant-` / HuggingFace `hf_` redaction shapes, is the
recommended next item); they are registered in the engagement pack §7 and
deferred to `BACKLOG.md` / runbook §7. No security regression; the ADR 0002
boundary and ADR 0003 tier semantics are unchanged.

## Validation outcome (2026-12-23)

Compared the source at `8b5ffb0` and the local changes with the locked
CPython 3.12 and 3.14 environments. The checks used `mcp==2.4.0` and
`asyncssh==2.25.0`. The two transports exposed the same 22 tools. Stdio
discovery also returned two resources, one resource template and the
`operating_guide` prompt. The example configuration and deployment defaults
matched all 49 application settings. This was local validation. A release
or deployment requires separate verification.

For the current SDK, check the following interfaces in steps 1 and 3.

- Use `MCPServer.list_tools()` and check `version`, `instructions`, `auth`
  and `auth_server_provider` on the constructor. Check HTTP options on
  `run_streamable_http_async` and exercise the real transport.
- `Context.request_id` is correlation data. `Context.client_id` is absent.
  Verify that `_ctx_ids` takes identity only from the authentication
  middleware's `get_access_token()` and leaves it empty without OAuth.
- Compare the nine provider methods listed above to `FileOAuthProvider`.
  The additional `exchange_identity_assertion` hook inherits the SDK's
  unsupported-grant response. Check the client, authorization and token
  fields against their SDK models.
- Check SSH options on `SSHClientConnectionOptions.prepare` and the
  `namespace` parameter on `validate_sshsig`. Run the integration and signed
  confirmation tests as well as inspecting signatures.

The locations refer to the baseline. Resolutions below are in source,
pending integration. No PR number has been assigned.

Note (2026-12-24): these resolutions merged in PR #326.

| Priority | Baseline location | Finding and resolution |
|---|---|---|
| P1 | `src/relay_shell/redaction.py:445`, `server.py:916` | Masking a long value could hide an unscanned tail. Signature mode now requires a complete scan before issuing a token (ADR 0015). |
| P1 | `docs/deployment.md:385,1027` | Repeating the setup or backup example could truncate evidence. Inspect the active log and create a unique private archive. |
| P2 | `.github/workflows/docs.yml:50` | Documentation builds resolved unpinned transitive packages. SC-4 adds a separate reviewed lock, wheel hashes and a strict audit. |
| P2 | `.github/workflows/sbom.yml:140,161–167` | An offline rehearsal found local build paths in both inventories. Use the wheel filename and verify the digest in both formats before upload. |
| P2 | `mkdocs.yml:15–22` | The theme requested repository data on page load. An ordinary link removes the trigger. Check the rendered HTML and browser requests (runbook §7.4). |
| P2 | `src/relay_shell/redaction.py:362` | Some positional passwords and inline cookies were visible. AU-6r adds command-specific masking with near-miss tests. |
| P2 | `src/relay_shell/verifier.py:154,174` | Text normalization and marker stripping could hide changes. Compare exact line endings and strip only the installer marker line. |
| P2 | `src/relay_shell/notices.py:180`, `docs/deployment.md:373` | A scanned host key still needs independent verification. Client secrets can be present in the registration store. Corrected both instructions. |
| P3 | `src/relay_shell/__main__.py:57`, `server.py:1427` | The CLI lacked a version query and discovery omitted the package version. Compare `--version`, discovery and `server_info` in the same environment. |
| P3 | `src/relay_shell/server.py:1710` | Session acknowledgements counted characters as bytes. A UTF-8 PTY test covers the correction. |
| P3 | `tests/test_deploy_packaging.py:101` | A restrictive umask changed the fixture's starting mode. The test now sets and checks the intended mode. |
| P3 | `docs/deployment.md:785–797` | Clarified the limits of Windows command classification and the difference between returned text and audited output metadata. |
| P3 | `docs/runbook.md:563`, `docs/adr/0002-no-sandbox-full-access.md:25` | Retain bookmarks when changing these headings. A missing section target now fails the strict site build. |
| P3 | `docs/adr/0005-codebase-validation.md:42–46`, `docs/runbook.md:103` | Updated SDK identity checks and distinguished tool-call records from syscall events. |

## Validation outcome (2026-07-15, recorded 2026-12-24)

The 2026-07-15 passes ran steps 1 to 4, but this record got no outcome at the time. Their
results are in the [audit pack](https://github.com/rmednitzer/relay-shell/blob/main/audit/2026-07-15-engagement.md)
and the [adversarial pack](https://github.com/rmednitzer/relay-shell/blob/main/audit/2026-07-15-adversarial-engagement.md).

## Validation outcome (2026-12-24)

Baseline `36bc25e`, CPython 3.12 and 3.14 from the hash-locked profiles, `mcp==2.4.0` and
`asyncssh==2.25.0`. The method, the results of the gates and the limits are in the
[audit pack](https://github.com/rmednitzer/relay-shell/blob/main/audit/2026-12-24-engagement.md).

- **Steps 1 and 2.** 22 tools, two resources, one resource template and the
  `operating_guide` prompt, as `_EXPECTED` and `docs/tools.md` list them. `Settings` has 51
  fields.
- **Step 3.** The interfaces named in the 2026-12-23 outcome resolve on both interpreters.
  `FileOAuthProvider` implements nine of the ten provider methods with matching parameters and
  inherits `exchange_identity_assertion`.
- **Step 4.** The findings below are documentation that did not match the code. This change
  corrects them. Findings in the code are the `A24-*` rows in
  [`BACKLOG.md`](https://github.com/rmednitzer/relay-shell/blob/main/BACKLOG.md).

| Priority | Location | Finding and resolution |
|---|---|---|
| P1 | `deploy/evidence/README.md` | The validation steps ran the verifier as root. The files it left behind stopped the service. Run it through the unit. |
| P2 | `docs/deployment.md` §2, §3, §5, §6, §10 | Missing package and checkout prerequisites, and commands without the service account. Corrected. |
| P2 | `docs/architecture.md`, `docs/tools.md`, `README.md`, `SECURITY.md` | The text promised that a cancel stops a call and ends its processes. State what happens over HTTP and to a process that outlives its shell. |
| P2 | `docs/runbook.md` §6.6 | A dispatch was the only recovery for a failed release run. Re-running the failed jobs keeps the tag, the commit and the built files. |
| P2 | `deploy/monitoring/README.md` | The steps never enabled the timer or restarted the exporter. Added. |
| P2 | `CONTRIBUTING.md` | The merge rules of `main` were not written down. Added. |
| P3 | `docs/deployment.md` §8c | `AUTH_REQUESTS_PER_MINUTE` was missing from the settings reference. Added, with a test that compares the table to `Settings`. |
| P3 | `docs/adr/0001-runtime-and-sdk.md`, `0004`, `0012`, `0016`, `0017`, `0020` | Dated notes for the SDK class name, the edge validation command and four limits. |

## Validation outcome (2026-12-28)

The coordinated changes are recorded in [PR #344](https://github.com/rmednitzer/relay-shell/pull/344).

This follow-up compared the operating guides, configuration comments
and release records with the December backlog changes. It used the
locked Python 3.12 and 3.14 profiles, synthetic OAuth clients, local
terminals and the rendered site. Line numbers identify the text before
the corrections. The [release review](../release-trust.md#dependency-review-2026-12-28)
records the separate dependency findings.

| Priority | Location | Correction |
|---|---|---|
| P2 | `.env.example:188`, `src/relay_shell/config.py:198` | Distinguish legacy carry-over from pending registrations and imported IDs. Restore the matching approval store. |
| P2 | `README.md:254`, `SECURITY.md:145`, `docs/architecture.md:263` | Explain that a notified syscall waits for a listener. Check handoff and listener loss separately. |
| P2 | `src/relay_shell/inventory.py:4`, `src/relay_shell/seccomp.py:22` | Describe mapped alias resolution and the controlling terminal setup that runs even with auditing off. |
| P3 | `.github/workflows/pip-audit.yml:5` | Distinguish the daily audit schedule from upstream publication and feed latency. |

## Consequences

- The runbook §2 audit pass is a concrete, repeatable procedure rather than a
  free-form review: re-run steps 1-4; deviations become a finding row in this
  table format.
- Each `mcp` SDK bump triggers a fresh §2 pass (the step-3 symbol set is the
  diff target). [ADR 0001](0001-runtime-and-sdk.md) records dependency
  changes. Dated engagement reports live under `audit/`. See the
  [profile locks](https://github.com/rmednitzer/relay-shell/tree/main/requirements)
  for tested versions and `pyproject.toml` for the supported ranges.
- Each subsequent ADR landing should record its own validation outcome in the
  same format (terse findings table, severity, resolution), so the audit trail
  of *decisions* and of *executions* stay symmetrical.
- The next free ADR number was then **0006** (2026-05-24). The live marker is in
  `docs/adr/README.md`.

## Rejected alternatives

- **Annual-only audit.** A yearly pass surfaces drift too late; the SDK
  ships minor versions in weeks and the policy/redaction modules drift
  fastest. The pass lives in the runbook and is triggered on event, not date.
- **Continuous validation via a check-everything CI job.** Some of the
  step-3 introspection (importing the SDK, listing tool registration) is
  already covered by `tests/test_server.py` and `tests/test_oauth.py`.
  A separate "validation" job would double the surface and upkeep without
  buying anything `pytest` does not give. Coverage subprocess collection in CI
  catches the remaining cases (the e2e contributes the wrapper bodies).
- **Auto-generated findings file.** A standalone `docs/audit/2026-05-24.md`
  would split the audit trail across files. Recording each pass inline in the
  closing ADR keeps the consequences and the resolution co-located.

## Recent release upgrade fixture · 2026-12-29

The v0.3.0 rehearsal exercises raw-token migration and rejection of an
unbound grant. A newer release already stores hashes and resource-bound
grants. Applying the older expectations would report a valid recent
upgrade as a failure.

The second fixture fixes v0.7.0's tag object, commit and complete Python
3.12 profile. Admission verifies its SSH signature against protected-main
trust and compares the profile with the signed source before execution.
The original fixture and its audit dispositions remain in place.

A wrong baseline or stale version string can hide a runtime that was never
replaced. The recent case checks the installed source bytes as well as
package versions. It approves only its synthetic client, verifies an
existing bound grant and wrong-resource refusal, and checks refresh after
upgrade. Rollback resets grants and retains audit history. The older case
continues to require raw-token migration and refusal of its unbound grant.

Negative checks reject changed profile bytes, a mismatched state contract,
incomplete or duplicated audit rows, a duplicate field hiding a finding,
plaintext in the hashed baseline and an installed body with the right
version but wrong content. Any new audit finding needs review before the
recent baseline runs.

Execution belongs in a disposable non-publishing runner with the existing
guard, read-only token and disabled caches. The release rehearsal must
require both fixture results. This does not qualify public TLS, real
operator clients, power loss or automatic rollback.

## SBOM delivery validation draft · 2026-12-29

A24-D15's local CI draft applies this ADR's matching-source method to the locked
CycloneDX tooling, not to the separate MCP SDK/Codex work. Python model 11.14.0
omits compositions and adds empty dependency leaves during serialization. The
adapter retains those structures and compares populated values after reading
actual XML. The ordinary released-schema check remains independent.

L-SBOM is a false inventory or release claim. H-SBOM is attesting a rebuilt wheel
as the delivered one, or presenting missing dependency evidence as completeness.
SC-SBOM binds the receipt to the release build job's exact artifacts and keeps
unknown assertions explicit. The package publisher waits for the SBOM gate;
OIDC and package installs stay in separate jobs. Negative fixtures must stop
before upload names exist. A changed input or tool invalidates earlier evidence.
The private draft does not qualify every host/helper or claim BSI conformance.

## Dependency and SBOM requalification draft · 2026-12-30

AnyIO 4.17.0 and MCP/mcp-types 2.4.1 change the inputs of the A24-D15 draft.
Prior receipts remain historical evidence, not proof for these bytes.
Matching-source review, supported-interpreter suites and bounded cancellation,
parser and logging tests precede new artifact-bound inventory checks. Fresh
wheel/source censuses, creators, licenses, active requirements and independent
JSON/XML imports must refer to the same candidate artifacts. Preserve the
adapter's populated-value comparison and unknown dependency assertions.
No reader, SDK or Codex source patch enters the relay project.

L-SBOM and H-SBOM remain unchanged. A stale dependency receipt cannot authorize
publication. SC-SBOM requires fresh hashes and a changed installed-wheel
reference to fail before outputs are staged. Local qualification does not
replace Ubuntu runner/recovery checks, hosted artifact transfer, attestation
or deployment gates. See the [dated evidence and limits](../release-trust.md#dependency-qualification-draft-2026-12-30).

## Merged validation outcome · 2026-12-30

[#353](https://github.com/rmednitzer/relay-shell/pull/353) passed all ten required
checks on its final head. Its tree is identical to merged main
`ec721a852d8e890af3996f044d9cd0b5f3742cf7`. Both native post-merge Python jobs
report 97% coverage. Selected SBOM delivery, append-only and seccomp tests ran
without skips; this is not a claim that the full suite has no skips.
The package/installer and both signed upgrade/rollback baselines passed.
The main-only documentation workflow deployed the merged revision to Pages.

These results qualify the stated source and runner profiles. They do not
establish an operator client's compatibility or a running relay's identity.
The current-main advisory record retains two AnyIO holds across candidate
and latest release. [Release review](../release-trust.md#merged-dependencies-and-release-hold-2026-12-30)
remains separate from merge checks. No accepted ADR decision changes.

## Owner disposition follow-up · 2026-12-30

After the preceding review, the owner directed preparation to proceed with
the qualified AnyIO fix and the remaining metadata uncertainty documented.
The [release disposition](../release-trust.md#owner-release-disposition-2026-12-30)
records that bounded decision without changing upstream facts or the checker.
Rebind the private review to the actual release-preparation commit and retain
the next-review date. The v0.8.1 wheel/source build and delivery inventories
need fresh artifact hashes; v0.8.0 fixture hashes cannot identify them.
