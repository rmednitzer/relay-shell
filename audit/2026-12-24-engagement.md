# Audit of source, operations, documentation and register, 2026-12-24

- **Baseline**: `rmednitzer/relay-shell` at `36bc25e` (`main` after PR #339), 16 commits after
  v0.6.0.
- **Scope**: the runtime source, deployment scripts and units, CI and supply chain, every guide
  and decision record, the instruction files for coding agents, the documentation site, and
  every row of `BACKLOG.md`. Runbook §7 was compared with that register. The repository was also
  compared with the current MCP, OAuth, supply-chain, platform and accessibility sources (§4).
- **Method**: ten read-only reviewers, one per area. For each area a second reviewer then tried
  to refute the findings, by running code where that was possible, and set the severity. The
  check of the register and the comparison with standards got a second reviewer in the same way.
  Six reviewers then read the finished change, and three more checked what they reported. The
  statements corrected after that went through both steps once more.
- **Changed**: documentation, instruction files, the configuration and stylesheet of the site,
  tests of the documentation, and a comment in `.pre-commit-config.yaml`. No runtime source,
  deployment script or unit, workflow, permission file or repository setting was changed.
- **Frozen record** (runbook §8.20). Not retro-edited; later state lands in `BACKLOG.md`.
- **Gates**: `ruff check`, `ruff format --check`, `mypy`, `shellcheck`, `gitleaks`, `pip-audit`, the
  strict site build with `check_docs_site.py` and the 16 `-m fuzz` tests pass, before and after the
  change. The final `pytest` runs on CPython 3.12 and 3.14 passed 2836 tests each and skipped one,
  which passed as an unprivileged user. On 3.14 one timing test exceeded its 3 s limit in three
  runs that used all cores, the final one included. It passed alone, and so did the affected half
  of the suite with fewer processes (A24-T4). `actionlint` 1.7.12 fails
  before and after, because it does not know the `ubuntu-26.04` runner and the `cache-mode` key.

`[V]` verified by running code; `[R]` verified by reading.

## 1. Findings

| Area | High | Medium | Low | Info | Refuted | Added by the second review |
|---|---|---|---|---|---|---|
| Runtime source | 5 | 14 | 30 | 8 | 0 | 3 |
| Operations, CI, guides and instructions | 3 | 13 | 25 | 11 | 2 | 5 |

Findings with one cause or one fix share a row in the register. Five defects were found twice,
from two areas. The table does not count what came from the comparison with standards or from the
gate runs, such as A24-D1 and A24-D16.

### Open

These are not fixed. `BACKLOG.md` has the description, the next step and the owner of each.
This record leaves out how to reproduce them (`AGENTS.md`, Commits and pull requests).

| Severity | Runtime | Operations, CI and tests |
|---|---|---|
| High | A24-R1, A24-S1, A24-S2, A24-S3, A24-C1 | A24-D1, A24-D2 |
| Medium | A24-R2, A24-C2, A24-C3, A24-A1, A24-S4, A24-S5, A24-S8 | A24-E1, A24-E2, A24-D3, A24-D4, A24-D13, A24-D16 |
| Low, info | A24-R3 to A24-R8, A24-A2 to A24-A8, A24-S6, A24-S7, A24-E3, A24-E4, A24-C4, A24-C5 | A24-E5, A24-E6, A24-D5 to A24-D12, A24-D14, A24-D15, A24-T1 to A24-T4, A24-X1 |

A24-D1 is the most urgent. The v0.6.0 lock files pin versions of Starlette, python-multipart and
asyncssh for which advisories appeared from 2026-12-17 to 2026-12-19. `main` pins fixed versions.
Whether a relay can be attacked through them was not tested. `pip-audit` reported none of these
advisories on 2026-12-24, so a green dependency scan does not rule them out (A24-D16).

Three fixes that earlier passes closed hold only in part: H1 (A24-R1), H2 (A24-S2, A24-S8) and H5
(A24-S1). Runbook §7.1a has a dated note.

## 2. Corrected in this pass

### Guides, README and security policy

| Finding | Correction |
|---|---|
| The evidence guide told the operator to run the verifier as root. The files it created stopped the service, which runs as another account (high) `[V]` | Run it through the unit, or as the service account. |
| `python3-venv`, `acl` and `/usr/local/libexec` were assumed to exist. A checkout in a private home directory is not readable by the service account `[R]` | Prerequisites and a readable checkout path are stated. |
| Commands in the deployment guide lacked `sudo -u relay-shell` or depended on the current directory `[V]` | Each command names the account and the directory. |
| The monitoring steps never enabled the timer or restarted the exporter `[R]` | Added. |
| A second run of the evidence installation overwrote the approval ledger and the settings `[R]` | Existing files are kept. |
| `RELAY_SHELL_AUTH_REQUESTS_PER_MINUTE` was missing from a table that claims to list every setting `[V]` | Added. A test now compares the table with `Settings`. |
| The guides promised more than the code does: a cancelled call over HTTP, an SFTP transfer without a deadline, processes that outlive their shell, input at a `bash` prompt, `accept-new`, content binding and the off-host check `[V]` | Each limit is stated where the feature is described. |
| The syscall audit needs `CAP_SYS_ADMIN`, which the reference unit does not grant `[R]` | Stated in the deployment guide. |
| After a power loss during an upgrade, an enabled service starts on a partly installed runtime `[R]` | Disable the service before the upgrade. |
| The runbook named only a new dispatch as recovery for a failed release run. A dispatch builds again from `main` `[R]` | Re-run the failed jobs first. The run keeps its tag, commit and built files. |
| `docs/release-trust.md` had no command to verify an artifact, and did not say that v0.5.0 was published by a dispatch from `main` `[V]` | Both added. The tag commands were run for five releases. They accept v0.3.0, v0.5.0 and v0.6.0 and reject v0.1.0 and v0.2.0, as the page says. |
| The release checklist left out the version lines in `README.md` and `docs/index.md` `[R]` | Added. Tests fail while an "unreleased" label or an install page names another version. |
| Runbook sections stood after the appendix `[R]` | Moved into the parts that they belong to. Old section addresses still work. |
| ADR 0001, 0004, 0005, 0012, 0016, 0017 and 0020 did not mention later changes or limits `[R]` | Dated notes. |

### Site

Measured in Chromium at 1280, 390 and 320 px in both colour schemes, on 12 pages of the old build
and 13 of the new one. Focus was followed for 70 stops in each direction, on six pages of the old
build and eight of the new one. Names were also read from the accessibility tree at 1280 and
390 px, at 390 px also with the navigation open. The target is WCAG 2.2 AA. These checks do not
establish conformance.

| Measure | Before | After |
|---|---|---|
| Lowest text contrast (4.5:1 needed) | 3.75:1, the active navigation entry | 4.52:1 |
| Links without a name in the tab order | 486 on seven pages, one per code line | 0 |
| Other controls without a name in the accessibility tree | Code blocks that scroll sideways | 0 |
| Focus on an invisible link, 390 px | Up to 33 on one page | 0 |
| Focus on a link hidden by the sticky header, 1280 px | Up to 6 on one page | 0 |
| Pages that skip a heading level | 1 | 0 |
| Items, paragraphs and code blocks shown outside their list item | 159 on 14 pages | 0 |
| Horizontal overflow of a page, third-party requests, console errors | 0 | 0 |
| Tables that scroll sideways at 390 px | 12 of 37 | 6 of 40 |
| Copy buttons that return exactly the source text | Not measured | 65 of 65 |
| Addresses of the old site that still work | Not applicable | 33 of 33 pages, 391 of 391 sections |

The block structure of every page was also compared between the site and a CommonMark renderer,
which GitHub follows. They now agree. Before, a numbered procedure with nested items continued its
numbers through them, so the five steps of runbook §6.1 stood as 19.

The site has a new overview, a "Get started" page, descriptions for every guide, and grouped
navigation. The tables that still scroll have four or five columns and keep the first one in view.
Links to single code lines no longer work, because those anchors were the unnamed links in the
table.

### Instruction files

- `AGENTS.md` is the one contract. It has a project map, the commands and the rules of this
  repository. `CLAUDE.md` holds only what is specific to Claude Code. The Copilot file points to
  `AGENTS.md` instead of copying it.
- `CONTRIBUTING.md` lists what `main` requires for a merge: signed commits, linear history, an
  up-to-date branch, resolved threads and passing required checks. It was checked against the
  ruleset.
- The pull request template asks for the remaining risk, the rollback and the safety analysis
  that `AGENTS.md` requires.

## 3. Register

Every row of `BACKLOG.md` and runbook §7 was checked against the source, the tests and the
pull requests on GitHub.

- Open findings and accepted risks now come first. Before, they were spread over the history.
- Rows that said "this PR" or "follow-up PR" now name the number.
- "Addressed in source" was replaced by "Closed" and the pull request where that was correct.
- Runbook §7.5 still called CI-3 and DOC-5 open. Both are closed.
- A row of the 2026-10-14 pass (A14-C8b) did not display, because of an unescaped `|`.
- No row was deleted. One row (OPS-2) moved from a closed pass to the open table.

## 4. Comparison with current standards

Sources read on 2026-12-24.

| Subject | Current state | This repository |
|---|---|---|
| [MCP](https://modelcontextprotocol.io/specification/versioning) | `2026-07-28` is current | Served, together with the older handshake revisions `[V]`. Open: A24-R1, A24-A2, A24-A8 |
| [MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk/releases) | 2.4.1, on PyPI since 2026-12-23 | 2.4.0. The update waits for the three-day hold in Renovate. The release is not labelled a security fix |
| [OAuth 2.1](https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/) | Draft 18 of 2026-12-11, not yet an RFC | PKCE, one-time codes, resource binding and refresh rotation are in place `[R]`. Not met: a login at `/authorize` (accepted, A14-A2) and the redirect rules (A24-A7) |
| [NIST SSDF](https://csrc.nist.gov/pubs/sp/800/218/final) | 1.1 is final, 1.2 is a draft | `AGENTS.md` refers to 1.1. No conformance is claimed |
| [OWASP ASVS](https://github.com/OWASP/ASVS/releases) | 5.0.0 | `SECURITY.md` cites 5.0.0 |
| [CycloneDX](https://cyclonedx.org/specification/overview/) | 1.7 | SBOMs use 1.5 (A24-D15) |
| [Artifact attestations](https://docs.github.com/en/actions/concepts/security/artifact-attestations) | GitHub describes SLSA Build Level 2 for attestations alone | Attestations exist for packages and SBOMs. No level was assessed. Comments that claim one are A24-D9 |
| [GitHub Actions hardening](https://docs.github.com/en/actions/reference/security/secure-use) | Full SHA pins, least privilege, no untrusted text in scripts | Met in all workflows `[R]`. The new workflow lock files are not used |
| [CPython](https://devguide.python.org/versions/) | 3.12 gets security fixes until 2028-10. 3.14 ends 2030-10. 3.15 was released on 2026-10-09 | 3.12 and 3.14 are qualified. 3.15 is not tested |
| [Ubuntu](https://ubuntu.com/about/release-cycle) | 24.04 is maintained until May 2029, 26.04 until May 2031 | Both are qualified |
| [WCAG](https://www.w3.org/TR/WCAG22/) | 2.2 | Internal target for the site, see §2 |

No statement is made about which laws apply to this project or to a deployment.

## 5. Checked and held

- Every outcome of `Relay.run` that was exercised writes one record: admitted, denied, oversized,
  confirmation, full queue, cancelled in the queue and contained exception. The exceptions are
  A24-R3 and A24-R4.
- `known_hosts=strict` refused a wrong and a revoked key in every variant tried. A connection
  opened with `ignore` is not reused by a strict call.
- About 130 adversarial inputs found no catastrophic backtracking in the patterns of the redactor
  (2 MiB), the classifier (64 KiB) or the binding scan (256 KiB). One recursive path of the scan is
  slow (A24-C1).
- The audit chain survives restart, rotation, several processes, a torn append and truncation as
  documented. The syscall numbers match the kernel headers on both architectures.
- The authorization server enforces PKCE, redirect, client binding and expiry. The request limits
  cover the encoded and the query-string forms of each path.
- Every external action is pinned to a full commit SHA. Checkouts do not keep credentials. No
  workflow uses `pull_request_target` or `workflow_run`.
- `systemd-analyze verify`, `nft -c` and `caddy validate` accept copies of the shipped files.
- The nine lock files satisfy their inputs, and no package has two versions across them.
- The rulesets for `main` and for tag integrity are active without a bypass actor. One user account
  can create release tags. GitHub accepts the attestation of the v0.6.0 SBOM for its tag and refuses
  it for another one. The digests that PyPI lists for v0.6.0 equal those in
  `docs/release-trust.md`.

## 6. Not findings

- ADR 0011 names pattern version 19, and the source has 21. The note is dated history, so it stays.
- The runbook section on the release rehearsal was said to leave out the installer and cross-version
  checks. It names both.
- A proposal to send the OAuth issuer (RFC 9207) before advertising it was rejected. MCP requires
  both together (A24-A8).
- Two navigation labels that look like raw IDs are valid references to visible labels.

## 7. Limits of this pass

- No live host, service or remote target was touched. SSH was tested against loopback servers of
  asyncssh, not against OpenSSH. Windows targets, host certificates and jump chains were not
  tested.
- The installers and units were read and checked for syntax, not run on a systemd host.
- Not readable with the available access: the `pypi` environment, code scanning alerts and the
  publisher settings on PyPI. The signatures of the PyPI attestations were not verified, and
  `gh release verify` was refused.
- `.env.example` was not read. `tests/test_config_template.py` covers its content.
- Lock file hashes were not compared with the package index.
- Site measurements cover one browser. No screen reader was used.
- Classification and redaction remain heuristics (ADR 0003). Nothing here claims containment.
