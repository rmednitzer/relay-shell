---
description: "How release tags are verified, the signing evidence per release, and its limits."
---

# Release signing trust and historical verification

The production release verifier loads authorized SSH signing keys from the
protected main branch. Release commits must be ancestors of protected main.
GitHub enforces tag creation and integrity rules outside the checkout.
See the [v0.8.0 verification](#verification-update-2026-12-29-v080), the
[dependency review](#dependency-review-2026-12-29) and the
[current repository controls](runbook.md#release-codeql-disposition-and-merge-enforcement).

## Verify a release yourself

These checks need a clone of the repository and an authenticated
[GitHub CLI](https://cli.github.com/). Replace `vX.Y.Z` with the release tag. They apply from
v0.3.0: the tags v0.1.0 and v0.2.0 are signed with a previous key, so step 1 rejects them, and
v0.1.0 has no build attestation. Step 2 refuses the source distribution of v0.5.0
([reason](#verification-update-2026-12-24)).

1. Verify the tag signature against the signing key on `main`, not against a file from the tag:

    ```bash
    git switch main && git pull --ff-only --tags
    git -c gpg.format=ssh -c gpg.ssh.allowedSignersFile=deploy/release-signing.pub tag -v vX.Y.Z
    git merge-base --is-ancestor 'vX.Y.Z^{}' origin/main && echo "on main"
    ```

2. Verify the build attestation of a wheel or source distribution downloaded from PyPI:

    ```bash
    gh attestation verify relay_shell-X.Y.Z-py3-none-any.whl \
      --repo rmednitzer/relay-shell \
      --signer-workflow rmednitzer/relay-shell/.github/workflows/release.yml \
      --source-ref refs/tags/vX.Y.Z \
      --source-digest "$(git rev-parse 'vX.Y.Z^{}')"
    ```

3. For an SBOM file (`.cdx.json` or `.cdx.xml`) use the same command with `sbom.yml` as the
   signer workflow.
4. Compare the SHA-256 digest with the one PyPI shows and, for a release recorded below, with
   its table.

`--source-ref` matters: without it, an attestation from another tag or from `main` is accepted
too. A valid attestation says which workflow run and commit built the file. It does not say that
the source is free of defects.

## Signing evidence

Recorded 2026-10-12 for v0.1.0 to v0.3.0 and 2026-10-15 for v0.4.0.

| Tag | Current signer allowlist | Signing key |
| --- | --- | --- |
| v0.1.0 | Rejected | Previous GitHub-registered SSH key |
| v0.2.0 | Rejected | Previous GitHub-registered SSH key |
| v0.3.0 | Accepted | Current authorized SSH key |
| v0.4.0 | Accepted | Current authorized SSH key |

All four tag targets are ancestors of main. The v0.4.0 tag object
`5b7c9480185c7b2f19a340052c25966090e3e334` targets commit
`83a08789035713ab77876a3a5fb080ebc0d64b06`; `git tag -v` against
`deploy/release-signing.pub` on main reports a good signature from the current
key. The previous signer fingerprint
is SHA256:l987e6ZYlQyiCwlIdHEsYT9RCnuAAGC3lqqVsZvyt3c. The current
fingerprint is SHA256:toiPb4c4HuVxGNLbPkfHOnRDO5k7ZvzownZfvmVQ7Lk.
The earlier record notes GitHub registration of both keys; registration does
not prove either key was authorized when a specific historical artifact was published.

## Verification update: 2026-11-07

Rechecked against main commit
`e7f4256b63477fd2da6bcad8d2437d07cc2c17f5`, using its
`deploy/release-signing.pub` rather than a trust file from a tag. All seven
tag targets, v0.1.0 through v0.5.2, are ancestors of that main revision.
The v0.1.0/v0.2.0 signatures remain cryptographically recognizable but rejected
by the current allowlist (`No principal matched`); v0.3.0 through v0.5.2
are accepted with the current fingerprint recorded above.

| Tag | Annotated tag object | Target commit | Current allowlist |
| --- | --- | --- | --- |
| v0.5.0 | `d5580d2a9a031d4caf502a4aec5a8104c3ba16d6` | `7e790ca633dad0b8c1632796104fe40d55866277` | Accepted |
| v0.5.1 | `f20dc3ba95c4d8819aa692649f6f1619dbcc8e34` | `efe9243b2c2e33718eed9edab72fad0449e9ffb0` | Accepted |
| v0.5.2 | `4a6bb6f645549a66c22dd9e80343beecfdcba51f` | `5da388ee71ba779e1cb939e69280c9966cf03533` | Accepted |

To repeat for each tag from an independently trusted main checkout:

```bash
git -c gpg.format=ssh -c gpg.ssh.allowedSignersFile=deploy/release-signing.pub tag -v v0.5.2
git rev-parse v0.5.2
git rev-parse 'v0.5.2^{}'
git merge-base --is-ancestor 'v0.5.2^{}' origin/main
```

The API checks on the same date observed active `main-protection` with no
bypass actors; owner-only creation of `refs/tags/v*` through
`release-tag-creators`; update/deletion refusal with no bypass actors through
`release-tag-integrity`; and `immutable-releases.enabled=true`.
These settings do not themselves verify a tag signature or main ancestry.
No tag was created, replaced or replayed. This verification covers Git source
identity and repository settings; it does not reproduce packages or verify
published SBOM/package bytes or attestations.

## Verification update: 2026-11-12 — v0.5.3

The annotated tag `v0.5.3` has object ID
`005a643255873772d98d1cd641c1ef65c6803bda` and targets release commit
`5657aeda770c87d9d77f7158658dbbd72bd768eb`, merged through
[PR #285](https://github.com/rmednitzer/relay-shell/pull/285).
Verification against the independently fetched main-branch allowlist accepted
signer `SHA256:toiPb4c4HuVxGNLbPkfHOnRDO5k7ZvzownZfvmVQ7Lk`;
GitHub also reported `verified: true`, reason `valid`.
The release commit was verified as an ancestor of protected main.
Tag creation used the owner's configured exception to restricted creation;
no trust anchors or repository rules were changed.

The [release workflow](https://github.com/rmednitzer/relay-shell/actions/runs/43183705348)
and [SBOM workflow](https://github.com/rmednitzer/relay-shell/actions/runs/43183705407)
completed successfully. The release build ran the full test suite before
producing the wheel and source distribution. The configured PyPI environment
approval preceded OIDC publication.

The downloaded wheel and source distribution matched PyPI's SHA-256 digests.
Both package attestations and both JSON/XML SBOM attestations were independently
verified against this repository, their expected `release.yml` or `sbom.yml`
workflow, and the exact release commit. The wheel
`relay_shell-0.5.3-py3-none-any.whl` has SHA-256
`f3416dc663b6820e7c1a73e936d25bf0b1c7f0e32148d17eb7865d060ee858ae`.
These checks establish the recorded source/artifact provenance; they do not
claim a separate reproducible rebuild or exhaustive runtime assurance.

## Verification update: 2026-12-15 — v0.6.0

The annotated tag `v0.6.0` has object ID
`d4239ba528fe5ed153d06fb871297627255d89af` and targets release commit
`7fac628a74d4c2d91710ab4e3269c4e399a57e83`, merged through
[PR #321](https://github.com/rmednitzer/relay-shell/pull/321).
Verification against the independently fetched main-branch allowlist accepted
signer `SHA256:toiPb4c4HuVxGNLbPkfHOnRDO5k7ZvzownZfvmVQ7Lk`;
GitHub also reported `verified: true`, reason `valid`.
The release commit was verified as an ancestor of protected main.
Tag creation used the owner's configured exception to restricted creation;
no trust anchors or repository rules were changed.

v0.6.0 is the first release published under the SC-2 job order
([runbook §6.6](runbook.md#66-cut-a-release-pypi-via-oidc-trusted-publishing)).
One [release workflow run](https://github.com/rmednitzer/relay-shell/actions/runs/49564828815)
verified the tag, ran the full test suite before building the wheel and source
distribution, attested the build and generated and attested the SBOM through the
reusable `sbom.yml`; there is no separate SBOM run. The configured `pypi`
environment approval preceded OIDC publication. The publish job finished at
15:29:22 UTC and the immutable GitHub release, with both SBOM files attached in
its creation request, was published at 15:29:30 UTC.

The downloaded wheel and source distribution matched PyPI's SHA-256 digests.
Both package attestations were verified against `release.yml`, and both JSON/XML
SBOM attestations against `sbom.yml`, each for this repository, the exact release
commit and `refs/tags/v0.6.0`.

| Artifact | SHA-256 |
| --- | --- |
| `relay_shell-0.6.0-py3-none-any.whl` | `4f404bf29a2e62530e088793dd91cb1a59fe283e41e4f5e2238516e2c56b7f3d` |
| `relay_shell-0.6.0.tar.gz` | `f72cebc90b24a6024509c2832bbd410bbbd929170604b93aea0b77b7796b7819` |
| `relay-shell-v0.6.0.cdx.json` | `8027b1948f831fe0044687bc74a70c954d9c5d424df059c0e64870e80a29126b` |
| `relay-shell-v0.6.0.cdx.xml` | `559a16caf692ef4e9f2dfc0975a69e031dcf5eafb0381cf01fec2021819893b9` |

Before tagging, the non-publishing release rehearsal (`scripts/rehearse_release.py`)
ran outside CI on the PR #321 head `98492cb08648a9c86af5253d304950159593b32e`,
whose tree is identical to the release commit's. Its wheel and source distribution
have the same SHA-256 digests as the published files above. That is one rebuild in
one other environment with the same locked tooling, not a general reproducibility
claim. SBOM files contain generation-specific fields and were not compared.

## Verification update: 2026-12-24

No new release. These points were checked through the GitHub API:

- **Settings.** `main-protection` and `release-tag-integrity` (no update or deletion of
  `refs/tags/v*`) are active with no bypass actor. `release-tag-creators` limits tag creation to
  one user account. Immutable releases are enabled, and every release except v0.3.0 is marked
  immutable. The deployment policy of the `pypi` environment could not be read from this session
  and is unchecked.
- **v0.6.0 SBOM.** `gh attestation verify` accepted `relay-shell-v0.6.0.cdx.json` for `sbom.yml`
  and `refs/tags/v0.6.0`, and refused the same file for `refs/tags/v0.5.3`.
- **v0.5.0 was published by a dispatch from `main`, not by its tag run.** The
  [tag run](https://github.com/rmednitzer/relay-shell/actions/runs/39822359735) at
  `7e790ca633dad0b8c1632796104fe40d55866277` was cancelled in its publish job. A
  [dispatch](https://github.com/rmednitzer/relay-shell/actions/runs/39823862653) at
  `bb9128f02d2c7b32eee155abe6fc247528108f01` published. Both runs attested the same wheel but
  different source distributions:

| v0.5.0 artifact | Run | SHA-256 |
| --- | --- | --- |
| Wheel | both | `bb4605ca991f2e85fd3cdd08ba21ef00f0b71df75694999ecc1e4e752e31f9a2` |
| Source distribution | dispatch, published | `1dc5013910d6141f8c640d56549f011acf5630b13480d96109d0bd2d9e92096d` |
| Source distribution | tag, not published | `75bfeae4b1e8b8e156c59c6d0af1e437c29d8af5426279bcddfbf43f21f452d5` |

Expect the check with `--source-ref refs/tags/v0.5.0` to refuse the published v0.5.0 source
distribution; its attestation names `refs/heads/main`. The digests come from the attestations.
The files on PyPI were not downloaded for this update.

## Verification update: 2026-12-25 — v0.7.0 { #verification-update-2026-12-25-v070 }

The annotated tag `v0.7.0` has object ID
`67afbffe57e6f5109561837b2d02aaedc71932c6` and targets release commit
`746e8a4fc57134e301b7499ec812fe5bfc1198e0`, merged through
[PR #341](https://github.com/rmednitzer/relay-shell/pull/341).
Before the push, `git tag -v` with the allowlist from `main` accepted signer
`SHA256:toiPb4c4HuVxGNLbPkfHOnRDO5k7ZvzownZfvmVQ7Lk`. GitHub also reports
`verified: true`, reason `valid`. Tag creation used the owner's configured exception to
restricted creation. No trust anchor or repository rule was changed.

One [release workflow run](https://github.com/rmednitzer/relay-shell/actions/runs/51820866445)
verified the tag, built and attested the package, and generated and attested the SBOM. The
publish job waited for the `pypi` environment approval and finished at 17:51:00 UTC. The immutable
GitHub release with both SBOM files was published at 17:51:13 UTC.

The wheel and source distribution downloaded from PyPI match the digests that PyPI shows and the
files that the workflow built. The same holds for the SBOM files of the GitHub release.
`gh attestation verify` accepted the two packages for `release.yml` and the two SBOM files for
`sbom.yml`, each for this repository, the exact release commit and `refs/tags/v0.7.0`. It refused
the wheel for `refs/tags/v0.6.0`. An installation from PyPI without a lock, on CPython 3.13,
passed `pip check` and started `relay-shell --help`.

| Artifact | SHA-256 |
| --- | --- |
| `relay_shell-0.7.0-py3-none-any.whl` | `105e1fec62940857a664f8b2ac445ebc6a4d7822f327c1d51d80ec54855ebfa3` |
| `relay_shell-0.7.0.tar.gz` | `765a2d692d092cffd090010fe2aeb71a5f538e88357dc8b48bb40f861d36a002` |
| `relay-shell-v0.7.0.cdx.json` | `e6cdf39c46a260950eca1cd0201d9726736fa11dc1d27d92e0126660feb2a428` |
| `relay-shell-v0.7.0.cdx.xml` | `355ded55e6c92b305317258d223eaea264baa22ddc4e42dc905cdf1de40ab43a` |

The release rehearsal ran outside CI on the PR #341 head
`f57b8d75c87af60eb1a196f6a9e23ff4baa6dfd5`, whose tree is identical to the release commit's. All
four files have the digests above. That is one rebuild in one other environment with the same
locked tooling, not a general reproducibility claim.

## Dependency review · 2026-12-28 { #dependency-review-2026-12-28 }

The latest public release remains [v0.7.0](#verification-update-2026-12-25-v070).
Rechecking its annotated tag against the signing file on `main` confirmed
the signature, tag object and target recorded above. The target is an ancestor
of `15ee71d`. The GitHub API reported that release as immutable. The active
tag rules restricted creation of `v*` to one user and denied updates and
deletion without bypass. Unverified: the current repository-wide immutable
release setting. No new artifacts were published in this check.

A verified tag identifies a source revision. Its dependencies still need
[separate review](runbook.md#independent-advisory-review).

| Dependency | Release and current profiles | What to check |
|---|---|---|
| [python-dotenv](https://github.com/theskumar/python-dotenv/security/advisories/GHSA-3f4c-pq79-c39p) | v0.7.0 pins 1.2.4. The updated locks pin 1.2.5. | CVE-2026-142609 covers shell and export output from the CLI. The relay reads settings through Python. Review separate scripts using the CLI and check settings precedence on upgrade. |
| [AnyIO](https://github.com/agronholm/anyio/security/advisories/GHSA-g36m-r6gw-cj73) | Both pin 4.16.0. The maintainer lists 4.5.0 through 4.16.0 and no fixed version as of this review. | The affected process launch takes a single path-like argument. The relay and the SDK server paths reviewed do not use that form. Recheck indirect callers and new releases before tagging. |

The two notices above are a point-in-time comparison. Repeat the full
review for the exact release candidate, even if the package feed is clean.

## Dependency review · 2026-12-29 { #dependency-review-2026-12-29 }

The release preparation carries the source qualified in PR #344. The
private applicability review covers both Python profiles, all 31 runtime
pins, the signed v0.7.0 release and the candidate. The 28 maintainer sources
contained 170 notices and had no changes since the preceding review.
Repeat the inventory check for the exact release commit before signing.

- The candidate includes python-dotenv 1.2.5. Settings and parsing checks,
  package builds and the normal CLI passed on both interpreters. The
  older release contains the affected 1.2.4 CLI. Its relay settings path
  uses the Python API. Separate operator use of the dotenv CLI still
  needs review and an update.
- AnyIO 4.16.0 remains affected for a single PathLike command, with no
  published fixed version in the maintainer notice. Source inspection
  covered 877 RECORD-verified Python files in the runtime distributions
  on each interpreter. The only external AnyIO process launchers were
  the two MCP stdio helpers, both passing argument lists. The relay
  source does not import MCP client APIs or call AnyIO process launch.
- The normal candidate stdio entry point, tool discovery, server_info
  and local shell execution passed with server AnyIO process launch
  disabled by test guards. The source-qualified relay entry points do
  not use the affected form. This does not establish that AnyIO itself
  is fixed, that arbitrary downstream callers are safe or that a live
  installation was checked.

Keep the direct-call Ruff rules and recheck when dependencies, entry points
or launch code change. The review clears the previously unfinished
applicability assessment. It does not grant release or deployment authority.
The publishing workflow retains its required approval.

### Post-release advisory update · 2026-12-29

The updated [HTTPX2 maintainer notice](https://github.com/pydantic/httpx2/security/advisories/GHSA-7px4-cqxm-cg2p)
covers response text decoding before 2.18.4. The v0.8.0 locks contain 2.18.2;
the unreleased update requires 2.18.4 and its matching HTTPCore2. **Not in v0.8.0.**
The reviewed relay source does not import the HTTP client or MCP client APIs.
The SDK has an optional HTTP resource implementation that decodes response text;
the relay registers function resources instead. This source assessment does not
qualify other SDK users or establish the state of a live installation.
Review the notice for both the next candidate and the latest signed release.
The earlier release verification and artifacts remain a record of that release;
the dependency update does not replace them or clear the separate AnyIO notice.

## Verification update · 2026-12-29 — v0.8.0 { #verification-update-2026-12-29-v080 }

The annotated tag `v0.8.0` has object ID
`bfb7398f06740f393dcf9c37cb99f68628ad1634` and targets main commit
`8d9ce37ab9fe5b4b23d9dab2b7294066e53ccf0c`. Its SSH signature passed
against the independently fetched protected-main allowlist and current
release-key fingerprint recorded above. The tag target has tree
`81706e4a8ec9986eeec738679a369f6b7ae9348d`.

[Release workflow 52428725340](https://github.com/rmednitzer/relay-shell/actions/runs/52428725340)
passed tag admission, the full build test suite, package validation and both
attestation jobs. Before approving the existing PyPI gate, the two packages
and both SBOMs matched the independently qualified prepublication builds
byte for byte. GitHub CLI 2.108.0 verified each attestation with this repository,
`refs/tags/v0.8.0`, the exact source commit above and the OIDC issuer
`https://token.actions.githubusercontent.com`. Package verification required
`release.yml` as signer; SBOM verification required `sbom.yml`.

The GitHub API reported the published release as immutable. Both package
files downloaded from PyPI and both assets downloaded from the immutable
GitHub release matched these qualified and attested digests:

| Artifact | SHA-256 |
| --- | --- |
| `relay_shell-0.8.0-py3-none-any.whl` | `7b695b1138c5ddc1565c4b7b15d8ea9ee8efda4f303045505c4a907cbe563a9e` |
| `relay_shell-0.8.0.tar.gz` | `f6d6d135af238676b57e1c29d04e8a095845ce8199e1e5777e56768966306be9` |
| `relay-shell-v0.8.0.cdx.json` | `e9e050c2040ccd6e7cf6c7ba29b41e9c51c4e5584c5c0fe642533819d16abb56` |
| `relay-shell-v0.8.0.cdx.xml` | `1e760c441724d1765d6d833fc08938383126e45594c26d14b007e98dd8a9494e` |

Both packages rebuilt identically from separate source snapshots, and all four
files matched the GitHub workflow outputs using the same locked tooling.
This is a scoped cross-environment comparison. Release SBOMs retain
CycloneDX 1.5 pending downstream-consumer qualification.

Fresh, isolated installations of the downloaded PyPI wheel passed dependency
checks, `relay-shell --version`, stdio initialization, discovery of all 22 tools,
`server_info` and a bounded local shell command on CPython 3.12.14 and 3.14.10.
Each used its matching runtime hash lock, MCP SDK 2.4.0 and python-dotenv 1.2.5.
Live-host behavior, operator clients, proxies and unlocked dependency
resolutions remain outside this verification. The source-qualified AnyIO
assessment and its unfixed upstream advisory remain recorded above.

## SBOM format review — 2026-12-29

<span class="rs-unreleased">Not in v0.8.0</span>

Future release preparation uses **CycloneDX 1.7 JSON and XML**, the format
defined by [ECMA-424, second edition (December 2025)](https://ecma-international.org/publications-and-standards/standards/ecma-424/).
The existing hash-locked generator supports both encodings. The format change
preserves the installed-component inventory, dependency graph, wheel hashes and
root component. Version 1.7 also labels the reported license terms as declared;
this is not an independent license conclusion.

[BSI TR-03183-2 v2.1.0 (2025-08-20)](https://www.bsi.bund.de/EN/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/Technische-Richtlinien/TR-nach-Thema-sortiert/tr03183/TR-03183_node.html)
is an engineering reference for this review, not a claim of legal applicability
or conformance. Section 4 accepts released CycloneDX versions from 1.6 onward
or SPDX from 3.0.1, in JSON or XML. CycloneDX 1.7 meets that format criterion;
schema validation alone does not establish the remaining content requirements.

Local checks exercised the production generation step and independently
validated both encodings against the official CycloneDX 1.7 schemas from
[schema release 1.7.2](https://github.com/CycloneDX/specification/releases/tag/1.7.2),
with network resolution disabled. Paired files retained the same 33-component
inventory and dependency graph as a 1.5 control generated from the same
candidate wheel and environment. These checks cover one candidate, not every
future build or a downstream importer.

**A24-D15 remains open.** No downstream consumer build has been qualified.
The reproducible output also lacks an explicit SBOM creator and compilation
timestamp required by BSI section 5.2.1. Component attribution, delivered-file
coverage and hashes, and dependency completeness need their own assessment
under sections 5.1 and 5.2.2. Do not invent missing metadata or treat tool
metadata and external attestations as those fields. Choose a consumer and
delivery boundary before claiming compatibility or complete BSI coverage.

Published v0.8.0 assets retain their attested CycloneDX 1.5 bytes. This source
change neither replaces those files nor publishes a package release. A consumer
that only accepts 1.5 needs qualification or a separately reviewed compatibility
path before adopting future release SBOMs.

## Policy

- Do not add historical signing keys to the production release allowlist.
- Preserve and verify historical signatures only against an independently
  retained, dated forensic allowlist, never a key from a tag's checkout.
- Record tag-object ID, target commit, signer fingerprint and provenance.
- Verify published package digests and release attestations independently.
  A valid Git tag signature is not proof of binary artifact integrity.
- Do not replay historical tags through PyPI or the release publisher.
  Rebuilds for comparison must be offline or isolated without publication
  and deployment permissions.
- Rotate the production key by reviewed changes on protected main, test a
  new signed tag, and preserve the superseded key only as historical evidence.
- If original artifacts or identities are unavailable, mark that aspect
  unverified rather than granting retrospective trust.

This policy is scoped to release provenance, not a claim that existing
PyPI/GitHub artifacts have been reproduced.
