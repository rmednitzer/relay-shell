---
description: "How release tags are verified, the signing evidence per release, and its limits."
---

# Release signing trust and historical verification

The production release verifier loads authorized SSH signing keys from the
protected main branch. Release commits must be ancestors of protected main.
GitHub enforces tag creation and integrity rules outside the checkout.
See the [v0.8.1 verification](#verification-update-2026-12-30-v081), the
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
the unreleased update requires 2.18.4 and its matching HTTPCore2. **Included in v0.8.1.**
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

**Included in v0.8.1.**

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

**At this format review, A24-D15 remained open.** No downstream consumer build had been qualified.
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

## Local importer and content follow-up — 2026-12-29

**Included in v0.8.1.**

This private follow-up implements a bounded remediation prototype after the
format-only change. It follows ADRs 0001, 0002 and 0005: qualify the shipped
packages and their declared dependency profiles, without turning a Python
package inventory into a promise about the host or arbitrary operator commands.
The local CI draft below adopts this evidence. Runtime behavior, the MCP SDK
and Codex implementation are unchanged.

### Maintained reference reader

The original CycloneDX CLI 0.33.1 binary named .NET 10.0.10. A private Linux x64
build uses the same pinned source commit
`b3cfa4b0edc356dad07e0b6e7ab6da0a94af0246`, vendor SDK 10.0.405 and runtime
10.0.16. Its only dependency edit moves `System.Security.Cryptography.Xml`
from 10.0.10 to 10.0.16. It is labeled `0.33.1-local.d15.1`, not an official
upstream release. The source patch, resolved NuGet lock, runtime configuration,
binary hashes and build/audit receipts are retained privately. The transitive
NuGet advisory check reported no findings at the check time; that is not a
claim that every possible parsing path is free of defects.

The maintained build passes explicit-version JSON/XML validation and round trips
for the frozen candidate 1.7 inventory, published v0.8.0 1.5 controls, synthetic
fields, attributed inventory and both delivery profiles. Populated identities,
versions, package URLs, hashes, licenses, creator/time fields, dependency edges,
compositions and BSI properties survive. The comparison ignores array order,
retains multiplicity and records the optional `$schema` locator and schema-valid
empty arrays added by XML serialization. Negative controls detect actual loss.
Converted 1.7 outputs independently pass the released 1.7.2 schemas.

Malformed JSON, a wrong XML namespace and an external-entity input are refused.
A schema-valid dangling reference still passes the schema check and fails the
independent content check. These tests run with an unshared network namespace,
no private workspace mounted and no Internet syscalls observed. This qualifies
one private reference build and the exercised fields, not every CycloneDX
feature or an operator's production importer. No reader dependency is added to
Relay Shell.

### Attribution, delivery and licenses

| Assessment object | Local remediation and boundary |
| --- | --- |
| Existing 33-distribution inventory | Add the actual UTC compilation event and project SBOM creator. Match all 33 names/versions to installed metadata; use declared author/maintainer email addresses or the declared project/source URL. Preserve the original artifact reference and graph. These are reviewed declarations, not authenticated legal identities. Coverage remains explicitly incomplete for this environment inventory. |
| Wheel delivery | Census every regular file and represent every delivered executable Python file. Record archive/member SHA-512, file identity, archive timestamps and BSI classifications. Deliver both LICENSE and NOTICE; the original wheel omitted NOTICE. The reviewed distribution-license conclusion is Apache-2.0. |
| Source delivery | Census every regular file and represent interpreted Python, Shell, JavaScript and Jinja code, including files without an executable mode bit. Attribute the adapted Zensical UI 0.0.46 partial and retain its exact MIT notice at `docs/.overrides/LICENSE`. The project declaration remains Apache-2.0; the delivery's reviewed combined license obligations are Apache-2.0 AND MIT. The wheel does not contain this template. |
| First external package dependencies | Check all ten active no-extra `Requires-Dist` entries against the qualified package versions. Identify CPython 3.14.10 and, for the source build, the locked Hatchling 1.33.0 backend. Stop recursion at this delivery boundary. Do not silently add an inactive development extra or claim that separately installed libraries are shipped inside the archive. |
| Completeness | Complete file census, mandatory code-component coverage and declared package dependency coverage are checked separately. Assembly coverage is marked complete for the modeled delivery components. Overall dependency enumeration remains `unknown`: per-file dynamic commands and optional helper/deployment profiles are not qualified here. Missing dependency evidence is never encoded as an empty leaf or an unjustified `complete` assertion. |

File versions without a separately assigned identifier use the archive member's
modification timestamp, following BSI 5.2.2. Hatchling's reproducible packaging
time is labeled as such; it is not a source-authoring time. The CPython version
is the measured qualified profile, with the upstream `>=3.12` requirement
retained. It is not an invented minimum patch version. Non-executable data,
configuration and license text remain in the full census without fabricated
file-level creator or license assignments.

The [BSI property taxonomy v0.1.2](https://github.com/BSI-Bund/tr-03183-cyclonedx-property-taxonomy)
uses `executable` / `non-executable`, `archive` / `no archive`, and
`structured` / `unstructured`. Boolean strings are invalid vocabulary values.
The prototype uses the released CycloneDX schema, not the illustrative mapping
tables as a substitute. Its effective-license conclusions record the reviewed
basis and preserve the applicable notice text; they are not legal certification.

Independent checks reject missing components, changed file/manifest hashes,
unreviewed creators or licenses, invalid classifications, omitted external
dependencies, dangling references and false completeness assertions. Package
build tests inspect the actual wheel and source archive and compare notice bytes.

**A24-D15 has a private CI adoption draft; broader consumer/profile
qualification and public adoption remain separate.** The artifact-bound local remediation does not claim complete
BSI conformance, qualify every source helper's execution dependencies or qualify
a different importer build. Rebuild and reassess after input/tool changes.
Publication requires separate authority. Keep byte-bound attestations specific
to the new SBOM envelopes. Published v0.8.0 assets and the public workflow remain
unchanged; local candidates sharing its project version are unpublished test
builds, never replacement release assets.

### Local CI adoption draft

The release caller passes the existing build job's wheel/source artifact to the
read-only SBOM job. The runtime install and all delivery hashes use those exact
files. A manual recovery without that artifact builds locally; a signed source
tree predating `scripts/sbom_profiles.py` retains the historical two-file path.
The helper and tooling locks come from the workflow revision by SHA. Source
metadata is data, never authority to run code in the attestation job.

For opted-in trees, `scripts/sbom_profiles.py` prepares nine files: the runtime
inventory pair, wheel and source delivery pairs, two full census sidecars and a
receipt with input/output hashes and compilation time. All checks finish in
runner temporary storage before those names reach the uploader. The existing
attestation job covers the new bytes without installing packages. The release
creation job selects the complete fixed asset set; an existing release is left
alone. PyPI publication now depends on successful SBOM generation and attestation
as well as package build provenance and its existing environment approval.

The locked Python model 11.14.0 omits compositions and adds empty external
dependency leaves during ordinary serialization. A bounded adapter retains the
explicit graph and composition assertions. The check reads those fields back
from the actual XML, validates both released schemas and compares every populated
field. It never treats a missing external dependency node as a known empty leaf.
A lost or changed assertion stops the job. The .NET reference reader stays a
local qualification tool; CI acquires no .NET or NuGet dependency.

The read-only Python 3.14 check uses the existing hashed SBOM/runtime locks in
separate environments, executes the normal generation step and exercises failure
before upload. Ordinary policy tests also run on Python 3.12. This release SBOM
profile describes the actual Python 3.14 runtime, not a second 3.12 installation.
No action permissions, trusted signing identities or release version change.
If adopted, the extra acquisitions contact the existing PyPI and GitHub services
with public package/source identifiers. The helper sends no SBOM or private
source to an external analysis service. These are local workflow drafts, not a
remote CI run, release or Pages deployment.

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

## Dependency qualification draft · 2026-12-30

**Included in v0.8.1.**

The private candidate updates AnyIO 4.16.0 to 4.17.0 and MCP 2.4.0 to 2.4.1,
including its required mcp-types 2.4.1. All other selected versions in the
four runtime/development locks remain unchanged. Package floors move to
`anyio>=4.17.0,<5` and `mcp>=2.4.1,<3`. This is a local dependency draft;
published v0.8.0 packages, tags, SBOMs and attestations remain unchanged.

- The [AnyIO release](https://github.com/agronholm/anyio/releases/tag/4.17.0)
  names the PathLike process-launch fix. Matching asyncio and Trio source
  treats a PathLike command as one executable. A bounded literal filename
  check distinguishes asyncio 4.16.0 and 4.17.0. Relay and reviewed SDK server
  paths do not launch programs through AnyIO; the two Ruff guards remain.
- The [PathLike advisory](https://github.com/agronholm/anyio/security/advisories/GHSA-g36m-r6gw-cj73)
  still lists affected versions through 4.16.0 and "Patched versions: None"
  at this review. Release/source evidence differs from the patch metadata.
  Reconcile this before a future release; an empty package feed cannot
  resolve the discrepancy.
- AnyIO's release also reports a UNIX-socket permission race fix. Matching
  source sets Linux socket mode before bind and uses `follow_symlinks=False`
  afterward. A bounded Linux check retains the requested mode under a
  restrictive umask. Unverified: the linked
  [socket advisory](https://github.com/agronholm/anyio/security/advisories/GHSA-rj4j-hmqp-rh3q)
  returned HTTP 404, leaving its full affected-version range unavailable.
  No deployed exposure is inferred. Recheck before tagging.
- The [MCP release](https://github.com/modelcontextprotocol/python-sdk/releases/tag/v2.4.1)
  and matching source bound modern JSON decoding, elicitation multi-select
  lists at 1,000 values and formatted SDK messages at 4,096 characters.
  Synthetic tests check valid/invalid boundaries, recoverable request IDs,
  rejection before tool dispatch, continued service and both logging handlers.
  Native cancellation checks retain worker capacity until the thread finishes,
  with and without abandonment. Six checks fail against the old dependency
  control and pass against the candidate. Callback selection and client
  authentication are byte-identical; separate client work stays separate.

Both dependencies remain MIT-licensed, self-hostable libraries with no added
runtime endpoint or service. Package acquisition and the existing audit service
use public names and versions at PyPI; private source, evidence and credentials
are not submitted. Technical fit is the existing SDK/async interface. These
updates do not improve vendor control or jurisdiction: the official MCP project
includes US-controlled maintainers. No new hosted control plane is adopted.
Open source, package hashes and the pinned interface support replacement,
but it would require a separately qualified protocol implementation.

A24-D15 must be regenerated from these candidate bytes. Retain the source-only
MIT attribution, wheel/source notices, artifact-bound receipt and all populated
XML values. The maintained reference reader stays outside CI; assembly coverage
and declared package dependencies remain distinct from unknown dynamic/helper
coverage. Reusing the previous 33-distribution inventory cannot qualify changed
packages or delivered files. The private local record carries exact suite,
schema, content and importer results. Ubuntu runner/recovery, hosted artifact/
OIDC and deployment acceptance remain separate. No SDK/Codex client, Trio
execution profile or full BSI conformance claim is added.

## Local edge follow-up · 2026-12-30

**Included in v0.8.1.**

Private raw-protocol checks exercise the normal Relay Shell CLI behind cached
Caddy 2.11.9 on both CPython 3.12.14 and 3.14.10, with AnyIO 4.17.0 and
MCP/mcp-types 2.4.1. The 3.14 listener runs the actual unpublished wheel;
the 3.12 listener uses the matching qualified source and package profile.
The shipped edge routing is retained. Only fixture listener, private CA,
administration and log destinations differ; no system trust root is installed.
No SDK or Codex client patch is used.

The probes run in isolated network and PID namespaces and trace connection
operations without recording payload bytes. They attempt no non-loopback
connection. Checks cover an unauthenticated 401; stateless modern discovery;
bounded deep-JSON rejection with its request ID before tool dispatch; abrupt
TLS transport loss killing the owned command and recording cancellation; and
reuse of the single execution slot. Legacy checks refuse a second grant for the
same client ID, reject duplicate session headers, accept only the owner's
cancellation, delete the session and refuse its reuse. Audit outcomes match the
calls, output bodies remain absent, and synthetic bearer tokens, protocol
session IDs and OAuth state remain absent from the checked logs. Both owned
servers exit normally and no synthetic command survives cleanup.

An initial orderly TLS shutdown probe raised
`APPLICATION_DATA_AFTER_CLOSE_NOTIFY` in the client's shutdown wait. The server
recorded cancellation and Caddy recorded status 499 after about 29 ms; the command
did not time out. The partial probe is retained, not counted as a complete pass.
The complete successful runs qualify abrupt transport loss and an explicit
cancellation notification, not every client's TLS-close behavior. Retain bounded tool timeouts and qualify
the actual operator client separately (A24-R9). Public TLS, live recovery,
SPIFFE issuers and a new Ubuntu deployment remain unqualified by these checks.

The eight shipped Caddy routing tests also pass on both Python versions with
this cached binary. The Python 3.14 masked-getpass case passes under both
qualified interpreters once its executable is on PATH. Those nine cases were
skipped by each ordinary local suite; they are separately executed here, not
retroactively counted as passes in the original suite receipts. The dedicated
SBOM integration separately covers another original skip. Privilege and other
missing-program skips remain visible.

The maintainer advisory recheck has no new fix metadata. The PathLike advisory's
JSON and HTML still list affected versions through 4.16.0 and no patched version;
its update timestamp precedes the 4.17.0 release. The newer release/source and
bounded behavior evidence identify the fix, while the advisory metadata stays
stale. The socket advisory still returns HTTP 404 through both public HTML and
the maintainer API. Unverified: its complete affected-version range. Preserve
the release-review hold rather than clearing it from a blank package feed.

This follow-up changes documentation only. Runtime source, dependency pins,
CI/helper behavior, v0.8.0 and separate SDK/Codex patches are unchanged. Rebuild
the unpublished source archive and regenerate its A24-D15 receipt, censuses and
JSON/XML import evidence after these documentation changes; older source hashes
cannot attest the new archive. Public adoption still needs its own revision
checks and authority.

## Review readiness · 2026-12-30

**Included in v0.8.1.**

[#353](https://github.com/rmednitzer/relay-shell/pull/353) tracks the dependency
and artifact-delivery updates, their exact-revision checks and adoption status.
Merge, package publication and production deployment require separate authority.
The local records above remain dated evidence; their private logs, synthetic
stores and diagnostic harnesses are not PR contents.

The socket advisory hold now has direct implementation evidence. The exact
4.16.0 and 4.17.0 socket source files installed from the locked wheels match
their maintainer tags. A bounded Linux fixture distinguishes the old and new
mode-setting behavior on Python 3.12 and 3.14: 4.17.0 preserves the unrelated
fixture's mode and closes the owned socket when the operation cannot complete
safely. The normal listener-mode checks also pass. The reviewed Relay and
installed server dependency closure has no caller of those AnyIO mode-setting
UNIX listener/datagram APIs outside AnyIO itself. This is a scoped source review,
not a claim about every optional helper or an observed deployed instance.

Together with the official 4.17.0 release and PathLike checks, this supports
reviewing the upgrade without waiting for package-feed metadata to catch up.
Unverified: the complete socket advisory affected-version range; its maintainer
HTML and API still return 404. The PathLike advisory still has a null patched
version. Preserve both facts in the actual-revision release review, and retain
the release hold until the maintainer evidence is sufficient. A passing PR does
not itself clear that hold. No advisory is suppressed or scan weakened.

Routine Renovate updates have a three-day release-age status; the repository
also defines its separate security-alert exception. This review does not enable
automatic merging or change that policy. All required checks, signed commits,
fresh base and resolved threads still apply. The existing main-only Pages job
does not deploy from a topic PR. v0.8.0, its tag/assets and separate SDK/Codex
work remain unchanged. Qualify privileged Ubuntu runners and hosted artifact
transfer on the actual PR revision before adopting the CI draft.

The first hosted run found two integration gaps: the rehearsal controller did
not model the release artifact/helper handoff, and a post-test source build
included a compressed Hypothesis cache. The follow-up supplies the exact
built distributions and trusted helper, checks and retains the complete nine-file
set, and keeps generated caches outside CI builds. Cache storage is set on the
test step, where the Actions `runner` context is available. The archive regression also
checks cache exclusion for local builds. Required checks and the nested-archive
rejection remain intact. The PR records results on the corrected revision;
all required checks must pass before adoption.

## Merged dependencies and release hold · 2026-12-30

**Included in v0.8.1.**

This records the review before the owner's subsequent
[release disposition](#owner-release-disposition-2026-12-30), which supersedes
the metadata-only hold for the qualified upgrade.

[#353](https://github.com/rmednitzer/relay-shell/pull/353) merged as
`ec721a852d8e890af3996f044d9cd0b5f3742cf7`, with the same tree as the reviewed
head. Main now pins AnyIO 4.17.0 and MCP/mcp-types 2.4.1 and contains the
artifact-bound SBOM delivery checks described above. All ten required checks
passed before merge, and all applicable post-merge push workflows passed.
The native Python 3.12 and 3.14 coverage jobs each report 97%. Pages deployed
the merged revision; representative live pages and static assets matched its
deployment artifact. Earlier local/draft notes remain dated qualification
history. Published v0.8.0, its tag, packages, SBOMs and attestations are unchanged.
No live relay deployment is qualified by this merge.

The subsequent public maintainer recheck on 2026-12-30 found:

| Evidence | Observed state | Release implication |
|---|---|---|
| [AnyIO 4.17.0 release](https://github.com/agronholm/anyio/releases/tag/4.17.0) | Still the latest release; names the PathLike and socket-mode fixes. Matching-source and bounded behavior evidence is recorded above. | Supports the selected upgrade, not a blanket absence-of-vulnerabilities claim. |
| [PathLike advisory](https://github.com/agronholm/anyio/security/advisories/GHSA-g36m-r6gw-cj73) | Still lists `>=4.5.0, <=4.16.0`, no patched-version entry and update time 2026-11-19T18:48:35Z. | Retain the discrepancy with the release/source evidence in the applicability review. |
| [Linked socket advisory](https://github.com/agronholm/anyio/security/advisories/GHSA-rj4j-hmqp-rh3q) | Repository API, public HTML and global advisory API return 404; the complete returned repository advisory list has no entry for it. | Unverified: its complete affected-version range and advisory-specific conditions. A 404 does not establish safety. |

The private offline record binds this main commit and the latest signed
v0.8.0 release to their exact runtime locks. It validates structurally and
exits 1 with two holds: one AnyIO assessment for each subject. These are not
two newly discovered Relay Shell vulnerabilities. A clean package scan or a
successful PR cannot replace maintainer judgement or clear those holds.

Before a future package release, resolve the conflicting or unavailable
maintainer evidence, review applicability on the actual candidate and latest
release, and record the maintainer's dated judgement and next-review date under
the [independent advisory procedure](runbook.md#independent-advisory-review).
If evidence remains unresolved, keep `hold`; do not suppress a notice or fill
in a patched version from inference. A new candidate needs a fresh inventory.
Package publication and deployment still need their own authority and gates.

A24-D15's CI adoption is complete; other production consumers/profiles remain
separate qualification work. Keep both direct AnyIO process-launch guards and
review indirect callers on upgrades. SDK/Codex patches, operator-client
acceptance and real deployment/recovery targets remain outside these results.

## Owner release disposition · 2026-12-30

The repository owner directed that the release need not wait for the remaining
AnyIO metadata gap and should be as clean and complete as possible. This
disposition applies to the qualified AnyIO 4.17.0 candidate, with MCP/mcp-types
2.4.1 and the reviewed locked server closure. The owner accepts the stated
metadata uncertainty for this upgrade; it is not an exception for future pins
or unknown application changes.

The official 4.17.0 release names both fixes. Exact tag/wheel source and bounded
old/new behavior checks support the selected package, and the reviewed Relay
and SDK server paths do not call AnyIO's process-launch or mode-setting UNIX
socket APIs. The earlier latest-release review of AnyIO 4.16.0 remains a
source-scoped applicability assessment, not a claim that the dependency itself
is fixed. The new release replaces that selection with 4.17.0.

Unverified: the linked socket advisory's full affected-version range and
conditions; its public endpoints remain unavailable at this review. The
PathLike advisory still has a null patched-version field. Neither fact is
rewritten as a published upstream fix or a clean feed. The dated private
candidate/latest-release record retains both notices, their actual pins,
source evidence, the owner's direction and a next-review date. An outcome of
`reviewed` records this disposition; it does not mean no vulnerability exists.
Revisit when either notice changes, the candidate/lock inventory changes or
the review expires. New contradictory evidence requires a fresh disposition.

Both direct AnyIO process-launch guards, package-audit failures and all
required merge, signed-tag, build, SBOM, attestation and publication gates stay
intact. No workflow or scanner suppression is introduced. Broader SBOM consumers,
operator clients and real deployment/recovery profiles remain open qualification
work under the existing ADRs. SDK/Codex patches are separate. A package release
does not deploy a running relay, and it cannot replace immutable v0.8.0 assets.


## Verification update: 2026-12-30 — v0.8.1

The annotated tag `v0.8.1` has object ID
`e53ae7a21745ea57bf38ac3cb9260eddbb91261d` and targets main commit
`20b96d86c6116b4cb36f795bde765852b1f4a1cb`, tree
`e49bc4515968ef0cf8bade94a55e08815d639deb`. Its SSH signature passed
locally against the independently fetched protected-main allowlist, with key
fingerprint `SHA256:toiPb4c4HuVxGNLbPkfHOnRDO5k7ZvzownZfvmVQ7Lk`.
GitHub also reported the tag signature as valid.

[Preparation PR #354](https://github.com/rmednitzer/relay-shell/pull/354)
passed all ten required checks on its final revision before its gated squash
merge. The merged tree matched the reviewed tree. Post-merge CI passed on
Ubuntu 24.04 / CPython 3.12.16 and Ubuntu 26.04 / CPython 3.14.11, with 97%
branch coverage on both. The 3.14 profile also passed the locked SBOM,
append-only rotation and privileged seccomp steps. Local complete suites on
CPython 3.12.14 and 3.14.10 each passed 6,051 tests, with 29 skips and 21 fuzz
tests deselected by the default selection. Those skips are not counted as passes.

[Release workflow 52771282760](https://github.com/rmednitzer/relay-shell/actions/runs/52771282760)
passed tag signature, version and protected-main ancestry checks, its complete
build test suite, distribution validation and both attestation jobs before the
owner-authorized PyPI gate was approved. The owner used the documented,
configured owner-only tag-creation exception. Tag update/deletion protections,
main merge checks and the PyPI reviewer/branch policies remained intact; no
repository protection was changed for this release.

The publisher's wheel and source archive matched the independently qualified
local builds and both hosted package rehearsals byte for byte. GitHub CLI
2.108.0 verified all eleven output attestations with this repository, the exact
commit and `refs/tags/v0.8.1`, the expected workflow digest and the OIDC issuer
`https://token.actions.githubusercontent.com`. Package verification required
`release.yml`; the nine SBOM-related files required `sbom.yml`. The verified
certificates and provenance identified this release run on hosted runners.

The release completed on 2026-12-30. The GitHub API reported
[v0.8.1](https://github.com/rmednitzer/relay-shell/releases/tag/v0.8.1) as
immutable with all nine assets. Downloads of both packages from PyPI and all
nine GitHub assets matched the attested workflow outputs:

| Artifact | SHA-256 |
| --- | --- |
| `relay_shell-0.8.1-py3-none-any.whl` | `52cbe98e4729de8558676f4775c01db2d4a868b7c10ac3322aa655fe0e8d23fb` |
| `relay_shell-0.8.1.tar.gz` | `c4c0040a020cc95e2433a783b57363dce773e69b34ae5dd818f50787956b0a9e` |
| `relay-shell-v0.8.1.cdx.json` | `40b82b77f2b334a079dd4d5047bcbefa4536796e0a62cd2823a7573f6ae8cc1b` |
| `relay-shell-v0.8.1.cdx.xml` | `c45cf0657610b96bdaac6367a8aff5c0a560bc38603e4f79366f2c39912db58f` |
| `relay-shell-v0.8.1.sbom-receipt.json` | `5539d041cb64f300523cf60f9e81c00c638210d2ce6d013f2e0195cf2b04a185` |
| `relay-shell-v0.8.1.source.cdx.json` | `6fcb247d2aec5829810df3add95c59127d36c54e24decbce4b116b321e1c2d56` |
| `relay-shell-v0.8.1.source.cdx.xml` | `ccefae48d9946aa3ef03ebc7c6e4f19c16e2dbb4efd6576f1d4f295e631c0521` |
| `relay-shell-v0.8.1.source.files.json` | `ff80643361e92c3feae830aa2880db658db657a90a45c4b9099a9663a6be4b65` |
| `relay-shell-v0.8.1.wheel.cdx.json` | `e0b2688ad26e50b77dfbe9a1b5d4626f3e3ef1427e26991b2149cb8a9b765bdf` |
| `relay-shell-v0.8.1.wheel.cdx.xml` | `f15f352b86643639c36433a859ca75939b5d3ae421877a0ce0fd28ad062e6c36` |
| `relay-shell-v0.8.1.wheel.files.json` | `2db55ef888c65e144e7420272c32fae9d76f269fb8f6593ff802988c11eb96ef` |

Independent offline checks of these actual publisher outputs passed all six
CycloneDX 1.7 JSON/XML schema validations, twelve content rejection cases,
receipt/input/output hashes and complete delivery censuses: 39 wheel files
with 28 code components, and 289 source files with 149 code components.
The private qualified reader (CLI 0.33.1 source, .NET/XML 10.0.16) passed twelve
validation/import commands and retained all populated values in six
comparisons, without Internet syscalls. This is a qualified reference build,
not an upstream released CLI or acceptance by every production importer.
Full BSI conformance and helper/dynamic execution-dependency completeness
remain unclaimed.

Fresh, isolated installations of the downloaded PyPI wheel passed dependency
checks, `relay-shell --version`, stdio initialization, discovery of all 22
tools, `server_info` and a bounded local shell command on CPython 3.12.14 and
3.14.10. Both used the matching hash-locked runtime profile and MCP 2.4.1.
These checks do not qualify unlocked resolution, an operator client, a proxy
profile or a live deployment/recovery target.

The [owner's AnyIO disposition](#owner-release-disposition-2026-12-30) applies
to this qualified 4.17.0 upgrade. Unverified: the linked socket advisory's full
affected range and conditions. The PathLike advisory's patched-version field
remains null. The dated private candidate/latest-release review retained those
facts, the source/behavior evidence and next-review date 2026-12-31. Future
release reviews must use v0.8.1 as the latest signed release and assess changed
notices or inputs afresh; this is not a permanent exception.

Published v0.8.0 tag, package and SBOM identities remain unchanged. Separate
SDK/Codex patches and private verification evidence were not published. No
running relay was deployed. Reverting source or this documentation cannot
withdraw immutable packages, the release tag/assets or public attestations;
recovery needs a separately reviewed new patch release or package-yank action.
