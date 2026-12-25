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
  statements corrected after that went through both steps once more. All reviewers, those of §8
  included, were AI agents. No independent person has reviewed the change.
- **Changed**: documentation, instruction files, the configuration and stylesheet of the site,
  tests of the documentation, and a comment in `.pre-commit-config.yaml`. The high findings in the
  runtime source and in `deploy/install-edge.sh` were fixed after the review (§8). No workflow,
  permission file or repository setting was changed. `.github/CODEOWNERS` got one line, for the new
  module `shellsyntax.py`.
- **Frozen record** (runbook §8.20). Not retro-edited; later state lands in `BACKLOG.md`.
- **Gates**: `ruff check`, `ruff format --check`, `mypy`, `shellcheck`, `gitleaks`, `pip-audit`, the
  strict site build with `check_docs_site.py` and the `-m fuzz` tests pass, before and after the
  change. The final runs on CPython 3.12 and 3.14 passed 5,103 tests each, and 20 more with
  `-m fuzz`. They skipped one, because it would really install the edge as root. It passed as an
  unprivileged user. Tests with a time limit can fail while other programs use all cores (A24-T4).
  `actionlint` 1.7.12 fails before and after, because it does not know the `ubuntu-26.04` runner and
  the `cache-mode` key.

`[V]` verified by running code; `[R]` verified by reading.

## 1. Findings

| Area | High | Medium | Low | Info | Refuted | Added by the second review |
|---|---|---|---|---|---|---|
| Runtime source | 5 | 14 | 30 | 8 | 0 | 3 |
| Operations, CI, guides and instructions | 3 | 13 | 25 | 11 | 2 | 5 |

Findings with one cause or one fix share a row in the register. Five defects were found twice,
from two areas. The table does not count what came from the comparison with standards or from the
gate runs, such as A24-D1 and A24-D16.

### Open at the baseline

The table shows the state at the baseline. A24-R1, A24-S1, A24-S2, A24-S3, A24-S8, A24-C1 and
A24-D2 were fixed after the review. The others are open. What came up while fixing is in §8.
`BACKLOG.md` has the description, the next step and the owner of each. This record leaves out how
to reproduce the open ones (`AGENTS.md`, Commits and pull requests).

| Severity | Runtime | Operations, CI and tests |
|---|---|---|
| High | A24-R1, A24-S1, A24-S2, A24-S3, A24-C1 | A24-D1, A24-D2 |
| Medium | A24-R2, A24-C2, A24-C3, A24-A1, A24-S4, A24-S5, A24-S8 | A24-E1, A24-E2, A24-D3, A24-D4, A24-D13, A24-D16 |
| Low, info | A24-R3 to A24-R8, A24-A2 to A24-A8, A24-S6, A24-S7, A24-E3, A24-E4, A24-C4, A24-C5 | A24-E5, A24-E6, A24-D5 to A24-D12, A24-D14, A24-D15, A24-T1 to A24-T4, A24-X1 |

A24-D1 is the most urgent. The v0.6.0 lock files pin versions of Starlette, python-multipart and
asyncssh for which advisories appeared from 2026-12-17 to 2026-12-19. `main` pins fixed versions.
Whether a relay can be attacked through them was not tested. `pip-audit` reported none of these
advisories on 2026-12-24, so a green dependency scan does not rule them out (A24-D16).

Three fixes that earlier passes closed held only in part at the baseline: H1 (A24-R1), H2 (A24-S2,
A24-S8) and H5 (A24-S1). Runbook §7.1a has a dated note. A fourth one, the limit for unsent SSH input
(A14-R7), never took effect (A24-S19, §8).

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
| Tables that scroll sideways at 390 px | 12 of 37 | 6 of 41 |
| Names broken inside a word, first column of a table, 1280 px | 50 | 0 |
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
| [MCP](https://modelcontextprotocol.io/specification/versioning) | `2026-07-28` is current | Served, together with the older handshake revisions `[V]`. Open: A24-R9, A24-A2, A24-A8 |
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
- `known_hosts=strict` refused a revoked key in every variant tried, and a wrong key unless the file
  listed it for the address of the host (A24-S12, §8). A connection opened with `ignore` is not
  reused by a strict call.
- About 130 adversarial inputs found no catastrophic backtracking in the patterns of the redactor
  (2 MiB), the classifier (64 KiB) or the binding scan (256 KiB). One recursive path of the scan was
  slow (A24-C1, §8).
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

- ADR 0011 names pattern version 19, and the source had 21 at the baseline. The note is dated
  history, so it stays.
- The runbook section on the release rehearsal was said to leave out the installer and cross-version
  checks. It names both.
- A proposal to send the OAuth issuer (RFC 9207) before advertising it was rejected. MCP requires
  both together (A24-A8).
- Two navigation labels that look like raw IDs are valid references to visible labels.

## 7. Limits of this pass

- No live host, service or remote target was touched. SSH was tested against loopback servers of
  asyncssh, with host certificates and a jump host only for the fixes in §8. For A24-S3 and A24-S20
  it was also tested against the servers of OpenSSH 9.6p1 and 10.2p1, on loopback too. Windows
  targets were not tested.
- The installers and units were read and checked for syntax, not run on a systemd host.
  `install-edge.sh` ran in a private mount namespace with the real Caddy and a stand-in for
  `systemctl`.
- Not readable with the available access: the `pypi` environment, code scanning alerts and the
  publisher settings on PyPI. The signatures of the PyPI attestations were not verified, and
  `gh release verify` was refused.
- `.env.example` was not read. `tests/test_config_template.py` covers its content.
- Lock file hashes were not compared with the package index.
- Site measurements cover one browser. No screen reader was used.
- Classification and redaction remain heuristics (ADR 0003). Nothing here claims containment.

## 8. Fixed after the review

The owner asked for the high findings to be fixed before this change is published. A24-D1 is not
among them, because it needs a release. A24-S8 was fixed as well, because it sits in the same
check as A24-S2. So were A24-S11 to A24-S20, A24-C10 and a part of A24-C8, which came up in that
work.

| Finding | Change | What remains |
|---|---|---|
| A24-C1 | One reader follows the lexical rules of the shell for the binding, the reading of scripts and the tier patterns. What it cannot read, the plan says (`parsed: false`) `[V]` | What a listed script runs, and what a program starts that the relay does not know as a runner, is not listed. In a script, a program such as `head` takes lines from standard input without a note (ADR 0020). The tier patterns do not follow the line rules of a quoted command string or of PowerShell (A24-C7) |
| A24-C8, in part | The redactor reads on only as far as `bash`, `dash`, `zsh`, `ksh` and `mksh` pair the quotes in the same way. From there on no quote counts, so no pairing of quotes can make a masked value cover a command there (ADR 0015) `[V]` | From such a place on, most of a quoted secret is recorded. The rest of the finding is open, see A24-S16 |
| A24-C10 | The tier patterns and the redactor see the command in `${ command; }` of `bash` 5.3, and the plan says that it did not read that part. It lists the files of `source -p` and a library that `enable -f` loads by a path (ADR 0015, ADR 0022) `[V]` | A file in `${ command; }` is not listed. Behind such a command, if it is more than plain words and strings, most of a quoted secret is recorded |
| A24-S1 | The relay tells a line editor from a secret prompt by all terminal settings and the last output line `[V]` | Input to a local `ssh`, `tmux` or full-screen program stays withheld. A secret that a program reads like a line editor, at a prompt the relay does not know, is recorded (ADR 0015) |
| A24-S13 | A plan to be signed for input typed into a session also shows what earlier calls sent since the last Enter, as it was sent (ADR 0015) `[V]` | If an earlier part of the line may be a secret, the plan shows a marker in its place. Of a command typed over several lines it shows only the last one. An Enter that a completion menu takes for itself can still count as one (A24-C6) |
| A24-S14 | In session input and `stdin`, a masked value ends at a control character in any quotes, so a command typed after an editing key stays visible in the audit record and in the plan to be signed. A command after such a key is also checked for passwords that only their position marks (ADR 0015) `[V]` | Of a password typed on a command line with a correction in it, the part after the key is recorded, and so is most of a quoted one later on that line. What a key does to the text before it is not worked out (A24-C6) |
| A24-S15 | A keyword at the end of a line no longer hides the beginning of the next one, which is a command. An option on a continued line is found, so the password after it is masked (ADR 0015) `[V]` | A value on the line after its keyword is recorded, for example in a YAML file that a here-document or `stdin` holds |
| A24-S16 | The word after an assignment or a redirect target is not masked, because it is a command, as in `TOKEN= reboot`. A masked value in `env_json` ends with its string and no longer hides the next variable (ADR 0015) `[V]` | A secret that a blank separates from `NAME=` is recorded. In `stdin`, in a here-document, and in an argument or a variable that another program runs, a masked value can still cover a part of a command, and so can one behind a syntax error after which the shell goes on, or in syntax that only one shell accepts (A24-C8) |
| A24-S17 | With a policy or the confirmation, all of a line typed into a session is checked, however many calls type it (ADR 0015) `[V]` | A line over `RELAY_SHELL_MAX_INPUT` is refused, and only closing the session helps |
| A24-S18 | Texts for one session are sent one after the other. With a policy or the confirmation, nothing is sent behind a line that changed after the check. The line holds only what the program was given. A text that waits ends with its session and is then an error, over SSH too (ADR 0015) `[V]` | A confirmation that such a call used is spent. A text for a local program that runs and does not read has no deadline (A24-S6). Over SSH, a text that is still queued when the call returns can be lost without an error |
| A24-S19 | A text for an SSH session is refused while more than 1 MiB of earlier input waits to be sent `[V]` | The limit applies to what earlier calls left, so one more text of up to `RELAY_SHELL_MAX_INPUT` can come on top |
| A24-S2, A24-S8 | asyncssh verifies every connection. The relay judges first contact by the name, port or `HostKeyAlias` that asyncssh uses, and entries of v0.6.0 still count. A revocation without a port holds for every port (ADR 0024) `[V]` | The first contact itself is trusted. The other options of such an alias are still incomplete (A24-S4) |
| A24-S11 | A comment behind a value in `ssh_config` is cut off `[V]` | Tabs and quotes in other lines (A24-S4) |
| A24-S12 | An entry for the address of a host no longer vouches for a name that has another key (ADR 0024) `[V]` | In `strict` mode it still counts for a name without an entry, as in v0.6.0 |
| A24-S3 | Every way out of an SSH session, command or transfer closes its channel. A connection that the programs of earlier calls have filled is replaced, and the refused call runs on the new one (ADR 0012) `[V]` | A remote command that ignores SIGTERM keeps running, and so does a session program that ignores SIGTERM and SIGHUP. The server of OpenSSH 9.6 sends no signal in a root login. The relay does not limit how many such programs collect on a host. Starting an SFTP transfer has no deadline (A24-S5) |
| A24-S20 | A port forward whose call was cancelled leaves no port open. `ssh_forward_close` for a local or SOCKS forward returns at once instead of waiting for the connections that run through it, and gives the SSH connection back after them (ADR 0012) `[V]` | Those connections go on until they end. The ones through a closed remote forward do not keep the SSH connection open, so they end when the relay closes it. A forward whose SSH connection dropped stays in the list and counts toward the limit (A24-S7) |
| A24-R1 | Closing the connection cancels the call of a client with protocol revision 2026-07-28. Every call that reached the runner leaves one final record (ADR 0017) `[V]` | Older clients cannot cancel (A24-R9). A timeout of the client or a proxy now also stops a command |
| A24-D2 | The installer validates the Caddyfile as the `caddy` account and returns a log that root owns `[V]` | Not run on a systemd host (§7) |

How the fixes were checked:

- Each was written in a copy of the tree. A second reviewer then had to show a failure by running
  code. After the repairs a third one repeated the attacks. The combined tree was reviewed more than
  ten times after that, in the end mainly for what had changed since the review before. What a review
  found was fixed before the next one. All reviewers were AI agents.
- New tests fail on the old source and pass on the new one, on CPython 3.12 and 3.14.
- 731 small defects were put into the changed code, one at a time. The tests caught 724. The
  others make no visible difference, for example because a second rule covers the case.
- The scanner was compared with real shells. 20,000 generated commands ran in `bash` and in `dash`,
  4,640 of them as a script too and 5,000 without a shell, with harmless files. In the baseline
  source, 8,122 of these 49,640 runs used a file that the plan left out without a note. After the
  fix there was none. In 149 runs the plan named another file of the same name, each time with the
  note that it had not read the whole command. The generator covers only the forms it was given.
  Reviewers found more by hand; those are fixed and part of it.
- Those runs used the `bash` 5.2 of Ubuntu 24.04. Ubuntu 26.04 ships 5.3, which has new syntax. The
  check of that version came late and found A24-C10. After the fix, other generators ran with 5.3.9
  as well and found no file that the plan left out without a note.
- The options of other interpreters were compared with the real `python3`, `node`, `deno`, `bun`,
  `perl`, `ruby`, `php`, `lua`, `tclsh`, `awk` (three kinds) and `fish`. Of 24,000 generated command
  lines, 2,182 ran a file that the plan left out without a note. After that part was rewritten there
  was none. A sweep over every option that each program lists, for `node` in versions 18 to 26, then
  found 377 more in 27,582 command lines, and none after the tables were completed. A reviewer found
  three more `node` forms, in which another option follows `--config-file` or one like it. They are
  fixed too. `pwsh`, `Rscript`, `osascript` and `ksh93` were not available for this.
- The redactor was compared with `bash`, `dash`, `zsh`, `ksh`, `mksh` and `busybox`. In 52,499
  generated texts, 59,370 harmless commands ran. In the baseline source a masked value hid 17,532 of
  them, after the fix 10. All 10 belong to A24-C8.
- In a second comparison, random programs nested quotes, substitutions, arithmetic, `case` and
  here-documents. In `bash` 5.2 and 5.3, `dash`, `zsh`, `ksh` and `mksh`, 82,174 commands in them
  ran. The redactor took a command for text in one of the programs, behind a
  syntax error that the shell had reported (A24-C8).
- A plain `sh` reads a command in a here-document to its end before it looks for the delimiter. For
  184,421 generated bodies with such commands, the end of the document that the redactor takes for
  certain was compared with `dash` and `busybox`. Neither shell read on behind it.
- Short texts were compared systematically: every sequence of three out of 55 pieces of shell syntax
  and four sevenths of those of four out of 35, in front of a harmless command, 8,191,000 texts in all. In `bash`
  5.2, `dash` and `busybox` no command ran that the redactor took for text, and no script that the
  plan left out without a note. For the redactor this was true only after a last fix, because a few
  forms of `${...}` and of a subscript had escaped the random programs.
- In 17 of 1,116 shell scripts of the test system, seven of them for `zsh`, the redactor stops
  reading before the end (ADR 0015, SC-17). In 14 a quoted secret put behind the last line is then
  recorded in part, in the baseline source in 2.
- About 7,200 texts (strings of the test suite, commands from the guides and 699 scripts of an
  Ubuntu 24.04 system) keep their tier.
- Session input was tested with real programs on a terminal, `sudo-rs` 0.2.13 of Ubuntu 26.04
  included, host keys and channels against loopback SSH servers, cancellation with MCP clients of
  both protocol revisions, and the edge installer with the real Caddy.
- The first fix for A24-S3 only closed the channel. The test against the servers of OpenSSH showed
  that this is not enough, because they count a session until its program ends. That is why a full
  connection is now replaced. Ten kinds of sessions, commands and transfers were then ended early,
  twelve times in a row each, on 9.6p1 and 10.2p1, as root and as an unprivileged account. The host
  stayed usable every time. With v0.6.0 and a root login on 9.6p1, nine of the ten kinds blocked it.
- Port forwards were tested against the same servers. A connection through a closed local, remote or
  dynamic forward went on, the port was closed at once, and sixty cancelled calls left none open.

Two designs for the `HostKeyAlias` part of A24-S2 were withdrawn after review. Handing the alias
itself to asyncssh broke hosts whose block has a line that asyncssh rejects. A small reader in the
relay differed from asyncssh and could accept a changed key that v0.6.0 refused. The relay now uses
asyncssh's own reader for this option (ADR 0024, Alternatives considered).

Also found while fixing, and open: A24-C6, A24-C7, A24-C8, A24-C9, A24-R9, A24-R10, A24-S9 and
A24-S10.
