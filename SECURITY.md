# Security policy: relay-shell

## Reporting a vulnerability

Use [GitHub private vulnerability reporting](https://github.com/rmednitzer/relay-shell/security/advisories/new).
Do not post exploit payloads, secrets, personal data or sensitive operational
details in public issues. If private reporting is unavailable, use an existing
maintainer security contact where published; otherwise request a private channel
with a minimal, non-sensitive issue. Do not assume an invented email address works.

Include the affected revision/version and paths, prerequisites and trust boundary,
expected versus actual behavior, a minimal sanitized reproduction using synthetic
data, impact and any workaround. A dependency issue affecting this project is in
scope: coordinate upstream as appropriate without delaying notification here.
This policy does not authorize testing third-party or live deployments, service
disruption, credential use, persistence or access to other people's data.

Response targets (see below) are maintainer goals, not guaranteed service levels.
Coordinate disclosure and advisory timing with the maintainer; flag urgent active
exploitation or credential exposure immediately.

## Contributor security requirements

Follow [AGENTS.md](AGENTS.md) for secure coding, dependency/CI integrity, verification,
STPA and threat-analysis requirements. Preserve deployment trust boundaries and
document exceptions, residual risk and recovery. Never suppress a security finding
merely to pass CI. For fixes, capture a reproducer, add a meaningful regression,
check adjacent paths, assess affected versions and coordinate remediation/advisories.
Code review and CI do not prove deployed configuration or legal compliance.

## Model

`relay-shell` is operator infrastructure. It deliberately runs **without an internal
sandbox** and executes commands with the full privileges of its service
account. That is the point of the tool; see
`docs/adr/0002-no-sandbox-full-access.md`. It is also **open by default**
(`docs/adr/0013-open-by-default-with-unsafe-notices.md`): with the default settings no command
is refused for what it does; every call is classified and audited, and a risky one is answered
with a notice. Every control that refuses or delays a call is opt-in. Security is achieved by
**compensating controls** and by **deployment discipline**, not by constraining the executor.

### Trust boundary

The trust boundary is the MCP transport. Treat everything arriving over it as
potentially attacker-influenced (prompt injection through tool results, file
contents, or remote command output). The controls below reduce risk within the
deployment posture. Command classification and redaction are heuristic; arbitrary
shell execution is not a containment boundary. The untrusted-content guidance in the
server instructions and `operating_guide`, and the MCP tool annotations
(`docs/tools.md`), are hints to the client, not controls:

- **Tiered authority** (`docs/adr/0003-tiered-authority.md`). Every call is
  classified Tier 0 (read-only) to Tier 3 (irreversible). `RELAY_SHELL_POLICY_MODE`:
  - `open` (default): full access, nothing refused for what it does; every call is classified
    and audited, and an admitted Tier 2/3 call or one with host-key checking off is answered with
    a trailing `[NOTICE ...]` line (ADR 0013). `server_info.warnings` lists the permissive
    settings. A notice is information, not a control.
  - `guarded`: Tier 2+ refused unless `RELAY_SHELL_POLICY_ALLOW` matches. A command whose
    effect its text does not show (inline code, `eval`, a computed command name, a piped
    program, a script the relay cannot read) counts as at least
    `RELAY_SHELL_POLICY_OPAQUE_TIER`, Tier 2 by default (ADR 0022).
  - `readonly`: only Tier 0 permitted (a command is never Tier 0, so none runs).
  `RELAY_SHELL_POLICY_DENY` is always enforced first, in every mode.
- **Opt-in Tier-3 confirmation** (`RELAY_SHELL_CONFIRM_TIER3=true`,
  `docs/adr/0009-tier3-confirmation-broker.md`). An irreversible call returns a single-use
  token instead of running; the client arms it with `operation_confirm` and re-issues the
  exact call within `RELAY_SHELL_CONFIRM_TTL` seconds. The token is bound to the tool, every
  executor-visible byte and argument, the authenticated client it was issued to, and the
  content of the local files the command runs or reads (ADR 0020): a bound file that changes
  before the call runs needs a new confirmation. References the relay cannot hash (on a remote
  host, behind an expansion such as `$VAR`, over a size bound) are listed in the plan as
  unbound. The broker runs after the deny list and mode check, so it adds a step and never
  admits a call they refuse. With the default `RELAY_SHELL_CONFIRM_APPROVAL=client` the client
  that received the token can arm it, so the approval is only as strong as that client's own
  prompt to its user; with `signature` only an SSH signature over the plan's challenge by a
  key in `RELAY_SHELL_CONFIRM_ALLOWED_SIGNERS` arms it (ADR 0015), so the model cannot
  approve its own irreversible call.
- **Append-only audit** (`audit.jsonl`). One JSON object per line:
  timestamp, tool, tier, denied flag, redacted/truncated args, SHA-256 of the output, output
  byte length, exit code, request id, client id, and for confirmation, cancellation and
  intent records an `action` (with the content binding in `content`). The output **body is
  never written**, only its hash and length. Make the file append-only on
  disk (`chattr +a`) and ship it off-host; the bundled logrotate config
  preserves the attribute across rotation. See
  [`docs/audit-shipper.md`](docs/audit-shipper.md) for worked Vector,
  Fluent Bit, and `systemd-journal-remote` recipes. Optionally set
  `RELAY_SHELL_AUDIT_CHAIN=true` for a per-record hash chain
  (`docs/adr/0007-audit-hash-chain.md`) so a *naive* in-place edit,
  insertion, reorder, or interior deletion is detectable with
  `relay-shell --verify-audit`. Several relay processes (one per stdio client)
  share one chain through an advisory lock beside the log (ADR 0019); the lock
  coordinates relay processes only, so any other writer still breaks the
  chain. The chain is **keyless** by deliberate
  design (ADR 0007): it is in-record tamper-evidence against accidental or
  unsophisticated corruption and does not depend on the filesystem attribute
  the residual-risk attacker below can clear, but it is **not** a defence
  against an attacker who can both rewrite the log and recompute the chain
  from genesis. That attacker is caught only by the off-host copy (compare
  the cross-rotation seam: the prior file's last `chain` against the next
  file's first `prev`), so off-host shipping is required, not optional, where
  audit integrity is load-bearing. `relay-shell --verify-audit` is fail-closed: a missing / empty
  log or a head-truncated chain (a non-genesis start) fails by default, so
  the check never blesses an absent or front-excised trail; `--segment`
  accepts a legitimate mid-stream rotation segment. Tail-truncation and
  cross-file durability remain the off-host shipper's job (a single file
  cannot prove its own newest record is the true end). The bundled
  `deploy/evidence/` verifier checks every retained segment and the seams between
  them and gates the off-host copy on the result (it tolerates logrotate pruning the
  oldest segments, see its README for what that does and does not detect). A runtime
  write failure marks the audit sink degraded (`server_info.audit.degraded`,
  `relay_shell_audit_degraded`, a 503 from `/readyz`) rather than failing silently; calls
  keep running, so alert on it. With the chain on, so do a log truncated under a running
  relay (its next record keeps its `seq`, leaving a visible gap instead of reusing the lost
  records' numbers) and a partial last line from an interrupted append (ended with a newline
  before the next record, so it stays one invalid line; ADR 0019). Undecodable file names and
  other lone surrogates are written as backslash escapes, so every record is valid UTF-8 and
  its chain hash binds its exact text (ADR 0007). A process crash can leave an execution without a completion
  record; opt-in `RELAY_SHELL_AUDIT_INTENT=true` writes an intent record first.
- **Syscall audit channel (optional).** With `RELAY_SHELL_SECCOMP_NOTIFY=true` and
  `CAP_SYS_ADMIN`, a locally spawned child's `execve`, privilege, namespace, mount, write-`open`
  and privilege-relevant `prctl` syscalls are recorded as extra audit lines
  (`docs/adr/0006-seccomp-notify-audit-channel.md`). It observes and never blocks; it is not a
  sandbox.
- **Secret redaction.** Audited arguments are scrubbed for bearer tokens,
  API keys, private-key blocks, `Authorization` headers, long-name CLI
  flags (both `--password` and single-dash `-token=` forms, including
  PowerShell `-Credential VALUE` and the `ConvertTo-SecureString '...'
  -AsPlainText` inline-secret idiom; WIN-1 / ADR 0011),
  URL-embedded credentials, cloud-provider assignment forms (AWS
  `*_SECRET_ACCESS_KEY=`, Azure connection-string `AccountKey=`/
  `SharedAccessKey=` and SAS `sig=`), and a set of structurally-anchored
  provider token shapes (Google `AIza`/`ya29.`, Stripe `sk_`/`rk_`, GitLab
  `glpat-`, npm `npm_`, PyPI `pypi-`, GitHub `gh*_`, OpenAI `sk-`, Anthropic
  `sk-ant-`, HuggingFace `hf_`, AWS `AKIA`, Slack `xox*` tokens and
  incoming-webhook URLs, and JWTs) that are
  collapsed even when they arrive bare in a JSON body or log line. Anchors track the canonical
  secret-scanning rulesets; each is keyed on prefix + length, never on
  the value's character class. Audited arguments that arrive as raw `bytes`
  are decoded and scrubbed too, and redaction is applied to dict **keys** as
  well as values. The compact short-form
  `-p<value>` is intentionally redacted only for MySQL-family commands
  (`mysql`, `mariadb-dump`, `mycli`, ...) because `-p` is overloaded
  elsewhere (`ssh -p22`, `nmap -p1-1000`); operators putting passwords
  inline should use `--password=...` or `~/.my.cnf` instead. Quoted
  multi-word values (`PASSWORD="a b c"`, `{"password": "a b c"}`), hyphenated
  secret flags (`--client-secret V`, `--access-token V`, `--passphrase V`),
  `curl -u user:pass`, `sshpass -p`, `docker login -p`, `openssl -pass pass:`
  and URL passwords containing `@` are covered. A password containing `/` in a
  URL cannot be told from a path and is not redacted. Compound key variables
  (`SECRET_KEY=`, `DJANGO_SECRET_KEY=`, `ENCRYPTION_KEY=`, `PRIVATE_KEY=`,
  `ACCESS_KEY=`, `SIGNING_KEY=`, `*_KEY_BASE=`) and PGP private-key blocks are covered;
  positional secrets with no keyword (`htpasswd -b f user PW`, `echo PW | sudo -S`,
  `chpasswd`) are not. **Redaction never hides shell structure** (PATTERNS_VERSION 19): a
  redacted value is one shell word and ends at an unquoted `;`, `&`, `|`, `<`, `>`, `(`,
  `)`, backtick, `$(`, whitespace or newline, and the redactor lexes the command (quotes,
  escapes, substitutions, comments, here-documents) and cuts any redacted span at the first
  character that is live shell syntax there, including a `$(` or backtick inside double
  quotes. So a command, redirect or substitution glued to a secret
  (`curl -H Authorization:x http://h/;rm -rf /srv`, `token=x>/etc/passwd`,
  `--password "$(rm -rf /srv)"`) stays visible in the record and in a signed challenge; a
  quoted value with nothing before the substitution is shown as is. This lexing applies
  only to the arguments a shell runs: `command` (`shell_exec`, `shell_spawn`, `ssh_exec`,
  `ssh_spawn`, `ssh_fanout`), `script` (`shell_script` with `bash` or `sh`), `stdin` and
  `session_send` `data`. `stdin` counts as shell text on purpose: the policy classifies it
  as command text and a shell fed it runs it, so a command hidden in it matters more than
  the tail of a secret with live shell syntax piped to another program. Every other
  argument (`env_json`, a `python` script, paths, hosts) is literal data no shell parses:
  a matched value in it is replaced whole, `$(` and backticks included
  (`{"PASSWORD": "$(x)"}` records `{"PASSWORD": "[REDACTED]"}`), while a bare value still
  ends where its rule ends it. An `env_json` value a later shell runs (`PROMPT_COMMAND`) is
  data too: only a secret-shaped span in it is replaced. A private-key block is
  recognised only when its body is PEM-shaped (header lines, base64, whitespace), and one
  that spans unquoted lines (stdin, a here-document) is replaced line by line, keeping the
  line breaks and any line that is not a single base64 word. The consequences: an unquoted
  secret that itself contains one of those characters is cut at the first, and its tail is
  recorded (quote the value, which the quote-aware rules consume whole); a bare
  `Authorization:` header value is a word, or a scheme and a credential, plus `, word`
  continuations (a quoted one is replaced up to its closing quote, at any length); and a single word made only of base64 characters on its own line inside a
  key block is still replaced (the line break stays visible). Also covered: `:=` and `=>`
  assignments, an unterminated PEM private-key block (header and base64 body lines; a
  command on the next line stays visible), `https://TOKEN@host` user-info with no colon
  (web schemes, 12 or more characters), `scheme://:PW@host` with an empty user,
  `*_PASS=`/`pass=`/`"pass":`, `Cookie:`/`Set-Cookie:` headers, `?key=`/`&key=` query
  parameters, AWS `Signature=`/`X-Amz-Signature=`, `.netrc` `password`, Vault `hvs.`/`hvb.`/
  `hvr.` tokens, Discord webhook URLs, and the secret flags of `aws configure set`,
  `redis-cli -a/--pass`, `unzip|zip -P`, `ldap* -w`, `smbclient -U user%PW` (a
  backslash-escaped character is part of the password there and in `curl -u user:PW`),
  `openssl -k|-K`, `ssh-keygen -N|-P`, `keytool -storepass|-keypass`, `az login -p` and
  `nmcli ... password|psk`. `stdin` of `shell_exec` is recorded under the same rules: a
  secret in it is redacted only when it has one of these shapes. **Input typed into a PTY
  session** has no keyword for any of this to find, so `session_send` input is
  withheld from the audit record when the session is at a secret prompt (the last
  output line reads like one, or the terminal has echo off), and
  `RELAY_SHELL_AUDIT_SESSION_INPUT=hash` records only its length and SHA-256 for
  deployments that must never log typed content (at a recognised secret prompt the digest
  is withheld too, since an unsalted hash of a password can be brute-forced). A secret typed at a prompt this
  heuristic does not recognise is still recorded. See
  `src/relay_shell/redaction.py` for the full pattern set.
- **OAuth client approval.** Dynamic registration is open and the authorization
  endpoint has no login step, so without a gate any client that can register could obtain
  tokens. New clients are *pending* until the operator approves them on the host
  (`relay-shell --auth-approve`; `RELAY_SHELL_AUTH_REQUIRE_APPROVAL`, default on), and an
  unparsable state file fails closed instead of reopening registration. See `docs/auth.md`
  (Operator approval).
- **SSH host identity.** Host keys are verified: `RELAY_SHELL_SSH_KNOWN_HOSTS` is `strict`
  (known hosts only), `accept-new` (trust on first use; a changed key is refused) or
  `ignore` (never verifies). A caller may pass a weaker `known_hosts` per call unless
  `RELAY_SHELL_SSH_ALLOW_WEAKER_KNOWN_HOSTS=false`; the audit record states the mode actually
  used. Jump hosts are verified against `~/.ssh/known_hosts`. Local (`L`) and dynamic (`D`)
  forwards listen on loopback only.
- **SSH target tokens.** A caller-supplied host, `user` or `jump` hop must be a plain token
  (no whitespace, quotes or leading `-`) or the call is refused. asyncssh substitutes them
  into an `ssh_config` `ProxyCommand` (`%h`, `%n`, `%r`) and splits the result into argv, so
  a host such as `x -oProxyCommand=...` would otherwise run a local command; operator-written
  inventory and `ssh_config` aliases are trusted as written.
- **Resource bounds.** Per-call timeout and output caps, a bounded number of
  concurrent sessions, a bounded number of concurrently running one-shot calls
  (further calls wait in order, up to a bounded number of waiters past which a call is
  refused without running; session, listing and diagnostic tools never wait,
  ADR 0017), bounded per-session buffers, and reaping of idle
  sessions and of exited sessions once drained (there is no maximum
  session lifetime). Policy text over `RELAY_SHELL_MAX_INPUT` is refused before any pattern
  runs over it. Failure paths return a structured error string, flagged
  with the MCP `isError` field (ADR 0016); a tool never raises into the transport.
  The flag means a call did not do what was asked, not that it had no effect. An SSH timeout,
  or a connection lost after the command was sent, is reported as `outcome unknown`
  (`OutcomeUnknownError`, ADR 0018): the remote command may have run, partly or fully, so
  reconcile the remote state before retrying a mutation.
- **Optional OAuth 2.1 edge** (HTTP transport): dynamic
  client registration with single-client lockdown, PKCE, file-backed
  access/refresh tokens (stored hashed, never raw) with rotation and expiry. **Opt-in, disabled by
  default** (`RELAY_SHELL_AUTH_ENABLED=false`); enable it for any HTTP exposure
  beyond a trusted loopback + edge. See [`docs/auth.md`](docs/auth.md) for the
  authentication lifecycle.

### Deployment requirements (operator's responsibility)

These are **required**, not optional, for any non-local deployment:

1. Choose one explicit runtime posture:
   - **Scoped** (recommended): dedicated unprivileged service account
   - **Privileged** (maximum capability): root/system-level service on an isolated host
   In either posture, document and review the decision.
2. Bind the HTTP transport to loopback and place a TLS reverse proxy in
   front with an IP allowlist (reference `deploy/Caddyfile`). Besides `/mcp`, the HTTP
   transport serves `/metrics`, `/healthz` and `/readyz` without authentication (they bypass
   OAuth by design, ADR 0021); the allowlist is what keeps them private. Their bodies carry
   counters and booleans, not arguments or output. The relay refuses to start HTTP without
   OAuth on a non-loopback address unless `RELAY_SHELL_ALLOW_UNAUTH_NETWORK=true`.
3. Apply the systemd unit and hardening drop-in (`deploy/systemd/`).
4. Scope SSH credentials per role; prefer one key per scope, revocable
   independently. Do not reuse a single all-powerful key. Use
   `RELAY_SHELL_SSH_KNOWN_HOSTS=strict` with `RELAY_SHELL_SSH_ALLOW_WEAKER_KNOWN_HOSTS=false`
   in production.
5. Ship the audit log off-host and alert on gaps.
6. Keep the host patched; treat compromise of the MCP client or transport
   as equivalent to compromise of the service account.
7. If `RELAY_SHELL_POLICY_DENY` / `RELAY_SHELL_POLICY_ALLOW` are set (both are unanchored
   `re.search` patterns, and an `ALLOW` match admits the whole call, so anchor its start;
   `docs/tools.md` lists the per-tool probe text), review the regex for catastrophic
   backtracking. The pattern is compiled with stdlib `re` (no timeout) and matched on every
   tool call on the asyncio event loop; a pathological pattern is a self-inflicted DoS.
   Prefer simple literals without nested quantifiers: short substrings for `DENY` (a fully
   anchored deny is easy to defeat with appended text), start-anchored ones for `ALLOW`.

### Residual risk

If the MCP client or the transport is compromised, an attacker obtains the
capabilities of the service account on this host and any host its SSH
credentials reach. In privileged posture, this is effectively root-level host
control. Scope accounts/keys accordingly and isolate the host. This is stated
plainly so it can be designed around rather than discovered.

Sessions (`shell_spawn`, `ssh_spawn`) and port forwards are shared by all approved clients:
there is no per-client owner, so under multi-client OAuth any client can list, read, drive
and close the others' sessions (accepted 2026-10-14, A14-RS). Treat all approved clients as
one trust domain, or run one instance per domain.

An `ssh_config` that uses `ProxyCommand` or `Match exec` makes the server start a local
process (`Match exec` through a shell, at config evaluation) under the service account.
That is operator-written configuration, so it is trusted, but it is not audited per call and
carries no seccomp-notify observation; prefer `ProxyJump`.

OAuth operator approval gates a *client*, not each authorization: with the shipped edge
template `/authorize` is public and has no login step, so a host that knows an approved public
client's `client_id` can obtain a token. The edge CIDR gate keeps that token unusable outside
the allowlist, so a broad allowlist removes the protection. See the residual-risk subsection in
`docs/auth.md` ("Operator approval").

## Supported versions and response targets

The latest released pre-1.0 minor receives security patches; older minors are not
backported. Check releases and pyproject.toml for the current version.
Goals: acknowledge within 7 days; share a fix or mitigation plan within
30 days of triage. Coordinate public advisory and credit when the fix ships.

## Scope and resource admission

In scope: authentication/authorization or tier bypass (including a way past an enabled Tier-3
confirmation or its signature or content binding), audit evasion, secret leakage, transport
defects and privilege gain beyond the documented posture. Intended, authenticated,
policy-permitted shell/SSH execution, the open-by-default policy and the explicitly
unsandboxed service-account posture are not themselves vulnerabilities. Relevant exploitable
dependency issues remain in scope.

MCP inventory/ssh-config resource reads and `operating_guide` prompt fetches are audited but
are not subject to tool policy mode/deny admission. Restrict transport/client access when that
metadata must not be exposed. Verify resource and tool paths separately after changes.
