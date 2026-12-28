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

`relay-shell` is operator infrastructure **without an internal sandbox**.
Full host administration is the intended default deployment. A dedicated
daemon account can have root authority through host-provisioned `sudo`
([ADR 0002](docs/adr/0002-no-sandbox-full-access.md)). Count every client
that can call that relay as a host administrator. Installation alone grants
no sudo rights.

The default command policy is [open](docs/adr/0013-open-by-default-with-unsafe-notices.md).
Classification, auditing and risk notices do not prevent an operation.
Restrictions based on what a command does are opt-in. Input validation,
resource limits, configured host verification and transport checks still apply.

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
  content of the local files the plan lists (ADR 0020): a bound file that changes
  before the call runs needs a new confirmation. References the relay cannot hash (on a remote
  host, behind an expansion such as `$VAR`, over a size bound) are listed in the plan as
  unbound. The relay finds file names by reading the command text. The plan says when it could not
  read all of it, but the relay does not know every program that
  starts another one, so it can still miss a file. A file the plan does not list is not bound. A
  script that the relay misses is also not classified by its content, so the call can be rated
  too low and run without a confirmation. The broker runs after
  the deny list and mode check, so it adds a step and never admits a call they refuse. With the
  default `RELAY_SHELL_CONFIRM_APPROVAL=client` the client that received the token can arm it, so
  the approval is only as strong as that client's own prompt to its user; with `signature` only an
  SSH signature over the plan's challenge by a key in `RELAY_SHELL_CONFIRM_ALLOWED_SIGNERS` arms
  it (ADR 0015). Keep signing keys outside the relay's reach. A root-capable client can still
  change the host, including the relay itself. Monitor the signer list independently.
- **Append-only audit** (`audit.jsonl`). One JSON object per line:
  timestamp, tool, tier, denied flag, redacted/truncated args, SHA-256 of the output, output
  byte length, exit code, request id, client id, and for confirmation, cancellation and
  intent records an `action` (with the content binding in `content`). The output **body is
  never written**, only its hash and length. Make the file append-only on
  disk (`chattr +a`) and ship it off-host. Rotation temporarily clears
  the attribute. Verify that it was restored on the active log and archives.
  See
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
  oldest segments, see its README for what that does and does not detect).
  **Not in v0.7.0.** The verifier rejects unchained archives, later unchained records
  and final symbolic links. Protect parent directories and the interval between
  verification and copying. Its mirror is not an
  independent copy against an attacker who can rewrite the log. It accepts a longer chain
  without proof that it extends the remote one and replaces off-host files of the same name.
  **Not in v0.7.0.** In pull mode, replacing a different epoch requires a ledger entry
  for the remote tip and local epoch. A missing remote anchor or write-only mode skips
  this comparison. Keep snapshots on the backup host, or also stream the log
  with a shipper. A runtime
  write failure marks the audit sink degraded (`server_info.audit.degraded`,
  `relay_shell_audit_degraded`, a 503 from `/readyz`) rather than failing silently; calls
  keep running, so alert on it. **Not in v0.7.0.** A record that fails to format
  also marks the sink degraded. It can leave no gap in the sequence. With chaining
  enabled, two other events degrade the sink. One is truncating a running relay's
  log (its next record keeps its `seq`, leaving a visible gap instead of reusing the lost
  records' numbers). The other is a partial last line from an interrupted append (ended with a newline
  before the next record, so it stays one invalid line; ADR 0019). Undecodable file names and
  other lone surrogates are written as backslash escapes, so every record is valid UTF-8 and
  its chain hash binds its exact text (ADR 0007). A process crash can leave an execution without
  a completion record. Opt-in `RELAY_SHELL_AUDIT_INTENT=true` writes an intent record first.
  With `RELAY_SHELL_AUDIT_OFFLOAD=true`, each tool waits for its append
  attempt even on cancellation. A slow sink can still delay replies. After a disconnect,
  reconcile effects before retrying. Neither mode guarantees crash durability.
- **Syscall audit channel (optional).** With `RELAY_SHELL_SECCOMP_NOTIFY=true` and
  `CAP_SYS_ADMIN`, a locally spawned child's `execve`, privilege, namespace, mount, write-`open`
  and privilege-relevant `prctl` syscalls are recorded as extra audit lines
  ([ADR 0006](docs/adr/0006-seccomp-notify-audit-channel.md)). The supervisor
  answers CONTINUE. The kernel waits for that answer and can return `ENOSYS`
  if all listeners close. **Not in v0.7.0.** [Filter 5 and listener handoff](docs/deployment.md#6b-syscall-level-audit-channel-optional)
  cover more mount operations, truncating opens and surviving jobs. Check for
  missing events after handoff.
- **Secret redaction.** The audit and signed approval views mask recognized
  credentials before shortening the display. They can still contain sensitive
  data. See [What redaction covers](#what-redaction-covers).
- **Loopback HTTP.** **Not in v0.7.0.** With OAuth off, every loopback
  bind applies SDK Host and Origin checks to the MCP route. These checks
  reduce DNS rebinding risk. A process that can reach the listener can
  supply its own headers. Restrict connectivity to trusted clients.
- **OAuth client approval.** Dynamic registration is open and the authorization
  endpoint has no login step, so without a gate any client that can register could obtain
  tokens. New clients are *pending* until the operator approves them on the host
  (`relay-shell --auth-approve`; `RELAY_SHELL_AUTH_REQUIRE_APPROVAL`, default on), and an
  unreadable client store blocks registration. **Not in v0.7.0.** With approval
  required and single-client lockdown off, the relay caps pending registrations at
  128 and checks a 24-hour deadline. Keep access to registration restricted.
  See [operator approval](docs/auth.md#operator-approval).
  The relay warns about disabled
  approval and single-client lockdown when HTTP with OAuth is active.
  Access, refresh and code lifetime settings have upper bounds. Review
  existing grants separately after tightening them.
- **OAuth issuer.** **Not in v0.7.0.** The relay advertises its
  [authorization response issuer](docs/auth.md#authorization-response-issuer)
  and supplies it once on success and error redirects. [Check each
  client](docs/auth.md#qualify-an-oauth-client) rejects missing, repeated
  and mismatched issuers before accepting a callback. The relay cannot
  enforce that check on the client's behalf.
- **OAuth recovery.** **Not in v0.7.0.** [Revoking an active token](docs/auth.md#8-revocation)
  from a new grant invalidates that family. Legacy revocation covers the
  presented token only. Client logout may leave grants active. Check that
  a protected request fails after revocation and that an unrelated grant
  still works. Preserve `clients.json`, `approvals.json`, `codes.json` and
  `tokens.json` together. Reverting code cannot undo a disclosure, recover
  overwritten grants or safely restore a stale token store.
- **SSH host identity.** Host keys are verified: `RELAY_SHELL_SSH_KNOWN_HOSTS` is `strict`
  (known hosts only), `accept-new` (trust on first use) or `ignore` (never verifies).
  `accept-new` trusts the key that a new host shows on first contact and refuses a changed or
  revoked key after that (ADR 0024). v0.6.0 can accept a changed key when
  `ssh_config` sets the name or port in a way the relay does not read, and accepts a key that an
  entry only revokes. Use `strict` for every host whose identity matters. A caller may pass a
  weaker `known_hosts` per call
  unless `RELAY_SHELL_SSH_ALLOW_WEAKER_KNOWN_HOSTS=false`; the audit record states the mode
  actually used. Jump hosts are verified against `~/.ssh/known_hosts`. Local (`L`) and dynamic
  (`D`) forwards listen on loopback only.
- **SSH target tokens.** A caller-supplied host, `user` or `jump` hop must be a plain token
  (no whitespace, quotes or leading `-`) or the call is refused. asyncssh substitutes them
  into an `ssh_config` `ProxyCommand` (`%h`, `%n`, `%r`) and splits the result into argv, so
  a host such as `x -oProxyCommand=...` would otherwise run a local command; operator-written
  inventory and `ssh_config` aliases are trusted as written.
  **Not in v0.7.0.** A user prefix preserves an inventory alias's settings.
  Mapped aliases have a separate cache entry even in `ignore` mode, and
  resolving their route can run a configured `Match exec` in that mode too.
- **Resource bounds.** Per-call timeout and output caps, a bounded number of
  concurrent sessions, a bounded number of concurrently running one-shot calls
  (further calls wait in order, up to a bounded number of waiters past which a call is
  refused without running; session, listing and diagnostic tools never wait,
  ADR 0017), bounded per-session buffers, and reaping of idle
  sessions and of exited sessions once drained (there is no maximum
  session lifetime). **Not in v0.7.0.** A local timeout or cancellation sends SIGKILL
  to the original process group even after the shell exits. A process that changed groups
  or that the relay lacks permission to signal can keep running. Under systemd it stays
  inside the service's cgroup limits. When an SSH session, command or transfer ends, the
  relay closes its SSH channel. In v0.6.0 a closed session and a cancelled command only ask the
  server to signal the program, and leave the channel open. A remote command that ignores SIGTERM
  can keep running, and so can a session program that ignores SIGTERM and SIGHUP. OpenSSH 9.6 sends
  no signal in a root login. If such programs use up the sessions that the server allows on one
  connection, the relay opens another one (in v0.6.0 every later call to that host
  fails). It does not limit how many of them collect on a host, so check the host after timeouts
  and cancellations. For HTTP revision `2026-07-28`, cancellation depends on
  the server observing a disconnect. A proxy or a pipelined request can
  prevent that observation. Older clients run to completion
  or timeout by default. **Not in v0.7.0.** [Legacy HTTP sessions](docs/deployment.md#6a-i-cancelled-calls-and-the-write-ahead-record)
  let a client cancel within its own session. Protect the session header on
  every hop. This grant check does not partition terminals or forwards.
  The relay stops waiting for a command at its timeout, but a remote
  command can keep running after it. An
  SFTP transfer has no deadline unless the call passes `timeout`. **Not in v0.7.0.**
  The deadline covers opening the SFTP channel and copying after SSH login. Check the
  destination for partial files after a timeout or connection loss during a copy.
  The runner prepares a bounded audit view and refuses
  policy text over `RELAY_SHELL_MAX_INPUT` before scanning it for command
  patterns. Tool failures carry a structured error string and the MCP
  `isError` flag (ADR 0016). A failed call can have partial effects. An SSH timeout,
  or a connection lost after the command was sent, is reported as `outcome unknown`
  (`OutcomeUnknownError`, ADR 0018): the remote command may have run, partly or fully, so
  reconcile the remote state before retrying a mutation. **Not in v0.7.0.** This also
  applies when just the SSH channel closes before the command reply.
- **Optional OAuth 2.1 edge** (HTTP transport): dynamic
  client registration with single-client lockdown, PKCE, file-backed
  access/refresh tokens (stored by hash) with rotation and expiry. Registered
  client secrets can be present in clear text in `clients.json`. **Opt-in, disabled by
  default** (`RELAY_SHELL_AUTH_ENABLED=false`); enable it for any HTTP exposure
  beyond a trusted loopback + edge. See [`docs/auth.md`](docs/auth.md) for the
  authentication lifecycle.

### What redaction covers

Keep credentials out of commands, scripts, terminal input and public reports.
Prefer a protected credential source on the target. An argument can be exposed
by process listings, shell history or a client before the relay ever sees it.
Treat logs, audit exports and approval files as sensitive. This follows the
[OWASP logging guidance](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html#data-to-exclude)
and addresses part of [ASVS 5.0.0, chapter 16](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md),
specifically **v5.0.0-16.2.5** on handling sensitive data in logs.

| Input | What the redactor recognizes |
|---|---|
| Credentials in text | Bearer tokens, authorization and cookie headers, URL user information, secret assignments, JSON keys, long CLI flags, private-key blocks and recognizable provider tokens. A slash in a URL password can look like a path boundary. |
| Program-specific flags | Examples include MySQL's compact `-p`, `curl -u`, `sshpass -p`, `docker login -p`, `redis-cli -a`, `openssl -pass`, `ssh-keygen -N`, `ldapsearch -w`, `nmcli` credentials and PowerShell `-Credential` and `ConvertTo-SecureString -AsPlainText`. The same short flag can mean something else on another command. |
| Positional passwords (patterns version 20) | `htpasswd -b` with a password file or `-n`, and the passphrase after the SSID in `wpa_passphrase`. |
| Password input (version 20) | Simple `echo` and `printf` pipes to `sudo -S` or `chpasswd`, simple `chpasswd` here-strings and consecutive `user:password` records in a simple here-document or direct `shell_exec` stdin. A pipe needs its receiving command within the scan window. This row and the two around it also apply behind `do`, `then`, `{`, `!` and similar shell words. |
| Curl cookies (versions 20 and 21) | Inline `-b` and `--cookie` arguments containing `=`. A [cookie file argument](https://curl.se/docs/manpage.html#-b) without `=` stays visible. |

**Not in v0.7.0.** The rules also cover passphrases, pre-shared keys,
session IDs, client assertions, more access and signing key options,
AWS temporary key IDs, Slack app tokens, and GitLab runner, deploy and
OAuth tokens. For a direct `sudo -S` or `sudo --stdin` invocation, they
mask the first input line or a here-string. A cached authorization can
leave that line for the next program. Decline a plan when this makes
its effect unclear. For a single literal `sh -c` style command the
redactor checks the program after one round of quote removal. Mixed
quoting, expansions, wrappers and unusual options can still leave
secrets visible. Use a protected input channel when possible.

Version 21 checks which options take an argument against
[curl 8.14.1](https://github.com/curl/curl/blob/curl-8_14_1/src/tool_getparam.c).
It recognizes groups of short flags and the `--expand-` prefix without
evaluating variables. Different option sets can make an argument ambiguous.
Withhold approval if the command or destination is unclear.

**Limits.** Patterns are heuristics. They do not evaluate aliases, arbitrary
wrappers, format programs, computed words or what an editing key does to the
text before it. The audit view scans a bounded
prefix of each string and normally shows up to 500 characters. The
[signed view](docs/tools.md#operation_confirm) refuses a plan if it cannot
scan and show the redacted operation in full. An operation hash covers the
original values. Decline a plan when a hidden value affects the decision, or
when the line also holds an editing key.

For shell text (`command`, shell `script`, `stdin` and session `data`), the
lexer preserves live operators, redirects and substitutions so a following
command stays visible. Quoted and escaped characters can be data. Unquoted
`;`, `&`, `|`, `<`, `>`, parentheses, tabs or newlines can end a match.
`$(`, backticks and the `${ ` that starts a command in `bash` 5.3 can also end
it inside double quotes. The remaining text can include part of a secret. This
trade-off applies to stdin because a shell can execute it. The exception is `${ `: in `stdin` it does not end a match, because `stdin`
can also be a file for another program. A private-key block split over live lines
is redacted line by line.

Three more rules keep a command visible (v0.6.0 can hide it):

- In session input and `stdin`, a match ends at a control character other than
  tab, newline and carriage return, in any quotes. Typed into a session it is a
  key such as Ctrl-U, and a command can follow it. <span class="rs-unreleased">Not in v0.7.0</span>
  This also applies inside simple strings in arithmetic and parameter
  expansions. Literal script fields continue to treat these characters as data.
- A value has to start on the line of its keyword. The next line can be a
  command.
- The word after `NAME=` and a blank, or after a redirect target, is a command
  and not a value.

The cost is that these secrets stay visible:

- the rest of a secret typed with a correction, and the whole of one that
  directly follows a control character;
- a quoted secret later on such a line, or behind a typed comment that the
  redactor cannot close (an open quote or backtick, `<<`, a trailing backslash,
  a backslash inside quotes or backticks, or `$(` inside double quotes), from
  its first blank or shell operator on;
- a secret on the line after its keyword, in `stdin` or a here-document. A
  manifest for `kubectl apply -f -` can have this form. Keep the value on the
  line of its key;
- a secret that a blank separates from `NAME=`, as in `export TOKEN= abc`, and
  inside other quotes or a here-document a quoted one that begins with a blank;
- a quoted secret from its first blank or shell operator on, and a quoted header
  such as `X-Api-Key: value` whole, behind a place where shells do not agree on
  which quotes are a pair (v0.6.0 can hide a command there).
  Examples are a `${ command; }` that is more than plain words and strings, a
  `case` in `$( )`, a comment in a `$( )` of a here-document, and a string in
  `(( ))` or `"${x#...}"` that is more than plain text and variables. The
  [decision record](docs/adr/0015-signed-operator-approval.md#session-input-in-the-approval-view-2026-12-24)
  lists all of them (SC-16 and SC-17);
- in a command for PowerShell, a double-quoted secret between two strings that
  hold a backtick, from its first blank on;
- in session input, and in `stdin` that holds a control character or a lone
  carriage return, a quoted secret behind a single backtick inside double
  quotes, as PowerShell writes `` `n ``, from its first blank or shell operator
  on;
- in session input whose lines end with a carriage return, a quoted secret with
  a shell operator in a here-document, from the operator on.

**Not in v0.7.0.** When a direct shell reads `stdin` or a single
quoted here-document, the redactor applies script rules to that input.
For other readers it keeps the data rules. The signed `mask_warning`
flags a replacement over whitespace or shell syntax in what runs or
where. Check hidden material independently before signing. One hidden
word can also matter, even with no warning.

A masked value can still cover a part of a command in `stdin`, in a
here-document, in an argument or a variable that another program runs, behind a
syntax error after which the shell goes on, behind an alias, which the redactor
does not expand, and in syntax that only one shell accepts (`A24-C8` in the
[register](BACKLOG.md)).

In other fields, including `env_json` and non-shell scripts, the redactor
treats matched values as data. In `env_json` a value ends with its JSON string.
The redactor also checks nested dictionary keys and decodes byte strings. See
the [rules](src/relay_shell/patterns.py) and
[redactor](src/relay_shell/redaction.py) for exact matching and limits.

**Interactive input.** **Not in v0.7.0.** A program started by `shell_spawn`
receives a controlling terminal. This lets a reader disable echo on `/dev/tty`.
The program controls that setting and can print or save its input. Wait for
the expected prompt and avoid sending credentials through a session.

At a recognized secret prompt `session_send` withholds
input and its digest from the audit log. The relay looks at the last output
line and, in a local session, at the terminal settings. A secret typed at an
unknown prompt is recorded in an SSH session, and in a local one if the program
reads it like a line editor (`read -s` in `fish`). Input typed into a local
`ssh` with a remote terminal, into `tmux` or `screen`, or into a shell that
`sudo` started is withheld, commands included: the relay cannot see what reads
it.

**Not in v0.7.0.** The relay recognizes more terminal formatting around a
prompt and a masked answer. Prompt matching still depends on receiving the
prompt before the input arrives. Never rely on it to protect a credential.

v0.6.0 withholds all local input while echo is off. That includes commands
typed at the prompt of an interactive `bash`, so use `shell_exec` or
`shell_script` there if the record must name each command.
`RELAY_SHELL_AUDIT_SESSION_INPUT=hash` records only the length and SHA-256
of other input. The default redacted mode may record an unrecognized secret.
See [session input](docs/deployment.md#6a-ii-input-typed-into-sessions).

**Not in v0.7.0.** A session send is checked by itself and together
with earlier input, before and after modelled edits. The highest tier
and any deny apply. A signed plan cannot combine an editing key and
a masked or withheld value. A terminal can still interpret the input
differently. Do not type credentials as commands or assume a key will
clear earlier input.

**If a credential was recorded**, restrict access to the log and its copies,
arrange revocation or rotation, and follow the private reporting process.
Upgrading cannot sanitize existing audit records, exports or signed files.
Preserve the evidence and its chain.

### Deployment requirements (operator's responsibility)

These are **required**, not optional, for any non-local deployment:

1. Document and verify the service's **effective authority**. For the default
   administrator deployment use a dedicated account on a trusted host and
   [verify root execution through the relay](docs/deployment.md#3-systemd).
   For a scoped deployment limit the account's OS grants and SSH credentials
   explicitly. A non-root daemon UID alone proves neither posture.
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
   backtracking. The relay uses stdlib `re` without a timeout. A pathological pattern can
   delay service even when classification runs in a worker. By default the patterns see
   the original probes. **Not in v0.7.0.** `RELAY_SHELL_POLICY_DENY_LOGICAL=true` also
   checks deny matches on logical lines and recognized nested shell commands. It leaves
   allow checks unchanged. Other spellings and runtime expansion can still evade a rule.
   Enforce mandatory restrictions at the OS or network boundary.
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
process (`Match exec` through a shell, each time the file is evaluated, which can be more than
once per connection) under the service account.
That is operator-written configuration, so it is trusted, but it is not audited per call and
carries no seccomp-notify observation; prefer `ProxyJump`.

OAuth operator approval gates a *client*, not each authorization: with the shipped edge
template `/authorize` is public and has no login step, so a host that knows an approved public
client's `client_id` can obtain a token. The edge CIDR gate keeps that token unusable outside
the allowlist, so a broad allowlist removes the protection. See the residual-risk subsection in
`docs/auth.md` ("Operator approval").

**Not in v0.7.0.** [Offline import](docs/auth.md#offline-client-import)
reserves HTTPS identifiers for operator-reviewed public web clients.
It does not establish control of the ID or callbacks. Verify each
independently, check the exact pending registration before approval and
reject the client if control changes. The relay never refreshes this
metadata. Remove imported registrations and grants before a downgrade.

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
