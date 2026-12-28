---
description: "Every MCP tool, resource and prompt, with policy tiers, parameters and the result grammar."
---

# Tool reference

Tool calls that reach the runner return a text result. The runner applies
policy, timeout and output limits and attempts to record the call. A transport
or protocol rejection before dispatch has no tool audit record. Loss of a
reply cannot establish whether the operation ran.

## MCP clients

The server supports stdio and Streamable HTTP at `/mcp` (stateless by default). Use the
protocol flow your client supports.

- **[2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning).**
  Each request has its own protocol version and client capabilities in `params._meta`.
  `server/discover` returns the supported versions, capabilities and instructions. Over HTTP,
  send `MCP-Protocol-Version: 2026-07-28` and match the
  [other headers](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http)
  to the body, including `Mcp-Method` and the tool's `Mcp-Name` on `tools/call`. A mismatch is
  HTTP 400 with JSON-RPC error `-32020`. The relay compares these headers with the body only
  for this revision, so a gateway that relies on them must require the version header.
- **[2025-11-25](https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle).**
  Send `initialize`, check the negotiated version, then send `notifications/initialized`. Use
  the negotiated revision on subsequent requests. The older revisions `2025-06-18`,
  `2025-03-26` and `2024-11-05` work the same way.
  <span class="rs-unreleased">Not in v0.7.0</span> With [legacy HTTP sessions](deployment.md#6a-i-cancelled-calls-and-the-write-ahead-record)
  retain the returned `Mcp-Session-Id` for that session only. Send it on
  every subsequent request, including the initialized notification and
  any `notifications/cancelled`. Use fresh request IDs within the session.

Both flows expose `tools/list` and `tools/call`. Discovery metadata and `initialize` report the
same version as the `server_info` tool.
It is the package version and cannot distinguish two builds of the same release.

A tool result holds its text twice, in `content` and in `structuredContent.result`, so a
response is about twice as large as the text. Check `isError` on the tool result even after
HTTP 200, and see [Errors](#errors) for how to read the text.
Never infer caller identity from client-supplied metadata.

## Policy and tiers

**Tier reference** (see [`adr/0003-tiered-authority.md`](adr/0003-tiered-authority.md)):

| Tier | Name          | Meaning                                       |
|------|---------------|-----------------------------------------------|
| 0    | `READ_ONLY`   | Observe only; no local or remote state change.|
| 1    | `REVERSIBLE`  | Low blast radius; trivially undone.           |
| 2    | `STATEFUL`    | Visible impact a user or dependent notices.   |
| 3    | `IRREVERSIBLE`| High blast; rollback expensive or impossible. |

Mode semantics: `open` (the default) permits all but still classifies, and the result of an
admitted Tier 2/3 call ends with a `[NOTICE ...]` line saying what is risky about it
([ADR 0013](adr/0013-open-by-default-with-unsafe-notices.md); `RELAY_SHELL_UNSAFE_NOTICES=false`
turns the lines off, the audit record never changes); `guarded` refuses Tier 2+ unless
`RELAY_SHELL_POLICY_ALLOW` matches; `readonly` permits only Tier 0.
`RELAY_SHELL_POLICY_DENY` is always enforced first.

A command whose effect its text does not show (a script or local program the relay could
not read, inline code, `eval`, a command name built from a variable, a program piped into a
shell) counts as at least `RELAY_SHELL_POLICY_OPAQUE_TIER`, Tier 2 by default; its basis
starts `runs code the classifier cannot see` and names the reason
([ADR 0022](adr/0022-classifier-modern-surface.md)). Text that the relay leaves out, because it
is nested too deeply or stands in a `${ command; }` of `bash` 5.3, has the reason
`shell syntax not read in full`. For the local
shell tools the relay
reads the shell scripts a command runs and classifies what they hold; a script for
another interpreter is not read.

Most command-name rules (power commands, account and firewall changes, cloud and platform
CLIs) count only where a command runs:

- at the start of a line or after `;`, `&`, `|`, `(`, `$(` or a backtick;
- after the `${ ` that starts a command in `bash` 5.3;
- after `then`/`do`/`else`/`!`/`{` and after `VAR=value` words;
- after a wrapper (`sudo`, `doas`, `pkexec`, `run0`, `runuser`, `env`, `xargs`, `nice`,
  `timeout`, `watch`, `nsenter`, `systemd-run`, `chroot DIR`, `flock FILE`, ...);
- inside `sh -c '...'` or `su -c '...'`;
- after `ssh [options] host`, `kubectl exec ... --`, `docker|podman exec container` and
  `find -exec`.

`ssh host` and the container `exec` forms count where they run themselves: at such a position
or within the first eight words of any command that does not only read or print, so
`firejail ssh host reboot` is Tier 3 and `echo ssh host reboot` or
`grep -n 'ssh host reboot' notes.md` is Tier 1 (unless that output is piped into a shell,
`xargs` or `at`). The argument scans stop at a newline that is not escaped: `git branch --list`
on one line and `ls -d .` on the next is not a branch deletion.

The HTTP rules (curl, xh, HTTPie, wget, `gh api`) and the `rm` rules match anywhere instead,
because these clients are run by more wrappers than any list holds: text that only names a
write (`grep -rn 'curl -X DELETE' docs/`) is an accepted over-classification and reads Tier 3.
A `gh api graphql` call whose inline `query=` holds no `mutation` is a read; `curl -G` sends
its data in a GET (not when `--next` or `-:` starts another transfer in the same command).

For a control-plane CLI, the verb is looked for before its first read subcommand (`view`,
`get-*`, `describe`, `status`, `diff`, ...) and never in the value of a name option
(`--function-name`, `--label`, `--repo`), so `gh pr view add-login-page` is Tier 1.
`gh pr checkout` and `gh repo clone` change only the local checkout and are Tier 1;
`gh pr checkout --force` is Tier 2.

The rules have gaps, and a gap reads as Tier 1. Open ones are listed in the
[backlog](https://github.com/rmednitzer/relay-shell/blob/main/BACKLOG.md).

`RELAY_SHELL_POLICY_DENY` and `RELAY_SHELL_POLICY_ALLOW` are Python `re.search` patterns,
unanchored, run over the probe `<tool> <policy text>` (the tool name, a space, then the
tool's policy text). A match anywhere in that text counts, so a pattern such as
`systemctl restart` also matches when those words sit inside another command, an argument or
a heredoc. An `ALLOW` match covers the whole probe, whatever else it contains. The policy
text differs per tool and often carries lines after the command:

| Tool | Policy text (newline-joined unless noted) |
|------|------------------------------|
| `shell_exec` | command, stdin, `env_json`, then the decoded overlay as `NAME=value` lines (and the value of a variable that holds a command, such as `PROMPT_COMMAND` or `GIT_SSH_COMMAND`, on its own line) |
| `shell_script` / `shell_spawn` | script or command, `env_json`, then the decoded overlay lines |
| `ssh_exec` / `ssh_spawn` | command, destination host, jump chain, then the canonical IP spellings of the host and hops when they differ |
| `ssh_fanout` | command, the host list, canonical IP spellings |
| `ssh_check` / `ssh_keyscan` | the host list, canonical IP spellings |
| `ssh_upload` / `ssh_download` | `upload <local> <host>:<remote>` / `download <host>:<remote> <local>`, jump chain, canonical IPs |
| `ssh_forward` | `forward <spec>`, jump chain, host, canonical IPs |
| `session_send` | each line the input submits and the line left pending, as the relay models them (a program can act differently on a key): Backspace/DEL erase a character, Ctrl-W a word, Ctrl-U and Ctrl-C the line. With default settings only the last 4096 characters of a pending line are kept, behind a NUL marker. With a policy or the confirmation the line is whole (v0.6.0 always cuts it). <span class="rs-unreleased">Not in v0.7.0</span> Also check the input by itself and the text since the last recognised Enter before applying edits. |

<span class="rs-unreleased">Not in v0.7.0</span> With `RELAY_SHELL_POLICY_DENY_LOGICAL=true` the same
`DENY` expression also checks shell continuations and recognized nested
command strings on the seven command tools above. These are the three
local shell tools, `ssh_exec`, `ssh_spawn`, `ssh_fanout` and `session_send`.
Each reading keeps the tool name. Remote and interactive input also
gets the PowerShell continuation check. Nested commands come from the
bounded shell reader, which skips input over 65,536 characters. No new reading
can match `ALLOW`. Files read for tier classification are excluded.

Anchor the start only (`(?s)^shell_exec systemctl restart nginx\b`) and never end-anchor an
SSH or transfer pattern with `$`: the host, jump and IP lines follow the command, so the
pattern would never match. For the same reason a fully anchored `DENY` is easy to defeat
with appended text; prefer short substrings there. Neither pattern is a containment
boundary (`SECURITY.md`).

Conventions:

- `host` is an inventory / `ssh_config` alias or `user@host`. A host that is not an
  operator-written alias must be a plain token: letters, digits and `. _ - : % [ ]`, no
  whitespace, quotes or leading `-`; a user may use only letters, digits and `. _ -` (a
  per-call `user` and every `jump` hop are held to the same rules). Anything else is refused
  before any connection with `[ERROR: RelayError: invalid ssh host|user|jump ...]`, because
  asyncssh substitutes these values into the operator's `ProxyCommand` and the `known_hosts`
  file.
- <span class="rs-unreleased">Not in v0.7.0</span> Invalid host spellings that used to interrupt the policy check
  now reach the audited runner. `ssh_keyscan` hosts and the destination host in an
  `L:` or `R:` forward are limited to 255 characters. The original host text stays
  in the probe, including when another host in the list matches a deny rule.
- <span class="rs-unreleased">Not in v0.7.0</span> `user@name` uses the inventory settings of `name`
  unless the full string is itself an entry. An explicit `user` parameter
  wins over the prefix. This does not make `user@name` a Tier 0 alias.
- For an `ssh_config` alias mapped to a different `HostName`, the relay
  selects `HostName`, `User`, `Port`, the first `IdentityFile`, `ProxyJump`
  and `HostKeyAlias`. For other settings such as `Ciphers` the resolved
  hostname must also match a block. <span class="rs-unreleased">Not in v0.7.0</span> Tabs, quotes,
  overlapping blocks, `Include` and `Match` are resolved at connection
  time by asyncssh for those six options. `ssh_hosts` lists literal
  entries without evaluating conditions or executing commands.
- On v0.7.0 use an alias and a separate `user` parameter. Keep its
  connection options together in the same block with spaces and unquoted
  values. On v0.6.0 keep comments on their own lines too.
- `known_hosts` is `strict` | `accept-new` | `ignore` (default: the inventory entry's mode,
  else `RELAY_SHELL_SSH_KNOWN_HOSTS`; the audit records the effective mode). `strict` accepts
  only keys that are already in `known_hosts`. `accept-new` is trust-on-first-use: a host without
  an entry is accepted and recorded, and a changed or revoked key is refused. The entry
  under the name and port that asyncssh resolves from `ssh_config`, for example the
  `HostKeyAlias`, decides, not one for the address
  (in v0.6.0, `accept-new`
  [can accept a changed or revoked key](deployment.md#7-ssh-credential-scoping)).
  `ignore` never verifies. With
  `RELAY_SHELL_SSH_ALLOW_WEAKER_KNOWN_HOSTS=false` a mode weaker than the server default is
  refused (`[ERROR: RelayError: known_hosts=... would weaken ...]`).
- `jump` is an `ssh_config`-style `user@host[:port]` bastion (asyncssh
  `tunnel`); `ssh_config` `ProxyJump` is also honoured automatically. The jump host is
  dialled first, so it is part of the text `RELAY_SHELL_POLICY_DENY` matches against. Only
  `ssh_exec`, `ssh_spawn`, `ssh_upload`, `ssh_download` and `ssh_forward` take the per-call
  connection parameters (`user`, `port`, `key_path`, `known_hosts`, `jump`); `ssh_check`,
  `ssh_fanout` and `ssh_keyscan` use the inventory and server defaults.

Each tool entry below names the test files that exercise it (file names, not line numbers,
which drift). The tool-list contract is `tests/test_server.py`.

## Tool annotations

Every tool advertises MCP `ToolAnnotations` so a client can decide what to prompt for, for
example auto-allowing the read-only diagnostics and asking before anything else. They are
hints: they change no admission, classification or audit decision, and the MCP
specification tells clients not to rely on them for security. `readOnlyHint` is true only
for tools the policy always classifies Tier 0 (`policy.is_read_only_tool`), so a client that
auto-allows read-only tools admits no more than `readonly` mode would. The one exception is
`operation_confirm`: Tier 0 for admission, but advertised as not read-only and destructive,
because arming a token approves an irreversible call and that should reach the client's
approval prompt. `ssh_check` is advertised read-only although a host outside the inventory
raises it to Tier 1. The other hints are static and describe what a tool can do, not what a
given call does: the shell tools are destructive because any command may be.

| Tool | readOnly | destructive | idempotent | openWorld |
|------|----------|-------------|------------|-----------|
| `shell_exec`, `shell_script`, `shell_spawn`, `ssh_exec`, `ssh_spawn`, `ssh_fanout`, `session_send` | no | yes | no | yes |
| `ssh_upload`, `ssh_download` | no | yes | yes | yes |
| `session_kill` | no | yes | no | no |
| `operation_confirm` | no | yes | no | no |
| `ssh_forward` | no | no | no | yes |
| `ssh_keyscan` | no | no | yes | yes |
| `session_resize`, `ssh_forward_close` | no | no | yes | no |
| `ssh_check` | yes | no | yes | yes |
| `session_list`, `ssh_forward_list`, `ssh_hosts`, `server_info`, `audit_tail` | yes | no | yes | no |
| `session_recv` | yes | no | no (drains the buffer) | no |

The table is pinned by `tests/test_server.py` (`_TOOL_HINTS` in `server.py` is the source).

## Returned content is untrusted

Tool results carry whatever the operated systems produce: command output, file contents,
remote banners, session output, transferred files and audit records. Any of it may have been
written by someone other than the operator and can contain text aimed at the model (prompt
injection). The server instructions and the `operating_guide` prompt tell the client to treat
it as data and to check with the operator before acting on requests found in it. relay-shell
does not scan or filter output for this; `[NOTICE ...]` lines describe the command that ran,
not what it returned.

## Choosing a tool

The server supplies concise guidance in its discovery or initialization
instructions and in each tool description.

- A command that **runs and exits on its own** → `shell_exec` (local) or
  `ssh_exec` (remote). **Several statements** or a non-bash interpreter →
  `shell_script`.
- **Interactive or long-lived** work that needs a real TTY (a REPL, a TUI, a
  pager, a password prompt, a job you watch) → `shell_spawn` (local) or
  `ssh_spawn` (remote), then drive the returned session id with the `session_*` tools.
  Spawning and the session tools are **one workflow**, not alternatives: the spawn creates
  the PTY; `session_send` / `session_recv` drive it; `session_resize` / `session_kill` /
  `session_list` manage it.
- **Across many hosts** → `ssh_fanout` (and `ssh_check` / `ssh_hosts` to
  discover and probe first).

## Concurrency

At most `RELAY_SHELL_MAX_CONCURRENT_CALLS` (default 32) run-to-completion calls run at
once: `shell_exec`, `shell_script`, `ssh_exec`, `ssh_fanout`, `ssh_check`, `ssh_keyscan`,
`ssh_upload` and `ssh_download` ([ADR 0017](adr/0017-bounded-execution-lane.md)). A further
call waits for a free slot, in arrival order, after the policy and confirmation gates have
admitted it. At most `RELAY_SHELL_MAX_QUEUED_CALLS` (default 64) calls wait; a call past
that returns `[REFUSED - not started: every execution slot is busy and N calls already wait
(RELAY_SHELL_MAX_QUEUED_CALLS); retry later]` with the `isError` flag, never runs, and is
audited as `queue_full`. The command's `timeout` starts when the call starts, not while it
waits. No setting limits the number of calls per minute.

A call cancelled while waiting never runs and is audited as `cancelled_queued`. Which clients
can cancel depends on the [transport and the protocol revision](architecture.md#3-execute).

A confirmed Tier-3 call (`operation_confirm`) that is refused or cancelled this way has used
its token: the refusal ends `its Tier-3 confirmation was used; re-issue it later and confirm
again` instead of `retry later`, and either record adds `confirm_consumed: true` and the
call's file binding (`content`).

Every other tool (session I/O and `session_kill`, listings,
`server_info`, `audit_tail`, `operation_confirm`, spawns and forwards) bypasses
the execution queue. Each reply still waits for its audit append attempt,
including with [offloading enabled](deployment.md#6a-i-cancelled-calls-and-the-write-ahead-record).
`server_info.execution` and the
`relay_shell_execution_*` metrics show occupancy.

Tests: `tests/test_execution_lane.py`.

## Local shell

### `shell_exec`
Run a command on the local host; returns `[exit N]` + combined output.

Tests: `tests/test_shell.py`, `tests/test_tool_wrappers.py`.

| param | type | default | notes |
|-------|------|---------|-------|
| `command` | str | - | the command |
| `timeout` | int | 0 | `0` = `RELAY_SHELL_DEFAULT_TIMEOUT` (60 s unless set); clamped to `[1, RELAY_SHELL_MAX_TIMEOUT]` |
| `max_output` | int | 65536 | clamped to `[1024, RELAY_SHELL_MAX_OUTPUT_HARD]`; `RELAY_SHELL_MAX_OUTPUT` does not change it |
| `cwd` | str | "" | working directory |
| `stdin` | str | "" | written to the process stdin |
| `merge_stderr` | bool | true | fold stderr into stdout |
| `use_shell` | bool | true | false = exec argv (no shell) |
| `env_json` | str | "" | JSON object overlaid on the environment; see below |

A `null` value in `env_json` removes the variable. Text that is not a JSON object is ignored
without an error, and the command still runs. The server sets
`DEBIAN_FRONTEND=noninteractive` and `GIT_TERMINAL_PROMPT=0` unless the overlay changes them.

Tier: heuristic from the command text and the local scripts it runs: Tier 3 for an
irreversible-operation pattern, Tier 2 for a state-changing or privilege-escalation pattern
or for code the classifier cannot see (the opaque floor), otherwise Tier 1. A command is
never Tier 0, so `readonly` mode refuses it. Example: `shell_exec(command="df -h")`.

### `shell_script`
Run a multi-line script fed on stdin. Params: `script`, `interpreter="bash"` (`bash` | `sh` |
`python`), `strict=true`, `timeout=120` (clamped to `[1, RELAY_SHELL_MAX_TIMEOUT]`), `cwd`,
`env_json`. With `strict` and a shell
interpreter, `set -euo pipefail` (`set -eu` for `sh`, whose dash implementation lacks
`pipefail`) is prepended. Tier: heuristic from the script text (and the local scripts it
runs); a `python` script is code the shell tables cannot read and gets the opaque floor.

Tests: `tests/test_shell.py`, `tests/test_tool_wrappers.py`.

### `shell_spawn`
Start a persistent local PTY (default `/bin/bash`); returns a session id.
Params: `command`, `cols=120`, `rows=40`, `cwd`, `env_json`. Drive it with the `session_*`
tools. Tier: heuristic from the command (Tier 1 when nothing matches, as for the default shell).

<span class="rs-unreleased">Not in v0.7.0</span> The local program starts with the PTY as its controlling
terminal. It can open `/dev/tty` directly. Ctrl-C reaches the foreground group
when terminal signals are enabled. If the relay cannot attach the terminal, it
does not run the program. Wait for the intended prompt before typing. Programs
can enable echo or record their input.

On v0.7.0 start `bash` first and type the command there if it needs `/dev/tty`
or terminal signals.

Tests: `tests/test_sessions.py`, `tests/test_tool_wrappers.py`.

## SSH

### `ssh_exec`
Run a command on a remote host; returns `[exit N]` + combined output. Params:
`host`, `command`, `timeout=0` (`0` = `RELAY_SHELL_DEFAULT_TIMEOUT`), `user`, `port`,
`key_path`, `known_hosts`, `jump`. Tier: heuristic from the command. When the command ran to
the end of its output but no exit status arrived (the server sent none, or the channel stayed
open past the wait for it), the result starts with `[exit unknown]` instead: the relay wrote
that line and everything after it is the remote output, so remote text that begins with
`[ERROR: ` is never read as a relay error. It is a result, not a tool error (no `isError`),
and like a failed call it keeps the end of long output.

Tests: `tests/test_ssh_integration.py`, `tests/test_tool_wrappers.py`.

### `ssh_spawn`
Open a persistent interactive remote PTY; returns a session id. Params:
`host`, `command` (empty = login shell), `cols=120`, `rows=40`, plus the standard connection
params. Tier: heuristic from the command (Tier 1 when nothing matches, as for a login shell).

Tests: `tests/test_ssh_integration.py`, `tests/test_tool_wrappers.py`.

### `ssh_upload` / `ssh_download`
SFTP transfer. `ssh_upload(host, local_path, remote_path, recursive=false,
timeout=0, ...)`; `ssh_download(host, remote_path, local_path,
recursive=false, timeout=0, ...)`. `timeout` caps the transfer in seconds
(clamped to the server max). The default `0` leaves only the connection keepalive.

<span class="rs-unreleased">Not in v0.7.0</span> One timeout covers SFTP startup and copying. SSH login has its
own timeout, including a second login after a refused channel. Cleanup can add up
to 10 seconds if the server stops answering. A timeout during setup reports
`no copy requested`. After the copy starts, a timeout or a lost connection reports
`outcome unknown`. Check the remote destination for an upload and the local one for
a download before retrying.

Tier 2 (mutating).

A recursive transfer copies at most 128 directory levels, counting the top directory
(an asyncssh limit since 2.25.0). A deeper
tree fails with an error when the copy reaches the limit, and what was copied until then stays
at the destination. For such a tree, transfer an archive instead.

Tests: `tests/test_ssh_integration.py`, `tests/test_sshpool_unit.py`,
`tests/test_tool_wrappers.py`.

### `ssh_forward`
Create a port forward. `spec`:

- `L:lport:dhost:dport` - local forward.
- `R:rport:dhost:dport` - remote forward.
- `D:lport` - dynamic SOCKS proxy.

`L:` and `D:` listen on the relay host's **loopback only** (`127.0.0.1`), never on every
interface, so a forward is not reachable from other hosts; `lport` may be `0` to pick a free
port (the response reports it). An `R:` forward listens on the remote side as that sshd allows
(`GatewayPorts`). At most `RELAY_SHELL_MAX_FORWARDS` (default 64) forwards are active at once.
Returns a forward id and the listening port. Tier 2.

Tests: `tests/test_ssh_integration.py`, `tests/test_tool_wrappers.py`.

### `ssh_forward_list` / `ssh_forward_close`
List active forwards (`ssh_forward_list`, Tier 0) / close one by id
(`ssh_forward_close`, Tier 1). A closed forward accepts no new connections. Those that already run
through a local or SOCKS forward go on, and they keep the SSH connection open until the last of them
ends (in v0.6.0 the call waits until then). A client
that is connected to a closed SOCKS forward can still name its destination. Connections through a
remote forward do not keep the SSH connection open. They end when the relay closes it, which can
happen as soon as no session, call or other forward uses it.

<span class="rs-unreleased">Not in v0.7.0</span> Once the relay detects a closed SSH connection, its forwards
no longer appear in this list, count toward the cap or contribute to
`relay_shell_active_forwards`. The relay does not reopen them. Check the
endpoint before requesting a new forward. A broken link can take time to detect.

Tests: `tests/test_ssh_channels.py`, `tests/test_ssh_integration.py`, `tests/test_tool_wrappers.py`.

### `ssh_check`
Probe connectivity. `hosts` is a comma/space list, or empty for the whole
inventory. Returns `host: ok` or `host: UNREACHABLE` (with the exception class when the
connection failed) per host, in the order given. `timeout` is the per-host connect-and-probe
bound (default 5 s, clamped to `[1, 60]`); the host list is capped at 100 per call, at most 8
probes run at once, and each probe's output is capped at 4 KiB (the probe only looks for
`ok`). Tier 0 for the inventory
(an alias or the `hostname` of an entry); Tier 1 when any requested host is not in
the inventory, because that dials a caller-chosen address with the relay's keys, so
`readonly` mode refuses it (as it does `ssh_keyscan`).

Tests: `tests/test_ssh_integration.py`, `tests/test_tool_wrappers.py`.

### `ssh_fanout`

Run `command` in parallel across `hosts` (comma/space list, or empty for the whole
inventory). Returns one JSON object with per-host `exit_code` and (truncated) `output`.
`concurrency` bounds how many SSH connections run at once (clamped to `[1, 32]`, default 8);
`timeout` (default 30 s, clamped to `[1, RELAY_SHELL_MAX_TIMEOUT]`) bounds each host's
connect and command, and a host that times out reports the same `outcome unknown` text as
`ssh_exec`. The whole object fits `RELAY_SHELL_MAX_OUTPUT` and always parses: each host's
output is cut to an equal share of it, measured as the encoded JSON string (escaping makes a
newline two bytes and a non-ASCII character six), with its `[TRUNCATED ...]` marker inside the
string. A call whose hosts cannot each get at least 128 bytes of that budget (a very small
`RELAY_SHELL_MAX_OUTPUT` with many hosts) returns `[ERROR: N hosts leave too little of the
...-byte output budget ...]` before anything runs; split the list. A host whose command exits
non-zero, or whose exit status never arrived (`exit_code` null, output starting
`[exit unknown]`), keeps the end of its output as well as the start; a host whose connection failed after the command was requested reports
`[ERROR: OutcomeUnknownError: ...]` rather than `[UNREACHABLE: ...]`, because it may have run
the command ([ADR 0018](adr/0018-failure-output-and-unknown-outcomes.md)). The host list is
capped at 100 per call to bound the outbound burst. Tier classification reads `command`
like a regular `ssh_exec`: `ssh_fanout rm -rf /` is still Tier 3, `ssh_fanout systemctl
restart nginx` is Tier 2, and the deny list and `guarded`/`readonly` modes see the same probe
text as a single-host call would.

When the call is risky (Tier 2/3, or a target dialled with `known_hosts=ignore`) the notices
are in a `"notices"` array inside the JSON object, not in trailing `[NOTICE ...]` lines, so
`json.loads` keeps working ([ADR 0013](adr/0013-open-by-default-with-unsafe-notices.md)).

Tests: `tests/test_ssh_fanout_tool.py`.

### `ssh_keyscan`
Shell out to `ssh-keyscan` to fetch each host's public key in known_hosts line format.
`hosts` is a comma/space list (required; capped at 32 per call to bound the outbound TCP
burst); `port` defaults to 22; `key_types` is a comma list from `{rsa, ecdsa, ed25519, dsa}`
(default `rsa,ecdsa,ed25519`); `timeout` (default 10) is the per-host inner ssh-keyscan
timeout (clamped to `[1, 60]`). Hosts must match `[A-Za-z0-9._\-\[\]:]+` (rejecting shell
metacharacters at the boundary); every interpolated token is also `shlex.quote`d for defence
in depth, and a `--` separator precedes the host list so a leading-dash hostname cannot
become a getopt-style flag. These are candidate keys. Verify fingerprints
against an independent trusted source before adding them to the service
account's `~/.ssh/known_hosts`. The tool does not write that file. **Tier 1**
(REVERSIBLE): it does not mutate the relay but it opens caller-chosen outbound TCP
connections, which puts it outside the "observation-only" contract of `readonly` mode.
Permitted in `open` and `guarded`; rejected in `readonly`.

Tests: `tests/test_ssh_keyscan_tool.py`.

### `ssh_hosts`
Resolved inventory (`ssh_config` + JSON inventory). Tier 0.

Tests: `tests/test_inventory.py`, `tests/test_tool_wrappers.py`.

## Sessions (local PTY and SSH PTY, unified)

A session id from `shell_spawn` or `ssh_spawn` works with all of these.

| tool | params | notes |
|------|--------|-------|
| `session_send` | `session_id`, `data`, `enter=true` | Returns the UTF-8 byte count, including the newline added by `enter` (v0.6.0 counts characters). At a recognized secret prompt the audit record replaces the input with a fixed marker and withholds its digest. In v0.6.0 this also hides commands typed at the prompt of an interactive `bash` or `python3`. If earlier calls typed the beginning of the line, a plan to be signed also shows what they sent. See [session input](deployment.md#6a-ii-input-typed-into-sessions). |
| `session_recv` | `session_id`, `timeout=2.0`, `max_bytes=65536` | returns buffered/new output; waits up to `timeout` (clamped to `[0, 60]` s); `max_bytes` is clamped to `[256, RELAY_SHELL_MAX_OUTPUT_HARD]` and bounds the returned text in UTF-8 bytes (an undecodable byte becomes a three-byte U+FFFD); only the bytes returned leave the buffer, the rest wait for the next call; returns `""` if nothing yet; reports `[session ... ended, exit=N]` when closed |
| `session_resize` | `session_id`, `cols`, `rows` | resize the PTY; each dimension is clamped to `[1, 65535]` |
| `session_kill` | `session_id`, `signal_name="TERM"`, `close=true` | signal and (default) reap; see below |
| `session_list` | - | active sessions with size/age/idle/byte counters |

`session_kill` takes a real signal name with or without the `SIG` prefix (`TERM`, `SIGKILL`,
`usr1`). Anything else returns `[ERROR: RelayError: unknown signal ...]` and touches nothing.
What closing does depends on the session:

- **Local PTY.** SIGTERM, then SIGHUP after 0.5 s, then SIGKILL at 5 s to whatever is left of
  its process group ([ADR 0012](adr/0012-cancel-safe-session-teardown.md)).
  <span class="rs-unreleased">Not in v0.7.0</span> The requested signal targets the original group even after the
  shell exits, including with `close=false`. A job in another group can keep running.
- **SSH PTY.** The relay asks the server to send the signal, waits up to 5 s for the program to
  end and closes the SSH channel. Only `HUP`, `INT`, `QUIT`, `KILL` and `TERM` are passed on; any
  other name is sent as `TERM`. OpenSSH 9.6, the version of Ubuntu 24.04, sends no signal to a
  program in a root login. A program can also ignore the signal and the loss of its terminal. It then
  keeps running although the reply says `killed and closed`, so check the remote host when it
  matters. v0.6.0 does not close the channel, so even an interactive shell keeps running there.
  After ten such sessions, the default limit of OpenSSH for one connection, every later call to that
  host fails.

`session_recv` and `session_list` are Tier 0; `session_resize` and `session_kill` are Tier 1;
`session_send` is classified from its policy text (Tier 1 when nothing matches), so typing
`rm -rf /` into a session is Tier 3, also when it is typed with corrections such as
`rX<DEL>m -rf /`. Input the model cannot follow (another control or escape sequence, such
as Tab completion or the arrow keys, or a history expansion such as `!!`, `!-2` or
`^old^new`) puts the call at the opaque floor (ADR 0022). Under the Tier-3 broker the plan
lists the files the input names as not bound (`session: cwd unknown`).

<span class="rs-unreleased">Not in v0.7.0</span> The relay checks the text of this call and the line
it continues separately, both before and after the modelled edits. The
highest tier applies. A deny on any one probe wins. Guarded mode needs
an allow match on every probe at Tier 2 or 3. A program can still take
a key or an Enter differently. In signature mode the relay refuses
a Tier 3 send if a control key and a mask make the text unsafe to review.
Close the session with `session_kill` when safe and start a fresh one.

If the policy mode is not `open`, or if a deny pattern or the confirmation is set, the whole line is
checked, also when several calls type it. A line over `RELAY_SHELL_MAX_INPUT` is refused, and closing
the session is the way out. If the unfinished line of the session is no longer the one that a call was
checked behind, `session_send` returns an error that says `nothing was sent`. Issue the call again
(v0.6.0 checks only the last 4,096 characters and
can mix two texts that are sent at the same time).

<span class="rs-unreleased">Not in v0.7.0</span> Local `session_send` waits up to `RELAY_SHELL_DEFAULT_TIMEOUT`
(capped by `RELAY_SHELL_MAX_TIMEOUT`) for the earlier writer and the terminal
to accept the text together. The wait can end earlier if the session closes.
A timeout is an error. Some bytes may already have reached the terminal.
Check the session before retrying. No input is replayed automatically.
In v0.7.0 a program or descendant that keeps the terminal open without reading
can hold this call indefinitely.

<span class="rs-unreleased">Not in v0.7.0</span> For local and SSH sessions `session_recv` keeps an
unfinished UTF-8 character for the next read. It can return `""` if only
that prefix is available. If the stream ends there, the final read reports
the replacement character before the session's end message.

Over SSH the relay queues the text and sends it as fast as the remote program reads. If more than
64 KiB are waiting, the call gives the program up to 5 s to read. It returns an error if the session
ends in that time, because a part of the text may be lost. What is still waiting when the call
returns is lost without an error if the session ends later. While more than 1 MiB is waiting, a further call is
refused and says that `nothing was sent` (in v0.6.0
this limit has no effect and a lost text counts as sent).

Sessions are not owned by the client that opened them: under multi-client OAuth every
approved client sees every session in `session_list` and can drive or close it by id. All
approved clients are one trust domain (`SECURITY.md`, "Residual risk"); isolate clients by
running separate instances.

Tests: `tests/test_sessions.py`, `tests/test_tool_wrappers.py`.

## Diagnostics

### `server_info`
Report the version, the effective configuration and the health of the audit log as JSON. Tier 0.

| Field | Contents |
|---|---|
| `name`, `version`, `transport` | `relay-shell`, the package version, `stdio` or `http` |
| `http_legacy_sessions` | <span class="rs-unreleased">Not in v0.7.0</span> Whether the operator enabled legacy HTTP protocol sessions. Separate from interactive shell sessions. |
| `protocol_version` | <span class="rs-unreleased">Not in v0.7.0</span> The MCP revision the SDK selected for this call, or `null` outside a request. See [HTTP cancellation](deployment.md#6a-i-cancelled-calls-and-the-write-ahead-record). |
| `policy_mode`, `policy_opaque_tier`, `patterns_version` | The policy in effect and the classifier version |
| `warnings` | The permissive settings in effect ([ADR 0013](adr/0013-open-by-default-with-unsafe-notices.md)) |
| `runtime` | `uid`, `euid`, `user`, `is_root`, `sudo_binary` |
| `limits` | The configured limits, including `max_conns`, `max_input`, `max_concurrent_calls` and `max_queued_calls` |
| `execution` | Execution-lane occupancy: `limit`, `max_queued`, `in_flight`, `queued`, `queued_total`, `refused_total`, `queue_wait_max_s` ([ADR 0017](adr/0017-bounded-execution-lane.md)) |
| `audit` | `path`, `session_input` mode, `degraded` (the log could not be opened or written, was found truncated or with a partial last record, the `offload` worker was unavailable, or a syscall-audit channel failed), `format`, `chain` (the hash chain, [ADR 0007](adr/0007-audit-hash-chain.md)), `chain_lock` (whether chained writers in other relay processes are serialized, [ADR 0019](adr/0019-shared-audit-chain.md)), `intent` (write-ahead records), `offload` (writes in a worker) |
| `confirm` | The Tier-3 confirmation: `tier3` enabled, `ttl`, live `pending` tokens, `approval` mode (`client` or `signature`, empty when off) and the allowed `signers` with key fingerprints ([ADR 0009](adr/0009-tier3-confirmation-broker.md), [ADR 0015](adr/0015-signed-operator-approval.md)) |
| `seccomp` | Syscall auditing: `notify` enabled, `supported` and `reason`, the per-call `cap`, `filter_version` ([ADR 0006](adr/0006-seccomp-notify-audit-channel.md)) |
| `ssh` | `known_hosts_default`, `allow_weaker_known_hosts`, `inventory_hosts`, the active `ssh_config` path, and the connect, keepalive and idle timeouts |

Tests: `tests/test_tool_wrappers.py`, `tests/test_stdio_e2e.py`,
`tests/test_http_cancel.py` and `tests/test_http_sessions.py`.

### `audit_tail`
Return recent audit-log records as JSONL (oldest first), optionally filtered. Tier 0.

`lines` defaults to 50 and is clamped to `[1, 1000]`; it is the size of the scanned window.
Optional read-only triage filters narrow *within* that window (widen `lines` to reach further
back): `tool` (exact tool name, e.g. `shell_exec`; empty = any), `tier` (`0`..`3`; `-1` =
any), and `denied` (`true`/`false`; unset = any). Returns the empty string if the audit file
does not exist, is empty, or nothing in the window matches.

A result longer than `RELAY_SHELL_MAX_OUTPUT` is cut at the end, so the newest records are the
ones lost. If the result ends with `[TRUNCATED ...]`, use a smaller `lines` or a filter.

It opens a fresh fd, so the
writer's append-only handle is untouched. One call reads at most the last 8 MiB of the log
(`audit.TAIL_MAX_BYTES`): if the window's records do not fit, it scans the newest whole
records that do, so fewer than `lines`. Chain *verification* stays off the tool
surface: it is the CLI `relay-shell --verify-audit`, an operator/forensic action (see
[ADR 0007](adr/0007-audit-hash-chain.md)).

Tests: `tests/test_audit_tail_tool.py`, `tests/test_audit_integrity.py`.

### `operation_confirm`
Second step of the **opt-in Tier-3 confirmation flow** (ADR 0009; off unless
`RELAY_SHELL_CONFIRM_TIER3=true`). Params: `token`, and `signature=""` (used only with
signature approval, below). When the broker is
enabled, an irreversible (Tier 3) call does not run on first request; it
returns `[CONFIRM REQUIRED tier 3 (IRREVERSIBLE): … token="…" …]` and is audited with
`action=confirm_plan` (no side effect). Pass that token to `operation_confirm`
to arm it, then **re-issue the exact same call** to execute it (audited with
`action=confirm_execute`). Tokens are single-use, bound to the exact operation
(tool + every executor-visible byte, plus the content of the local files the command runs
or reads, ADR 0020) and to the authenticated client that received
them (another OAuth client can neither arm nor consume the token), and expire after
`RELAY_SHELL_CONFIRM_TTL` seconds. The raw token is never written to the audit
log (only a short fingerprint). When the broker is disabled, this reports so
and changes nothing. Tier 0 (it arms ephemeral state and authorizes nothing on
its own; the retried call is re-classified and re-admitted from scratch).

One client (one OAuth identity; without OAuth, all callers share one) holds at most 64
pending tokens; a further plan replaces that client's own oldest un-armed token. When every
token the client holds (or every token on the server, at most 256) is already armed, the
Tier-3 call is refused with `[REFUSED tier 3 (IRREVERSIBLE): too many pending confirmations,
all already confirmed; ...]` and the `isError` flag, audited `action=confirm_full` with
`denied: true`, instead of returning a token that could not be kept. Complete the confirmed
calls or let them expire, then re-issue.

The plan lists the local files the token is bound to (the script of an interpreter, the
file of `source`, a program run by path, the `if=` input of `dd`) with a short SHA-256, and
the references it could not bind with the reason (not found, an expansion such as `$VAR`, on
the remote host, over a size bound, `after a directory change`, `after HOME changes`,
`resolved through PATH`, `invalid path`, `session: cwd unknown`). A reference resolves
where the shell resolves it: after a plain absolute `cd` it resolves in that directory
only while what follows depends on that `cd` succeeding (`cd /srv && ./x.sh`,
`cd /srv || exit; ./x.sh`, or `cd /srv; ./x.sh` after `set -e`), because a failed `cd`
leaves the shell where it was; after any other directory change it is not bound. A file
an interpreter loads before its code (`bash --rcfile`, `node --require ./x.js -e ...`) is
bound too. `~` uses the `HOME` of `env_json` when
it sets one; the slash-less file of `source`/`.` is searched on the effective `PATH` and
then in the working directory.

The scan reads the command as the shell does: quotes, continued lines, comments, here-documents
and command substitutions (v0.6.0 can miss a file
without a note). The plan says that part of the command could not be parsed (`parsed: false` in
`content`) when:

- the command is longer than 256 KiB or nested too deeply, or a quote, a bracket or a `case` is not
  closed;
- a shell or another interpreter, such as `python3`, takes its program from outside the text, for
  example from a pipe or from a process substitution, as in `python3 <(./gen)`, or looks for its
  files itself, as with `node --test`;
- a shell that takes its program from `stdin` may not get all of it, as in `read x; bash`, in a
  loop, or when `sudo -S`, `su`, `xargs`, `watch` or `find -exec` starts it;
- `read`, `mapfile` or `select` takes the next lines of a script;
- the command holds `${ command; }` or `source -p`, which are new in `bash` 5.3. The plan lists the
  files that `source -p` can name. It does not list a file that runs inside `${ command; }`;
- a variable or a command substitution decides which program runs, as in `$RUNNER x.sh`;
- `exec`, `hash -p`, an `alias` or a function in the environment changes what a later name or input
  means;
- the command sets `BASH_ENV`, whose file a non-interactive `bash` runs first, or names it where
  `bash` can set it;
- it sets a variable with a computed name that can turn out to be `BASH_ENV`, as in `export "$x"`;
- `bash` runs a command that stands in quotes, as in `read 'a[$(./x.sh)]'` or `a['$(./x.sh)']=1`;
- `env_json` gives `BASH_ENV` a path that is not absolute;
- `env -S` gets a text with `$`, a backslash, a word that begins with `~`, or an operator such as
  `;`;
- the name of a script leads to an open file of the command, such as `/dev/fd/3`;
- it is uncertain which file an interpreter runs;
- `bash` and a plain `sh` would read the command differently.

No shell reads the command of `shell_spawn`, or of `shell_exec` with `use_shell=false`. The scan
then reads its words as one command, so `;`, `$` and `#` have no special meaning.

Check that the plan lists every local file you rely on. A file that is not listed is not bound,
with or without such a note, and can change before the call runs. The scan does not see:

- what a listed script runs or a listed configuration loads, or what is found by its name alone: a
  program through `PATH`, a module (`python3 -m build`) or a script of a package manager
  (`npm run build`);
- a library that `enable -f` finds through `BASH_LOADABLES_PATH`, or a program that `gawk -f` finds
  through `AWKPATH`. The plan can then list a file of that name in the current directory that is not
  the one used;
- the file of `node --env-file`, which can load code by setting `NODE_OPTIONS`;
- what the value of a variable adds to a command. It can hold a command that a second shell runs, as
  in `bash -c "ls $x"`, or several words, so that another program than the listed one runs, as in
  `timeout $T ./x.sh`. Write such a value out in the command;
- a command in a value that the shell expands once more, as in `${x@P}`;
- what `find -exec` or `xargs` inserts into a command, be it the name of a program or code for a
  shell, and what a program starts that the relay does not know as a runner (`unshare`, `parallel`,
  `tmux`);
- a script that a remote shell or a container gets as input (`ssh host bash < x.sh`);
- syntax that only another shell has (`zsh`, `fish`);
- what a program loads because of a variable such as `LD_PRELOAD`.

In a script, a program that reads standard input, such as `head` or `ssh` without `-n`, takes the
next lines. The scan reads them as commands and does not say so. Give such a program `</dev/null`.
A command that names its files directly is bound most reliably.

Names in the plan and the `content` field are capped at 512 characters with a `(+N)` count of what
was cut; the token key keeps the full name. The plan quotes a name that holds a line break or
another character that does not print.
Binding never fails a call: an unexpected error is planned as `parsed: false`. A bound file
that changes before the re-issue needs a new confirmation; one that changes while the confirmed call waits for an execution slot refuses
it with `[DENIED tier 3 (IRREVERSIBLE): <path> changed after the confirmation; ...]`
(`action=confirm_stale`). These records carry a `content` field with the binding
([ADR 0020](adr/0020-confirmation-content-binding.md)).

With `RELAY_SHELL_CONFIRM_APPROVAL=signature` ([ADR 0015](adr/0015-signed-operator-approval.md))
the operator signs the `relay-shell-confirm v1` line returned with the plan.
It names the tool, redacted arguments, operation hash, expiry and any file
bindings. The operation hash covers the original values even if two different
plans display the same masked text. Treat that line as sensitive. If a hidden
value affects the decision, withhold approval and re-plan. Do the same if the
text also holds an editing key such as `\u0017`: the relay does not work out
what the key does to the text before it.

The arguments that say what runs and where (`host`, `hosts`, `command`,
`script`, `interpreter`, `stdin`, session `data` and `line`, `cwd`, `local`,
`remote`, `spec`) take priority. Each must fit the 20,480-character input scan,
and the redacted group must fit 4,096
characters when rendered as JSON. Otherwise
the response carries `isError`, the audit action is `confirm_too_large` and
nothing runs. No token is issued. Split the work or use a reviewed local
script whose content is bound by hash ([ADR 0020](adr/0020-confirmation-content-binding.md)).
For a line typed into a session, shorter calls add to the same line: close the session with
`session_kill` ([session input](deployment.md#6a-ii-input-typed-into-sessions)).

Other arguments follow in key order. They can be shortened at 500 characters
per value (`...(+N)`) and at the overall rendering limit
(`...[truncated; bound by op]`). When present, `redacted` counts the spans
masked. Session input already withheld at a secret prompt or by hash-only
logging stays withheld. This count covers replacements by the redactor,
so a zero or absent count cannot establish that all input is visible.
<span class="rs-unreleased">Not in v0.7.0</span> A signed `mask_warning` means a replacement in what
runs or where covers whitespace or shell syntax. Its absence cannot
establish that a masked word is harmless. Decline an unclear plan.

To approve, the operator signs the line on their own machine with
`ssh-keygen -Y sign -n relay-shell-confirm -f <key> <file>`, and the client passes the
`.sig` contents as `signature`. Only a key in `RELAY_SHELL_CONFIRM_ALLOWED_SIGNERS` and
only a signature over that token's own challenge arm it; the reply names the approving
principal, and the audit record adds `approver` and `signature_sha256`. A signature whose
key is not in the allowed-signers file, or that carries a certificate, is refused before any
cryptography; sign with the listed key itself. The signature is verified once, in a worker
thread.

Tests: `tests/test_broker.py`, `tests/test_broker_client_binding.py`,
`tests/test_confirm_signature.py`, `tests/test_confirm_content_binding.py`,
`tests/test_confirm_bounds.py`,
`tests/test_tool_wrappers.py`.

## Resources

Resources are read-only context the client can list and pull on its own initiative (the
protocol-native counterpart to tools). Each read is audited as tier 0, although resource reads
do not go through `Relay.run`, so the operator sees what context the model pulls in. Because
they bypass `Relay.run`, the policy mode and `RELAY_SHELL_POLICY_DENY` do not apply to them
(`SECURITY.md`, "Scope and resource admission").

| URI                                     | mime               | audit `tool`              | meaning                                                       |
|-----------------------------------------|--------------------|---------------------------|---------------------------------------------------------------|
| `relay-shell://inventory`               | `application/json` | `resource:inventory`      | Flat JSON list of every host in the merged inventory.         |
| `relay-shell://inventory/{host}`        | `application/json` | `resource:inventory_host` | One host's resolved spec (passthrough for unknown alias).     |
| `relay-shell://ssh-config`              | `application/json` | `resource:ssh-config`     | `{"path": "...", "aliases": [...]}` for the active ssh_config.|

The audit `tool` field is **stable per resource** (no user-controlled data interpolated): for
the templated read, the requested `host` lives in the audit `args` dict so `redact_args` can
scrub embedded secrets (e.g. `user:password@...`) and the tool-name cardinality stays bounded
for downstream audit consumers.

The data shape matches the `ssh_hosts` tool output, so client code can share a renderer.
Bodies are bounded by the same `max_output` cap tools observe through `Relay.run`; an oversize
response is truncated with a `[TRUNCATED ...]` marker the same way tools truncate.
A truncated JSON resource may therefore no longer parse as JSON; clients must
handle the marker rather than assume the advertised MIME type guarantees validity.

The `ssh-config` resource lists every alias the active ssh_config file declares, even if an
entry in the inventory file overrides the same alias's spec: it describes the file, not the
merged map.

Tests: `tests/test_resources.py`.

## Prompts

Clients can fetch the `operating_guide` prompt for more detail than the
instructions included with discovery or initialization.

| name              | audit `tool`              | meaning                                                              |
|-------------------|---------------------------|----------------------------------------------------------------------|
| `operating_guide` | `prompt:operating_guide`  | How to choose and drive the tools: one-shot command vs persistent PTY session, the spawn+`session_*` workflow, fleet / file-transfer entry points, and the bounded, audited execution model with its error grammar. |

Like a resource read, a prompt fetch does **not** flow through `Relay.run` (it does
not execute shell work or use command admission), but its body is truncated before
return and **is** audited as tier 0. The audit `tool` is the
**stable** `prompt:<name>` label; the body is hashed (never written) and bounded by the same
`max_output` cap tools and resources observe. `prompts/list` returns metadata only and is not
audited; the audit fires on `prompts/get`. See [`adr/0008-operating-guidance-prompt.md`](adr/0008-operating-guidance-prompt.md).

Tests: `tests/test_prompts.py`.

## Syscall-notify audit events (ADR 0006)

When `RELAY_SHELL_SECCOMP_NOTIFY=true` and the host supports it (Linux ≥ 5.5,
`CAP_SYS_ADMIN`, and native `x86_64` or
`aarch64`), a locally-spawned child is observed by a seccomp
user-notify supervisor that appends *additional* audit lines to the same
JSONL stream. The child is a one-shot (`shell_exec` / `shell_script` / `ssh_keyscan`) or a
local PTY session (`shell_spawn`, where the filter rides the session child for the session's
whole life and the cap applies per session). These never replace the per-call tool record. They are a
distinct, narrower shape keyed on `tool`, so log shippers and the ADR 0007
hash chain handle them like any other line:

| audit `tool`              | fields beyond `ts`/`tool`/`tier`/`request_id`                          | meaning                                                                                                   |
|---------------------------|------------------------------------------------------------------------|-----------------------------------------------------------------------------------------------------------|
| `syscall_notify`          | `pid`, `syscall`, `nr`, `syscall_args` (six register values as signed int64), `syscall_args_hex` (the same six as exact unsigned hex)| one observed-and-continued syscall in the child (`execve`, a privilege/namespace/mount change, a write-`open`, a privilege-relevant `prctl`). No user buffer is dereferenced. |
| `syscall_notify_overflow` | `pid`, `cap`                                                           | emitted once when the child crosses `RELAY_SHELL_SECCOMP_NOTIFY_CAP`; the listener keeps answering without recording further events for that child. |

Both events are tier 0. Interpret `nr` using the host ABI. For example,
`execve` is 59 on x86-64 and 221 on AArch64. Use `syscall` when aggregating
across hosts. AArch64 has no native `open` or `creat` syscall. The filter
observes write and create flags on `openat` and all calls to `openat2`,
including read-only opens. Compatibility ABIs are outside this coverage.

<span class="rs-unreleased">Not in v0.7.0</span> [Filter 5](deployment.md#6b-syscall-level-audit-channel-optional)
adds the Linux mount API and truncating `open` and `openat` calls. A notification
records an attempt. It says nothing about whether the kernel accepted it.

The supervisor only answers CONTINUE. The kernel waits for the answer
and can return `ENOSYS` if every listener closes. The channel defaults
to off. Unsupported hosts report `server_info.seccomp.supported` as
`false` with a `reason`.

Tests: `tests/test_seccomp.py`.

## Interactive pattern

1. Call `shell_spawn(command="/bin/sh")`. Read the ID from the successful
   response, `session <id> started (...)`. Keep the ID of this session.
2. Call `session_send(session_id=id, data="echo check-$((20+22))")`.
   The default `enter=true` submits the line. The byte count acknowledges
   input. Check the program's output separately.
3. Call `session_recv(session_id=id, timeout=1)` until `check-42` appears
   or your deadline expires. A PTY may echo the command, and output can
   arrive in several chunks. An empty chunk alone says nothing about exit.
4. In cleanup, close the session you opened with `session_kill(session_id=id)`.
   If a reply was lost, check `session_list` before retrying. Leave other
   sessions alone.

## Errors

The runner reports failures in bounded text. A rejection before dispatch
can instead produce a protocol or transport error.

| The result starts with | `isError` | Did the command run? |
|---|---|---|
| `[exit N]` | no | Yes, to the end. `N` is its exit status, also when it is not 0. |
| `[exit unknown]` | no | Yes, over SSH, but no exit status arrived. |
| `[DENIED tier N ...]` | yes | No. The policy refused it, the input was too long, or a bound file changed after the confirmation. |
| `[CONFIRM REQUIRED tier 3 ...]` | yes | No. Use [`operation_confirm`](#operation_confirm), then repeat the call. |
| `[REFUSED tier 3 ...]` | yes | No. The relay issued no confirmation token. The text gives the reason. |
| `[REFUSED - not started: ...]` | yes | No. The queue is full. Retry later. |
| `[TIMEOUT after Ns]` | yes | Effects can be partial. An SFTP setup timeout says `no copy requested` <span class="rs-unreleased">Not in v0.7.0</span>. |
| `[ERROR: OutcomeUnknownError: ...]` | yes | Unknown. The reply to an SSH command or transfer was lost. |
| `[ERROR: ...]` | yes | The call failed. It can have had partial effects. |

`[TRUNCATED ...]` and `[NOTICE ...]` are not failures. They are added to a result that is
returned.

- **Input too long.** `[DENIED tier N (NAME): input is X characters, over
  RELAY_SHELL_MAX_INPUT (Y)]` is a refusal before classification.
- **Timeout.** The deadline is the clamped `timeout`. The output captured before it follows the
  marker line. <span class="rs-unreleased">Not in v0.7.0</span> A local timeout sends SIGKILL to the original group
  even after the shell exits. A process that left the group can survive. For SSH commands
  and SFTP copies in progress the text continues `outcome unknown: ...`. Check the
  target for partial effects before retrying, including the local file on download.
- **Lost reply.** After `OutcomeUnknownError` the command may not have started, may still
  be running, or may have finished. <span class="rs-unreleased">Not in v0.7.0</span> This includes a channel closed
  before the command reply even if the SSH connection stays open. Check remote state
  before retrying. An explicit refusal on a live channel still returns
  `[ERROR: ChannelOpenError: ...]`. The relay retries only if the server refuses to
  open the channel on a connection that has worked before. The new login
  for it can take up to `RELAY_SHELL_SSH_CONNECT_TIMEOUT` on top of the `timeout`.
- **Missing hosts.** `ssh_check` and `ssh_fanout` with no hosts (none passed and no inventory)
  and `ssh_keyscan` with an empty `hosts` return `[ERROR: no hosts ...]`.
- **Truncation.** `[TRUNCATED - N bytes total, M shown]` means that the output exceeded the
  budget and the first `M` bytes are shown. `N` is what the command printed, also when the
  output passed `RELAY_SHELL_MAX_OUTPUT_HARD` while it ran and only the kept head fits, so a cut
  result is always marked. With `merge_stderr=false`, stderr the capture could not keep is named
  in the marker (`; stderr: K of N bytes not kept`).
- **Truncation of a failure.** For a failed call or a non-zero exit the marker sits between the
  start and the end of the output, `[TRUNCATED - N bytes total, H head + T tail shown]`, because
  the cause of a failure is usually in its last lines. A command whose output exceeded
  `RELAY_SHELL_MAX_OUTPUT_HARD` while it ran also shows a `[... K bytes not kept ...]` line where
  bytes were dropped ([ADR 0018](adr/0018-failure-output-and-unknown-outcomes.md)).

The result of a `DENIED`, `CONFIRM REQUIRED`, `REFUSED`, `TIMEOUT` or `ERROR` call also carries the
MCP `isError: true` flag ([ADR 0016](adr/0016-protocol-error-flag.md)); the text is the
same. A completed call does not, whatever the command's exit status (`[exit 3]` is a
result, not a tool failure), and neither does a completed `ssh_fanout` / `ssh_check` with
failing hosts inside it. `session_recv` returns a program's output verbatim: output that
happens to start with `[ERROR: ` is data, so only a failed `session_recv` call (an unknown
session, say) is flagged. `isError` means the call did not do what was asked, **not** that
it had no effect: a timeout or a contained error can follow partial changes, so verify
state before retrying a mutation. <span class="rs-unreleased">Not in v0.7.0</span> `operation_confirm` sets the flag
when the broker is off, the token is invalid or expired, or a required signature
is missing or invalid. Only re-issue the planned call after a successful arm.
Arming the same live token again succeeds without extending its lifetime.

On `/metrics`, a timeout or tool failure counts as `error`, a policy denial as `denied`, a full
execution queue as `queue_full`, and a pending confirmation as `confirm_required`. A non-zero
command exit counts as `ok` ([ADR 0021](adr/0021-readiness-and-call-latency.md)).

Tests: `tests/test_tool_error_flag.py`, `tests/test_failure_output.py`, `tests/test_partial_output.py`,
`tests/test_errors.py`.
