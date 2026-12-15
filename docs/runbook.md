# Maintenance Runbook

The procedure for auditing, reviewing, enhancing, validating, and extending
`relay-shell`. [`AGENTS.md`](https://github.com/rmednitzer/relay-shell/blob/main/AGENTS.md) and
[`CLAUDE.md`](https://github.com/rmednitzer/relay-shell/blob/main/CLAUDE.md) define the operating contract; this is
the step-by-step playbook for executing against it.

Anything that touches the audit pipeline, the policy layer, redaction, or a
tool's externally observable response shape needs the full loop. Cosmetic
docs/README edits do not.

---

## 0. How to use this document

Each major section is a phase that runs end-to-end on its own:

| Phase    | When to run                                          | Time budget |
|----------|------------------------------------------------------|-------------|
| Audit    | First contact, quarterly health check, post-incident | 60-90 min   |
| Review   | Every PR (yours or external)                         | 15-30 min   |
| Validate | Before every push                                    | 5-10 min    |
| Enhance  | Designated cleanup window                            | 1-3 hours   |
| Extend   | New tool / new transport / new posture               | 2-8 hours   |

The backlog (§7) is the queue of ongoing work; `BACKLOG.md` is the register of
audit-pass deferrals. §8 lists the documentation conventions that keep the
`.md` files consistent with the code.

---

## 1. Orientation - the 10-minute flyover

Read these in order:

1. `README.md` - what the project is and why.
2. `SECURITY.md` - the threat model and the trust boundary.
3. `docs/architecture.md` - the request lifecycle diagram is the spine.
4. `docs/adr/0002-no-sandbox-full-access.md` - why no sandbox.
5. `docs/adr/0003-tiered-authority.md` - the policy layer.
6. `src/relay_shell/server.py` - every tool is wired here through one path.
7. `tests/test_stdio_e2e.py` - the end-to-end contract; one fixture, one
   real subprocess, one real tool call. If this passes the wiring is sound.

Then read any module through its dedicated test (e.g. `redaction.py` <->
`tests/test_redaction.py`); tests are the executable spec.

---

## 2. Audit pass

Goal: confirm the system still behaves as the docs and ADRs say, and surface drift.

### 2.1 Inventory

```bash
git ls-files | sort > /tmp/files.txt
wc -l src/relay_shell/*.py src/relay_shell/auth/*.py tests/*.py
```

Compare against the layout in `README.md` and the module table in
`docs/architecture.md`. Any new file that is not in either is undocumented
drift; fix the doc or remove the file.

### 2.2 Capability surface

```bash
# Every tool registered:
python -c "import asyncio; from relay_shell.config import Settings; \
  from relay_shell.server import build_server; \
  m = build_server(Settings(audit_path='/tmp/a.jsonl')); \
  print(*sorted(t.name for t in asyncio.run(m.list_tools())), sep='\n')"
```

Cross-check against:

- `docs/tools.md` (every tool documented, default tiers shown)
- `tests/test_server.py::_EXPECTED` (the contract test)
- The capability tables in `README.md`

All three must list the same set; a mismatch means a tool was added without
finishing the loop.

### 2.3 Audit-the-audit

The audit guarantee is "every tool call appended as one JSON line with hash
+ length, never body". Confirm it by driving one real tool through the audited
runner and inspecting the record:

```bash
AUDIT=/tmp/audit-check.jsonl
rm -f "$AUDIT"
python -c "
import asyncio
from relay_shell.config import Settings
from relay_shell.server import build_server
mcp = build_server(Settings(audit_path='$AUDIT'))
asyncio.run(mcp.call_tool('server_info', {}))
"
jq -c 'keys' "$AUDIT" | sort -u
```

Every record must contain `ts, tool, tier, denied, args, output_sha256,
output_len, exit_code` at minimum; a missing required field is an audit
regression. `request_id`, `client_id`, and `action` are context-dependent and
may be absent: `action` is `confirm_plan` / `confirm_execute` / `confirm_stale` /
`confirm_full` / `confirm_too_large` (signature approval only) only under
the Tier-3 confirmation broker (`RELAY_SHELL_CONFIRM_TIER3`; ADR 0009, ADR 0020), which also
adds `content` (the file binding) to those records when the command names local files;
`cancelled` when the caller went away mid-call, and `cancelled_queued` when it went away while
the call waited for an execution slot (ADR 0017); a `queue_full` or `cancelled_queued`
record of a confirmed call adds `confirm_consumed: true` (and `content`); `intent` appears only under the
opt-in write-ahead record `RELAY_SHELL_AUDIT_INTENT`. The default-off broker
keeps the record byte-identical (no `action` field). `escaped: true` marks a record
that held a lone surrogate (an undecodable file name): its backslashes are written as
`\\` and the surrogates as `\xNN` / `\uDXXX` ([ADR 0007](adr/0007-audit-hash-chain.md)).

Grep for the canonical "must never appear" markers:

```bash
# Output bodies must never reach the audit log (the stdio e2e test asserts
# this; this is the operator's manual cross-check).
grep -F "body-42-only" "$AUDIT" && echo "FAIL: output body leaked into audit"
```

If the deployment runs with `RELAY_SHELL_AUDIT_CHAIN=true`
([ADR 0007](adr/0007-audit-hash-chain.md)), also verify the tamper-evident
chain, on the live log and on a shipped off-host copy:

```bash
relay-shell --verify-audit --json
# fail-closed: exit 0 only for a clean, genesis-anchored chain. exit 2 for a
# missing/empty log, a record edited / reordered / inserted / deleted from the
# interior, a line that is not JSON (also before the first chained record: a
# torn first append), or a non-genesis start (head-truncation). Pass --segment
# to verify a mid-stream rotation segment. server_info reports whether the chain is even
# on:  .audit.chain == true  and  .audit.format == "jsonl"
# and whether the cross-process chain lock is held:  .audit.chain_lock == true
```

Several relay processes may write one chained log; they serialize through the advisory lock
`.audit.jsonl.lock` beside it ([ADR 0019](adr/0019-shared-audit-chain.md)). A chained logger
that could not open the lock reports `chain_lock: false`: treat that as a finding when more
than one process writes the log.

A `FAILED` result is page-worthy: a missing/empty audit log, or an on-disk
stream that diverged from what the relay emitted (`broken_at` localizes a
break). Single-file verification does not detect **tail-truncation** (dropping
the newest records leaves a valid prefix); catch that by comparing the latest
`seq` against the off-host copy, which has the later records. The default is
strict (a non-genesis start fails as possible head-truncation); pass `--segment`
only for a mid-stream rotation segment that legitimately starts at `seq > 0`.

If the deployment runs with `RELAY_SHELL_SECCOMP_NOTIFY=true`
([ADR 0006](adr/0006-seccomp-notify-audit-channel.md)), confirm the
syscall-notify channel actually engaged; an enabled-but-inactive channel is a
silent audit gap on the child side. `server_info.seccomp.supported` must be
`true` (a `false` carries a `reason`, most often "requires CAP_SYS_ADMIN"), and
one real `shell_exec` should leave at least one `syscall_notify` line behind:

```bash
jq -r 'select(.tool=="syscall_notify") | .syscall' "$AUDIT" | sort -u
# expect at least: execve
```

Treat `supported=false` while the env var is on as a finding: grant
`CAP_SYS_ADMIN` (the channel installs without `no_new_privs`, so set-uid/`sudo`
is unaffected) or accept the child-side gap explicitly.

### 2.4 Policy posture

```bash
python -c "
from relay_shell.policy import Policy, classify, Tier
p_open = Policy('open')
p_ro   = Policy('readonly')
p_g    = Policy('guarded', allow=r'systemctl restart nginx')
for cmd in ['ls', 'rm -rf /tmp/x', 'systemctl restart nginx',
            'sudo apt-get install foo', 'shutdown -h now']:
    t = classify('shell_exec', cmd)
    print(f'{cmd!r:40} tier={int(t)} open={p_open.check(\"shell_exec\", cmd).allowed} '
          f'ro={p_ro.check(\"shell_exec\", cmd).allowed} '
          f'guarded={p_g.check(\"shell_exec\", cmd).allowed}')
"
```

Check that every Tier 2+ example is denied under `guarded` unless allowlisted
(`guarded` refuses both `STATEFUL` (2) and `IRREVERSIBLE` (3)), that `readonly`
permits only Tier 0, and that the deny list fires in `open`.

### 2.5 Secret redaction

```bash
python -c "
from relay_shell.redaction import redact
# Provider-token samples are assembled from prefix + body at runtime so this
# runbook never ships a contiguous secret-shaped literal (same reason
# tests/test_patterns.py uses _synth); redact() still sees the joined value.
samples = [
  'Authorization: Bearer abcdef123456',
  'curl -H \"Authorization: Bearer eyJabc.def\" https://api/...',
  'mysql -uroot -pleaked-pw -h db',
  'ssh -p22 user@host',                       # MUST NOT redact -p22
  'export GITHUB_TOKEN=' + 'ghp_' + 'abcdefghijklmnopqrstuvwxyz0123456789',
  '--password \"top secret pass\" --host db',
  '-----BEGIN OPENSSH PRIVATE KEY-----\\nAAAA\\n-----END OPENSSH PRIVATE KEY-----',
  # Bare provider tokens (no --flag / Bearer prefix) — must still redact:
  '{\"k\": \"' + 'AIza' + 'SyD-1234567890abcdefghijklmnopqrstuv\"}',  # Google API key
  'export NPM_TOKEN=' + 'npm_' + 'abcdefghijklmnopqrstuvwxyz0123456789',  # npm token
  'id_token=' + 'eyJhbGciOiJIUzI1NiJ9.' + 'eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N',  # JWT
]
for s in samples: print(redact(s))
"
```

Compare with the assertions in `tests/test_redaction.py`. A common secret shape
that reaches real audit logs unredacted is a bug against `redaction.py`, not a
deployment problem.

### 2.6 Resource bounds and timeouts

`server_info` reports the effective limits; check them against the deployed
posture (single-owner lab vs production):

```bash
RELAY_SHELL_AUDIT_PATH=/tmp/a.jsonl \
RELAY_SHELL_SSH_CONFIG=/tmp/no \
RELAY_SHELL_MAX_TIMEOUT=900 \
RELAY_SHELL_MAX_OUTPUT_HARD=1048576 \
RELAY_SHELL_MAX_SESSIONS=64 \
RELAY_SHELL_MAX_FORWARDS=64 \
RELAY_SHELL_MAX_CONCURRENT_CALLS=32 \
RELAY_SHELL_MAX_QUEUED_CALLS=64 \
python -c "
import asyncio
from relay_shell.config import Settings
from relay_shell.server import build_server
mcp = build_server(Settings(audit_path='/tmp/a.jsonl'))
# Call the live server_info tool and print its JSON response so the
# bounds reported here include any runtime overrides, not just Settings.
result = asyncio.run(mcp.call_tool('server_info', {}))  # a CallToolResult (SDK v2)
for block in result.content:
    if getattr(block, 'type', '') == 'text':
        print(block.text)
"
```

Document the reason for any bound wider than the ADR-blessed defaults in the
operator's env file, not in the code.

### 2.7 SSH posture

```bash
# Inventory + known-hosts mode actually resolved on this host:
RELAY_SHELL_AUDIT_PATH=/tmp/a.jsonl python -c "
from relay_shell.config import get_settings
from relay_shell.inventory import Inventory
s = get_settings()
inv = Inventory(s.ssh_config, s.inventory).load()
for h in inv.hosts(): print(h.as_dict())
print('default known_hosts mode:', s.ssh_known_hosts)
print('per-call weaker mode allowed:', s.ssh_allow_weaker_known_hosts)
"
```

For production: `ssh_known_hosts` should be `strict` and
`ssh_allow_weaker_known_hosts` `false`, so a caller cannot pass `known_hosts=ignore` per
call. `accept-new` is trust-on-first-use (a known host is verified, a changed key is refused)
and is fine for dev. `ignore` outside tests is a finding. An inventory entry may still set its
own `known_hosts` (it is operator-written); the audit record shows the mode actually used.

### 2.8 Edge / OAuth (HTTP transport only)

If a host actually serves the HTTP transport, run from outside the CIDR
allowlist and confirm 403:

```bash
curl -sk -o /dev/null -w "%{http_code}\n" "https://${RELAY_SHELL_EDGE_DOMAIN}/"
# Expected: 403 (CIDR-blocked) from any IP not in RELAY_SHELL_EDGE_CLIENT_CIDRS.
curl -sk -I "https://${RELAY_SHELL_EDGE_DOMAIN}/.well-known/oauth-protected-resource"
# Expected: 200 (discovery is always reachable, by design).
```

`scripts/healthcheck.sh` is the local liveness probe: a non-zero exit is
alertable; any HTTP response (including 401/403/404) means the listener is up.
`scripts/healthcheck.sh --ready` is the readiness probe: it requires `GET /readyz`
to answer 200, so a degraded audit sink or an unusable OAuth state directory
fails it ([ADR 0021](adr/0021-readiness-and-call-latency.md)). `GET /healthz` is the
equivalent liveness route for a probe that wants a fixed path.

### 2.9 Audit-log hygiene

Configure a regular audit file. Device/FIFO sinks are unsupported: initialization
degrades to stderr without changing their permissions or waiting for a reader.
Each rotation reopen also validates the actual descriptor; failure marks runtime
audit health degraded. Initial regular-file hardening is best effort (append-only
files may refuse chmod), and existing operator-created rotation-file modes remain
unchanged. New files use mode 0600. Do not interpret a regular-file check as a
proof of durable persistence.

On a real deployment:

```bash
# Append-only attribute set?
lsattr /var/log/relay-shell/audit.jsonl | head -1
# Logrotate config installed and recognized?
sudo logrotate -d /etc/logrotate.d/relay-shell 2>&1 | head -30
# Off-host shipping running?  The shipper itself is deployment-specific; if the
# bundled verifier/sync (deploy/evidence/) is installed, check the anchor:
jq '{valid, generated_at, latest_seq, retention_pruned_head}' /var/log/relay-shell/latest-anchor.json
systemctl status relay-audit-evidence.timer
```

`valid` must be `true` and `generated_at` recent; `valid: false` or a stale anchor means
off-host publishing has stopped (read `chain-verification.jsonl` for the errors). A degraded
audit (a bad path at start-up, a non-regular sink, or a write that failed at runtime) is
reported in `server_info().audit.degraded`, the `relay_shell_audit_degraded` gauge and, over
HTTP, a 503 from `GET /readyz` (ADR 0021). That flag flipping to `true` in production
is page-worthy.

---

## 3. Review pass

Use for every PR, your own or external.

### 3.1 Pre-review checklist

- [ ] CI is green on the PR head commit (lint, type-check, tests, CodeQL,
      dependency-review, pip-audit, gitleaks).
- [ ] No new file is undocumented in `docs/architecture.md` module table.
- [ ] No new tool is missing from `docs/tools.md`,
      `tests/test_server.py::_EXPECTED`, `_TOOL_HINTS` and `_INSTRUCTIONS` in `server.py`,
      and the README capability tables; a run-to-completion tool is added to
      `EXECUTION_LANE_TOOLS` (ADR 0017).
- [ ] No new MCP resource is missing from `docs/tools.md` §Resources (including its
      audit-tool-name column) and the README resources paragraph (resource reads are
      audited; the `tool` field must stay stable so cardinality stays bounded and
      redaction can run on user-controlled parts).
- [ ] No new env var is missing from `.env.example`, `Settings`, and
      `docs/deployment.md`.
- [ ] A new setting whose permissive value widens what a caller can do has a matching entry in
      `notices.config_warnings`, and nothing here makes the default configuration refuse a
      command (ADR 0013, `tests/test_notices.py`).
- [ ] Dependency changes justify the addition in the PR body, align
      `pyproject.toml`, `requirements.txt` and the matching `requirements/*.in`
      scope, and regenerate all affected runtime/development/tooling hash locks
      for both qualified profiles (see §6.6 and `requirements/README.md`).
- [ ] No new metric is undocumented in `docs/deployment.md` §9a and the
      README observability paragraph (HTTP transport adds metric blocks
      to the `/metrics` exposition).

### 3.2 Per-module focus areas

| Module               | First thing to check                                                                              |
|----------------------|---------------------------------------------------------------------------------------------------|
| `server.py`          | Every new tool goes through `Relay.run()`. No tool ever raises into the transport. `/healthz`, `/readyz` and `/metrics` stay HTTP-only, unauthenticated by design and free of paths or detail; `readiness()` reports and never refuses a call (ADR 0021). |
| `lanes.py`           | `EXECUTION_LANE_TOOLS` holds only run-to-completion tools; nothing that inspects or stops work (`session_*`, `server_info`, `audit_tail`, `operation_confirm`, forward close) joins it. In `Relay.run()` admission stays after every policy and confirmation gate, and `release()` stays in the `finally` around the content re-check, the intent record and `work()`; auditing and truncation run outside the slot (ADR 0017). |
| `outcome.py`         | Every `Relay.run()` path that refuses, plans a confirmation, contains a failure or returns a documented failure string marks the call failed, and no completed call does; `RelayMCPServer.call_tool` only flips `is_error`, never the content (ADR 0016). |
| `broker.py`          | Tokens stay single-use, TTL-bounded and bound to `sha256(tool \0 op_key)` and the planning `client_id`; the gate stays after the deny list and mode check; with a signature verifier, only `arm_signed` arms a token (ADR 0009, ADR 0015). |
| `binding.py`         | Local file references are hashed within `MAX_REFERENCES` / `MAX_FILE_BYTES` / `MAX_TOTAL_BYTES`; anything not hashed (remote, variable, glob, over a bound) is listed as unbound, never dropped; parsing never fails a call. The runner re-checks the binding after the execution lane (ADR 0020). |
| `util.py`            | `truncate` and `truncate_keep_tail` stay byte safe and keep at most `limit` bytes of the body (plus the marker); `CaptureBudget` holds at most 1.25 times its cap while a command runs, so a failed call can keep its tail (ADR 0018). |
| `patterns.py`        | The single home for `TIER2_PATTERN` / `TIER3_PATTERN` / `PRIV_ESC_PATTERN` and the redaction tables. Any change bumps `PATTERNS_VERSION`. Paired tests in `tests/test_patterns.py`. |
| `policy.py`          | Consumes `patterns`; deny list is still the first gate; `_READ_ONLY_TOOLS` / `_MUTATING_TOOLS` membership intact. |
| `audit.py`           | Output body never written, only `sha256` + `len`. `degraded` path still degrades, not crashes, and a runtime write failure (not just a bad path at start-up) sets `degraded`, and so does a seccomp-notify monitor that fails open (`mark_degraded`, first reason kept; ADR 0006). With `audit_chain` on, `seq`/`prev`/`chain` are appended under `_chain_lock` and the `flock` of `.<log name>.lock`, after `_sync_chain` picks up other processes' records, and `verify_chain` round-trips (ADR 0007, ADR 0019); the lock file's name never matches `audit.jsonl*`; the default-off path is byte-identical. |
| `redaction.py`       | Consumes `patterns`; the loop order (URL creds → prefix patterns → whole-match patterns → MySQL family) is unchanged. A redacted span never removes shell syntax: every match is cut at the first character `_shell_states` marks live (`tests/test_redaction_structure.py`, `tests/test_fuzz.py::test_redact_never_removes_shell_syntax`); the lexer and every rule stay linear on 200 KB adversarial input. |
| `sessions.py`        | Lost-wakeup invariant: `recv` clears the event under the buffer lock before awaiting. PTY spawn adopts the active seccomp monitor; the transport stops it in `aclose()`, on the failure path too (B-026). A session that has left the registry (`close`, `_sweep`, `shutdown`) is torn down by its own shielded task, so a cancelled caller cannot strand it (ADR 0012, with the STPA trace); `LocalPtyTransport.aclose` sends SIGKILL if cancelled during the SIGTERM grace wait. |
| `sshpool.py`         | `known_hosts` arg is validated and, when `RELAY_SHELL_SSH_ALLOW_WEAKER_KNOWN_HOSTS=false`, may not weaken the server default. The connection cache key includes user, port, verification mode, identity key and jump host; a failed or cancelled connect always releases its single-flight slot. `L:`/`D:` forwards listen on loopback only. Forwards leak-free, including a cancel between binding a listener and tracking it, and between opening an `ssh_spawn` channel and its transport owning it. A caller-supplied host, user and jump hop must be a plain token (`_check_ssh_tokens`): they are substituted into the operator's `ProxyCommand`, so whitespace or a leading `-` would add local argv. In `run`, only `ChannelOpenError` is a definite failure: any other connection error once the exec request could have been sent raises `OutcomeUnknownError`, and output is captured through `util.CaptureBudget` (shared head within the cap, bounded tail per stream) with a timeout's `[TIMEOUT after Ns]` text first (ADR 0018). |
| `auth/oauth.py`      | File modes (0o700 dir / 0o600 files), atomic save (unique temp, fsync, rename; ownership of the state dir kept when run as root), approval written before the client, lazy expiry, single-client lockdown intact, refusals raised as `RegistrationError`/`TokenError` (never a bare exception), every grant bound to the configured resource. |
| `auth/admin.py`      | Approve / reject only touch the named client's approval, codes and tokens; an unreadable store is an error, not empty. |
| `shelltools.py`      | `start_new_session=True` preserved (so `killpg` works). Env overlay does not propagate JSON errors. Output is captured through `util.CaptureBudget`; a successful command returns its head only, and a timeout keeps the `[TIMEOUT after Ns]` prefix first (ADR 0018). |
| `inventory.py`       | Wildcard `Host *` patterns are skipped in the flat listing. `resolve()` passthrough behavior holds. The raw ssh_config parse is retained so `ssh_config_aliases()` reports aliases that an inventory entry overrides. |
| `metrics.py`         | Counter / gauge label cardinality stays bounded. The `tool` label on resource reads is the STABLE name, never a user-controlled string. Hand-rolled exposition stays compliant (HELP + TYPE per metric, label escaping). The `syscall` label on the seccomp counters comes from the fixed `NOTIFIED_SYSCALLS` set. The duration histogram carries only `tool` and `outcome`, the wait histogram no labels, and both use fixed buckets (ADR 0021). |
| `seccomp.py`         | Opt-in, default-off, `CAP_SYS_ADMIN`-gated; **never** latches `no_new_privs` (preserves set-uid/`sudo`). The supervisor only ever answers CONTINUE: it must never block/kill a child, and `stop()` must not close a listener that a surviving process still needs (it hands it to the detached server, ADR 0006 correction). `SECCOMP_FILTER_VERSION` bumps on any filter / notified-set change. `syscall_notify` events carry raw scalar register args only (no buffer dereference). Paired tests in `tests/test_seccomp.py`; the privileged paths are `seccomp`-marked. |
| `verifier.py`        | Template lookup tries packaged `_deploy` first, then source-tree `deploy/`. Each pair in `DEFAULT_PAIRS` has a stable `name`; new pairs must be reflected in `docs/deployment.md` §10. |

### 3.3 Security-sensitive diffs

Trigger an extra review pass if the diff touches:

- `patterns.py`, `audit.py`, `redaction.py`, `policy.py`
- The `Relay.run()` body in `server.py` or any resource handler
- `auth/oauth.py` (any TTL, store, or token-shape change)
- `metrics.py` (label-cardinality and label-value-escaping invariants are part of the trust boundary - a model that controls a label could otherwise smuggle data into the exposition)
- `seccomp.py` (the BPF filter, the notified-syscall set, the `CAP_SYS_ADMIN` gate, or the never-`no_new_privs` / always-CONTINUE invariants - a change here can alter the audit shape or the no-sandbox posture)
- `broker.py` (ADR 0009 Tier-3 confirmation broker: the plan->execute token identity/binding, its TTL, and the always-*after*-the-deny/mode-check layering - a change here can weaken the friction on irreversible operations or, if it ran before the deny/mode check, turn a safeguard into a bypass)
- `binding.py` (ADR 0020 confirmation content binding: which references are found, how they are resolved and hashed, and the re-check before execution - a change here can let a file change between approval and execution unnoticed, or hide an unbound reference from the approver)
- `approval.py` (ADR 0015 signed operator approval: the namespace check, the exact-challenge comparison, the strict allowed-signers loading and the challenge content - a change here can let the client approve its own irreversible operations, or show the operator something other than what runs)
- `deploy/evidence/*` (the audit-evidence verifier and sync: a change that relaxes what counts as a valid anchor stops the anti-tail-truncation control working) and `.github/workflows/release.yml` / `sbom.yml` / `requirements-build.txt` / `requirements-sbom.txt` (the jobs that build, sign and publish: privileges must stay separate from package installs)
- `sshpool.py` (host-key verification, the connection-cache key, forwards)
- `verifier.py` (the `relay-shell --verify-deploy` drift comparator: a change that silently widens the byte-for-byte comparison, or the single-leader-line strip it allows, could report `OK` for a hand-edited systemd unit or Caddyfile - the same class of hardening-regression the comparator exists to catch)
- `deploy/install*.sh` (anything that writes a systemd unit / EnvironmentFile)
- `deploy/Caddyfile` (CIDR matcher or header changes)

In Claude Code, the bundled `/security-review` skill scans the current diff
in one pass. Otherwise walk the diff against this checklist:

- audit-record fields unchanged (`ts, tool, tier, denied, args,
  output_sha256, output_len, exit_code`), output body still hashed only;
- if `audit_chain` is enabled, the `seq`/`prev`/`chain` fields are
  *additive only* (the default-off record stays byte-identical) and
  `relay-shell --verify-audit` passes on a freshly written log;
- if the seccomp-notify channel is touched: it stays opt-in +
  `CAP_SYS_ADMIN`-gated and never latches `no_new_privs` (set-uid/`sudo`
  preserved); the supervisor only ever answers CONTINUE; `syscall_notify`
  events carry no dereferenced buffer; the per-call record and the spawn path
  stay byte-identical when the channel is off;
- `policy_text` passed to `Relay.run()` covers every byte the executor
  will see (command + stdin + env_json + script body);
- redaction patterns have paired over-scrub / under-scrub tests;
- `O_APPEND | O_CREAT` preserved in `audit.AuditLogger.__init__`;
- OAuth store files still written with `0o600` and the state dir with
  `0o700` regardless of umask;
- `deploy/install-edge.sh` still refuses to clobber an unmanaged
  `/etc/caddy/Caddyfile` without `RELAY_SHELL_EDGE_FORCE=1`;
- `deploy/Caddyfile` security headers (HSTS, X-Content-Type-Options,
  X-Frame-Options, Referrer-Policy) and the CIDR `@blocked` matcher
  still present.

### 3.4 Common review failures (seen in past PRs)

Check these explicitly:

1. **New tool added but `tests/test_server.py::_EXPECTED` not updated** -
   the count assertion catches it, but the message is confusing if
   `len(names) == 22` was not bumped.
2. **Redaction pattern that eats the next argv token** - quoted/escaped
   values are tested; if you change `REDACTION_PREFIX_PATTERNS` in
   `patterns.py`, run `tests/test_redaction.py`,
   `tests/test_redaction_structure.py` and `tests/test_patterns.py` and re-read
   every existing assertion. A value must end where the shell ends the word:
   never let it run across `;`, `&`, `|`, `<`, `>`, `(`, `)`, a backtick or `$(`.
3. **Policy text not including stdin/env in `shell_exec`** - regression
   path: the deny list must see the same text the executor sees. The
   `policy_text` argument to `Relay.run()` is the contract.
4. **`O_APPEND | O_CREAT` collapsed to plain `open()`** - breaks
   `chattr +a` audit files. Test `test_audit_precreate_uses_o_append`
   guards this; do not remove it.
5. **Caddy validator failing silently** - `install-edge.sh` runs
   `caddy validate`; if you change the Caddyfile, dry-run the installer.

---

## 4. Validate (the quality gates)

### 4.1 Local loop (the canonical sequence)

```bash
# Ubuntu 24.04 / CPython 3.12 example; use python3.14 and the
# development-py3.14.txt lock together on Ubuntu 26.04.
python3.12 -m venv .venv && . .venv/bin/activate
python -m pip install --only-binary=:all: --require-hashes -r requirements/development-py3.12.txt
python -m pip install --no-deps --no-build-isolation -e ".[dev]"
python -m pip check

ruff check .
ruff format --check .
mypy
pytest -q
```

A green local loop is the bar before pushing. If a failure appears only in CI,
compare the source revision, dependency locks, OS/interpreter, privileges and
isolation before assigning the cause. Fix the reproduced defect without weakening
the check.

When invoking tests through a running Relay server, the test process may inherit
`RELAY_SHELL_*` configuration and an outer seccomp filter. Use a clean test-process
environment; do not edit the production environment to make tests pass. Inspect
`Seccomp` / `Seccomp_filters` in `/proc/self/status` and the effective capabilities.
A nested seccomp handshake failure is not sufficient evidence that the deployed
server's own syscall audit channel is broken.

For live seccomp acceptance, use a separate test process with the documented
`CAP_SYS_ADMIN` prerequisite, outside the already-filtered tool child. Keep this
privilege scoped to the test job rather than changing service or host policy.
A capability-free run may skip those cases: report skips separately from passes.
Reconcile both environments against the same source and dependency profile.
Timing-test failures also require workload/context comparison; preserve their
thresholds and do not dismiss them solely because a rerun passes.

### 4.1a Hosted development and dependency ownership

The Copilot setup workflow installs the complete hash-locked development profile,
then the editable project without resolving dependencies. It checks dependency consistency,
linters and representative stdio/SSH test discovery without contacting a fleet.
Runtime/development profiles lock the full dependency closure separately for
Python 3.12 (Ubuntu 24.04 LTS) and 3.14 (Ubuntu 26.04 LTS); the direct constraints remain regeneration inputs.
Copilot can continue
when setup fails; report that failure and do not claim validation from setup alone.
Privileged seccomp and Caddy routing acceptance remain in the existing CI matrix.

Renovate policy is self-contained in renovate.json5; no other project supplies
its policy. Renovate owns dependency PRs. GitHub vulnerability alerts remain enabled as
remediation input; Dependabot security-update PRs are disabled to avoid competing
branches. The pip-compile manager owns requirements-build.txt and
requirements-sbom.txt, requirements-audit.txt and the runtime/development
profiles, including their recorded uv regeneration commands. Direct
pip_requirements edits to those generated outputs are disabled, and complete
tooling refreshes require review rather than automerge. A custom manager also
tracks the embedded Caddy release pin used by the real edge-routing tests; the
Go module checksum verification remains in force. Renovate also tracks the
Gitleaks binary in the secret-scan workflow. Its updates require review of the
upstream release, checksum manifest and a successful scan before merge.
Generated hashes must be reviewed
with their inputs using section 6.6. A version edit alone does not refresh hashes.

The profile commands use `requirements/runtime.in` and
`requirements/development.in`. These mirror the corresponding `pyproject.toml`
dependency scopes, with alignment enforced by the release-workflow tests. The
development input includes the runtime and build inputs. Keeping the scopes
separate lets Renovate extract runtime locks without expecting optional
development packages in them. Use `--option=value` in recorded compile commands;
Renovate's parser rejects separated option arguments. Keep the library manifest,
scope inputs, direct constraints and all affected hashed profiles aligned.

The required ci-success aggregate polls all pages of check results once per cycle.
It accepts only GitHub Actions checks for the requested PR head and selects the
latest check ID for each required name. Missing/in-progress work remains pending;
failures, cancellations and unexpected skips refuse the merge. API/parse failures
fail closed. The gate does not replace source review of workflows that define
those names. Roll back through a reviewed PR, preserving the ci-success name.
Which checks the `main` ruleset requires directly, and how that differs from the
aggregate's own list, is recorded under
[Release CodeQL disposition and merge enforcement](#release-codeql-disposition-and-merge-enforcement).

### 4.2 Targeted runs

```bash
# A single module's tests:
pytest -q tests/test_redaction.py

# Only the SSH integration suite (in-process asyncssh server):
pytest -q tests/test_ssh_integration.py

# Only the end-to-end stdio test (real subprocess + real MCP client):
pytest -q tests/test_stdio_e2e.py

# Force serial + verbose (for hangs):
pytest -x -vv -s
```

`pytest-asyncio` mode is `auto` (see `pyproject.toml`); coroutines need no marker.

If the test command is itself launched through a running Relay instance whose
seccomp-notify channel is enabled, the live `seccomp` tests inherit the outer
tool call's listener. Linux permits only one user-notify listener in a filter
hierarchy, so the nested install returns `EBUSY` and is an environment artifact,
not a product failure. Run that marked suite from a fresh PID 1 child instead:

```bash
sudo systemd-run --wait --pipe --collect \
  --uid="$(id -un)" --gid="$(id -gn)" \
  --working-directory="$PWD" --setenv=PYTHONPATH=src \
  -p AmbientCapabilities=CAP_SYS_ADMIN \
  -p CapabilityBoundingSet=CAP_SYS_ADMIN \
  "$PWD/.venv/bin/pytest" -q -m seccomp tests/test_seccomp.py
```

Keep the transient unit scoped to `CAP_SYS_ADMIN`; do not disable the running
Relay channel or relax its service posture just to execute the tests.

### 4.3 Coverage (CI floor: 90%, last measured ~96% lines / ~95% branches)

`coverage` is in the dev extra and runs in the CI loop; a drop below the 90%
floor fails the workflow. Reproduce locally:

```bash
# One-time: wire subprocess coverage so the stdio e2e contributes.
python -c "import site, pathlib; \
  pathlib.Path(site.getsitepackages()[0], 'coverage_subprocess.pth') \
    .write_text('import coverage; coverage.process_startup()\n')"

export COVERAGE_PROCESS_START=$(pwd)/pyproject.toml
coverage erase
coverage run -m pytest -q
coverage combine
coverage report           # uses fail_under=90 from [tool.coverage.report]
coverage html && xdg-open htmlcov/index.html
```

Why the `.pth`: the `test_stdio_e2e.py` fixture launches `python -m relay_shell`
as a subprocess, so without subprocess collection `server.py`'s `@mcp.tool()`
wrappers register as uncovered. The `.pth` file calls
`coverage.process_startup()` at every interpreter start;
`COVERAGE_PROCESS_START` gates the actual recording.

Modules to bring to and hold above 90%: `policy.py`, `redaction.py`,
`audit.py`, `sessions.py`: anything that handles secrets or admission.
Last measured (2026-10-14): ~96% by lines and ~95% with branches with subprocess
collection (the recipe above; recorded in `pyproject.toml`). Without subprocess collection,
as root so the live `seccomp` tests ran: 93% total; `policy`, `redaction`, `patterns`, `broker`, `metrics`,
`auth/admin` at 100%; `sshpool.py` 97%, `server.py` 97%, `seccomp.py` 96%,
`auth/oauth.py` 93%, `audit.py` 95%. The remaining gaps are `sessions.py` (~88%;
OS-specific BlockingIOError fallbacks; the thread reader and the `NotImplementedError`
branch were removed in 0.4.0, A14-X3), `inventory.py` (~91%) and
`__main__.py` (~56% without subprocess collection: the CLI tests run the program as a
subprocess, so use the recipe above). A non-root runner (GitHub Actions) skips the live
`seccomp` tests and reports less for `seccomp.py`. `branch = true` is set in
`pyproject.toml`, so the report includes branch coverage.

### 4.4 Type-checking notes

`mypy` is **strict** for the package and relaxed only for `relay_shell.server`
(the SDK's `Context` typing varies by minor version; the server is `MCPServer`, the SDK v2
successor to FastMCP) and the `asyncssh`
module (no stubs). When upgrading `mcp`:

1. Run `mypy` first.
2. If `MCPServer`'s tool decorator typing changed, prefer narrowing the
   override in `pyproject.toml` over `# type: ignore` in the file.
3. If `asyncssh` ever ships stubs, drop the `ignore_missing_imports`
   override and re-run.

### 4.5 Manual smoke (stdio)

```bash
# Inspector-style check:
echo '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{...}}' \
  | python -m relay_shell
```

Easier: `pytest tests/test_stdio_e2e.py -v` does exactly this and asserts on the response.

### 4.6 Manual smoke (HTTP)

```bash
RELAY_SHELL_TRANSPORT=http RELAY_SHELL_AUDIT_PATH=/tmp/a.jsonl \
  python -m relay_shell &
SERVER_PID=$!
sleep 1
scripts/healthcheck.sh
scripts/healthcheck.sh --ready   # 200 from /readyz: audit recording
curl -s http://127.0.0.1:8080/.well-known/oauth-protected-resource \
  | jq .   # only meaningful if RELAY_SHELL_AUTH_ENABLED=true
kill $SERVER_PID
```

### 4.7 The release gate

Before tagging a release:

- [ ] `CHANGELOG.md` `[Unreleased]` section moved under the version + date.
- [ ] `pyproject.toml` `version` bumped and matches `__init__.__version__`.
- [ ] Update the README version and website overview release version/link/date
      in the same PR. `tests/test_release_documentation.py` checks version alignment.
- [ ] Full local loop green on a clean checkout.
- [ ] Reproduce the current-tag build path in §6.6: locked development profile
      constrained by the workflow-revision build lock, no-dependency editable
      install, full tests, `python -m build --no-isolation` and `twine check`.
      The wheel and sdist must install cleanly and expose the `relay-shell` CLI.
      Run the non-publishing release rehearsal from a committed checkout.
- [ ] ADRs that informed the release are linked from the changelog entry.
- [ ] `git tag -s vX.Y.Z` (annotated, SSH-signed with the key in
      `deploy/release-signing.pub`; see §6.6) and `git push origin vX.Y.Z`.

When the tag lands, `.github/workflows/release.yml` builds and publishes to
PyPI via OIDC trusted publishing (verify → build → attest/sbom → publish →
github-release; procedure and one-time PyPI / `pypi`-environment setup in §6.6).
Its sbom job calls `.github/workflows/sbom.yml`, which generates a CycloneDX SBOM
(JSON + XML, CDX spec 1.5, pinned) for the package's runtime environment and
attests its build provenance; the final github-release job attaches both files
when it creates the GitHub release, only after the PyPI publication succeeded.
Both workflows install their
tooling from the hash-locked `requirements-build.txt` / `requirements-sbom.txt`
(regeneration in §6.6). B-005 (PyPI publish automation) closed in 0.1.0 with
`release.yml`.

---

## 5. Enhance (consolidation and cleanup)

Low-risk improvements that leave the public surface unchanged and the code
smaller and clearer; no refactor for its own sake.

### 5.1 Consolidation candidates

None open. Closed items (C-001..C-005: SSH idle reaper, tool-contract drift
tests, `connect_kwargs` timeout, `_INSTRUCTIONS` coverage test, `Inventory`
naming) are recorded in `CHANGELOG.md` and pinned by tests; new entries land here
when an audit pass finds a consolidation opportunity.

### 5.2 Refactor candidates

- **R-001 Extract a `ToolDef` table.** `server.py` is mostly identical
  `@mcp.tool()` wrappers. A small table-driven registration
  (tool name, default tier override, work function, audit-args extractor)
  would cut the file in half and make adding a tool a one-line change.
  Risky if rushed - keep one PR per row migrated.
- **R-004 OAuth store backend interface.** `_Store` is hard-coded to JSON
  files. Promote it to a `Protocol` so an operator could plug in a
  Redis-backed store without touching `FileOAuthProvider`. Only worth
  doing if a second store is genuinely on the roadmap.

Closed: **R-002** (one `_policy_text_<tool>` builder per tool, pinned by
`tests/test_tool_wrappers.py::test_policy_text_builders_include_every_executor_visible_part`)
and **R-003** (`Relay.register_session` is the single registry-add path and closes the
transport when the registry refuses).

### 5.3 Tests to add (gap analysis)

None open. The coverage gaps the 2026-10-14 pass found (auth expiry / `client_id`
mismatch branches, `verify_chain` `prev` mismatch, `session_kill` signal parsing,
`ssh_spawn` / transfer success wrappers) were closed by `tests/test_a14_t1_gaps.py`
(A14-T1 in `BACKLOG.md`).

---

## 6. Extend (recipes for new capability)

A new transport, auth provider or policy category, or a change to the
audit-record shape, needs an ADR under `docs/adr/` before code lands; the
[ADR index](adr/README.md) documents the criteria and the next free number.

### 6.1 Add a new tool

1. Decide the tier. If it can mutate local or remote state, it is at least
   Tier 1. If the failure mode is hard to roll back, Tier 3.
2. Pick the right module:
   - Local one-shot -> add a helper in `shelltools.py`.
   - SSH-bound -> extend `sshpool.py`.
   - PTY-bound -> extend `sessions.py` (rarely needed; the session API is
     transport-agnostic).
3. Register the tool in `server.py` as `@mcp.tool(annotations=_tool_annotations("<name>"))`,
   with a row in `_TOOL_HINTS` (a missing row fails `build_server`). The wrapper must:
   - clamp its timeout/output budget via `app.clamp_timeout` / `app.clamp_output`;
   - call `app.run(...)` with `policy_text` covering **every** byte the
     executor will see (command + stdin + env_json + script body; for an SSH tool
     also the destination host and any jump host);
   - return only through `app.run`, never raise; report a failure as a documented
     `[ERROR: ...]` or `[TIMEOUT after Ns]` string so the call gets `isError` (ADR 0016).
4. Update, in the same PR:
   - `tests/test_server.py::_EXPECTED` (and the `len()` assertion).
   - `policy._READ_ONLY_TOOLS` (Tier 0) or `policy._MUTATING_TOOLS` (Tier 2) when the
     default tier is not Tier 1.
   - `lanes.EXECUTION_LANE_TOOLS` and `tests/test_execution_lane.py` if the tool runs a
     command or a transfer to completion; a tool that inspects or stops work stays out
     (ADR 0017).
   - `docs/tools.md` table with the default tier and parameters.
   - README capability tables.
   - `_INSTRUCTIONS` string near the end of `server.py`.
5. Add tests:
   - Unit test of the underlying helper (in `tests/test_shell.py`,
     `tests/test_ssh_integration.py`, or a new module).
   - A wiring test that calls the tool through the `MCPServer` instance and
     asserts the audit record is correct.

### 6.2 Add a new transport

The MCP SDK's `MCPServer` supports `stdio` and streamable HTTP (`RELAY_SHELL_TRANSPORT`
`stdio` or `http`). Adding a third
(e.g. a unix socket transport) means:

1. Validate value in `Settings._v_transport` and `_TRANSPORTS`.
2. Branch in `__main__.main()` on `settings.transport`.
3. Document it in `.env.example`, `docs/deployment.md`,
   `docs/architecture.md`, and `docs/adr/0001-runtime-and-sdk.md`
   (Consequences section).
4. Add an e2e test analogous to `test_stdio_e2e.py`.

### 6.3 Add a new auth provider

`FileOAuthProvider` is the only provider today and is constructed only when
`auth_enabled=true` and `transport=http`. To add another (e.g. a
JWT-static-keys provider for service-to-service):

1. Implement the `OAuthAuthorizationServerProvider` contract under
   `src/relay_shell/auth/<name>.py`.
2. Export it from `auth/__init__.py`.
3. Add a settings field (e.g. `auth_provider: str = "file"`) and switch
   on it in `server.build_server()` where `make_oauth_provider` is called.
4. Write an offline test that exercises the full token lifecycle, as
   `tests/test_oauth.py` does for the file provider.
5. Write an ADR documenting the trade-off (file simplicity vs the new
   provider's complexity).

### 6.4 Add a new policy heuristic

Anything you add to `TIER2_PATTERN` / `TIER3_PATTERN` / `PRIV_ESC_PATTERN`:

1. Edit `src/relay_shell/patterns.py` (the single source). Bump
   `PATTERNS_VERSION` if the addition changes classification semantics.
2. Add a paired test in `tests/test_patterns.py`: one *positive* case
   (classifies as expected) and one *negative* near-miss case (a form the
   start anchor rejects: the keyword sitting mid-token, so `(?<![\w])`
   for TIER2/TIER3, or `\b` for `PRIV_ESC_PATTERN`, does not fire).
3. Document the addition in `docs/adr/0003-tiered-authority.md` if the
   heuristic represents a new category (not just another verb).
4. A heuristic never replaces the deny list as a security control. The heuristics
   are advisory in `open` mode (they drive the audit tier and the `[NOTICE]` text, ADR 0013);
   deny patterns match text, not shell semantics, and provide no containment guarantee.
   A new classification pattern must not make `open` refuse anything.
5. Keep the pattern linear. The classifier runs before the deny list, on the event loop for
   short inputs (script tools and inputs over 16 KiB run in a worker thread, ADR 0022), so bound every repetition (`{0,N}` rather than `*`/`+` on a class that can
   match whitespace or the pattern's own separator) and never put two adjacent quantifiers
   over overlapping classes. Add a time-ceiling test with a 20-100 KB adversarial payload
   (whitespace runs, repeated `dd `/`rm `) next to the positive/near-miss pair, and run
   `pytest -m fuzz -v` (the fuzz inputs are short, so they do not replace that test).
6. `policy.classify` removes shell line continuations before matching and ignores a
   privilege wrapper that only appears in a read-only segment (`grep sudo ...`,
   `PRIV_ESC_READER_SEGMENT`). A new command-name rule belongs in command position (`_CMD`)
   so that `man <command>` does not trigger it; add the near-miss to
   `tests/test_classifier_v16.py`.

### 6.5 Add a new redaction rule

1. Edit `src/relay_shell/patterns.py`. Choose between
   `REDACTION_PREFIX_PATTERNS` (keeps the non-secret prefix) and
   `REDACTION_PATTERNS` (collapses the whole match). Prefix-preserving
   is almost always the right choice for audit usefulness. Bump
   `PATTERNS_VERSION`.
2. Anchor on structure (PEM markers, `Bearer `, `--password `, URL
   `://user:pass@`) rather than on the secret's character class - the
   character class evolves, the structure does not.
3. Add the over-scrub and under-scrub test as a pair in
   `tests/test_patterns.py` (or `tests/test_redaction.py` for higher-
   level scenarios). The `test_redact_cli_flag_does_not_eat_next_flag`
   family is the model.
4. Redaction runs on every audit record on the event loop: keep the rule linear (bounded
   repetitions, no nested quantifiers) and add a time-ceiling test with a 10-20 KB payload that
   would trigger the worst case (for example `-1` repeated), as in
   `test_cli_flag_redaction_is_not_quadratic_on_hyphen_digit_runs`.
5. The `COMMAND_SCOPED_PREFIX_PATTERNS` table holds flags that are only secrets for one
   command (`redis-cli -a`, `unzip -P`, `ldapsearch -w`, `aws configure set`). Add a
   command-scoped rule there rather than a bare `-x` rule, and a near-miss for the same flag
   on another command.
6. An unquoted value stops at an unquoted shell control operator (`;`, `&`, `|`), shared as
   `_VALUE_RUN` in `patterns.py` (v15), so a command glued to a secret is not swallowed;
   tests in `tests/test_redaction_operators.py` pin both directions. Copy that behaviour
   into any new rule with a bare value.

### 6.6 Cut a release (PyPI via OIDC trusted publishing)

`.github/workflows/release.yml` runs on any `v*` tag push (and on
`workflow_dispatch` with an existing tag as input; a dispatch run is only
trusted from `main`). It has six gated jobs, in this order:

  1. **verify** - the tag matches `vX.Y.Z` and the `[project] version` in
     `pyproject.toml` at the tagged commit, is annotated, its commit is an ancestor of
     protected `main`, and `git tag -v` accepts its SSH signature against
     `deploy/release-signing.pub` read from `main` (not from the tag's checkout;
     GitHub's "Verified" badge plays no part). A lightweight, unsigned, GPG-signed or
     retired-key tag fails here, before anything is built
     ([`release-trust.md`](release-trust.md)).
  2. **build** - on Python 3.14, install the tagged
     `requirements/development-py3.14.txt` with hashes and binary-only dependencies,
     constrained by the independently fetched workflow-revision
     `requirements-build.txt`; install the checkout with `--no-deps --no-build-isolation`.
     Run dependency consistency, the full test suite, `python -m build --no-isolation`
     and `twine check`. Disagreement with the build lock fails. Direct constraints
     from `requirements.txt` are only the compatibility fallback for historical
     tags predating complete profiles. The job holds a read-only token and no OIDC.
  3. **attest** - downloads the dist artifact and signs the SLSA build-provenance
     attestation. It installs nothing, so the `id-token` / `attestations` permissions
     never share a job with package installs.
  4. **sbom** - after verify *and* build passed, calls `sbom.yml` as a reusable
     workflow: a read-only job generates the runtime CycloneDX SBOM and a job that
     installs nothing attests it (see below).
  5. **publish** - runs in the `pypi` GitHub environment; uses OIDC
     (`pypa/gh-action-pypi-publish`) to upload to PyPI. No long-lived
     token. The environment has a required reviewer, so a human approves
     between tag push and PyPI publish.
  6. **github-release** - `contents: write`, installs nothing. Needs verify, sbom
     and publish, and creates the immutable GitHub release with the SBOM assets in
     its single creation request.

Ordering guarantee (SC-2): no GitHub release exists before the tag verified, the
full test suite passed, the `pypi` environment was approved and the PyPI upload
succeeded. With immutable releases a release cannot be withdrawn or given late
assets, so a tag that fails verification or tests, or whose approval is refused,
must never get one; earlier, `sbom.yml` ran on its own tag trigger and created
the release regardless. `sbom.yml` no longer has a tag trigger and never creates
or edits a release; `tests/test_release_workflows.py` pins that only
`release.yml`'s `github-release` job does.

Preconditions (verify external settings before publishing):

- PyPI trusted-publishing form configured at
  https://pypi.org/manage/account/publishing/ with
  `project=relay-shell`, `owner=rmednitzer`, `repository=relay-shell`,
  `workflow=release.yml`, `environment=pypi`.
- GitHub repo Settings -> Environments -> `pypi` exists with a required
  reviewer rule (an unauthorized push followed by a signed tag still needs
  a human approval).

The hash-locked tooling files are generated, not hand-edited. To refresh after a tooling
bump (Renovate proposes updates; regenerate to keep transitive hashes consistent):

```bash
uv pip compile requirements-build.in --generate-hashes --python-version=3.14 --constraint=requirements.txt --output-file=requirements-build.txt
uv pip compile requirements-sbom.in --generate-hashes --python-version=3.14 --output-file=requirements-sbom.txt
uv pip compile requirements-bootstrap.in --generate-hashes --python-version=3.14 --output-file=requirements-bootstrap.txt
uv pip compile requirements-audit.in --generate-hashes --python-version=3.14 --constraint=requirements.txt --output-file=requirements-audit.txt
uv pip compile requirements/runtime.in --generate-hashes --python-version=3.12 --constraint=requirements.txt --output-file=requirements/runtime-py3.12.txt
uv pip compile requirements/runtime.in --generate-hashes --python-version=3.14 --constraint=requirements.txt --output-file=requirements/runtime-py3.14.txt
uv pip compile requirements/development.in --generate-hashes --python-version=3.12 --constraint=requirements.txt --constraint=requirements-build.txt --output-file=requirements/development-py3.12.txt
uv pip compile requirements/development.in --generate-hashes --python-version=3.14 --constraint=requirements.txt --constraint=requirements-build.txt --output-file=requirements/development-py3.14.txt
pytest -q tests/test_release_workflows.py   # pins shared with requirements.txt must agree
```

The lock files are fetched by SHA (`gh api .../contents/<lock>?ref=$GITHUB_SHA`) from the
commit the workflow runs at, not from the release checkout, so re-running a failed release
from `main` still works for a tag that predates the lock files (a dispatch is only trusted
from `main`). A tag signed with a retired key fails verify by design; do not replay
historical tags through the publisher ([`release-trust.md`](release-trust.md)). The SBOM
spec version is pinned with `--sv 1.5` because `cyclonedx-bom` 7.x defaults to 1.6.

`sbom.yml` is split the same way: a read-only `sbom` job builds the wheel in
`.sbom-builder` using the workflow-revision build lock, then installs only the
tagged `requirements/runtime-py3.14.txt` and that wheel into `.sbom-venv`.
The hash-locked `cyclonedx-bom` runs in a separate tool venv so it cannot pollute
that runtime inventory. Historical tags without a runtime profile retain the
documented direct-constraint fallback. A separate `attest` job (OIDC +
attestations, no installs) attests the SBOM. Called from `release.yml`, the
calling job's permissions are the ceiling and the installing job still drops to
`contents: read`. A manual `workflow_dispatch` of `sbom.yml` from `main` (backfill
for an existing tag) yields the attested SBOM as a workflow artifact only.

After publication, append the verified tag/artifact evidence to
`docs/release-trust.md` and merge it through the normal review path. Verify the
Pages deployment job for that main revision, then inspect the public overview
and release-trust page. A successful PR documentation build is not a deployment.

Per-release procedure:

```bash
# 1. Bump the version in pyproject.toml and src/relay_shell/__init__.py
#    (e.g. 0.4.0 -> 0.4.1).
# 2. Update CHANGELOG.md: rename `[Unreleased]` to `[0.4.1] - YYYY-MM-DD`
#    and start a fresh empty `[Unreleased]` block above it.
# 3. Commit + open PR + land it via the normal review path.
# 4. After the bump is on main, sign-tag from main with the SSH key listed in
#    deploy/release-signing.pub (git config gpg.format ssh; user.signingkey <that key>):
git tag -s v0.4.1 -m "Release v0.4.1"
git push origin v0.4.1
# 5. The release workflow starts. Approve the `pypi` environment when
#    GitHub asks. Watch the run; when publish turns green the wheel
#    + sdist appear at https://pypi.org/project/relay-shell/, and then
#    github-release creates the GitHub release with the SBOM assets.
#    Refusing the approval (or any failed job) leaves no GitHub release.
```

If the workflow fails mid-flight (e.g. PyPI is briefly down), re-run it from
the Actions UI via `workflow_dispatch` from `main` with the same tag (the current
release only; see above for historical tags). The verify + build
jobs are idempotent; the publish step passes `skip-existing: true` to
`pypa/gh-action-pypi-publish`, so a file that already landed on PyPI is skipped
instead of failing with "file already exists" (PyPI enforces version
immutability). The same re-run creates the GitHub release if it is still missing;
an existing release is left untouched.

Yank a release from the PyPI project page; there is no yank automation because
yanks are rare and the manual click is the appropriate friction.

---

## 7. Backlog

The queue of ongoing work. Priorities: P0 blocks the next release; P1 should land in
the next milestone; P2 is good-to-have; P3 is a nice idea with no commitment. Each
subsection lists its **open** items in full, then a ledger of **closed** items. A
closed entry keeps its ID, closing PR or ADR and residual caveats; the full write-up
lives where the ledger points: [`BACKLOG.md`](https://github.com/rmednitzer/relay-shell/blob/main/BACKLOG.md)
(audit-pass register), the ADR, [`CHANGELOG.md`](https://github.com/rmednitzer/relay-shell/blob/main/CHANGELOG.md),
or the dated `audit/` pack.

### 7.1 Capability

Open:

- **BRK-2 (P3)**: rollback/verify pairing for the confirmation broker
  (`rollback_command` / `verify_command` / `auto_rollback`), the part of the common
  confirmation-broker pattern deferred from ADR 0009. [ADR 0010](adr/0010-rollback-verify-broker.md)
  (**Proposed**) specifies the design and the seven invariants a build must satisfy
  (chiefly: rollback/verify are themselves fully deny-list/tier-gated, never a policy
  bypass; bound into the confirmation identity; three distinct audit records;
  bounded, non-recursive loop) and **defers** it until a concrete trigger: an
  autonomous or unattended deployment, or an operator ask for operation-bound
  remediation that survives the issuing turn. In the attended case a model can
  already sequence verify/rollback itself. Move ADR 0010 to Accepted with the
  implementing PR when a trigger is real.

Closed:

| ID | What | Record |
|----|------|--------|
| F-6 (P2) | `ssh_upload` / `ssh_download` take `timeout=` (clamped to the server max; `0`, the default, disables the per-call cap) | CHANGELOG; `audit/2026-05-27-engagement.md` §8.2 |
| L1 confirmation broker (P1) | Opt-in, default-off Tier-3 confirmation (`RELAY_SHELL_CONFIRM_TIER3`, `operation_confirm`); single-use, TTL-bounded token bound to `sha256(tool \0 op_key)` (the policy text plus the full audited arguments) and to the planning client, layered after the deny/mode check, never a bypass; tool contract 21 → 22 | [ADR 0009](adr/0009-tier3-confirmation-broker.md) |
| WIN-1 | Windows targets over OpenSSH with PowerShell 7: increments A (pwsh-aware Tier-2/3 and priv-esc patterns, `PATTERNS_VERSION` 10), B (docs §8b) and C (PowerShell credential redaction, `PATTERNS_VERSION` 11) landed. D/E (encoding, PTY) stay documented caveats; no command translation layer, transport or tool. Classification and redaction stay heuristic; a positional secret with no keyword is not redactable | [ADR 0011](adr/0011-windows-openssh-powershell.md) |

### 7.1a 2026-10-04 audit pass (register)

Evidence: the PR descriptions of #189-#197 (no `audit/` pack was archived for this
pass; H = high, M = medium, L = low). Every finding was reproduced by running code
before it was fixed; each fix landed with paired tests that fail against the old
code. The 2026-10-14 pass is recorded in `BACKLOG.md` and `audit/2026-10-14-engagement.md`;
the 2026-12-15 pre-release pass for 0.6.0 in `BACKLOG.md` and `audit/2026-12-15-engagement.md`.

| ID | Finding | Status |
|----|---------|--------|
| H1 | Cancelled / disconnected calls were not audited and the command kept running | **Closed** (#190): `action=cancelled` record, process group killed, remote terminated; opt-in `RELAY_SHELL_AUDIT_INTENT` write-ahead record covers a relay crash |
| H2 | `accept-new` disabled host-key verification on every connect | **Closed** (#189): known hosts verified, a changed key refused, canonical `[host]:port` persistence, fail closed on a corrupt entry |
| H3 | SSH connection-cache key ignored `known_hosts` / `key_path` / `jump` | **Closed** (#189) |
| H4 | OAuth: no authentication step, first registrant won, corrupt `clients.json` reopened registration | **Closed** (#192): operator approval (`--auth-list` / `--auth-approve` / `--auth-reject`), fail closed on an unreadable store |
| H5 | `session_send` input audited verbatim (typed sudo passwords) | **Closed** (#191): withheld at a secret prompt; `RELAY_SHELL_AUDIT_SESSION_INPUT=hash` |
| M1 | Redaction missed quoted multi-word values, hyphenated secret flags, `curl -u`, `sshpass -p`, `docker login -p`, `openssl -pass`, URL passwords with `@` | **Closed** (#191, `PATTERNS_VERSION` 12). A URL password containing `/` is not distinguishable from a path and stays unredacted |
| M2 | Tier classifier false positives (read-only commands at Tier 3) and false negatives | **Closed** (#194, version bump to 13 in #197) |
| M3 | A command split across `session_send` calls bypassed classification | **Closed** (#194): the line being typed is classified |
| M4 | Admission scans unbounded input synchronously | **Closed** (#195): `RELAY_SHELL_MAX_INPUT` |
| M5 | Unauthenticated HTTP accepted on a non-loopback address | **Closed** (#195): refused unless `RELAY_SHELL_ALLOW_UNAUTH_NETWORK=true` |
| M6 | Transfer / forward / spawn audit records omitted the connection identity | **Closed** (#191) |
| M7 | `ssh_check` was Tier 0 for any host | **Closed** (#195): Tier 1 for hosts outside the inventory |
| M8 | OAuth tokens stored raw, files unbounded, per-request read on the event loop | **Closed** (#193): hashed at rest, purged on write, read off the loop. No in-memory cache (it would need cross-process invalidation) |
| L1, L2, L3, L5, L6, L7, L9 | Unretrieved future, lingering channel reported as timeout, raw traceback on a bad deny regex, audit docstring, UTF-8 split in `session_recv`, `.env` from the working directory, `ProxyJump none` | **Closed** (#196) |
| L4 | Seccomp launch, syscall coverage and async cleanup | **Closed in current source**: fresh-process launcher, filter v3 creat/openat2 coverage and off-loop cleanup; ADR 0014 records tests and residual listener availability limits |
| L8 | No transitive dependency lock with hashes; Renovate extends an external preset | **Partly addressed** in 0.4.0: release and SBOM tooling are hash-locked (`requirements-build.txt`, `requirements-sbom.txt`; A14-D7/D8). Closed in the current source: runtime/development closures are hash-locked for both qualified Ubuntu/Python profiles, audit tools are isolated and locked, and Renovate policy is repository-owned. Historical signed tags without profile files retain the explicit legacy recovery branch. **Open exception (SC-4, recorded 2026-12-15):** the published documentation site is still built from `requirements-docs.txt`, which pins only `mkdocs-material`; its transitive closure is resolved unhashed at build time in `docs.yml`. Reason: no docs lock exists yet and Renovate's pip-compile manager only refreshes an existing generated output, so it cannot create one; the audit fix was prepared without network access and no lock was committed that could not be generated and reviewed. Blast radius: the Pages site (no package, release or runtime artifact is built from it). Follow-up (owner: maintainer, before the next release after 0.6.0): generate `requirements-docs.lock` with `uv pip compile requirements-docs.txt --generate-hashes --python-version=3.12 --output-file=requirements-docs.lock`, add it to the `pip-compile` `managerFilePatterns` and the generated-output rule in `renovate.json5`, install it in `docs.yml` with `--only-binary=:all: --require-hashes`, add it to `pip-audit.yml`, then close this exception |

Residual by design: classification and redaction stay heuristic (ADR 0003); the
OAuth CLI and the server share no lock (a lost update is fail-safe); a secret typed
at a prompt the heuristic does not recognise is still recorded unless the `hash`
mode is on.

### 7.2 Quality + automation

Closed:

| ID | What | Record |
|----|------|--------|
| A14-X1 | Public environment template covers every server setting/default; SSH override, timeout and audit-verification guidance reconciled; parsed-template CI drift check | Current source |
| A14-D12 | Underlying CI dependencies are required directly by the main ruleset, independently of the PR-owned aggregate; Actions app binding and strict freshness retained | 2026-10-20 settings verification |
| A14-D14 / L8 | Complete runtime/development locks and repository-owned Renovate policy; no external project preset remains | PR #238 |
| B-022 | sshpool fault-injection tests; coverage floor 90% (baseline ~92%) | CHANGELOG |
| QUAL-1 | Observable asserts on the five seccomp termination tests (PR #89) | `BACKLOG.md` (2026-06-12) |
| REL-1 | `/metrics` tests moved from `starlette.testclient` to httpx `ASGITransport`; default suite at zero warnings (PR #92) | `BACKLOG.md` (2026-06-12) |
| QUAL-2 (P3) | `ssh_forward` raises a bounded error on a malformed spec | `BACKLOG.md` (2026-06-21) |
| FMT-1 (P3) | LEEF formatter emits the mandatory LEEF 2.0 delimiter field | `BACKLOG.md` (2026-06-21) |
| FMT-2 (info) | CEF header-field escaping (`_cef_header_escape`, PR #111); structural insurance, output bytes unchanged | `BACKLOG.md` (2026-06-21) |
| CONN-1 (P2) | `RELAY_SHELL_MAX_CONNS` (default 256) bounds the `SshPool._conns` cache with LRU eviction of unpinned entries | `BACKLOG.md` (2026-08-04); `audit/2026-08-04-engagement.md` |
| CONN-2 (P2) | `SshPool.run()` output cap is one budget shared by stdout and stderr | as CONN-1 |
| EDGE-3 (P2) | The edge Caddyfile proxies `/revoke` before the CIDR gate, so a remote OAuth client can self-revoke (RFC 7009) | as CONN-1 |
| EVID-1 (P2) | Evidence verifier orders segments by first-record `ts` and tolerates one torn trailing record (`torn_tails`), removing false failures that suppressed the off-host sync | `BACKLOG.md`; `audit/2026-08-04-backlog-followup.md` |
| PERF-4 (P2) | Single-host exec paths bound buffered output to `max_output_hard`; a later pass also capped `ssh_keyscan` and `ssh_check` (`_SSH_CHECK_PER_HOST_OUTPUT_CAP`, 4 KiB), which a remote sshd could otherwise flood even in `readonly` mode | as EVID-1 |

### 7.3 Operations + observability

Open:

- **OPS-2 (L4, P3)**: layer KEV/EPSS exploit-prioritization signal on top of the
  existing `pip-audit` gate (advisory only; `pip-audit` already fails closed). Low
  value for the small pinned set; revisit if it grows.
- **PERF-1/2/3 (P3, low)**: deferred from the 2026-07-15 adversarial+perf pass
  (`BACKLOG.md`), none on a measured hot path: the synchronous audit write+flush on
  the event loop (offload like the read path only if a slow sink appears);
  `SshPool._sweep_conns` O(n) under lock per connect; and `Session.buffer`
  `bytearray` front-deletion. The hot-path redaction/classify costs from that pass
  (RED-6a/P1/POL-2 ReDoS and the unbounded scan) were fixed in the pass PR; see
  [`audit/2026-07-15-adversarial-engagement.md`](https://github.com/rmednitzer/relay-shell/blob/main/audit/2026-07-15-adversarial-engagement.md).

Closed:

| ID | What | Record |
|----|------|--------|
| B-014 | `RELAY_SHELL_AUDIT_FORMAT` with `jsonl` / `cef` / `leef` formatters (PR #47) | `audit/2026-05-27-engagement.md` |
| AUD-1 (L2, P2) | Split disposition: **shipped** read-only `audit_tail` filters (`tool`/`tier`/`denied`); **declined** in-band chain verify (stays `--verify-audit`; the audited model must not drive verification of its own trail, ADR 0007); correlate-by-input-hash **N/A** (only output is hashed) | `BACKLOG.md` |

### 7.4 Docs and contribution

Open: none.

Closed:

| ID | What | Record |
|----|------|--------|
| DOC-6 (L3, P2) | `docs/deployment.md` §3a documents host file-integrity and config-drift monitoring (etckeeper / AIDE / fail2ban / lynis) as detection compensating for the intentionally partial systemd confinement (ADR 0002) | `BACKLOG.md` |
| ENV-1 (P3) | `RELAY_SHELL_CONFIRM_TIER3` / `RELAY_SHELL_CONFIRM_TTL` added to `.env.example` (PR #129) | `BACKLOG.md` |

### 7.5 Security hardening (incremental, no posture change)

Open:

- **A14-D10 (residual)**: no rate limit on the public OAuth endpoints at the edge (the
  64 KB body cap and the access-log filter landed).
- **A14-A11b (residual)**: `client_secret` is stored as the SDK compares it (raw); hashing
  it needs SDK support.
- **B-025 (P3)**: `aarch64` support for the seccomp-notify channel, deferred from
  B-021 (v1 ships `x86_64`-validated syscall numbers only; other arches no-op). Add
  the arch's syscall-number and `AUDIT_ARCH` tables and validate the notify round
  trip on a live `aarch64` host before `platform_support()` admits it.

Closed:

| ID | What | Record |
|----|------|--------|
| B-021 (P3) | Opt-in, audit-only seccomp-notify channel (`RELAY_SHELL_SECCOMP_NOTIFY`, default off): never blocks, `CAP_SYS_ADMIN`-gated, never latches `no_new_privs`; Linux `x86_64`, kernel ≥ 5.5 | [ADR 0006](adr/0006-seccomp-notify-audit-channel.md) |
| B-024 (P3) | `prctl` notified for privilege-relevant options only (`PRCTL_NOTIFIED_OPTIONS`); `SECCOMP_FILTER_VERSION` 2 | ADR 0006 |
| B-026 (P3) | Local PTY sessions adopt the per-call monitor (lifetime follows the session; the cap bounds events per session). Correction 2026-10-14 (A14-RS): asyncssh honours `ProxyCommand` and `Match exec` from the operator's `ssh_config`, which start a local process this channel does not observe; the caller-supplied host, user and jump values that reach those tokens are validated (§3.2, `sshpool.py`) | ADR 0006; CHANGELOG |
| B-023 (P2) | Opt-in tamper-evident audit hash chain (`RELAY_SHELL_AUDIT_CHAIN`) with `relay-shell --verify-audit`; closes the in-record integrity gap G-1 | [ADR 0007](adr/0007-audit-hash-chain.md) |
| SEC-1 (P3) | `ssh_keyscan` targets reach `RELAY_SHELL_POLICY_DENY` (PR #89), closing the one gap in the R-002 policy-text contract. Accepted tradeoff: the same text feeds the classifier, so a host name with a destructive word can over-classify (bites only `guarded`; `RELAY_SHELL_POLICY_ALLOW` is the escape hatch) | `BACKLOG.md` (2026-06-12) |
| TOOL-1 + TOOL-3 (P3) | gitleaks scan (`.gitleaks.toml` allowlists five rules, each scoped to the synthetic fixtures in `tests/*.py`, A14-D12; `.github/workflows/gitleaks.yml` on push, PR and daily), PRs #89/#90; also closes the P1-2 gate from `audit/2026-06-01-engagement.md` §7.2 | `BACKLOG.md` (2026-06-12) |
| SEC-2 (P3) | `dependency-review` runs with no checkout and no persisted token (PR #91) | `BACKLOG.md` (2026-06-12) |
| F-G2 | Branch protection on `main` resolved 2026-06-12 via the `main-protection` ruleset, including `required_signatures` (closing P2-3) and the four checks required at that time. *Historical row*: the current required-check set (ci-success plus the checks it names) is the 2026-10-20 ruleset observation in [Release CodeQL disposition and merge enforcement](#release-codeql-disposition-and-merge-enforcement); re-verify it with `GET /repos/rmednitzer/relay-shell/rules/branches/main` | `BACKLOG.md` |
| 2026-06-21 full pass | SEC-3, TOOL-4, SEC-4, SEC-6, SEC-7, SEC-8, CI-1, CI-2 closed. **SEC-5** (`/metrics` auth) accepted as designed by operator decision (default `127.0.0.1` plus the Caddy firewall). Info-only CI-3 / DOC-5 remain | `BACKLOG.md` (2026-06-21); `audit/2026-06-21-engagement.md` |
| 2026-06-21 adversarial pass | RED-1 and AUTH-1 (HIGH), POL-1 and RED-2 (MED), DOC-1, DOC-2 closed in the engagement PR (`PATTERNS_VERSION` 5 → 6); the MEDIUM/LOW deferrals (AUTH-2, SSH-1/2/3, SSRF-1, RED-3/4/5, CFG-1, OBS-1, DEP-1/2, EDGE-1/2) closed in follow-ups. No P0/critical, no remote unauthenticated RCE, no auth bypass without a secret | `BACKLOG.md` (2026-06-21 adversarial); `audit/2026-06-21-adversarial-engagement.md` |

---

## 8. Documentation conventions

The per-file cross-checks that keep the Markdown consistent with the code. Label
numbers (8.9, 8.12a, 8.18, 8.20, 8.21, 8.23) are kept because ADRs and the changelog
cite them.

- **Capability tables.** The tool set in `README.md`, `docs/tools.md`, the server
  `_INSTRUCTIONS` and `tests/test_server.py::_EXPECTED` must agree (pinned by tests).
  Each tool's default-tier note must match `policy.py`; each "Tests:" line must name a
  file under `tests/`. The README status line must name the real version, qualified
  Python minors, transports and MCP SDK range. Dated validation evidence belongs
  in ADR 0005 and the frozen engagement reports, not an undated status claim.
- **Settings.** An added or removed `RELAY_SHELL_*` setting changes `Settings`,
  `.env.example` and `docs/deployment.md` together; `auth_*` settings also change
  `docs/auth.md` and `SECURITY.md`. The OAuth state files are `clients.json`,
  `approvals.json`, `codes.json`, `tokens.json`; list all four wherever state is described.
- **`SECURITY.md`.** Refresh the supported-versions table each release.
- **`CHANGELOG.md`.** Keep-a-Changelog; one block per category per release; cut
  `[Unreleased]` at release time.
- **8.9 ADR 0001 pin movement.** When `mcp` or `asyncssh` is bumped, add a one-line
  Consequences entry to ADR 0001 and sync the README compatibility matrix and
  `docs/architecture.md`.
- **8.12a ADR 0005 validation record.** Append a dated outcome paragraph and findings
  table per validation pass (file + line of each drift, the resolving PR); never overwrite
  an earlier date; refresh the ADR index subject.
- **8.18 ADR index.** `docs/adr/README.md` lists every ADR (number, title, status, date,
  one-line subject) and the next free number; a superseded ADR carries a `Superseded by`
  line.
- **8.20 Engagement packs.** `audit/<date>-engagement.md` is a frozen point-in-time
  record: never retro-edit a landed pack; add a new one per engagement; every fixed
  finding names its closing PR; findings left open reappear in the next pack. The one
  exception is a privacy redaction (names or details of private systems), marked in
  the pack with its date; findings, dispositions and evidence stay as they were.
- **8.21 `BACKLOG.md`.** The register of audit-pass deferrals. Add a row per deferred
  finding; close rows by naming the PR, never delete them. Ongoing queue items live in
  §7 here.
- **8.23 Docs site.** MkDocs Material from `docs/`, configured by `mkdocs.yml` (the `nav:`
  is the single navigation source; add a new guide to `nav:` and `docs/index.md`),
  published by `.github/workflows/docs.yml` with `mkdocs build --strict`. Pages uses
  the "GitHub Actions" source (the legacy `docs/_config.yml` was removed on 2026-10-14).
  Preview with `pip install -r requirements-docs.txt && mkdocs serve`.
- **Mirrored checklists.** If §3.1 or §3.3 of this runbook changes, mirror it in
  `CONTRIBUTING.md` and `.github/PULL_REQUEST_TEMPLATE.md`. The local loop in
  `CONTRIBUTING.md` must match §4.1.

---

## 9. Appendix - useful one-liners

```bash
# Full local quality gate, exit non-zero on any failure:
ruff check . && ruff format --check . && mypy && pytest -q

# Tool list as registered, sorted:
python -c "import asyncio; from relay_shell.config import Settings; \
  from relay_shell.server import build_server; \
  m = build_server(Settings(audit_path='/tmp/a.jsonl')); \
  print(*sorted(t.name for t in asyncio.run(m.list_tools())), sep='\n')"

# Audit-record schema (keys present in the first record of a JSONL file):
jq -c 'keys' /var/log/relay-shell/audit.jsonl | head -1

# Effective settings as parsed (run with the same env the service uses):
python -c "from relay_shell.config import get_settings; \
  import json; print(json.dumps(get_settings().model_dump(), indent=2))"

# Show every tool's audited args shape on a dry run:
grep -nE '"(args|tool)":' /var/log/relay-shell/audit.jsonl | head -20

# Validate the Caddyfile in place (requires Caddy installed):
RELAY_SHELL_EDGE_DOMAIN=example.test RELAY_SHELL_EDGE_ACME_EMAIL=x@x \
  caddy validate --config deploy/Caddyfile --adapter caddyfile

# Re-render the parameterized Caddyfile (dry run, no install):
RELAY_SHELL_EDGE_DOMAIN=example.test RELAY_SHELL_EDGE_ACME_EMAIL=x@x \
  RELAY_SHELL_EDGE_DRY_RUN=1 sudo -E deploy/install-edge.sh
```

## 10. OAuth resource binding migration

Bearer/resource validation is enabled explicitly. New authorization codes, access tokens and refresh tokens preserve the configured resource; code/refresh exchange uses the stored grant, never caller-supplied scopes or audience. The token endpoint also rejects explicit foreign or duplicate resource parameters, because the SDK token handler does not pass that field to the provider. Missing request parameters select this server's sole configured resource; missing stored bindings fail closed.

`RELAY_SHELL_AUTH_RESOURCE_URL` can name a separate public MCP resource. Empty preserves the existing issuer-based resource identifier so discovery identifiers do not silently change during upgrade. New deployments should set the exact public MCP endpoint. There is no automatic grandfathering or timed fail-open mode.

Existing local opaque grants are reauthorized: a grant without a stored resource binding fails closed, and a client signs in again. The offline rebind script (`scripts/bind-legacy-oauth.py`) was removed on 2026-10-14 (A14-A5): it could not bind records once the current version had started, because tokens are hashed and the `token` field is dropped, and the migration window it served is over. The last version that shipped it is in the git history. Never upload token stores or backups to source control.

Deploy from an independently supervised transaction with the previous complete runtime retained and an automatic rollback deadline. Synthetic registration/PKCE/refresh/wrong-resource tests precede cutover; verify an actual existing connector afterwards before cancelling rollback. A rollback selects the prior runtime but must not restore token-store snapshots over newer grants or audit records. Additive resource fields are ignored by the previous runtime. Do not change issuer/resource identifiers at the same time as this migration.


## Locked installation and recovery (2026-10-20)

The installer selects the existing venv interpreter, or system Python for a new
installation, probes a service-owned interpreter only as the service account,
and requires its qualified runtime lock before account/environment
changes. It builds the wheel as the service account in a disposable venv using
hash-locked build tools. Only the matching runtime closure and built wheel enter
the service venv; no pip upgrade, dependency resolution or source-build fallback
is implicit. The owned temporary builder is removed on exit. The service is not
started by installation. Interpreter/profile mismatch or absent wheels fail.

The installation remains an in-place operator procedure, not an atomic deployment.
The later failure/interruption recovery decisions in
[ADR 0014](adr/0014-seccomp-launch-and-install-recovery.md) supersede manual-only
recovery: with the service stopped, the installer snapshots managed targets and
restores them on ordinary failure or handled termination. An unresolved pending
transaction blocks new installation; use the validated `deploy/install.sh --recover`
procedure in [Deployment §11d](deployment.md#11d-recovery-after-an-interrupted-installer).
Do not bypass the pending record. Preserve the complete runtime and state recovery
set before an upgrade; OAuth/SSH/audit state is outside installer rollback, and
live-host recovery remains separately qualified. These procedures do not authorize
a service deployment.
Existing package compatibility ranges remain available to library consumers;
this installer claims only the explicitly qualified locked profiles.

Current release builds use the tagged complete development profile, constrained
against the independently selected workflow build-tool lock. Disagreement fails
rather than silently replacing hashed build tools. SBOM creation builds in a
separate locked builder and inventories only the complete runtime environment.
Historical signed tags predating profiles retain their documented direct-constraint
fallback; their old evidence is not relabeled as fully locked. A future backfill
with incompatible historical/current tooling requires explicit review.

Losses at this boundary include executing unreviewed dependency bytes and losing
a usable runtime during replacement. Unsafe actions are selecting the wrong
interpreter closure, bypassing hash/wheel checks, mixing build tools into runtime,
or restarting after partial installation. Constraints are explicit profile
selection before mutations, hashed binary-only dependency installation, separate
builder/tool environments and operator-controlled recovery before activation.
The scope remains package preparation; transport authority, audit and no-sandbox
runtime posture are unchanged. CI covers profile installation, packaging and
preflight refusal; operational restore acceptance remains deployment-specific.


### Release preparation and recovery rehearsal

`release-rehearsal` runs on PRs and main with a read-only token, without shared
caches, signing or publishing rights. `scripts/rehearse_release.py` archives the
committed source into a disposable directory and executes the named release
install/build/distribution-check and SBOM preparation/generation shell steps
verbatim. It uses Python 3.14 and the same workflow-revision tooling locks.
The release workflow keeps Hypothesis storage under the runner temporary directory
so its pre-build test run cannot add generated caches to the source distribution.
The normal two-profile Ubuntu/Python CI matrix runs the full test suite; the rehearsal does
not run it again. Package and actual installer/recovery rehearsals run on both
Ubuntu 24.04 and 26.04, using each host's native Python for the installed runtime. Its receipt binds source, interpreter, distribution/SBOM hashes
and the restoration results. Workflow artifacts retain the receipt and outputs.

To repeat without publishing, from a committed checkout with the hashed development
profile installed, run:

```bash
python scripts/rehearse_release.py --output /tmp/relay-release-rehearsal-result
```

Choose a new output directory. The rehearsal snapshots the complete runtime venv,
removes MCP to model partial dependency replacement, requires dependency failure,
and restores the snapshot at the original absolute path. It checks every saved
file and symlink before verifying dependencies and importing the server. Venvs
are not generally relocatable. This establishes disposable package-environment
recovery only: no service account, systemd activation, configuration, audit state,
live requests, cross-host restore or atomic installer rollback is qualified.
An operator must still preserve and restore deployment-specific state before
activation; failed installation must not be treated as permission to restart.

Release tag admission is exercised independently using ephemeral SSH keys and
local Git remotes. Tests execute the workflow's actual resolver and verifier:
trusted signed main ancestry is accepted; unsigned/lightweight tags, foreign
signers (including a substituted checkout trust file), outside-main commits,
checkout/tag mismatch and multiline output injection are refused. SBOM generation
also refuses a component/tag version mismatch using normalized package versions;
it no longer publishes after merely warning about that identity failure. All generated
keys and tags are synthetic and local; no release tag is created by these tests.

### Release CodeQL disposition and merge enforcement

CodeQL alerts 4, 5 and 6 report `actions/cache-poisoning/poisonable-step` for the
release install, test and build steps after the dynamic release-commit checkout.
The relevant risk includes stealing the runner cache token even when no explicit
cache action is present; disabling pip caching alone is not a sufficient argument.
See [the query's threat model](https://codeql.github.com/codeql-query-help/actions/actions-cache-poisoning-poisonable-step/).

The source admission path restricts dispatch to main, validates one canonical tag,
requires an annotated SSH signature against the independently fetched protected-main
signer file, binds the checked-out commit to that tag and requires main ancestry.
Within the canonical workflow, only the resulting immutable commit reaches the
build job. Real signature and negative-path fixtures test these conditions; they
do not prove that a tag-controlled workflow cannot replace its own verifier.

The independent outer control was observed through the GitHub ruleset API on
2026-10-20: `release-tag-creators` (24913638) actively restricts creation of
`refs/tags/v*` to the repository owner alone (one explicit User bypass actor).
`release-tag-integrity` (24913096) actively refuses updates and deletion of those
tags with no bypass actors. Ordinary repository writers and workflow tokens are
not release-tag creators. Thus tag-push workflow authority depends on the trusted
owner, not on self-validation of arbitrary collaborator-created tags. Main-only
dispatch instead executes the protected-main workflow and admits the selected
release commit through its verifier. These are separate trust arguments. The tag
rules do not themselves enforce main ancestry or a signature, and the fixture
tests do not establish server-side tag-rule rejection. Owner error/compromise or
changes to the outer rules can invalidate the tag-push argument. The owner must
verify the target and canonical workflow before creating a release tag.

The three reports are individually classified as false positives for the claimed
**untrusted revision** path, rather than suppressed by query/path exclusions. This
disposition assumes protected main and its signing and owner-only tag-creation authorities
remain trusted; it does not establish that reviewed code or hashed third-party dependencies
cannot be malicious. Reopen if admission,
protected-main signer custody, owner-only tag creation, tag integrity, dispatch
guards or checkout identity changes. This is a dated settings observation, not
a claim that workflow tests enforce those external rules.

The main ruleset directly requires the two qualified Python checks, gitleaks, pip-audit,
dependency review, both CodeQL jobs and release-rehearsal alongside ci-success. Checks are bound to
the GitHub Actions app with strict freshness; no bypass actor is configured.
The aggregate remains a convenience, not the authority for which dependencies are
required. Its `REQUIRED_CHECKS` list in `.github/workflows/ci-gate.yml` differs from
the ruleset's direct list in two deliberate ways (pinned by `tests/test_ci_gate.py`):
it also names `Build (MkDocs Material)`, which the ruleset requires only through
ci-success; and it omits `release-rehearsal`, which the ruleset requires directly,
so the aggregate's 25-minute polling deadline does not depend on the slowest
installer rehearsal. Change either list only together with this paragraph. This prevents an aggregate-only edit from removing required coverage;
it does not make PR-edited workflows immutable or establish independent human
review. Zero required approvals and CODEOWNERS enforcement remain separate policy
choices. Restore settings only from a reviewed prior ruleset, preserving required
check identity; removing an aggregate is not an equivalent rollback.


### Classifier scan gates (patterns version 17)

Tier-3 matching partitions common rules from delete rules requiring whitespace
followed by a dash/slash, and format rules requiring a colon. Necessary-syntax
gates skip only families that cannot match; the complete regex is assembled from
the same sources and retained as a differential-test reference. Privilege-context
parsing runs only when the original text contains a privilege keyword. Reader
replacement removes whole command segments and cannot introduce such a keyword.
No command text is truncated, no flags are normalized and no policy mode, denial,
confirmation or audit behavior changes. Keep the existing absolute timing limits
and run the complete test suite plus fuzz tests when modifying these gates.

ASCII-only inputs also use equivalent ASCII regex variants for common Tier-3
and Tier-2 scans. Inputs containing any non-ASCII character retain the original
Unicode regexes; replacing a published table disables its optimized variant.
Differential tests cover both paths.

### Control planes, HTTP APIs and hidden code (patterns version 18)

ADR 0022 added Tier-3 and Tier-2 rules for cloud and platform CLIs (by verb), `kubectl
delete` of namespaces, volumes, CRDs and nodes, and HTTP methods, and an opaque floor
(`RELAY_SHELL_POLICY_OPAQUE_TIER`, default 2) for commands whose effect the text does not
show. `patterns.OPAQUE_PATTERNS` names those forms; each has a literal gate in
`patterns.opaque_matches` so that an input without the gate token skips its
command-position scan. Scripts and local programs come from `binding.code_references`
(the ADR 0020 parser, limited to the first 64 KiB of the command); `binding.read_scripts`
reads the local ones for the classifier.

When adding a form:

- Put the new reason in `OPAQUE_PATTERNS` with a gate in `_OPAQUE_GATES`.
- Add a positive and a near-miss case to `tests/test_classifier_v18.py`
  (`test_hidden_code_is_named`, `test_visible_commands_have_no_opaque_reason`).
- Add a repeated unit to `test_new_patterns_stay_linear`.

A new control-plane CLI goes in `_CONTROL_PLANE_CLIS`. Check that its read verbs stay
Tier 1 (`test_reading_commands_stay_tier1`).

### Command position and read stops (patterns version 19)

`patterns._CMD` defines where a command runs; every command-position rule, the new
privilege names and the opaque patterns share it. An assignment word before a command
(`patterns._ASSIGN`) is taken possessively and may hold at most four separator characters:
an unbounded value made every separator in a long word rescan it (quadratic). Keep any new
start or wrapper alternative bounded the same way, and add a repeated unit to
`tests/test_classifier_v19.py::test_new_rules_stay_linear`. The HTTP and `rm` rules
match anywhere on purpose (an HTTP client runs under more wrappers than `_CMD` lists);
do not anchor them. A classifier change must not lower a tier version 18 gave, except
for a read listed in `_LOWERED_ON_PURPOSE` in
`test_no_tier_is_lower_than_v18_except_the_listed_reads`.
For control-plane CLIs, `_CP_READ` lists the read subcommands that end the verb search and
`_CP_NAMED` the options whose value is a name; a word that is also a service or group name
(`logs`, `search`) must not be a read stop.

### Audit descriptor validation (v0.5.2)

Audit-tail reads (plain and gzip) and chain-verification opens use the same
regular-descriptor validation. This also prevents a regular-to-FIFO replacement
from blocking between a path check and the actual read. Invalid paths and an
unavailable home directory degrade initialization through the existing fallback.
