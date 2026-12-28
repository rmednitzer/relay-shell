"""Compiled, version-pinned regex tables for the redaction and policy layers.

The tables are shared by :mod:`relay_shell.redaction` and :mod:`relay_shell.policy`.

The main pattern families are:

* :data:`REDACTION_PREFIX_PATTERNS` - structure-preserving redactions: keep
  the non-secret prefix, replace the value with :data:`REDACTION_PLACEHOLDER`.
* :data:`REDACTION_PATTERNS` - whole-match redactions: the entire match
  collapses to :data:`REDACTION_PLACEHOLDER`.
* :data:`COMMAND_SCOPED_PREFIX_PATTERNS` and :data:`POSITIONAL_COMMAND` -
  rules whose meaning depends on the program and argument position.
* :data:`TIER2_PATTERN`, :data:`TIER3_PATTERN`, :data:`PRIV_ESC_PATTERN` -
  tier-classification heuristics consumed by :func:`relay_shell.policy.classify`.

:data:`MYSQL_FAMILY_CLI_PATTERN` gates :data:`MYSQL_COMPACT_PASSWORD_PATTERN`
(``-p<value>`` short-form passwords) to argument strings that contain a MySQL
CLI. :data:`URL_CREDS_PATTERN` handles ``://user:pass@host`` URL embeddings.

:data:`PATTERNS_VERSION` is a monotonic counter. Bump it on any semantic
change to a pattern (added, widened, narrowed, or removed); audit consumers
read it to detect a change in the classification or redaction surface.
"""

from __future__ import annotations

import re

__all__ = [
    "CHPASSWD_COMMAND",
    "CHPASSWD_RECORD",
    "CHPASSWD_REDIRECT",
    "COMMAND_SCOPED_PREFIX_PATTERNS",
    "CURL_COOKIE_OPTION",
    "CURL_VALUE_OPTION",
    "HTPASSWD_OPTION",
    "MYSQL_COMPACT_PASSWORD_PATTERN",
    "MYSQL_FAMILY_CLI_PATTERN",
    "OPAQUE_PATTERNS",
    "PASSWORD_PIPE",
    "PATTERNS_VERSION",
    "POSITIONAL_COMMAND",
    "PRIV_ESC_EVAL_HINT",
    "PRIV_ESC_PATTERN",
    "PRIV_ESC_READER_SEGMENT",
    "REDACTION_PATTERNS",
    "REDACTION_PLACEHOLDER",
    "REDACTION_PREFIX_PATTERNS",
    "SECRET_PROMPT_PATTERN",
    "SHELL_COMMAND_STRING",
    "SUDO_STDIN_COMMAND",
    "TIER2_PATTERN",
    "TIER3_PATTERN",
    "URL_CREDS_PATTERN",
    "URL_TOKEN_USERINFO_PATTERN",
    "matches_tier2",
    "matches_tier3",
    "opaque_matches",
]

# Bump on any semantic change to a pattern (added / widened / narrowed /
# removed). v1: initial extraction from redaction.py + policy.py.
# v2: Authorization-header value widened to handle three shapes (bare
#     HTTP, quoted CLI flag, JSON dict literal) and to consume past the
#     first comma so AWS SigV4 / Digest challenge-response schemes do
#     not leak the trailing Signature/response field.
# v3: Authorization-header bare form no longer consumes arbitrary shell
#     control operators; this preserves audit fidelity for command-style
#     input while keeping quoted/JSON and comma-separated auth schemes.
# v4: REDACTION_PATTERNS gained the common structurally-anchored provider
#     secret shapes that the prefix patterns miss when a secret arrives
#     bare (in a JSON body, a log line, or a flag not in the CLI list):
#     Google API key (AIza), Google OAuth access token (ya29.), Stripe
#     secret/restricted keys (sk_/rk_ live/test/prod), GitLab PAT
#     (glpat-), npm token (npm_), PyPI upload token (pypi-AgE...), and
#     JWTs (ey<hdr>.ey<payload>.<sig>). The OpenAI `sk-` shape was
#     widened to also cover the project/service prefixes
#     (sk-proj-/sk-svcacct-/sk-admin-, with URL-safe tails). Anchors track
#     the canonical secret-scanning rulesets (gitleaks / GitHub secret
#     scanning); every body runs unbounded from its length floor and admits
#     the token's full alphabet (ya29 dots, OpenAI URL-safe separators) so a
#     match always collapses the *whole* token rather than leaving a tail.
# v5: REDACTION_PATTERNS gained Anthropic API keys (`sk-ant-...`) and
#     HuggingFace user access tokens (`hf_...`) — both high-likelihood in an
#     AI-infrastructure tool's command arguments and previously uncovered (the
#     `sk-ant-` hyphens break the bare `sk-<alnum>` run; `hf_` had no rule).
#     Whole-match collapses anchored on prefix + length floor like the rest
#     (audit pass 2026-06-21, SEC-4).
# v6: adversarial-audit fixes (2026-06-21 red-team pass).
#     - The `key=value` redaction prefix no longer requires a leading `\b`:
#       in compound names (`DB_PASSWORD=`, `APP_SECRET=`, `API_TOKEN=`) the
#       keyword is preceded by `_` (a word char) so `\b` never fired and the
#       value leaked to the audit log (RED-1). The trailing `\s*[:=]\s*\S+`
#       still gates it to assignment shapes, so removing `\b` does not
#       over-match plain words.
#     - TIER2/TIER3 classification anchors switched from `\b` to `(?<![\w])`
#       so the alternatives that start with a non-word char (`>`/`/`/`:` —
#       device-write redirects, `>/etc/`, the fork bomb) actually fire instead
#       of being dead code (POL-1).
#     - The PEM block matcher's `.*?` is now length-bounded to stop O(n²)
#       backtracking on many unterminated BEGIN markers (ReDoS on the audit
#       path, RED-2).
# v7: redaction coverage additions (2026-06-21 adversarial follow-up, RED-3).
#     New structure-preserving prefixes: AWS `*_SECRET_ACCESS_KEY=` (the
#     keyword is mid-name, so the generic `secret=` rule never fired —
#     anchored on the full `secret_access_key` phrase for FP control); Azure
#     connection-string `AccountKey=` / `SharedAccessKey=`; and Azure SAS
#     `?…&sig=<urlencoded>`. New whole-match: Slack incoming-webhook URLs
#     (`https://hooks.slack.com/services/T…/B…/…`; distinct from the `xox*`
#     token rule). GCP service-account creds need no new rule — their only
#     secret is the `private_key` PEM block, already collapsed by the PEM rule
#     above (it matches a JSON-embedded block with escaped `\n` too).
# v8: 2026-07-15 adversarial pass. RED-6: the generic keyword rule and the AWS
#     `secret_access_key` rule gained a quote-tolerant separator (`["']?` each
#     side) + a quoted-value terminator, so the JSON-quoted-key shape
#     (`"password": "x"`, `"AWS_SECRET_ACCESS_KEY": "x"`) is redacted — it was
#     leaking verbatim to the audit log (only the Authorization rule had been
#     quote-tolerant). Unquoted cases stay byte-identical (the `\S+` fallback).
#     RED-7: TIER3_PATTERN gained a long-option `rm` alternative
#     (`rm --recursive|--force|--no-preserve-root`); the short-flag-only
#     alternatives under-classified `rm --force` below Tier 3.
# v9: 2026-07-15 redaction review. RED-8: the CLI-flag rule's quoted-value
#     branches (`--password="..."` / `'...'`) required a closing quote and were
#     length-unbounded, so a quoted secret longer than the redaction scan window
#     (`_scrub_str`'s `max_len + 16 KiB`) lost its closing quote to truncation:
#     the quoted branch could not match and the greedy bare fallback stopped at
#     the first internal space, leaking the value's tail into the length-bounded
#     audit record (a P1 scan-window regression; full-string redaction still
#     caught it). Added unterminated-quote fallback branches that consume to
#     end-of-line, so a truncated/malformed quoted value still collapses whole.
#     Well-formed quoted values are byte-identical (the terminated branch is
#     tried first).
# v10: 2026-07-15 Windows/PowerShell-7 support (ADR 0011, WIN-1). TIER3_PATTERN /
#      TIER2_PATTERN / PRIV_ESC_PATTERN gained Windows + pwsh alternatives so
#      destructive PowerShell cmdlets and cmd.exe verbs on a Windows OpenSSH
#      target classify at the right tier instead of falling through to Tier 1
#      (which escaped `guarded`/`readonly` mode and the ADR 0009 broker). Pure
#      additions — POSIX matching is byte-identical; the bounded-gap rules
#      (`Remove-Item … -Recurse`, `del … /s`, `format … C:`) mirror the RED-7
#      `{0,N}?` ReDoS ceiling. Classification stays heuristic: PowerShell
#      parameter abbreviation / aliases / pipeline-delete forms can still evade
#      it (documented in ADR 0011), so the deny list + modes remain the hard
#      controls.
# v11: 2026-07-15 Windows/pwsh redaction (ADR 0011 increment C, WIN-1). Added
#      `credential` to the generic keyword rule and the CLI-flag rule (covers
#      `-Credential x`, `credential=x`, `"credential":"x"`), and a dedicated
#      `ConvertTo-SecureString` rule that redacts an inline plaintext operand
#      (`ConvertTo-SecureString 'P@ss' -AsPlainText -Force`) while leaving a
#      `$var` handle or a bare switch untouched. Keeps existing keyword behavior
#      byte-identical (pure additions).
# v12: 2026-10-04 audit pass, redaction gaps (M1; every case reproduced against
#      v11). (a) a quoted keyword value with spaces (`PASSWORD="a b c"`,
#      `{"password": "a b c"}`) leaked every word after the first: a quote-aware
#      rule now consumes to the matching closing quote. (b) the CLI-flag rule only
#      matched a bare keyword, so `--client-secret V`, `--access-token V`,
#      `--auth-token V`, `--passphrase V`, `--secret-access-key V` leaked when
#      space-separated: the flag name may now carry a hyphenated prefix and ends in
#      the keyword (`--token-url`, `--password-stdin` and `--no-password` are still
#      not secrets). (c) new command-scoped rules for `curl -u user:pass`,
#      `sshpass -p`, `docker login -p` and `openssl -pass pass:`. (d) a URL
#      password containing `@` leaked its tail; the credential run now extends to
#      the last `@` before the path. Pure additions or widenings of redaction;
#      tier classification is unchanged. (e) SECRET_PROMPT_PATTERN lets the session
#      layer withhold input typed at a password prompt from the audit record.
# v13: 2026-10-04 audit pass, tier classification (M2; every case reproduced
#      against v12). Over-classification: read-only commands that merely *named* a
#      destructive word reached Tier 3 (`smartctl -a /dev/sda`, `lsblk /dev/sda`,
#      `fdisk -l`, `git log --grep=reboot`, `journalctl -u shutdown.target`, `echo
#      'reboot required'`, `ip link show | grep down`, `cat /etc/passwd | head`),
#      which refused them in guarded/readonly and forced a confirm round trip under
#      the Tier-3 broker. The bare `/dev/sd[a-z]` rule is gone (writes to a block
#      device are still caught via `of=`, `>` and `tee`, now for nvme/vd/xvd/mmcblk
#      too); `reboot|shutdown|halt|poweroff`, `init 0|6` and `passwd <arg>` match
#      only in command position (`_CMD`); `ip link` needs `set ... down`; the
#      partitioners exempt their listing flags. Under-classification: `curl|wget ...
#      | sh` and friends (Tier 2); `find -delete` / `-exec rm`, `zpool|zfs destroy`,
#      `lvremove|vgremove|pvremove`, `blkdiscard`, `parted`, `mdadm --stop`,
#      `cryptsetup luksFormat|erase`, `nvme format`, `terraform|tofu|pulumi destroy`,
#      `systemctl reboot|poweroff`, `git push -f`, a write to /proc/sysrq-trigger
#      (Tier 3); `kill -9`, `pkill`, `killall`, `truncate`, `docker|podman system|
#      volume|image|container|network prune|rm`, `terraform|tofu apply`, `git clean
#      -f`, `setenforce` (Tier 2). Classification stays heuristic (ADR 0003).
# v15: 2026-10-14 audit follow-up (A14-C3b; reproduced against v14). An unquoted
#      redaction value ran on past a shell control operator, so a destructive command
#      glued to a keyword assignment vanished from the audit record
#      (`token=a;rm -rf /srv` was recorded as `token=[REDACTED] -rf /srv`). The
#      keyword, AWS, CLI-flag, `ConvertTo-SecureString`, `curl -u`, `sshpass`,
#      `docker login`, `openssl -pass` and MySQL compact `-p` values now stop at an
#      unquoted `;`, `&`, `&&`, `|` or `||` and keep an escaped one; a keyword value
#      closed by a quote with no whitespace between (`echo 'DB_PASSWORD=ab;cd'`) is
#      still consumed whole. Behaviour without those characters is unchanged.
#      Accepted limit: an unquoted secret that really contains one of them is cut at
#      the first, leaving its tail visible (an unquoted `;` cannot be part of a shell
#      word, and a quoted secret is handled by the quote-aware rules).
# v16: 2026-10-14 audit follow-up (A14-C8b redaction, A14-C9 classification; every case
#      reproduced against v15). Redaction: `password := X` and `password => X` (the
#      separator ate only the `:`/`=` and left the value), an unterminated PEM private-key
#      block (header plus base64 body now collapses to the end of the key material),
#      `https://TOKEN@host` user-info without a colon (web schemes, 12+ characters), and
#      secret flags of `aws configure set`, `redis-cli -a/--pass`, `unzip|zip -P` and
#      `ldap* -w`. Classification: Tier 3 for `redis-cli FLUSHALL|FLUSHDB`; Tier 2 for
#      `systemctl start|enable|reload|...` (with global flags), `useradd`/`usermod`/
#      `groupadd`/..., `iptables -A/-I/-D/...`, `nft add/delete/...`, `firewall-cmd
#      --add/--permanent/...`, `kubectl exec|drain|cordon|patch|edit|create|...` (after
#      global flags), `redis-cli shutdown|config set`, `docker-compose`, and writes by
#      `>`/`>>`/`tee` to `~/.ssh/`, `authorized_keys`, shell rc files, `sudoers`, /root,
#      /boot, /usr, /bin, /sbin, /lib*, /opt, /srv, /sys, /var/{spool,lib,www}. Under-
#      classification closed: `rm \<newline>-rf` (line continuations are removed first),
#      `sudo -u root reboot`, `nice -n 10 reboot`, `timeout 5 reboot` (wrappers with
#      arguments). Over-classification closed: `crontab -l`, `docker compose ps|logs|...`
#      and `grep sudo /var/log/auth.log` / `man sudo` / `echo sudo` (a privilege wrapper
#      named by a read-only command is data). Classification stays heuristic (ADR 0003).
# v17: equivalent Tier-3 rule partitioning with necessary-syntax gates.
# v18: control planes, HTTP APIs and hidden code (ADR 0022; every case reproduced against
#      v17, where each was Tier 1). Tier 3: a delete-family verb (`delete`, `destroy`,
#      `terminate`, `purge`, `drop`, `uninstall`, `deregister`, `deprovision`,
#      `decommission`, `wipe`, `remove`, `rm`, `rb`, alone or as a `delete-...` prefix)
#      after a cloud / platform CLI in command position (aws, gcloud, gsutil, az, oci,
#      doctl, hcloud, linode-cli, scw, ibmcloud, openstack, eksctl, fly, flyctl, heroku,
#      vercel, netlify, firebase, supabase, wrangler, gh, glab, vault, consul, nomad, helm);
#      `kubectl delete` of namespaces, volumes, CRDs or nodes, or with `--all`/`-A`;
#      `dropDatabase(` and `drop schema`; an HTTP DELETE by curl, xh, httpie, wget, `gh
#      api` or `Invoke-RestMethod`/`Invoke-WebRequest`. Tier 2: a create/update-family
#      verb after the same CLIs, `helm install|upgrade|rollback`, and an HTTP POST, PUT or
#      PATCH (a method flag, or curl's data / form / upload flags, wget's post / body
#      flags, `gh api` field flags). New OPAQUE_PATTERNS name commands whose effect the
#      text does not show (eval, a command name built from an expansion, a program read
#      from a pipe or process substitution, inline code of a non-shell interpreter, a
#      here-document program); the policy raises those to RELAY_SHELL_POLICY_OPAQUE_TIER.
# v19: redaction never hides shell structure (AU-1, CF-1; every case reproduced against
#      v18). The bare `Authorization:` value ran to the end of the line through `;`, `&`,
#      `|`, `>`, `$(`, a backtick, a tab and `)`, so `curl -H Authorization:x http://h/;rm
#      -rf /srv` was recorded (and shown in a signed challenge) as `curl -H
#      Authorization:[REDACTED]`; the other bare values stopped at `;&|` only, so
#      `token=x>/etc/passwd` and `token=x$(rm -rf /srv)` hid the redirect and the
#      substitution; and the PEM rule accepted any text between BEGIN and END markers. Every
#      bare value is now a shell word that ends at an unquoted `;` `&` `|` `<` `>` `(` `)`,
#      backtick, `$(`, whitespace or newline; the PEM body must be PEM-shaped (base64,
#      whitespace, header lines). `redaction.redact` also lexes the text and cuts any
#      redacted span at the first character that is live shell syntax there, so a quoted
#      branch cannot carry a `$(...)` or a following command away. New shapes (AU-6):
#      `*_PASS=`/`pass=`/`"pass":`, `scheme://:PW@host`, `Cookie:`/`Set-Cookie:` headers,
#      `?key=`/`&key=`, `Signature=<64 hex>`, netrc `password`, `nmcli ... password|psk`,
#      `smbclient -U user%PW`, `openssl -k|-K`, `ssh-keygen -N|-P`, `keytool -storepass|-keypass`,
#      `az login -p`, Vault `hvs.`/`hvb.`/`hvr.` tokens and Discord webhook URLs.
# v19: 0.6.0 pre-release audit, classification (every case reproduced against v18).
#      Linear: an assignment word before a command (`;a=;a=...`) no longer makes the
#      command-position rules quadratic. Tier 3: `rm` with r/R/f after another flag
#      (`rm -v -rf`, `rm --verbose -r`, `rm -vr`); `terraform|tofu apply -destroy`, `state
#      rm`, `workspace delete`; `pulumi stack rm`, `state delete`; `rsync --delete*`;
#      `DELETE FROM` / `TRUNCATE` through a SQL client or at a statement start; mongo
#      `.drop()` / `.deleteMany()` / ...; `git push --delete|-d|:ref`. Tier 2: `git branch
#      -D|-d`, `git stash clear|drop`, `git checkout -- / -f / .`, `git switch -f`, `git
#      restore` (not `--staged` alone), `chmod MODE -R`, `ufw reset|delete|insert|...`, `gh
#      pr checkout --force`. Privilege: `su`, `run0`, `runuser`, `machinectl shell` in
#      command position. Command position also after `su -c '...'`, `runuser`, `run0`,
#      `pkexec`, `ssh host`, `kubectl exec ... --`, `docker|podman exec ctr`, `watch`,
#      `nsenter`, `unshare`, `systemd-run`, `strace`, `ltrace`, `parallel`, `chroot DIR`,
#      `flock FILE`, `find -exec`, the keywords `then|do|else|elif|if|while|until|!|{`, and
#      an assignment with a quoted value holding spaces (`A="x y" cmd`). `ssh host` and the
#      container `exec` forms count only where they run themselves: at a command start,
#      after a wrapper, or within the first eight words of a command that is not a reader
#      (`echo ssh host reboot` is data; `firejail ssh host reboot` is not). The `rm`, `git
#      push --delete`, `git branch` and `git checkout` argument scans stop at an unescaped
#      newline; a newline costs no more than `;` (it was one command start twice over).
#      Over-classification closed: a name after a read subcommand of a control-plane CLI
#      (`gh pr view add-login-page`, `helm status uninstall-hook`) or as the value of a name
#      option (`--function-name delete-old`); `gh pr checkout` and `gh repo clone` are
#      local; `| python3 -m json.tool`; `curl -G` with data (not with `--next`/`-:`, which
#      starts another transfer); a `gh api graphql` query.
#      The HTTP rules still match anywhere: quoted text that names an HTTP write
#      (`grep -rn 'curl -X DELETE' docs/`) stays over-classified rather than miss a write
#      run by an unlisted wrapper (`sg -c`, `script -qc`, `firejail`, `busybox`).
# v20: AU-6r. Positional passwords, inline curl cookies and explicit password
# input. Only the displayed arguments change. Command classification is unchanged.
# v21: Interpret curl option arguments before deciding whether a word sets a
# cookie. Keep the destination visible and mask a later inline cookie.
# v22: Line continuations are removed by the shell's lexical rules before the text is
# classified: a comment no longer swallows the next line, and the scripts read for a
# command are joined too. In shell text the redactor takes a value only from the line of its
# keyword, finds an option on a continued line, and does not take the command behind
# `TOKEN=` or a redirect for a value. In text typed into a session a control character (an
# editing key) ends a value. In `env_json` a value ends with its JSON string.
# `${ command; }` of bash 5.3 starts a command like `$(`, here and in the redactor.
# v23: Session prompt detection skips the full range of CSI parameters and collapses
# repeated line breaks in masked input. No tier changes.
# v24: A24-C2. Package operations and state-changing verbs after global options.
# v25: A24-C3. Additional credentials, literal shell strings and direct sudo input.
# v26: A24-C8. Read input to a standalone shell as a script before redaction.
# v27: A24-C7. Also classify nested command strings and PowerShell continuations.
# v28: A24-C9. Use the shell reader's knowledge of program input for opaque reasons.
# v29: A24-C4. Storage, backup and virtual guest deletion in command position.
# v30: A24-S14 follow-up. Editing keys also end nested quoted values.
PATTERNS_VERSION = "30"

REDACTION_PLACEHOLDER = "[REDACTED]"


# --- Redaction: structure-preserving (keep the prefix, replace the value) ---

# Unquoted secret value (v15). In a shell command line an unquoted `;`, `&&`, `||`, `|`
# or `&` ends the word, so a value that ran on past one (`token=a;rm -rf /srv`) hid the
# next command from the audit record. The value now stops at those characters and keeps
# an escaped one (`ab\;cd`). Exception: a value that is closed by a quote with no
# whitespace in between (`echo 'DB_PASSWORD=ab;cd'`) sits inside a quoted string, where
# the operator is data, so it is still consumed whole. The bounded possessive run keeps
# the lookahead linear. Accepted limit: an unquoted secret that really contains one of
# these characters is cut at the first one and its tail stays visible.
#
# v19: the unquoted alternative is `_WORD`, one shell word: escaped characters, unquoted
# characters other than whitespace, quotes and `; & | < > ( ) ` $(`, and quoted segments.
# It ends where the shell would end the word or start other syntax, so a redirect
# (`token=x>/etc/passwd`), a substitution (`token=x$(rm -rf /srv)`) or a backtick stays in
# the record. Its alternatives start with disjoint characters, so it is linear. A `$(` or
# backtick inside a double-quoted segment is cut off by `redaction.redact`, which lexes the
# text; so is anything the quote-closed alternative takes that is live syntax in context.
# v22: a word has at most eight quoted segments. A match that starts at a closing quote pairs
# the quotes wrongly and runs on over the next words; the redactor cuts it and searches again
# from there, which must not read the rest of the line each time.
_BARE = r"""(?:\\.|\$(?!\()|[^\s"'\\$;&|<>()`])"""
_QUOTED = r"""(?:'[^'\r\n]*'|"(?:\\.|[^"\\\r\n])*")"""
_WORD = rf"(?:{_BARE}|{_QUOTED}){_BARE}*+(?:{_QUOTED}{_BARE}*+){{0,7}}+"
_VALUE_RUN = r"""(?:[^\s"'\r\n]{1,256}+(?=["'])|""" + _WORD + ")"

# Header value (Authorization, Proxy-Authorization, Cookie, Set-Cookie), in three shapes:
#
#   1. Quoted CLI flag    ->  `-H "Authorization: Bearer X"`
#   2. JSON dict literal  ->  `{"Authorization": "Bearer X"}`
#      Both run to the closing quote. When the header name is preceded by a quote (group
#      `hq`) or the value opens with one (group `vq`) the run has no length bound: each
#      such run starts after a quote and stops at the next one, so the runs never overlap
#      and the rule stays linear. With neither, the run is bounded at 4096 characters,
#      which keeps a quote-free line full of `authorization:` prefixes linear; a longer
#      value falls through to 3.
#      The optional `["']?` in the prefix spans the quote-colon-quote transition.
#   3. Bare value         ->  `Authorization: Bearer X`, `curl -H Authorization:X`
#      A word (`_HEADER_TOKEN`: no whitespace, quote, comma or shell syntax), a second word
#      when a space or an opening quote precedes it (the scheme and its credential), then
#      any number of `, word` continuations: AWS Signature v4 and Digest put a secret after
#      a comma. The value ends at anything else, so `Authorization:x http://h/;rm -rf /srv`
#      keeps the URL and the command, and a tab, `$(`, backtick, `)` or redirect is never
#      consumed (v19; before, the value ran to the end of the line). A quoted value whose
#      closing quote lies beyond the redaction scan window lands here too, and still loses
#      its scheme and credential.
_HEADER_TOKEN = r"""(?:\\.|\$(?!\()|[^\s"',\\$;&|<>()`])++"""
_HEADER_QUOTED_BEFORE = r"(?:(?<=[\"'])(?P<hq>)|)"
_HEADER_WORDS = (
    r"(?:(?<=[\s\"'])" + _HEADER_TOKEN + r"(?:[ ]+(?!-)" + _HEADER_TOKEN + r")?"
    r"|(?<![\s\"'])" + _HEADER_TOKEN + r")"
    r"(?:[ ]*,[ ]*" + _HEADER_TOKEN + r")*+"
)
# Shape 3 alone (v22): what is left of shape 1 or 2 where the quote they stop at does not
# close the value, as in `Authorization: Bearer X http://h/ -d 'a=1'`.
HEADER_WORDS = re.compile(_HEADER_WORDS)
_HEADER_VALUE = (
    r"(?:(?(hq)[^\"'\r\n]++(?=[\"'])"
    r"|(?(vq)[^\"'\r\n]++(?=[\"'])|[^\"'\r\n]{1,4096}+(?=[\"'])))"
    r"|" + _HEADER_WORDS + ")"
)

# Share the anchor between quoted, unquoted and JSON assignments. Keep the
# keyword hints in redaction.py in step with this list.
_CREDENTIAL_NAME = (
    r"(?:api[_-]?key|(?:secret|private|access|signing|encryption|master)[_-]?key(?:[_-]?base)?"
    r"|secret|token|password|passwd|pwd|credential|passphrase|aws[_-]?access[_-]?key[_-]?id"
    r"|(?<![A-Za-z0-9])(?:pass|psk|session[_-]?id|client[_-]?assertion))"
)

REDACTION_PREFIX_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # Authorization / Proxy-Authorization header value (see `_HEADER_VALUE`). The
    # trade-off of the comma continuation is that `Authorization: x, otherfield=val`
    # over-scrubs `otherfield=val`: audit-fidelity loss, not a leak.
    (
        re.compile(
            r"(?i)" + _HEADER_QUOTED_BEFORE + r"\b(?P<prefix>(?:proxy-)?authorization"
            r"[\"']?\s*[:=]\s*(?P<vq>[\"'])?)" + _HEADER_VALUE
        ),
        r"\g<prefix>[REDACTED]",
    ),
    # Cookie / Set-Cookie header value (v19): a session cookie is a bearer credential.
    # Colon separator only, so `--cookie=FILE` and `cookie=1` are not headers.
    (
        re.compile(
            r"(?i)" + _HEADER_QUOTED_BEFORE + r"\b(?P<prefix>(?:set-)?cookie"
            r"[\"']?\s*:\s*(?P<vq>[\"'])?)" + _HEADER_VALUE
        ),
        r"\g<prefix>[REDACTED]",
    ),
    # Bearer <token>
    (
        re.compile(r"(?i)\b(?P<prefix>bearer\s+)[A-Za-z0-9._\-]+"),
        r"\g<prefix>[REDACTED]",
    ),
    # Quoted keyword value (v12): `PASSWORD="two words"`, `{"password": "a b c"}`,
    # `PGPASSWORD='a b'`. The generic rule below stops at whitespace and would
    # leak every word after the first. This rule runs first and consumes up to
    # the matching closing quote (escape-aware; the quote is preserved). The
    # body is deliberately NOT length-bounded: a bound would collapse an
    # over-long value to the short placeholder and shift the unconsumed tail
    # into the kept prefix of a truncated audit record (the hazard in the
    # redaction module's P1 note). Its two alternatives are disjoint, so it is
    # linear, and an unterminated or window-truncated value collapses to
    # end-of-line instead of leaking its tail.
    (
        re.compile(
            r"(?i)(?P<prefix>" + _CREDENTIAL_NAME + r"[\"']?\s*(?::=|=>|[:=])\s*(?P<q>[\"']))"
            r"(?:\\.|(?!(?P=q))[^\\\r\n])*"
        ),
        r"\g<prefix>[REDACTED]",
    ),
    # token=... / api[_-]?key=... / password: ... / DB_PASS=... (also the JSON-quoted-key
    # shape `"password": "x"`). The separator tolerates an optional quote on
    # either side (`["']?`), mirroring the Authorization rule, so `"password"`
    # (a `"` between the keyword and the `:`) still anchors (RED-6). The value
    # is `_VALUE_RUN`: a non-space, non-quote run that ends at the closing
    # quote (preserved) in the JSON shape, keeps single-token behaviour for the
    # unquoted `password=x` / `token: x` forms, and stops at an unquoted shell
    # control operator (v15). Linear: the one lookahead is behind a possessive
    # run bounded at 256 characters that never crosses whitespace, unlike a
    # `[^"'\r\n]+(?=["'])` form, which is O(n²) when the prefix recurs across a
    # large quote-free argument (a ReDoS on the sync audit path).
    (
        re.compile(
            r"(?i)(?P<prefix>"
            + _CREDENTIAL_NAME
            + r"[\"']?\s*(?::=|=>|[:=])\s*[\"']?)"
            + _VALUE_RUN
        ),
        r"\g<prefix>[REDACTED]",
    ),
    # AWS secret access key assignment (RED-3). `secret` sits mid-name in
    # `AWS_SECRET_ACCESS_KEY=`, so the generic `secret=` rule never fires.
    # Anchored on the full `secret[_-]?access[_-]?key` phrase so that
    # `SECRET_ACCESS_KEY_PATH=/x` is not over-scrubbed. Quote-tolerant like the
    # generic rule (`"AWS_SECRET_ACCESS_KEY": "x"`, RED-6). The AWS secret has
    # no whole-match fallback, so this rule is its only protection.
    (
        re.compile(
            r"(?i)(?P<prefix>(?:aws[_-]?)?secret[_-]?access[_-]?key"
            r"[\"']?\s*(?::=|=>|[:=])\s*[\"']?)" + _VALUE_RUN
        ),
        r"\g<prefix>[REDACTED]",
    ),
    # Azure connection-string keys (RED-3): `AccountKey=<base64>` (Storage) and
    # `SharedAccessKey=<base64>` (Service Bus / Event Hubs). The value runs to
    # the `;` segment separator (or whitespace/quote), preserving the rest of
    # the connection string.
    (
        re.compile(r"(?i)(?P<prefix>(?:account|sharedaccess)key\s*=\s*)[^;\s\"'&|<>()`$]+"),
        r"\g<prefix>[REDACTED]",
    ),
    # Azure SAS token signature (RED-3): the `sig=` query parameter is the HMAC
    # that authorizes the URL. Anchored on a leading `?`/`&` (so `design=` and
    # `sign=` cannot match) and a 20+ char url-encoded base64 body.
    (
        re.compile(r"(?i)(?P<prefix>[?&]sig=)[A-Za-z0-9%/+]{20,}"),
        r"\g<prefix>[REDACTED]",
    ),
    # A `key=` query parameter (v19): `?key=` / `&key=` is how Google, Maps, YouTube
    # and many other HTTP APIs take an API key. The value is a URL query value; an
    # escaped character is part of it (`abc\!def`), except an escaped `&` or `#`, which
    # still ends the query value.
    (
        re.compile(r"(?i)(?P<prefix>[?&]key=)(?:\\[^\s&#]|[^\s&#\"'\\$;|<>()`])+"),
        r"\g<prefix>[REDACTED]",
    ),
    # The 64-hex request signature of AWS Signature v4 (v19): `Signature=` in an
    # Authorization header, `X-Amz-Signature=` in a presigned URL. A bare header value
    # stops at the `;` of `SignedHeaders=host;x-amz-date`, so the signature after it
    # needs its own rule.
    (
        re.compile(r"(?i)(?P<prefix>\b(?:x-amz-)?signature=)[0-9a-f]{64}\b"),
        r"\g<prefix>[REDACTED]",
    ),
    # CLI-style flags: ``--password value``, ``--token=value``,
    # ``--api-key "two words"``, ``--password top\ secret``. See the
    # docstring of :mod:`relay_shell.redaction` for scope and the reasoning
    # around interactive flags / dash-prefixed values.
    #
    # The leading ``(?<![A-Za-z])`` keeps the dash from binding to the tail of a
    # PowerShell ``Verb-Noun`` cmdlet (``Get-Credential``, ``Get-Secret``), which
    # takes no inline secret and would otherwise over-scrub the *next* token. A
    # real secret flag is preceded by whitespace, start, ``=`` or a quote, never
    # a letter, so the guard does not reduce true redaction (WIN-1 / ADR 0011
    # increment C).
    (
        re.compile(
            r"""(?ix)
            (?P<prefix>
                (?<![A-Za-z])
                --?(?!(?:no|ask|prompt|skip|use|with|show|hide)[-_])
                (?:[A-Za-z0-9]+[-_]){0,6}
                (?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|credentials?
                  |(?:secret|access|signing)[_-]?key|secret[_-]?access[_-]?key
                  |client[_-]?assertion|session[_-]?id|psk|(?<=--)pass
                  |(?:src|dest)?(?:store|key)pass)   # keytool -storepass / -keypass (v19)
                [=\ \t]+
            )
            (?:
                "(?:[^"\\]|\\.)*"        # double-quoted, escape-aware
              | '(?:[^'\\]|\\.)*'        # single-quoted, escape-aware
              | "[^\r\n]*                # RED-8: unterminated double-quote — the
                                        # closing quote is missing (a malformed arg)
                                        # or truncated out of the redaction scan
                                        # window (_scrub_str). Consume to end-of-line
                                        # so a long quoted secret whose close quote
                                        # falls past the window is still collapsed
                                        # instead of leaking its post-space tail.
                                        # Tried only after the terminated branch
                                        # above fails, so well-formed values are
                                        # byte-identical; audit-fidelity-loss (not a
                                        # leak) in the genuinely-unterminated case,
                                        # matching the Authorization rule's tradeoff.
              | '[^\r\n]*                # unterminated single-quote (as above)
              | (?:-(?!-)|(?!--))       # bare value (`_VALUE_RUN`, one shell word
                                        # that stops at shell syntax, v15/v19);
                                        # allow single-dash-prefixed secrets (-abc)
                                        # but still reject the next long option
            """
            + _VALUE_RUN
            + ")",
        ),
        r"\g<prefix>[REDACTED]",
    ),
    # PowerShell inline plaintext via ``ConvertTo-SecureString`` (WIN-1 / ADR
    # 0011 increment C), the canonical pwsh idiom for a secret on the command
    # line:
    #   ConvertTo-SecureString 'P@ss' -AsPlainText -Force
    #   ConvertTo-SecureString -String "P@ss" -AsPlainText
    # The bounded ``(?:-\w+\s+){0,8}?`` skips leading switches (linear, like the
    # RED-7 rules); the operand is a quoted string or a bare token. ``(?![-$])``
    # on the bare branch leaves a switch or a `$var` (an already-encrypted
    # handle) alone, so only an inline literal is collapsed.
    (
        re.compile(
            r"""(?ix)
            (?P<prefix>convertto-securestring\s+(?:-\w+\s+){0,8}?)
            (?:
                "(?:[^"\\]|\\.)*"          # double-quoted secret
              | '(?:[^'\\]|\\.)*'          # single-quoted secret
              | (?![-$])                  # bare literal (not a switch, not a $var)
            """
            + _WORD
            + ")",
        ),
        r"\g<prefix>[REDACTED]",
    ),
)


# Value of a command-scoped secret flag (v16): a terminated quote, else an unterminated
# one consumed to the end of the line (the closing quote is missing or lies beyond the
# redaction scan window, so the remainder is still secret), else a bare word that stops
# at a shell control operator. Same shape as the generic CLI-flag rule.
_SCOPED_VALUE = r"""(?:'[^']*'|"[^"]*"|'[^\r\n]*|"[^\r\n]*|""" + _WORD + ")"

# The password half of `user:PASSWORD` / `user%PASSWORD`: `_WORD` without its quoted
# segments (an opening quote before the user name closes after the password, so a quote
# ends it). An escaped character is one unit, so `abc\!def` and `\!abc` are taken whole.
_PASSWORD_RUN = r"""(?:\\.|\$(?!\()|[^\s"'\\$;&|<>()`])+"""

# Positional credentials (v20). Only recognize a program at a command boundary,
# with simple paths, sudo options and assignments. A mention in an argument
# (e.g. `echo wpa_passphrase ...`) must not hide the words after it.
_BIN = r"(?:[./][\w.+/-]*/)?"
_SUDO_ARG = (
    r"(?:(?:-[ugph]|--user|--group|--prompt)[ \t]++[^\s;&|<>()`]++"
    r"|-(?!-[ \t])[^\s;&|<>()`]++)[ \t]++"
)
_SUDO = _BIN + r"sudo[ \t]++(?:" + _SUDO_ARG + r"){0,8}+(?:--[ \t]++)?+"
# Words behind which a command starts, as in `for h in a b; do curl ...`.
_KEYWORDS = r"(?:(?:do|then|else|elif|if|while|until|time|!|\{)[ \t]++){0,3}+"
_PROGRAM = (
    r"[ \t]*+" + _KEYWORDS + r"(?:" + _SUDO + r")?+(?:(?:env|command)[ \t]++)?+"
    r"(?:\w+=[^\s;&|<>()`]*+[ \t]++){0,6}+" + _BIN
)
POSITIONAL_COMMAND = re.compile(
    r"(?m)(?:^|(?<=[;&|(`]))"
    + _PROGRAM
    + r"(?P<cmd>htpasswd|wpa_passphrase|curl|echo|printf|chpasswd)(?=[ \t<])"
)
HTPASSWD_OPTION = re.compile(r"-[bcniBm25dspDv]*(?:[Cr]\d*)?")
# curl 8.14.1, src/tool_getparam.c, aliases table. Only flags that take
# no value may precede a value-taking flag in a short option cluster.
_CURL_SHORT = r"-[#012346:BGIJLMNORSVZafgijklnpqsv]*"
# --expand- changes how curl evaluates a value, not which word it consumes.
_CURL_LONG = r"--(?:expand-)?"
CURL_COOKIE_OPTION = re.compile(_CURL_LONG + r"cookie(?:=|$)|" + _CURL_SHORT + "b")
# A value that looks like -b is still data. Consume it once or we can
# mask a query URL and miss a later cookie. Keep the ARG_FILE and ARG_STRG
# names together, excluding cookie, which the redactor handles separately.
# This is a static table. Never run a caller-selected curl to discover flags.
CURL_VALUE_OPTION = re.compile(
    _CURL_SHORT
    + r"[ACDEFHKPQTUXYcdehmortuwxyz]|"
    + _CURL_LONG
    + r"(?:abstract-unix-socket|alt-svc|aws-sigv4|cacert|capath|cert|cert-type|ciphers|config|"
    r"connect-timeout|connect-to|continue-at|cookie-jar|create-file-mode|crlfile|curves|data|"
    r"data-ascii|data-binary|data-raw|data-urlencode|delegation|dns-interface|dns-ipv4-addr|"
    r"dns-ipv6-addr|dns-servers|doh-url|dump-header|ech|egd-file|engine|etag-compare|etag-save|"
    r"expect100-timeout|form|form-string|ftp-account|ftp-alternative-to-user|ftp-method|"
    r"ftp-port|ftp-ssl-ccc-mode|happy-eyeballs-timeout-ms|haproxy-clientip|header|help|"
    r"hostpubmd5|hostpubsha256|hsts|interface|ip-tos|ipfs-gateway|json|keepalive-cnt|"
    r"keepalive-time|key|key-type|krb|krb4|libcurl|limit-rate|local-port|login-options|"
    r"mail-auth|mail-from|mail-rcpt|max-filesize|max-redirs|max-time|netrc-file|noproxy|"
    r"oauth2-bearer|output|output-dir|parallel-max|pass|pinnedpubkey|preproxy|proto|"
    r"proto-default|proto-redir|proxy|proxy-cacert|proxy-capath|proxy-cert|proxy-cert-type|"
    r"proxy-ciphers|proxy-crlfile|proxy-header|proxy-key|proxy-key-type|proxy-pass|"
    r"proxy-pinnedpubkey|proxy-service-name|proxy-tls13-ciphers|proxy-tlsauthtype|"
    r"proxy-tlspassword|proxy-tlsuser|proxy-user|proxy1\.0|pubkey|quote|random-file|range|rate|"
    r"referer|request|request-target|resolve|retry|retry-delay|retry-max-time|sasl-authzid|"
    r"service-name|sigalgs|socks4|socks4a|socks5|socks5-gssapi-service|socks5-hostname|"
    r"speed-limit|speed-time|ssl-sessions|stderr|telnet-option|tftp-blksize|time-cond|tls-max|"
    r"tls13-ciphers|tlsauthtype|tlspassword|tlsuser|trace|trace-ascii|trace-config|unix-socket|"
    r"upload-file|upload-flags|url|url-query|user|user-agent|variable|vlan-priority|write-out)"
)
# The pipe must feed sudo in stdin mode or chpasswd. Stop scanning sudo
# options at its command, so `sudo cat -S` is never a password consumer.
PASSWORD_PIPE = re.compile(
    r"\|[ \t]*+(?:"
    + _BIN
    + r"sudo[ \t]++(?:"
    + _SUDO_ARG
    + r"){0,8}?(?:--stdin|-[EHiknPs]*S[EHiknPs]*)(?=[ \t\n;&|]|$)"
    r"|(?:" + _SUDO + r")?+" + _BIN + r"(?P<records>chpasswd)(?=[ \t\n;&|]|$))"
)
# Recognize a single sudo invocation, up to eight common flags before -S.
# A value for -p or -u cannot be the flag itself. A redirect or another
# command may take standard input instead. Keep the here-string separate.
_SUDO_STDIN = (
    r"[ \t]*+" + _BIN + r"sudo[ \t]++"
    rf"(?:(?:(?:-[ugph]|--user|--group|--prompt)[ \t]++{_WORD}"
    r"|-[EHiknPs]+|--non-interactive|--reset-timestamp)[ \t]++){0,8}+"
    rf"(?:--stdin|-[EHiknPs]*S[EHiknPs]*)(?:[ \t]++{_WORD})*+[ \t]*+"
)
SUDO_STDIN_COMMAND = re.compile(_SUDO_STDIN)
# A single shell invocation. Quote removal and a round trip through the
# same quoting must agree before reading the program as a separate script.
SHELL_COMMAND_STRING = re.compile(
    r"[ \t]*+(?:/(?:usr/)?bin/)?(?:ba|da|z|k|mk|a)?sh[ \t]++-[eilnruvx]*c[eilnruvx]*[ \t]++"
    r"""(?P<argument>'[^']*+'|"(?:[^"\\]|\\.)*+")[ \t]*+\n?"""
)
# Direct shell_exec stdin: never generalize user:password to arbitrary
# input. A compound command might feed that input to a different process.
_CHPASSWD_OPTIONS = r"(?:[ \t]++(?:-e|--encrypted|--md5|-m))?+[ \t]*+"
CHPASSWD_COMMAND = re.compile(_PROGRAM + "chpasswd" + _CHPASSWD_OPTIONS)
# A simple here-document delimiter cannot contain a colon. Stop at the first
# non-record line, so the subsequent command stays visible even in a short scan.
CHPASSWD_REDIRECT = re.compile(
    _CHPASSWD_OPTIONS + r"""(?:<<<(?!<)|<<[ \t]*+(['"]?)\w++\1[ \t]*+\n)"""
)
CHPASSWD_RECORD = re.compile(r"(?m)^(?P<prefix>[^:\s;&|<>()`]+:)[^\r\n]+")

# Command-scoped credential flags (v12). Each is anchored on its command with a
# bounded gap, because the flags are overloaded (`-u` is a uid in `docker exec`,
# `-p` a port in `ssh`/`nmap`) and an unscoped rule would over-scrub. They keep
# the non-secret prefix and collapse only the secret; the bounded gaps keep
# every rule linear on adversarial input.
COMMAND_SCOPED_PREFIX_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"(?m)(?P<prefix>(?:^|(?<=[;&|()]))" + _SUDO_STDIN + r"<<<[ \t]*+" + ")" + _SCOPED_VALUE
        ),
        r"\g<prefix>[REDACTED]",
    ),
    # curl / wget / httpie: `-u user:pass`, `--user user:pass`, `--proxy-user ...`.
    # Only the password half is collapsed; the user name is kept. The password is
    # `_PASSWORD_RUN`: a backslash-escaped character is one unit of it (`abc\!def`,
    # `\!abc`), as in `_WORD`, so a password is not cut, or skipped, at a backslash.
    (
        re.compile(
            r"(?i)(?P<prefix>(?<![\w-])(?:curl|wget|xh|httpie)\b[^|;&\n]{0,512}?"
            r"(?<![A-Za-z0-9-])(?:-u|--user|--proxy-user)(?:=|\s+)[\"']?[^\s:\"']+:)"
            + _PASSWORD_RUN
        ),
        r"\g<prefix>[REDACTED]",
    ),
    # sshpass: `sshpass -p SECRET ...` (also quoted, or glued as `-pSECRET`).
    (
        re.compile(
            r"(?i)(?P<prefix>\bsshpass\b[^|;&\n]{0,256}?(?<![A-Za-z0-9-])-p[=\s]*)" + _SCOPED_VALUE
        ),
        r"\g<prefix>[REDACTED]",
    ),
    # docker / podman / nerdctl / buildah / skopeo login: `-p SECRET`
    # (`--password` is already covered by the generic flag rule).
    (
        re.compile(
            r"(?i)(?P<prefix>\b(?:docker|podman|nerdctl|buildah|skopeo)\b[^|;&\n]{0,256}?"
            r"\blogin\b[^|;&\n]{0,256}?(?<![A-Za-z0-9-])-p[=\s]*)" + _SCOPED_VALUE
        ),
        r"\g<prefix>[REDACTED]",
    ),
    # openssl: `-pass pass:SECRET`, `-passin pass:...`, `-passout pass:...`
    # (`env:` / `file:` / `stdin` forms carry no secret and are left alone).
    (
        re.compile(r"(?i)(?P<prefix>(?<![A-Za-z0-9])-pass(?:in|out)?\s+pass:)" + _WORD),
        r"\g<prefix>[REDACTED]",
    ),
    # v16: secret flags of other CLIs, each anchored on its command because the short
    # flags are overloaded (`redis-cli -a` is auth but `-a` means "all" elsewhere,
    # `unzip -p` pipes to stdout, `ldapsearch -W` prompts and takes no value).
    #   aws configure set aws_secret_access_key|aws_session_token VALUE
    (
        re.compile(
            r"(?i)(?P<prefix>\baws\b[^|;&\n]{0,128}?\bconfigure\s+set\s+(?:--\S+\s+\S+\s+){0,3}"
            r"(?:aws_)?(?:secret_access_key|session_token)\s+)" + _SCOPED_VALUE
        ),
        r"\g<prefix>[REDACTED]",
    ),
    #   redis-cli -a PASSWORD / --pass PASSWORD
    (
        re.compile(
            r"(?i)(?P<prefix>\bredis-cli\b[^|;&\n]{0,256}?(?<![A-Za-z0-9-])(?:-a|--pass)[=\s]+)"
            + _SCOPED_VALUE
        ),
        r"\g<prefix>[REDACTED]",
    ),
    #   unzip -P PASSWORD / zip -P PASSWORD (capital P only)
    (
        re.compile(
            r"(?P<prefix>\b(?:unzip|zip)\b[^|;&\n]{0,256}?(?<![A-Za-z0-9-])-P[=\s]*)"
            + _SCOPED_VALUE
        ),
        r"\g<prefix>[REDACTED]",
    ),
    #   ldapsearch / ldapmodify / ... -w PASSWORD (lower-case w only; -W prompts)
    (
        re.compile(
            r"(?P<prefix>\bldap(?:search|modify|add|delete|compare|modrdn|passwd|whoami)\b"
            r"[^|;&\n]{0,256}?(?<![A-Za-z0-9-])-w[=\s]*)" + _SCOPED_VALUE
        ),
        r"\g<prefix>[REDACTED]",
    ),
    # v19 (AU-6): more secret flags, each anchored on its command for the same reason.
    #   smbclient / rpcclient / ... -U user%PASSWORD (the user name is kept)
    (
        re.compile(
            r"(?P<prefix>\b(?:smbclient|rpcclient|smbcacls|smbget|smbmap)\b[^|;&\n]{0,256}?"
            r"(?<![A-Za-z0-9-])(?:-U|--user)(?:=|[ \t]*)[\"']?[^\s%\"';&|]+%)" + _PASSWORD_RUN
        ),
        r"\g<prefix>[REDACTED]",
    ),
    #   openssl enc -k PASSWORD / -K HEXKEY (`-kfile` names a file and is left alone)
    (
        re.compile(
            r"(?P<prefix>\bopenssl\b[^|;&\n]{0,256}?(?<![A-Za-z0-9-])-[kK][ \t]+)" + _SCOPED_VALUE
        ),
        r"\g<prefix>[REDACTED]",
    ),
    #   ssh-keygen -N NEW_PASSPHRASE and -P OLD_PASSPHRASE: two rules, so both are
    #   collapsed when one call carries both. An empty `''` is left visible.
    (
        re.compile(
            r"(?P<prefix>\bssh-keygen\b[^|;&\n]{0,256}?(?<![A-Za-z0-9-])-N[ \t]*)" + _SCOPED_VALUE
        ),
        r"\g<prefix>[REDACTED]",
    ),
    (
        re.compile(
            r"(?P<prefix>\bssh-keygen\b[^|;&\n]{0,256}?(?<![A-Za-z0-9-])-P[ \t]*)" + _SCOPED_VALUE
        ),
        r"\g<prefix>[REDACTED]",
    ),
    #   az login -p PASSWORD (`--password` is covered by the generic flag rule)
    (
        re.compile(
            r"(?P<prefix>\baz[ \t]+login\b[^|;&\n]{0,256}?"
            r"(?<![A-Za-z0-9-])-p[ \t=]+)" + _SCOPED_VALUE
        ),
        r"\g<prefix>[REDACTED]",
    ),
    #   nmcli ... password PW / wifi-sec.psk PW / 802-1x.password PW (keyword, a space,
    #   the value: a bare `password PW` is too common in prose to redact unscoped)
    (
        re.compile(
            r"(?i)(?P<prefix>\bnmcli\b[^|;&\n]{0,256}?(?<![\w.-])"
            r"(?:password|psk|wifi-sec\.psk|802-11-wireless-security\.psk|802-1x\.password)"
            r"[ \t]+)" + _SCOPED_VALUE
        ),
        r"\g<prefix>[REDACTED]",
    ),
    #   .netrc entry: `machine HOST [login USER] password PW`, `login USER password PW`,
    #   `default [login USER] password PW`
    (
        re.compile(
            r"(?i)(?P<prefix>(?:\bmachine[ \t]+[^\s;&|]+[ \t]+(?:login[ \t]+[^\s;&|]+[ \t]+)?"
            r"|\bdefault[ \t]+(?:login[ \t]+[^\s;&|]+[ \t]+)?"
            r"|\blogin[ \t]+[^\s;&|]+[ \t]+)password[ \t]+)" + _SCOPED_VALUE
        ),
        r"\g<prefix>[REDACTED]",
    ),
)


# --- Redaction: whole-match (collapse the entire match to the placeholder) ---

# Provider token shapes are *structurally* anchored (a fixed prefix and a
# length floor), not on the secret's character class: the class evolves, the
# structure does not (see the redaction module docstring and runbook §6.5).
# Anchors and length bounds track the canonical secret-scanning rulesets so
# the set stays comparable to gitleaks / GitHub secret scanning:
#   https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml
# Whole-match collapses: a provider token has no non-secret prefix worth
# keeping. They are the safety net for secrets that arrive *bare* (a JSON
# body, a log line, a flag the CLI-flag prefix patterns do not name).
# Header lines of a PEM block (`Proc-Type: 4,ENCRYPTED`, `DEK-Info: AES-128-CBC,<hex>`,
# `Version:` / `Comment:` of a PGP block), each after whitespace or an escaped `\n`.
_PEM_HEADERS = r"(?:(?:\s|\\[rn])*[A-Za-z][A-Za-z-]*:[A-Za-z0-9,.:/+=_ \t-]{0,200}){0,4}"

REDACTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    # PEM / OpenSSH private key blocks
    re.compile(
        # Length-bound the body (a real PEM key block is < ~8 KB) so many
        # unterminated `-----BEGIN ... KEY-----` markers cannot drive O(n^2)
        # backtracking on the synchronous audit redaction path. v19: the body must be
        # PEM-shaped (header lines, then base64, whitespace and escaped `\n`), so text
        # between two markers that is not key material (`echo -----BEGIN PRIVATE
        # KEY----- ; rm -rf /srv ; echo -----END PRIVATE KEY-----`) is no longer taken
        # for a key. `redaction.redact` keeps each line apart when a block spans an
        # unquoted newline, where every line is a command of its own.
        r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----"
        + _PEM_HEADERS
        + r"(?:[A-Za-z0-9+/=\s]|\\[rn]){0,8192}?"
        r"-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----"
        # Unterminated (v16): no END footer within the bound, as when a key is cut
        # off by the argument cap or pasted without its footer. The audit record keeps
        # the first 500 characters, which is all key material, so collapse the header,
        # any `Proc-Type:` / `DEK-Info:` lines, and the base64 body lines that follow
        # (runs of 16+ base64 characters). Plain words such as a command on the next line
        # are not base64 runs of that length, so they stay in the record. A final body
        # line shorter than 16 characters is not consumed.
        r"|-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----"
        + _PEM_HEADERS
        + r"(?:\s*[A-Za-z0-9+/=]{16,}){0,160}",
    ),
    # GitHub: classic/fine-grained PAT, plus the gh[pousr]_ token family
    # (personal, OAuth, user-to-server, server-to-server, refresh).
    re.compile(r"\bgith(?:ub)?_pat_[A-Za-z0-9_]+"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"),
    # OpenAI keys. Two rules by design: the classic `sk-<alnum>` body is
    # alphanumeric only so kebab-case identifiers such as `sk-build-step` are
    # not over-scrubbed; the project / service-account / admin formats carry
    # URL-safe tails containing `_` and `-`, so their body admits those and runs
    # unbounded, else the remainder of the key would stay in the audit log.
    re.compile(r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{16,}"),
    re.compile(r"\bsk-[A-Za-z0-9]{16,}"),
    # Anthropic API key (`sk-ant-<acct-type><nn>-<body>`). Its hyphens break
    # the bare `sk-<alnum>` run above, so it needs its own rule; the body
    # admits URL-safe `_`/`-` and runs unbounded so the whole key collapses.
    re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}"),
    # HuggingFace user access token (`hf_` + >=34 alnum body).
    re.compile(r"\bhf_[A-Za-z0-9]{34,}"),
    # AWS long-lived and temporary access key IDs.
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    # Slack app-level token.
    re.compile(r"\bxapp-[0-9]+-[A-Z0-9]{6,}-[0-9]{6,}-[A-Za-z0-9]{16,}"),
    # Slack token family (bot/user/app/refresh/legacy).
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}"),
    # Slack incoming-webhook URL (RED-3): the full URL is the credential
    # (anyone holding it can post to the channel). Distinct from `xox*` above.
    re.compile(r"https://hooks\.slack\.com/services/T[A-Za-z0-9_]+/B[A-Za-z0-9_]+/[A-Za-z0-9_]+"),
    # Google API key (AIza + 35) and OAuth 2.0 access token (ya29.<...>).
    # Both run unbounded from the length floor so the whole token collapses.
    # The ya29 body admits `.` because these opaque tokens carry further dots.
    re.compile(r"\bAIza[A-Za-z0-9_\-]{35,}"),
    re.compile(r"\bya29\.[A-Za-z0-9._\-]{20,}"),
    # Stripe secret (sk_) and restricted (rk_) keys, test/live/prod. Unbounded
    # body so a longer key collapses whole.
    re.compile(r"\b(?:sk|rk)_(?:test|live|prod)_[A-Za-z0-9]{10,}"),
    # GitLab access, runner authentication, deploy and OAuth application tokens.
    re.compile(r"\b(?:glpat|glrt|gldt|gloas)-[A-Za-z0-9_\-]{20,}"),
    # npm automation/access token (>=36-char body, unbounded so a longer token
    # collapses whole).
    re.compile(r"\bnpm_[A-Za-z0-9]{36,}"),
    # PyPI upload token (the AgEIcHlwaS5vcmc macaroon header is base64 of
    # "pypi.org" and is a near-unique structural anchor).
    re.compile(r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{16,}"),
    # JSON Web Token: two `ey...` base64url segments (header and payload both
    # begin `{"`, which encodes to `ey`) plus an optional signature. The header
    # floor stays high (a real header is >=17 chars) as the anchor against
    # false positives; the payload / signature floors are low so a compact JWT
    # (e.g. `{"sub":"1"}`) is still redacted. Bearer-prefixed JWTs are caught by
    # REDACTION_PREFIX_PATTERNS; this collapses a bare one (an id_token in a
    # JSON body, a flag the prefix list does not name).
    re.compile(r"\bey[A-Za-z0-9_\-]{17,}\.ey[A-Za-z0-9_\-]{8,}(?:\.[A-Za-z0-9_\-]{8,})?"),
    # HashiCorp Vault tokens (v19): service `hvs.`, batch `hvb.`, recovery `hvr.`.
    re.compile(r"\bhv[sbr]\.[A-Za-z0-9_\-]{20,}"),
    # Discord webhook URL (v19): like a Slack webhook, the URL is the credential.
    re.compile(
        r"https://(?:(?:ptb|canary)\.)?discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_\-]+"
    ),
)


# --- Redaction: interactive secret prompts (v12) ---

# The last line of a session's output looks like a prompt for a secret
# (`[sudo] password for bob:`, `Enter passphrase for key '...':`, `Password:`,
# `Verification code:`). The next input typed into that session is a secret with no
# keyword of its own, so key/value redaction cannot see it; the session layer uses
# this to withhold it from the audit record (see `SessionRegistry.awaiting_secret`).
SECRET_PROMPT_PATTERN = re.compile(
    r"(?i)(?:pass(?:word|phrase|code)|\bpin\b|secret|token|api[ _-]?key"
    r"|verification code|one-time|otp)[^\r\n]{0,80}[:?]\s*$"
)


# --- Redaction: URL-embedded credentials (structure-preserving) ---

# The password may itself contain `@` (unencoded, but common): consume up to the
# LAST `@` before the path, so `https://u:p@ss@host/x` leaves nothing of `p@ss`.
# The run stops at `/` and whitespace, so a later `@` in a path or query is untouched.
# v19: the user name may be empty (`redis://:PASSWORD@host`), and the `@` is a lookahead
# so `redaction.redact` replaces only the credentials (and can cut them at shell syntax).
URL_CREDS_PATTERN = re.compile(r"(?P<prefix>://)[^/\s:@]*:[^\s/]+(?=@)")

# A token used as the whole user-info (`https://TOKEN@host/...`, v16): no colon, so the
# pattern above does not apply. Limited to web schemes and a 12+ character run so that
# the usual `ssh://git@host` / `user@host` forms are left alone.
URL_TOKEN_USERINFO_PATTERN = re.compile(
    r"(?i)(?P<prefix>\b(?:https?|ftps?|wss?)://)[^/\s:@]{12,}(?=@)"
)


# --- Redaction: MySQL-family compact -p<value> (gated by family CLI) ---

MYSQL_FAMILY_CLI_PATTERN = re.compile(r"\b(?:mysql\w*|mariadb\w*|mycli)\b", re.IGNORECASE)
MYSQL_COMPACT_PASSWORD_PATTERN = re.compile(r"(?<![A-Za-z0-9-])(?P<prefix>-p)(?![=-])" + _WORD)


# --- Policy: tier classification heuristics ---

# Command position (v12): where a shell would start running a program. A word that
# only *names* a command (`man reboot`, `git log --grep=reboot`, `echo 'reboot
# required'`, `journalctl -u shutdown.target`) is not in this position and must not
# classify as running it. Matches at the start of a line, after a separator or
# subshell opener, after a privilege / wrapper command with its flags and VAR=val
# words, or at the start of a `sh -c '...'` string; an absolute path to the binary
# is allowed. The gaps are bounded or character-class limited, so it stays linear.
#
# An assignment word before a command (`LANG=C cmd`, `A="x y" cmd`, `A="x;y" cmd`). The
# value is taken possessively; a quoted part may hold spaces but no separator, and the
# whole value at most four separator characters (v19): with an unbounded `\S*`, every
# `;` of a word like `;a=;a=;a=...` rescanned the rest of the word, which made each
# command-position rule quadratic (2.6 s for 24 KB; a call may be 2 MiB). Each part of a
# word is now scanned from a bounded number of separators.
#
# The whitespace after an assignment does not cross a newline (v19 review): `a=` at the end
# of a line is a statement of its own, and the next line is a command start anyway (`^`).
# Crossing it let every line start rescan the next six lines of `a=` (C4).
_VALUE = r"(?:[^\s;&|(`\"']++|\"[^\"\n;&|(`]*+\"|'[^'\n;&|(`]*+'|[\"'])*+"
_ASSIGN = r"\w+=" + _VALUE + r"(?:[;&|(`]" + _VALUE + r"){0,4}+[^\S\n]+"
# Shell keywords after which a command starts (`if true; then reboot; fi`, `! cmd`).
_KEYWORDS = r"(?:(?:then|do|else|elif|if|while|until|!|\{)\s+){0,3}"
# Blanks or an escaped newline between the words of one command, never a bare newline (v19
# review, C3). The class holds no literal space, so it also works in verbose patterns.
_SP = r"(?:[^\S\n]|\\\r?\n)+"
# One argument word and the blanks after it (C3), for the argument scans of `rm`, `git
# push`, `git branch` and `git checkout`.
_ARG = r"(?:[^\s;&|]+" + _SP + r")"
# Where a command starts: the start of a line, a separator or a subshell opener, then
# keywords and assignment words. Every pattern that uses `_CMD` is compiled with
# MULTILINE, so `^` already matches after each newline; a newline in the class as well
# made every line two starting points, each scanning the same assignments (v19 review, C4).
_START = r"(?:^|[;&|(`]|\$\(|\$\{(?=[^\S\n]))[^\S\n]*" + _KEYWORDS + r"(?:" + _ASSIGN + r"){0,6}"
# Commands whose words are data when they lead a segment (`echo ssh host reboot`, `grep -n
# 'ssh host reboot' notes.md`), as in PRIV_ESC_READER_SEGMENT; see `_LEAD_WORDS`. Not when
# the reader's output is piped into something that runs it (`echo 'ssh host reboot' | sh`,
# `| at now`, `| xargs`): there the words are a program. The pipe is looked for up to the
# first separator, `(`, `)` or backtick, so two such scans never read the same text.
_READER = (
    r"(?:/[\w./-]*/)?(?:grep|egrep|fgrep|zgrep|rg|ag|man|which|whereis|type|apropos|echo"
    r"|printf|journalctl|locate)(?![\w.-])"
    r"(?![^\n;&|(`)]{0,256}+\|\s*(?:\S*/)?(?:sudo\s+(?:-\S+\s+){0,4})?"
    r"(?:(?:ba|z|da|k|mk|c|tc|fi)?sh|python[\d.]*|perl|ruby|node|php|xargs|source|eval|at"
    r"|batch)(?![\w.-]))"
)
# Up to eight words of a command that is not a reader: the program that runs a remote or
# container command may be any of them (`firejail ssh`, `torsocks ssh`, `sshpass -e ssh`,
# `sg grp -c 'ssh`, `script -qc 'ssh`, `tmux new -d 'ssh`, `ssh jump ssh`), and no list of
# such programs is complete. The words stop at a separator, `(`, `)` and a backtick.
_LEAD_WORDS = r"(?!" + _READER + r")(?:[^\s;&|()`]+[^\S\n]+){1,8}?"
# The remote command of `ssh [options] host cmd` and a container's command after `kubectl
# exec ... --` or `docker|podman exec [options] ctr` (v19): the command-position rules apply
# to what these run. The wrapper must itself be run (v19 review, C2): right after a command
# start or a wrapper of `_CMD`, or after `_LEAD_WORDS` at a command start. Before, it
# matched after any word, so `echo ssh host reboot` was Tier 3. `kubectl` takes the first
# `exec` word as its subcommand, so a run of `exec` words is scanned once. Whitespace is
# taken only after a quote: what precedes `_REMOTE` already ends in its own whitespace
# run, and two adjacent runs would split a long run of blanks every possible way.
_REMOTE = (
    r"(?:[\"']\s*)?(?:/[\w./-]*/)?"
    r"(?:ssh\s+(?:(?-i:-[BbcDEeFIiJLlmOopQRSWw])\s*\S+\s+|(?-i:-[46AaCfGgKkMNnqsTtVvXxYy]+)\s+)"
    r"{0,8}[^\s;&|-][^\s;&|]*\s+[\"']?\s*"
    r"|kubectl(?:\s+(?!exec\s)[^\s|;&]+){0,8}+\s+exec\s[^|;&\n]{0,256}?\s--\s+"
    r"|(?:docker|podman)\s+exec\s+(?:(?-i:-[ewu])\s+\S+\s+"
    r"|--(?:env|env-file|user|workdir|detach-keys)\s+\S+\s+|-\S+\s+){0,8}[^\s;&|-][^\s;&|]*\s+)"
)
_CMD = (
    r"(?:"
    + _START
    # Wrappers that take arguments (v16) count only where they start a command: `echo
    # timeout 5 reboot` and `man nice -n 10 reboot` do not run `timeout` or `reboot`.
    # v19: also watch, nsenter, unshare, systemd-run, strace, ltrace, parallel, and
    # chroot / flock with their directory or lock file.
    + r"(?:(?:/[\w./-]*/)?"
    r"(?:(?:nice|ionice|timeout|setsid|stdbuf|chrt|taskset|watch|nsenter|unshare|systemd-run"
    r"|strace|ltrace|parallel)\s+|(?:chroot|flock)\s+(?:-\S+\s+){0,4}[^\s;&|-][^\s;&|]*\s+)"
    r"(?:-\S+\s+|\d[\w.:,-]*\s+|\w+=\S*+\s+){0,6})?"
    r"(?:(?:" + _LEAD_WORDS + r")?" + _REMOTE + r")?"
    # Privilege wrappers (v19: pkexec, run0, runuser): their own flags, the valued ones
    # with their value, and VAR=val words, then the command they run.
    r"|(?:\b(?:sudo|doas|pkexec|run0|runuser)\s+(?:-[ugCphrtUT]\s+\S+\s+"
    r"|--(?:user|group|chdir|setenv|machine|unit|slice|description|property|nice)\s+\S+\s+"
    r"|-\S+\s+|\w+=\S*+\s+){0,6}"
    r"|\b(?:exec|xargs|nohup|time|command|env)\s+(?:-\S+\s+|\w+=\S*+\s+){0,6}"
    r"|\b(?:sh|bash|zsh|dash|ksh)\s+-\w*c\s+[\"']\s*"
    # `su -c 'cmd'` and `runuser -l app -c 'cmd'` run their string like `sh -c` (v19).
    r"|\b(?:su|runuser)\s+(?:[^\s;&|]+\s+){0,4}?(?:-\w*c\s+|--command(?:=|\s+))[\"']?\s*"
    r"|\bmachinectl\s+shell\s+(?:-\S+\s+){0,4}(?:[^\s;&|-][^\s;&|]*\s+)?"
    # `find -exec cmd` (v19).
    r"|\s-(?:exec|execdir|ok|okdir)\s+"
    r")(?:" + _REMOTE + r")?"
    r")(?:/[\w./-]*/)?"
)


# Global options (with arity) that may sit between a command and its verb (v16). A flag
# that takes a value is listed with that value so the value is never mistaken for the verb
# (`systemctl --user status stop`, `docker compose --profile logs up`); any other
# option-looking word is treated as a boolean flag.
def _opt(valued: str, boolean: str, *, space: str = r"\s+", word: str = r"\S+") -> str:
    """One option word: ``valued`` names consume their value; any other flag is boolean.

    The boolean branch refuses the valued names, so the regex cannot back off a valued
    flag into a boolean one and then read its value as the verb.
    """
    return (
        rf"(?:(?:{valued})(?:={word}|{space}{word})"
        rf"|(?!(?:{valued})(?![\w-]))--?(?:{boolean})(?:={word})?)"
    )


_OPTION_WORD = r"""(?:[^\s;&|()'"]++|'[^'\n]{0,512}'|"[^"\n]{0,512}")"""
_SYSTEMCTL_OPT = _opt(
    r"-H|--host|-M|--machine|-t|--type|-p|--property|--state|--root|-n|--lines|-o|--output"
    r"|-s|--signal|--kill-whom|--kill-who|--job-mode|--timestamp",
    r"[\w.-]+",
    space=_SP,
    word=_OPTION_WORD,
)
_KUBECTL_OPT = _opt(
    r"-n|--namespace|--context|--cluster|--kubeconfig|--user|-s|--server|--as|--as-group"
    r"|--token|--request-timeout|--cache-dir|--certificate-authority|--client-certificate"
    r"|--client-key|--tls-server-name|-v|--v",
    r"[\w-]+",
)
_COMPOSE_OPT = _opt(
    r"-f|--file|-p|--project-name|--profile|--env-file|--project-directory|--ansi|--parallel"
    r"|--progress|-H|--host|-c|--context",
    r"[\w-]+",
)


def _before_verb(program: str, valued: str) -> str:
    """Up to six global options. Stop at a positional word or command break."""
    option = _opt(valued, r"[\w./:-]++", space=_SP, word=_OPTION_WORD)
    return rf"(?:{program}){_SP}(?:{option}{_SP}){{0,6}}+"


_GIT = _before_verb(
    "git", r"-C|-c|--git-dir|--work-tree|--namespace|--config-env|--super-prefix|--attr-source"
)
_INFRA = _before_verb("terraform|tofu", "-chdir")
_PULUMI = _before_verb("pulumi", "-C|--cwd|--color|--tracing")
_CONTAINER = _before_verb(
    "docker|podman",
    r"-H|--host|-c|--context|--config|--connection|--url|--root|--log-level|--tlscacert"
    r"|--tlscert|--tlskey|--runtime|--storage-driver",
)
_BTRFS = _before_verb("btrfs", "--format|--log")
_RESTIC = _before_verb(
    "restic",
    r"-r|--repo|--repository-file|-p|--password-file|--password-command|--cache-dir|-o|--option"
    r"|--limit-upload|--limit-download|--pack-size|--retry-lock|--cacert|--tls-client-cert",
)
_BORG = _before_verb(
    "borg", r"-r|--repo|--rsh|--remote-path|--lock-wait|--umask|--debug-topic|--log-level"
)
_RCLONE = _before_verb(
    "rclone",
    r"--config|--log-file|--log-level|--bwlimit|--transfers|--checkers|--timeout"
    r"|--filter|--filter-from|--include|--include-from|--exclude|--exclude-from",
)
_VIRSH = _before_verb(
    "virsh",
    r"-c|--connect|-d|--debug|-l|--log|-e|--escape|-k|--keepalive-interval|--keepalive-count",
)
_PACKAGE_CHANGE = (
    _before_verb(r"apt(?:-get|itude)?", "-c|--config-file|-o|--option|-t|--target-release")
    + r"(?:install|reinstall|remove|purge|upgrade|update|dist-upgrade|full-upgrade|autoremove"
    r"|auto-remove|autopurge|clean|autoclean|markauto|unmarkauto)"
    + "|"
    + rf"apt-mark{_SP}(?:hold|unhold|auto|manual)|"
    # Case-sensitive short actions. In particular dpkg -I is a read, -i installs.
    + rf"dpkg{_SP}(?:(?-i:-[irP])|--(?:install|unpack|configure|remove|purge))|"
    + rf"rpm{_SP}(?:(?-i:-[iUFe][vh]*)|--(?:install|upgrade|freshen|reinstall|erase))|"
    + rf"pacman{_SP}(?:(?:(?-i:-S[yuwc]*)|--sync)"
    rf"(?!{_SP}(?:--(?:search|info|list|groups|print)|(?-i:-[silgp]))\b)"
    r"|(?-i:-R[scndu]*|-U)|--remove|--upgrade)|"
    + _before_verb("yum|dnf5?|microdnf", "-c|--config|--releasever|--setopt|--installroot|--repo")
    + r"(?:install|reinstall|erase|remove|autoremove|upgrade|update|downgrade|distro-sync|swap)"
    + "|"
    + _before_verb("zypper|apk|brew|snap|flatpak", r"--root|--config|--repository|--installation")
    + r"(?:in|install|reinstall|add|del|remove|rm|uninstall|update|upgrade|refresh|up|dup)"
    + "|"
    + _before_verb(
        r"pip(?:\d+(?:\.\d+)?)?|pipx|uv|poetry|conda",
        r"--python|--proxy|--log|--timeout|--retries|--cert|--client-cert|--cache-dir"
        r"|--trusted-host|--directory|--project|--config-file|--color|--keyring-provider",
    )
    + r"(?:install|uninstall|upgrade|upgrade-all|add|remove|sync|update|lock|publish)"
    + "|"
    + _before_verb(
        "npm|pnpm|yarn|bun|cargo|gem|composer",
        r"--prefix|--registry|--workspace|--userconfig|--cache|--cwd|--dir|-C|--config|--color",
    )
    + r"(?:i|install|ci|add|remove|rm|uninstall|update|upgrade|publish|unpublish|link|unlink)"
)

# Cloud and platform CLIs whose subcommands act on remote infrastructure (v18). A verb in
# their first words decides the tier (see the Tier-3 and Tier-2 tables).
_CONTROL_PLANE_CLIS = (
    r"aws|gcloud|gsutil|az|oci|doctl|hcloud|linode-cli|scw|ibmcloud|openstack|eksctl|fly"
    r"|flyctl|heroku|vercel|netlify|firebase|supabase|wrangler|gh|glab|vault|consul|nomad"
    r"|helm"
)
# `release` and `run` also name command groups (`gh release view`, `gh run list`, `gcloud
# run services describe`): followed by a read subcommand, directly or after one group
# word (v19), they are not the changing verb.
_READ_NEXT = (
    r"(?!\s+(?:[\w-]+\s+)?(?:list|ls|view|describe|get|show|status|watch|logs?|inspect|info)"
    r"(?=\s|$|[;&|)]))"
)
# Read and local subcommands (v19). The verb is looked for only before the first of these,
# so a name after one is not taken as the verb: `gh pr view add-login-page`, `helm status
# uninstall-hook`, `aws lambda get-function --function-name delete-old`. `checkout` and
# `clone` change only the local checkout (`gh pr checkout`, `gh repo clone`); `gh pr
# checkout --force` is Tier 2 (it resets the local branch). `logs` and `search` are not
# here: they are also service names (`aws logs delete-log-group`, `az search`).
_CP_READ = (
    r"(?:list|ls|view|describe|get|show|status|watch|inspect|info|diff|checks|browse|history"
    r"|wait|download|template|lint|cat|read|explain|checkout|clone)(?:-[\w-]+)?(?![^\s|;&])"
)
# Options whose value is a name (`--function-name delete-old`, `--label remove`, `-R
# owner/repo`): the value is consumed with the option and is never the verb (v19).
_CP_NAMED = (
    r"(?:--(?:[\w-]+-)?names?|--labels?|--repo|(?-i:-R)|--title|--branch|--description"
    r"|--query)(?![^\s|;&])"
)
# The words between a control-plane CLI and its verb: at most eight, none a read
# subcommand, a name option taken with its value.
_CP_WORDS = (
    r"(?:\s+(?:" + _CP_NAMED + r"\s+[^\s|;&]+"
    r"|(?!" + _CP_READ + r"|" + _CP_NAMED + r")[^\s|;&]+)){0,8}?\s+"
)

# Substrings that strongly imply an irreversible / high-blast action. Two groups:
# distinctive tokens matched anywhere, and command names matched only in command
# position (`_CMD`) because the same word is common as an argument or in text.
_TIER3_COMMON_PATTERN = re.compile(
    r"(?imx)(?:(?<![\w])("
    # Disk / filesystem destruction. The partitioners are destructive except when
    # listing (`fdisk -l`, `sgdisk -p`, `parted ... print`), which v11 over-classified.
    r"shred|mkfs|wipefs|blkdiscard|"
    r"[sc]?fdisk\b(?!\s+(?:-l|--list|-s)\b)|"
    r"sgdisk\b(?!\s+(?:-p|--print|-i|--info)\b)|"
    r"parted\b(?!\s+(?:-l|--list)\b)(?![^|;&\n]{0,64}\b(?:print|unit)\b)|"
    r"dd\s+[^|]{0,256}of=/dev/|"
    r">>?\s*/dev/(?:[sh]d|nvme|vd|xvd|mmcblk)|"
    r"tee\s+(?:-\w+\s+)*/dev/(?:[sh]d|nvme|vd|xvd|mmcblk)|"
    r"zpool\s+(?:destroy|labelclear)|zfs\s+destroy|lvremove|vgremove|pvremove|"
    r"mdadm\s+[^|;&\n]{0,64}--(?:stop|zero-superblock)|"
    r"cryptsetup\s+(?:luks)?(?:format|erase)|nvme\s+format|"
    r"hdparm\s+[^|;&\n]{0,64}--security-erase|"
    # Recursive delete by another name, and IaC teardown. Bounded gaps (linear).
    r"find\b[^|;&\n]{0,256}?\s-delete\b|find\b[^|;&\n]{0,256}?-exec\s+rm\b|"
    rf"(?:{_INFRA}|{_PULUMI})destroy(?![\w.-])|"
    # Power / run level via systemctl, and a sysrq write.
    rf"systemctl{_SP}(?:{_SYSTEMCTL_OPT}{_SP})"
    r"{0,6}"
    r"(?:reboot|poweroff|halt|kexec)(?![\w.-])|>\s*/proc/sysrq-trigger|"
    r"drop\s+database|drop\s+table|drop\s+schema|truncate\s+table|dropdatabase\s*\(|"
    # Rows and collections removed through a database client (v19): the client may be
    # run inside a container (`docker exec db psql -c '...'`), so it is matched anywhere.
    r"(?:psql|mysql|mariadb|sqlite3?|sqlcmd|duckdb|clickhouse(?:-client)?|cockroach|cqlsh"
    r"|usql|pgcli|mycli|litecli|snowsql|trino|sqlplus)\b[^\n]{0,512}?"
    r"\b(?:delete\s+from|truncate\s+(?:table\s+)?(?:only\s+)?(?!-)[\w\"`\[])|"
    r"mongo(?:sh)?\b[^\n]{0,512}?\.(?:drop|deletemany|deleteone|remove|findoneanddelete)\s*\(|"
    # HTTP DELETE (v18): an API call that removes a resource. The method is matched
    # case-sensitively where the flag letter is overloaded (`-X` request, `-x` proxy).
    # Matched anywhere, not only in command position: an HTTP client is run by too many
    # wrappers (`sg docker -c '...'`, `script -qc`, `firejail`, `busybox`, `torsocks`) to
    # list, so quoted text that only names one (`grep -rn 'curl -X DELETE' docs/`) is an
    # accepted over-classification (v19 review).
    r"(?:curl|xh)\b[^|;&\n]{0,256}?(?:(?-i:-X)\s*|--request[=\s]+)[\"']?delete\b|"
    r"(?:https?|xh)\s+(?:-\S+\s+){0,6}delete(?=\s)|"
    r"wget\b[^|;&\n]{0,256}?--method[=\s]+[\"']?delete\b|"
    r"invoke-(?:restmethod|webrequest)\b[^|;&\n]{0,256}?-method\s+[\"']?delete\b|"
    # Force push, remote deletion or hard reset, including after global Git options.
    rf"{_GIT}(?:push{_SP}{_ARG}"
    r"{0,8}?(?:--force\b|-f\b|\+\S|--delete\b|-d\b|:[^\s:])"
    rf"|reset{_SP}--hard\b)|"
    r"userdel|deluser|gpasswd|"
    r"iptables\s+-F|nft\s+flush|"
    # `ip link ... down` only as a state change: `ip link show | grep down` is a read.
    r"ip\s+link\s+set\s+\S+(?:\s+\S+){0,4}?\s+down\b|ip\s+link\s+del(?:ete)?\b|ifdown\b|"
    r":\s*\(\s*\)\s*\{|"
    # --- Windows / PowerShell 7 (ADR 0011, WIN-1) ---
    r"clear-disk|format-volume|initialize-disk|"
    r"stop-computer|restart-computer|"
    r"remove-service|remove-localuser|remove-localgroup|clear-eventlog|"
    r"diskpart|vssadmin\s+delete\s+shadows|"
    r"bcdedit|cipher\s+/w|(?:reg|sc)(?:\.exe)?\s+delete|wevtutil\s+cl"
    r"))"
    # Command-position group (v12): the same words as arguments or text no longer match.
    r"|" + _CMD + r"(?:"
    r"(?:reboot|shutdown|halt|poweroff)(?![\w.-])|"
    r"(?:init|telinit)\s+[06]\b|"
    r"passwd\s+\S|"
    # Cache wipe (v16), in command position like the other command names.
    r"redis-cli\b[^|;&\n]{0,128}?\bflush(?:all|db)\b|"
    # Storage, backup and guest deletion (v29). Require a complete verb.
    rf"(?:{_BTRFS}subvol(?:ume)?{_SP}delete|{_RESTIC}(?:forget|prune)|"
    rf"{_BORG}(?:delete|repo-delete|compact)|{_RCLONE}purge|"
    rf"(?:qm|pct){_SP}destroy|{_VIRSH}vol-delete)(?=\s|$|[;&|)<>\"'`])|"
    # IaC state and stacks removed without `destroy` (v19).
    r"(?:terraform|tofu)(?:\s+[^\s|;&]+){0,4}?\s+(?:apply\b[^|;&\n]{0,256}?\s-destroy\b"
    r"|state\s+rm\b|workspace\s+delete\b)|"
    r"pulumi(?:\s+[^\s|;&]+){0,4}?\s+(?:stack\s+(?:rm|remove)\b|state\s+delete\b)|"
    # rsync removing destination files that are not in the source (v19).
    r"rsync\b[^|;&\n]{0,512}?\s--del(?:ete(?:-[\w-]+)?)?(?![\w-])|"
    # A SQL statement that starts a line or follows `;` (a here-document, a batch).
    r"(?:delete\s+from|truncate\s+(?:table\s+)?(?:only\s+)?(?!-)[\w\"`\[])|"
    # Cloud and platform CLIs (v18): a delete-family verb within the first eight words,
    # before any read subcommand and not as the value of a name option (v19).
    r"(?:"
    + _CONTROL_PLANE_CLIS
    + r")(?:\.exe)?"
    + _CP_WORDS
    + r"(?:delete|destroy|terminate|purge|drop|uninstall|deregister|deprovision|decommission"
    r"|wipe|remove|rm|rb)(?:-[\w-]+)?(?=\s|$|[;&|)])|"
    # kubectl (v18): deleting what does not come back by itself. `kubectl delete pod`
    # (recreated by its controller) stays Tier 2.
    r"kubectl\s+(?:" + _KUBECTL_OPT + r"\s+){0,6}delete(?:\s+[^\s|;&]+){0,8}?\s+"
    r"(?:namespaces?|ns|pvc|persistentvolumeclaims?|pv|persistentvolumes?|crds?"
    r"|customresourcedefinitions?|nodes?|--all|-A|--all-namespaces)(?=\s|$|[;&|)/=.])"
    r")"
)


# Every delete rule below requires whitespace immediately before "-" or "/".
# Gate this family on that necessary syntax, avoiding repeated bounded-token
# scans at every verb in a long argument with no flags. The gate never admits or
# rejects a command itself: the complete original rule must still match.
# Keep the bounded intervening-token counts: an unbounded gap retries at every
# repeated verb and can make matching quadratic when a flag does occur elsewhere.
# Bare single-file deletes and Format-Table remain outside these Tier-3 rules.
# `rm`: any short-option cluster holding r, R or f, or a long form, within the first 17
# words (v19: also after another flag or an operand, `rm -v -rf`, `rm --verbose -r x`;
# GNU rm reads options after operands too). Words stop at a separator, so the flag of a
# later command (`rm -v x; grep -r y`) is not taken.
#
# The words are separated by blanks or an escaped newline, never a bare newline (v19
# review, C3): `rm -v x<newline>ls -f` is two commands. The version-18 forms (the flag
# right after `rm`, and a long option within 16 words) are kept as they were, so no command
# is classified lower than in version 18.
_TIER3_FLAG_SOURCE = (
    r"rm\s+-[a-z]*[rf]|"
    r"rm\s+" + _ARG + r"{1,16}?(?:-[a-z]*[rf]|--(?:recursive|force|no-preserve-root)\b)|"
    r"rm\s+(?:\S+\s+){0,16}?--(?:recursive|force|no-preserve-root)\b|"
    r"remove-item\b(?:\s+\S+){0,16}?\s+-(?:recurse|force)\b|"
    r"(?:del|erase|rd|rmdir)\b(?:\s+\S+){0,8}?\s+/[sq]\b"
)
_TIER3_FORMAT_SOURCE = r"format(?:\s+/\S+){0,4}\s+[a-z]:"
_TIER3_FLAG_PATTERN = re.compile(r"(?imx)(?<![\w])(?:" + _TIER3_FLAG_SOURCE + r")")
_TIER3_FORMAT_PATTERN = re.compile(r"(?imx)(?<![\w])" + _TIER3_FORMAT_SOURCE)
_TIER3_FLAG_HINT = re.compile(r"\s[-/]")

# Retain the complete regex as the reference contract. Both forms are assembled
# from the same rule sources, so new common rules cannot bypass the fast matcher.
TIER3_PATTERN = re.compile(
    _TIER3_COMMON_PATTERN.pattern
    + r"|(?<![\w])(?:"
    + _TIER3_FLAG_SOURCE
    + r"|"
    + _TIER3_FORMAT_SOURCE
    + r")"
)


_DEFAULT_TIER3_PATTERN = TIER3_PATTERN
_TIER3_COMMON_ASCII = re.compile(
    _TIER3_COMMON_PATTERN.pattern,
    (_TIER3_COMMON_PATTERN.flags & ~re.UNICODE) | re.ASCII,
)


def matches_tier3(text: str) -> bool:
    """Match the full Tier-3 language with necessary-syntax gates."""
    # Published table replacement is supported; optimize only the built-in table.
    if TIER3_PATTERN is not _DEFAULT_TIER3_PATTERN:
        return bool(TIER3_PATTERN.search(text))
    common = _TIER3_COMMON_ASCII if text.isascii() else _TIER3_COMMON_PATTERN
    return bool(
        common.search(text)
        or (_TIER3_FLAG_HINT.search(text) and _TIER3_FLAG_PATTERN.search(text))
        or (":" in text and _TIER3_FORMAT_PATTERN.search(text))
    )


# Destinations whose modification is persistence or a system change (v16): see the
# redirect and `tee` rules in TIER2_PATTERN. The leading run is bounded so a long
# token cannot make the scan quadratic; no literal spaces (the pattern is verbose).
_SENSITIVE_DEST = (
    r"[\"']?(?:"
    r"/(?:boot|usr|bin|sbin|lib|lib32|lib64|opt|srv|root|sys)/"
    r"|/var/(?:spool|lib|www)/"
    r"|[^\s\"';&|]{0,200}/\.ssh/"
    r"|(?:[^\s\"';&|]{0,200}/)?authorized_keys2?(?![\w.-])"
    r"|[^\s\"';&|]{0,200}/sudoers(?![\w-])"
    r"|(?:[^\s\"';&|]{0,200}/)?\.(?:bashrc|bash_profile|bash_login|profile|zshrc|zprofile)(?![\w.-])"
    r")"
)

# A `gh api graphql` read (v19): an inline `query=` field whose document starts with
# `query` or `{`, with no `mutation` in the next 1024 characters and no `--input` body.
# Its fields are sent in a POST, but a GraphQL query changes nothing. Bounded scans.
_GH_GRAPHQL_READ = (
    r"(?=[^|;&\n]{0,256}?\sgraphql(?=\s|$))(?![^|;&\n]{0,256}?\s--input\b)"
    r"[^|;&\n]{0,256}?\s(?:(?-i:-f|-F)|--(?:raw-)?field)[=\s]+[\"']?query=[\"']?\s*"
    r"(?:query\b|\{)(?![\s\S]{0,1024}?mutation)"
)

# Substrings that imply a stateful, visible change.
TIER2_PATTERN = re.compile(
    r"(?imx)(?:(?<![\w])("
    # systemctl: any state-changing verb, with the global flags (`--user`, `--now`,
    # `-H host`) that may precede it (v16; previously only five verbs, no flags).
    rf"systemctl{_SP}(?:{_SYSTEMCTL_OPT}{_SP})"
    r"{0,6}"
    r"(stop|restart|disable|mask|kill|start|enable|reload|reload-or-restart|try-restart"
    r"|try-reload-or-restart|unmask|isolate|daemon-reload|daemon-reexec|set-default"
    r"|edit|revert)(?![\w.-])|"
    r"service\s+\S+\s+(stop|restart|start|reload)\b|"
    # Keep the existing conservative prefixes on unadorned package commands.
    # The additional verbs and options require a whole word.
    r"apt(-get)?\s+(install|remove|purge|upgrade|dist-upgrade)|"
    r"yum\s+(install|remove)|dnf\s+(install|remove)|pip\s+install|npm\s+(install|i)\b|"
    rf"(?<![.-])(?:{_PACKAGE_CHANGE})(?![\w.-])|"
    # docker compose / docker-compose: the read-only subcommands (`ps`, `logs`, `config`,
    # ...) are exempt; `up`, `down`, `exec` and anything unknown stay Tier 2 (v16).
    rf"{_CONTAINER}(?:run|rm|stop|kill|build|start|restart)(?![\w.-])|"
    rf"(?:{_CONTAINER}|docker-)compose\b(?!(?:\s+" + _COMPOSE_OPT + r"){0,6}\s+"
    r"(?:ps|ls|logs|config|images|top|port|version|events)(?![\w.:/-]))|"
    # kubectl: mutating verbs after any global flags (`-n prod`, `--context x`). The
    # verb must be a whole word, so `logs job/create-db` is not a `create` (v16).
    r"kubectl\s+(?:"
    + _KUBECTL_OPT
    + r"\s+){0,6}(?:apply|delete|scale|rollout|exec|drain|cordon|uncordon|taint"
    r"|patch|edit|replace|create|label|annotate|cp|run|expose|autoscale|debug)(?![\w.-])|"
    rf"{_CONTAINER}(?:system|volume|image|container|network){_SP}(?:prune|rm)\b|"
    rf"{_INFRA}apply\b|{_PULUMI}up\b|setenforce\b|"
    r"helm\s+(?:-\S+\s+){0,4}(?:install|upgrade|rollback)\b|"
    # HTTP POST / PUT / PATCH (v18): a method flag, or a flag that sends a body.
    # Matched anywhere, like the Tier-3 HTTP rules (see there). `curl -G` sends its data
    # in the URL of a GET (v19), unless the command has more than one transfer: `--next`
    # (`-:`) starts a transfer with options of its own, so `curl -G URL --next -d x URL`
    # POSTs. With a transfer separator, data is Tier 2 wherever `-G` is (v19 review, C1).
    r"(?:curl|xh)\b[^|;&\n]{0,256}?(?:(?-i:-X)\s*|--request[=\s]+)[\"']?(?:post|put|patch)\b|"
    r"curl\b(?!(?![^|;&\n]{0,256}?\s(?:--next|(?-i:-[a-zA-Z]*:))(?![^\s|;&]))"
    r"[^|;&\n]{0,256}?\s(?:(?-i:-[a-zA-Z]*G)|--get)(?![\w-]))"
    r"[^|;&\n]{0,256}?\s(?:(?-i:-d)(?![\w-])|--data(?:-[\w-]+)?\b)|"
    r"curl\b[^|;&\n]{0,256}?\s(?:(?-i:-F|-T)(?![\w-])|--json\b|--form(?:-string)?\b"
    r"|--upload-file\b)|"
    r"(?:https?|xh)\s+(?:-\S+\s+){0,6}(?:post|put|patch)(?=\s)|"
    r"wget\b[^|;&\n]{0,256}?--(?:post-data|post-file|body-data|body-file"
    r"|method[=\s]+[\"']?(?:post|put|patch)\b)|"
    r"gh\s+api\b[^|;&\n]{0,256}?(?:-X|--method)[=\s]+[\"']?(?:post|put|patch)\b|"
    r"gh\s+api\b(?!" + _GH_GRAPHQL_READ + r")"
    r"[^|;&\n]{0,256}?(?:\s(?-i:-f|-F)\s|--(?:raw-)?field\b)|"
    # Remote content piped into an interpreter: unknowable, stateful at best. Pretty-
    # printing JSON with `python3 -m json.tool` runs no remote code (v19).
    r"(?:curl|wget)\b[^|\n]{0,512}\|\s*(?:sudo\s+(?:-\S+\s+)*)?"
    r"(?:(?:ba|z|da|k)?sh\b|python[\d.]*+(?![\w.])(?!\s+-m\s+json\.tool(?![\w.-]))"
    r"|perl\b|ruby\b|node\b)|"
    r"invoke-(?:restmethod|webrequest)\b[^|;&\n]{0,256}?-method\s+[\"']?(?:post|put|patch)\b|"
    r"(?:ba|z)?sh\s+<\(\s*(?:curl|wget)\b|"
    r"chown|chmod\s+-R|chmod\s+[0-7]{3,4}\s+/|"
    # A recursive chmod with the flag after the mode (`chmod 000 -R /srv`, v19).
    r"chmod\b[^|;&\n]{0,256}?\s(?:(?-i:-[a-zA-Z]*R)|--recursive)(?![\w-])|"
    # `crontab -l` only lists (v16); installing, editing or removing a crontab is Tier 2.
    r"crontab\b(?!(?:\s+-u\s+\S+)?\s+-l\b)|ln\s+-s|mv\s+/|cp\s+-[a-z]*\s+/|sed\s+-i|tee\s+/etc/|"
    # Writes to persistence and system locations other than /etc (v16): a redirect or
    # `tee` into `~/.ssh/`, `authorized_keys`, a shell rc file, `sudoers`, or
    # /root, /boot, /usr, /bin, /sbin, /lib*, /opt, /srv, /sys, /var/{spool,lib,www}.
    r">>?\s*" + _SENSITIVE_DEST + r"|tee\s+(?:-\w+\s+)*" + _SENSITIVE_DEST + r"|"
    rf"{_GIT}(?:(?:push|commit|merge|rebase)(?![\w.-])|clean{_SP}-\w*f|"
    # Local work discarded (v19): a deleted branch, a dropped stash, a checkout or
    # restore over uncommitted changes. `git restore --staged` alone only unstages.
    rf"branch{_SP}{_ARG}"
    r"{0,4}?(?:--delete\b|-[a-z]*d\b)|"
    rf"stash{_SP}(?:clear|drop)\b|"
    rf"checkout{_SP}{_ARG}"
    r"{0,4}?(?:--(?=\s|$)|-f\b|--force\b|\.(?=\s|$|[;&|)]))|"
    r"switch\b[^|;&\n]{0,256}?\s(?:-f|--force|--discard-changes)(?![\w-])|"
    r"restore\b(?![^|;&\n]{0,256}?\s(?:--staged|(?-i:-[a-zA-Z]*S))(?![\w-]))|"
    r"restore\b[^|;&\n]{0,256}?\s(?:--worktree|(?-i:-[a-zA-Z]*W))(?![\w-]))|"
    r"ufw\s+(?:--?[\w-]+\s+){0,2}(?:allow|deny|reject|limit|enable|disable|reset|delete"
    r"|insert|prepend|route|default|reload|logging)\b|"
    r"ssh-copy-id|>\s*/etc/|>>\s*/etc/|"
    # --- Windows / PowerShell 7 (ADR 0011, WIN-1) ---
    # Service control (pwsh cmdlets + sc/net verbs), package install, firewall
    # changes, registry writes, user/task creation, and execution-policy
    # changes — the Windows analogues of systemctl / apt / ufw / crontab above.
    # `sc delete` / `reg delete` are Tier 3 (checked first), so only the
    # non-destructive verbs land here.
    r"stop-service|start-service|restart-service|set-service|"
    r"(?:sc|net)(?:\.exe)?\s+(?:stop|start)\b|"
    r"install-module|install-package|uninstall-module|uninstall-package|"
    r"choco\s+(?:install|uninstall)|winget\s+(?:install|uninstall)|"
    r"(?:remove|disable|set|new)-netfirewallrule|netsh\s+advfirewall|"
    r"(?:reg|sc)(?:\.exe)?\s+(?:add|config)|new-localuser|"
    r"register-scheduledtask|unregister-scheduledtask|schtasks\s+/create|"
    r"set-executionpolicy"
    r"))"
    r"|" + _CMD + r"(?:kill\s+-(?:9|KILL|SIGKILL)\b|pkill\b|killall\b|truncate\s"
    # Account, firewall and cache changes by command name (v16). Command position only:
    # `man useradd` and `grep iptables log` name the command without running it.
    r"|(?:useradd|usermod|groupadd|groupmod|groupdel|adduser|addgroup|chpasswd|chage"
    r"|visudo|newusers)(?![\w.-])"
    r"|ip6?tables(?:-nft|-legacy)?\s+(?:(?:-t\s+\w+|-w\s*\d*|--wait)\s+){0,3}-[AIDRPXNZ]\b"
    r"|ip6?tables-restore(?![\w.-])"
    r"|nft\s+(?:add|delete|insert|replace|create|destroy)\b"
    r"|firewall-cmd\b[^|;&\n]{0,64}--(?:(?:add|remove|set|new|delete|change|load)-\S|reload\b"
    r"|complete-reload\b|runtime-to-permanent\b|panic-(?:on|off)\b|lockdown-(?:on|off)\b)"
    r"|redis-cli\b[^|;&\n]{0,128}?\b(?:shutdown|config\s+set|replicaof|slaveof|debug"
    r"|script\s+flush|acl\s+(?:setuser|deluser))\b"
    # `gh pr checkout --force` resets the local branch to the pull request (v19).
    r"|gh\s+pr\s+checkout\b[^|;&\n]{0,256}?\s(?:-f|--force)(?![\w-])"
    # Cloud and platform CLIs (v18): a verb that creates or changes something. Read verbs
    # (describe, list, get, show, view, status, ...) stay Tier 1, and so does a name after
    # one (v19).
    r"|(?:"
    + _CONTROL_PLANE_CLIS
    + r")(?:\.exe)?"
    + _CP_WORDS
    + r"(?:create|update|put|modify|set|start|stop|reboot|restart|attach|detach|scale|deploy"
    r"|run" + _READ_NEXT + r"|apply|import|associate|disassociate|enable|disable|tag|untag"
    r"|add|copy|cp|mv|sync|patch|replace|resize|upgrade|rollback|install|merge|close|reopen"
    r"|edit|archive|transfer|rename|write|revoke|rotate|invoke|publish"
    r"|release" + _READ_NEXT + r"|promote|failover"
    r"|reset|seal|unseal|kv\s+put)(?:-[\w-]+)?(?=\s|$|[;&|)]))"
)

# ASCII text has identical word, whitespace and case semantics under re.ASCII,
# avoiding Unicode case-folding overhead. Non-ASCII input uses the original table.
_DEFAULT_TIER2_PATTERN = TIER2_PATTERN
_TIER2_ASCII = re.compile(TIER2_PATTERN.pattern, (TIER2_PATTERN.flags & ~re.UNICODE) | re.ASCII)


def matches_tier2(text: str) -> bool:
    """Preserve the published regex contract, with an ASCII-only fast path."""
    pattern = (
        _TIER2_ASCII
        if TIER2_PATTERN is _DEFAULT_TIER2_PATTERN and text.isascii()
        else TIER2_PATTERN
    )
    return bool(pattern.search(text))


# Privilege escalation wrappers should not be treated as low-risk commands.
# `runas` covers both `runas /user:Administrator …` and PowerShell's
# `Start-Process … -Verb RunAs` (the `RunAs` verb token matches `\brunas\b`
# case-insensitively) — the Windows analogue of sudo/doas/pkexec (ADR 0011).
#
# `su`, `run0`, `runuser` and `machinectl shell` (v19) count in command position only:
# `cat /etc/pam.d/su` or a file called `su` is not a privilege change.
PRIV_ESC_PATTERN = re.compile(
    r"(?imx)\b(sudo|doas|pkexec|runas)\b"
    r"|" + _CMD + r"(?:su|run0|runuser|machinectl\s+shell)(?![\w.-])"
)

# Commands whose effect the text does not show (v18, ADR 0022). The tier tables above see
# command names and arguments; these name the ways a command hides what it runs, so the
# policy can raise the call to RELAY_SHELL_POLICY_OPAQUE_TIER. Each entry is a reason shown
# to the caller in the basis. Scripts and programs run by path are found by the reference
# parser in :mod:`relay_shell.binding`, not here. Every gap is bounded (linear scans).
_INTERP = (
    r"(?:python[\d.]*|perl|ruby|node(?:js)?|php|pwsh|powershell|deno|bun|lua|Rscript|osascript)"
)
_SHELL = r"(?:(?:ba|z|da|k|mk|c|tc|fi)?sh)"
_EXPANSION_START = r"[\"']?(?:\$\{?[A-Za-z_]|\$\(|`)"
OPAQUE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("eval", re.compile(r"(?m)" + _CMD + r"eval(?![\w.-])")),
    # `$cmd args`, `"${TOOL}" x`, `$(which rm) -rf /x`, a backtick command name.
    ("a command name built at run time", re.compile(r"(?m)" + _CMD + _EXPANSION_START)),
    # `... | sh`, `... | bash -s -- args`, `... | python3 -`: the program is the input.
    (
        "a program read from a pipe",
        re.compile(
            r"(?im)\|\s*(?:sudo\s+(?:-\S+\s+){0,4})?(?:\S{0,64}/)?(?:"
            + _SHELL
            + "|"
            + _INTERP
            + r")"
            r"(?:\.exe)?(?:\s*(?:$|[;&|)])|\s+-s\b|\s+-(?=\s|$))"
        ),
    ),
    # `bash <(curl ...)`, `source <(...)`, `. <(...)`.
    (
        "a program from process substitution",
        re.compile(
            r"(?m)(?:(?<![\w.-])(?:" + _SHELL + r"|source)|(?:^|[;&|(])\s*\.)\s+(?:-\S+\s+){0,4}<\("
        ),
    ),
    # `bash -c $CMD`, unquoted (the quoted form is a command name built at run time).
    (
        "a shell program from an expansion",
        re.compile(r"(?m)(?<![\w.-])" + _SHELL + r"\s+-\w*c\s+(?:\$\{?[A-Za-z_]|\$\(|`)"),
    ),
    # Inline code of a non-shell interpreter: the code is in the text, but the tier tables
    # do not know its library calls (`shutil.rmtree`, `fs.rmSync`, `unlink`).
    (
        "inline code",
        re.compile(
            r"(?im)" + _CMD + r"(?:"
            r"python[\d.]*(?:\s+-[^\s-][^\s]*){0,4}?\s+-[a-zA-Z]*c(?![\w-])"
            r"|(?:node(?:js)?|deno|bun)(?:\s+\S+){0,3}?\s+(?:-e|--eval|-p|--print)(?![\w-])"
            r"|ruby(?:\s+-\S+){0,4}?\s+-[a-zA-Z]*e(?![\w-])"
            r"|perl(?:\s+-\S+){0,4}?\s+-[a-zA-Z]*[eE](?![\w-])"
            r"|php(?:\s+-\S+){0,4}?\s+-r(?![\w-])"
            r"|osascript(?:\s+-\S+){0,4}?\s+-e(?![\w-])"
            r"|(?:pwsh|powershell)(?:\.exe)?(?:\s+-\S+){0,6}?\s+-(?:e|ec|en|enc|encodedcommand)(?![\w-])"
            r")"
        ),
    ),
    # `python3 <<'EOF'` and the like: the program is the here-document.
    (
        "a here-document program",
        re.compile(r"(?im)" + _CMD + _INTERP + r"(?:\s+-\S+){0,4}\s+(?:-\s+)?<<"),
    ),
)

# A literal each reason needs, checked first: the command-position patterns cost a scan
# per position, and most commands hold none of these (a benign 1 MiB input skips them).
_OPAQUE_GATES: dict[str, re.Pattern[str]] = {
    "eval": re.compile(r"(?i)eval"),
    "a command name built at run time": re.compile(r"[$`]"),
    "a program read from a pipe": re.compile(r"\|"),
    "a program from process substitution": re.compile(r"<\("),
    "a shell program from an expansion": re.compile(r"[$`]"),
    "inline code": re.compile(r"(?i)python|node|deno|bun|ruby|perl|php|osascript|pwsh|powershell"),
    "a here-document program": re.compile(r"<<"),
}


def opaque_matches(text: str) -> list[str]:
    """The :data:`OPAQUE_PATTERNS` reasons that apply to ``text``, in table order."""
    return [
        name
        for name, pattern in OPAQUE_PATTERNS
        if _OPAQUE_GATES[name].search(text) and pattern.search(text)
    ]


# A segment (up to the next `;`, `&`, `|`, newline, `(` or backtick) whose command only
# reads or prints text (v16): `grep sudo /var/log/auth.log`, `man sudo`, `echo sudo`. A
# privilege wrapper named there is data, not a command, so the privilege-escalation tier
# is not applied to it. Other segments of the same line still are.
#
# Not applied when the line can evaluate text (an interpreter or `xargs` after a pipe,
# `eval`/`source`/`exec`, a `sh -c` string, a backtick, `$(` or `<(`): `echo 'sudo ...' | sh`
# runs what the reader printed, so the wrapper there is a command, not data.
PRIV_ESC_EVAL_HINT = re.compile(
    r"(?i)\|\s*(?:\S*/)?(?:sudo\s+)?(?:(?:ba|z|da|k)?sh|python[\d.]*|perl|ruby|node|php|xargs"
    r"|source|eval)(?![\w.-])|(?<![\w-])(?:eval|source|exec)(?![\w-])|[`]|\$\(|\$\{[\s|]|<\("
    r"|(?<![\w-])(?:ba|z|da|k)?sh\s+-\w*c(?![\w-])"
)

PRIV_ESC_READER_SEGMENT = re.compile(
    r"(?im)(?:^|[;&|(`])[^\S\n]*(?:grep|egrep|fgrep|zgrep|rg|ag|man|which|whereis|type|apropos"
    r"|echo|printf|journalctl|locate)\b[^;&|\n(`]*"
)
