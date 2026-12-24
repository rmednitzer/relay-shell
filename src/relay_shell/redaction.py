"""Secret redaction for the audit trail.

Audited arguments are scrubbed before they are written. Treat audit records
and signed challenges as sensitive even after redaction. The audit log keeps
only output length and hash, never the body. This module covers the
*argument* surface, where a caller might pass a token or key inline.

Scope is deliberately bounded. The patterns target well-defined syntaxes:
PEM blocks, ``Authorization`` headers, ``Bearer``/``key=value`` pairs
(including the JSON-quoted-key shape ``"password": "x"`` — RED-6),
long-name CLI flags - matching either a double dash (``--password=...``,
``--token VALUE``) or the single-dash long-name style some Go-flavored
tools and PowerShell use (``-token=foo``, ``-Password VALUE``,
``-Credential VALUE``), including quoted values and escape-aware
backslash-space (the flag rule ignores the dash of a PowerShell
``Verb-Noun`` cmdlet such as ``Get-Credential`` so it does not over-scrub
the following token) - the PowerShell ``ConvertTo-SecureString 'plaintext'
-AsPlainText`` inline-secret idiom (WIN-1 / ADR 0011) - URL-embedded
credentials, a few cloud-provider assignment forms (AWS
``*_SECRET_ACCESS_KEY=``, Azure connection-string
``AccountKey=``/``SharedAccessKey=`` and SAS ``sig=``), and a handful of
provider token shapes. Short flags are overloaded. For example, the
compact ``-p<value>`` rule requires a MySQL-family CLI to avoid masking
SSH ports. Command-specific rules also cover positional passwords for
``htpasswd -b`` and ``wpa_passphrase``, inline curl cookies, simple
password pipes to ``sudo -S`` and ``chpasswd``, and password records fed
directly to ``chpasswd`` (v20). These depend on visible command syntax.
They cannot infer the expansion of a variable or a shell alias.

Beyond those syntaxes, a set of *structurally anchored* provider token
shapes is collapsed wherever they appear - a bare token in a JSON body or
a log line, not just behind a known prefix. These track the canonical
secret-scanning rulesets (gitleaks / GitHub secret scanning): GitHub PAT
and ``gh[pousr]_`` tokens, OpenAI ``sk-`` (including the
``sk-proj-``/``sk-svcacct-``/``sk-admin-`` prefixes), AWS access key ids,
Slack ``xox*`` tokens and incoming-webhook URLs, Google API keys (``AIza``)
and OAuth tokens (``ya29.``), Stripe ``sk_``/``rk_`` keys, GitLab ``glpat-``
tokens, npm ``npm_`` tokens, PyPI ``pypi-`` upload tokens, Anthropic
``sk-ant-`` keys, HuggingFace ``hf_`` tokens, and JWTs. The anchor is the
prefix and a length floor, never the value's character class, so the rule
survives a provider rotating its alphabet.

Preserve recognized shell structure (v19). A redacted span stands for one secret
value; it must not carry away a following command, redirect or substitution that the
operator would otherwise read in the audit record or in a signed challenge (ADR 0015).
Each pattern ends a bare value where the shell would end the word, and :func:`redact`
also lexes the text (quotes, escapes, ``$(...)``, backticks, comments, here-documents)
and cuts every match at the first character that is live shell syntax at that position:
an unquoted ``;`` ``&`` ``|`` ``<`` ``>`` ``(`` ``)`` backtick, newline or tab, or a
``$(`` or backtick inside double quotes. Whatever follows the cut is kept verbatim and
scanned again, and a value with nothing secret before the cut (``--password
"$(cat f)"``) is left as it is. A private-key block that spans an unquoted newline is
replaced line by line, so its line structure stays visible. The cost is that an
unquoted secret containing one of those characters is cut there and its tail recorded.

That lexing applies only to text a shell runs (:data:`SHELL_FIELDS`: ``command``,
``script``, ``stdin`` and session ``data``; a ``shell_script`` with a non-shell
interpreter is excluded by the server). Every other argument is literal data that no
shell parses (``env_json`` is parsed as JSON and copied into the environment), so
characters such as ``$(`` or ``;`` in it are not syntax and a matched value is replaced
whole: ``{"PASSWORD": "$(x)"}`` loses ``$(x)``. ``redact(text)`` lexes by default;
``shell=False`` gives the plain rules.

The compiled regex tables live in :mod:`relay_shell.patterns`.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from . import patterns

__all__ = [
    "SHELL_FIELDS",
    "IncompleteScan",
    "redact",
    "redact_args",
    "redact_args_counted",
    "redact_counted",
]

# Tool arguments whose text a shell runs, so redaction keeps their shell structure
# visible: the command line (`shell_exec`, `shell_spawn`, `ssh_exec`, `ssh_spawn`,
# `ssh_fanout`), a script (`shell_script`), `stdin` and the text typed into a session
# (`session_send` `data`). `stdin` is here on purpose: the policy classifies it as command
# text, and fed to a shell (`bash`, `sh -s`, `ssh host`) it runs; showing a command hidden
# in it matters more than the tail of a secret with live shell syntax in it that is piped
# to another program. Every other argument (`env_json`, paths, host names, numbers) is
# data and gets the plain rules.
SHELL_FIELDS: frozenset[str] = frozenset({"command", "script", "stdin", "data"})

# Every whole-match rule has a fixed, case-sensitive structural anchor. This
# substring gate skips the provider-token regexes on inputs that cannot match.
# Keep it conservative: a false positive costs a regex pass, a missing anchor
# could leak a secret.
_ORIGINAL_PREFIX_PATTERNS = patterns.REDACTION_PREFIX_PATTERNS

_WHOLE_MATCH_HINTS = (
    "-----BEGIN ",
    "gith_pat_",
    "github_pat_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "sk-",
    "hf_",
    "AKIA",
    "xox",
    "hooks.slack.com/services/",
    "AIza",
    "ya29.",
    "sk_",
    "rk_",
    "glpat-",
    "npm_",
    "pypi-",
    "ey",
    "hvs.",
    "hvb.",
    "hvr.",
    "discord",
)

# --- Shell lexing (v19) ---------------------------------------------------------------
#
# Per character: _LIVE where shell syntax acts (top level, inside `$(...)`, backticks or
# a subshell; here-document bodies count as live, since `bash <<EOF` runs them), _DQ
# inside double quotes (only `$(` and a backtick act there), _DATA where nothing acts
# (single quotes, `$'...'`, escaped characters, comments). The lexer is linear: it jumps
# between special characters with compiled searches.
_LIVE, _DQ, _DATA = 0, 1, 2
_LIVE_SPECIAL = re.compile(r"[\\'\"$#<()`\n]")
_DQ_SPECIAL = re.compile(r"[\\\"$`]")
_ANSI_C_BODY = re.compile(r"(?:[^'\\]|\\.)*'?", re.DOTALL)
_HEREDOC_WORD = re.compile(r"""(-?)[ \t]*(?:'([^'\n]*)'|"([^"\n]*)"|\\?([^\s;&|<>()'"`]+))""")
_COMMENT_START_AFTER = frozenset(" \t\n;&|()<>")
# Characters that may end a span when live; `$` only as the start of `$(`.
_STRUCTURE = re.compile(r"[;&|<>()`\n\t]|\$\(")
_WORD_BREAK = re.compile(r"[ ;&|<>()`\n\t]|\$(?=\()")


def _shell_states(text: str) -> bytearray:
    """Classify each character of ``text`` as live shell syntax, double-quoted or data."""
    n = len(text)
    states = bytearray(n)  # every character starts _LIVE
    stack: list[str] = []  # open contexts: "(", "$(", "`" (live) and '"' (double quote)
    heredocs: list[tuple[str, bool]] = []
    i = 0
    while i < n:
        if stack and stack[-1] == '"':
            m = _DQ_SPECIAL.search(text, i)
            j = m.start() if m else n
            states[i:j] = bytes([_DQ]) * (j - i)
            if m is None:
                break
            c = text[j]
            states[j] = _DQ
            if c == "\\":
                states[j : j + 2] = bytes([_DATA]) * len(states[j : j + 2])
                i = j + 2
            elif c == '"':
                stack.pop()
                i = j + 1
            elif c == "`":
                stack.append("`")
                i = j + 1
            elif text.startswith("(", j + 1):  # `$(`
                states[j + 1] = _DQ
                stack.append("$(")
                i = j + 2
            else:
                i = j + 1
            continue
        m = _LIVE_SPECIAL.search(text, i)
        if m is None:
            break
        j = m.start()
        c = text[j]
        i = j + 1
        if c == "\\":
            states[j : j + 2] = bytes([_DATA]) * len(states[j : j + 2])
            i = j + 2
        elif c == "'":
            k = text.find("'", j + 1)
            k = n - 1 if k < 0 else k
            states[j : k + 1] = bytes([_DATA]) * (k + 1 - j)
            i = k + 1
        elif c == '"':
            stack.append('"')
        elif c == "$":
            if text.startswith("'", j + 1):  # $'...' (ANSI-C quoting)
                body = _ANSI_C_BODY.match(text, j + 2)
                k = body.end() if body else j + 2
                states[j:k] = bytes([_DATA]) * (k - j)
                i = k
            elif text.startswith("(", j + 1):
                stack.append("$(")
                i = j + 2
        elif c == "(":
            stack.append("(")
        elif c == ")":
            if stack and stack[-1] in ("(", "$("):
                stack.pop()
        elif c == "`":
            if stack and stack[-1] == "`":
                stack.pop()
            else:
                stack.append("`")
        elif c == "#":
            if j == 0 or text[j - 1] in _COMMENT_START_AFTER:
                k = text.find("\n", j)
                k = n if k < 0 else k
                states[j:k] = bytes([_DATA]) * (k - j)
                i = k
        elif c == "<":
            if text.startswith("<<<", j):  # here-string, not a here-document
                i = j + 3
            elif text.startswith("<", j + 1):
                word = _HEREDOC_WORD.match(text, j + 2)
                if word:
                    delim = (
                        word.group(2) or word.group(3) or (word.group(4) or "").replace("\\", "")
                    )
                    if delim:
                        heredocs.append((delim, bool(word.group(1))))
                    i = word.end()
                else:
                    i = j + 2
        elif c == "\n" and heredocs:
            # Skip the bodies (left _LIVE, their quotes not parsed) up to each delimiter.
            pos = j + 1
            for delim, strip_tabs in heredocs:
                while pos < n:
                    end = text.find("\n", pos)
                    end = n if end < 0 else end
                    line = text[pos:end]
                    pos = end + 1
                    if (line.lstrip("\t") if strip_tabs else line) == delim:
                        break
            heredocs.clear()
            i = pos
    return states


def _structure_at(text: str, states: bytearray, start: int, end: int) -> int:
    """Index of the first live shell-syntax character in ``text[start:end]``, else -1."""
    pos = start
    limit = min(end + 1, len(text))  # lets a `$` at end - 1 see its `(`
    while pos < end:
        m = _STRUCTURE.search(text, pos, limit)
        if m is None or m.start() >= end:
            return -1
        k = m.start()
        state = states[k]
        if state == _LIVE or (state == _DQ and text[k] in "$`"):
            return k
        pos = k + 1
    return -1


_QUOTES_AND_SPACE = " \t\"'"
_LINE_BREAKS = re.compile(r"([\n\t])")
_PEM_HEADER_LINE = re.compile(r"[A-Za-z][A-Za-z-]*:")


def _redact_key_lines(span: str) -> tuple[str, int]:
    """Replace a private-key block that spans live lines piece by piece.

    Unquoted, every line of the block is a command of its own, so the line breaks (and
    tabs) stay. A marker, header or single-word (base64) line is replaced; a line with
    words separated by spaces is not key material and stays visible.
    """
    placeholder = patterns.REDACTION_PLACEHOLDER
    pieces = _LINE_BREAKS.split(span)
    count = 0
    for index, piece in enumerate(pieces):
        word = piece.strip()
        if not word or piece in ("\n", "\t"):
            continue
        if word.startswith("-----") or _PEM_HEADER_LINE.match(word) or len(word.split()) == 1:
            pieces[index] = placeholder
            count += 1
    return "".join(pieces), count


def _sub(pat: re.Pattern[str], text: str, shell: bool = True) -> tuple[str, int]:
    """Replace each value ``pat`` matches with the placeholder, never across shell syntax.

    The value is the match after its ``prefix`` group (the whole match when there is
    none); the prefix is kept. A value is cut at its first live shell-syntax character
    (see :func:`_structure_at`): the part before it is replaced, everything from it on is
    kept and searched again. A value that is empty or only quotes before the cut is not a
    secret and is left alone. A whole-match span (a private-key block) that holds a live
    newline or tab is replaced piece by piece so those stay (:func:`_redact_key_lines`).
    With ``shell`` false the text is data, not a command: nothing is cut and every match
    is replaced whole.
    """
    placeholder = patterns.REDACTION_PLACEHOLDER
    has_prefix = "prefix" in pat.groupindex
    states: bytearray | None = None
    out: list[str] = []
    count = 0
    changed = False
    emitted = 0  # text[:emitted] is already in `out`
    pos = 0
    while True:
        m = pat.search(text, pos)
        if m is None:
            break
        start = m.end("prefix") if has_prefix else m.start()
        end = m.end()
        cut = -1
        if shell:
            if states is None:
                states = _shell_states(text)
            cut = _structure_at(text, states, start, end)
        if cut >= 0 and not has_prefix and text[cut] in "\n\t":
            redacted, replaced = _redact_key_lines(text[start:end])
            if replaced:
                out.append(text[emitted:start])
                out.append(redacted)
                count += replaced
                changed = True
                emitted = end
            pos = max(end, m.start() + 1)
            continue
        stop = end if cut < 0 else cut
        value = text[start:stop]
        bare = value.strip(_QUOTES_AND_SPACE)
        if not bare:
            # Nothing secret before the cut (`--password "$(cat f)"`): leave it.
            pos = max(stop, m.start() + 1)
            continue
        # Keep an opening quote when the value is cut inside it: `"[REDACTED]$(cmd)"`.
        lead = value[0] if cut >= 0 and value[0] in "\"'" else ""
        out.append(text[emitted:start])
        out.append(lead + placeholder)
        changed = True
        if bare != placeholder:  # not a value an earlier rule already replaced
            count += 1
        emitted = pos = stop
    if not changed:
        return text, 0
    out.append(text[emitted:])
    return "".join(out), count


def _simple_words(text: str, states: bytearray, start: int) -> tuple[list[str], list[int], int]:
    """Return the shell words, their original offsets and the command boundary."""
    # Split only on live boundaries. This also handles a closing quote beyond
    # the audit scan window. Stop at substitutions, including inside double quotes.
    words: list[str] = []
    offsets: list[int] = []
    end = len(text)
    for boundary in _WORD_BREAK.finditer(text, start):
        i = boundary.start()
        if states[i] == _DATA or (states[i] == _DQ and text[i] not in "$`"):
            # A leading backslash-newline joins physical lines before word
            # splitting. Counting it as a word would shift password positions.
            if text[i] == "\n" and i == start + 1 and text[start] == "\\":
                start = i + 1
            continue
        if text[i] not in " \t":
            end = i
            break
        if i > start:
            words.append(text[start:i])
            offsets.append(start)
        start = i + 1
    if end > start and text[start] != "#":  # a trailing comment is not an argument
        words.append(text[start:end])
        offsets.append(start)
    return words, offsets, end


def _cookie_spans(words: list[str], offsets: list[int]) -> Iterator[tuple[int, int]]:
    """Consume curl option arguments once, including file names that resemble flags."""
    i = 0
    while i < len(words):
        word = words[i]
        if word == "--":
            break
        if patterns.CURL_VALUE_OPTION.fullmatch(word):
            i += 2
            continue
        cookie = patterns.CURL_COOKIE_OPTION.match(word)
        if cookie:
            skip = cookie.end()
            # An attached empty value leaves the next word untouched.
            if skip == len(word) and not word.endswith("="):
                i += 1
                skip = 0
            if i < len(words) and "=" in words[i][skip:]:
                yield offsets[i] + skip, offsets[i] + len(words[i])
        i += 1


def _htpasswd_index(words: list[str]) -> int | None:
    """Locate the password only when batch mode supplies it on the command line."""
    index = 0
    batch = stdout = False
    while index < len(words) and words[index].startswith("-"):
        flag = words[index]
        if flag == "--":
            index += 1
            break
        if not patterns.HTPASSWD_OPTION.fullmatch(flag):
            return None
        batch |= "b" in flag
        stdout |= "n" in flag
        index += 2 if flag.endswith(("C", "r")) else 1  # cost or rounds
    # -n omits the password file, never the username.
    return index + (1 if stdout else 2) if batch else None


def _credential_spans(
    text: str, states: bytearray, match: re.Match[str]
) -> Iterator[tuple[int, int]]:
    """Find credential words in one simple command, keeping offsets into the original."""
    cmd = match["cmd"]
    start = match.end()
    if cmd == "chpasswd":
        here = patterns.CHPASSWD_REDIRECT.match(text, start)
        if not here:
            return  # '< file' names a path
        start = here.end()
        if text[start - 1] == "\n":
            while line := patterns.CHPASSWD_RECORD.match(text, start):
                left, right = line.end("prefix"), line.end()
                cut = _structure_at(text, states, left, right)
                yield left, right if cut < 0 else cut
                start = right + 1
            return

    words, offsets, end = _simple_words(text, states, start)
    if not words:
        return

    if cmd == "curl":
        yield from _cookie_spans(words, offsets)
        return
    if cmd in ("htpasswd", "wpa_passphrase"):
        # wpa_passphrase takes an SSID and an optional passphrase.
        password = _htpasswd_index(words) if cmd == "htpasswd" else 1
        if password is not None and password < len(words):
            yield offsets[password], offsets[password] + len(words[password])
        return

    index = 0
    step = 1
    stop = len(words)
    record = cmd == "chpasswd"
    joined = cmd == "echo"
    if cmd == "chpasswd":
        stop = 1  # a here-string supplies one word
    else:
        pipe = patterns.PASSWORD_PIPE.match(text, end)
        if not pipe:
            return
        record = bool(pipe["records"])
        if cmd == "echo":
            index = int(words[0] in ("-n", "-e", "-ne", "-en"))
        else:
            raw = words[0].strip("\"'")
            fmt = raw.removesuffix(r"\n").removesuffix("\n")
            if fmt == "%s":
                index = 1
                joined = raw == fmt  # repeated %s without a newline forms one password
            elif record and fmt == "%s:%s":
                index, step, record = 2, 2, False  # alternating usernames and passwords
            elif record and fmt.endswith(":%s") and "%" not in fmt[:-2]:
                index, record = 1, False  # username in the format string
            if not pipe["records"] and not joined:
                stop = min(stop, index + 1)  # sudo reads only the first password line

    for i in range(index, stop, step):
        word = words[i]
        left, right = offsets[i], offsets[i] + len(word)
        if record:
            user, colon, _ = word.partition(":")
            if not colon or not user:
                continue
            left += len(user) + 1
            if word[0] in "\"'" and word[-1] == word[0]:
                right -= 1
        yield left, right
        if joined:
            record = False  # later words continue the password on the same line


def _redact_positionals(text: str) -> tuple[str, int]:
    """Mask before generic rules, so a keyword inside a password counts only once."""
    if not any(name in text for name in ("htpasswd", "wpa_passphrase", "curl", "sudo", "chpasswd")):
        return text, 0
    states = _shell_states(text)
    out: list[str] = []
    emitted = count = 0
    for match in patterns.POSITIONAL_COMMAND.finditer(text):
        # An escaped separator is part of the current word. Starting another
        # scan there would re-read the rest of the same command for each one.
        sep = match.start() - 1
        if states[match.start("cmd")] != _LIVE or (sep >= 0 and states[sep] == _DATA):
            continue
        for start, end in _credential_spans(text, states, match):
            value = text[start:end]
            bare = value.strip(_QUOTES_AND_SPACE)
            if start < emitted or not bare or bare == patterns.REDACTION_PLACEHOLDER:
                continue
            out.append(text[emitted:start])
            # A live substitution may follow an opening quote in the
            # middle of the value (`curl -b sid="...$(cmd)"`).
            if end < len(text) and states[end] == _DQ and states[start] != _DQ:
                out.append('"')
            out.append(patterns.REDACTION_PLACEHOLDER)
            emitted = end
            count += 1
    if not count:
        return text, 0
    out.append(text[emitted:])
    return "".join(out), count


def _apply(pat: Any, repl: str, text: str, shell: bool = True) -> tuple[str, int]:
    if isinstance(pat, re.Pattern):
        return _sub(pat, text, shell)
    # A patched table entry that is not a compiled pattern (tests): plain substitution.
    out = pat.sub(repl, text)
    placeholder = patterns.REDACTION_PLACEHOLDER
    return out, max(out.count(placeholder) - text.count(placeholder), 0)


def redact(text: str, *, shell: bool = True) -> str:
    """Replace secret-looking spans in ``text`` with a placeholder.

    ``shell`` says ``text`` is run by a shell, so no span may remove its shell syntax;
    pass ``False`` for literal data (see :data:`SHELL_FIELDS`).
    """
    return redact_counted(text, shell=shell)[0]


def redact_counted(text: str, *, shell: bool = True) -> tuple[str, int]:
    """:func:`redact`, plus the number of spans it replaced."""
    placeholder = patterns.REDACTION_PLACEHOLDER
    out, total = _redact_positionals(text) if shell else (text, 0)
    out, n = _apply(patterns.URL_CREDS_PATTERN, "", out, shell)
    total += n
    out, n = _apply(patterns.URL_TOKEN_USERINFO_PATTERN, "", out, shell)
    total += n
    # These prefix rules have mandatory literal anchors. An inexpensive
    # substring gate avoids repeated full-buffer regex scans when no matching
    # credential syntax can occur (notably large PowerShell command lines).
    # Keep the hints in the same order as REDACTION_PREFIX_PATTERNS and fail
    # closed on table growth: an unlisted pattern is always evaluated.
    prefix_hints = (
        ("authorization",),
        ("cookie",),
        ("bearer",),
        ("key", "secret", "token", "pass", "pwd", "credential"),
        ("key", "secret", "token", "pass", "pwd", "credential"),
        ("secret",),
        ("key",),
        ("sig=",),
        ("key=",),
        ("signature=",),
        ("pass", "pwd", "secret", "token", "key", "credential"),
        ("convertto-securestring",),
    )
    lowered = out.lower()
    for index, (pat, repl) in enumerate(patterns.REDACTION_PREFIX_PATTERNS):
        # Only skip a known built-in regex, never a patched or new rule.
        is_builtin = (
            index < len(_ORIGINAL_PREFIX_PATTERNS) and pat is _ORIGINAL_PREFIX_PATTERNS[index][0]
        )
        if (
            is_builtin
            and out.isascii()
            and not any(hint in lowered for hint in prefix_hints[index])
        ):
            continue
        out, n = _apply(pat, repl, out, shell)
        total += n
        # A substitution may introduce a marker but does not introduce a new
        # credential prefix absent from the input; reevaluate for safety.
        lowered = out.lower()
    for pat, repl in patterns.COMMAND_SCOPED_PREFIX_PATTERNS:
        out, n = _apply(pat, repl, out, shell)
        total += n
    if any(hint in out for hint in _WHOLE_MATCH_HINTS):
        for pat in patterns.REDACTION_PATTERNS:
            out, n = _apply(pat, placeholder, out, shell)
            total += n
    if patterns.MYSQL_FAMILY_CLI_PATTERN.search(out):
        out, n = _apply(patterns.MYSQL_COMPACT_PASSWORD_PATTERN, "", out, shell)
        total += n
    return out, total


# P1 (2026-07-15 perf pass): `_scrub_str` keeps only the first `max_len` chars
# of the redacted result, so a surviving secret must *start* within them.
# Scanning only `max_len + margin`, instead of the ~two-dozen-regex table over a
# multi-MB `command`/`stdin`/`env_json` argument on `Relay.run`'s hot path,
# removes the dominant per-call CPU cost. This rests on the patterns being
# *truncation-safe*: a secret beginning in the kept prefix must still collapse
# when the scan window severs its far end. Two shapes exist:
#   1. Greedy-run patterns (Bearer, `key=value`, provider tokens) match whatever
#      is visible, so a truncated secret still collapses on its head.
#   2. Delimiter-terminated patterns must be bounded or have an end fallback:
#      the PEM block bounds its body to 8 KB (RED-2, < margin); the quoted
#      CLI-flag value falls back to an end-of-line branch (RED-8) so a truncated
#      quoted value still collapses instead of leaking its post-space tail. A
#      quoted header value whose closing quote lies beyond the window (or, with no
#      quote before the header name or value, beyond 4 KB) falls to the bare
#      branch, which still takes the scheme and the credential (v19).
# The margin covers the 8 KB PEM bound. Recognition of a password pipe
# additionally needs its receiving command within the window. An arbitrary
# echo or printf without that context must stay visible.
_REDACT_SCAN_MARGIN = 16384


class IncompleteScan(ValueError):
    """Redacting a signed effect field would leave part of the input unexamined."""


@dataclass(slots=True)
class _Scan:
    require_full_scan: bool
    replaced: int = 0


def _scrub_str(
    text: str,
    max_len: int,
    scan: _Scan | None = None,
    shell: bool = True,
    *,
    password_records: bool = False,
) -> str:
    scanned = text[: max_len + _REDACT_SCAN_MARGIN]
    tail = len(text) - len(scanned)
    if tail and scan is not None and scan.require_full_scan:
        # A long secret can shrink to a single marker. The rendered size
        # alone cannot tell the approver whether we saw the final command.
        raise IncompleteScan(
            f"the command, script or target exceeds the {len(scanned)}-character redaction scan"
        )
    if password_records:
        scanned, count = _sub(patterns.CHPASSWD_RECORD, scanned, shell)
        if scan is not None:
            scan.replaced += count
    red, replaced = redact_counted(scanned, shell=shell)
    if scan is not None:
        scan.replaced += replaced
    overflow = len(red) - max_len  # redacted chars beyond the cap (scanned part)
    if overflow > 0 or tail > 0:
        # Beyond the scan window the count includes the unscanned tail, so the
        # "+N" hint is never misleadingly small.
        red = red[:max_len] + f"...(+{max(overflow, 0) + tail})"
    return red


def _scrub(value: Any, max_len: int, scan: _Scan, shell: bool) -> Any:
    if isinstance(value, bytes):
        # RED-4: bytes would otherwise fall through unredacted. No wrapper
        # passes bytes today; decode defensively (lossy, never raises).
        value = value.decode("utf-8", errors="replace")
    if isinstance(value, str):
        return _scrub_str(value, max_len, scan, shell)
    if isinstance(value, dict):
        # RED-5: scrub keys too; a nested caller-supplied dict could carry a
        # secret in a key. A key is data, never shell text.
        return {
            (_scrub_str(k, max_len, scan, False) if isinstance(k, str) else k): _scrub(
                v, max_len, scan, shell
            )
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_scrub(v, max_len, scan, shell) for v in value]
    return value


def redact_args(
    args: dict[str, Any], max_len: int = 500, shell_fields: frozenset[str] = SHELL_FIELDS
) -> dict[str, Any]:
    """Return a redacted, length-bounded copy of an audit-argument mapping.

    The arguments named in ``shell_fields`` are shell text and keep their shell
    structure (see :func:`redact`); every other argument is data and is redacted with
    the plain rules, a matched value replaced whole.
    """
    return redact_args_counted(args, max_len, shell_fields)[0]


def redact_args_counted(
    args: dict[str, Any],
    max_len: int,
    shell_fields: frozenset[str] = SHELL_FIELDS,
    *,
    require_full_scan: bool = False,
) -> tuple[dict[str, Any], int]:
    """:func:`redact_args` with a caller-chosen value cap, plus the number of spans replaced.

    The signed confirmation challenge (ADR 0015) uses this with its own caps instead of
    the audit record's 500 characters, and states the count, so the operator can see
    that what they sign is not the full text. With ``require_full_scan`` an unscanned
    tail raises :class:`IncompleteScan`. The caller still checks the rendered size.
    """
    scan = _Scan(require_full_scan)
    out = {}
    command = args.get("command")
    for key, value in args.items():
        if (
            key == "stdin"
            and key in shell_fields
            and isinstance(value, str)
            and value
            and isinstance(command, str)
            and len(command) <= _REDACT_SCAN_MARGIN
            and patterns.CHPASSWD_COMMAND.fullmatch(command)
        ):
            out[key] = _scrub_str(value, max_len, scan, password_records=True)
        else:
            out[key] = _scrub(value, max_len, scan, key in shell_fields)
    return out, scan.replaced
