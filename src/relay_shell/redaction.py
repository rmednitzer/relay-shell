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
directly to ``chpasswd`` (v20). A direct ``sudo -S`` also masks the first input
record. A literal ``sh -c`` argument can be read after removing one level of
quotes. These depend on visible command syntax.
They cannot infer the expansion of a variable or a shell alias.

Beyond those syntaxes, a set of *structurally anchored* provider token
shapes is collapsed wherever they appear - a bare token in a JSON body or
a log line, not just behind a known prefix. These track the canonical
secret-scanning rulesets (gitleaks / GitHub secret scanning): GitHub PAT
and ``gh[pousr]_`` tokens, OpenAI ``sk-`` (including the
``sk-proj-``/``sk-svcacct-``/``sk-admin-`` prefixes), AWS access key ids,
Slack ``xox*`` and ``xapp-`` tokens and incoming-webhook URLs, Google API keys (``AIza``)
and OAuth tokens (``ya29.``), Stripe ``sk_``/``rk_`` keys, GitLab access, runner,
deploy and OAuth tokens, npm ``npm_`` tokens, PyPI ``pypi-`` upload tokens, Anthropic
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
``$(``, ``${ `` or backtick inside double quotes. Whatever follows the cut is kept verbatim and
scanned again, and a value with nothing secret before the cut (``--password
"$(cat f)"``) is left as it is. A private-key block that spans an unquoted newline is
replaced line by line, so its line structure stays visible. The cost is that an
unquoted secret containing one of those characters is cut there and its tail recorded.

A value stands on the line of its keyword (v22): ``TOKEN=`` at the end of a line does not
take the first word of the next one, which is a command. A line that a backslash continues
is one line, so an option on its second part is found. If the backslash separates a value
from its own option, only some of the rules find the value.

A value is not the command either (v22). Behind an assignment or a redirect a shell looks
for the command, so the next word is none of ``TOKEN= reboot``, ``x=token: reboot`` and
``>token: reboot``, and in ``TOKEN="" gh api "x"`` the second quote opens no value. Outside
quotes a value ends at the first blank, a header value behind its credential. ``stdin`` and
here-documents can be YAML or an environment file, where ``x=token: abc`` holds a value.
There, and in quotes, only the forms with ``TOKEN=`` are kept apart. For a standalone
shell, a plain input stream and a single literal here-document instead use script rules.

In text typed into a session (``data``) a control character is a key (v22). The terminal or
line editor acts on Backspace, Ctrl-U or Ctrl-C before a shell sees the quote around it. So
a key ends a value even inside quotes, and what follows counts as unquoted, because the key
can have removed a quote. Only Ctrl-C, Ctrl-U and the marks of a paste at the start of a
line leave the reading as it is. A carriage return is the Enter key. A password typed with a
correction in it is cut there too. In a command line or script, which no terminal reads,
these are ordinary characters. A ``stdin`` that holds one is read both ways: ``ssh -tt``
passes it to a terminal. A CRLF there is only the end of a line.

The command in a pair of backticks is read as the shell gets it that runs it, without the
backslashes that the outer one removes (v22). Behind a single backtick nothing runs, unless
more is typed, so a command or script goes on there as if it were an ordinary character. In
PowerShell it is one, but two in different strings count as a pair, and a quoted secret
between them is cut at a blank. An interactive ``zsh`` runs what follows a ``#``, so a typed
comment is read as ordinary text. If the redactor cannot close it (an open quote or backtick,
``<<``, a trailing backslash, a backslash inside quotes or backticks, or ``$(`` inside double
quotes), nothing behind it counts as quoted.

``${ command; }`` runs a command in ``bash`` 5.3 (v22). Older shells find another end for some
of these. If that changes which quotes count, or if only a parser can tell where the command
ends, nothing behind it counts as quoted. In ``stdin`` it can be a part of a file for another
program, so it ends no value there. ``$$`` is the process ID, and its second character starts
no command, but a value ends at ``$$(`` as well: in a Makefile that is a substitution.

The same holds wherever ``bash``, ``dash``, ``zsh``, ``ksh`` and ``mksh`` do not agree on which
quotes are a pair (v22), for example behind a quote in ``"${x#...}"`` or in ``(( ))`` that is not
a part of a plain string, or behind a ``case`` in ``$( )``. A marker there could cover a command
that one of them runs. ADR 0015 (SC-17) lists these places.

The text is read once. A marker can cover a ``#`` or a quote, so what is left keeps its
reading for the rules that follow.

That lexing applies only to text a shell runs (:data:`SHELL_FIELDS`: ``command``,
``script``, ``stdin`` and session ``data``; a ``shell_script`` with a non-shell
interpreter is excluded by the server). Every other argument is literal data that no
shell parses (``env_json`` is parsed as JSON and copied into the environment), so
characters such as ``$(`` or ``;`` in it are not syntax and a matched value is replaced
whole: ``{"PASSWORD": "$(x)"}`` loses ``$(x)``. In ``env_json`` a value ends with its JSON
string (v22), so ``{"TOKEN": "", "PATH": "/x"}`` still shows the second variable.
``redact(text)`` lexes by default; ``shell=False`` gives the plain rules.

The compiled regex tables live in :mod:`relay_shell.patterns`.
"""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from functools import cached_property
from itertools import zip_longest
from typing import Any

from . import patterns, shellsyntax

__all__ = [
    "SHELL_FIELDS",
    "IncompleteScan",
    "MaskReview",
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
    "ASIA",
    "xapp-",
    "xox",
    "hooks.slack.com/services/",
    "AIza",
    "ya29.",
    "sk_",
    "rk_",
    "glpat-",
    "glrt-",
    "gldt-",
    "gloas-",
    "npm_",
    "pypi-",
    "ey",
    "hvs.",
    "hvb.",
    "hvr.",
    "discord",
)

# --- Shell lexing (v19, v22) ----------------------------------------------------------
#
# Per character: _LIVE where shell syntax acts (top level, inside `$(...)`, backticks or
# a subshell; here-document bodies count as live, since `bash <<EOF` runs them), _DQ
# inside double quotes (only `$(` and a backtick act there), _DATA where nothing acts
# (single quotes, `$'...'`, escaped characters, comments). The lexer is linear: it jumps
# between special characters with compiled searches.
_LIVE, _DQ, _DATA = 0, 1, 2
# Keys in typed text: a terminal acts on them (Ctrl-C, Ctrl-U, Backspace, Esc) before a shell
# sees the line. Behind one everything stays _LIVE, because it can have removed an opening
# or a closing quote. Only _CLEARS_LINE (Ctrl-C, Ctrl-U, the marks of a paste) at the start
# of a line leaves the reading as it is.
_KEYS = r"\x00-\x08\x0b\x0c\x0e-\x1f\x7f"
_KEY = re.compile(f"[{_KEYS}]")
_KEY_OR_ENTER = re.compile(f"[\r{_KEYS}]")
_KEY_OR_LONE_CR = re.compile(f"[{_KEYS}]|\r(?!\n)")  # CRLF is how a file can end its lines
_CLEARS_LINE = re.compile(r"[\x03\x15]|\x1b\[20[01]~")
_LIVE_SPECIAL = re.compile(rf"\\(?![{_KEYS}])|['\"$#<()}}`\n{_KEYS}]")
_DQ_SPECIAL = re.compile(rf"\\(?![{_KEYS}])|['\"$}}`{_KEYS}]|[<>](?=(?:\\\n)*\()")
# The rest of `$'...'` (ANSI-C quoting).
_ANSI_C = re.compile(r"(?P<quote>(?:\\\n)*')(?:[^'\\]|\\.)*+'?", re.DOTALL)
# Behind a `$`: the second one of the process ID, the start of a substitution, or that of the
# `${ command; }` that bash 5.3 runs.
_PID = re.compile(r"(?:\\\n)*\$")
_OPENS = re.compile(r"(?:\\\n)*\(")
_FUNCTION = re.compile(r"(?:\\\n)*\{(?:\\\n)*[ \t\n|]")
# One made of plain words and strings. Every shell that reads such a text ends it at the same `}`.
_PLAIN_FUNCTION = re.compile(
    rf"""\{{[ \t\n|]((?:[\w \t\n;./:=,+@%^~*?|&-]|\$\w|\$\{{\w+\}}|'[^'"\\`$}}\n{_KEYS}]*'"""
    rf"""|"(?:[^"'\\`$}}\n{_KEYS}]|\$\w|\$\{{\w+\}})*")*+)\}}"""
)
# A shell finds the second backtick before it reads what stands between the two, and it
# removes these backslashes there.
_BACKTICKS = re.compile(rf"`(?:[^`\\{_KEYS}]|\\[^{_KEYS}])*+`")
_BRACE = re.compile(r"(?:\\\n)*\{")
# The rest of a `$((...))` on one line with names, numbers, operators and plain expansions. A
# `<<` is a shift there for every shell.
_TERM = (
    r"(?:[\w \t\[\]+*/%&|^~!?:=,.<>-]|(?<=\w)#|\$[\w#]"
    r"|\$\{#?\w++(?:\[[\w@*]++\])?(?::?[-+=?]\w*+)?\}|\$\([\w \t%+./:=-]*+\))"
)
_ARITHMETIC = re.compile(rf"\((?:{_TERM}|\((?:{_TERM}|\({_TERM}*+\))*+\))*+\)\)")
# Behind the brace of `${x"y"}`, `${x:"y"}` and `${x$(y)}`: a quote or an expansion where the
# operator belongs. It makes no difference if everything up to the last brace is plain.
_JOINS = r"(?:\\\n)*+"  # lines that a backslash continues
_MALFORMED = re.compile(
    rf"{_JOINS}(?:[!@*#?$-]|(?:\w|\\\n)*+)(?!(?:{_TERM}|\$\({_ARITHMETIC.pattern})*+\}})"
    rf"""{_JOINS}:?{_JOINS}(?:["'`]|\\(?!\n)|\$[({{])"""
)
# A string in `"${x#"$y"}"` that every shell reads in the same way. `"${x#"${x%% *}"}"` has one.
_PLAIN_STRING = re.compile(
    r"""'[^'"$`\\{}\n]*'|"(?:[^"$`\\{}\n]|\$(?:\w++|[@*])"""
    r"""|\$\{\w++(?:\[[\w@*]++\])?(?:(?:##?|%%?)[^'"$`\\{}()<>\n]*+)?\})*+\""""
)
_CASE = re.compile(r"(?<![\w-])c(?:\\\n)*a(?:\\\n)*s(?:\\\n)*e(?=[ \t\n\\])")
# In a here-document: a character that a backslash quotes, the process ID, or the start of a
# command or of a value.
_COMMAND_START = re.compile(r"\\.|`|\$(?:\\\n)*[$({]", re.DOTALL)
# A `${...}` that ends at its first `}`, which `${x:}` does not.
_PLAIN_VALUE = r"""\$\{(?!(?:\w*+|\W):\})[^'"$`\\{}]*+\}"""
# One with an operator behind which a shell reads on as usual: strings, escapes, other values. A
# command and a single quote do not belong to it.
_HELD = rf"""[^'"$`\\{{}}]|\\.|\$(?:\$|(?![({{'"`\\]))|\$\({_ARITHMETIC.pattern}|{_PLAIN_VALUE}"""
_VALUE = (
    r"\$\{\w++(?:\[[\w@*]++\])?(?::?[-+=?]|[#%/^,]|:(?=[\w \t]))"
    rf"""(?:{_HELD}|"(?:{_HELD})*+")*+\}}|{_PLAIN_VALUE}"""
)
# Such a value, or the start of one in which single quotes are plain text.
_VALUE_START = re.compile(rf"{_VALUE}|\$\{{\w++:?[-+=?]", re.DOTALL)
# One step in a `$(...)` that a here-document holds, outside and inside double quotes. There is
# none for a comment, another here-document, backticks and a `$'...'`.
_EXPANSION = (
    rf"{_VALUE}|\$\({_ARITHMETIC.pattern}|\$\((?!(?:\\\n)*\()"
    r"""|\$(?:[$#]|(?![({'"`\\]))"""
)
_STEP = re.compile(
    rf"""[\w \t\n;./:=,+@%^~*?!|&>{{}}\[\]-]++|(?<=\w)#|<(?!(?:\\\n)*[<(])|\\.|'[^']*+'|[()"]"""
    rf"|{_EXPANSION}",
    re.DOTALL,
)
_QUOTED_STEP = re.compile(rf"""[^"$`\\]++|\\.|"|\$(?=")|{_EXPANSION}""", re.DOTALL)
_PARENTHESIS = re.compile(r"[()]")
_BRACKET = re.compile(r"[\[\]]")
_REMOVED = re.compile(r"\\([\\$`])")
_REMOVED_IN_QUOTES = re.compile(r'\\([\\$`"])')
_HEREDOC_WORD = re.compile(  # as far as every shell reads it in the same way
    rf"""(-?)[ \t]*((?:'[^'\n{_KEYS}]*'|"[^"$`\\\n{_KEYS}]*"|\\[^\n{_KEYS}]|\$(?![('"{{])"""
    rf"""|[^ \t\n;&|<>()'"`\\${_KEYS}])++)(?=[ \t\n;&|<>()]|\Z)"""
)
_QUOTING = re.compile(r"""\\(.)|['"]""")
_QUOTES = re.compile("[\"']")
_COMMENT_START_AFTER = re.compile(r"[ \t\n;&|()<>]")
# A comment that leaves nothing open for a shell that runs it, as zsh does at its prompt.
_CLOSED_COMMENT = re.compile(
    rf"""(?:[^\\'"`<{_KEYS}]|<(?!<)|\\[^{_KEYS}]|'[^'\\{_KEYS}]*'"""
    rf"""|"(?:[^"\\`${_KEYS}]|\$(?!\())*"|`[^`\\{_KEYS}]*`)*+"""
)
# A line that goes on in the next one, where quotes are not read: no comment and no key in it.
_CONTINUED = re.compile(rf"(?m)^(?!(?:.*[ \t;&|()<>`])?#)(?:[^\\\n{_KEYS}]|\\[^\n{_KEYS}])*+\\\n")
_JOINED = re.compile(r"\\\n")
# Characters that may end a span when live, or in any case if they are such a key; `$`
# only as the start of `$(` or `${ `.
_STRUCTURE = re.compile(rf"[;&|<>()`\n\t{_KEYS}]|\${_OPENS.pattern}|\${_FUNCTION.pattern}")
_COMMAND_END = re.compile(rf"[;&|<>()`\n]|\$(?={_OPENS.pattern})")
_WORD_BREAK = re.compile(r"[ \t\n]")
_BLANK = re.compile(r"[ \t]")
_LINE_END = re.compile(r"\n")
_WORD_EDGE = re.compile(rf"[ \t\n;&|<>()`{_KEYS}]")
# A word behind which the shell still looks for the command: `NAME=`, `NAME+=` or `NAME[i]=`,
# also behind an option (`--setenv=NAME=x`); the end of a word that began inside brackets
# (`a[1 + 1]=x`, `x=${y:-a b}c`); an option with an empty value (`--token=`). `$x= "y"` is
# PowerShell.
_ASSIGNMENT = re.compile(
    r"(?:\\\n)*(?:--?(?:[\w-]|\\\n)++=)?[A-Za-z_](?:\w|\\\n)*+(?:\[[^\]\n]*\])?(?:\\\n)*\+?="
    r"|[^\[\]{}]*[\]}](?!\Z)"
    r"|[^$](?s:.*)[\w-]=\Z"
)
_SETS = re.compile(r"[=<>\]}]")  # no assignment and no redirect is without one of these

_Spans = list[tuple[int, int]]
_Edits = list[tuple[int, int, str]]  # in order: text[start:end] becomes the string


@dataclass(slots=True)
class _Reading:
    """How a shell reads a text: what quotes cover, and where a command can follow a word."""

    lines: str  # the text as it gets there
    states: bytearray
    bodies: _Spans  # here-documents
    commands: set[int]  # ends of the words behind which a command can stand

    def in_body(self, pos: int) -> bool:
        """Whether ``pos`` is inside a here-document."""
        return _inside(self.bodies, pos)

    def edited(self, edits: _Edits) -> _Reading:
        """Return the reading after ``edits``, in which the rest of the text means the same."""
        states = bytearray()
        pos = 0
        for start, end, new in edits:
            states += self.states[pos:start] + self.states[start : start + 1] * len(new)
            pos = end
        states += self.states[pos:]
        moved = _moved_by(edits)
        return _Reading(
            _edited(self.lines, edits),
            states,
            [(moved(start), moved(end)) for start, end in self.bodies],
            {moved(end) for end in self.commands},
        )


def _inside(spans: _Spans, pos: int) -> bool:
    """Whether ``pos`` is in one of the ``spans``, which are in order."""
    k = bisect_left(spans, (pos + 1, 0))
    return k > 0 and pos < spans[k - 1][1]


def _moved_by(edits: _Edits) -> Callable[[int], int]:
    """Return the function from an index before ``edits`` to the same place after them."""
    ends = [0]
    shifts = [0]
    for start, end, new in edits:
        ends.append(end)
        shifts.append(shifts[-1] + len(new) - (end - start))
    return lambda index: index + shifts[bisect_right(ends, index) - 1]


def _edited(text: str, edits: _Edits) -> str:
    out: list[str] = []
    pos = 0
    for start, end, new in edits:
        out += (text[pos:start], new)
        pos = end
    return "".join((*out, text[pos:]))


def _mark_data(text: str, states: bytearray, start: int, end: int, state: int = _DATA) -> int:
    """Mark a quoted span up to its first editing key. Return the key's place, else -1."""
    key = _KEY.search(text, start, end)
    if key:
        end = key.start()
    states[start:end] = bytes([state]) * (end - start)
    return end if key else -1


def _plain_function_end(text: str, pos: int) -> int:
    """Return where the command in braces at ``pos`` ends, or -1 if only a parser can tell.

    A `}` ends it where a command could start. Elsewhere it is an argument or, in a `case`, a
    pattern. The other ways to hide one need a character that a plain command does not have.
    """
    m = _PLAIN_FUNCTION.match(text, pos)
    if not m or "case" in m[1]:
        return -1
    commands = m[1].rstrip(" \t\n")
    return m.end() if commands.endswith(";") or "\n" in m[1][len(commands) :] else -1


def _goes_on_from(text: str, states: bytearray, pos: int) -> int:
    """Return where the text before ``pos`` ends, without the line breaks that join the two."""
    while pos > 1 and text[pos - 1] == "\n" and states[pos - 1] == _DATA:
        pos -= 2
    return pos


def _starts_word(text: str, states: bytearray, pos: int) -> bool:
    """Whether a word starts at ``pos``, so that a ``#`` there makes a comment."""
    pos = _goes_on_from(text, states, pos)
    return pos == 0 or (
        states[pos - 1] != _DATA and _COMMENT_START_AFTER.match(text, pos - 1) is not None
    )


def _closes_more(text: str, start: int, end: int) -> bool:
    """Whether ``text[start:end]`` has a `)` for a parenthesis that opens before it."""
    level = 0
    for m in _PARENTHESIS.finditer(text, start, end):
        level += 1 if m[0] == "(" else -1
        if level < 0:
            return True
    return False


class _Subscripts:
    """Tells whether an ``a[...]`` or ``$[...]`` is open, asked at one place after the other."""

    def __init__(self, text: str, states: bytearray, bodies: _Spans) -> None:
        self._text, self._states, self._bodies = text, states, bodies
        self._left = [m.start() for m in _BRACKET.finditer(text)][::-1]
        self._open: list[bool] = []  # each `[` that is open, and whether it is one of these
        self._count = 0

    def open_at(self, pos: int) -> bool:
        """Whether one is open at ``pos``."""
        text = self._text
        while self._left and self._left[-1] < pos:
            at = self._left.pop()
            if self._states[at] != _LIVE or _inside(self._bodies, at):
                continue
            if text[at] == "[":
                last = _goes_on_from(text, self._states, at) - 1
                self._open.append(last >= 0 and (text[last] in "$_]" or text[last].isalnum()))
                self._count += self._open[-1]
            elif self._open:
                self._count -= self._open.pop()
        return self._count > 0


def _substitution_end(text: str, pos: int, end: int) -> int:
    """Return where the `$(...)` or `$((...))` at ``pos`` ends, -1 if that is not certain."""
    start = pos
    stack: list[str] = []  # what closes each open parenthesis and string
    while True:
        quoted = bool(stack) and stack[-1] == '"'
        step = (_QUOTED_STEP if quoted else _STEP).match(text, pos, end)
        if not step:
            return -1
        pos = step.end()
        if stack and step[0] == stack[-1]:
            stack.pop()
        elif step[0] == '"':
            stack.append('"')
        elif step[0] == "$(" or (step[0] == "(" and not quoted):
            stack.append(")")
        if not stack:
            # A `)` can end a pattern of `case`.
            return -1 if _CASE.search(text, start, pos) else pos


def _no_open_command(text: str, pos: int, end: int) -> bool:
    """Whether each command in the here-document ``text[pos:end]`` is certain to end in it."""
    while m := _COMMAND_START.search(text, pos, end):
        start, pos = m.start(), m.end()
        if m[0][0] == "\\" or m[0][-1] == "$":
            continue
        if m[0][-1] == "(":
            pos = _substitution_end(text, start, end)
        else:
            found = (_BACKTICKS if m[0] == "`" else _VALUE_START).match(text, start, end)
            pos = found.end() if found else -1
        if pos < 0:
            return False
    return True


def _body_end(text: str, pos: int, word: str, strip_tabs: bool) -> int:
    """Return where the here-document at ``pos`` ends, whose delimiter is written as ``word``.

    Return -1 where shells do not agree on it: if a line that a backslash continues has a part
    in the end, or if a command in the document can be open there. A plain ``sh`` reads that
    command first.
    """
    delim = _QUOTING.sub(r"\1", word)
    start = pos
    before = ""  # the part of the line that stands on the ones before
    joined = False
    while pos < len(text):
        end = text.find("\n", pos)
        end = len(text) if end < 0 else end
        line = text[pos:end].lstrip("\t") if strip_tabs else text[pos:end]
        if line == delim or (joined and before + line == delim):
            certain = not joined and (delim != word or _no_open_command(text, start, pos))
            return min(end + 1, len(text)) if certain else -1
        pos = min(end + 1, len(text))
        joined = delim == word and (len(line) - len(line.rstrip("\\"))) % 2 == 1
        before = (before + line[:-1])[: len(delim) + 1] if joined else ""
    return pos


def _lex(
    text: str, states: bytearray, bodies: _Spans, inner: _Spans, typed: bool, script: bool
) -> int:
    """Mark in ``states`` what quotes, escapes and comments cover.

    List the here-documents in ``bodies`` and the commands in backticks in ``inner``, which are
    not read here. Return where the reading ends: at the first place behind which it is not
    certain what counts as quoted, else at the end of the text.
    """
    n = len(text)
    # The open contexts: '"' (double quote) and, live, "(" and "$(" (also `<(`). Another "(" is
    # added to both parentheses of `((` and to those in it: it may be arithmetic.
    stack: list[str] = []
    opened: list[int] = []  # where each of them starts
    depth = 0  # number of `$(` in `stack`
    braces: list[int] = []  # length of `stack` at each open `${`
    cases = [m.start() for m in _CASE.finditer(text)][::-1]  # the ones not looked at yet
    case = -1  # the last one that can be a command
    heredocs: list[tuple[str, bool]] = []
    places: set[int] = set()  # the `depth` where they start, -1 for a doubtful one
    subscripts = _Subscripts(text, states, bodies)
    fresh = 0  # start of the line, or the end of a key that cleared it
    closed = 0  # end of the last typed comment that leaves nothing open
    glued = -1  # end of the last one: a `#` there is a part of its word
    doubt = -1  # end of a `(...)` in a word: a `#` there may be a part of it
    i = 0
    while i < n:
        quoted = bool(stack) and stack[-1] == '"'
        param = bool(braces) and braces[-1] == len(stack)  # directly in `${...}`
        m = (_DQ_SPECIAL if quoted else _LIVE_SPECIAL).search(text, i)
        j = m.start() if m else n
        if quoted:
            states[i : j + 1] = bytes([_DQ]) * (min(j + 1, n) - i)
        if m is None:
            break
        c = text[j]
        i = j + 1
        if c in "\"'" and ((quoted and param) or (stack and stack[-1].endswith("(("))):
            plain = _PLAIN_STRING.match(text, j)
            if not plain or (not quoted and _PARENTHESIS.search(plain[0])):
                return j  # `"${x#'"'}"`, `((1 ' ))`: it is not certain which quotes are a pair
            i = plain.end()
            if (key := _mark_data(text, states, j, i, _DQ)) >= 0:
                return key
        elif quoted and c in "<>":
            if param:  # bash runs the `<(...)` in `"${x#<(...)}"`
                states[j] = _LIVE
                return j
        elif quoted and c in "\"'":
            if c == '"':
                stack.pop()
                opened.pop()
        elif c == "\\":
            i = min(j + 2, n)
            states[j:i] = bytes([_DATA]) * (i - j)
        elif c == '"':
            stack.append('"')
            opened.append(j)
        elif c == "`":
            if pair := _BACKTICKS.match(text, j):
                i = pair.end()
                states[i - 1] = states[j]
                inner.append((j + 1, i - 1))
            elif typed:  # the second one can follow in another call
                until = _KEY.search(text, i)
                stop = until.start() if until else n
                inner.append((i, stop))
                return stop
            # Else nothing behind it runs. In PowerShell it is an escape, so the quotes count.
        elif c == "$":
            if quoted and text.startswith("\\\n", i):
                return j  # zsh and ksh do not join these two lines
            if pid := _PID.match(text, i):  # no `$(` or `${ ` starts with the second one
                i = pid.end()
                states[j + 1 : i] = bytes([_DATA]) * (i - j - 1)
                if _OPENS.match(text, i):  # but for `make` one does, so a value ends there
                    states[i - 1] = states[j]
            if not quoted and (body := _ANSI_C.match(text, i)):  # $'...'
                first = text.find("'", body.end("quote")) + 1 or n
                i = body.end()
                if i != first or (stack and stack[-1].endswith("((")):
                    return j  # a plain `sh` ends the string at its first quote
                if (key := _mark_data(text, states, j, i)) >= 0:
                    return key
            elif pid:
                continue
            elif opens := _OPENS.match(text, i):
                i = opens.end()
                states[j + 1 : i - 1] = bytes([_DATA]) * (i - j - 2)
                if arithmetic := _ARITHMETIC.match(text, i):
                    i = glued = arithmetic.end()
                    continue
                stack.append("$(")
                opened.append(j)
                depth += 1
            elif script and _FUNCTION.match(text, i):
                states[j] = _LIVE
                end = _plain_function_end(text, i)
                if end < 0:
                    return j  # it is not certain where it ends
                inside = bytearray(end - i)
                _lex(text[i:end], inside, [], [], typed, script)
                states[i:end] = inside
                i = end
            elif brace := _BRACE.match(text, i):
                if _MALFORMED.match(text, brace.end()):
                    return j  # a plain `sh` takes that for an operator
                braces.append(len(stack))
        elif c == "}":
            if param:
                braces.pop()
        elif c == "'":
            i = text.find("'", i) + 1 or n
            if (key := _mark_data(text, states, j, i)) >= 0:
                return key
        elif c == "(":
            before = _goes_on_from(text, states, j) - 1
            process = before >= 0 and text[before] in "<>" and states[before] == _LIVE  # `<(...)`
            if param and not process:
                continue  # `${x%%(*}`
            double = False
            if stack and not process:
                double = stack[-1].endswith("((")
                if not double and text[before] == "(":
                    stack[-1] += "("
                    double = True
            stack.append("$(" if process else "((" if double else "(")
            opened.append(j)
            depth += process
        elif c == ")":
            if param or not stack:
                continue
            start = opened.pop()
            if stack.pop()[0] == "$":
                while cases and cases[-1] < j:
                    at = cases.pop()
                    if states[at] == _LIVE and not _inside(bodies, at):
                        case = at
                if case > start:
                    return j  # it can end a pattern of `case`, not the substitution
                if depth in places:
                    return j  # shells differ in where a document that starts in it is
                glued = i
                depth -= 1
            elif not _starts_word(text, states, start):
                doubt = i  # `a=(1)`, `@(a)` or `f()`
        elif c == "#":
            if j == fresh and j and text[j - 1] != "\n":
                return j  # behind a key: a comment, or a part of a word that is pasted
            head = _goes_on_from(text, states, j)  # where the word of the `#` can start
            if head != glued and _starts_word(text, states, head):
                end = text.find("\n", j)
                end = n if end < 0 else end
                if braces or subscripts.open_at(j):
                    return j  # `${x:- #}` and `a[ #]=1` have no comment
                if not typed:
                    double = bool(stack) and stack[-1].endswith("((")
                    if double or head == doubt or (stack and _closes_more(text, j, end)):
                        return j  # nor have `((a # b))` and `a=(1)#b`
                    i = end
                    states[j:i] = bytes([_DATA]) * (i - j)
                elif j >= closed:  # read it as zsh does, if the next line is then the same
                    comment = text[j:end]
                    nested = stack and ("(" in comment or ")" in comment)
                    if nested or "${" in comment or not _CLOSED_COMMENT.fullmatch(comment):
                        return j
                    closed = end
        elif c == "<":
            if text.startswith("<<", i):  # here-string, not a here-document
                i += 2
            elif text.startswith("<", i):
                i += 1
                word = _HEREDOC_WORD.match(text, i)
                if braces or not word:  # `${x:-<<E}` has no here-document either
                    return j
                # A plain `sh` finds one in `((x<<2))` and in `a[x<<2]=1` too, where others shift.
                shift = subscripts.open_at(j) or (bool(stack) and stack[-1].endswith("(("))
                heredocs.append((word[2], bool(word[1])))
                places.add(-1 if shift else depth)
                i = word.end()
                states[word.start(2) : i] = bytes([_DATA]) * len(word[2])
        elif c == "\n":
            fresh = i
            if not heredocs:
                continue
            if braces or places != {depth}:
                return j  # shells differ in where the document starts
            # Skip the bodies (left _LIVE, their quotes not parsed) up to each delimiter.
            spans: _Spans = []
            for delim, strip_tabs in heredocs:
                end = _body_end(text, i, delim, strip_tabs)
                if end < 0:
                    return j
                spans.append((i, end))
                i = end
            if _KEY.search(text, fresh, i):
                return fresh
            bodies.extend(spans)
            heredocs.clear()
            places.clear()
            fresh = i
        else:  # a key
            clears = _CLEARS_LINE.match(text, j)
            if not clears or stack or text[fresh:j].strip(" \t"):
                return j
            i = fresh = clears.end()
    return n


def _before_commands(text: str, states: bytearray, skip: dict[int, int], stop: int) -> set[int]:
    """Find where a word ends behind which a shell still looks for the command.

    That is an assignment (``NAME=value``) or the target of a redirect. ``skip`` has the spans
    that are not a part of this command, and ``stop`` is where the reading ends.
    """
    ends: set[int] = set()

    def beyond(pos: int) -> int:
        while (end := skip.get(pos, pos)) > pos:
            pos = end
        return pos

    around: list[tuple[int, bool]] = []  # the word around each open `(`, and if it is a target
    pos = word = beyond(0)  # start of the current word
    target = False  # whether a redirect takes it
    while m := _WORD_EDGE.search(text, pos, stop):
        i, pos = m.start(), m.end()
        c, state = m[0], states[i]
        if c == "`" and state != _DATA:
            pos = beyond(pos)
            pos += text.startswith("`", pos)  # the word around it goes on
            continue
        if state != _LIVE:
            continue
        if c == ")" and around:
            word, target = around.pop()
            continue
        if c == "(":
            around.append((word, target))
            target = False
        elif c in " \t":
            if i > word and (target or _ASSIGNMENT.match(text, word, i)):
                ends.add(i)
            target = target and i == word
        elif c in "<>":
            target = True
        elif not (c in "&|" and i and text[i - 1] in "<>"):  # else `>&` or `>|`
            target = False
        word = pos = beyond(pos)
    if stop < len(text):
        ends.update(_perhaps_before_commands(text, stop))
    return ends


def _perhaps_before_commands(text: str, start: int) -> Iterator[int]:
    """Find such words in ``text[start:]``, where no quote counts and each blank ends one.

    One that starts anywhere can go on up to a word that has a quote like one before it, or
    that follows a key, a substitution or an escape.
    """
    sign = _SETS.search(text)
    first = sign.start() if sign else len(text)
    before = set(_QUOTES.findall(text, first, start))
    word = start
    target = key = joined = False
    for m in _WORD_EDGE.finditer(text, start):
        i, c = m.start(), m[0]
        if i > word:
            quotes = set(_QUOTES.findall(text, max(word, first), i))
            if (
                target
                or _ASSIGNMENT.match(text, word, i)
                or (key and "=" in text[word:i])
                or (first < word and (key or joined or quotes & before))
            ):
                yield i
            before |= quotes
            key = False
        target = c in "<>" or (target and i == word)
        last = text[i - 1] if i > start else ""
        if _KEY.match(c):
            key = True
        elif c == "\n" and not _KEY.match(last):  # Ctrl-V can put a line end into the line
            key = False
        joined = last == "\\" or (c in ")`" and i > start)
        word = m.end()


def _shell_input(text: str, *, document: bool = False) -> str | None:
    """A standalone, literal shell reader. Return its document or "" for stdin.

    With a wrapper, an option taking a value, a script name or another
    command there can be a different reader. Keep the data rules then.
    """
    if len(text) > _REDACT_SCAN_MARGIN or "sh" not in text:
        return None
    header = text.partition("<<")[0] if document else text
    if not re.fullmatch(r"[a-z/ \t-]+\n?", header):
        return None
    parsed = shellsyntax.lex(text)
    if not parsed.parsed or parsed.unread or len(parsed.lines) != 1:
        return None
    words = parsed.lines[0]
    body = ""
    if document:
        if len(words) < 3 or words[-2] != ("<<", shellsyntax.OP):
            return None
        delimiter, kind = words[-1]
        if kind != shellsyntax.QUOTED or not isinstance(delimiter, shellsyntax.Word):
            return None
        doc = delimiter.heredoc
        if doc is None or not doc.quoted or doc.strip_tabs:
            return None
        if text.partition("\n")[2].removesuffix("\n") != doc.body + doc.delimiter:
            return None
        body = doc.body
        words = words[:-2]
    if not words or words != [(arg, shellsyntax.WORD) for arg in header.split()]:
        return None
    name = words[0][0]
    if not re.fullmatch(r"(?:/(?:usr/)?bin/)?(?:ba|da|z|k|mk|a)?sh", name):
        return None
    for option, _ in words[1:]:
        if name.endswith("bash") and option in {"--norc", "--noprofile"}:
            continue
        if not re.fullmatch(r"-[esu]+", option):
            return None
    return body


def _read(text: str, typed: bool, script: bool, *, document: bool = True) -> _Reading:
    """Read ``text`` as a shell does, which gets it from a terminal if it is ``typed``."""
    states = bytearray(len(text))  # every character starts _LIVE
    bodies: _Spans = []
    inner: _Spans = []
    stop = _lex(text, states, bodies, inner, typed, script)
    for start, end in (*bodies, (stop, len(text))):  # where no quote counts
        for m in _CONTINUED.finditer(text, start, end):
            states[m.end() - 1] = _DATA  # no line ends here
    commands: set[int] = set()
    if script and _SETS.search(text):
        commands = _before_commands(text, states, dict((*bodies, *inner)), stop)
    for start, end in inner:
        command = _read_inner(text[start:end], states[start - 1] == _DQ, typed, script)
        states[start:end] = command.states
        bodies += ((start + first, start + last) for first, last in command.bodies)
        commands.update(start + pos for pos in command.commands)
    if document and script and not typed and len(bodies) == 1 and not inner:
        # Only a single quoted here-document, with independent agreement
        # on its exact extent. Read the body once, without further descent.
        start, end = bodies[0]
        body = _shell_input(text, document=True)
        if (
            body
            and end == len(text)
            and start == text.find("\n") + 1
            and text.startswith(body, start)
        ):
            nested = _read(body, False, True, document=False)
            states[start : start + len(body)] = nested.states
            commands.update(start + pos for pos in nested.commands)
            bodies = [(start + i, start + j) for i, j in nested.bodies]
            bodies.append((start + len(body), end))
    bodies.sort()
    return _Reading(text, states, bodies, commands)


def _read_inner(text: str, quoted: bool, typed: bool, script: bool) -> _Reading:
    """Read a command in backticks as the shell gets it that runs it: with fewer backslashes."""
    removed = _REMOVED_IN_QUOTES if quoted else _REMOVED
    places = [m.start() - k for k, m in enumerate(removed.finditer(text))]
    reading = _read(removed.sub(r"\1", text), typed, script)
    return reading.edited([(pos, pos, "\\") for pos in places])


@dataclass(frozen=True, slots=True)
class _Source:
    """What reads a text, which decides what is shell syntax in it."""

    shell: bool = True  # a shell runs it, else it is data
    json: bool = False  # data in strings, each of which means something of its own
    typed: bool | None = None  # through a terminal; None: possibly (the `stdin` of `ssh -tt`)
    script: bool = True  # False: it can as well be a file for another program (`stdin`)


_LITERAL = _Source(shell=False, typed=False)
_JSON = _Source(shell=False, typed=False, json=True)
_JSON_STRING = re.compile(r'"((?:[^"\\]|\\.)*+)"?', re.DOTALL)
_JSON_NUMBER = re.compile(r"(?<!')[\w.+-]*(?=[\s,\]}])")  # or a word, or nothing
_FIELD_SOURCES = {
    "command": _Source(typed=False),
    "script": _Source(typed=False),
    "stdin": _Source(script=False),
    "data": _Source(typed=True),
    "line": _Source(typed=True),
}


@dataclass(slots=True)
class MaskReview:
    """Whether an actual replacement could cover several words. Keep no input."""

    broad: bool = False

    def observe(self, value: str) -> None:
        if not self.broad and any(c.isspace() or c in ";&|()`<>$" for c in value):
            self.broad = True


class _Text:
    """One version of a text: what the rules search in it, and how a shell reads it.

    In typed text CR is the Enter key and the other control characters are keys. In a script
    each of them is an ordinary character. A text that holds one and may be either is read
    both ways, and a value ends where one of the two ends it. Every view has the offsets of
    ``text``.
    """

    def __init__(self, text: str, source: _Source, review: MaskReview | None = None) -> None:
        self.review = review
        self.text = text
        self.source = source
        key = _KEY_OR_ENTER if source.typed else _KEY_OR_LONE_CR
        self.keys = source.typed is not False and key.search(text) is not None
        typed = text.replace("\r", "\n")
        script = _KEY_OR_ENTER.sub("~", text)
        self.lines = typed if self.keys else script
        self._ways = [(typed, True)] if source.typed or self.keys else []
        if not source.typed:
            self._ways.append((script, False))

    @cached_property
    def readings(self) -> list[_Reading]:
        """Return how a shell reads the text, once for each way it may get it."""
        return [_read(text, typed, self.source.script) for text, typed in self._ways]

    def edited(self, edits: _Edits) -> _Text:
        """Return the view after ``edits``. The rest is not read again.

        A marker can cover a `#` or a quote, which a new reading would miss.
        """
        if self.review is not None:
            for start, end, _ in edits:
                self.review.observe(self.text[start:end])
                if self.review.broad:
                    break
        new = _Text(_edited(self.text, edits), self.source, self.review)
        if self.source.shell:
            new.readings = [reading.edited(edits) for reading in self.readings]
        elif self.source.json:
            moved = _moved_by(edits)
            new.strings = [
                (moved(start), min(moved(last), moved(end)), moved(end))
                for start, last, end in self.strings
            ]
        return new

    @cached_property
    def probe(self) -> str:
        """Return the text in which the rules with a prefix search."""
        # A value neither starts behind a key nor goes on after one. `<` is no part of a bare
        # value and no blank, so the patterns stop there, and a line full of keys is read once.
        probe = _KEY.sub("<", self.lines) if self.keys else self.text
        # CR marks a line that goes on: an option may follow it, but a bare value ends there.
        return _JOINED.sub(lambda m: m[0] if self._line_ends(m.end() - 1) else "\r\r", probe)

    def _line_ends(self, pos: int) -> bool:
        return any(r.states[pos] == _LIVE and r.lines[pos] == "\n" for r in self.readings)

    @cached_property
    def strings(self) -> list[tuple[int, int, int]]:
        """Return where each JSON string starts, where its content ends and where it ends."""
        return [(m.start(), m.end(1), m.end()) for m in _JSON_STRING.finditer(self.text)]

    def json_end(self, start: int, end: int) -> int:
        """Index where the JSON string or number at ``start`` ends, or -1 if not before ``end``."""
        if not self.strings:
            return -1  # no JSON
        size = len(self.text)
        k = bisect_right(self.strings, (start, size, size)) - 1
        opening, last, closed = self.strings[k] if k >= 0 else (0, 0, 0)
        if start < closed:
            stop = closed if start == opening else last
        else:
            number = _JSON_NUMBER.match(self.text, start)
            stop = number.end() if number else end
        return stop if stop < end else -1

    def structure_at(self, start: int, end: int) -> int:
        """Index of the first shell syntax or key in ``text[start:end]`` for a reading, else -1."""
        found = [_structure_at(r.lines, r.states, start, end) for r in self.readings]
        return min((cut for cut in found if cut >= 0), default=-1)


def _structure_at(text: str, states: bytearray, start: int, end: int) -> int:
    """Index of the first live shell-syntax character or key in ``text[start:end]``, else -1."""
    pos = start
    limit = min(end + 1, len(text))  # lets a `$` at end - 1 see its `(`
    while pos < end:
        m = _STRUCTURE.search(text, pos, limit)
        if m is None or m.start() >= end:
            return -1
        k = m.start()
        state = states[k]
        runs = state == _DQ and (m[0] == "`" or (text[k] == "$" and m[0][-1] == "("))
        if state == _LIVE or runs or _KEY.match(text, k):
            return k
        pos = k + 1
    return -1


def _first_live(pat: re.Pattern[str], text: str, states: bytearray, start: int, end: int) -> int:
    """Index of the first live character in ``text[start:end]`` that ``pat`` finds, else -1."""
    for m in pat.finditer(text, start, end):
        if states[m.start()] == _LIVE:
            return m.start()
    return -1


_QUOTES_AND_SPACE = " \t\"'"
_BETWEEN = _QUOTES_AND_SPACE + "\r\n=:>"  # a keyword and its value
# `NAME= word`: nothing is assigned. A blank before the `=` or a quoted word is another language.
_NOTHING_ASSIGNED = re.compile(r"""[\w\]+-]=\r*[ \t\n][ \t\r\n]*(?!["'])""")
# At the start of a value: a quote that closes, as the second of two or before a blank, or a
# blank directly behind a quote.
_CLOSED_QUOTE = re.compile(r"""(?<=")"|(?<=')'|["'](?:[ \t\n]|\Z)|(?<=["'])[ \t\n]""")
_LINE_BREAKS = re.compile(f"[\n\r\t{_KEYS}]")
_KEY_LINE = re.compile(f"[^\n\r\t{_KEYS}]+")
_PEM_HEADER_LINE = re.compile(r"[A-Za-z][A-Za-z-]*:")


def _key_line_edits(text: str, start: int, end: int) -> _Edits:
    """Return the edits that replace a private-key block across live lines piece by piece.

    Unquoted, every line of the block is a command of its own, so the line breaks (and
    tabs) stay. A marker, header or single-word (base64) line is replaced; a line with
    words separated by spaces is not key material and stays visible.
    """
    edits: _Edits = []
    for m in _KEY_LINE.finditer(text, start, end):
        word = m[0].strip()
        if word.startswith("-----") or _PEM_HEADER_LINE.match(word) or len(word.split()) == 1:
            edits.append((*m.span(), patterns.REDACTION_PLACEHOLDER))
    return edits


def _value_end(view: _Text, match: int, start: int, end: int, header: bool) -> tuple[int, int]:
    """Return where the value ``[start:end]`` has to end, and where to go on without it.

    ``match`` is where the keyword starts. The first result is -1 if the value may stay
    whole. The second is -1 unless the match took a word for a value that is none.
    """
    probe = view.probe
    name = match + len(probe[match:start].rstrip(_BETWEEN)) - 1  # last character of the keyword
    limit = end
    inside = False  # whether quotes or a here-document hold the keyword
    for reading in view.readings:
        lines, states = reading.lines, reading.states
        line = _first_live(_LINE_END, lines, states, match, start)
        if line >= 0:
            return -1, line + 1  # that word is on the next line
        cut = _structure_at(lines, states, start, limit)
        limit = limit if cut < 0 else cut
        in_body = reading.in_body(name)
        inside |= in_body or states[name] != _LIVE
        if in_body:
            continue
        # Outside quotes the value ends at the first blank, or where the keyword's word ends
        # if a command can follow that.
        blank = _first_live(_BLANK, lines, states, name, limit)
        before_command = blank in reading.commands
        if 0 <= blank < start:
            if before_command:
                return -1, blank + 1
            blank = _first_live(_BLANK, lines, states, start, limit)
        if blank >= 0 and header and not before_command:  # a scheme and its credential
            words = patterns.HEADER_WORDS.match(probe, start, limit)
            blank = words.end() if words else start
        limit = limit if blank < 0 else blank
    nothing = _NOTHING_ASSIGNED.match(probe, name)
    if nothing and nothing.end() == start:
        return -1, start
    if inside and _CLOSED_QUOTE.match(view.lines, start):
        return start, -1
    return (limit if limit < end else -1), -1


def _sub(pat: re.Pattern[str], view: _Text) -> tuple[_Text, int]:
    """Replace each value ``pat`` matches with the placeholder, never across shell syntax.

    The value is the match after its ``prefix`` group (the whole match when there is
    none); the prefix is kept. A value is cut at its first live shell-syntax character
    (see :func:`_structure_at`) and where its word ends (:func:`_value_end`): the part
    before the cut is replaced, everything from it on is kept and searched again. A value
    that is empty or only quotes before the cut is not a secret and is left alone. A
    whole-match span (a private-key block) that holds a live newline or tab is replaced
    piece by piece so those stay (:func:`_key_line_edits`). Text that is data, not a
    command, is not cut, and every match in it is replaced whole.
    """
    placeholder = patterns.REDACTION_PLACEHOLDER
    text = view.text
    shell = view.source.shell
    has_prefix = "prefix" in pat.groupindex
    header = "hq" in pat.groupindex
    # A record for `chpasswd` is a line, whatever is in it.
    in_words = shell and has_prefix and pat is not patterns.CHPASSWD_RECORD
    probe = view.probe if in_words else view.lines if view.keys else text
    edits: _Edits = []
    count = pos = 0
    while m := pat.search(probe, pos):
        start = m.end("prefix") if has_prefix else m.start()
        end = m.end()
        cut = resume = -1
        if in_words:
            cut, resume = _value_end(view, m.start(), start, end, header)
        elif shell:
            cut = view.structure_at(start, end)
        elif view.source.json:
            cut = view.json_end(start, end)
        if resume >= 0:
            pos = resume
            continue
        if cut >= 0 and not has_prefix and _LINE_BREAKS.match(view.lines, cut):
            lines = _key_line_edits(text, start, end)
            edits += lines
            count += len(lines)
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
        lead = cut >= 0 and value[0] in "\"'"
        edits.append((start + lead, stop, placeholder))
        if bare != placeholder:  # not a value an earlier rule already replaced
            count += 1
        pos = stop
    return (view.edited(edits), count) if edits else (view, 0)


def _command_end(text: str, states: bytearray, start: int) -> int:
    """Return where the simple command around ``start`` ends."""
    # Only live separators count. This also handles a closing quote beyond the
    # audit scan window. Stop at substitutions, including inside double quotes.
    for boundary in _COMMAND_END.finditer(text, start):
        i = boundary.start()
        if states[i] == _LIVE or (states[i] == _DQ and text[i] in "$`"):
            return i
    return len(text)


def _simple_words(
    text: str, states: bytearray, start: int, end: int
) -> tuple[list[str], list[int]]:
    """Return the shell words of a simple command that ends at ``end``, and their offsets."""
    words: list[str] = []
    offsets: list[int] = []
    for boundary in _WORD_BREAK.finditer(text, start, end):
        i = boundary.start()
        if states[i] != _LIVE:
            # A leading backslash-newline joins physical lines before word
            # splitting. Counting it as a word would shift password positions.
            if text[i] == "\n" and i == start + 1 and text[start] == "\\":
                start = i + 1
            continue
        if i > start:
            words.append(text[start:i])
            offsets.append(start)
        start = i + 1
    if end > start and text[start] != "#":  # a trailing comment is not an argument
        words.append(text[start:end])
        offsets.append(start)
    return words, offsets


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
    text: str, states: bytearray, match: re.Match[str], own: int, end: int
) -> Iterator[tuple[int, int]]:
    """Find credential words in one simple command, keeping offsets into the original.

    The command ends at ``end`` and its own words at ``own``, which is earlier when a key
    is followed by the name of another command.
    """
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
        own = _command_end(text, states, start)

    words, offsets = _simple_words(text, states, start, own)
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


def _redact_positionals(view: _Text) -> tuple[_Text, int]:
    """Mask before generic rules, so a keyword inside a password counts only once."""
    text = view.text
    if not any(name in text for name in ("htpasswd", "wpa_passphrase", "curl", "sudo", "chpasswd")):
        return view, 0
    # As typed text if it can be that: what follows a key may be a command, not an argument.
    lines, states = view.readings[0].lines, view.readings[0].states
    keys = [m.start() for m in _KEY.finditer(lines)]
    commands = [
        match
        for match in patterns.POSITIONAL_COMMAND.finditer(_KEY.sub("\n", lines))
        # An escaped separator is part of the current word. Starting another
        # scan there would re-read the rest of the same command for each one.
        if states[match.start("cmd")] == _LIVE
        and (match.start() == 0 or states[match.start() - 1] != _DATA)
    ]
    edits: _Edits = []
    done = 0
    command_end = word = -1
    for match, following in zip_longest(commands, commands[1:]):
        if match.start() < word:  # a record that an earlier `chpasswd` reads, not a command
            continue
        if match.start() > command_end:  # else a key started it within the last command
            command_end = _command_end(lines, states, match.end())
        own = command_end
        if following and following.start() <= command_end:
            own = following.start()
        for word, end in _credential_spans(lines, states, match, own, command_end):
            # A key may take the command away: what follows it on the line is not its argument.
            line = max(match.start(), lines.rfind("\n", match.start(), word) + 1)
            key = bisect_left(keys, line)
            if key < len(keys):
                end = min(end, max(word, keys[key]))
            cut = view.structure_at(word, end)
            end = end if cut < 0 else cut
            end -= word < end and text.startswith("\r\n", end - 1)
            value = text[word:end]
            bare = value.strip(_QUOTES_AND_SPACE)
            if word < done or not bare or bare == patterns.REDACTION_PLACEHOLDER:
                continue
            # A live substitution may follow an opening quote in the
            # middle of the value (`curl -b sid="...$(cmd)"`).
            opened = end < len(text) and states[end] == _DQ and states[word] != _DQ
            edits.append((word, end, '"' * opened + patterns.REDACTION_PLACEHOLDER))
            done = end
    return (view.edited(edits), len(edits)) if edits else (view, 0)


def _apply(pat: Any, repl: str, view: _Text) -> tuple[_Text, int]:
    if isinstance(pat, re.Pattern):
        return _sub(pat, view)
    # A patched table entry that is not a compiled pattern (tests): plain substitution.
    out = pat.sub(repl, view.text)
    placeholder = patterns.REDACTION_PLACEHOLDER
    added = out.count(placeholder) - view.text.count(placeholder)
    return _Text(out, view.source), max(added, 0)


def _source(shell: bool, field: str) -> _Source:
    if shell:
        return _FIELD_SOURCES.get(field, _Source())
    return _JSON if field == "env_json" else _LITERAL


def redact(text: str, *, shell: bool = True, field: str = "") -> str:
    """Replace secret-looking spans in ``text`` with a placeholder.

    ``shell`` says ``text`` is run by a shell, so no span may remove its shell syntax;
    pass ``False`` for literal data (see :data:`SHELL_FIELDS`). ``field`` names the tool
    argument it comes from, which tells whether a terminal reads it. Without a name a text
    with control characters is read both ways.
    """
    return redact_counted(text, shell=shell, field=field)[0]


def redact_counted(
    text: str, *, shell: bool = True, field: str = "", review: MaskReview | None = None
) -> tuple[str, int]:
    """:func:`redact`, plus the number of spans it replaced."""
    if shell and field in ("", "command", "script") and "sh" in text:
        match = patterns.SHELL_COMMAND_STRING.fullmatch(text)
        if match:
            nested = _literal_program(text, match, review)
            if nested is not None:
                return nested
    return _redact_text(text, shell, field, review)


def _literal_program(
    text: str, match: re.Match[str], review: MaskReview | None
) -> tuple[str, int] | None:
    """One static ``sh -c`` argument. Read it once after removing the outer quotes.

    Do not infer the result of expansions. Require an exact quote round trip
    so an edit cannot rewrite any unrelated part of the command.
    """
    parsed = shellsyntax.lex(text)
    if not parsed.parsed or parsed.unread or len(parsed.lines) != 1 or len(parsed.lines[0]) != 3:
        return None
    program, kind = parsed.lines[0][-1]
    if (
        kind != shellsyntax.QUOTED
        or not isinstance(program, shellsyntax.Word)
        or program.substitutions
    ):
        return None
    original = match["argument"]
    quote = original[0]

    def render(value: str) -> str:
        if quote == '"':
            value = value.translate(str.maketrans({ch: "\\" + ch for ch in '\\`"$'}))
        return quote + value + quote

    if render(program) != original:
        return None
    shown, count = _redact_text(program, True, "script", review)
    start, end = match.span("argument")
    return text[:start] + render(shown) + text[end:], count


def _redact_text(text: str, shell: bool, field: str, review: MaskReview | None) -> tuple[str, int]:
    placeholder = patterns.REDACTION_PLACEHOLDER
    view, total = _Text(text, _source(shell, field), review), 0
    if shell:
        view, total = _redact_positionals(view)
    for pat in (patterns.URL_CREDS_PATTERN, patterns.URL_TOKEN_USERINFO_PATTERN):
        view, n = _apply(pat, "", view)
        total += n
    # These prefix rules have mandatory literal anchors. An inexpensive
    # substring gate avoids repeated full-buffer regex scans when no matching
    # credential syntax can occur (notably large PowerShell command lines).
    # Keep the hints in the same order as REDACTION_PREFIX_PATTERNS and fail
    # closed on table growth: an unlisted pattern is always evaluated.
    names = ("key", "secret", "token", "pass", "pwd", "credential", "session", "assertion", "psk")
    prefix_hints = (
        ("authorization",),
        ("cookie",),
        ("bearer",),
        names,
        names,
        ("secret",),
        ("key",),
        ("sig=",),
        ("key=",),
        ("signature=",),
        names,
        ("convertto-securestring",),
    )
    lowered = view.text.lower()
    for index, (pat, repl) in enumerate(patterns.REDACTION_PREFIX_PATTERNS):
        # Only skip a known built-in regex, never a patched or new rule.
        is_builtin = (
            index < len(_ORIGINAL_PREFIX_PATTERNS) and pat is _ORIGINAL_PREFIX_PATTERNS[index][0]
        )
        if (
            is_builtin
            and view.text.isascii()
            and not any(hint in lowered for hint in prefix_hints[index])
        ):
            continue
        view, n = _apply(pat, repl, view)
        total += n
        # A substitution may introduce a marker but does not introduce a new
        # credential prefix absent from the input; reevaluate for safety.
        lowered = view.text.lower()
    for pat, repl in patterns.COMMAND_SCOPED_PREFIX_PATTERNS:
        view, n = _apply(pat, repl, view)
        total += n
    if any(hint in view.text for hint in _WHOLE_MATCH_HINTS):
        for pat in patterns.REDACTION_PATTERNS:
            view, n = _apply(pat, placeholder, view)
            total += n
    if patterns.MYSQL_FAMILY_CLI_PATTERN.search(view.text):
        view, n = _apply(patterns.MYSQL_COMPACT_PASSWORD_PATTERN, "", view)
        total += n
    return view.text, total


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
    review: MaskReview | None = None


def _scrub_str(
    text: str,
    max_len: int,
    scan: _Scan | None = None,
    shell: bool = True,
    *,
    field: str = "",
    password_records: bool = False,
    sudo_password: bool = False,
) -> str:
    scanned = text[: max_len + _REDACT_SCAN_MARGIN]
    tail = len(text) - len(scanned)
    if tail and scan is not None and scan.require_full_scan:
        # A long secret can shrink to a single marker. The rendered size
        # alone cannot tell the approver whether we saw the final command.
        raise IncompleteScan(
            f"the command, script or target exceeds the {len(scanned)}-character redaction scan"
        )
    if sudo_password:
        first = scanned.partition("\n")[0].removesuffix("\r")
        if first:
            scanned = patterns.REDACTION_PLACEHOLDER + scanned[len(first) :]
            if scan is not None and first != patterns.REDACTION_PLACEHOLDER:
                scan.replaced += 1
                if scan.review is not None:
                    scan.review.observe(first)
    review = scan.review if scan else None
    if password_records:
        records, count = _sub(
            patterns.CHPASSWD_RECORD, _Text(scanned, _source(shell, field), review)
        )
        scanned = records.text
        if scan is not None:
            scan.replaced += count
    red, replaced = redact_counted(scanned, shell=shell, field=field, review=review)
    if scan is not None:
        scan.replaced += replaced
    overflow = len(red) - max_len  # redacted chars beyond the cap (scanned part)
    if overflow > 0 or tail > 0:
        # Beyond the scan window the count includes the unscanned tail, so the
        # "+N" hint is never misleadingly small.
        red = red[:max_len] + f"...(+{max(overflow, 0) + tail})"
    return red


def _scrub(value: Any, max_len: int, scan: _Scan, shell: bool, field: str) -> Any:
    if isinstance(value, bytes):
        # RED-4: bytes would otherwise fall through unredacted. No wrapper
        # passes bytes today; decode defensively (lossy, never raises).
        value = value.decode("utf-8", errors="replace")
    if isinstance(value, str):
        return _scrub_str(value, max_len, scan, shell, field=field)
    if isinstance(value, dict):
        # RED-5: scrub keys too; a nested caller-supplied dict could carry a
        # secret in a key. A key is data, never shell text.
        return {
            (_scrub_str(k, max_len, scan, False) if isinstance(k, str) else k): _scrub(
                v, max_len, scan, shell, field
            )
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_scrub(v, max_len, scan, shell, field) for v in value]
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
    review: MaskReview | None = None,
) -> tuple[dict[str, Any], int]:
    """:func:`redact_args` with a caller-chosen value cap, plus the number of spans replaced.

    The signed confirmation challenge (ADR 0015) uses this with its own caps instead of
    the audit record's 500 characters, and states the count, so the operator can see
    that what they sign is not the full text. With ``require_full_scan`` an unscanned
    tail raises :class:`IncompleteScan`. The caller still checks the rendered size.
    """
    scan = _Scan(require_full_scan, review=review)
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
        ):
            out[key] = _scrub_str(
                value,
                max_len,
                scan,
                field="script" if _shell_input(command) is not None else key,
                password_records=bool(patterns.CHPASSWD_COMMAND.fullmatch(command)),
                sudo_password=bool(patterns.SUDO_STDIN_COMMAND.fullmatch(command)),
            )
        else:
            out[key] = _scrub(value, max_len, scan, key in shell_fields, key)
    return out, scan.replaced
