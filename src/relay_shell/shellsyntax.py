"""The lexical rules of the shell, as far as finding the commands in a text needs them.

One pass over the whole text yields logical lines of words and operators. The rules, as
bash applies them:

* a backslash before a newline is removed outside quotes, inside double quotes, in
  backquotes and in the body of a here-document with an unquoted word; it is literal
  inside single quotes and ``$'...'``, and has no effect in a comment;
* a newline inside quotes, ``$( )``, ``${ }`` or ``$[ ]`` belongs to the word;
* a newline after ``|``, ``|&``, ``&&`` or ``||`` does not end the list;
* ``#`` starts a comment only at the start of a word;
* a pattern group (``@(a|b)``) and the expression behind ``=~`` are parts of a word, and a
  keyword counts only where a command starts;
* in ``"${name#pattern}"`` and the other operators that take a pattern, quotes quote;
* the words of a ``case`` pattern are data, and its ``|`` is no pipe;
* a here-document body starts at the next newline and is not command text;
* ``$( )`` and backquotes run a command, also inside double quotes, ``${ }``, arithmetic
  and unquoted here-documents. In ``(( ))`` and ``$(( ))``, ``<<`` is a shift, and the
  words of ``$(( ))`` are not commands;
* ``<( )`` and ``>( )`` run one too, outside quotes and arithmetic, and stand for the name of
  a file (:data:`PROCESS_FILE`).

Nothing is expanded or evaluated. A carriage return is an ordinary character, as it is to
the shell; only :func:`logical_text` reads ``\\r\\n`` as a newline. The pass keeps its own
stack, so no text makes it recurse, and its work is linear in the text. An unterminated
quote is reported, and the lines after the one that opened it are read one at a time. So is a
structure that does not add up, which can mean that the pass took one thing for another: a
``case``, ``[[`` or ``(`` that stays open, an ``esac`` or ``)`` too many, two words in one
``case`` pattern. So is text with more than ``_MAX_NESTING`` substitutions inside one another,
and text in which bash and a plain ``sh`` see other words: a here-document opened in a ``$( )``
that closes on the same line, a subscript with a blank or an operator in it
(``a[ 1<<2 ]=3``), a single quote in ``"${x:-'}'}"``, a quoted bracket in ``$(( ))``, a
``case`` behind a keyword that only bash knows. So is a substitution in single quotes in
arithmetic or in a subscript, where bash runs it all the same (``a['$(cmd)']=1``), and one that
``$'...'`` encodes there or in ``"${x:-...}"``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

__all__ = [
    "COMMAND_START",
    "DATA",
    "OP",
    "PROCESS_FILE",
    "QUOTED",
    "WORD",
    "HereDoc",
    "Lexed",
    "Token",
    "Word",
    "lex",
    "lex_body",
    "logical_text",
]

# DATA: a word that is no command and no argument (a `case` pattern, arithmetic).
WORD, QUOTED, OP, DATA = 0, 1, 2, 3

# What starts a command in a word, as a pattern: a backquote, `$(`, and with bash 5.3 the
# `${ ` of `${ command; }`. A line can end between two characters of it.
COMMAND_START = r"`|\$(?:\\\n)*(?:\(|\{(?:\\\n)*[ \t\n|])"
# What bash puts in the place of a `<( )` or `>( )`: the name of a pipe that is open.
PROCESS_FILE = "/dev/fd/63"
# Substitutions inside one another; each level costs memory, so deeper ones are not read.
_MAX_NESTING = 4096
# Characters of a substitution's source kept in the word that holds it.
_SOURCE_MAX = 256

# A continuation, and one in a here-document body (a backslash that is not itself escaped).
# The second of each pair also takes CRLF, for the classifier.
_CONTINUATION = (re.compile(r"\\\n"), re.compile(r"\\\r?\n"))
_BODY_CONTINUATION = (
    re.compile(r"(?<!\\)((?:\\\\)*)\\\n"),
    re.compile(r"(?<!\\)((?:\\\\)*)\\\r?\n"),
)
_OP_RE = re.compile(r";;&|;;|;&|&&|\|\||\|&|&>>|&>|>>|>\||>&|<&|<>|<<<|<<-|<<|<\(|>\(|[;&|()<>]")
_METACHARACTERS = frozenset(";&|()<>")
_WORD_ENDS = _METACHARACTERS | {" ", "\t", "\n", ""}
_COMMAND_RUN = re.compile(r"""[^ \t\n\r;&|()<>'"\\`$#\[]+""")
_DQ_RUN = re.compile(r"""[^"\\$`]+""")
_PARAM_RUN = re.compile(r"""[^}'"\\$`<>]+""")
_GROUP_RUN = re.compile(r"""[^()'"\\$`<>]+""")
_BODY_RUN = re.compile(r"[^\\$`]+")
# Possessive: an unclosed one must fail at once, not backtrack.
_ANSI = re.compile(r"((?:[^'\\]++|\\.)*+)'", re.S)
_BACKQUOTE = re.compile(r"((?:[^`\\]++|\\.)*+)`", re.S)
_BRACKET_RUN = re.compile(r"""[^\[\]'"\\$`]+""")
_ELEMENT_RUN = re.compile(r"""[^\[\]}'"\\$`]+""")
# A file descriptor written before a redirection (`2>`, `{fd}>`, `{fds[0]}>`).
_DESCRIPTOR = re.compile(r"[0-9]+|\{[A-Za-z_][A-Za-z0-9_]*(?:\[.*\])?\}", re.S)
_INPUTS = ("<", "<<", "<<-", "<<<", "<>", "<&")
_REDIRECTIONS = frozenset({*_INPUTS, ">", ">>", ">|", ">&", "&>", "&>>"})
# How these are emitted when they open another descriptor than standard input (`3<x`).
OTHER_INPUTS = frozenset("n" + op for op in _INPUTS)
# The word after `<<`, to tell whether a plain `sh` finds a here-document in `((`.
_DELIMITER = re.compile(r"[ \t]*-?[ \t]*['\"\\]?([^\s()<>;&|'\"\\]+)")
# `name[subscript]=` and `[subscript]=`: the brackets hold arithmetic, where `<<` is a shift.
# No nested `[`: each try must stop at the next one.
_SUBSCRIPT = re.compile(r"\[[^\[\] \t\r\n'\"`()]*\]\+?=")
_SUBSCRIPT_END = re.compile(r"\]\+?=")
_NAME = re.compile(r"\{?[A-Za-z_][A-Za-z0-9_]*\Z")  # with the brace of `{fds[0]}>`
# What follows `${` when an operator takes a pattern. A plain `sh` knows only `#` and `%`,
# and to bash the quotes in `"${#%'x'}"`, `"${?%'x'}"` and `"${-%'x'}"` are characters.
_PATTERN_OPERATOR = re.compile(
    r"(?:!?(?:[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]\n]{0,64}\])?|[0-9]+)|[@*$!])([#%/^,])"
)
# What follows `${` when arithmetic comes next: the subscript of an array, or an offset.
_ELEMENT = re.compile(r"[!#]?[A-Za-z_][A-Za-z0-9_]*+\[")
_OFFSET = re.compile(r"[!#]?(?:[A-Za-z_][A-Za-z0-9_]*+|[0-9]++|[@*?$-])?:(?![-+=?])")
# What can be open in a word where the text is arithmetic.
_ARITHMETIC = frozenset({"[", "${:", "[[", "[[/"})
_COMMAND = re.compile(COMMAND_START)
# What is part of the structure to a shell for which the quotes around it are characters.
_STRUCTURE = re.compile(r"[(){}\"]")
# Words after which a command starts, as it does after an operator.
_BEFORE_COMMAND = frozenset(
    {"if", "then", "else", "elif", "do", "while", "until", "!", "{", "}", "fi", "done", "esac"}
)
# Keywords of bash that are names of commands to a plain `sh`.
_BASH_ONLY = frozenset({"[[", "time", "function", "coproc", "select"})
_KEYWORDS = _BEFORE_COMMAND | _BASH_ONLY | {"case", "for"}
_ASSIGNED = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\[.*\])?\+?=", re.S)
# What begins a pattern group of bash with the `(` after it, and what makes `ok?()` a function.
_GROUP_MARKS = tuple("?*+@!")
_EMPTY = re.compile(r"(?:[ \t]|\\\n)*+\)")
# What may follow `!(...)` whether that is a subshell or, with `extglob`, a pattern.
_AFTER_NEGATED = re.compile(r"(?:[ \t]|\\\n)*+(?:\Z|[0-9]*+[;&|()<>\n]|(?<=[ \t])#)")
# A list goes on to the next line after these.
_CONTINUES = frozenset((op, OP) for op in ("|", "|&", "&&", "||"))
_CASE_ENDS = frozenset({";;", ";&", ";;&"})
_ANSI_ESCAPE = re.compile(
    r"\\(?:x([0-9A-Fa-f]{1,2})|([0-7]{1,3})|u([0-9A-Fa-f]{1,4})|U([0-9A-Fa-f]{1,8})|c(.)|(.))",
    re.S,
)
_ANSI_SIMPLE = {
    "a": "\a",
    "b": "\b",
    "e": "\x1b",
    "E": "\x1b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "v": "\v",
    "\\": "\\",
    "'": "'",
    '"': '"',
    "?": "?",
}


def _ansi_value(m: re.Match[str]) -> str:
    hexed, octal, short, long, control, other = m.groups()
    if other is not None:
        return _ANSI_SIMPLE.get(other, "\\" + other)
    if control is not None:
        return chr(ord(control) & 0x1F)
    code = int(octal, 8) % 256 if octal is not None else int(hexed or short or long, 16)
    return chr(code) if code <= 0x10FFFF else m.group()


@dataclass
class HereDoc:
    """The body of a here-document. ``quoted``: nothing in it is expanded."""

    delimiter: str
    quoted: bool
    strip_tabs: bool
    body: str = ""

    def program(self) -> str:
        """The body as the command that reads it receives it."""
        text = self.body
        if self.strip_tabs:
            text = "\n".join(line.lstrip("\t") for line in text.split("\n"))
        if not self.quoted:
            text = re.sub(r"\\([\\$`\n])", lambda m: "" if m[1] == "\n" else m[1], text)
        return text


class Word(str):
    """A word after quote removal, with what its text alone does not say."""

    __slots__ = (
        "bare_substitution",
        "dollar_quoted",
        "fed",
        "heredoc",
        "inert",
        "literal_tilde",
        "own",
        "quoted",
        "splits",
        "substitutions",
    )

    own: str  # its text without the source of its substitutions
    # A command line for `$( )`, the source for backquotes.
    substitutions: list[list[list[Token]] | str]
    bare_substitution: bool  # nothing but unquoted substitutions
    quoted: bool  # part of it is quoted or escaped
    splits: bool  # it holds an unquoted expansion, which may give several words
    fed: bool  # it holds a `>( )`, whose command reads what is written to it
    dollar_quoted: bool  # it holds `$'...'` or `$"..."`, which a plain `sh` reads differently
    literal_tilde: bool  # starts with a `~` the shell does not expand
    inert: str  # `[[`, `((` or `=(`: it stands in one, where bash runs no command of this name
    heredoc: HereDoc | None  # set on the word after `<<`


Token = tuple[str, int]


@dataclass(frozen=True)
class Lexed:
    lines: list[list[Token]]
    parsed: bool = True  # False: something is not closed, or two shells read it differently
    unread: bool = False  # text that may run was not read


@dataclass
class _Frame:
    """One level of command text: the top, or the inside of a ``$( )``."""

    start: int = 0  # where the `$` of a substitution is
    nested: bool = False
    process: bool = False  # it is a `<( )` or `>( )`
    lines: list[list[Token]] = field(default_factory=list)
    line: list[Token] = field(default_factory=list)
    buf: list[str] = field(default_factory=list)
    sources: set[int] = field(default_factory=set)  # where ``buf`` holds a substitution
    # What is open inside the word: `"`, `$[` ("["), a pattern group ("("), or `${`, which is
    # "${q" in double quotes, "${/" there when only bash knows the operator, and "${:" in
    # arithmetic and before an offset. "[[" is the subscript in `${a[`, "[[/" the one in "${/".
    modes: list[str] = field(default_factory=list)
    started: bool = False
    quoted: bool = False
    splits: bool = False  # the word holds an unquoted expansion
    fed: bool = False  # the word holds a `>( )`
    plain: bool = False  # the word holds more than substitutions
    tilde: bool = False  # the word starts with a `~` that the shell expands
    login: bool = False  # behind it, no `/` yet: a quote there keeps the shell from that
    substitutions: list[list[list[Token]] | str] = field(default_factory=list)
    dollar_quoted: bool = False
    heredoc_strip: bool | None = None  # the next word is a here-document delimiter
    # Here-documents still to be read, in order; a closed `$( )` adds its own as one list.
    pending: list[HereDoc | list[Any]] = field(default_factory=list)
    # What the next word is: the first of a "command"; what follows "case", "for", "time",
    # "function" or "coproc"; "in" or "do", which may follow the first two and their word; a
    # keyword behind "]]"; or any other ("").
    expects: str = "command"
    foreign: bool = False  # after a keyword that only bash knows
    target: bool = False  # the next word is what a redirection opens
    cases: int = 0
    pattern: bool = False  # in a `case` pattern
    pattern_first: bool = False  # at its start, where `esac` still closes
    condition: bool = False  # inside `[[ ]]`
    parentheses: list[str] = field(default_factory=list)  # `(`, `!(`, or `=(` (an array)
    negated: int = 0  # how many of those are `!(`
    glued: int = -1  # where a word may go on after an array: no comment starts there
    brackets: int = 0  # `[` of a subscript still open in the word
    element: bool = False  # the word began with one, in an array literal
    closing: int = -1  # the second of two single quotes that do not quote
    expansion: bool = False  # opened by `$((`
    real: bool = False  # and closed by `))`: arithmetic, not two subshells
    arithmetic: int = 0  # the paren depth of an open `((`, or 0
    operands: list[Word] = field(default_factory=list)  # the words read inside it
    ambiguous: bool = False  # inside it, something a subshell would read differently

    @property
    def in_expansion(self) -> bool:
        """Whether this is still the arithmetic of ``$(( ))``."""
        return self.arithmetic > 0 and self.expansion

    @property
    def in_array(self) -> bool:
        """Whether the next word is an element of ``a=( )``."""
        return self.parentheses[-1:] == ["=("]

    @property
    def at_command(self) -> bool:
        """Whether the word that is read can be the first of a command, or a function's name."""
        return self.expects in ("command", "time", "coproc", "function") and not (
            self.target or self.in_array or self.condition or self.pattern
        )

    def add(self, piece: str, *, quoted: bool = False, plain: bool = True) -> None:
        if not self.started:
            self.started = True
            self.login = piece.startswith("~")
        if self.login:
            self.tilde = plain and not quoted
            self.login = self.tilde and "/" not in piece
        self.quoted = self.quoted or quoted
        self.plain = self.plain or plain
        if not plain:
            self.sources.add(len(self.buf))
        self.buf.append(piece)


class _Lexer:
    def __init__(
        self, text: str, *, recover: bool = True, body: bool = False, cuts_only: bool = False
    ) -> None:
        self.text = text
        # Only logical_text needs no words, reads CRLF as a newline and may stop early.
        self.cuts_only = cuts_only
        self.continuation = _CONTINUATION[cuts_only]
        self.body_continuation = _BODY_CONTINUATION[cuts_only]
        self.lines_of_text: set[str] | None = None
        self.recover = recover
        self.body = body
        self.cuts: dict[int, int] = {}  # continuations removed: start to end
        self.parsed = True
        self.unread = False
        self.failed: int | None = None  # where the construct that never closed opened
        self.opened = 0  # where the oldest open construct started
        self.frames = [_Frame()]

    # -- reading characters

    def _skip(self, i: int) -> int:
        """Past any line continuations at ``i``."""
        while self.text.startswith("\\", i):
            m = self.continuation.match(self.text, i)
            if m is None:
                break
            self.cuts[i] = m.end()
            i = m.end()
        return i

    def _peek(self, i: int) -> str:
        return self.text[i : i + 1]

    # -- words and lines

    def _end_word(self, frame: _Frame) -> None:
        if not frame.started:
            return
        if frame.brackets:
            frame.brackets = 0
            if not frame.arithmetic:
                self.parsed = False  # bash reads on to the `]`, a plain `sh` does not
        value = own = "".join(frame.buf)
        if frame.sources:
            own = "".join(p for k, p in enumerate(frame.buf) if k not in frame.sources)
        if frame.element and frame.quoted:
            # `a=(["\$(cmd)"]=1)`: bash expands the subscript again, without its quotes.
            closed = _SUBSCRIPT_END.search(own)
            if closed is not None and _COMMAND.search(own, 0, closed.start()):
                self.parsed = False
        word = Word(value)
        word.own = own
        word.substitutions = frame.substitutions
        word.bare_substitution = bool(frame.substitutions) and not (frame.plain or frame.quoted)
        word.literal_tilde = word.startswith("~") and not frame.tilde
        word.quoted = frame.quoted
        word.splits = frame.splits
        word.fed = frame.fed
        word.dollar_quoted = frame.dollar_quoted
        word.inert = "=(" if frame.in_array else ""
        if frame.condition or frame.arithmetic:
            word.inert = "[[" if frame.condition else "(("
        word.heredoc = None
        if frame.heredoc_strip is not None:
            # The word after quote removal is the delimiter. bash drops the `$` of `$'E'`
            # where a plain `sh` keeps it, and a long substitution is not kept whole.
            if frame.dollar_quoted or (frame.substitutions and "..." in word):
                self.parsed = False
            word.substitutions = []  # a delimiter is never expanded
            word.heredoc = HereDoc(str(word), frame.quoted, frame.heredoc_strip)
            frame.pending.append(word.heredoc)
            frame.heredoc_strip = None
        if frame.arithmetic and not self.cuts_only:
            frame.operands.append(word)
        self._emit(frame, (word, self._classify(frame, word)))
        frame.buf = []
        frame.sources = set()
        frame.substitutions = []
        frame.started = frame.quoted = frame.plain = frame.dollar_quoted = False
        frame.tilde = frame.login = False
        frame.splits = frame.fed = frame.element = False

    def _classify(self, frame: _Frame, word: Word) -> int:
        """The kind of ``word``, following the keywords that decide how the text is read."""
        kind = QUOTED if word.quoted else WORD
        keyword = "" if word.quoted else str(word)
        expects, frame.expects = frame.expects, ""
        if frame.target or frame.in_array:  # `<case`, and no keyword follows it; `a=(case)`
            frame.target = False
        elif frame.condition:
            if keyword == "]]":
                frame.condition, frame.expects = False, keyword
        elif frame.pattern:
            if keyword == "esac" and frame.pattern_first:
                self._keyword(frame, keyword)
                return kind
            if not frame.pattern_first and frame.line and frame.line[-1][1] == DATA:
                self.parsed = False  # a pattern is one word
            frame.pattern_first = False
            return DATA
        elif expects in ("case", "for"):
            frame.expects = "in" if expects == "case" else "do"
        elif expects == "in":
            frame.pattern = frame.pattern_first = keyword == "in"
        elif expects == "do":  # `for x do`; else it is `in`, and what follows are words
            frame.expects = "command" if keyword == "do" else ""
        elif expects == "function" or (expects == "coproc" and keyword not in _KEYWORDS):
            # `function f case ...` and `coproc NAME case ...`, but not `coproc a=1 case ...`
            if expects == "function" or not _ASSIGNED.match(word):
                frame.expects = "command"
        elif expects == "time" and keyword in ("-p", "--"):
            frame.expects = expects
        elif expects and keyword in _KEYWORDS:
            if expects == "]]":
                self._emit(frame, (";", OP))  # `[[ a ]] then` needs none, but the reader does
            self._keyword(frame, keyword)
        return kind

    def _keyword(self, frame: _Frame, word: str) -> None:
        """Note ``word``, a keyword where a command starts."""
        if word in _BEFORE_COMMAND:
            frame.expects = "command"
        elif word == "[[":
            frame.condition = True
        else:
            frame.expects = "for" if word == "select" else word
        if word == "case":
            if frame.arithmetic or (frame.foreign and (frame.parentheses or frame.nested)):
                self.parsed = False  # `(( case ))`; to `sh` it is an argument, as in `time case`
            frame.cases += 1
        elif word == "esac":
            if not frame.cases:
                self.parsed = False
            frame.cases = max(0, frame.cases - 1)
            frame.pattern = False
        frame.foreign = frame.foreign or word in _BASH_ONLY

    def _emit(self, frame: _Frame, token: Token) -> None:
        if self.cuts_only:
            frame.line.clear()  # only the last token is looked at
        frame.line.append(token)

    def _end_line(self, frame: _Frame) -> None:
        if frame.line and not self.cuts_only:
            frame.lines.append(frame.line)
            frame.line = []
        if frame.expects not in ("in", "do"):  # `case x` and `for x` go on in the next line
            frame.expects = "command"
        frame.target = frame.foreign = False

    def _end_frame(self, frame: _Frame) -> None:
        self._end_word(frame)
        if frame.parentheses or frame.cases or frame.condition:
            self.parsed = False  # not closed: an error, or not what this pass took it for

    def _close_frame(self, end: int) -> None:
        frame = self.frames.pop()
        self._end_frame(frame)
        self._end_line(frame)
        parent = self.frames[-1]
        source = self.text[frame.start : end] if end - frame.start <= _SOURCE_MAX else "$(...)"
        if frame.process:
            source = PROCESS_FILE
            if parent.heredoc_strip is not None:
                self.parsed = False  # the word after `<<` is the text as written
        lines = frame.lines
        if frame.real:  # arithmetic: only the substitutions in it run
            lines = [[(word, DATA) for line in lines for word, kind in line if kind != OP]]
        self._substitution(parent, source, lines, plain=frame.process)
        if frame.pending:  # not copied: deep nesting stays linear
            self.parsed = False  # to a plain `sh` the body is empty and its lines are commands
            parent.pending.append(frame.pending)

    def _substitution(
        self, frame: _Frame, source: str, inner: list[list[Token]] | str, *, plain: bool = False
    ) -> None:
        """Note ``inner``, which runs where ``source`` stands. ``plain``: that is text."""
        frame.add(source, plain=plain)
        if not self.cuts_only:
            frame.substitutions.append(inner)

    # -- here-documents

    def _bodies(self, frame: _Frame, i: int) -> int:
        """Read the pending here-document bodies from ``i``; returns where text resumes."""
        text, n = self.text, len(self.text)
        queue: list[HereDoc | list[Any]] = frame.pending[::-1]
        while queue:
            doc = queue.pop()
            if isinstance(doc, list):
                queue += doc[::-1]
                continue
            start = i
            end_of_body = n
            resume = n
            while i < n:
                first = i
                parts: list[str] = []
                while True:
                    end = text.find("\n", i)
                    end = n if end < 0 else end
                    line = text[i:end]
                    if self.cuts_only:
                        line = line.removesuffix("\r")
                    i = end + 1
                    slashes = len(line) - len(line.rstrip("\\"))
                    if doc.quoted or not slashes % 2 or i >= n:
                        parts.append(line)
                        break
                    parts.append(line[:-1])
                line = "".join(parts)
                compare = line.lstrip("\t") if doc.strip_tabs else line
                if compare == doc.delimiter:
                    end_of_body, resume = first, min(i, n)
                    break
                # Inside `$( )`, bash also ends the body at `WORD)`.
                if (
                    frame.nested
                    and doc.delimiter
                    and len(parts) == 1
                    and compare.startswith(doc.delimiter)
                    and compare[len(doc.delimiter) :].lstrip(" \t").startswith(")")
                ):
                    end_of_body = first
                    resume = first + len(line) - len(compare) + len(doc.delimiter)
                    break
            doc.body = text[start:end_of_body]
            for m in self.body_continuation.finditer(text, start, end_of_body):
                self.cuts[m.end(1)] = m.end()
            i = resume
        frame.pending = []
        return i

    # -- the pass

    def run(self, stop: int | None = None) -> list[list[Token]]:
        if self.body:
            self.frames[0].modes.append("body")
        i = 0
        n = len(self.text) if stop is None else stop
        while i < n and self.failed is None:
            frame = self.frames[-1]
            i = self._inside(frame, i) if frame.modes else self._command(frame, i)
        if self.failed is None and n < len(self.text):
            return []  # stopped early, for the cuts alone
        if self.failed is None:
            quoted = any(m in f.modes for f in self.frames for m in ('"', "${q", "["))
            if quoted:
                self.failed = self.opened
        if self.failed is not None:
            self.parsed = False
            return self._by_line()
        while len(self.frames) > 1:  # `$(` or `((` never closed: a syntax error
            self.parsed = False
            self._close_frame(n)
        top = self.frames[0]
        if len(top.modes) > self.body:  # an open `${`
            self.parsed = False
        self._end_frame(top)
        if self.body:
            return top.lines + ([top.line] if top.line else [])
        self._end_line(top)
        return top.lines

    def _by_line(self) -> list[list[Token]]:
        """The lines before the unclosed construct, then each later line on its own."""
        lines = self.frames[0].lines
        if not self.recover:
            return lines
        # For the classifier, every continuation from here on is removed: joining too
        # much can only raise a tier.
        failed = self.failed or 0
        for m in self.body_continuation.finditer(self.text, failed):
            self.cuts[m.end(1)] = m.end()
        start = self.text.find("\n", failed) + 1
        if not start or self.cuts_only:
            return lines
        pending: list[str] = []
        physical = self.text[start:].split("\n")
        for number, line in enumerate(physical):
            if self.cuts_only:
                line = line.removesuffix("\r")
            slashes = len(line) - len(line.rstrip("\\"))
            if slashes % 2 and number + 1 < len(physical):
                pending.append(line[:-1])
                continue
            pending.append(line)
            lexer = _Lexer("".join(pending), recover=False, cuts_only=self.cuts_only)
            lines += lexer.run()
            self.unread = self.unread or lexer.unread
            pending = []
        return lines

    def _open(self, inner: _Frame, i: int) -> int:
        """Enter ``inner``, whose text starts at ``i``."""
        if len(self.frames) > _MAX_NESTING:
            self.unread = True
            self.failed = self.opened
        self.frames.append(inner)
        return i

    def _dollar(self, frame: _Frame, i: int, mode: str) -> int:
        """``$`` at ``i`` in ``mode`` (``""`` for command text)."""
        text = self.text
        j = self._skip(i + 1)
        c = self._peek(j)
        quoting = mode in ('"', "body", "${q")
        frame.splits = frame.splits or (mode in ("", "(") and c not in ("'", '"'))
        if c == "(":
            if len(self.frames) == 1 and not frame.modes:
                self.opened = i
            inner = _Frame(start=i, nested=True)
            if self._peek(self._skip(j + 1)) == "(":
                inner.arithmetic = 1
                inner.expansion = True
            return self._open(inner, j + 1)
        if c == "{":
            if len(self.frames) == 1 and not frame.modes:
                self.opened = i
            if self._peek(self._skip(j + 1)) in (" ", "\t", "\n", "|"):
                self.unread = True  # `${ command; }`, which bash 5.3 runs
            frame.add("${")
            pattern = _PATTERN_OPERATOR.match(text, j + 1) if quoting else None
            if pattern is not None:
                frame.modes.append("${" if pattern[1] in "#%" else "${/")
            elif quoting:
                frame.modes.append("${q")
                return j + 1
            elif self._arithmetic(frame, mode) or _OFFSET.match(text, j + 1):
                frame.modes.append("${:")
            else:
                frame.modes.append("${")
            element = _ELEMENT.match(text, j + 1)
            if element is None:
                return j + 1
            frame.modes.append("[[/" if frame.modes[-1] == "${/" else "[[")
            frame.add(element.group())
            return element.end()
        if c == "[":  # the old form of `$(( ))`
            if len(self.frames) == 1 and not frame.modes:
                self.opened = i
            frame.add("$[")
            frame.modes.append("[")
            return j + 1
        if c == "'" and not quoting:
            m = _ANSI.match(text, j + 1)
            if m is None:
                self.failed = self.opened if frame.modes or len(self.frames) > 1 else i
                return len(text)
            raw = m.group(1)
            value = _ANSI_ESCAPE.sub(_ansi_value, raw)
            if self._arithmetic(frame, mode):
                self._encoded(value)
                self._quoted(frame, mode, raw)
            # A plain `sh` such as dash reads `$'...'` as `$` and a single-quoted string,
            # which here ends somewhere else. A word run as code is flagged by its use.
            if "\\'" in raw:
                self.parsed = False
            frame.dollar_quoted = True
            frame.add(value.split("\0", 1)[0], quoted=True)
            return m.end()
        if c == "'" and mode == "${q":
            # A plain character to `sh`, but bash decodes `"${x:-$'\\x24(cmd)'}"` first.
            m = _ANSI.match(text, j + 1)
            if m is not None:
                self._encoded(_ANSI_ESCAPE.sub(_ansi_value, m.group(1)))
        if c == '"' and not quoting:
            frame.dollar_quoted = True
            return j  # `$"..."` is a double-quoted string
        if c == "$":  # the process id: its second `$` opens nothing
            if self._peek(j + 1) in ("{", "(") and (
                frame.brackets or self._arithmetic(frame, mode)
            ):
                self.parsed = False  # ... but bash skips a `${ }` there to find the `]`
            frame.add("$$", quoted=mode == '"')
            return j + 1
        frame.add("$", quoted=mode == '"')
        return i + 1

    def _backquote(self, frame: _Frame, i: int, *, in_quotes: bool) -> int:
        frame.splits = frame.splits or frame.modes[-1:] in ([], ["("])
        m = _BACKQUOTE.match(self.text, i + 1)
        if m is None:
            self.parsed = False
            frame.add("`")
            return i + 1
        escaped = r'\\([\\`$"])' if in_quotes else r"\\([\\`$])"
        source = self.text[i : m.end()] if m.end() - i <= _SOURCE_MAX else "`...`"
        # The shell removes continuations first, inside single quotes too.
        for joined in self.body_continuation.finditer(self.text, i + 1, m.end()):
            self.cuts[joined.end(1)] = joined.end()
        inner = self.body_continuation.sub(r"\1", m.group(1))
        self._substitution(frame, source, re.sub(escaped, r"\1", inner))
        return m.end()

    def _encoded(self, value: str) -> None:
        """``value`` of `$'...'` where bash goes on to expand it, with the text behind it."""
        if _COMMAND.search(value) or value.endswith(("$", "${")):
            self.parsed = False

    @staticmethod
    def _arithmetic(frame: _Frame, mode: str) -> bool:
        return mode in _ARITHMETIC if mode else bool(frame.arithmetic or frame.brackets)

    def _quoted(self, frame: _Frame, mode: str, quoted: str) -> None:
        """In arithmetic, a subscript included, bash runs a substitution in single quotes, and
        in ``$(( ))`` a plain `sh` takes the quotes for characters."""
        if self._arithmetic(frame, mode) and (
            _COMMAND.search(quoted) or (frame.in_expansion and _STRUCTURE.search(quoted))
        ):
            self.parsed = False

    def _inside(self, frame: _Frame, i: int) -> int:
        """One step inside ``"``, ``${``, ``$[`` or a here-document body."""
        text = self.text
        mode = frame.modes[-1]
        double = mode == '"'
        if double:
            run = _DQ_RUN
        elif mode == "[":
            run = _BRACKET_RUN
        elif mode[:2] == "[[":
            run = _ELEMENT_RUN
        elif mode == "(":
            run = _GROUP_RUN
        else:
            run = _BODY_RUN if mode == "body" else _PARAM_RUN
        m = run.match(text, i)
        if m is not None:
            piece = m.group()
            if mode == "[":  # a plain `sh` has no `$[`: it would run or redirect what is in it
                foreign = any(c in piece for c in ";&|<>\n")
            else:  # ... and in `$(( ))` it counts the parentheses in double quotes, too
                foreign = double and frame.in_expansion and _STRUCTURE.search(piece) is not None
            if foreign:
                self.parsed = False
            frame.add(piece, quoted=double)
            return m.end()
        c = text[i]
        if c == "\\":
            after = self._skip(i)
            if after != i:
                return after
            nxt = self._peek(i + 1)
            escapable = "$`\\" if mode == "body" else '$`"\\'
            if mode in ("${", "${/", "(") or (nxt and nxt in escapable):
                frame.add(nxt, quoted=True)
            else:
                frame.add("\\" + nxt, quoted=True)
            return i + 2
        if c == "$":
            return self._dollar(frame, i, mode)
        if c == "`":
            return self._backquote(frame, i, in_quotes=double)
        if c == "}" and mode[:2] in ("${", "[["):
            while frame.modes.pop()[:2] == "[[":
                self.parsed = False  # bash reads on to the `]` when it expands `${a[}...]}`
            frame.add(c)
        elif c == "]" and mode[:1] == "[":
            frame.modes.pop()
            if mode == "[[" and frame.modes[-1] == "${" and _OFFSET.match(text, i + 1):
                frame.modes[-1] = "${:"
            frame.add(c)
        elif c == ")" and mode == "(":
            frame.modes.pop()
            frame.add(c)
        elif c in "[(" and mode[:1] == c:
            frame.modes.append(mode)
            frame.add(c)
        elif c == '"':
            if double:
                frame.modes.pop()
            else:
                frame.modes.append('"')
                frame.quoted = True
        elif c == "'" and mode not in ('"', "body") and i != frame.closing:
            end = text.find("'", i + 1)
            quoted = text[i + 1 : end]
            if mode in ("${q", "${/", "[[/") and end >= 0 and ('"' in quoted or "}" in quoted):
                self.parsed = False  # a quote to bash, a plain character to `sh`
            if mode == "${q":
                frame.add(c)
                frame.closing = end
                return i + 1
            if end < 0:
                self.failed = self.opened
                return len(text)
            self._quoted(frame, mode, quoted)
            frame.add(quoted, quoted=True)
            return end + 1
        elif mode in ("${", "${/", "(") and c in "<>" and self._peek(self._skip(i + 1)) == "(":
            return self._process(frame, c, i, self._skip(i + 1) + 1)
        else:
            frame.add(c)
        return i + 1

    def _command(self, frame: _Frame, i: int) -> int:
        """One step in command text."""
        text = self.text
        m = _COMMAND_RUN.match(text, i)
        if m is not None:
            if frame.brackets:
                frame.brackets = max(0, frame.brackets - m.group().count("]"))
            frame.add(m.group())
            return m.end()
        c = text[i]
        if c in " \t":
            self._end_word(frame)
            return i + 1
        if c == "\n" or (self.cuts_only and c == "\r" and self._peek(i + 1) == "\n"):
            self._end_word(frame)
            if frame.pattern and not frame.pattern_first:
                self.parsed = False  # its `)` has to stand in the same line
            end = i + (1 if c == "\n" else 2)
            if frame.pending:
                end = self._bodies(frame, end)
            if not (frame.line and frame.line[-1] in _CONTINUES):
                self._end_line(frame)
            return end
        if c in _METACHARACTERS:
            return self._operator(frame, i)
        if c == "\\":
            after = self._skip(i)
            if after != i:
                return after
            if i + 1 < len(text):
                frame.add(text[i + 1], quoted=True)
            return i + 2
        if c == "'":
            end = text.find("'", i + 1)
            if end < 0:
                self.failed = self.opened if len(self.frames) > 1 else i
                return len(text)
            self._quoted(frame, "", text[i + 1 : end])
            frame.add(text[i + 1 : end], quoted=True)
            return end + 1
        if c == '"':
            if len(self.frames) == 1:
                self.opened = i
            frame.add("", quoted=True)
            frame.modes.append('"')
            return i + 1
        if c == "$":
            return self._dollar(frame, i, "")
        if c == "`":
            return self._backquote(frame, i, in_quotes=False)
        if c == "#" and not frame.started:
            if frame.arithmetic:
                frame.ambiguous = True
            elif i != frame.glued:
                if frame.negated:
                    self.parsed = False  # with `extglob`, `!(a #b)` holds no comment
                end = text.find("\n", i)
                return len(text) if end < 0 else end
        if c == "[":
            name = "".join(frame.buf) if len(frame.buf) < 5 and not frame.quoted else ""
            element = not frame.started and frame.in_array  # `a=([1]=x)`
            if element or _NAME.match(name):
                m = _SUBSCRIPT.match(text, i)
                if m is not None:
                    frame.add(m.group())
                    return m.end()
                frame.brackets = 1
                frame.element = element
            elif frame.brackets:
                frame.brackets += 1
        frame.add(c)
        return i + 1

    def _in_word(self, frame: _Frame, c: str, end: int) -> bool:
        """Whether ``c``, the ``(`` or ``|`` before ``end``, belongs to a word: a pattern group
        of bash (``@(a|b)``), or the regular expression behind ``=~``."""
        if frame.arithmetic or frame.brackets:
            return False
        before = frame.line[-1] if frame.condition and frame.line else ("", OP)
        if before == ("=~", WORD):
            return True
        if c == "|" or not frame.started or not frame.buf[-1].endswith(_GROUP_MARKS):
            return False
        if frame.condition:  # `[[ !(a == b) ]]`, but `[[ a == !(b) ]]`
            return frame.buf != ["!"] or before[0] in ("=", "==", "!=")
        # `!(cmd)`, and `ok?() { ...; }`
        return not frame.at_command or not (
            frame.buf == ["!"] or _EMPTY.match(self.text, end) is not None
        )

    def _process(self, frame: _Frame, op: str, i: int, end: int) -> int:
        """Enter the ``<( )`` or ``>( )`` at ``i``, whose command starts at ``end``."""
        if len(self.frames) == 1 and not frame.modes:
            self.opened = i
        frame.fed = frame.fed or op[0] == ">"
        return self._open(_Frame(start=i, nested=True, process=True), end)

    def _operator(self, frame: _Frame, i: int) -> int:
        if self.text[i] in "(|" and self._in_word(frame, self.text[i], i + 1):
            if len(self.frames) == 1:
                self.opened = i
            frame.add(self.text[i])
            if self.text[i] == "(":
                frame.modes.append("(")
            return i + 1
        chars = [self.text[i]]
        ends = [i + 1]
        while len(chars) < 3:
            j = self._skip(ends[-1])
            nxt = self._peek(j)
            if nxt not in _METACHARACTERS and not (nxt == "-" and chars == ["<", "<"]):
                break
            chars.append(nxt)
            ends.append(j + 1)
        found = _OP_RE.match("".join(chars))
        op = found.group() if found else chars[0]
        end = ends[len(op) - 1]
        if op in ("<(", ">("):
            if not frame.arithmetic:
                return self._process(frame, op, i, end)
            frame.ambiguous = True  # a comparison there
        # A word such as `2` or `{fd}` right before a redirection is its file descriptor.
        other = ""
        if (
            frame.started
            and not frame.quoted
            and op[0] in "<>"
            and _DESCRIPTOR.fullmatch(descriptor := "".join(frame.buf))
        ):
            frame.buf, frame.sources, frame.started, frame.plain = [], set(), False, False
            if op in _INPUTS:
                other = "n" if descriptor.strip("0") else ""
                if len(descriptor) > 1:
                    self.parsed = False  # a plain `sh` reads it as a word before `<`
            elif op == ">&":  # with a descriptor before it, it does what `<&` does
                op, other = "<&", "n" if descriptor.strip("0") else ""
        before = frame.buf[-1][-1:] if op == "(" and frame.started else ""
        array = before == "=" and not frame.arithmetic
        negated = op == "(" and frame.buf == ["!"]
        if frame.arithmetic and (before == "=" or before in _GROUP_MARKS):
            frame.ambiguous = True  # more than a bracket, should these be two subshells
        if frame.in_array and op != ")":
            self.parsed = False  # an error: bash drops the line and reads on behind it
        self._end_word(frame)
        if frame.pattern:
            if op not in ("(", "|", ")") or (op == "(" and not frame.pattern_first):
                self.parsed = False
            else:  # around a `case` pattern these only separate
                frame.pattern, frame.pattern_first = op != ")", False
                frame.expects = "command"
                self._emit(frame, (";", OP))
                return end
        frame.pattern = False
        frame.condition = frame.condition and op in ("(", ")", "&&", "||", "<", ">", "<<", "<<-")
        after = "command"
        if op == ")":
            if frame.arithmetic and len(frame.parentheses) == frame.arithmetic:
                adjacent = self._peek(self._skip(end)) == ")"
                if not adjacent:  # two subshells after all, read as arithmetic
                    self.unread = self.unread or frame.ambiguous
                    for word in frame.operands:
                        word.inert = ""
                frame.operands = []
                frame.real = frame.expansion and frame.arithmetic == 1 and adjacent
                frame.arithmetic, frame.ambiguous = 0, False
            if frame.parentheses:
                opener = frame.parentheses.pop()
                frame.negated -= opener == "!("
                if opener == "=(":
                    frame.glued, after = self._skip(end), ""
                    if self._peek(frame.glued) not in _WORD_ENDS:
                        self.parsed = False  # `a=(1)x cmd`: `x` is no command, but looks like one
                elif opener == "!(" and not (
                    frame.condition or _AFTER_NEGATED.match(self.text, end)
                ):
                    self.parsed = False  # `!(a) case x in`, `!(a)#b`: with `extglob`, all words
            elif frame.nested and not frame.cases:
                self._close_frame(end)
                return end
            else:
                self.parsed = False  # it closes nothing
        elif op in ("(", "<(", ">("):  # the last two in arithmetic
            frame.parentheses.append("=(" if array else "!(" if negated else "(")
            frame.negated += negated
            if op == "(" and not frame.arithmetic and self._peek(self._skip(end)) == "(":
                frame.arithmetic = len(frame.parentheses) + 1
        elif op in _CASE_ENDS and not frame.arithmetic:  # `for ((;;))`
            if frame.cases:
                frame.pattern = frame.pattern_first = True
            else:
                self.parsed = False
        elif op in ("<<", "<<-"):
            if frame.arithmetic:
                frame.ambiguous = True
                if not frame.expansion and self._ends_a_body(end):
                    self.parsed = False  # a plain `sh` reads a here-document here
            elif frame.condition:
                self.parsed = False
            elif not frame.in_array:  # `a=([1<<2]=5)` holds a shift
                frame.heredoc_strip = op == "<<-"
                if frame.negated:
                    self.parsed = False  # with `extglob`, `!(a <<b)` is a pattern
        self._emit(frame, (other + op, OP))
        frame.target = op in _REDIRECTIONS
        if not frame.target:
            frame.expects, frame.foreign = after, False
        return end

    def _ends_a_body(self, i: int) -> bool:
        """Whether a line of the text is the word at ``i``."""
        m = _DELIMITER.match(self.text, i)
        if m is None:
            return False
        if self.lines_of_text is None:
            self.lines_of_text = {line.lstrip("\t") for line in self.text.split("\n")}
        return m.group(1) in self.lines_of_text


def lex(text: str) -> Lexed:
    """The logical lines of shell ``text``."""
    lexer = _Lexer(text)
    lines = lexer.run()
    return Lexed(lines, lexer.parsed, lexer.unread)


def lex_body(text: str) -> Lexed:
    """The substitutions of an unquoted here-document body (one line holding one word)."""
    lexer = _Lexer(text, recover=False, body=True)
    lines = lexer.run()
    return Lexed(lines, lexer.parsed, lexer.unread)


def logical_text(text: str) -> str:
    """``text`` without the line continuations the shell removes.

    For the classifier, which matches patterns on raw text: the body of a here-document
    with a quoted word is joined too, since the program it feeds may be a shell.
    """
    last_one = max(text.rfind("\\\n"), text.rfind("\\\r\n"))
    if last_one < 0:
        return text
    lexer = _Lexer(text, cuts_only=True)
    lexer.run(min(len(text), last_one + 3))  # nothing to remove further on
    out: list[str] = []
    last = 0
    for start, end in sorted(lexer.cuts.items()):
        if start >= last:
            out.append(text[last:start])
            last = end
    out.append(text[last:])
    return "".join(out)
