"""Content binding for Tier-3 confirmations (ADR 0020).

A confirmation token binds the exact command text and arguments (ADR 0009). A
command can also run code or read data from a local file whose *content* the
text does not show: ``bash ./cleanup.sh && rm -rf /var/cache/app`` runs whatever
``cleanup.sh`` holds when it executes, and ``dd if=./disk.img of=/dev/sdb``
writes whatever ``disk.img`` holds. This module finds those references in a
call's command, hashes the local files they name, and reports the ones it cannot
hash. The runner folds the result into the token's operation key and checks it
again just before the call runs, so a file changed after it was confirmed
needs a new confirmation.

What is found, best effort, in each shell segment of the command (after
environment assignments and wrappers such as ``sudo``, ``env``, ``nice`` and
``timeout``):

* the script of a shell or script interpreter (``bash x.sh``, ``python3 y.py``,
  ``sh < z.sh``), unless the code is inline (``-c``, ``-e``) or a module (``-m``);
* the file of ``source``/``.``;
* a program run by path (``./deploy``, ``/opt/tool/run``);
* the input file of ``dd`` (``if=``).

It does not follow references inside those files, see through variables, globs
or command substitution, or hash anything on a remote host; such references are
listed as unbound so the approver sees them. Parsing never fails a call: a line
that cannot be tokenized is reported as not fully parsed.

The same parser serves the tier classifier (ADR 0022): :func:`code_references`
names the scripts and programs a command runs, and :func:`read_scripts` reads
the local ones (bounded, text only) so the classifier can scan what they hold.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import stat
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from .redaction import redact

__all__ = [
    "ContentBinding",
    "Reference",
    "ScriptSources",
    "bind_content",
    "code_references",
    "find_references",
    "read_scripts",
]

# Bounds: the files a binding hashes and the bytes it reads, so a plan cannot be
# turned into a long synchronous read. A reference over a bound is listed as
# unbound with the reason.
MAX_REFERENCES = 32
MAX_FILE_BYTES = 256 * 1024 * 1024
MAX_TOTAL_BYTES = 512 * 1024 * 1024
_CHUNK = 1024 * 1024

# Bounds for reading scripts for the classifier (ADR 0022): it runs on every call, so
# the parse and the reads are small. A command longer than the parse limit, or a script
# over the byte limits, is treated as code the classifier cannot see.
REFERENCE_PARSE_LIMIT = 64 * 1024
MAX_SCRIPT_BYTES = 512 * 1024
MAX_SCRIPT_TOTAL = 1024 * 1024
# A program under these prefixes is installed software, classified by its name like any
# other command; a program elsewhere (``./build``, ``/tmp/x``, ``~/bin/y``) is code the
# caller may have written, so what it holds matters.
SYSTEM_PREFIXES = (
    "/usr/",
    "/bin/",
    "/sbin/",
    "/lib/",
    "/lib32/",
    "/lib64/",
    "/opt/",
    "/snap/",
    "/nix/",
    "/etc/",
)

# Tools whose command runs on the relay host, and the argument holding it.
_LOCAL_TOOLS = {"shell_exec": "command", "shell_spawn": "command", "shell_script": "script"}
# Tools whose command runs elsewhere: references are reported, never hashed.
_REMOTE_TOOLS = {"ssh_exec": "command", "ssh_spawn": "command", "ssh_fanout": "command"}
# shell_script interpreters whose script text is shell (others are not parsed).
_SHELL_INTERPRETERS = frozenset({"bash", "sh", "dash", "zsh", "ksh"})

_SHELLS = frozenset({"sh", "bash", "dash", "zsh", "ksh", "mksh", "ash", "fish"})
_INTERPRETERS = frozenset(
    {"perl", "ruby", "node", "nodejs", "php", "pwsh", "Rscript", "tclsh", "lua", "deno", "bun"}
)
_PYTHON = re.compile(r"^python[0-9.]*$")
# Flags after which an interpreter runs inline code or a module, not a file.
_INLINE_FLAGS = frozenset(
    {
        "-c",
        "-e",
        "-E",
        "-m",
        "-Command",
        "-command",
        "--eval",
        "--command",
        # PowerShell's encoded command is inline code too (v18 / ADR 0022).
        "-EncodedCommand",
        "-encodedcommand",
        "-Enc",
        "-enc",
        "-ec",
        "-EC",
    }
)
_FILE_FLAGS = frozenset({"-File", "-file", "-f"})
# Wrappers that run the rest of the segment, with their options that take a value.
_WRAPPERS: dict[str, frozenset[str]] = {
    "sudo": frozenset({"-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-U", "-R", "-T"}),
    "doas": frozenset({"-u", "-C"}),
    "env": frozenset({"-u", "-C", "-S"}),
    "nice": frozenset({"-n"}),
    "ionice": frozenset({"-c", "-n", "-p"}),
    "timeout": frozenset({"-s", "-k", "--signal", "--kill-after"}),
    "stdbuf": frozenset({"-i", "-o", "-e"}),
    "nohup": frozenset(),
    "exec": frozenset({"-a"}),
    "command": frozenset(),
    "time": frozenset({"-f", "-o"}),
    "setsid": frozenset(),
    "chrt": frozenset(),
}
# Wrappers with one positional argument before the command (timeout DURATION).
_WRAPPER_POSITIONALS = {"timeout": 1, "chrt": 1}
_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_REDIRECTS = frozenset({"<", ">", ">>", "<<", "<<<", "<>", ">|", "&>", "&>>", ">&", "<&"})
_PUNCTUATION = set("();<>|&")
_EXPANSION = re.compile(r"[$`*?\[\]{}]")


@dataclass(frozen=True)
class Reference:
    """One file a command refers to: hashed (``digest``) or not (``reason``)."""

    ref: str
    kind: str
    path: str = ""
    digest: str = ""
    reason: str = ""

    def state(self) -> str:
        return self.digest or f"unbound: {self.reason}"


@dataclass(frozen=True)
class ContentBinding:
    """The files a planned call refers to, as hashed when the binding was made."""

    refs: tuple[Reference, ...] = ()
    parsed: bool = True

    def __bool__(self) -> bool:
        return bool(self.refs) or not self.parsed

    def key(self) -> str:
        """Canonical text folded into the confirmation's operation key."""
        if not self:
            return ""
        items = [[r.kind, r.ref, r.path, r.state()] for r in self.refs]
        return json.dumps({"parsed": self.parsed, "refs": items}, separators=(",", ":"))

    def audit_view(self) -> dict[str, Any]:
        """The binding as the audit record and the signed challenge show it.

        No file content, and the names pass through the same redaction as the audited
        arguments: a secret-shaped path or reference is scrubbed here as it is in
        ``args``. The raw names stay in :meth:`key`, which is only hashed.
        """
        view: dict[str, Any] = {}
        bound = {redact(r.path): r.digest for r in self.refs if r.digest}
        unbound = {redact(r.ref): redact(r.reason) for r in self.refs if not r.digest}
        if bound:
            view["bound"] = bound
        if unbound:
            view["unbound"] = unbound
        if not self.parsed:
            view["parsed"] = False
        return view

    def changed(self, current: ContentBinding) -> list[str]:
        """References whose file differs in ``current``; empty when nothing changed."""
        if current.key() == self.key():
            return []
        before = {(r.kind, r.ref): r for r in self.refs}
        after = {(r.kind, r.ref): r for r in current.refs}
        names = [
            (after.get(k) or before[k]).path or k[1]
            for k in sorted(before.keys() | after.keys())
            if before.get(k) != after.get(k)
        ]
        return names or ["the referenced files"]


def _segments(line: str) -> Iterator[list[str]]:
    """Shell-like tokens of ``line``, split at command separators."""
    lex = shlex.shlex(line, posix=True, punctuation_chars=True)
    lex.whitespace_split = True
    lex.commenters = "#"
    segment: list[str] = []
    for token in lex:
        if token and set(token) <= _PUNCTUATION and token not in _REDIRECTS:
            if segment:
                yield segment
            segment = []
        else:
            segment.append(token)
    if segment:
        yield segment


def _split_redirects(segment: list[str]) -> tuple[list[str], list[tuple[str, str]]]:
    words: list[str] = []
    redirects: list[tuple[str, str]] = []
    i = 0
    while i < len(segment):
        token = segment[i]
        if token in _REDIRECTS:
            if i + 1 < len(segment):
                redirects.append((token, segment[i + 1]))
            i += 2
            continue
        words.append(token)
        i += 1
    return words, redirects


def _command_start(words: list[str]) -> int:
    """Index of the real command after assignments and wrappers."""
    i = 0
    while i < len(words):
        if _ASSIGNMENT.match(words[i]):
            i += 1
            continue
        name = PurePosixPath(words[i]).name
        if name not in _WRAPPERS:
            return i
        takes_value = _WRAPPERS[name]
        positionals = _WRAPPER_POSITIONALS.get(name, 0)
        i += 1
        while i < len(words):
            word = words[i]
            if word == "--":
                i += 1
                break
            if word.startswith("-") and len(word) > 1:
                i += 2 if word in takes_value else 1
            elif name == "env" and _ASSIGNMENT.match(word):
                i += 1
            elif positionals:
                positionals -= 1
                i += 1
            else:
                break
    return i


def _segment_references(segment: list[str]) -> list[tuple[str, str]]:
    words, redirects = _split_redirects(segment)
    start = _command_start(words)
    if start >= len(words):
        return []
    argv0 = words[start]
    name = argv0 if argv0 == "." else PurePosixPath(argv0).name
    rest = words[start + 1 :]
    found: list[tuple[str, str]] = []
    if name in _SHELLS or name in _INTERPRETERS or _PYTHON.match(name):
        if "/" in argv0:
            found.append(("program", argv0))
        j = 0
        inline = False
        while j < len(rest) and rest[j].startswith("-") and rest[j] != "-":
            if rest[j] in _INLINE_FLAGS:
                inline = True
                break
            if rest[j] in _FILE_FLAGS and j + 1 < len(rest):
                j += 1
                break
            j += 1
        if not inline:
            # A shell's script is shell text; any other interpreter's is code in another
            # language, which the classifier must not read as shell (ADR 0022).
            kind = "script" if name in _SHELLS else "code"
            if j < len(rest) and rest[j] not in ("-", "--"):
                found.append((kind, rest[j]))
            else:
                found.extend((kind, target) for op, target in redirects if op == "<")
    elif name in ("source", ".") and rest:
        found.append(("script", rest[0]))
    elif name == "dd":
        found.extend(("input", w[3:]) for w in rest if w.startswith("if=") and len(w) > 3)
    elif "/" in argv0:
        found.append(("program", argv0))
    return found


def find_references(text: str) -> tuple[list[tuple[str, str]], bool]:
    """``(kind, reference)`` pairs in shell ``text`` and whether every line parsed.

    Kinds: ``script`` (run by a shell or another interpreter, or sourced), ``program``
    (run by path) and ``input`` (``dd if=``). The binding hashes every kind alike.
    """
    found, parsed = _scan(text)
    return list(dict.fromkeys(("script" if k == "code" else k, r) for k, r in found)), parsed


def _scan(text: str) -> tuple[list[tuple[str, str]], bool]:
    """:func:`find_references` with a non-shell interpreter's script as kind ``code``."""
    found: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()  # constant-time de-duplication, order kept
    parsed = True
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            segments = list(_segments(line))
        except ValueError:  # an unbalanced quote: likely a multi-line string
            parsed = False
            continue
        for segment in segments:
            for item in _segment_references(segment):
                if item not in seen:
                    seen.add(item)
                    found.append(item)
    return found, parsed


def _code_items(text: str) -> tuple[list[tuple[str, str]], bool]:
    if len(text) > REFERENCE_PARSE_LIMIT:
        return [], False
    found, _parsed = _scan(text)
    items = [
        (kind, ref)
        for kind, ref in found
        if kind in ("script", "code") or (kind == "program" and not ref.startswith(SYSTEM_PREFIXES))
    ]
    return items, True


def code_references(text: str) -> tuple[list[str], bool]:
    """Scripts and programs ``text`` runs, other than installed programs, and whether all
    of ``text`` was checked (it is not past :data:`REFERENCE_PARSE_LIMIT`).

    Every reference is listed, also past :data:`MAX_REFERENCES`: :func:`read_scripts`
    reads at most that many, and the rest must stay visible as code nobody read.
    """
    items, complete = _code_items(text)
    return list(dict.fromkeys(ref for _kind, ref in items)), complete


@dataclass(frozen=True)
class ScriptSources:
    """The text of the local scripts a command runs, for the classifier (ADR 0022).

    ``resolved`` holds the references whose whole text is in ``texts``; any other
    reference is code the classifier cannot see.
    """

    texts: tuple[str, ...] = ()
    resolved: frozenset[str] = frozenset()


def _shebang_runs_a_shell(head: bytes) -> bool:
    """Whether a ``#!`` line names a shell (directly or through ``env``)."""
    words = head[2:].split(b"\n", 1)[0].decode("utf-8", errors="replace").split()
    if words and PurePosixPath(words[0]).name == "env":
        words = [w for w in words[1:] if not w.startswith("-") and not _ASSIGNMENT.match(w)]
    return bool(words) and PurePosixPath(words[0]).name in _SHELLS


def _read_text(ref: str, base: str, budget: list[int], *, program: bool = False) -> str | None:
    """The text of a local script, ``""`` for an installed compiled program, else ``None``.

    ``program``: ``ref`` is run by path, so its ``#!`` line chooses the interpreter; a
    script for anything but a shell stays unread. ``O_NONBLOCK`` keeps a FIFO from
    stalling the open before the descriptor's type is checked, and no read passes the
    remaining budget.
    """
    if _EXPANSION.search(ref):
        return None
    try:
        real = (Path(base) / Path(ref).expanduser()).resolve()
        fd = os.open(real, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    except (OSError, RuntimeError):
        return None
    limit = min(MAX_SCRIPT_BYTES, budget[0])
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            return None
        head = handle.read(4096)
        if b"\0" in head:
            # A compiled program. Under a system directory it is installed software, named
            # like any command (a virtualenv's python links there); elsewhere it is code the
            # classifier cannot read.
            return "" if str(real).startswith(SYSTEM_PREFIXES) else None
        if program and head.startswith(b"#!") and not _shebang_runs_a_shell(head):
            return None  # code in another language: the classifier cannot read it
        remaining = limit + 1 - len(head)
        data = head + handle.read(remaining) if remaining > 0 else head
    if len(data) > limit or b"\0" in data:
        return None  # over a bound, or binary past its first block
    budget[0] -= len(data)
    return data.decode("utf-8", errors="replace")


def read_scripts(tool: str, args: Mapping[str, Any]) -> ScriptSources:
    """Read the local scripts ``tool``'s command runs. Synchronous; never raises.

    Only for tools that run on the relay host. A reference that cannot be read whole
    (missing, an expansion, not a regular file, binary, over a bound, past the first
    :data:`MAX_REFERENCES`) stays unresolved, as does code in another language: a script
    run by a non-shell interpreter, or a program whose ``#!`` line names one. A compiled
    program whose real path is under :data:`SYSTEM_PREFIXES` is resolved with no text.
    """
    if tool not in _LOCAL_TOOLS:
        return ScriptSources()
    if tool == "shell_script" and _interpreter(args) not in _SHELL_INTERPRETERS:
        return ScriptSources()
    try:
        items, _complete = _code_items(str(args.get(_LOCAL_TOOLS[tool], "") or ""))
        # A file some interpreter other than a shell runs is never resolved, even if a
        # shell also runs it in the same command.
        foreign = {ref for kind, ref in items if kind == "code"}
        base = str(args.get("cwd", "") or "") or str(Path.cwd())
        budget = [MAX_SCRIPT_TOTAL]
        texts: list[str] = []
        resolved: set[str] = set()
        for kind, ref in items[:MAX_REFERENCES]:
            if ref in foreign or ref in resolved:
                continue
            text = _read_text(ref, base, budget, program=kind == "program")
            if text is not None:
                resolved.add(ref)
                if text:
                    texts.append(text)
    except Exception:  # noqa: BLE001 - reading for the classifier must never break a call
        return ScriptSources()
    return ScriptSources(tuple(texts), frozenset(resolved))


def _hash_file(path: str, size: int) -> str:
    """Hash exactly the ``size`` bytes admitted for ``path``.

    ``O_NONBLOCK`` keeps a FIFO swapped in after the ``stat`` from blocking the open; the
    descriptor's type is checked before anything is read. A file that grows or shrinks
    while it is read is reported as changed instead of read to its end, so the per-call
    budget bounds the bytes actually read.
    """
    digest = hashlib.sha256()
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as handle:
        st = os.fstat(handle.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size != size:
            raise OSError("changed while hashing")
        remaining = size
        while remaining > 0:
            chunk = handle.read(min(_CHUNK, remaining))
            if not chunk:
                raise OSError("changed while hashing")
            digest.update(chunk)
            remaining -= len(chunk)
        if handle.read(1):
            raise OSError("changed while hashing")
    return "sha256:" + digest.hexdigest()


def _bind_local(kind: str, ref: str, base: str, budget: list[int]) -> Reference:
    if _EXPANSION.search(ref):
        return Reference(ref, kind, reason="contains an expansion")
    try:
        path = Path(ref).expanduser()
    except RuntimeError:  # no home directory to expand ~ against
        return Reference(ref, kind, reason="unresolvable ~")
    try:
        real = str((Path(base) / path).resolve())  # an absolute `path` replaces `base`
    except (OSError, RuntimeError) as exc:  # a symlink loop raises RuntimeError on 3.12
        return Reference(ref, kind, reason=f"unresolvable ({exc.__class__.__name__})")
    try:
        st = Path(real).stat()
    except FileNotFoundError:
        return Reference(ref, kind, real, reason="not found")
    except OSError as exc:
        return Reference(ref, kind, real, reason=f"unreadable ({exc.__class__.__name__})")
    if not stat.S_ISREG(st.st_mode):
        return Reference(ref, kind, real, reason="not a regular file")
    if st.st_size > MAX_FILE_BYTES:
        return Reference(ref, kind, real, reason=f"larger than {MAX_FILE_BYTES} bytes")
    if st.st_size > budget[0]:
        return Reference(ref, kind, real, reason="over the per-call hashing budget")
    try:
        digest = _hash_file(real, st.st_size)
    except OSError as exc:
        return Reference(ref, kind, real, reason=f"unreadable ({exc})")
    budget[0] -= st.st_size
    return Reference(ref, kind, real, digest=digest)


def _interpreter(args: Mapping[str, Any]) -> str:
    """``shell_script``'s interpreter as the executor reads it (``strip().lower()``)."""
    return str(args.get("interpreter", "bash")).strip().lower()


def bind_content(tool: str, args: Mapping[str, Any]) -> ContentBinding:
    """Bind the files ``tool``'s command refers to. Synchronous; never raises.

    Local tools hash what they find, relative to the call's ``cwd`` (or the relay's
    working directory). Remote tools list what they find as unbound. Other tools,
    and ``shell_script`` with a non-shell interpreter, have no binding.
    """
    if tool in _LOCAL_TOOLS:
        field, local = _LOCAL_TOOLS[tool], True
        if tool == "shell_script" and _interpreter(args) not in _SHELL_INTERPRETERS:
            return ContentBinding()
    elif tool in _REMOTE_TOOLS:
        field, local = _REMOTE_TOOLS[tool], False
    else:
        return ContentBinding()
    try:
        found, parsed = find_references(str(args.get(field, "") or ""))
    except Exception:  # noqa: BLE001 - binding must never break a call
        return ContentBinding(parsed=False)
    base = str(args.get("cwd", "") or "") or str(Path.cwd())
    budget = [MAX_TOTAL_BYTES]
    refs: list[Reference] = []
    for kind, ref in found[:MAX_REFERENCES]:
        if local:
            refs.append(_bind_local(kind, ref, base, budget))
        else:
            refs.append(Reference(ref, kind, reason="on the remote host"))
    if len(found) > MAX_REFERENCES:
        refs.append(
            Reference(
                f"+{len(found) - MAX_REFERENCES} more",
                "overflow",
                reason=f"over {MAX_REFERENCES} references",
            )
        )
    return ContentBinding(tuple(refs), parsed)
