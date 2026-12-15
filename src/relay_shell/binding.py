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

What is found, best effort, in each shell command of the text (after shell keywords such
as ``if``/``then``/``do``/``{``/``!``, environment assignments and runners such as
``sudo``, ``env``, ``xargs``, ``find -exec``, ``flock``, ``timeout`` and ``systemd-run``;
the command string of ``bash -c``, ``su -c`` and ``env -S`` is read the same way):

* the script of a shell or script interpreter (``bash x.sh``, ``python3 y.py``,
  ``sh < z.sh``, ``awk -f p.awk``, ``pwsh -File s.ps1``), unless the code is inline
  (``-c``, ``-e``) or a module (``-m``);
* code loaded before that, inline code or not: ``bash --rcfile``/``--init-file``, a path
  given to ``node --require``/``--import``/``--loader``, ``ruby -r`` or ``php -z``, and the
  text of ``fish -C``; an option naming where code is loaded from (``ruby -I``,
  ``perl -I``/``-Mlib=``, ``php -c``, ``php -d auto_prepend_file=``) is a hidden-code reason;
* the file of ``source``/``.``: a name without a slash is looked up on the effective
  ``PATH`` (``env_json`` included) first, as the shell does;
* a program run by path (``./deploy``, ``/opt/tool/run``); when it is a link to a shell or
  interpreter, the script it is given is found as well;
* the input file of ``dd`` (``if=``).

A relative reference is resolved against the call's ``cwd``, or against the directory of a
plain top-level ``cd /absolute/dir`` (or ``pushd``) when what follows runs only if that cd
succeeded: for the rest of a ``cd /dir && ...`` list, after ``cd /dir || exit``, or after
``cd /dir;`` once ``set -e`` is on. A cd that fails leaves the shell where it was, so after
``cd /dir; ...`` without ``set -e`` the directory is not known. After any other directory
change (``cd`` to a relative or computed directory, ``popd``, ``cd -``, a ``cd`` in a
subshell, pipeline or conditional, ``sudo -i``, ``find -execdir``) it cannot be resolved
either; such a reference is listed as unbound. ``~`` is the effective ``HOME``
(``env_json`` included); after the command assigns ``HOME`` it is unbound.

It does not follow references inside those files, see through variables, globs
or command substitution, or hash anything on a remote host; such references are
listed as unbound so the approver sees them. Parsing never fails a call: a line
that cannot be tokenized is reported as not fully parsed.

The same parser serves the tier classifier (ADR 0022): :func:`scan_code` names the
scripts and programs a command runs and why its effect is otherwise hidden (a program read
from standard input, a variable that loads code), and :func:`read_scripts` reads the local
ones (bounded, text only) so the classifier can scan what they hold.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import posixpath
import re
import stat
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from .redaction import _scrub_str

__all__ = [
    "OVERLAY_REASON",
    "STDIN_REASON",
    "CodeScan",
    "ContentBinding",
    "Reference",
    "ScriptSources",
    "bind_content",
    "code_references",
    "env_overlay_lines",
    "env_overlay_reasons",
    "find_references",
    "read_scripts",
    "scan_code",
    "variable_reason",
]

# Bounds: the files a binding hashes and the bytes it reads, so a plan cannot be
# turned into a long synchronous read. A reference over a bound is listed as
# unbound with the reason.
MAX_REFERENCES = 32
MAX_FILE_BYTES = 256 * 1024 * 1024
MAX_TOTAL_BYTES = 512 * 1024 * 1024
_CHUNK = 1024 * 1024
# A binding parses at most this much of the command; past it the binding is marked not
# fully parsed (the plan says so) instead of spending seconds on the parse.
BIND_PARSE_LIMIT = 256 * 1024
# The longest name or reason the audit view and the signed challenge show (a "(+N)" marker
# says how much was cut). The raw names stay in the hashed key.
VIEW_MAX = 512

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

# Why a command's effect is hidden, found by the parse (the classifier's opaque floor).
STDIN_REASON = "a program read from standard input"

# Tools whose command runs on the relay host, and the argument holding it.
_LOCAL_TOOLS = {"shell_exec": "command", "shell_spawn": "command", "shell_script": "script"}
# Tools whose command runs elsewhere: references are reported, never hashed.
_REMOTE_TOOLS = {"ssh_exec": "command", "ssh_spawn": "command", "ssh_fanout": "command"}
# Input typed into a session: the shell's working directory is not known to the relay.
_SESSION_TOOLS = {"session_send": "data"}
# shell_script interpreters whose script text is shell (others are not parsed).
_SHELL_INTERPRETERS = frozenset({"bash", "sh", "dash", "zsh", "ksh"})

_SHELLS = frozenset({"sh", "bash", "dash", "zsh", "ksh", "mksh", "ash", "fish"})
_PYTHON = re.compile(r"^python[0-9.]*$")
_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\+?=")
_EXPANSION = re.compile(r"[$`*?\[\]{}]")
_DEFAULT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
_MAX_PATH_ENTRIES = 64
_MAX_DEPTH = 4  # nested command strings (bash -c 'su -c "..."') read at most this deep
_MAX_TAIL = 64  # arguments kept for a program run by path
_MAX_LATER = 8  # positionals after a script, checked when the script is missing

# Variables that make a program load code from somewhere other than its arguments. A
# command or overlay that sets one runs code the text does not show (ADR 0022).
_CODE_VARIABLES = frozenset(
    {
        "BASH_ENV",
        "ENV",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "LD_AUDIT",
        "PATH",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "PYTHONHOME",
        "NODE_OPTIONS",
        "NODE_PATH",
        "PERL5OPT",
        "PERL5LIB",
        "PERLLIB",
        "RUBYOPT",
        "RUBYLIB",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "JDK_JAVA_OPTIONS",
        "LUA_INIT",
        "LUA_PATH",
        "LUA_CPATH",
        "PHPRC",
        "PHP_INI_SCAN_DIR",
        "ZDOTDIR",
        "GCONV_PATH",
        "GIT_EXEC_PATH",
        "GIT_CONFIG",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
        "GIT_TEMPLATE_DIR",
    }
)
_CODE_VARIABLE_PREFIXES = ("BASH_FUNC_", "GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_")
# Variables whose value is a command line some program runs: the value is classified as
# a command (its references are found, its words matched by the tier tables).
COMMAND_VARIABLES = frozenset(
    {
        "PROMPT_COMMAND",
        "GIT_SSH_COMMAND",
        "GIT_SSH",
        "GIT_PAGER",
        "GIT_EDITOR",
        "GIT_SEQUENCE_EDITOR",
        "GIT_EXTERNAL_DIFF",
        "GIT_ASKPASS",
        "GIT_PROXY_COMMAND",
        "SSH_ASKPASS",
        "SUDO_ASKPASS",
        "PAGER",
        "MANPAGER",
        "SYSTEMD_PAGER",
        "EDITOR",
        "VISUAL",
        "LESSOPEN",
        "LESSCLOSE",
        "BROWSER",
    }
)

# --- tokenizing -------------------------------------------------------------------------

# One shell token piece per match. Every character matches some alternative, so a scan is
# one linear pass (no backtracking: each alternative is a plain or unrolled run).
_TOKEN_RE = re.compile(
    r"(?P<ws>[ \t\r\v\f]+)"
    r"|(?P<op>[;&|()<>]+)"
    r"|'(?P<sq>[^']*)'"
    r'|"(?P<dq>[^"\\]*(?:\\.[^"\\]*)*)"'
    r"|\$'(?P<ansi>[^'\\]*(?:\\.[^'\\]*)*)'"
    r"|\\(?P<esc>.?)"
    r"|(?P<lit>[^ \t\r\v\f;&|()<>'\"\\#$]+|[#$])"
    r"|(?P<bad>['\"])",
    re.S,
)
_OP_RE = re.compile(r";;&|;;|;&|&&|\|\||\|&|&>>|&>|>>|>\||>&|<&|<>|<<<|<<|<\(|>\(|[;&|()<>]")
_DQ_ESCAPE = re.compile(r'\\([\\"$`])')
_REDIRECTS = frozenset({"<", ">", ">>", "<<", "<<<", "<>", ">|", "&>", "&>>", ">&", "<&"})
_WORD, _QUOTED, _OP = 0, 1, 2


def _tokens(line: str) -> list[tuple[str, int]] | None:
    """Words and operators of one line, or ``None`` for an unterminated quote.

    A ``#`` starts a comment only at the start of a word (``a#b`` is one word), a digit
    word right before a redirection is its file descriptor (``2>&1``), and quotes and
    backslashes are removed as the shell removes them.
    """
    out: list[tuple[str, int]] = []
    buf: list[str] = []
    started = quoted = False
    for m in _TOKEN_RE.finditer(line):
        group = m.lastgroup
        if group == "ws":
            if started:
                out.append(("".join(buf), _QUOTED if quoted else _WORD))
                buf, started, quoted = [], False, False
        elif group == "op":
            ops = _OP_RE.findall(m.group())
            if started:
                word = "".join(buf)
                if quoted or not word.isdigit() or ops[0][0] not in "<>":
                    out.append((word, _QUOTED if quoted else _WORD))
                buf, started, quoted = [], False, False
            out.extend((op, _OP) for op in ops)
        elif group == "lit":
            text = m.group(group)
            if text == "#" and not started:
                break  # a comment runs to the end of the line
            buf.append(text)
            started = True
        elif group == "bad":
            return None
        else:  # a quoted or escaped piece
            text = m.group(group or "")
            if group == "esc" and not text:
                continue  # a trailing backslash: a line continuation
            if group == "dq":
                text = _DQ_ESCAPE.sub(r"\1", text)
            buf.append(text)
            started = quoted = True
    if started:
        out.append(("".join(buf), _QUOTED if quoted else _WORD))
    return out


# --- what runs a program, and how its options read --------------------------------------


@dataclass(frozen=True)
class _Lang:
    """How a shell or interpreter reads its options (``-W x``, ``-c 'code'``, ``-f file``)."""

    shell: bool = False
    cluster: bool = True  # short options may be grouped (``-uc``) and take attached values
    value: str = ""  # short options taking a value
    code: str = ""  # short options whose value is a program file
    inline: str = ""  # short options for inline code or a module (shells: the -c string)
    moves: str = ""  # short options that run the program in another directory
    also: str = ""  # short options whose value is code loaded too, if it is a path (ruby -r)
    loads: str = ""  # short options naming where code is loaded from (ruby -I, perl -Mlib=)
    text: str = ""  # short options whose value is shell text run at startup (fish -C)
    long_value: frozenset[str] = frozenset()
    long_code: frozenset[str] = frozenset()  # the value is the program file
    long_also: frozenset[str] = frozenset()  # the value is code too, if it is a path
    long_file: frozenset[str] = frozenset()  # the value is a file of code run first (--rcfile)
    long_loads: frozenset[str] = frozenset()  # names where code is loaded from (php -c)
    long_text: frozenset[str] = frozenset()  # the value is shell text run at startup
    long_inline: frozenset[str] = frozenset()
    long_moves: frozenset[str] = frozenset()
    info: frozenset[str] = frozenset()  # print and exit (``--version``)
    nocase: bool = False
    program_text: bool = False  # the first positional is the program text (awk)
    subcommands: bool = False  # deno/bun: ``run x.ts``


def _prefixes(word: str, shortest: int) -> frozenset[str]:
    """``word`` and its prefixes down to ``shortest`` characters (PowerShell abbreviations)."""
    return frozenset(word[:n] for n in range(shortest, len(word) + 1))


_INFO = frozenset({"--version", "--help", "-h", "-?", "-v", "-V", "-VV"})
# bash runs the file of --rcfile/--init-file when the shell is interactive (-i, or a
# terminal): it is bound and read like a script, whether or not the shell will be.
_SHELL_LANG = _Lang(
    shell=True,
    value="oO",
    inline="c",
    long_value=frozenset({"--rcfile", "--init-file"}),
    long_file=frozenset({"--rcfile", "--init-file"}),
    info=frozenset({"--version", "--help"}),
)
# fish has no startup-file option, but -C/--init-command runs shell text before the
# command; the other value options name output files or debug settings.
_FISH_LANG = _Lang(
    shell=True,
    value="dop",
    inline="c",
    text="C",
    long_value=frozenset(
        {"--init-command", "--debug", "--debug-output", "--profile", "--profile-startup"}
    ),
    long_text=frozenset({"--init-command"}),
    info=frozenset({"--version", "--help", "-v", "-h"}),
)
# Options whose value says where a program loads code from (a library directory, an ini
# file, a file prepended to every script): like the matching variables (RUBYLIB, PERL5LIB,
# PHPRC) they are opaque unless every path is installed software.
_CODE_SETTINGS = frozenset({"auto_prepend_file", "auto_append_file", "include_path"})
_PYTHON_LANG = _Lang(
    value="WXQ",
    inline="cm",
    long_value=frozenset({"--check-hash-based-pycs"}),
    info=frozenset({"-V", "-VV", "--version", "-h", "-?", "--help"}),
)
_LANGS: dict[str, _Lang] = {
    "perl": _Lang(
        value="IMm",  # -M/-m take the rest of the word (-MEnglish is not -E)
        inline="eE",
        loads="IM",
        info=frozenset({"-v", "-V", "--version", "-h"}),
    ),
    "ruby": _Lang(
        value="IrCE",
        inline="e",
        moves="C",
        also="r",
        loads="I",
        long_value=frozenset({"--encoding", "--external-encoding", "--internal-encoding"}),
        info=frozenset({"-v", "--version", "-h", "--help"}),
    ),
    "node": _Lang(
        cluster=False,
        long_value=frozenset(
            {
                "-r",
                "--require",
                "--import",
                "--loader",
                "--experimental-loader",
                "-C",
                "--conditions",
                "--input-type",
                "--title",
                "--inspect-port",
            }
        ),
        long_also=frozenset({"-r", "--require", "--import", "--loader", "--experimental-loader"}),
        long_inline=frozenset({"-e", "--eval", "-p", "--print", "-pe"}),
        info=_INFO,
    ),
    "php": _Lang(
        cluster=False,
        long_value=frozenset(
            {"-c", "--php-ini", "-d", "--define", "-z", "--zend-extension", "-t", "--docroot"}
        ),
        long_code=frozenset({"-f", "--file", "-F", "--process-file"}),
        long_also=frozenset({"-z", "--zend-extension"}),
        long_loads=frozenset({"-c", "--php-ini", "-d", "--define"}),
        long_inline=frozenset({"-r", "--run", "-B", "--process-begin", "-R", "--process-code"}),
        info=frozenset({"-v", "--version", "-h", "--help", "-i", "--info", "-m", "--modules"}),
    ),
    "lua": _Lang(
        cluster=False,
        long_value=frozenset({"-l"}),
        long_inline=frozenset({"-e"}),
        info=frozenset({"-v"}),
    ),
    "Rscript": _Lang(cluster=False, long_inline=frozenset({"-e"}), info=_INFO),
    "tclsh": _Lang(cluster=False),
    "deno": _Lang(
        cluster=False,
        long_value=frozenset(
            {"--config", "-c", "--import-map", "--lock", "--cert", "-L", "--preload"}
        ),
        long_also=frozenset({"--preload"}),
        long_inline=frozenset({"eval"}),
        info=_INFO,
        subcommands=True,
    ),
    "bun": _Lang(
        cluster=False,
        long_value=frozenset({"--config", "-c", "--cwd", "--preload", "-r"}),
        long_also=frozenset({"--preload", "-r"}),
        long_inline=frozenset({"-e", "--eval", "-p", "--print"}),
        long_moves=frozenset({"--cwd"}),
        info=_INFO,
        subcommands=True,
    ),
    "awk": _Lang(
        value="vFW",
        code="fEil",
        long_value=frozenset({"--assign", "--field-separator"}),
        long_code=frozenset({"--file", "--exec", "--include", "--load"}),
        info=frozenset({"--version", "--help"}),
        program_text=True,
    ),
}
_LANGS["nodejs"] = _LANGS["node"]
for _awk in ("gawk", "mawk", "nawk"):
    _LANGS[_awk] = _LANGS["awk"]
_PWSH_LANG = _Lang(
    cluster=False,
    nocase=True,
    long_code=_prefixes("-file", 2),
    long_inline=_prefixes("-command", 2) | _prefixes("-encodedcommand", 2) | {"-ec"},
    long_value=(
        _prefixes("-executionpolicy", 3)
        | _prefixes("-workingdirectory", 3)
        | _prefixes("-configurationname", 5)
        | _prefixes("-outputformat", 2)
        | _prefixes("-inputformat", 4)
        | _prefixes("-settingsfile", 4)
        | _prefixes("-custompipename", 3)
        | _prefixes("-windowstyle", 2)
        | _prefixes("-psconsolefile", 3)
        | {"-ep", "-wd", "-of", "-if"}
    ),
    long_moves=_prefixes("-workingdirectory", 3) | {"-wd"},
    info=_prefixes("-version", 2) | _prefixes("-help", 2) | {"-?", "/?"},
)


def _lang(name: str) -> _Lang | None:
    """How ``name`` reads a program, or ``None`` if it is not a shell or interpreter."""
    if name == "fish":
        return _FISH_LANG
    if name in _SHELLS:
        return _SHELL_LANG
    if _PYTHON.match(name):
        return _PYTHON_LANG
    if name.lower().removesuffix(".exe") in ("pwsh", "powershell"):
        return _PWSH_LANG
    return _LANGS.get(name)


@dataclass(frozen=True)
class _Wrap:
    """A program that runs the rest of its arguments as a command (``sudo``, ``xargs``)."""

    value: str = ""  # short options taking a value
    long_value: frozenset[str] = frozenset()
    positionals: int = 0  # arguments before the command (``timeout 30``)
    string: frozenset[str] = frozenset()  # options whose value is a shell command (``-c``)
    split: frozenset[str] = frozenset()  # options whose value is split into words (``-S``)
    moves: frozenset[str] = frozenset()  # options that run it in another directory
    moved: bool = False  # it runs the command in another directory by default
    stays: frozenset[str] = frozenset()  # options that keep the directory (``--same-dir``)
    join: bool = False  # the rest is joined and run by ``sh -c`` (``watch``)
    user_shell: bool = False  # ``su``: a user, then arguments for the user's shell


_WRAPPERS: dict[str, _Wrap] = {
    "sudo": _Wrap(
        value="ugCDhprtURT",
        long_value=frozenset(
            {
                "--user",
                "--group",
                "--close-from",
                "--chdir",
                "--host",
                "--prompt",
                "--role",
                "--type",
                "--other-user",
                "--chroot",
                "--command-timeout",
            }
        ),
        moves=frozenset({"-i", "--login", "-D", "--chdir", "-R", "--chroot"}),
    ),
    "doas": _Wrap(value="uC"),
    "env": _Wrap(
        value="uCS",
        long_value=frozenset({"--unset", "--chdir", "--split-string"}),
        split=frozenset({"-S", "--split-string"}),
        moves=frozenset({"-C", "--chdir"}),
    ),
    "nice": _Wrap(value="n", long_value=frozenset({"--adjustment"})),
    "ionice": _Wrap(
        value="cnpPu", long_value=frozenset({"--class", "--classdata", "--pid", "--pgid", "--uid"})
    ),
    "timeout": _Wrap(value="sk", long_value=frozenset({"--signal", "--kill-after"}), positionals=1),
    "stdbuf": _Wrap(value="ioe", long_value=frozenset({"--input", "--output", "--error"})),
    "nohup": _Wrap(),
    "exec": _Wrap(value="a"),
    "command": _Wrap(),
    "builtin": _Wrap(),
    "time": _Wrap(value="fo", long_value=frozenset({"--format", "--output"})),
    "setsid": _Wrap(),
    "chrt": _Wrap(positionals=1),
    "taskset": _Wrap(positionals=1),
    "busybox": _Wrap(),
    "chroot": _Wrap(positionals=1, moved=True),
    "xargs": _Wrap(
        value="adEILnPs",
        long_value=frozenset(
            {
                "--arg-file",
                "--delimiter",
                "--max-args",
                "--max-procs",
                "--max-chars",
                "--process-slot-var",
            }
        ),
    ),
    "flock": _Wrap(
        value="wE",
        long_value=frozenset({"--timeout", "--wait", "--conflict-exit-code"}),
        positionals=1,
        string=frozenset({"-c", "--command"}),
    ),
    "watch": _Wrap(value="n", long_value=frozenset({"--interval"}), join=True),
    "strace": _Wrap(value="abeEIoOpPsSuUX"),
    "ltrace": _Wrap(value="aeEnopsu"),
    "runuser": _Wrap(
        value="ugGsw",
        long_value=frozenset(
            {"--user", "--group", "--supp-group", "--shell", "--whitelist-environment"}
        ),
        string=frozenset({"-c", "--command"}),
        moves=frozenset({"-l", "--login", "-"}),
        user_shell=True,
    ),
    "su": _Wrap(
        value="gGsw",
        long_value=frozenset({"--group", "--supp-group", "--shell", "--whitelist-environment"}),
        string=frozenset({"-c", "--command", "--session-command"}),
        moves=frozenset({"-l", "--login", "-"}),
        user_shell=True,
    ),
    "run0": _Wrap(
        value="ugDE",
        long_value=frozenset(
            {
                "--user",
                "--group",
                "--chdir",
                "--property",
                "--setenv",
                "--unit",
                "--description",
                "--slice",
                "--nice",
                "--machine",
                "--background",
                "--shell-prompt-prefix",
            }
        ),
        moves=frozenset({"-D", "--chdir", "-u", "--user"}),
    ),
    "systemd-run": _Wrap(
        value="upEMH",
        long_value=frozenset(
            {
                "--unit",
                "--property",
                "--description",
                "--slice",
                "--setenv",
                "--machine",
                "--host",
                "--uid",
                "--gid",
                "--nice",
                "--working-directory",
                "--service-type",
                "--on-active",
                "--on-boot",
                "--on-startup",
                "--on-unit-active",
                "--on-unit-inactive",
                "--on-calendar",
                "--path-property",
                "--socket-property",
                "--timer-property",
            }
        ),
        moved=True,  # a transient service starts in /
        stays=frozenset({"-d", "--same-dir", "--scope"}),
    ),
    "pkexec": _Wrap(long_value=frozenset({"--user"}), moved=True),
}

# Shell keywords before a command; the openers and closers of a block.
_KEYWORDS = frozenset(
    {"if", "then", "else", "elif", "do", "while", "until", "!", "{", "}", "fi", "done", "esac"}
    | {"for", "select", "case", "function", "coproc"}
)
_OPENERS = frozenset({"if", "while", "until", "for", "select", "case", "{"})
_CLOSERS = frozenset({"fi", "done", "esac", "}"})
_DECLARE = frozenset({"export", "declare", "typeset", "local", "readonly"})
# Operators after which (or before which) a `cd` does not change the shell's directory for
# what follows: a pipeline element and a background job run in a subshell, and a cd after
# `&&`/`||` may not run.
_NOT_AFTER = frozenset({"|", "|&", "&&", "||"})
_NOT_BEFORE = frozenset({"|", "|&", "&"})
# A cd the shell may survive failing: its directory is followed only where what runs
# next depends on it having succeeded. Operators that keep `cd /x && a | b $(c)` one list:
_CHAIN = frozenset({"&&", "|", "|&", "(", ")", "<(", ">("})
# How a top-level absolute cd is followed, by the operator after it: `&&` for the rest of
# that list; `;` or a line end only once `set -e` ran; `||` only before a plain `exit`.
_FOLLOW = {"&&": "chain", ";": "seq", "": "seq", "||": "or"}


def _runs_code(name: str) -> bool:
    """Whether a program called ``name`` runs code its arguments name (a shell, ``sudo``)."""
    return _lang(name) is not None or name in _WRAPPERS


def _installed(ref: str) -> bool:
    """An absolute program path under :data:`SYSTEM_PREFIXES` once normalised (no ``..``)."""
    if not ref.startswith("/") or ".." in ref.split("/"):
        return False
    return (posixpath.normpath(ref) + "/").startswith(SYSTEM_PREFIXES)


def _path_like(word: str) -> bool:
    if word.startswith(("./", "../", "~/")):
        return True
    return word.startswith("/") and not _installed(word)


def variable_reason(name: str, value: str) -> str:
    """The opaque reason for setting variable ``name`` to ``value``, or ``""``.

    ``PATH`` is exempt while every entry is an installed directory or ``$PATH`` itself.
    """
    if name == "PATH":
        entries = value.split(":")
        if all(e in ("$PATH", "${PATH}") or _installed(e) for e in entries):
            return ""
    elif name not in _CODE_VARIABLES and not name.startswith(_CODE_VARIABLE_PREFIXES):
        return ""
    return f"a variable that loads code ({name})"


def _load_reason(name: str, opt: str, value: str) -> str:
    """The opaque reason for interpreter option ``opt`` with ``value``, or ``""``.

    ``ruby -I ./lib``, ``perl -Mlib=./lib``, ``php -c ./php.ini`` and ``php -d
    auto_prepend_file=x`` make the program load code from a place the text does not show,
    as ``RUBYLIB``, ``PERL5LIB`` and ``PHPRC`` do. Installed paths are exempt.
    """
    if opt in ("-d", "--define"):  # php: only a setting that loads a file
        key, _, value = value.partition("=")
        if key.strip() not in _CODE_SETTINGS:
            return ""
    elif opt == "-M":  # perl: only `use lib`
        if not value.startswith("lib="):
            return ""
        value = value[4:]
    if all(_installed(p) for p in re.split(r"[:,]", value)):
        return ""
    return f"an option that loads code ({name} {opt})"


# --- scanning ---------------------------------------------------------------------------


@dataclass
class _State:
    """What the shell has done so far that changes how a later reference resolves."""

    cwd: str | None = ""  # "" the call's cwd; an absolute directory; None not known
    home_changed: bool = False
    path_changed: bool = False
    blocks: int = 0  # open if/while/for/case/{ blocks
    parens: int = 0  # open subshells and substitutions
    errexit: bool = False  # `set -e` ran unconditionally: a failed top-level cd ends the shell
    chain: bool = False  # cwd holds only while the `cd /x && ...` list lasts
    or_exit: str | None = None  # `cd /x || exit`: the directory, once that exit is seen

    def copy(self) -> _State:
        return dataclasses.replace(self)


@dataclass(frozen=True)
class _Item:
    """One reference found in a command, with what its resolution depends on."""

    kind: str  # script | code | program | input
    ref: str  # as written
    key: str  # unique per resolution context: the name shown and bound
    base: str | None = ""  # "" the call's cwd; a directory; None not known
    unbound: str = ""  # why it cannot be located at all
    search: bool = False  # `source name`: PATH first, then the working directory
    tail: tuple[str, ...] | None = None  # a program run by path: its arguments
    redirects: tuple[tuple[str, str], ...] = ()
    later: tuple[str, ...] = ()  # positionals after a script
    home_changed: bool = False
    path_changed: bool = False


class _Scanner:
    """Collects the references and hidden-code reasons in shell text. Linear, bounded."""

    def __init__(self, budget: int) -> None:
        self.items: dict[tuple[str, str], _Item] = {}
        self.reasons: dict[str, None] = {}
        self.parsed = True
        self.budget = budget  # characters left to tokenize, nested strings included

    # -- text, lines, segments

    def text(self, text: str, st: _State, depth: int) -> None:
        if depth > _MAX_DEPTH:
            self.parsed = False
            return
        if depth:  # a command string runs in a new shell: no errexit, no pending list
            st.errexit, st.chain, st.or_exit = False, False, None
        for line in text.splitlines():
            if not line.strip():
                continue
            if len(line) > self.budget:
                self.parsed = False
                return
            self.budget -= len(line)
            tokens = _tokens(line)
            if tokens is None:  # an unbalanced quote: likely a multi-line string
                self.parsed = False
                continue
            self._line(tokens, st, depth)

    def _line(self, tokens: list[tuple[str, int]], st: _State, depth: int) -> None:
        segment: list[tuple[str, int]] = []
        prev = ""
        for text, kind in tokens:
            if kind == _OP and text not in _REDIRECTS:
                self._segment(segment, prev, text, st, depth)
                segment = []
                st.parens = max(0, st.parens + text.count("(") - text.count(")"))
                prev = text
                if st.chain and text not in _CHAIN:
                    # Past `cd /x && ...`: what follows also runs when the cd failed.
                    st.cwd, st.chain = None, False
            else:
                segment.append((text, kind))
        self._segment(segment, prev, "", st, depth)
        if st.chain:
            st.cwd, st.chain = None, False
        st.or_exit = None

    def _segment(
        self, segment: list[tuple[str, int]], prev: str, nxt: str, st: _State, depth: int
    ) -> None:
        words: list[tuple[str, int]] = []
        redirects: list[tuple[str, str]] = []
        i = 0
        while i < len(segment):
            text, kind = segment[i]
            if kind == _OP:
                if i + 1 < len(segment) and segment[i + 1][1] != _OP:
                    redirects.append((text, segment[i + 1][0]))
                    i += 2
                else:
                    i += 1
                continue
            words.append((text, kind))
            i += 1
        after_cd, st.or_exit = st.or_exit, None
        if (
            after_cd
            and prev == "||"
            and nxt in ("", ";")
            and not st.blocks
            and not st.parens
            and len(words) <= 2
            and words[:1] == [("exit", _WORD)]
        ):
            st.cwd = after_cd  # `cd /x || exit`: what follows runs only in /x
            return
        conditional = bool(st.blocks) or prev in _NOT_AFTER or nxt in _NOT_BEFORE
        j = 0
        while j < len(words) and words[j][1] == _WORD and words[j][0] in _KEYWORDS:
            word = words[j][0]
            if word in _OPENERS:
                st.blocks += 1
            elif word in _CLOSERS:
                st.blocks = max(0, st.blocks - 1)
            if word in ("for", "select", "case"):
                return  # a word list or a pattern, not a command
            if word not in _CLOSERS:
                conditional = True
            j += 2 if word == "function" else 1
        plain = [w for w, _ in words[j:]]
        if plain:
            top = not conditional and st.parens == 0 and st.blocks == 0
            self._command(plain, redirects, st, depth, follow=_FOLLOW.get(nxt, "") if top else "")

    # -- one simple command

    def _item(
        self,
        kind: str,
        ref: str,
        base: str | None,
        st: _State,
        *,
        search: bool = False,
        tail: tuple[str, ...] | None = None,
        redirects: tuple[tuple[str, str], ...] = (),
        later: tuple[str, ...] = (),
    ) -> None:
        unbound = ""
        if ref.startswith("~"):
            key = ref
            if st.home_changed:
                unbound, key = "after HOME changes", f"{ref} (HOME unknown)"
            base = ""
        elif ref.startswith("/"):
            key, base = ref, ""
        elif search and st.path_changed:
            unbound, key = "resolved through PATH", f"{ref} (PATH unknown)"
        elif base is None:
            key = f"{ref} (cwd unknown)"
            if not search:
                unbound = "after a directory change"
        else:
            key = f"{ref} (in {base})" if base else ref
        item = _Item(
            kind,
            ref,
            key,
            base,
            unbound,
            search,
            tail,
            redirects,
            later,
            st.home_changed,
            st.path_changed,
        )
        self.items.setdefault((kind, key), item)

    def _assign(self, word: str, st: _State, depth: int) -> None:
        name, _, value = word.partition("=")
        name = name.removesuffix("+")
        if name == "HOME":
            st.home_changed = True
        elif name == "PATH":
            st.path_changed = True
        reason = variable_reason(name, value)
        if reason:
            self.reasons[reason] = None
        if name in COMMAND_VARIABLES and value.strip():
            self.text(value, st.copy(), depth + 1)

    def _command(
        self,
        words: list[str],
        redirects: list[tuple[str, str]],
        st: _State,
        depth: int,
        *,
        follow: str = "",
    ) -> None:
        """One simple command. ``follow`` says how a ``cd`` in it may be followed (see
        :data:`_FOLLOW`); ``""`` when it runs in a pipeline, a block, a subshell or a list."""
        n = len(words)
        i = 0
        moved = False
        after_option = False
        while True:
            while i < n and _ASSIGNMENT.match(words[i]):
                self._assign(words[i], st, depth)
                i += 1
            if i >= n:
                return
            argv0 = words[i]
            name = PurePosixPath(argv0).name if argv0 != "." else "."
            spec = _WRAPPERS.get(name)
            if spec is None:
                break
            if name not in ("command", "builtin"):
                follow = ""  # `sudo cd /x` runs no shell's cd: the directory is not known
            if "/" in argv0:
                self._item("program", argv0, None if moved else st.cwd, st)
            i, wrap_moved, after_option, done = self._wrapper(
                name, spec, words, i + 1, redirects, st, depth
            )
            moved = moved or wrap_moved
            if done:
                return
        base = None if moved else st.cwd
        rest = words[i + 1 :]
        if name in ("cd", "pushd", "popd"):
            self._chdir(name, rest, st, "" if moved else follow)
            return
        if name == "set":
            self._set(rest, st, ran=bool(follow))
            return
        if name in _DECLARE:
            for word in rest:
                if _ASSIGNMENT.match(word):
                    self._assign(word, st, depth)
            return
        lang = _lang(name)
        if lang is not None:
            if "/" in argv0:
                self._item("program", argv0, base, st)
            self._interp(name, lang, rest, redirects, st, base, depth)
        elif name in ("source", "."):
            args = rest[1:] if rest[:1] == ["--"] else rest
            if args:
                ref = args[0]
                search = "/" not in ref and not ref.startswith("~")
                self._item("script", ref, base, st, search=search)
        elif name == "dd":
            for word in rest:
                if word.startswith("if=") and len(word) > 3:
                    self._item("input", word[3:], base, st)
        elif name == "find":
            self._find(rest, st, depth)
        elif "/" in argv0:
            self._item(
                "program",
                argv0,
                base,
                st,
                tail=tuple(rest[:_MAX_TAIL]),
                redirects=tuple(redirects),
            )
        elif after_option and rest and _path_like(rest[0]):
            # An option this parser does not know may have taken a value: a path in the
            # next position is likely the command (``sudo --new-flag val ./x``).
            self._item("program", rest[0], base, st)

    def _wrapper(
        self,
        name: str,
        spec: _Wrap,
        words: list[str],
        i: int,
        redirects: list[tuple[str, str]],
        st: _State,
        depth: int,
    ) -> tuple[int, bool, bool, bool]:
        """Skip a runner's options. Returns (index of the command, moved, the command
        follows an option, the runner's command was already read)."""
        n = len(words)
        moved, stays, after_option, as_user = spec.moved, False, False, False
        positionals = spec.positionals
        if spec.user_shell:
            positionals = 1
        while i < n:
            word = words[i]
            flag_before, after_option = after_option, False
            if word == "--":
                i += 1
                break
            if word == "-" and "-" in spec.moves:
                moved = True
                i += 1
                continue
            if word.startswith("--") and len(word) > 2:
                opt, eq, attached = word.partition("=")
                takes = not eq and (
                    opt in spec.long_value or opt in spec.string or opt in spec.split
                )
                value = attached if eq else (words[i + 1] if takes and i + 1 < n else "")
                moved = moved or opt in spec.moves
                stays = stays or opt in spec.stays
                as_user = as_user or opt == "--user"
                nxt = i + (2 if takes else 1)
                if self._wrapper_value(opt, value, spec, words, nxt, st, depth, moved=moved):
                    return n, moved and not stays, False, True
                i += 2 if takes else 1
                after_option = not takes
                continue
            if word.startswith("-") and len(word) > 1:
                consumed = 1
                took_value = False
                for k in range(1, len(word)):
                    opt = "-" + word[k]
                    moved = moved or opt in spec.moves
                    stays = stays or opt in spec.stays
                    as_user = as_user or opt == "-u"
                    if word[k] in spec.value or opt in spec.string:
                        took_value = True
                        value = word[k + 1 :]
                        if not value:
                            value = words[i + 1] if i + 1 < n else ""
                            consumed = 2
                        nxt = i + consumed
                        if self._wrapper_value(
                            opt, value, spec, words, nxt, st, depth, moved=moved
                        ):
                            return n, moved and not stays, False, True
                        break
                i += consumed
                after_option = not took_value
                continue
            if name == "env" and _ASSIGNMENT.match(word):
                self._assign(word, st, depth)
                i += 1
                continue
            if positionals and not (spec.user_shell and as_user):
                positionals -= 1
                i += 1
                if spec.user_shell:
                    # su USER ARGS: the arguments go to the user's shell.
                    self._interp("sh", _SHELL_LANG, words[i:], redirects, st, None, depth)
                    return n, True, False, True
                continue
            after_option = flag_before
            break
        moved = moved and not stays
        if spec.join and i < n:
            nested = st.copy()
            if moved:
                nested.cwd = None
            self.text(" ".join(words[i:]), nested, depth + 1)
            return n, moved, False, True
        return i, moved, after_option, False

    def _wrapper_value(
        self,
        opt: str,
        value: str,
        spec: _Wrap,
        words: list[str],
        nxt: int,
        st: _State,
        depth: int,
        *,
        moved: bool,
    ) -> bool:
        """Read a runner option whose value is a command; ``True`` if that is the command."""
        if opt in spec.string:
            nested = st.copy()
            if moved or spec.user_shell:  # su: a login option may follow the command
                nested.cwd = None
            self.text(value, nested, depth + 1)
            return True
        if opt in spec.split:
            if depth >= _MAX_DEPTH:
                self.parsed = False
                return True
            split = [w for w, kind in (_tokens(value) or []) if kind != _OP]
            self._command(["env", *split, *words[nxt:]], [], st, depth + 1)
            return True
        return False

    def _chdir(self, name: str, rest: list[str], st: _State, follow: str) -> None:
        """Track the directory a ``cd``/``pushd``/``popd`` leaves the shell in.

        A cd that fails leaves the shell where it was, and the shell goes on unless the
        next command depends on the cd (``&&``), ``set -e`` is on, or the next command is
        ``exit`` (``|| exit``). Anywhere else the directory is not known.
        """
        target = rest[0] if len(rest) == 1 else ""
        clean = (
            name != "popd"
            and target.startswith("/")
            and not _EXPANSION.search(target)
            and ".." not in target.split("/")
            and "\0" not in target
        )
        st.cwd = None
        if not clean:
            return
        target = posixpath.normpath(target)
        if follow == "chain":
            st.cwd, st.chain = target, True
        elif follow == "seq" and st.errexit:
            st.cwd = target
        elif follow == "or":
            st.or_exit = target

    def _set(self, rest: list[str], st: _State, *, ran: bool) -> None:
        """``set -e`` / ``-o errexit`` (followed only when it surely ran) and ``set +e``."""
        k = 0
        while k < len(rest):
            word = rest[k]
            if word in ("-", "--") or len(word) < 2 or word[0] not in "-+":
                break
            on = word[0] == "-"
            hits = "e" in word[1:]
            if "o" in word[1:]:
                k += 1
                hits = hits or (k < len(rest) and rest[k] == "errexit")
            if hits:
                st.errexit = on and (ran or st.errexit)
            k += 1

    def _find(self, rest: list[str], st: _State, depth: int) -> None:
        j = 0
        while j < len(rest):
            action = rest[j]
            if action not in ("-exec", "-execdir", "-ok", "-okdir"):
                j += 1
                continue
            k = j + 1
            while k < len(rest) and rest[k] not in (";", "+"):
                k += 1
            nested = st.copy()
            if action.endswith("dir"):
                nested.cwd = None  # runs in each found file's directory
            if j + 1 < k:
                self._command(rest[j + 1 : k], [], nested, depth)
            j = k + 1

    def _interp(
        self,
        name: str,
        lang: _Lang,
        rest: list[str],
        redirects: list[tuple[str, str]],
        st: _State,
        base: str | None,
        depth: int,
    ) -> None:
        n = len(rest)
        j = 0
        inline = command_string = stdin = info = moved = False
        files: list[str] = []  # the program file (-f), instead of a positional script
        extra: list[str] = []  # code it loads as well (node --require ./x.js, --rcfile)
        texts: list[str] = []  # shell text it runs at startup (fish -C)
        if lang.subcommands:
            j, moved = self._subcommand(lang, rest, extra)
            if j < 0:
                return
        while j < n:
            word = rest[j]
            low = word.lower() if lang.nocase else word
            if word == "--":
                j += 1
                break
            if word == "-":
                stdin = True
                break
            if lang.shell and word in ("+o", "+O"):
                j += 2
                continue
            if not word.startswith("-") or len(word) == 1:
                break
            if low in lang.info:
                info = True
            if low in lang.long_inline:
                inline = True
                break
            opt, eq, attached = low.partition("=")
            if eq and attached and opt in lang.long_value | lang.long_code:
                value = word.partition("=")[2]
                if opt in lang.long_code:
                    files.append(value)
                else:
                    moved = moved or opt in lang.long_moves
                    self._long_option(name, lang, opt, value, extra, texts)
                j += 1
                continue
            if low in lang.long_code:
                if j + 1 < n:
                    files.append(rest[j + 1])
                j += 2
                if not lang.program_text:
                    break  # the program file; what follows is its arguments
                continue
            if low in lang.long_value:
                moved = moved or low in lang.long_moves
                value = rest[j + 1] if j + 1 < n else ""
                self._long_option(name, lang, low, value, extra, texts)
                j += 2
                continue
            if word.startswith("--") or not lang.cluster:
                j += 1
                continue
            consumed = 1
            for k in range(1, len(word)):
                letter = word[k]
                moved = moved or letter in lang.moves
                if letter in lang.inline:
                    if lang.shell:
                        command_string = True  # the first positional is the command
                        continue
                    inline = True
                    break
                if letter in lang.value or letter in lang.code or letter in lang.text:
                    value = word[k + 1 :]
                    if not value:
                        value = rest[j + 1] if j + 1 < n else ""
                        consumed = 2
                    if letter in lang.code:
                        files.append(value)
                    elif letter in lang.text:
                        texts.append(value)
                    elif letter in lang.also and _path_like(value):
                        extra.append(value)
                    if letter in lang.loads:
                        self._reason(_load_reason(name, "-" + letter, value))
                    break
                if lang.shell and letter == "s":
                    stdin = True
            if inline:
                break
            j += consumed
        where = None if moved else base
        kind = "script" if lang.shell else "code"
        # What the program loads before its own code runs is bound even when that code is
        # inline (node --require ./hook.js -e '...').
        for ref in (*extra, *files):
            self._item(kind, ref, where, st)
        for code in texts:
            nested = st.copy()
            nested.cwd = where
            self.text(code, nested, depth + 1)
        if inline:
            return
        if command_string:
            if j < n:
                nested = st.copy()
                nested.cwd = where
                self.text(rest[j], nested, depth + 1)
            return
        if files or (lang.program_text and not stdin):
            return  # awk without -f: the program is the text itself
        if j < n and not stdin:
            later = tuple(w for w in rest[j + 1 : j + 1 + _MAX_LATER] if not w.startswith("-"))
            self._item(kind, rest[j], where, st, later=later)
            return
        targets = [target for op, target in redirects if op == "<"]
        for target in targets:
            self._item(kind, target, where, st)
        if not targets and not lang.shell and not info:
            # A REPL, or code piped in: the program is not in the text.
            self.reasons[STDIN_REASON] = None

    def _reason(self, reason: str) -> None:
        if reason:
            self.reasons[reason] = None

    def _long_option(
        self, name: str, lang: _Lang, opt: str, value: str, extra: list[str], texts: list[str]
    ) -> None:
        """Note what an interpreter's long option with ``value`` makes it load or run."""
        if opt in lang.long_file:
            if value:
                extra.append(value)
        elif opt in lang.long_also and _path_like(value):
            extra.append(value)
        elif opt in lang.long_text:
            texts.append(value)
        if opt in lang.long_loads:
            self._reason(_load_reason(name, opt, value))

    def _subcommand(self, lang: _Lang, rest: list[str], extra: list[str]) -> tuple[int, bool]:
        """deno/bun: index of the script after ``run`` (-1 when nothing runs a file), and
        whether an option before it runs the program elsewhere (``bun --cwd /x run a.ts``).
        A path given to a preload option before it is added to ``extra``."""
        j = 0
        moved = False
        while j < len(rest) and rest[j].startswith("-"):
            opt, eq, attached = rest[j].partition("=")
            if opt in lang.long_inline:
                return 0, False  # inline code: the option loop reads it
            takes = opt in lang.long_value and not eq
            value = attached if eq else (rest[j + 1] if takes and j + 1 < len(rest) else "")
            if opt in lang.long_also and _path_like(value):
                extra.append(value)
            moved = moved or opt in lang.long_moves
            j += 2 if takes else 1
        if j >= len(rest):
            return 0, False  # options only: let the option loop see them
        sub = rest[j]
        if sub in ("run", "serve"):
            return j + 1, moved
        if sub == "eval":
            return -1, moved
        if sub == "repl":
            self.reasons[STDIN_REASON] = None
            return -1, moved
        if "." in sub or "/" in sub:
            return j, moved  # bun x.ts
        return -1, moved


def _scan(text: str, budget: int, limit: int | None = None) -> _Scanner:
    scanner = _Scanner(budget)
    if limit is not None and len(text) > limit:
        text = text[:limit]
        scanner.parsed = False
    scanner.text(text, _State(), 0)
    return scanner


def _is_code(item: _Item) -> bool:
    """A script, or a program that is not installed software."""
    if item.kind in ("script", "code"):
        return True
    return item.kind == "program" and not _installed(item.ref)


def find_references(text: str) -> tuple[list[tuple[str, str]], bool]:
    """``(kind, reference)`` pairs in shell ``text`` and whether every line parsed.

    Kinds: ``script`` (run by a shell or another interpreter, or sourced), ``program``
    (run by path) and ``input`` (``dd if=``). The binding hashes every kind alike. A
    reference whose resolution depends on an earlier directory change carries it in its
    name (``./x.sh (in /srv)``, ``./x.sh (cwd unknown)``).
    """
    scanner = _scan(text, 2 * BIND_PARSE_LIMIT, BIND_PARSE_LIMIT)
    pairs = (("script" if i.kind == "code" else i.kind, i.key) for i in scanner.items.values())
    return list(dict.fromkeys(pairs)), scanner.parsed


@dataclass(frozen=True)
class CodeScan:
    """What :func:`scan_code` found: references, reasons and whether all was checked."""

    refs: tuple[str, ...] = ()
    reasons: tuple[str, ...] = ()
    complete: bool = True


def scan_code(text: str) -> CodeScan:
    """Scripts and programs ``text`` runs (other than installed programs), why else its
    effect is hidden (:data:`STDIN_REASON`, a variable that loads code), and whether all of
    ``text`` was checked (it is not past :data:`REFERENCE_PARSE_LIMIT`).

    Every reference is listed, also past :data:`MAX_REFERENCES`: :func:`read_scripts`
    reads at most that many, and the rest must stay visible as code nobody read.
    """
    if len(text) > REFERENCE_PARSE_LIMIT:
        return CodeScan(complete=False)
    scanner = _scan(text, 2 * REFERENCE_PARSE_LIMIT)
    refs = dict.fromkeys(i.key for i in scanner.items.values() if _is_code(i))
    return CodeScan(tuple(refs), tuple(scanner.reasons), True)


def code_references(text: str) -> tuple[list[str], bool]:
    """The references of :func:`scan_code` and whether all of ``text`` was checked."""
    found = scan_code(text)
    return list(found.refs), found.complete


# --- resolving references ---------------------------------------------------------------


@dataclass(frozen=True)
class _Where:
    """What a reference resolves against: the call's cwd and its effective HOME and PATH."""

    base: str
    home: str | None
    path: tuple[str, ...] | None


def _overlay(args: Mapping[str, Any]) -> dict[str, Any]:
    """The ``env_json`` overlay as the executor reads it (anything but an object is ignored)."""
    raw = str(args.get("env_json", "") or "")
    if not raw.strip():
        return {}
    try:
        data = json.loads(raw)
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _where(args: Mapping[str, Any]) -> _Where:
    base = str(args.get("cwd", "") or "") or str(Path.cwd())
    env = _overlay(args)
    if "HOME" in env:
        value = env["HOME"]
        home = str(value) if value is not None and str(value).startswith("/") else None
    else:
        try:
            expanded = str(Path("~").expanduser())
        except RuntimeError:  # no home directory
            expanded = ""
        home = expanded if expanded.startswith("/") else None
    if "PATH" in env:
        path = None if env["PATH"] is None else tuple(str(env["PATH"]).split(":"))
    else:
        path = tuple((os.environ.get("PATH") or _DEFAULT_PATH).split(":"))
    return _Where(base, home, path)


def _locate(item: _Item, where: _Where) -> tuple[str, str]:
    """``(path, "")`` for the file ``item`` names, or ``("", reason)``."""
    ref = item.ref
    if item.unbound:
        return "", item.unbound
    if _EXPANSION.search(ref):
        return "", "contains an expansion"
    if "\0" in ref:
        return "", "invalid path"
    if ref == "~" or ref.startswith("~/"):
        if where.home is None:
            return "", "unresolvable ~"
        return where.home + ref[1:], ""
    if ref.startswith("~"):
        try:  # ~user: the password database, not HOME
            return str(Path(ref).expanduser()), ""
        except RuntimeError:
            return "", "unresolvable ~"
    if ref.startswith("/"):
        return ref, ""
    if item.search:
        if where.path is None:
            return "", "resolved through PATH"
        for entry in where.path[:_MAX_PATH_ENTRIES]:
            if not entry.startswith("/"):
                return "", "resolved through PATH"  # a relative entry: the shell's cwd
            candidate = posixpath.join(entry, ref)
            if Path(candidate).is_file():
                return candidate, ""
        if len(where.path) > _MAX_PATH_ENTRIES:
            return "", "resolved through PATH"
        # Not on PATH: bash then looks in its working directory.
    base = where.base if item.base == "" else item.base
    if base is None:
        return "", "after a directory change"
    return posixpath.join(base, ref), ""


def _derived(item: _Item, real_name: str) -> _Scanner:
    """The references of a program run by path that is a link to ``real_name``."""
    scanner = _Scanner(2 * REFERENCE_PARSE_LIMIT)
    st = _State(item.base, item.home_changed, item.path_changed)
    scanner._command([real_name, *(item.tail or ())], list(item.redirects), st, 1)
    return scanner


# --- reading scripts for the classifier -------------------------------------------------


@dataclass(frozen=True)
class ScriptSources:
    """The text of the local scripts a command runs, for the classifier (ADR 0022).

    ``resolved`` holds the references whose whole text is in ``texts``; any other
    reference is code the classifier cannot see. ``unread`` names scripts found only once a
    program was resolved (``./b x.sh`` with ``./b`` a link to ``bash``), and ``reasons``
    says why else such a program's effect is hidden.
    """

    texts: tuple[str, ...] = ()
    resolved: frozenset[str] = frozenset()
    unread: tuple[str, ...] = ()
    reasons: tuple[str, ...] = ()


def _shebang_runs_a_shell(head: bytes) -> bool:
    """Whether a ``#!`` line names a shell (directly or through ``env``)."""
    words = head[2:].split(b"\n", 1)[0].decode("utf-8", errors="replace").split()
    if words and PurePosixPath(words[0]).name == "env":
        words = [w for w in words[1:] if not w.startswith("-") and not _ASSIGNMENT.match(w)]
    return bool(words) and PurePosixPath(words[0]).name in _SHELLS


def _read_text(path: str, budget: list[int], *, program: bool = False) -> tuple[str, str] | None:
    """``(text, real path)`` of a local script, ``("", real)`` for an installed compiled
    program, else ``None``.

    ``program``: ``path`` is run by path, so its ``#!`` line chooses the interpreter; a
    script for anything but a shell stays unread. ``O_NONBLOCK`` keeps a FIFO from
    stalling the open before the descriptor's type is checked, and no read passes the
    remaining budget.
    """
    try:
        real = Path(path).resolve()
        fd = os.open(real, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    except (OSError, RuntimeError, ValueError):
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
            return ("", str(real)) if str(real).startswith(SYSTEM_PREFIXES) else None
        if program and head.startswith(b"#!") and not _shebang_runs_a_shell(head):
            return None  # code in another language: the classifier cannot read it
        remaining = limit + 1 - len(head)
        data = head + handle.read(remaining) if remaining > 0 else head
    if len(data) > limit or b"\0" in data:
        return None  # over a bound, or binary past its first block
    budget[0] -= len(data)
    return data.decode("utf-8", errors="replace"), str(real)


def read_scripts(tool: str, args: Mapping[str, Any]) -> ScriptSources:
    """Read the local scripts ``tool``'s command runs. Synchronous; never raises.

    Only for tools that run on the relay host. A reference that cannot be read whole
    (missing, an expansion, after a directory change, not a regular file, binary, over a
    bound, past the first :data:`MAX_REFERENCES`) stays unresolved, as does code in another
    language: a script run by a non-shell interpreter, or a program whose ``#!`` line names
    one. A compiled program whose real path is under :data:`SYSTEM_PREFIXES` is resolved
    with no text; when it is a shell or interpreter reached through a link, what it is
    given to run is reported in ``unread`` and ``reasons``.
    """
    if tool not in _LOCAL_TOOLS:
        return ScriptSources()
    if tool == "shell_script" and _interpreter(args) not in _SHELL_INTERPRETERS:
        return ScriptSources()
    try:
        text = str(args.get(_LOCAL_TOOLS[tool], "") or "")
        if len(text) > REFERENCE_PARSE_LIMIT:
            return ScriptSources()
        scanner = _scan(text, 2 * REFERENCE_PARSE_LIMIT)
        items = [i for i in scanner.items.values() if _is_code(i)]
        # A file some interpreter other than a shell runs is never resolved, even if a
        # shell also runs it in the same command.
        foreign = {i.key for i in items if i.kind == "code"}
        where = _where(args)
        budget = [MAX_SCRIPT_TOTAL]
        texts: list[str] = []
        resolved: set[str] = set()
        unread: dict[str, None] = {}
        reasons: dict[str, None] = {}
        for item in items[:MAX_REFERENCES]:
            if item.key in foreign or item.key in resolved:
                continue
            path, _reason = _locate(item, where)
            got = _read_text(path, budget, program=item.kind == "program") if path else None
            if got is None:
                continue
            body, real = got
            real_name = PurePosixPath(real).name
            if item.tail is not None and _runs_code(real_name):
                derived = _derived(item, real_name)
                unread.update((i.key, None) for i in derived.items.values() if _is_code(i))
                reasons.update(derived.reasons)
                if not derived.parsed:
                    continue  # its arguments were not all read: it stays opaque
            resolved.add(item.key)
            if body:
                texts.append(body)
    except Exception:  # noqa: BLE001 - reading for the classifier must never break a call
        return ScriptSources()
    return ScriptSources(tuple(texts), frozenset(resolved), tuple(unread), tuple(reasons))


# --- binding ----------------------------------------------------------------------------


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


def _view(text: str) -> str:
    """A name or reason as the audit view shows it: redacted, at most :data:`VIEW_MAX`."""
    return _scrub_str(text, VIEW_MAX)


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

        No file content, and the names pass through the same redaction and length cap as
        the audited arguments: a secret-shaped path or reference is scrubbed here as it is
        in ``args``, and a long one is cut with a ``(+N)`` marker. The raw names stay in
        :meth:`key`, which is only hashed.
        """
        view: dict[str, Any] = {}
        bound = {_view(r.path): r.digest for r in self.refs if r.digest}
        unbound = {_view(r.ref): _view(r.reason) for r in self.refs if not r.digest}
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


def _bind_local(item: _Item, kind: str, where: _Where, budget: list[int]) -> Reference:
    ref = item.key
    path, reason = _locate(item, where)
    if not path:
        return Reference(ref, kind, reason=reason)
    try:
        real = str(Path(path).resolve())
    except (OSError, RuntimeError) as exc:  # a symlink loop raises RuntimeError on 3.12
        return Reference(ref, kind, reason=f"unresolvable ({exc.__class__.__name__})")
    except ValueError:  # a NUL byte, or a lone surrogate the file system cannot encode
        return Reference(ref, kind, reason="invalid path")
    try:
        st = Path(real).stat()
    except FileNotFoundError:
        return Reference(ref, kind, real, reason="not found")
    except OSError as exc:
        return Reference(ref, kind, real, reason=f"unreadable ({exc.__class__.__name__})")
    except ValueError:
        return Reference(ref, kind, real, reason="invalid path")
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


def _exists(kind: str, ref: str, base: str | None, where: _Where) -> bool:
    try:
        path, _reason = _locate(_Item(kind, ref, ref, base), where)
        return bool(path) and Path(path).is_file()
    except (OSError, ValueError):
        return False


def _interpreter(args: Mapping[str, Any]) -> str:
    """``shell_script``'s interpreter as the executor reads it (``strip().lower()``)."""
    return str(args.get("interpreter", "bash")).strip().lower()


def bind_content(tool: str, args: Mapping[str, Any]) -> ContentBinding:
    """Bind the files ``tool``'s command refers to. Synchronous; never raises.

    Local tools hash what they find, relative to the call's ``cwd`` (or the relay's
    working directory), with the call's ``env_json`` ``HOME`` and ``PATH``. Remote tools
    list what they find as unbound, and so does ``session_send`` for its ``data`` (the
    session's working directory is unknown). Other tools, and ``shell_script`` with a
    non-shell interpreter, have no binding. Anything unexpected is reported as a binding
    that could not be parsed, never raised: the plan must still be audited.
    """
    try:
        return _bind(tool, args)
    except Exception:  # noqa: BLE001 - binding must never break a call
        return ContentBinding(parsed=False)


def _bind(tool: str, args: Mapping[str, Any]) -> ContentBinding:
    if tool in _LOCAL_TOOLS:
        field, mode = _LOCAL_TOOLS[tool], "local"
        if tool == "shell_script" and _interpreter(args) not in _SHELL_INTERPRETERS:
            return ContentBinding()
    elif tool in _REMOTE_TOOLS:
        field, mode = _REMOTE_TOOLS[tool], "on the remote host"
    elif tool in _SESSION_TOOLS:
        field, mode = _SESSION_TOOLS[tool], "session: cwd unknown"
    else:
        return ContentBinding()
    scanner = _scan(str(args.get(field, "") or ""), 2 * BIND_PARSE_LIMIT, BIND_PARSE_LIMIT)
    parsed = scanner.parsed
    queue = list(scanner.items.values())
    seen = set(scanner.items)
    where = _where(args) if mode == "local" else None
    budget = [MAX_TOTAL_BYTES]
    refs: list[Reference] = []
    overflow = 0
    index = 0
    while index < len(queue):
        item = queue[index]
        index += 1
        kind = "script" if item.kind == "code" else item.kind
        if len(refs) >= MAX_REFERENCES:
            overflow += 1
            continue
        if where is None:
            refs.append(Reference(item.key, kind, reason=mode))
            continue
        bound = _bind_local(item, kind, where, budget)
        refs.append(bound)
        # The option parse may have picked an option's value as the script.
        if bound.reason == "not found" and any(
            _exists(item.kind, w, item.base, where) for w in item.later
        ):
            parsed = False
        real_name = PurePosixPath(bound.path).name if bound.path else ""
        if item.tail is not None and real_name and _runs_code(real_name):
            derived = _derived(item, real_name)
            parsed = parsed and derived.parsed
            for key, extra in derived.items.items():
                if key not in seen:
                    seen.add(key)
                    queue.append(extra)
    if overflow:
        refs.append(
            Reference(f"+{overflow} more", "overflow", reason=f"over {MAX_REFERENCES} references")
        )
    return ContentBinding(tuple(refs), parsed)


# --- the env_json overlay ---------------------------------------------------------------


# The overlay could not be decoded here (nested past the recursion limit, say). The tool
# still reaches Relay.run, which audits it; the executor decodes it there and fails or
# ignores it, but the classifier cannot say which variables it sets.
OVERLAY_REASON = "an env_json overlay that could not be decoded"


def env_overlay_lines(env_json: str) -> list[str]:
    """The ``env_json`` overlay as the shell would see it set, for the classifier and the
    deny list: a decoded ``NAME=value`` line per variable (a JSON escape such as ``\\u0072m``
    is decoded, as the executor decodes it), then the value of each command variable
    (``PROMPT_COMMAND``, ``GIT_SSH_COMMAND``, ``PAGER``...) on its own line, classified as a
    command. ``[]`` when the overlay is not a JSON object (the executor ignores it).

    Never raises: it runs while a tool builds its policy text, before ``Relay.run``, so an
    overlay it cannot decode gives ``[]`` (and :data:`OVERLAY_REASON` from
    :func:`env_overlay_reasons`) and the call is still audited.
    """
    try:
        env = _overlay({"env_json": env_json})
        lines = [f"{key}={value}" for key, value in env.items() if value is not None]
        lines += [
            str(value)
            for key, value in env.items()
            if key in COMMAND_VARIABLES and value is not None and str(value).strip()
        ]
    except Exception:  # noqa: BLE001 - RecursionError, MemoryError...: never before the audit
        return []
    return lines


def env_overlay_reasons(env_json: str) -> tuple[str, ...]:
    """Opaque reasons for the variables of an ``env_json`` overlay that load code, or
    :data:`OVERLAY_REASON` when it cannot be decoded. Never raises."""
    try:
        env = _overlay({"env_json": env_json})
        reasons = [
            variable_reason(str(key), str(value)) for key, value in env.items() if value is not None
        ]
    except Exception:  # noqa: BLE001 - RecursionError, MemoryError...: never before the audit
        return (OVERLAY_REASON,)
    return tuple(dict.fromkeys(r for r in reasons if r))
