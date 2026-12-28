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

The text is read with the shell's lexical rules (:mod:`relay_shell.shellsyntax`): line
continuations, quotes, ``$'...'``, comments, here-documents, ``$( )`` and backquotes. No
shell reads the command of ``shell_spawn``, or of ``shell_exec`` with ``use_shell=false``:
it is split into words as the relay splits it, and the words are read as one command.

What is found, best effort, in each shell command of the text (after shell keywords such
as ``if``/``then``/``do``/``{``/``!``/``coproc``, environment assignments and runners such
as ``sudo``, ``env``, ``xargs``, ``find -exec``, ``flock``, ``timeout`` and ``systemd-run``;
the command string of ``bash -c``, ``su -c``, ``env -S``, ``eval``, ``trap`` and ``alias``
is read the same way, and so is every command substitution):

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
* the input file of ``dd`` (``if=``);
* the same in the program a shell reads from standard input, when the call holds it: a
  here-document, a here-string or ``shell_exec``'s ``stdin``.

The body of any other here-document is read line by line too (it may be written to a script
or piped to a shell), without changing how later commands resolve; backquotes in it are
followed only where the shell expands the body.

A relative reference is resolved against the call's ``cwd``, or against the directory of a
plain top-level ``cd /absolute/dir`` (or ``pushd``) when what follows runs only if that cd
succeeded: for the rest of a ``cd /dir && ...`` list, after ``cd /dir || exit``, or after
``cd /dir;`` once ``set -e`` is on. A cd that fails leaves the shell where it was, so after
``cd /dir; ...`` without ``set -e`` the directory is not known. After any other directory
change (``cd`` to a relative or computed directory, ``popd``, ``cd -``, a ``cd`` in a
subshell, pipeline or conditional, ``sudo -i``, ``find -execdir``) it cannot be resolved
either; such a reference is listed as unbound, and so is one a ``trap`` or ``alias`` runs
later. ``~`` is the effective ``HOME`` (``env_json`` included) where the shell expands it;
after the command assigns ``HOME`` it is unbound.

The result says the text was not fully parsed when

* a quote, a bracket or a compound command such as ``case`` is not closed or closes twice, or
  nesting or length passes a bound;
* a shell reads a program the text does not hold: from a pipe or an open file (``<&3``,
  ``/dev/fd/3``), from the input that a group, function or substitution inherits, from a
  substitution in a here-string, here-document or ``eval``, or as ``xargs sh -c`` passes it;
* a shell or an interpreter gets its program from a process substitution
  (``python3 <(cmd)``);
* a shell may not get its program from the start: another command before it may have read
  the same input (``read x; bash``), it runs in a loop, or ``sudo -S``, ``su``, ``xargs``,
  ``watch`` or ``find -exec`` starts it;
* ``read``, ``mapfile`` or ``select`` takes the next lines of a program that a shell reads
  from standard input, as the text of ``shell_script`` and of a session is, also from a copy
  of that input on another descriptor (``3<&0``);
* a command name is or holds an expansion (in bash not where a condition, arithmetic or an
  array holds it);
* ``exec`` redirects input, or ``hash -p``, ``BASH_CMDS``, ``BASH_ALIASES``, an ``alias`` or
  a function in the environment (``BASH_FUNC_x%%``) gives a name another meaning;
* the command sets ``BASH_ENV``, whose file a non-interactive ``bash`` runs first, or names it
  where bash can set it (``read``, ``let``, an array, an argument of a function), or sets a
  variable whose computed name can turn out to be this one (``export "$x"``, but not
  ``export "MY_$x"``);
* bash expands an argument once more that holds a command (``read 'a[$(cmd)]'``,
  ``compgen -W "$(cmd)"``), or runs one although it is quoted, as in a subscript
  (``a['$(cmd)']=1``);
* ``env -S`` gets an escape, a variable, a ``~`` or an operator, which it does not read as a
  shell does;
* a script's name leads to an open file of the command, as a link to ``/dev/stdin`` does, or
  through too many links;
* bash and a plain ``sh`` would read the text differently: ``$'...'`` or ``$"..."`` naming
  code, ``&>`` before further words or after ``cd``, a descriptor of more than one character
  before ``<`` (``10<``, ``{fd}<``), ``<<`` in ``((``, ``[[``, ``$[`` or a subscript, a
  here-document in a ``$( )`` that closes on the same line, single quotes in
  ``"${x:-'}'}"``, a quoted bracket in ``$(( ))``, or a ``case`` that only bash takes for a
  keyword (``time case``). ``!( )`` is a subshell or, with ``extglob``, a pattern.

A carriage return is part of its word, as the shell reads it.

It does not follow references inside those files, see through variables, globs, the output
of substitutions, the arguments of functions, aliases used later, file descriptors opened
by ``exec`` or the arguments a program treats as code (``python3 -c 'os.system(...)'``),
the files or code that ``find`` or ``xargs`` pass to a command, a program found through
``PATH``, code in a value that the shell expands once more (``${x@P}``, ``PS4``, a subscript
that a variable holds), a name that arithmetic puts together, a file that a variable other
than ``BASH_ENV`` makes a program load (``LD_PRELOAD``), syntax that only another shell has
(``zsh``, ``fish``), or hash anything on a remote host.
A program that runs another one but is not in the tables below (``unshare``, ``script -c``,
``parallel``, ``tmux``) is read as an ordinary command. A command name held in a variable
(``$RUNNER x.sh``) names no file. In a program that a shell reads from standard input, a
program other than those named above that reads it too (``head``, ``ssh``) takes the next
lines. They are read here as ordinary lines, without a note: nearly every program could. So
does a ``read`` that gets this input by a name in a variable, a wildcard or a link.
References it sees but cannot resolve are listed as unbound so the approver sees them.
Parsing never fails a call.

The same parser serves the tier classifier (ADR 0022): :func:`scan_code` names the
scripts and programs a command runs and why its effect is otherwise hidden (a program read
from standard input, a variable that loads code, syntax not read in full), and
:func:`read_scripts` reads the local ones (bounded, text only) so the classifier can scan
what they hold.
"""

from __future__ import annotations

import contextlib
import dataclasses
import hashlib
import json
import os
import posixpath
import re
import shlex
import stat
from collections.abc import Mapping
from dataclasses import dataclass
from itertools import takewhile
from pathlib import Path, PurePosixPath
from typing import Any, NamedTuple

from .redaction import _scrub_str
from .shellsyntax import (
    COMMAND_START,
    DATA,
    OP,
    OTHER_INPUTS,
    PROCESS_FILE,
    WORD,
    Token,
    Word,
    lex,
    lex_body,
)
from .util import quoted_name

__all__ = [
    "OVERLAY_REASON",
    "PROCESS_REASON",
    "STDIN_REASON",
    "UNREAD_REASON",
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
INLINE_REASON = "inline code"  # as the pattern for `python3 -c` names it
PROCESS_REASON = "a program from process substitution"  # as the pattern for `bash <(` names it
UNREAD_REASON = "shell syntax not read in full"

# Tools whose command runs on the relay host, and the argument holding it.
_LOCAL_TOOLS = {"shell_exec": "command", "shell_spawn": "command", "shell_script": "script"}
# Tools whose command runs elsewhere: references are reported, never hashed.
_REMOTE_TOOLS = {"ssh_exec": "command", "ssh_spawn": "command", "ssh_fanout": "command"}
# Input typed into a session: the shell's working directory is not known to the relay.
_SESSION_TOOLS = {"session_send": "data"}
# shell_script interpreters whose script text is shell (others are not parsed).
_SHELL_INTERPRETERS = frozenset({"bash", "sh", "dash", "zsh", "ksh"})

_SHELLS = frozenset({"sh", "bash", "dash", "zsh", "ksh", "mksh", "ash", "fish"})
# `[[ ]]`, `(( ))` and arrays are ordinary commands and subshells to these.
_PLAIN_SHELLS = frozenset({"sh", "dash", "ash"})
# The option letters after an `o` go on in these; the others take the rest as its value.
_NEXT_WORD_SHELLS = _PLAIN_SHELLS | {"bash"}
_PYTHON = re.compile(r"^(?:python|pypy)[0-9.]*t?d?(?:-dbg)?$")  # `python3.14t`
_ASSIGNMENT = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)(?:\[.*?\])?\+?=", re.S)
_EXPANSION = re.compile(r"[$`*?\[\]{}]|[@!+]\(")
_DEFAULT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
_MAX_PATH_ENTRIES = 64
_MAX_DEPTH = 4  # nested command strings (bash -c 'su -c "..."') read at most this deep
# Paths that name a command's standard input, and any file it was given open.
_STDIN_PATHS = frozenset({"/dev/stdin", "/dev/fd/0", "/proc/self/fd/0", "/proc/thread-self/fd/0"})
# A path that names another file for every process that opens it.
_OPEN_FILE = re.compile(r"/(?:dev/fd/|proc/(?:(?:thread-)?self/|[^/]+/fd/))")
_OPENED_THERE = "opened by the command itself"
_MAX_LINKS = 40  # as the kernel follows them
_MAX_PATH = 4096  # a name of this length cannot be opened
_ZERO = re.compile(r"0+-?")  # `<&0`, or `<&0-`, which closes it as well
_PIPES = frozenset({"|", "|&"})
_HEREDOCS = frozenset({"<<", "<<-"})
_STDIN_REDIRECTS = frozenset({"<", "<<", "<<-", "<<<", "<>", "<&"})
_FILE_INPUTS = frozenset({"<", "<>"})
_BOTH_OUTPUTS = frozenset({"&>", "&>>"})  # a plain `sh` reads `&` and then `>`
_DIRECTORY = frozenset({"cd", "chdir", "pushd", "popd"})  # `chdir` is dash's other name
# A command substitution that is not escaped (`$((` is arithmetic).
_SUBSTITUTED = re.compile(rf"(?<!\\)(?:\\\\)*(?!\$(?:\\\n)*\((?:\\\n)*\()(?:{COMMAND_START})")
# A word made of variables only: unquoted, it may expand to nothing.
_ONLY_VARIABLES = re.compile(r"(?:\$(?:\{[^{}]*\}|[A-Za-z_][A-Za-z0-9_]*|[0-9@*#?!$-]))+")
# A quoted word after such a word: the command (`$SUDO "./my run"`), not a sed or awk program.
# Those can look like a path as well (`/^#/d`, `s/a/b/g`), but end in `/` or a short command.
# Any other quoted word with a slash counts only if there is such a file.
_QUOTED_PATH = re.compile(
    r"(?:~[^/]*|\.\.?)/[^\n;|{}]*"
    r"|(?!.*/!?[dgpqDGP=\d]?$)(?:(?:\$\w+|\$\{\w+\})?/[^\n;|{}]*|[\w.@%+:-]+(?:/[\w.@%+:-]+)+)"
)
# The variables through which bash gives a command name another meaning.
_RENAMERS = ("BASH_CMDS", "BASH_ALIASES", "BASH_FUNC_")
# The names a variable can have that change what a later command runs. The running shell may
# put one together (`export "${x}ENV=./f"`): then only the literal parts of it are known.
_LOADERS = ("BASH_ENV", "BASH_CMDS", "BASH_ALIASES")
_COMPUTED = re.compile(r"[$`{*?]")
# One expansion or list in braces. All from a more complex one on counts as unknown.
_EXPANDED = re.compile(
    r"\$(?:[0-9]|[A-Za-z_]\w*|\{[^{}@'\"\\$`]*\})|\{[^{}'\"\\$`]*\}|[*?]|[$`{].*", re.S
)
_NAME_END = re.compile(r"\+?=|\[")
_SUBSTITUTION = re.compile(rf"{COMMAND_START}|[<>]\(")
_IN_SUBSCRIPT = re.compile(rf"(\w?)\[|\]|=|{COMMAND_START}")
# What makes a here-document more than text and variables.
_IN_BODY = re.compile(rf"\\\n|\$'|{COMMAND_START}")
# `BASH_ENV` as a name, not as `$BASH_ENV`.
_NAMES_BASH_ENV = re.compile(r"(?<![\w${])(?:-v)?BASH_ENV(?!\w)")
# Arithmetic that sets it, and an expansion that does: `${BASH_ENV:=x}`, `$[BASH_ENV=1]`.
_SETS_BASH_ENV = re.compile(
    r"(?<![\w$])BASH_ENV\s*(?:\+\+|--|(?:<<|>>|[-+*/%&|^:])?=(?!=))|(?:\+\+|--)\s*BASH_ENV(?!\w)"
)
_EXPANDS_BASH_ENV = re.compile(rf"\$[\[{{][^{{}}$]*(?:{_SETS_BASH_ENV.pattern})")
_ARGUMENT_BASH_ENV = re.compile(r"(?:-v)?BASH_ENV(?:\Z|\+?=.|\[)", re.S)
# Commands that may be given it as text. `unset` takes it away.
_MENTIONS = frozenset({"unset", "echo", "printf", "printenv", "test", "[", "grep", "git", "rg"})
# What `env -S` reads in another way than a shell: its own escapes, `${VAR}`, no operators.
_NOT_SPLIT_ALIKE = re.compile(r"[\\$`;&|<>()\v\f]|(?:^|\s)~")
# `command -v` names a command and runs nothing.
_QUERY = re.compile(r"-p*[vV][pvV]*")
_REDIRECTS = OTHER_INPUTS | {
    "<",
    ">",
    ">>",
    "<<",
    "<<-",
    "<<<",
    "<>",
    ">|",
    "&>",
    "&>>",
    ">&",
    "<&",
}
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

# --- what runs a program, and how its options read --------------------------------------


@dataclass(frozen=True)
class _Lang:
    """How a shell or interpreter reads its options (``-W x``, ``-c 'code'``, ``-f file``)."""

    shell: bool = False
    cluster: bool = True  # short options may be grouped (``-uc``) and take attached values
    value: str = ""  # short options taking a value
    rest: str = ""  # short options whose value, if any, is the rest of the word (perl -CSDE)
    code: str = ""  # short options whose value is a program file
    inline: str = ""  # short options for inline code (shells: the -c string)
    module: str = ""  # short options for the name of a module to run (python -m)
    moves: str = ""  # short options that run the program in another directory
    also: str = ""  # short options whose value is code loaded too, if it is a path (ruby -r)
    loads: str = ""  # short options naming where code is loaded from (ruby -I, perl -Mlib=)
    text: str = ""  # short options whose value is shell text (fish -C, -c)
    long_value: frozenset[str] = frozenset()
    long_code: frozenset[str] = frozenset()  # the value is the program file
    long_also: frozenset[str] = frozenset()  # the value is code too, if it is a path
    long_file: frozenset[str] = frozenset()  # the value is a file of code run first (--rcfile)
    long_loads: frozenset[str] = frozenset()  # names where code is loaded from (php -c)
    long_text: frozenset[str] = frozenset()  # the value is shell text
    long_inline: frozenset[str] = frozenset()
    long_moves: frozenset[str] = frozenset()
    info: frozenset[str] = frozenset()  # print and exit (``--version``)
    nocase: bool = False
    program_text: bool = False  # the first positional is the program text (awk)
    subcommands: frozenset[str] = frozenset()  # a first word that is no script (deno run x.ts)
    # It looks for the files to run itself (node --test), or runs several (bun --parallel).
    finds: frozenset[str] = frozenset()
    prompts: frozenset[str] = frozenset()  # it runs standard input after its code (python -i)
    reads_on: bool = False  # options behind its code count too (node -e 1 -r ./x.js)
    script_too: bool = False  # it runs the script after inline code (lua)
    arguments: bool = False  # behind ``--`` stand only arguments, not the script (php)
    equals: bool = False  # ``-f=x`` is ``-f x``
    cut_short: bool = False  # a long name may be cut short (gawk --fil x.awk)
    underscores: bool = False  # `--env_file` is `--env-file` (node)


def _words(text: str) -> frozenset[str]:
    """The entries of a long table."""
    return frozenset(text.split())


def _full_name(opt: str, known: frozenset[str]) -> str:
    """The option in ``known`` that ``opt`` stands for if its name may be cut short."""
    full = [name for name in known if name.startswith(opt)]
    return full[0] if len(full) == 1 and opt not in known else opt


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
# command. It runs every -c/--command, and options may follow. The other value options
# name output files, features or debug settings.
_FISH_LANG = _Lang(
    shell=True,
    value="dopfD",
    text="cC",
    long_value=frozenset(
        {
            "--command",
            "--init-command",
            "--debug",
            "--debug-output",
            "--debug-stack-frames",
            "--features",
            "--profile",
            "--profile-startup",
        }
    ),
    long_text=frozenset({"--command", "--init-command"}),
    info=frozenset({"--version", "--help", "-v", "-h"}),
    cut_short=True,
)
# Options whose value says where a program loads code from (a library directory, an ini
# file, a file prepended to every script): like the matching variables (RUBYLIB, PERL5LIB,
# PHPRC) they are opaque unless every path is installed software.
_CODE_SETTINGS = frozenset({"auto_prepend_file", "auto_append_file", "include_path"})
_PYTHON_LANG = _Lang(
    value="WXQ",
    inline="c",
    module="m",
    long_value=frozenset({"--check-hash-based-pycs"}),
    info=frozenset({"-V", "-VV", "--version", "-h", "-?", "--help"}),
    prompts=frozenset({"-i"}),
)
# The options of node 18 to 26, and of bun 1.4, that take the next word as their value. One
# that is missing here makes the value look like the script. The three config file options do
# so only in some versions, or only with underscores: the plan then lists both words, except
# behind _NODE_NO_VALUE.
_NODE_CONFIGS = _words(
    "--config-file --experimental-config-file --experimental-default-config-file"
)
_NODE_NO_VALUE = "--experimental-default-config-file"
_NODE_VALUES = _NODE_CONFIGS | _words(
    """-C -r --allow-fs-read --allow-fs-write --bench-isolation --bench-name-pattern
    --bench-reporter --bench-reporter-destination --bench-samples --bench-warmup
    --conditions --cpu-prof-dir --cpu-prof-interval
    --cpu-prof-name --debug-port --diagnostic-dir --disable-proto --disable-warning
    --dns-result-order --env-file --env-file-if-exists --experimental-default-type
    --experimental-loader --experimental-package-map --experimental-policy
    --experimental-test-isolation
    --experimental-test-tag-filter --heap-prof-dir --heap-prof-interval --heap-prof-name
    --heapsnapshot-near-heap-limit --heapsnapshot-signal --icu-data-dir --import --input-type
    --inspect-port --inspect-publish-uid --loader --localstorage-file --max-http-header-size
    --max-old-space-size-percentage --network-family-autoselection-attempt-timeout
    --openssl-config --policy-integrity --process-timeout --redirect-warnings --report-dir
    --report-directory --report-filename --report-signal --require --secure-heap
    --secure-heap-min --security-revert --security-reverts --snapshot-blob --test-concurrency
    --test-coverage-branches --test-coverage-exclude --test-coverage-functions
    --test-coverage-include --test-coverage-lines --test-global-setup --test-isolation
    --test-name-pattern --test-random-seed --test-reporter --test-reporter-destination
    --test-rerun-failures --test-shard --test-skip-pattern --test-timeout --title
    --tls-cipher-list --tls-keylog --trace-event-categories --trace-event-file-pattern
    --trace-require-module --unhandled-rejections --use-largepages --v8-pool-size --vfs-load
    --watch-kill-signal --watch-path"""
)
_BUN_VALUES = _words(
    """--conditions --console-depth --cpu-prof-dir --cpu-prof-interval --cpu-prof-name --cwd
    --define --disable-warning --dns-result-order --drop --elide-lines --env-file
    --extension-order --feature --fetch-preconnect --filter --heap-prof-dir
    --heap-prof-interval --heap-prof-name --import --install --jsx-factory --jsx-fragment
    --jsx-import-source --jsx-runtime --loader --main-fields --max-http-header-size --origin
    --port --preload --redirect-warnings --require --shell --title --tsconfig-override
    --unhandled-rejections --user-agent --watch-kill-signal"""
)
_LANGS: dict[str, _Lang] = {
    "perl": _Lang(
        value="IMm",  # -M/-m take the rest of the word (-MEnglish is not -E)
        rest="CDFix",
        inline="eE",
        loads="IM",
        info=frozenset({"-v", "-V", "--version", "-h"}),
        prompts=frozenset({"-d"}),
        reads_on=True,
    ),
    "ruby": _Lang(
        value="IrCEX",
        rest="FKix",
        inline="e",
        moves="CX",
        also="r",
        loads="I",
        long_value=_words(
            """--backtrace-limit --crash-report --disable --dump --enable --encoding
            --external-encoding --internal-encoding --parser"""
        ),
        info=frozenset({"-v", "--version", "-h", "--help"}),
        reads_on=True,
    ),
    "node": _Lang(
        cluster=False,
        long_value=_NODE_VALUES,
        long_also=frozenset(
            {
                "-r",
                "--require",
                "--import",
                "--loader",
                "--experimental-loader",
                "--bench-reporter",
                "--test-global-setup",
                "--test-reporter",
            }
        ),
        # A configuration names the code, a snapshot or an archive has it.
        long_file=_NODE_CONFIGS | {"--snapshot-blob", "--vfs-load"},
        long_code=frozenset(
            {"--build-sea", "--build-snapshot-config", "--experimental-sea-config"}
        ),
        long_inline=frozenset({"-e", "--eval", "-p", "--print", "-pe"}),
        info=_INFO,
        subcommands=frozenset({"inspect"}),
        finds=frozenset({"--bench", "--test"}),
        prompts=frozenset({"-i", "--interactive"}),
        reads_on=True,
        underscores=True,
    ),
    "php": _Lang(
        value="cdStz",
        code="fF",
        inline="rBRE",
        also="z",
        loads="cd",
        long_value=frozenset(
            {"--php-ini", "--define", "--server", "--zend-extension", "--docroot", "--repeat"}
        ),
        long_code=frozenset({"--file", "--process-file"}),
        long_also=frozenset({"--zend-extension"}),
        long_loads=frozenset({"--php-ini", "--define"}),
        long_inline=frozenset({"--run", "--process-begin", "--process-code", "--process-end"}),
        info=frozenset({"-v", "--version", "-h", "--help", "-i", "--info", "-m", "--modules"}),
        prompts=frozenset({"-a", "--interactive"}),
        reads_on=True,
        arguments=True,
        equals=True,
    ),
    "lua": _Lang(
        value="l",
        inline="e",
        also="l",
        info=frozenset({"-v"}),
        prompts=frozenset({"-i"}),
        reads_on=True,
        script_too=True,
    ),
    "Rscript": _Lang(cluster=False, long_inline=frozenset({"-e"}), info=_INFO),
    "tclsh": _Lang(cluster=False, long_value=frozenset({"-encoding"}), arguments=True),
    "deno": _Lang(
        value="cL",
        long_value=_words(
            """--cert --conditions --config --cpu-prof-dir --cpu-prof-interval --cpu-prof-name
            --eval-file --ext --host --import --import-map --inspect-publish-uid --location
            --lock --log-level --min-dep-age --minimum-dependency-age --node-modules-linker
            --port --preload --require --seed"""
        ),
        long_also=frozenset({"--preload", "--require", "--import", "--eval-file"}),
        long_inline=frozenset({"--eval"}),
        info=_INFO,
        subcommands=_words(
            """add approve-scripts audit bench bump-version bundle cache check ci clean compile
            completions coverage create deploy desktop doc eval fmt help i info init install
            jupyter link lint list lsp outdated pack publish remove repl rm run sandbox serve
            task test transpile types uninstall unlink update upgrade vendor watch why x"""
        ),
        finds=frozenset({"test", "bench"}),
        reads_on=True,
        equals=True,
    ),
    "bun": _Lang(
        value="rdluF",
        rest="c",
        inline="ep",
        also="r",
        long_value=_BUN_VALUES,
        long_also=frozenset({"--preload", "--require", "--import", "--config"}),
        long_inline=frozenset({"--eval", "--print"}),
        long_moves=frozenset({"--cwd"}),
        info=_INFO,
        subcommands=_words(
            """a add audit build c check ci completions create dedupe deploy discord exec
            getcompletes help i info init install link list login logout outdated patch
            patch-commit pm prune publish r remove repl rm run test uninstall unlink update
            upgrade whoami why x"""
        ),
        finds=frozenset({"test", "--test", "--parallel", "--sequential"}),
        prompts=frozenset({"--interactive"}),
        reads_on=True,
        equals=True,
    ),
    "awk": _Lang(
        value="vFWe",
        rest="dDLop",
        code="fEil",
        long_value=frozenset({"--assign", "--field-separator", "--source"}),
        long_code=frozenset({"--file", "--exec", "--include", "--load"}),
        info=frozenset({"--version", "--help"}),
        program_text=True,
        cut_short=True,
    ),
}
_LANGS["nodejs"] = _LANGS["node"]
for _awk in ("gawk", "mawk", "nawk"):
    _LANGS[_awk] = _LANGS["awk"]
_PWSH_COMMAND = _prefixes("-command", 2)
_PWSH_LANG = _Lang(
    cluster=False,
    nocase=True,
    long_code=_prefixes("-file", 2),
    long_inline=_PWSH_COMMAND | _prefixes("-encodedcommand", 2) | {"-ec"},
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


_RUNS = _words("run serve watch eval exec repl inspect")  # subcommands before a program
_VERSION = re.compile(r"(?<![\d.])-?\d[\d.]*$")  # tried once in each run of digits


def _lang(name: str) -> _Lang | None:
    """How ``name`` reads a program, or ``None`` if it is not a shell or interpreter."""
    name = _VERSION.sub("", name)  # `php8.3`, `lua5.4`, `ksh93`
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
    shell: frozenset[str] = frozenset()  # options that run a shell when no command follows

    def long_name(self, opt: str) -> str:
        """The option ``opt`` stands for: these programs accept a long name cut short."""
        known = self.long_value | self.string | self.split | self.moves | self.stays | self.shell
        return _full_name(opt, known)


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
        shell=frozenset({"-i", "--login", "-s", "--shell"}),
    ),
    "doas": _Wrap(value="uC"),
    "env": _Wrap(
        value="uCSa",
        long_value=frozenset({"--unset", "--chdir", "--split-string", "--argv0"}),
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
# Builtins that change the variables their arguments name.
_SETTERS = frozenset({"printf", "getopts", "unset"})
# Builtins that run what a subscript in an argument holds, quoted or not.
_EVALUATORS = _DECLARE | {"let", "test", "[", "unset", "read", "shift", "ulimit", "wait"}
_EVALUATORS |= {"integer", "nameref"}  # `typeset -i` and `typeset -n` in `ksh`
# Builtins with options that take a value. That of `-C` is a command.
_VALUE_OPTIONS = {
    "read": "adinNptu",
    "mapfile": "dnOscCu",
    "readarray": "dnOscCu",
    "compgen": "oAGWFCXPSV",
    "complete": "oAGWFCXPS",
    "enable": "f",
}
# Builtins that take lines of their standard input, and those that never read it. A shell
# that reads its program after any other command may not get it from the start.
_LINE_READERS = frozenset({"read", "mapfile", "readarray"})
_NO_INPUT = _DECLARE | _DIRECTORY | {"", ":", "true", "false", "pwd", "set", "shopt", "unset"}
_NO_INPUT |= {"umask", "ulimit", "echo", "printf", "test", "[", "[[", "shift"}
_LOOPS = frozenset({"while", "until", "for", "select"})
_OPTION = re.compile(r"[-+]")  # `declare +x -i`
# Runners that read their input before the command does, or run the command again: `su` and
# `sudo -S` take a password, `xargs` takes the arguments.
_TAKES_INPUT = frozenset({"su", "xargs", "watch"})
_TAKES_PASSWORD = re.compile(r"-[^-]*S|--st")
# Operators after which (or before which) a `cd` does not change the shell's directory for
# what follows: a pipeline element and a background job run in a subshell, and a cd after
# `&&`/`||` may not run.
_NOT_AFTER = frozenset({"|", "|&", "&&", "||"})
_NOT_BEFORE = frozenset({"|", "|&", "&"})
# A cd the shell may survive failing: its directory is followed only where what runs
# next depends on it having succeeded. Operators that keep `cd /x && a | b $(c)` one list:
_CHAIN = frozenset({"&&", "|", "|&", "(", ")"})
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


def _names_function(segment: list[Token]) -> bool:
    """Whether ``segment`` is ``function f``, with the body still to come."""
    return len(segment) == 2 and segment[0] == ("function", WORD)


def _declares_integers(segment: list[Token]) -> bool:
    """Whether ``segment`` is ``declare -i x=``, with a value still to come."""
    words = [text for text, _ in segment]
    return "integer" in words or (
        not _DECLARE.isdisjoint(words) and any(w[:1] == "-" and "i" in w for w in words)
    )


def _normal(path: str) -> str:
    """An absolute ``path`` without empty, ``.`` and ``..`` parts, any other as ``""``."""
    return posixpath.normpath("/" + path.lstrip("/")) if path[:1] == "/" else ""


def _names_stdin(path: str) -> bool:
    """Whether ``path`` is the standard input of the command that opens it."""
    return _normal(path) in _STDIN_PATHS


def _keeps_input(op: str, target: str) -> bool:
    """``<&0`` or ``</dev/stdin``: the command keeps the input it has."""
    if op == "<&":
        return _ZERO.fullmatch(target) is not None
    return op in _FILE_INPUTS and _names_stdin(target)


def _copies_input(op: str, target: str) -> bool:
    """``3<&0``, ``3>&0``, ``3</dev/stdin`` or ``<&$n``: a descriptor may become a copy of the
    input that the command has."""
    if op in ("<&", "n<&") and ("$" in target or "`" in target):
        return True
    if op in ("n<&", ">&"):
        return _ZERO.fullmatch(target) is not None
    return (
        op in ("n<", "n<>")
        and target != PROCESS_FILE  # a pipe of its own
        and (_names_stdin(target) or _OPEN_FILE.match(_normal(target)) is not None)
    )


def _may_load(word: str, *, one: bool = False) -> bool:
    """Whether the variable that ``word`` names (``x``, ``x=value``) can turn out to be one of
    :data:`_LOADERS` when the shell expands it. ``one``: it stays one word however it expands."""
    if not _COMPUTED.search(word):
        return False
    if not one and (getattr(word, "splits", True) or "@" in word):
        return True  # `x_$i` can also give `x_1` and a second name
    literals = []
    for text in _EXPANDED.split(word):
        end = _NAME_END.search(text)
        literals.append(text[: end.start()] if end else text)
        if end:
            break
    if len(literals) == 1:
        return False
    if any(re.search(r"\W", text) for text in literals):  # `env "$x%%=() ..."`: a function
        return not one and any("%" in text or "(" in text for text in literals)
    first, *inner, last = literals
    for name in _LOADERS:
        at = len(first) if name.startswith(first) else -1
        for text in inner:
            at = name.find(text, at) + len(text) if at >= 0 and text in name[at:] else -1
        if 0 <= at <= len(name) - len(last) and name.endswith(last):
            return True
    return False


def _runs_in_subscript(word: str, *, value: bool = True) -> bool:
    """Whether a command stands in quotes in a subscript in ``word``, as in ``'a[$(cmd)]'``. One
    without them is a substitution, which runs before. ``value``: also look behind the ``=`` of an
    assignment."""
    depth = 0
    for m in _IN_SUBSCRIPT.finditer(getattr(word, "own", word)):
        found = m.group()
        if found[-1] == "[":
            depth += 1 if depth or m[1] else 0
        elif found == "]":
            depth -= 1 if depth else 0
        elif found != "=":
            if depth:
                return True
        elif not value and not depth:
            break
    return False


def _may_set_bash_env(name: str, word: str) -> bool:
    """Whether ``word``, given to the command ``name``, can make the shell set ``BASH_ENV``."""
    inside = getattr(word, "inert", "")
    if name == "let" or inside == "[[":  # `[[ BASH_ENV=1 -eq 1 ]]` is arithmetic
        return _SETS_BASH_ENV.search(word) is not None
    if inside:  # `(( x = 1,BASH_ENV=1 ))`, `a=([BASH_ENV=1]=x)`
        return _NAMES_BASH_ENV.search(word) is not None
    return name not in _MENTIONS and _ARGUMENT_BASH_ENV.match(word) is not None


def _options(args: list[str], takes: str) -> tuple[dict[str, str], list[str]]:
    """The options of a builtin that take a value (``takes`` has their letters), and the
    words after the options."""
    values: dict[str, str] = {}
    words = iter(args)
    for word in words:
        if word[:1] != "-":
            return values, [word, *words]
        for i, letter in enumerate(word):
            if letter in takes:
                values[letter] = word[i + 1 :] or next(words, "")
                break
    return values, []


def _is_menu(words: list[Token], nxt: str) -> bool:
    """Whether ``words`` go on as ``select NAME [in ...]`` of the shell, not as SQL."""
    name, *rest = [word for word, _kind in words[:2]] or [""]
    return name.isidentifier() and nxt != "(" and rest in ([], ["in"], ["do"], ["{"])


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
    return f"a variable that loads code ({quoted_name(name)})"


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
    stdin: str | None = None  # what the call writes to standard input
    before: int = 0  # ``_Scanner._takers`` when ``stdin`` was given
    piped: bool = False  # this command reads from a pipe
    group_piped: bool = False  # so does a group it is part of, or one before it
    fed: bool = False  # it, or a group it is part of, reads from a pipe
    group_fed: bool = False  # a group it is part of does
    unknown_input: bool = False  # inherited or redirected input whose contents are unknown
    deferred: bool = False  # it runs later (`trap`, `alias`)
    input_files: tuple[tuple[str, str | None], ...] = ()  # (file, base) on standard input
    errexit_cleared: bool = False  # `set +e` ran in this text
    plain_sh: bool = False  # a plain `sh` reads this text

    def copy(self) -> _State:
        return dataclasses.replace(self)


class _Group(NamedTuple):
    """The counters of a :class:`_Scanner` when a group (or a block) began."""

    function: bool = False  # it is the body of a function
    reads: int = 0
    codes: int = 0
    takers: int = 0
    lines: int = 0
    fed: bool = False  # ``_State.group_fed`` around it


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
    guess: bool = False  # it may be text: it counts only if there is such a file


class _Scanner:
    """Collects the references and hidden-code reasons in shell text. Linear, bounded."""

    def __init__(self, budget: int) -> None:
        self.items: dict[_Item, None] = {}  # in order, without repeats
        self.reasons: dict[str, None] = {}
        self.parsed = True
        self.unread = False  # something the shell may run was not looked at
        self.budget = budget  # characters left to read, nested strings included
        self._queue: list[tuple[list[list[Token]] | str, _State, int]] = []  # substitutions
        # Shell strings and explicit PowerShell commands for the tier patterns.
        self.commands: dict[tuple[str, bool], None] = {}
        self._programs: dict[tuple[str, str | None, bool, bool, bool], _State] = {}
        self._reads = 0  # shells that read their program from inherited input
        self._codes = 0  # other interpreters that do
        self._takers = 0  # commands that may have read some of the inherited input
        self._late = 0  # ``_takers`` when the last of these shells began
        self._lines = 0  # builtins that take a line of the inherited input
        self._aside = 0  # and those that take it from another descriptor or file
        self._copied = False  # which may be a copy of the inherited input
        self._groups: list[_Group] = []  # the open ones
        self._header = False  # the last line ended in `f()` or `function f`
        self._data = False  # in the body of a here-document

    def _give_up(self) -> None:
        self.parsed = False
        self.unread = True

    # -- text, lines, segments

    def text(self, text: str, st: _State, depth: int) -> None:
        if depth > _MAX_DEPTH or len(text) > self.budget:
            self._give_up()
            return
        self.budget -= len(text)
        if depth:  # a command string runs in a new shell: no errexit, no pending list
            self.commands[text, False] = None
            st.errexit, st.chain, st.or_exit = False, False, None
        lexed = lex(text)
        self.parsed = self.parsed and lexed.parsed and not _EXPANDS_BASH_ENV.search(text)
        if lexed.unread:
            self._give_up()
        mark = len(self._queue)
        groups, self._groups, self._header = self._groups, [], False
        for line in lexed.lines:
            self._line(line, st, depth)
        self._drain(mark)
        self._groups = groups

    def _drain(self, mark: int) -> None:
        """Scan the substitutions found since ``mark``, each as a subshell. A loop, not a
        recursion: any nesting of ``$( )`` costs the same stack."""
        k = mark
        while k < len(self._queue):
            inner, st, depth = self._queue[k]
            k += 1
            if isinstance(inner, str):
                self.text(inner, st, depth + 1)
                continue
            groups, self._groups, self._header = self._groups, [], False
            for line in inner:
                self._line(line, st, depth)
            self._groups = groups
        del self._queue[mark:]

    def _substitutions(self, word: str, st: _State, depth: int, *, given: bool = False) -> None:
        """Queue the substitutions in ``word``. ``given``: its command, or a group around it,
        may be given input that a shell in the substitution reads."""
        if isinstance(word, Word):
            for inner in word.substitutions:
                if self._data and isinstance(inner, str):
                    continue  # backquotes in data are mostly Markdown or SQL
                nested = st.copy()
                nested.group_piped = st.piped or st.group_piped or word.fed
                nested.group_fed = st.fed or word.fed
                nested.unknown_input = st.unknown_input or given
                nested.errexit, nested.chain, nested.or_exit = False, False, None
                nested.parens += 1
                self._queue.append((inner, nested, depth))
                self._takers += 1

    def _heredoc(self, word: str, st: _State, depth: int) -> None:
        """List what a here-document body names, without letting it change the state."""
        doc = word.heredoc if isinstance(word, Word) else None
        if doc is None:
            return
        data = st.copy()
        data.piped = data.group_piped = False
        # The body is data here: what it reads or opens says nothing about the command.
        kept = self.parsed, self._programs, self._groups, self._data
        counted = self._reads, self._takers, self._late, self._lines, self._aside, self._copied
        codes = self._codes
        self._programs, self._groups, self._data = {}, [], True
        for line in doc.body.splitlines():
            if len(line) > self.budget:
                self._give_up()
                break
            self.budget -= len(line)
            # Data may hold any text: an apostrophe is no error here.
            for tokens in lex(line).lines:
                self._line(tokens, data, depth)
        parsed, self._programs, self._groups, self._data = kept
        self._reads, self._takers, self._late, self._lines, self._aside, self._copied = counted
        self._codes = codes
        self.parsed = parsed and not self.unread
        if not doc.quoted and _IN_BODY.search(doc.body):
            if depth >= _MAX_DEPTH or len(doc.body) > self.budget:
                self._give_up()  # a body inside a body, over and over
                return
            self.budget -= len(doc.body)
            lexed = lex_body(doc.body)  # the shell runs the substitutions in the body
            self.parsed = self.parsed and lexed.parsed
            if lexed.unread:
                self._give_up()
            for tokens in lexed.lines:
                for text, _kind in tokens:
                    self._substitutions(text, st, depth + 1)

    def _program(self, text: str, st: _State, base: str | None, depth: int) -> _State:
        """Scan ``text`` as the program a shell reads from standard input. Returns the state
        it leaves, for a caller that runs it in its own shell."""
        key = (text, base, st.home_changed, st.path_changed, st.plain_sh)
        done = self._programs.get(key)
        if done is not None:
            return done
        nested = self._programs[key] = st.copy()
        nested.cwd, nested.stdin, nested.piped, nested.group_piped = base, None, False, False
        nested.group_fed, nested.input_files, nested.errexit_cleared = False, (), False
        # A shell drops NUL bytes from a program it reads.
        self.program(text.replace("\0", ""), nested, depth + 1)
        return nested

    def program(self, text: str, st: _State, depth: int) -> None:
        """Scan ``text``, which a shell reads from its standard input as it runs."""
        lines, aside = self._lines, self._aside
        self.text(text, st, depth)
        if self._lines > lines or (self._copied and self._aside > aside):
            self.parsed = False  # `read x` takes the next line of the program

    def _hidden_input(self) -> None:
        """A shell may see code supplied or changed by another command."""
        self.parsed = False
        if not self._data:  # an arbitrary here-document body is data until used as a program
            self.reasons[STDIN_REASON] = None

    def _input(
        self,
        redirects: list[tuple[str, str]],
        st: _State,
        base: str | None,
        depth: int,
        *,
        late: bool = False,
    ) -> _State | None:
        """What a shell with no script and no command string reads. Returns the state the
        program leaves, when the call holds it. ``late``: something may have read a part of
        the input before."""
        ran: _State | None = None
        sources = [(op, t) for op, t in redirects if op in _STDIN_REDIRECTS]
        if sources:
            if late:
                self._hidden_input()
            for op, target in sources:
                if op in _HEREDOCS and isinstance(target, Word) and target.heredoc:
                    if not target.heredoc.quoted and _SUBSTITUTED.search(target.heredoc.body):
                        self._hidden_input()
                    ran = self._program(target.heredoc.program(), st, base, depth)
                elif op == "<<<":
                    if "$" in target or "`" in target:
                        self._hidden_input()
                    ran = self._program(target, st, base, depth)
                elif op in _FILE_INPUTS:
                    self._item("script", target, base, st)
                elif op == "<&" and target == "-":
                    self.parsed = False  # standard input is closed
                else:
                    self._hidden_input()  # `<&3`: opened somewhere else
            return ran
        self._reads += 1
        self._late = self._takers + late
        if st.unknown_input:
            self._hidden_input()
        elif late and not self._data:
            self.reasons[STDIN_REASON] = None
        if st.piped:
            self.parsed = False
            self.reasons[STDIN_REASON] = None
        elif st.stdin is not None:
            if self._late > st.before:
                self._hidden_input()
            ran = self._program(st.stdin, st, base, depth)
        else:
            for target, where in st.input_files:
                self._item("script", target, where, st)
        return ran

    def _code_input(
        self,
        redirects: list[tuple[str, str]],
        st: _State,
        base: str | None,
        *,
        late: bool = False,
    ) -> None:
        """What another interpreter reads there: its program is listed, but not scanned."""
        sources = [(op, target) for op, target in redirects if op in _STDIN_REDIRECTS]
        for op, target in sources:
            if op in _FILE_INPUTS:
                self._item("code", target, base, st)
            elif op != "<<<" and op not in _HEREDOCS:
                self.parsed = False  # `<&3`: opened somewhere else
        if not sources:
            self._codes += 1
            for target, where in st.input_files:
                self._item("code", target, where, st)
        if late or (not sources and (st.piped or st.unknown_input)):
            self.parsed = False

    def _inner(
        self,
        st: _State,
        base: str | None,
        redirects: list[tuple[str, str]],
        *,
        late: bool = False,
    ) -> _State:
        """The state a command string runs in: its standard input is this command's. ``late``
        as for :meth:`_input`."""
        nested = st.copy()
        nested.cwd, nested.errexit_cleared = base, False
        nested.group_piped = st.piped or st.group_piped
        if any(op in _STDIN_REDIRECTS for op, _ in redirects):
            nested.before = self._takers
        self._takers += late
        for op, target in redirects:
            if op == "<<<":
                nested.stdin, nested.input_files = target, ()
                nested.unknown_input |= "$" in target or "`" in target
            elif op in _HEREDOCS and isinstance(target, Word) and target.heredoc:
                doc = target.heredoc
                nested.stdin, nested.input_files = doc.program(), ()
                nested.unknown_input |= not doc.quoted and bool(_SUBSTITUTED.search(doc.body))
            elif op in _FILE_INPUTS:
                nested.stdin, nested.input_files = None, ((target, base),)
            elif op == "<&" and target != "-":
                nested.unknown_input = True
                continue  # retain any earlier sources for binding
            else:
                continue
            nested.piped = nested.group_piped = False
        return nested

    def _adopt(self, st: _State, ran: _State, base: str | None) -> None:
        """Keep what a program run by this shell (``eval``, ``. /dev/stdin``) changed."""
        if ran.cwd != base:
            st.cwd, st.chain = None, False
        st.home_changed = st.home_changed or ran.home_changed
        st.path_changed = st.path_changed or ran.path_changed
        if ran.errexit_cleared:
            st.errexit, st.errexit_cleared = False, True

    def _open_group(self, takers: int, st: _State, *, function: bool) -> None:
        counted = self._reads, self._codes, takers, self._lines
        self._groups.append(_Group(function, *counted, st.group_fed))
        st.group_fed = st.fed

    def _close_group(self, st: _State) -> _Group:
        """The group that closes here. A stray closer (a syntax this pass does not follow)
        gives one that holds everything before it."""
        group = self._groups.pop() if self._groups else _Group()
        st.group_fed = group.fed
        if group.function and self._reads + self._codes > group.reads + group.codes:
            self._hidden_input()  # its input is what the call of the function is given
        return group

    def _own_input(self, lines: int) -> None:
        """What read lines since the count was ``lines`` had an input of its own."""
        self._aside += self._lines - lines
        self._lines = lines

    def _line(self, tokens: list[Token], st: _State, depth: int) -> None:
        segment: list[Token] = []
        prev = ")" if self._header else ""  # the body of a function begins here
        self._header = empty = array = integers = False
        closed: _Group | None = None
        for text, kind in tokens:
            if kind == OP and text not in _REDIRECTS:
                self._segment(segment, prev, text, st, depth, closed=closed)
                closed = self._close_group(st) if text == ")" else None
                if text == "(":
                    function = (prev == ")" and not segment) or _names_function(segment)
                    self._open_group(self._takers, st, function=function)
                empty = text == ")" and prev == "(" and not segment and not array
                array = bool(segment) and segment[-1][0].endswith("=")  # `a=()`, no function
                integers = integers or (array and _declares_integers(segment))
                segment = []
                st.parens = max(0, st.parens + (text == "(") - (text == ")"))
                prev = text
                if st.chain and text not in _CHAIN:
                    # Past `cd /x && ...`: what follows also runs when the cd failed.
                    st.cwd, st.chain = None, False
            else:
                inside = getattr(text, "inert", "")
                if (inside == "[[" or (integers and inside)) and _runs_in_subscript(text):
                    self.parsed = False  # `[[ -v 'a[$(cmd)]' ]]`, `declare -ia x=('a[$(cmd)]')`
                segment.append((text, kind))
        self._segment(segment, prev, "", st, depth, closed=closed)
        self._header = (empty and not segment) or _names_function(segment)
        if st.chain:
            st.cwd, st.chain = None, False
        st.or_exit = None

    def _segment(
        self,
        segment: list[Token],
        prev: str,
        nxt: str,
        st: _State,
        depth: int,
        *,
        closed: _Group | None = None,
    ) -> None:
        words: list[Token] = []
        redirects: list[tuple[str, str]] = []
        last_word = max((k for k, (_, kind) in enumerate(segment) if kind != OP), default=0)
        i = 0
        while i < len(segment):
            text, kind = segment[i]
            if kind == OP:
                if i + 1 < len(segment) and segment[i + 1][1] != OP:
                    if text in _BOTH_OUTPUTS and last_word > i + 1:
                        self.parsed = False  # `sh` runs the words after it on their own
                    target = segment[i + 1][0]
                    if not _keeps_input(text, target):
                        redirects.append((text, target))
                    self._copied = self._copied or _copies_input(text, target)
                    i += 2
                else:
                    i += 1
                continue
            if kind != DATA:
                words.append((text, kind))
            elif getattr(text, "inert", "") and _may_set_bash_env("", text):
                self.parsed = False  # `$((BASH_ENV=1))`
            i += 1
        piped = prev in _PIPES
        st.piped, st.fed = st.group_piped or piped, st.group_fed or piped
        opens = words[0][0] in _OPENERS if words else nxt == "("
        if piped and opens:
            st.group_piped = True
        given = (
            bool(self._groups)
            or any(op in _STDIN_REDIRECTS for op, _ in redirects)
            or any(kind == WORD and text in _OPENERS for text, kind in words)
        )
        takers = self._takers  # a substitution after `{` runs inside that group
        for text, kind in segment:
            if kind != OP:
                self._substitutions(text, st, depth, given=given)
        for _op, target in redirects:
            self._heredoc(target, st, depth)
        after_cd, st.or_exit = st.or_exit, None
        if (
            after_cd
            and prev == "||"
            and nxt in ("", ";")
            and not st.blocks
            and not st.parens
            and len(words) <= 2
            and words[:1] == [("exit", WORD)]
        ):
            st.cwd = after_cd  # `cd /x || exit`: what follows runs only in /x
            return
        conditional = bool(st.blocks) or prev in _NOT_AFTER or nxt in _NOT_BEFORE
        function = prev == ")"  # an opener right after it is the body of a function
        j = 0
        while j < len(words) and words[j][1] == WORD:
            word = words[j][0]
            if word == "time":  # before a compound command it is a keyword
                k = j + 1
                while k < len(words) and words[k][0] in ("-p", "--"):
                    k += 1
                if k == j + 1 and (k == len(words) or words[k][0] not in _KEYWORDS):
                    break
                j = k
                continue
            if word not in _KEYWORDS:
                break
            if word in _OPENERS:
                st.blocks += 1
                self._open_group(takers, st, function=function)
                function = False
                if word in _LOOPS:
                    self._takers += 1  # the next round begins where this one stopped
                    takers += 1
                    if word == "select" and not st.fed and _is_menu(words[j + 1 :], nxt):
                        self._lines += 1
            elif word in _CLOSERS:
                st.blocks = max(0, st.blocks - 1)
                closed = self._close_group(st)
            if word in ("for", "select", "case"):
                if word != "case":
                    self._sets([w for w, _ in words[j + 1 : j + 2] if w.isidentifier()], st)
                    if words[j + 2 : j + 3] in ([("do", WORD)], [("{", WORD)]):
                        j, conditional = j + 2, True  # `for x do`: no list, the body follows
                        continue
                return  # a word list or a pattern, not a command
            if word not in _CLOSERS:
                conditional = True
            named = word == "coproc" and j + 2 < len(words) and words[j + 2][0] in _OPENERS
            if word == "coproc":
                # The shell that started it writes to it.
                st.piped = st.group_piped = st.fed = True
            function = function or word == "function"
            j += 2 if word == "function" or named else 1
        plain = [w for w, _ in words[j:]]
        inputs = [r for r in redirects if r[0] in _STDIN_REDIRECTS]
        if plain:
            if plain[0] in _DIRECTORY and any(op in _BOTH_OUTPUTS for op, _ in redirects):
                self.parsed = False  # in `sh` it runs in the background
            top = not conditional and st.parens == 0 and st.blocks == 0
            lines = self._lines
            self._command(plain, redirects, st, depth, follow=_FOLLOW.get(nxt, "") if top else "")
            if inputs or st.fed:
                self._own_input(lines)
            name = next((w for w in plain if not _ASSIGNMENT.match(w)), "")
            self._takers += name not in _NO_INPUT
        elif closed is not None and inputs:
            self._own_input(closed.lines)
            if self._reads > closed.reads:
                # `{ bash; } <<EOF`, `(bash) < x.sh`: a group's input reaches the shell in it.
                self._input(inputs, st, st.cwd, depth, late=self._late > closed.takers)
            elif self._codes > closed.codes:
                self._code_input(inputs, st, st.cwd)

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
        guess: bool = False,
        literal: bool = False,
    ) -> None:
        """Note that the call runs or reads ``ref``. ``literal``: the shell does not expand a
        ``~`` at its start, as in a quoted word."""
        if ref == PROCESS_FILE:
            if kind != "input" and not getattr(ref, "inert", ""):  # `a=(<(cmd))` runs nothing
                self.parsed = False
                self.reasons[PROCESS_REASON] = None
            return
        unbound = ""
        if isinstance(ref, Word) and ref.dollar_quoted:
            self.parsed = False  # a plain `sh` runs the name with the `$` in it
        if ref.startswith("~") and (literal or (isinstance(ref, Word) and ref.literal_tilde)):
            # It is a file name, but `ruby -r '~/x'` and `bash --rcfile '~/x'` expand it.
            self._item(kind, str(ref), base, st, guess=True)
            ref = "./" + ref
        if kind != "input" and _OPEN_FILE.match(ref):
            self.parsed = False
            unbound, key, base = _OPENED_THERE, ref, ""
        elif ref.startswith("~"):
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
                unbound = "run later, from any directory" if st.deferred else ""
                unbound = unbound or "after a directory change"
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
            guess,
        )
        self.items[item] = None

    def _sets(self, names: list[str], st: _State, *, one: bool = False) -> None:
        """Note variables a command changes without an assignment (``read HOME``). ``one``:
        it takes a single name."""
        st.home_changed = st.home_changed or "HOME" in names
        st.path_changed = st.path_changed or "PATH" in names
        for name in names:
            if name == "BASH_ENV" or name.startswith(_RENAMERS) or _may_load(name, one=one):
                self.parsed = False  # a name, or a non-interactive `bash`, now runs something else
            if _runs_in_subscript(name):
                self.parsed = False  # `read 'a[$(cmd)]'`

    def _assign(self, word: str, st: _State, depth: int) -> None:
        m = _ASSIGNMENT.match(word)
        name, _, value = word.partition("=")
        if m is not None:
            name, value = m[1], word[m.end() :]
        if name == "HOME":
            st.home_changed = True
        elif name == "PATH":
            st.path_changed = True
        elif name.startswith(_RENAMERS) or (name == "BASH_ENV" and value):
            self.parsed = False  # a name, or a non-interactive `bash`, now runs something else
        elif _NAMES_BASH_ENV.search(word, len(name)) or (m is None and _may_load(word)):
            self.parsed = False  # as `printf -v "$x"` can set it, or `env "$x=./f"`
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
        late: bool = False,
    ) -> None:
        """One simple command. ``follow`` says how a ``cd`` in it may be followed (see
        :data:`_FOLLOW`); ``""`` when it runs in a pipeline, a block, a subshell or a list.
        ``late``: it may not be the first to read its input."""
        n = len(words)
        i = 0
        moved = False
        after_option = False
        argument = False  # what is read may be an argument of a program not known here
        while True:
            while i < n and _ASSIGNMENT.match(words[i]):
                self._assign(words[i], st, depth)
                i += 1
            if i >= n:
                return
            argv0 = words[i]
            inert = getattr(argv0, "inert", "") != "" and not st.plain_sh
            if isinstance(argv0, Word) and argv0.bare_substitution:
                # `$(which python3) x.py`, `env $(cat vars) ./run`: its output is not
                # known, so the next word is read as a command too.
                self.parsed = self.parsed and inert
                i, follow, argument = i + 1, "", True
                continue
            name = PurePosixPath(argv0).name if argv0 != "." else "."
            if "}" in name and "{" not in name and "${" in argv0:
                name = argv0  # the last `/` stands in an expansion: `${x%/}`
            if "$" in name or "`" in name:
                read = argv0 if isinstance(argv0, Word) else None
                self.parsed = self.parsed and inert  # which program runs is not in the text
                if read is not None and not read.quoted and _ONLY_VARIABLES.fullmatch(read):
                    # It may be empty: the next word is the command.
                    if "/" in argv0:  # `${SHELL:-/bin/sh}`
                        self._item("program", argv0, None if moved else st.cwd, st)
                    i, follow, argument = i + 1, "", True
                    continue
            spec = _WRAPPERS.get(name)
            if spec is None:
                break
            if name not in ("command", "builtin"):
                follow = ""  # `sudo cd /x` runs no shell's cd: the directory is not known
            if "/" in argv0:
                self._item("program", argv0, None if moved else st.cwd, st)
            start = i + 1
            late = late or name in _TAKES_INPUT
            i, wrap_moved, after_option, done = self._wrapper(
                name, spec, words, start, redirects, st, depth, late=late
            )
            late = late or (name == "sudo" and any(map(_TAKES_PASSWORD.match, words[start:i])))
            moved = moved or wrap_moved
            if done or (name == "command" and any(map(_QUERY.fullmatch, words[start:i]))):
                return
            if name == "exec" and i >= n and any(op in _STDIN_REDIRECTS for op, _ in redirects):
                self.parsed = False  # later commands, or this shell, read from it
                st.unknown_input = True
            if i >= n and (spec.user_shell or spec.shell.intersection(words[start:])):
                where = None if moved else st.cwd
                self._interp("sh", _SHELL_LANG, [], redirects, st, where, depth, late=late)
        base = None if moved else st.cwd
        rest = words[i + 1 :]
        if name not in _DECLARE and any(_may_set_bash_env(name, word) for word in words[i:]):
            self.parsed = False  # `let BASH_ENV=1`, or a function may set its argument
        options = "".join(w for w in takewhile(_OPTION.match, rest) if w[0] == "-")
        if name in _EVALUATORS:
            # `declare -i 'a=b[$(cmd)]'` evaluates the value, `declare -n` when it is used.
            whole = name not in _DECLARE or "i" in options or "n" in options
            for word in rest:
                value = word.partition("=")[2] if name in _DECLARE else ""
                if _runs_in_subscript(word, value=whole) or (
                    value[:1] == "(" and _SUBSTITUTION.search(value)
                ):
                    self.parsed = False  # `declare 'a=($(cmd))'`, too
        if name in _DIRECTORY:
            self._chdir(name, rest, st, "" if moved else follow)
            return
        if name == "set":
            self._set(rest, st, ran=bool(follow))
            return
        if name == "shopt":
            if "errexit" in rest and any(w[:1] == "-" and "u" in w for w in rest):
                st.errexit, st.errexit_cleared = False, True
            return
        if name == "hash" and any(w[:1] == "-" and "p" in w for w in rest):
            self.parsed = False  # a name now runs another program
        if name in _VALUE_OPTIONS:
            values, named = _options(rest, _VALUE_OPTIONS[name])
            if name in _LINE_READERS:
                fd = values.get("u", "0")
                from_stdin = not fd.isdecimal() or int(fd) == 0
                self._lines += from_stdin
                self._aside += not from_stdin
                self._sets([*named, values.get("a", "")], st)
            if "C" in values:  # run with more arguments than the text shows
                code = f'{values["C"]} "$1"'
                if name == "complete":
                    self._later(code, st, depth)
                else:
                    self.text(code, st.copy(), depth + 1)
            if _SUBSTITUTION.search(values.get("W", "")):
                self.parsed = False  # `compgen` expands it once more
            if "V" in values:
                self._sets([values["V"]], st)
            if library := values.get("f"):  # `enable` loads it into the shell
                # Without a slash bash 5.3 finds it in the current directory, too.
                self._item("program", library, base, st, guess="/" not in library)
        elif name in _SETTERS:
            if name == "getopts":
                named = rest[1:2]
            elif name == "unset":  # without BASH_ENV nothing runs
                named = [word for word in rest if word in ("HOME", "PATH")]
            elif rest[:1] == ["-v"]:
                named = rest[1:2]
            elif rest and rest[0][:2] == "-v":  # `printf -vHOME`
                named = [rest[0][2:]]
            elif rest and _COMPUTED.match(rest[0].removeprefix("-")):
                # It prints the others, but `$x` can stand for `-v`.
                named = [word for word in rest[1:2] if not _ONLY_VARIABLES.fullmatch(word)]
                named += ["BASH_ENV"] * any(map(_NAMES_BASH_ENV.search, rest))
            else:
                named = []
            self._sets(named, st, one=True)
        if name in _DECLARE:
            # `export -n` keeps the variable from later programs, `declare -p` prints it, and
            # `-f` and `-F` are about functions.
            harmless = not {*options}.isdisjoint("nfF" if name == "export" else "pfF")
            for word in rest:
                if m := _ASSIGNMENT.match(word):
                    self._assign(word, st, depth)
                    if name != "export" and "n" in options and _may_load(word[m.end() :], one=True):
                        self.parsed = False  # now another name for a variable not known here
                elif not harmless and (word == "BASH_ENV" or _may_load(word)):
                    self.parsed = False  # an earlier command may have set it without `=`
            return
        lang = _lang(name)
        if lang is not None:
            if "/" in argv0:
                self._item("program", argv0, base, st)
            self._interp(name, lang, rest, redirects, st, base, depth, late=late)
        elif name in ("source", "."):
            args, folders = rest, ""
            if args and args[0][:2] == "-p":  # where bash 5.3 looks for the file
                self.parsed = False
                args = [args[0][2:], *args[1:]] if args[0][2:] else args[1:]
                folders, args = "".join(args[:1]) or ".", args[1:]
            args = args[1:] if args[:1] == ["--"] else args
            if args and _names_stdin(args[0]):
                ran = self._input(redirects, st, base, depth, late=late)
                if ran is not None:
                    self._adopt(st, ran, base)
            elif args:
                ref = args[0]
                search = "/" not in ref and not ref.startswith("~")
                if search and folders:
                    for folder in [*dict.fromkeys(folders.split(":"))][: MAX_REFERENCES + 1]:
                        self._item("script", f"{folder or '.'}/{ref}", base, st)
                else:
                    self._item("script", ref, base, st, search=search)
        elif name == "eval":
            args = rest[1:] if rest[:1] == ["--"] else rest
            self._eval(args, redirects, st, base, depth)
        elif name == "trap":
            args = rest[1:] if rest[:1] == ["--"] else rest
            if len(args) > 1 and not args[0].startswith("-"):
                self._later(args[0], st, depth)
        elif name == "alias":
            for word in rest:
                _name, eq, value = word.partition("=")
                if eq and value:
                    self.parsed = False  # its later uses run this under another name
                    self._later(value, st, depth)
        elif name == "dd":
            for word in rest:
                if word.startswith("if=") and len(word) > 3:
                    self._item("input", word[3:], base, st)
        elif name == "find":
            self._find(rest, redirects, st, depth)
        elif "/" in argv0:
            quoted = isinstance(argv0, Word) and argv0.quoted
            self._item(
                "program",
                argv0,
                base,
                st,
                tail=tuple(rest[:_MAX_TAIL]),
                redirects=tuple(redirects),
                guess=argument and quoted and not _QUOTED_PATH.fullmatch(argv0),
            )
        elif after_option and rest and _path_like(rest[0]):
            # An option this parser does not know may have taken a value: a path in the
            # next position is likely the command (``sudo --new-flag val ./x``).
            self._item("program", rest[0], base, st)

    def _eval(
        self,
        args: list[str],
        redirects: list[tuple[str, str]],
        st: _State,
        base: str | None,
        depth: int,
    ) -> None:
        """``eval`` runs its joined arguments in this shell: what it changes stays."""
        for arg in args:
            if isinstance(arg, Word) and (arg.substitutions or arg.dollar_quoted):
                self.parsed = False  # what is run is not the text as written
        nested = self._inner(st, base, redirects)
        self.text(" ".join(args), nested, depth + 1)
        self._adopt(st, nested, base)

    def _later(self, code: str, st: _State, depth: int) -> None:
        """Code this shell runs at a later time, from a directory not known now."""
        nested = st.copy()
        nested.cwd, nested.deferred = None, True
        self.text(code, nested, depth + 1)

    def _wrapper(
        self,
        name: str,
        spec: _Wrap,
        words: list[str],
        i: int,
        redirects: list[tuple[str, str]],
        st: _State,
        depth: int,
        *,
        late: bool = False,
    ) -> tuple[int, bool, bool, bool]:
        """Skip a runner's options. Returns (index of the command, moved, the command
        follows an option, the runner's command was already read)."""
        n = len(words)

        def runs(opt: str, value: str, nxt: int) -> bool:
            """Read a runner option whose value is a command; ``True`` if that is the command."""
            if opt in spec.string:
                # su: a login option may follow the command
                where = None if moved or spec.user_shell else st.cwd
                self.text(value, self._inner(st, where, redirects, late=late), depth + 1)
                return True
            if opt in spec.split:
                if depth >= _MAX_DEPTH or len(value) > self.budget:
                    self._give_up()
                    return True
                self.budget -= len(value)
                self.parsed = self.parsed and not _NOT_SPLIT_ALIKE.search(value)
                # `env -S` also splits at a carriage return.
                lines = lex(value.replace("\r", " ")).lines
                split = [w for line in lines for w, kind in line if kind != OP]
                argv = ["env", *split, *words[nxt:]]
                self._command(argv, redirects, st, depth + 1, late=late)
                return True
            return False

        moved, stays, after_option, as_user = spec.moved, False, False, False
        positionals = spec.positionals
        if spec.user_shell:
            positionals = 1
        while i < n:
            word = words[i]
            flag_before, after_option = after_option, False
            if word == "--":
                i += 1 if spec.user_shell else 1 + positionals
                while name == "env" and i < n and "=" in words[i]:
                    self._assign(words[i], st, depth)
                    i += 1
                break
            if word == "-" and name == "env":  # `env -`: an empty environment
                i += 1
                continue
            if word == "-" and "-" in spec.moves:
                moved = True
                i += 1
                continue
            if word.startswith("--") and len(word) > 2:
                opt, eq, attached = word.partition("=")
                opt = spec.long_name(opt)
                takes = not eq and (
                    opt in spec.long_value or opt in spec.string or opt in spec.split
                )
                value = attached if eq else (words[i + 1] if takes and i + 1 < n else "")
                moved = moved or opt in spec.moves
                stays = stays or opt in spec.stays
                as_user = as_user or opt == "--user"
                if runs(opt, value, i + (2 if takes else 1)):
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
                        if runs(opt, value, i + consumed):
                            return n, moved and not stays, False, True
                        break
                i += consumed
                after_option = not took_value
                continue
            if name in ("env", "sudo") and "=" in word:  # any name, not only an identifier
                self._assign(word, st, depth)
                i += 1
                continue
            if positionals and not (spec.user_shell and as_user):
                positionals -= 1
                i += 1
                if spec.user_shell:
                    # su USER ARGS: the arguments go to the user's shell.
                    argv = words[i:]
                    self._interp("sh", _SHELL_LANG, argv, redirects, st, None, depth, late=late)
                    return n, True, False, True
                continue
            after_option = flag_before
            break
        moved = moved and not stays
        if spec.join and i < n:
            nested = self._inner(st, None if moved else st.cwd, redirects, late=late)
            self.text(" ".join(words[i:]), nested, depth + 1)
            return n, moved, False, True
        return i, moved, after_option, False

    def _chdir(self, name: str, rest: list[str], st: _State, follow: str) -> None:
        """Track the directory a command of :data:`_DIRECTORY` leaves the shell in.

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
            and "\r" not in target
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
        if any("\r" in word for word in rest):
            return  # `set -e` from a CRLF file is an invalid option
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
                st.errexit_cleared = st.errexit_cleared or not on
            k += 1

    def _find(
        self, rest: list[str], redirects: list[tuple[str, str]], st: _State, depth: int
    ) -> None:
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
                if depth >= _MAX_DEPTH:
                    self._give_up()
                    return
                # Run once for each file: a second shell reads what the first one left.
                self._command(rest[j + 1 : k], redirects, nested, depth + 1, late=True)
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
        *,
        late: bool = False,
    ) -> None:
        if lang.shell:
            st = dataclasses.replace(st, plain_sh=name in _PLAIN_SHELLS)
        rest = [*rest]  # `gawk -W` is written anew in it
        n = len(rest)
        j = 0
        inline = module = command_string = stdin = info = moved = prompts = False
        sub = ""  # the subcommand (deno run)
        program: list[str] = []  # the inline code, if it is in the text
        files: list[str] = []  # the program file (-f), instead of a positional script
        extra: list[str] = []  # code it loads as well (node --require ./x.js, --rcfile)
        texts: list[tuple[str, str]] = []  # shell text it runs, with the option (fish -C, -c)
        while j < n:
            word = rest[j]
            low = word.lower() if lang.nocase else word
            # tclsh knows one option, which comes first. Any other one is an argument.
            other = lang.arguments and not lang.cluster and word[:1] == "-"
            if word == "--" or (other and (j or word not in lang.long_value)):
                j += 1
                stdin = stdin or lang.arguments or (not lang.shell and rest[j : j + 1] == ["-"])
                break
            if word == "-":
                if lang.shell:  # it only ends the options
                    j += 1
                else:
                    stdin = True
                break
            if lang.shell and word.startswith("+") and len(word) > 1 and word[1] != "(":
                letters = word if name in _NEXT_WORD_SHELLS else word[-1]
                j += 1 + sum(map(letters.count, "oO"))  # `+e` turns an option off
                continue
            if not word.startswith("-") or len(word) == 1:
                if sub or word not in lang.subcommands:
                    break  # the script
                sub, j = word, j + 1
                if sub in lang.finds:
                    self.parsed = False
                if sub not in _RUNS:
                    break
                continue
            if low in lang.info:
                info = True
            prompts = prompts or low in lang.prompts
            opt, eq, attached = low.partition("=")
            if lang.underscores and opt[:2] == "--":
                opt = opt.replace("_", "-")
            if lang.cut_short and opt[:2] == "--":
                opt = _full_name(opt, lang.long_value | lang.long_code)
            if opt in lang.finds:
                self.parsed = False
            flag = eq and opt == "--print" and name[:4] == "node"  # its value is not the code
            if opt in _NODE_CONFIGS and not eq:
                # Without a value it reads this file.
                self._item("code", "node.config.json", base, st, guess=True)
                if "".join(rest[j + 1 : j + 2])[:1] == "-" or low == _NODE_NO_VALUE:
                    j += 1
                    continue
            if opt in lang.long_inline and not flag:
                inline, program = True, [attached] if eq else rest[j + 1 : j + 2]
                if lang is _PWSH_LANG and opt in _PWSH_COMMAND and program and program != ["-"]:
                    # -Command takes the remaining words. Never interpret -EncodedCommand.
                    parts = [word.partition("=")[2], *rest[j + 1 :]] if eq else rest[j + 1 :]
                    self.commands[" ".join(parts), True] = None
                if not lang.reads_on:
                    break
                if not eq and program and program[0][:1] == "-":
                    program = []  # `node -p -r ./x.js` prints what standard input computes
                j += 1 if eq else 1 + len(program)
                continue
            if eq and attached and opt in lang.long_value | lang.long_also | lang.long_code:
                value = word.partition("=")[2]
                if opt in lang.long_code:
                    files.append(value)
                else:
                    moved = moved or opt in lang.long_moves
                    self._long_option(name, lang, opt, value, extra, texts)
                j += 1
                continue
            if not eq and opt in lang.long_code:
                value = rest[j + 1] if j + 1 < n else ""
                j += 1
                if value[:1] != "-" or value == "-":  # else `mawk -W i`: not `--include`
                    files.append(value)
                    j += 1
                if not (lang.program_text or lang.reads_on):
                    break  # the program file; what follows is its arguments
                continue
            if not eq and opt in lang.long_value:
                moved = moved or opt in lang.long_moves
                value = rest[j + 1] if j + 1 < n else ""
                self._long_option(name, lang, opt, value, extra, texts)
                j += 2
                continue
            if word.startswith("--") or not lang.cluster:
                j += 1
                continue
            consumed = 1
            for k in range(1, len(word)):
                letter = word[k]
                if letter in ":=" or letter in lang.rest:
                    break  # `ruby -W:no-experimental`, `deno -R=src`
                if "-" + letter in lang.prompts and word[k + 1 : k + 2] != ":":  # `perl -d:Trace`
                    prompts = True
                moved = moved or letter in lang.moves
                if letter in lang.inline or letter in lang.module:
                    if lang.shell:
                        command_string = True  # the first positional is the command
                        continue
                    attached = word[k + 1 :]
                    program = [attached] if attached else rest[j + 1 : j + 2]
                    consumed += not attached
                    inline = inline or letter in lang.inline
                    module = module or letter in lang.module
                    break
                if letter in "oO" and name in _NEXT_WORD_SHELLS:
                    consumed += 1  # `-oe pipefail`: the name is the next argument
                    continue
                if letter in lang.value or letter in lang.code or letter in lang.text:
                    value = word[k + 1 :]
                    if lang.equals:
                        value = value.removeprefix("=")
                    if not value:
                        value = rest[j + 1] if j + 1 < n else ""
                        consumed = 2
                    if letter == "W" and value and lang.program_text:
                        # `gawk -W file=x` is `--file=x`. mawk takes a list in any case.
                        names, eq, value = value.partition("=")
                        option = "--" + names.rpartition(",")[2].lower()
                        j += consumed - 1
                        rest[j], consumed = option + eq + value, 0
                    elif letter in lang.code:
                        files.append(value)
                    elif letter in lang.text:
                        texts.append(("-" + letter, value))
                    elif letter in lang.also:
                        self._also(value, extra)
                    if letter in lang.loads:
                        self._reason(_load_reason(name, "-" + letter, value))
                    break
                if lang.shell and letter == "s":
                    stdin = True
            if (inline or module) and not lang.reads_on:
                break
            j += consumed
        if lang.nocase and program == ["-"]:  # `pwsh -Command -`
            inline, stdin = False, True
        if sub == "eval":  # deno
            inline, program = True, rest[j : j + 1]
        elif sub == "exec":  # bun has a shell of its own
            texts.append(("-c", rest[j] if j < n else ""))
        elif sub in ("repl", "inspect") or (sub == "run" and stdin):  # `bun run -e 1 -`
            prompts = True
        # `awk -f -`, or `xargs awk -f`, whose input names the file.
        fed = [file for file in files if file in ("", "-") or _names_stdin(file)]
        files = [file for file in files if file not in fed]
        where = None if moved else base
        kind = "script" if lang.shell else "code"
        # What the program loads before its own code runs is bound even when that code is
        # inline (node --require ./hook.js -e '...').
        for ref in (*extra, *files):
            # One that stands in the word of its option, as in `--file=~/x`, is no word.
            literal = not isinstance(ref, Word) or ref.literal_tilde
            self._item(kind, ref, where, st, literal=literal)
            if name in ("awk", "gawk"):  # gawk also looks for `NAME.awk`
                self._item(kind, f"{ref}.awk", where, st, guess=True, literal=literal)
        ends = any(opt in ("-c", "--command") for opt, _code in texts)
        if ends:
            nested = self._inner(st, where, redirects, late=late)
        else:
            nested = st.copy()
            nested.cwd = where
        for _opt, code in sorted(texts, key=lambda text: text[0] in ("-c", "--command")):
            if not code and late and not isinstance(code, Word):
                self._hidden_input()  # a runner may supply a missing argument
            elif not code or (isinstance(code, Word) and code.dollar_quoted):
                self.parsed = False
            self.text(code, nested, depth + 1)
        if inline or module:
            if not program:
                self.parsed = False  # `xargs python3 -c`: the code comes from the input
            if inline and not lang.nocase:
                self.reasons[INLINE_REASON] = None
        if ends or (sub and sub not in _RUNS):
            return  # `bun install`
        if command_string:
            if j < n:
                code = rest[j]
                if isinstance(code, Word) and code.dollar_quoted:
                    self.parsed = False
                self.text(code, self._inner(st, where, redirects, late=late), depth + 1)
            else:
                self._hidden_input()  # `xargs sh -c`: the code comes from the input
            return
        known = (inline or module) and not (lang.script_too and j < n)
        if not fed and (files or (lang.program_text and not stdin)):
            known = True  # awk without -f: the program is the text itself
        if j < n and not (known or fed or stdin or _names_stdin(rest[j])):
            later = tuple(w for w in rest[j + 1 : j + 1 + _MAX_LATER] if not w.startswith("-"))
            self._item(kind, rest[j], where, st, later=later)
            known = True
        if known and not prompts:
            return  # else `python3 -i x.py` goes on with standard input
        targets = [target for op, target in redirects if op in _FILE_INPUTS]
        if info and not (stdin or prompts):  # but `lua -v -` reads it
            for target in targets:
                self._item(kind, target, where, st)
        elif lang.shell:
            self._input(redirects, st, where, depth, late=late)
        else:
            self._code_input(redirects, st, where, late=late)
            if not targets:
                # A REPL, or code piped in: the program is not in the text.
                self.reasons[STDIN_REASON] = None

    def _reason(self, reason: str) -> None:
        if reason:
            self.reasons[reason] = None

    def _also(self, value: str, extra: list[str]) -> None:
        """Note the file that an option such as ``node -r`` loads."""
        if _path_like(value):
            extra.append(value)
        elif not value:
            self.parsed = False  # `xargs node -e 1 -r`

    def _long_option(
        self,
        name: str,
        lang: _Lang,
        opt: str,
        value: str,
        extra: list[str],
        texts: list[tuple[str, str]],
    ) -> None:
        """Note what an interpreter's long option with ``value`` makes it load or run."""
        if opt in lang.long_file:
            if value:
                extra.append(value)
        elif opt in lang.long_also:
            self._also(value, extra)
        elif opt in lang.long_text:
            texts.append((opt, value))
        if opt in lang.long_loads:
            self._reason(_load_reason(name, opt, value))


def _scan(
    text: str,
    budget: int,
    limit: int | None = None,
    stdin: str = "",
    *,
    plain_sh: bool = False,
    program: bool = False,
) -> _Scanner:
    """``program``: the shell reads ``text`` from its standard input as it runs."""
    scanner = _Scanner(budget)
    if limit is not None and len(text) > limit:
        text = text[:limit]
        scanner._give_up()
    try:
        read = scanner.program if program else scanner.text
        read(text, _State(stdin=stdin or None, plain_sh=plain_sh), 0)
    except Exception:  # noqa: BLE001 - what was found so far stays listed
        scanner._give_up()
    return scanner


def _is_code(item: _Item) -> bool:
    """A script, or a program that is not installed software."""
    if item.kind in ("script", "code"):
        return True
    return item.kind == "program" and not _installed(item.ref)


def find_references(text: str) -> tuple[list[tuple[str, str]], bool]:
    """``(kind, reference)`` pairs in shell ``text`` and whether all of it was parsed.

    Kinds: ``script`` (run by a shell or another interpreter, or sourced), ``program``
    (run by path) and ``input`` (``dd if=``). The binding hashes every kind alike. A
    reference whose resolution depends on an earlier directory change carries it in its
    name (``./x.sh (in /srv)``, ``./x.sh (cwd unknown)``).
    """
    scanner = _scan(text, 4 * BIND_PARSE_LIMIT, BIND_PARSE_LIMIT)
    found = (i for i in scanner.items if not i.guess)
    pairs = (("script" if i.kind == "code" else i.kind, i.key) for i in found)
    return list(dict.fromkeys(pairs)), scanner.parsed


@dataclass(frozen=True)
class CodeScan:
    """What :func:`scan_code` found: references, reasons and whether all was checked."""

    refs: tuple[str, ...] = ()
    reasons: tuple[str, ...] = ()
    complete: bool = True
    # (command text, PowerShell). Never put the program bodies in a notice or repr.
    commands: tuple[tuple[str, bool], ...] = dataclasses.field(default=(), repr=False)


def scan_code(text: str) -> CodeScan:
    """Scripts and programs ``text`` runs (other than installed programs), why else its
    effect is hidden (:data:`STDIN_REASON`, :data:`PROCESS_REASON`, a variable that loads
    code, :data:`UNREAD_REASON`), and whether all of ``text`` was checked (it is not past
    :data:`REFERENCE_PARSE_LIMIT`).

    Every reference is listed, also past :data:`MAX_REFERENCES`: :func:`read_scripts`
    reads at most that many, and the rest must stay visible as code nobody read.
    """
    if len(text) > REFERENCE_PARSE_LIMIT:
        return CodeScan(complete=False)
    scanner = _scan(text, 4 * REFERENCE_PARSE_LIMIT)
    refs = dict.fromkeys(i.key for i in scanner.items if _is_code(i) and not i.guess)
    if scanner.unread:
        scanner.reasons[UNREAD_REASON] = None
    return CodeScan(tuple(refs), tuple(scanner.reasons), True, tuple(scanner.commands))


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


def _is_file(path: str) -> bool:
    """``False`` also for a name the system rejects (too long, a NUL byte)."""
    try:
        return Path(path).is_file()
    except (OSError, ValueError):
        return False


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
        except (OSError, RuntimeError, ValueError):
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
            if _is_file(candidate):
                return candidate, ""
        if len(where.path) > _MAX_PATH_ENTRIES:
            return "", "resolved through PATH"
        # Not on PATH: bash then looks in its working directory.
    base = where.base if item.base == "" else item.base
    if base is None:
        return "", "after a directory change"
    return posixpath.join(base, ref), ""


def _opened_there(path: str) -> bool:
    """Whether ``path`` leads, also through a link, to an open file or to the directory of
    whatever process opens it."""
    if len(path) >= _MAX_PATH:
        return False
    links = names = 0
    done = ""  # the directory reached so far, with no link in it
    try:
        rest = (path if path[:1] == "/" else f"{Path.cwd()}/{path}").split("/")[::-1]
        while rest and links <= _MAX_LINKS:
            name = rest.pop()
            names += 1
            if name == "..":
                done = posixpath.dirname(done).rstrip("/")
            if name in ("", ".", ".."):
                continue
            here = f"{done}/{name}"
            if _OPEN_FILE.match(here + "/"):
                return True
            if names > _MAX_PATH or len(here) >= _MAX_PATH:
                return True  # only links lead that far: not looked up
            try:
                target = str(Path(here).readlink())
            except OSError:
                done = here  # no link, or none yet: the command can create the directory
                continue
            links += 1
            rest += target.split("/")[::-1]
            done = "" if target[:1] == "/" else done
    except (OSError, ValueError):
        pass
    return False


def _derived(item: _Item, real_name: str) -> _Scanner:
    """The references of a program run by path that is a link to ``real_name``."""
    scanner = _Scanner(4 * REFERENCE_PARSE_LIMIT)
    st = _State(item.base, item.home_changed, item.path_changed)
    scanner._command([real_name, *(item.tail or ())], list(item.redirects), st, 1)
    return scanner


# --- reading scripts for the classifier -------------------------------------------------


@dataclass(frozen=True)
class ScriptSources:
    """The text of the local scripts a command runs, for the classifier (ADR 0022).

    ``resolved`` holds the references whose whole text is in ``texts``; any other
    reference is code the classifier cannot see. ``unread`` names scripts found only once a
    program was resolved (``./b x.sh`` with ``./b`` a link to ``bash``) and those a command
    without a shell runs, and ``reasons`` says why else the effect is hidden.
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
    given to run is reported in ``unread`` and ``reasons``. So is what a command that runs
    without a shell names, since the classifier reads its text as a shell would.
    """
    if tool not in _LOCAL_TOOLS:
        return ScriptSources()
    if tool == "shell_script" and _interpreter(args) not in _SHELL_INTERPRETERS:
        return ScriptSources()
    try:
        text = _command_text(tool, args)
        if len(text) > REFERENCE_PARSE_LIMIT:
            return ScriptSources()
        words = _split_words(text) if _runs_without_shell(tool, args) else None
        scanner = _scan(words or text, 4 * REFERENCE_PARSE_LIMIT, stdin=_stdin(tool, args))
        items = [i for i in scanner.items if _is_code(i)]
        # A file some interpreter other than a shell runs is never resolved, even if a
        # shell also runs it in the same command.
        foreign = {i.key for i in items if i.kind == "code"}
        where = _where(args)
        budget = [MAX_SCRIPT_TOTAL]
        texts: list[str] = []
        resolved: set[str] = set()
        unresolved: set[str] = set()  # one name can stand for two resolutions
        real_names: dict[tuple[str, bool], str] = {}  # "" for one that was not read
        derivations = 0
        unread: dict[str, None] = {}
        reasons: dict[str, None] = {}
        if STDIN_REASON in scanner.reasons:
            # This scan knows about the separate stdin argument, including a partial read.
            reasons[STDIN_REASON] = None
        if words is not None:  # the classifier reads the text as a shell would
            unread.update((i.key, None) for i in items)
            reasons.update(scanner.reasons)
            if scanner.unread:
                reasons[UNREAD_REASON] = None
        for item in items:
            if item.key in foreign:
                continue
            ident = (item.key, item.search)
            if ident not in real_names:
                if len(real_names) >= MAX_REFERENCES:
                    unresolved.add(item.key)
                    continue
                path, _reason = _locate(item, where)
                readable = path and not _opened_there(path)
                got = _read_text(path, budget, program=item.kind == "program") if readable else None
                real_names[ident] = PurePosixPath(got[1]).name if got else ""
                if got and got[0]:
                    texts.append(got[0])
            real_name = real_names[ident]
            if not real_name:
                if not item.guess:
                    unresolved.add(item.key)
                continue
            if item.tail is not None and _runs_code(real_name):
                derivations += 1
                if derivations > MAX_REFERENCES:
                    unresolved.add(item.key)
                    continue
                derived = _derived(item, real_name)
                unread.update((i.key, None) for i in derived.items if _is_code(i))
                reasons.update(derived.reasons)
                if not derived.parsed:
                    unresolved.add(item.key)  # its arguments were not all read
                    continue
            resolved.add(item.key)
        resolved -= unresolved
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
    if _opened_there(path):
        return Reference(ref, kind, reason=_OPENED_THERE)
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


def _exists(item: _Item, where: _Where) -> bool:
    try:
        path, _reason = _locate(item, where)
        return bool(path) and _is_file(path)
    except (OSError, ValueError):
        return False


def _interpreter(args: Mapping[str, Any]) -> str:
    """``shell_script``'s interpreter as the executor reads it (``strip().lower()``)."""
    return str(args.get("interpreter", "bash")).strip().lower()


def _runs_without_shell(tool: str, args: Mapping[str, Any]) -> bool:
    """Whether the relay splits the command into words and starts the first one itself."""
    return tool == "shell_spawn" or (tool == "shell_exec" and not args.get("use_shell", True))


def _split_words(text: str) -> str:
    """The words the relay makes of ``text`` when no shell reads it, quoted for the scan.

    A line end only separates words there, and ``#``, ``$``, ``*`` and ``~`` stand for
    themselves. Text with an unclosed quote is returned as it is: nothing is started.
    """
    with contextlib.suppress(ValueError):
        return shlex.join(shlex.split(text))
    return text


def _command_text(tool: str, args: Mapping[str, Any]) -> str:
    """The command text of a call of ``tool``, as its shell receives it."""
    field = {**_LOCAL_TOOLS, **_REMOTE_TOOLS, **_SESSION_TOOLS}[tool]
    text = str(args.get(field, "") or "")
    # A script arrives on standard input, where the shell drops NUL bytes.
    return text.replace("\0", "") if tool == "shell_script" else text


def _stdin(tool: str, args: Mapping[str, Any]) -> str:
    """What the call writes to standard input (only ``shell_exec`` takes it)."""
    return str(args.get("stdin", "") or "") if tool == "shell_exec" else ""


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
        mode = "local"
        if tool == "shell_script" and _interpreter(args) not in _SHELL_INTERPRETERS:
            return ContentBinding()
    elif tool in _REMOTE_TOOLS:
        mode = "on the remote host"
    elif tool in _SESSION_TOOLS:
        mode = "session: cwd unknown"
    else:
        return ContentBinding()
    text = _command_text(tool, args)
    if _runs_without_shell(tool, args) and len(text) <= BIND_PARSE_LIMIT:
        text = _split_words(text)
    plain_sh = tool == "shell_exec" or (tool == "shell_script" and _interpreter(args) != "bash")
    scanner = _scan(
        text,
        4 * BIND_PARSE_LIMIT,
        BIND_PARSE_LIMIT,
        _stdin(tool, args),
        plain_sh=plain_sh,
        program=tool == "shell_script" or tool in _SESSION_TOOLS,
    )
    parsed = scanner.parsed
    overlay = _overlay(args) if mode == "local" else {}
    if any(name.startswith(_RENAMERS) for name in overlay):
        parsed = False
    startup = overlay.get("BASH_ENV")
    if startup is not None and str(startup):  # a non-interactive `bash` runs it first
        scanner._item("script", str(startup), "", _State())
        # Another name is another file after a `cd` or a new HOME, also after one in a script.
        parsed = parsed and scanner.parsed and str(startup).startswith("/")
    queue = list(scanner.items)
    seen = set(scanner.items)
    where = _where(args) if mode == "local" else None
    budget = [MAX_TOTAL_BYTES]
    refs: list[Reference] = []
    # One file per kind, name and way of looking it up is hashed once.
    done: dict[tuple[str, str, bool], Reference] = {}
    listed: dict[tuple[str, str], set[str]] = {}  # the paths under each name shown
    overflow: set[tuple[str, str, bool]] = set()
    derivations = 0
    index = 0
    try:
        while index < len(queue):
            item = queue[index]
            index += 1
            kind = "script" if item.kind == "code" else item.kind
            ident = (kind, item.key, item.search)
            bound = done.get(ident)
            if bound is None:
                if len(refs) >= MAX_REFERENCES:
                    if not item.guess or (where is not None and _exists(item, where)):
                        overflow.add(ident)
                    continue
                if where is None:
                    bound = Reference(item.key, kind, reason=mode)
                else:
                    bound = _bind_local(item, kind, where, budget)
                if item.guess and not bound.digest:
                    continue
                done[ident] = bound
                if bound.reason == _OPENED_THERE and kind != "input":
                    parsed = False
                paths = listed.setdefault((kind, item.key), set())
                if bound.path not in paths:
                    paths.add(bound.path)
                    name = item.key if len(paths) == 1 else f"{item.key} #{len(paths)}"
                    refs.append(dataclasses.replace(bound, ref=name))
                # The option parse may have picked an option's value as the script.
                if (
                    where is not None
                    and bound.reason in ("not found", "not a regular file")
                    and any(_exists(_Item(kind, w, w, item.base), where) for w in item.later)
                ):
                    parsed = False
            real_name = PurePosixPath(bound.path).name if bound.path else ""
            if item.tail is not None and real_name and _runs_code(real_name):
                derivations += 1
                if derivations > MAX_REFERENCES:
                    parsed = False
                    continue
                derived = _derived(item, real_name)
                parsed = parsed and derived.parsed
                for extra in derived.items:
                    if extra not in seen:
                        seen.add(extra)
                        queue.append(extra)
    except Exception:  # noqa: BLE001 - what was bound so far stays in the plan
        parsed = False
    if overflow:
        more = f"+{len(overflow)} more"
        refs.append(Reference(more, "overflow", reason=f"over {MAX_REFERENCES} references"))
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
