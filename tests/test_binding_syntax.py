"""The reference scan follows the shell's lexical rules (ADR 0020, ADR 0022).

Every file the command text names as code to run is listed where the shell would look for
it, or the result says that the text was not fully parsed.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from pathlib import Path
from typing import Any

import pytest

from helpers import assert_linear, assert_linear_text, text
from relay_shell import binding, patterns
from relay_shell.binding import (
    INLINE_REASON,
    MAX_REFERENCES,
    PROCESS_REASON,
    STDIN_REASON,
    bind_content,
    find_references,
    read_scripts,
    scan_code,
    variable_reason,
)
from relay_shell.config import Settings
from relay_shell.policy import Tier, assess
from relay_shell.server import build_server
from relay_shell.shelltools import run_command

_UNREAD = "shell syntax not read in full"
_EVIL = "./evil.sh"
_LONG = "a" * 300


def _refs(command: str) -> list[str]:
    return [ref for _kind, ref in find_references(command)[0]]


@pytest.mark.parametrize(
    "command",
    [
        # line continuations
        "bash \\\n./evil.sh",
        "bash ./ev\\\nil.sh",
        'bash "./ev\\\nil.sh"',
        "bash -c 'bash \\\n./evil.sh'",
        "true # \\\nbash ./evil.sh",
        # quoting
        "bash $'./evil.sh'",
        "bash $'./ev\\x69l.sh'",
        'bash $"./evil.sh"',
        "# don't\nbash ./evil.sh",
        # here-documents
        "bash <<'EOF'\nbash ./evil.sh\nEOF",
        "bash <<EOF\nbash ./evil.sh\nEOF",
        "bash <<-EOF\n\tbash ./evil.sh\n\tEOF",
        "sudo bash <<EOF\nbash ./evil.sh\nEOF",
        "bash <<EOF\nbash ./ev\\\\\nil.sh\nEOF",
        "bash <\\\n<EOF\nbash ./evil.sh\nEOF",
        "cat <<EOF\n$(bash ./evil.sh)\nEOF",
        "cat <<A <<B\ndata\nA\ndata\nB\nbash ./evil.sh",
        "cat <<$'EOF'\nbody\nEOF\nbash ./evil.sh",
        "echo $(cat <<EOF)\nbody\nEOF\nbash ./evil.sh",
        'echo "$(cat <<EOF\nbody\nEOF)"; bash ./evil.sh',
        'git commit -m "$(cat <<\'EOF\'\nFix "the" thing\nEOF\n)"\nbash ./evil.sh',
        "a[1<<2]=5\nbash ./evil.sh",
        "(( x = 1 << 2 ))\nbash ./evil.sh",
        "echo $((1<<2)) $[1<<2]\nbash ./evil.sh",
        # here-strings and groups
        "bash <<< 'bash ./evil.sh'",
        "{ bash; } <<EOF\nbash ./evil.sh\nEOF",
        '(bash) <<< "bash ./evil.sh"',
        "{ bash; } < ./evil.sh",
        "(bash) < ./evil.sh",
        'if true; then bash; fi <<< "bash ./evil.sh"',
        "bash /dev/stdin <<EOF\nbash ./evil.sh\nEOF",
        "source /dev/stdin <<< 'bash ./evil.sh'",
        "sudo -s <<EOF\nbash ./evil.sh\nEOF",
        "su <<EOF\nbash ./evil.sh\nEOF",
        # substitutions
        'echo "$(bash ./evil.sh)"',
        "echo `bash ./evil.sh`",
        'echo "`bash ./evil.sh`"',
        "echo `echo \\`bash ./evil.sh\\``",
        'echo "${x:-$(bash ./evil.sh)}"',
        "echo \"${x:-'$(bash ./evil.sh)'}\"",
        "echo $(( 1 + $(bash ./evil.sh) ))",
        "for f in $(./evil.sh); do :; done",
        "echo $(case a in a) bash ./evil.sh;; esac)",
        "echo $(echo # )\nbash ./evil.sh)",
        "x=$(date) ./evil.sh",
        "$SUDO bash ./evil.sh",
        "${SUDO%/} bash ./evil.sh",
        "sudo ${x/a/b}${y##*/} ./evil.sh",
        "env $(cat vars) ./evil.sh",
        'echo "$(echo "$(echo "$(echo "$(echo "$(bash ./evil.sh)")")")")"',
        # builtins and compound commands
        "eval 'bash ./evil.sh'",
        "eval bash './evil.sh'",
        "trap 'bash ./evil.sh' EXIT",
        "alias x='bash ./evil.sh'",
        "coproc bash ./evil.sh",
        "coproc NAME { ./evil.sh; }",
        "time { ./evil.sh; }",
        "time -p ( ./evil.sh )",
        "f() { bash ./evil.sh; }",
        "function f { ./evil.sh; }",
        "case x in x) bash ./evil.sh;& y) :;; esac",
        "[[ -f a && b < c ]] && bash ./evil.sh",
        "2>&1 bash ./evil.sh",
        ">log bash ./evil.sh",
        "bash -- ./evil.sh",
        "exec bash ./evil.sh",
        "bash\t./evil.sh",
        "a[1<<2]=3\nbash ./evil.sh",
        "a=([1<<2]=3 [2<<1]=4)\nbash ./evil.sh",
        "a=(1 2)#3; bash ./evil.sh",
        "ls !(a)#b; bash ./evil.sh",
        "<case x in\nbash ./evil.sh",
        "2>>case x in\nbash ./evil.sh",
        "<<<case x in\nbash ./evil.sh",
        # a keyword counts only where a command starts, and only as a word of its own
        "a=1 case x in\nbash ./evil.sh",
        "a=(1) case x in\nbash ./evil.sh",
        "<(true) case x in\nbash ./evil.sh",
        "case<(true) x in\nbash ./evil.sh",
        "coproc a=1 case x in\nbash ./evil.sh",
        "[[ a && case == in ]]\nbash ./evil.sh",
        "[[ a ]] && echo [[\nbash ./evil.sh",
        "[[ a; bash ./evil.sh",  # an error in bash, two commands in a plain `sh`
        "echo $(for x do case y in y) bash ./evil.sh;; esac; done)",
        "echo $(for x\ndo case y in y) bash ./evil.sh;; esac; done)",
        "echo $(case x\nin x) bash ./evil.sh;; esac)",
        "echo $(function case { :; }; bash ./evil.sh)",
        "echo $({ case x in x) :;; esac }; bash ./evil.sh)",
        # what stands in a pattern group belongs to the word, with blanks, `#` and newlines
        "ls @(a #b); bash ./evil.sh",
        "ls a!(b\n#); bash ./evil.sh",
        "a=!(a #b); bash ./evil.sh",
        "for x in !(a #b); do bash ./evil.sh; done",
        "case 'x#b' in @(x)#b) bash ./evil.sh;; esac",
        "case x in @(y #)|x) bash ./evil.sh;; esac",
        "[[ a == !(b #) ]]; bash ./evil.sh",
        "[[ a =~ (a|b #) ]]; bash ./evil.sh",
        "[[ a =~ a|(b\n) ]]; bash ./evil.sh",
        "[[ ( a == a )#'\n ]]; bash ./evil.sh #'",
        # ... but these are a function and a subshell
        "ok?() { bash ./evil.sh; }",
        "ok?(\\\n) { bash ./evil.sh; }",
        "!(bash ./evil.sh)",
        "if !(bash ./evil.sh); then :; fi",
        # a process substitution is a word, and the command goes on behind it
        "cat <(bash ./evil.sh)",
        "cat a > >(bash ./evil.sh)",
        'echo "$(ls)"<(bash ./evil.sh)',
        "cat <<E <(\n); bash ./evil.sh",
        "xargs -a <(ls) -n 1 bash ./evil.sh",
        "xargs --arg-file=<(ls) -n 1 bash ./evil.sh",
        "find d -newer <(ls) -exec bash ./evil.sh \\;",
        "flock <(ls) -c 'bash ./evil.sh'",
        "trap -- 'bash ./evil.sh' <(ls) EXIT",
        "env a=<(ls) bash ./evil.sh",
        "a=<(ls) bash ./evil.sh",
        "exec 2> >(cat) bash ./evil.sh",
        "shopt -s extglob\nls @(<(bash ./evil.sh)|b)",
        # a `|` behind a wildcard is a pipe, and `!(` in a condition negates what follows
        "ls *|bash ./evil.sh",
        "echo $?|bash ./evil.sh",
        '[[ !(a == b #"\n) ]]; bash ./evil.sh #") ]]',
        # no `case` here: the first is an argument, and a prompt goes on behind an error
        "-p case x in\nbash ./evil.sh",
        "case x f\nbash ./evil.sh",
        # a `}` ends the expansion, also when a subscript in it is open
        "echo ${a[}\nbash ./evil.sh\necho ]}",
        "echo ${a[b[}\nbash ./evil.sh\necho }",
        # names the system rejects, unclosed constructs
        f". {_LONG}\nbash ./evil.sh",
        "echo 'unbalanced\nbash ./evil.sh",
        'echo "$(\nbash ./evil.sh',
    ],
)
def test_a_file_run_through_shell_syntax_is_listed(command: str) -> None:
    keys = [ref.split(" (")[0] for ref in _refs(command)]
    assert _EVIL in keys, keys


@pytest.mark.parametrize(
    "command",
    [
        "echo '$(bash ./evil.sh)'",
        'echo "\\$(bash ./evil.sh)"',
        "echo \\`bash ./evil.sh\\`",
        "echo ${x:-'$(bash ./evil.sh)'}",
        "echo ${a[1<(bash ./evil.sh)]} ${a:0<(bash ./evil.sh)}",
        "echo $(( 1 <(bash ./evil.sh) ))",
        "echo a # $(bash ./evil.sh)",
        "(true)#; bash ./evil.sh",
        "true # <<EOF",
        "bash -c 'echo x' <<EOF\nnot a program\nEOF",
        'echo "a\nbash is here"',
        "bash script <<EOF\nnot a program\nEOF",
        "diff <(ls) ./evil.sh",
        "for f in <(ls) ./evil.sh; do :; done",
        "cat <(ls) bash ./evil.sh",
        "ls @(a|bash ./evil.sh)",
        "[[ a =~ (bash ./evil.sh) ]]",
        "echo [[ a ]] then bash ./evil.sh",
    ],
)
def test_text_the_shell_does_not_run_adds_no_reference(command: str) -> None:
    assert _EVIL not in _refs(command)


@pytest.mark.parametrize(
    "command",
    [
        "dd \\\n if=./disk.img of=/dev/sdb",
        'echo "$(dd if=./disk.img of=/dev/sdb)"',
    ],
)
def test_the_dd_input_is_found(command: str) -> None:
    assert find_references(command) == ([("input", "./disk.img")], True)


@pytest.mark.parametrize(
    "command",
    [
        'echo "$(date)"',
        "git commit -m \"$(cat <<'EOF'\nIt's a fix\n\nmore `code`\nEOF\n)\"",
        "python3 - <<'EOF'\nprint(\"it's\")\nEOF",
        "cat <<EOF > notes\nit's done\nEOF",
        'echo "a\nmultiline string"',
        'echo ${x//\\\'/} "${y#"a b"}"',
        "IFS=$'\\n\\t'",
        "echo $((1 << 4)) # it's",
        "ls $(cat list | head -1)",
        'cat <<EOF\n$(date) "it\'s"\nEOF',
        'v="${v#\'"\'}"; v="${v%\'"\'}"',
        "echo \"${x:-'a'}\" \"${x//'a'/b}\"",
        'echo "${x:+it\'s}"',
        'a=(1 2); a+=(3); a[0]=1; a[$i]=2; m["k 1"]=3; echo "${a[@]}" ${a[1]}',
        'if [ -n "$x" ]; then echo [done] [; fi',
        "[[ $x =~ ^(a|b)$ && $y == @(a|b) || $z == c ]] # it's",
        '(( $x > 1 || $y < 2 )) && z=($x "$y")',
        "exec > >(tee -a log) 2>&1",
        'while read -r l; do echo "$(date) $l"; done < hosts.txt',
        'f() { echo "$(date)"; }; f < hosts.txt',
        "echo x | while read -r l; do y=$(date); done",
        "xargs -r -n1 bash -c 'echo \"$0\"' < hosts.txt",
        "((cd x; ls) | wc -l)",
        'command -v "$1" >/dev/null 2>&1 || exit 1',
        'while read -r l <&3; do echo "$l"; done 3< hosts.txt',
        'echo $$ > pid; echo "$$ $1"',
        "a=()\n{ bash; } < x.sh",
        "bash <<E\nsleep $((1+2)) $\\\n((1+2))\nE",
        "declare -a a=()\nif true; then bash; fi < x.sh",
        "env -S 'A=1 bash -eu' x.sh",
        "env -S 'bash x~1.sh'",
        "BASH_ENV= bash x.sh",
        "[[ $a < b ]] && cat <<E\ntext\nE",
        "[[ $1 =~ ^[[:space:]]*(#|$) ]] && [[ $2 =~ ^--mode=(a|b)$ ]]",
        "[[ -e a || ! ( $b == c && -n $d ) ]]",
        "(( a=(1|2) )); for (( i=(1<<2); i<9; i++ )); do :; done",
        "for ((;;)); do case $x in a|b) break;; (c) :;; *) ;; esac; done",
        "case x in\n  a | b) ls;;\n  esac",
        "if ! (true); then :; fi; !(false) && ls; !(true) 2>&1 # it's",
        "time ls; time -p case x in x) ls;; esac",
        'diff <(sort "$a") "$b"; comm -23 <(sort a) <(sort b) | cat',
        "while read -ru 3 x; do :; done 3< <(ls)",
        "a=(<(ls) $x); declare -a b=(1 2); ls ${b[${i}]}",
        "source ./lib.sh <(ls); tee >(gzip > a.gz) < b",
        "grep -c $'a\\t$' hosts.txt; echo $'\\x24(date)'",
        "ls @(a|?(b)) c",
        # a substitution runs before bash looks at the subscript
        '[[ -n $x && ${a[$((i+1))]} == x ]] || [ "${a[$((i-1))]}" = y ]',
        '[[ -n ${seen[$(basename "$1")]} && -v "a[$(id -u)]" ]]',
        'unset "a[$((n-1))]"; read -r "a[$((n-1))]"; declare "b[`date`]=x"',
    ],
)
def test_everyday_syntax_is_fully_parsed(command: str) -> None:
    assert find_references(command)[1]
    assert _UNREAD not in scan_code(command).reasons


@pytest.mark.parametrize(
    "command",
    [
        "case x\nin x) bash ./evil.sh;; esac",
        'case x in "esac") :;; x) bash ./evil.sh;; esac',
        "coproc case x in x) bash ./evil.sh;; esac",
        "select x do case x in x) bash ./evil.sh;; esac; done",
        # a keyword that only bash knows counts for its own command
        "time ls; (case x in x) bash ./evil.sh;; esac)",
        "(time ls\ncase x in x) bash ./evil.sh;; esac)",
        # an error, after which a prompt goes on
        "cat <\ncase x in x) bash ./evil.sh;; esac",
    ],
)
def test_a_case_is_followed_wherever_it_starts(command: str) -> None:
    binding = bind_content("shell_exec", {"command": command})
    assert [ref.ref.split(" (")[0] for ref in binding.refs] == [_EVIL]
    assert binding.parsed


@pytest.mark.parametrize(
    "command",
    [
        "echo 'bash ./evil.sh' | bash",
        "cat ./evil.sh | sudo sh",
        "cat ./evil.sh | { bash; }",
        "echo ./evil.sh | xargs bash",
        "cat ./evil.py | python3",
        "cat ./evil.py | sudo -u bob python3 -",
        "cat ./evil.js | (cd /srv && node)",
        "cat ./evil.pl | if true; then perl; fi",
        "cat ./evil.py > >(python3 -)",
        "echo ./evil.py | xargs python3",
        "xargs python3 < names.txt",
        "x=$(python3) < ./evil.py",
        "f() { python3; }; f < ./evil.py",
        "exec 3< ./evil.py; python3 <&3",
        "bash <(cat ./evil.sh)",
        "source <(cat ./evil.sh)",
        "bash < <(cat ./evil.sh)",
        "bash --rcfile <(cat ./evil.sh) -i",
        "xargs -a <(ls) bash <(cat ./evil.sh)",
        "awk -f <(cat x.awk) y",
        "cat ./evil.sh > >(bash)",
        "cat ./evil.sh | tee >(cat; bash)",
        'bash <<< "$(cat ./evil.sh)"',
        "cat x.awk | awk -f -",
        "cat x.awk | awk -v a=1 -f /dev/stdin y",
        "cat x.php | php -f -",
        "cat x.py | python3 -- -",
        "cat x.ps1 | pwsh -Command -",
        "cat x.ps1 | pwsh -File -",
        "ls | xargs python3 -c",
        "ls | xargs node --eval",
        "bash $'\\'' x",
        "echo 'open",
        "echo $(true",
    ],
)
def test_a_program_the_text_does_not_hold_is_not_fully_parsed(command: str) -> None:
    assert find_references(command)[1] is False


@pytest.mark.parametrize(
    "command",
    [
        "{ python3; } < x.py",
        "(umask 077 && python3 -) < x.py",
        "if [ -t 1 ]; then node; fi < x.py",
        "bash -c python3 < x.py",
        "flock /tmp -c 'perl -' < x.py",
        "eval python3 < x.py",
        "{ python3 --version; python3; } 2>&1 < x.py",
        # one of its own comes first
        "{ python3 < x.py; } < hosts.txt",
        "f() { python3 < x.py; }; f < hosts.txt",
        "ls | python3 < x.py",
        "awk -f - y < x.py",
        "python3 -- - a < x.py",
    ],
)
def test_the_input_around_an_interpreter_is_its_program(command: str) -> None:
    assert _refs(command) == ["x.py"] and find_references(command)[1]


@pytest.mark.parametrize(
    "command",
    [
        "python3",
        "python3 - <<'E'\nprint(1)\nE",
        "python3 <<< 'print(\"./evil.sh\")'",
        "{ python3; } <<'E'\nprint(1)\nE",
        "cat x.json | python3 -m json.tool",
        "cat x | python3 -c 'import sys; print(len(sys.stdin.read()))'",
        "cat x | perl -ne 'print if /a/'",
        "cat x | python3 -c -",
        "cat x | awk '{ print $1 }'",
        "cat x | node --eval='1'",
        "cat x | php --run='echo 1;'",
        "awk -f - x <<'E'\n{ print $1 }\nE",
        "cat x | (python3 --version)",
        "{ python3 --version; cat; } < x",
        "{ ls; cat <<E\npython3\nE\n} < x",
    ],
)
def test_an_interpreter_with_its_program_in_the_text_adds_no_note(command: str) -> None:
    assert _refs(command) == [] and find_references(command)[1]


@pytest.mark.parametrize(
    ("command", "reason"),
    [
        ("node --eval='1'", "inline code"),
        ("cat x | php --run='echo 1;'", "inline code"),
        ("cat x.awk | awk -f -", STDIN_REASON),
        ("cat x.ps1 | pwsh -c -", STDIN_REASON),
        ("python3 -- -", STDIN_REASON),
    ],
)
def test_a_program_in_an_unusual_place_has_the_usual_reason(command: str, reason: str) -> None:
    assert scan_code(command).reasons == (reason,)


@pytest.mark.parametrize("name", ["@(x).sh", "+(x).sh", "!(y).sh", "?(x).sh", "*(x).sh"])
def test_a_script_named_by_a_pattern_group_is_an_expansion(name: str) -> None:
    for command in (f"bash {name}", f". ./{name}"):
        (ref,) = bind_content("shell_script", {"script": command, "cwd": "/nonexistent"}).refs
        assert ref.reason == "contains an expansion"
    assert _refs("bash @(a\\ b).sh") == ["@(a b).sh"]


@pytest.mark.parametrize(
    "command",
    [
        "bash <(cat x)",
        "bash < <(cat x)",
        ". <(cat x)",
        "python3 <(cat x)",
        "python3 - < <(cat x)",
        "node -r <(cat x) y.js",
        "awk -f <(cat x) y",
        "<(cat x)",
    ],
)
def test_a_program_from_a_process_substitution_has_one_reason(command: str) -> None:
    # The pattern for `bash <(` and the reader use the same words, so a plan says it once.
    assert [r for r in assess("shell_exec", command).opaque if "script" not in r] == [
        PROCESS_REASON
    ]


@pytest.mark.parametrize(
    "command",
    [
        "diff <(ls) ./b.txt",
        'diff <(ls "$a") "$b"',
        "cat <(ls)",
        "a=(<(ls) x)",
        "sort < <(ls)",
        "exec 3< <(ls)",
        "dd if=<(ls) of=x",
        "jq --slurpfile a <(ls) .a ./b.json",
        "cat <(bash)",
        "cat >(ls) <(bash)",
    ],
)
def test_a_process_substitution_that_holds_data_adds_no_reason(command: str) -> None:
    assert assess("shell_exec", command).opaque == ()
    assert find_references(command) == ([], True)


def test_a_variable_with_a_path_in_it_is_still_listed() -> None:
    found, parsed = find_references("${SHELL:-/bin/sh} ./x.sh")
    assert [name.split(" (")[0] for _kind, name in found] == ["${SHELL:-/bin/sh}", "./x.sh"]
    assert not parsed


def test_a_dash_behind_the_options_of_a_shell_is_a_file_name() -> None:
    assert find_references("bash -- - x") == ([("script", "-")], True)


def test_a_shell_fed_by_a_pipe_says_so() -> None:
    assert STDIN_REASON in scan_code("cat x | env bash").reasons
    assert STDIN_REASON not in scan_code("sudo bash").reasons
    assert STDIN_REASON not in scan_code("cat x | bash ./y.sh").reasons


@pytest.mark.parametrize(
    "command",
    [
        "find . -exec " * 1100 + "bash ./evil.sh ;",
        "bash -c 'x' ; " + "eval " * 40 + "./evil.sh",
    ],
)
def test_nesting_past_the_bound_is_reported(command: str) -> None:
    assert find_references(command)[1] is False
    assert _UNREAD in scan_code(command).reasons


def test_any_depth_of_substitution_is_read() -> None:
    command = "echo $(" * 2000 + "./evil.sh" + ")" * 2000
    assert find_references(command) == ([("program", "./evil.sh")], True)


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    for name in ("base", "other", "home"):
        (tmp_path / name).mkdir()
    (tmp_path / "base" / "x.sh").write_text("rm -rf /srv/data\n")
    (tmp_path / "base" / "evil.sh").write_text("rm -rf /srv/data\n")
    (tmp_path / "other" / "x.sh").write_text("echo harmless\n")
    return tmp_path


def _bound(command: str, cwd: Path, **extra: Any) -> list[str]:
    b = bind_content("shell_exec", {"command": command, "cwd": str(cwd), **extra})
    return list(b.audit_view().get("bound", {}))


@pytest.mark.parametrize(
    "command",
    [
        "set -e\ncat > notes <<EOF\ncd {other}\nEOF\nbash x.sh",
        'set -e\necho "\ncd {other}\n"\nbash x.sh',
        "set -e\necho $(cd {other}); bash x.sh",
        "set -e\necho `cd {other}`\nbash x.sh",
        "set -e # \\\ncd {other}\nbash ./x.sh",
    ],
)
def test_data_never_changes_the_directory(tree: Path, command: str) -> None:
    command = command.format(other=tree / "other")
    bound = _bound(command, tree / "base")
    # A real `cd` after the comment is followed; the others are only data.
    want = "other" if command.startswith("set -e # ") else "base"
    assert bound == [str(tree / want / "x.sh")]


def test_a_quoted_tilde_is_a_file_name(tree: Path) -> None:
    assert _refs('bash "~/x.sh"') == ["./~/x.sh"]
    assert _refs("bash ~/x.sh") == ["~/x.sh"]
    # The shell expands it only if everything up to the first slash is unquoted.
    for word in ("~'/x.sh'", "~\\/x.sh", "~''/x.sh", '~"/"x.sh'):
        assert _refs(f"bash {word}") == ["./~/x.sh"], word
    for word in ("~/'x.sh'", "~/''x.sh", '~/"x.sh"'):
        assert _refs(f"bash {word}") == ["~/x.sh"], word


@pytest.mark.parametrize("command", ["ruby -r '~/x.rb' -e 1", "bash --rcfile '~/x.rb' -i"])
def test_a_program_can_expand_a_quoted_tilde_itself(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    (tmp_path / "home/x.rb").write_text("1")
    assert str(tmp_path / "home/x.rb") in _bound(command, tmp_path)


def test_an_eval_that_changes_directory_leaves_it_unknown() -> None:
    assert _refs("set -e; eval 'cd /srv'; bash x.sh") == ["x.sh (cwd unknown)"]


@pytest.mark.parametrize("command", ["bash", "sh -s", "env bash", "bash -x -s -- a"])
def test_the_program_on_standard_input_is_bound_and_read(tree: Path, command: str) -> None:
    args = {"command": command, "stdin": "bash ./ev\0il.sh\n", "cwd": str(tree / "base")}
    assert list(bind_content("shell_exec", args).audit_view()["bound"]) == [
        str(tree / "base" / "evil.sh")
    ]
    scripts = read_scripts("shell_exec", args)
    assert assess("shell_exec", command, scripts=scripts).tier is Tier.IRREVERSIBLE


@pytest.mark.parametrize(
    "command",
    [
        "bash </dev/stdin",
        "bash <>/dev/stdin",
        "bash <&0",
        "bash </dev/fd/0",
        "bash /dev/stdin",
        "bash //dev/./stdin",
        ". /dev/./stdin",
        "bash -c bash </proc/self/fd/0",
        "eval bash <&0",
        "{ bash; } </dev/stdin",
    ],
)
def test_standard_input_under_another_name_is_the_same_input(tree: Path, command: str) -> None:
    b = bind_content(
        "shell_exec", {"command": command, "stdin": "bash ./evil.sh", "cwd": str(tree / "base")}
    )
    assert list(b.audit_view()["bound"]) == [str(tree / "base" / "evil.sh")] and b.parsed
    # Another file is still an input of its own.
    bound = _bound(f"{command} < x.sh", tree / "base", stdin="bash ./evil.sh")
    assert str(tree / "base" / "x.sh") in bound


@pytest.mark.parametrize("name", ["my run", "tools/a b.sh", "tools/p"])
def test_a_quoted_word_that_may_be_text_counts_if_there_is_such_a_file(
    tree: Path, name: str
) -> None:
    path = tree / "base" / "tools" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("rm -rf /srv/data\n")
    args = {"command": f'$SUDO "tools/{name}"', "cwd": str(tree / "base")}
    assert _refs(args["command"]) == []  # the text alone does not settle it
    assert _bound(args["command"], tree / "base") == [str(path)]
    scripts = read_scripts("shell_exec", args)
    assert assess("shell_exec", args["command"], scripts=scripts).tier is Tier.IRREVERSIBLE
    # Without the file it is taken for text, unless the name stands there as a path as well.
    path.unlink()
    for command in (args["command"], f"{args['command']}; true tools/{name}"):
        assert not bind_content("shell_exec", args | {"command": command}).refs
    named = bind_content("shell_exec", args | {"command": f"{args['command']}; 'tools/{name}'"})
    assert [r.reason for r in named.refs] == ["not found"]


@pytest.mark.parametrize(
    ("value", "parsed"),
    [
        ("{base}/evil.sh", True),
        ("./evil.sh", False),  # another file after a `cd`
        ("~/evil.sh", False),  # another file after a new HOME
        (5, False),  # the shell gets the number as a string
    ],
)
def test_the_startup_file_of_the_overlay_is_bound(tree: Path, value: object, parsed: bool) -> None:
    base = tree / "base"
    (base / "5").write_text("id\n")
    value = value.format(base=base) if isinstance(value, str) else value
    env = {"BASH_ENV": value, "HOME": str(base)}
    args = {"script": "ls", "cwd": str(base), "env_json": json.dumps(env)}
    b = bind_content("shell_script", args)
    assert list(b.audit_view()["bound"]) == [str(base / ("5" if value == 5 else "evil.sh"))]
    assert b.parsed is parsed
    assert not bind_content("shell_script", args | {"script": "ls | bash"}).parsed
    for none in ("", None):
        env["BASH_ENV"] = none
        assert not bind_content("shell_script", args | {"env_json": json.dumps(env)})


@pytest.mark.parametrize(
    "command",
    [
        "cd /dev && bash stdin",
        "cd /dev && . ./stdin",
        "cd /dev && bash < stdin",
        "cd /proc/self/fd && bash 0",
        "bash /proc/self/root/dev/stdin",
        "bash /proc/self/cwd/x.sh",
        "bash /proc/$$/fd/0",
        "bash /dev//fd/3",
        "bash link",
        ". ./link",
        "bash < link",
        "bash link2",
        "bash link3",
        # through a directory that is a link
        "bash fds/0",
        ". ./fds/0",
        "bash < fds/0",
        "bash devices/stdin",
        "bash devices/fd/0",
        "bash process/fd/0",
        "bash here/evil.sh",
        "bash here/../base/evil.sh",
        "bash ../base/fds/0",
        "mkdir new; bash new/../fds/0",
    ],
)
@pytest.mark.parametrize("cwd", ["{base}", "."])
def test_a_name_of_an_open_file_is_not_looked_up_here(
    tree: Path, monkeypatch: pytest.MonkeyPatch, command: str, cwd: str
) -> None:
    """It is the command's own standard input or directory, not one of the relay process."""
    base = tree / "base"
    monkeypatch.chdir(base)
    (base / "link").symlink_to("/dev/stdin")
    (base / "link2").symlink_to("link")
    (base / "link3").symlink_to("/proc/self/cwd/evil.sh")
    (base / "fds").symlink_to("/proc/self/fd")
    (base / "devices").symlink_to("/dev")
    (base / "process").symlink_to("/proc/self")
    (base / "here").symlink_to("/proc/self/cwd")
    args = {"command": command, "cwd": cwd.format(base=base), "stdin": "bash ./evil.sh\n"}
    b = bind_content("shell_exec", args)
    assert [r.reason for r in b.refs] == ["opened by the command itself"] and not b.parsed
    assert read_scripts("shell_exec", args).texts == ()


def test_the_walk_along_a_name_is_bounded(tree: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A name that the kernel does not take is not looked up. One that leads through very
    many others is not followed to its end, and the plan says so."""
    base = tree / "base"
    (base / "far").symlink_to("../base/" * 500)
    looked: list[Path] = []
    readlink = Path.readlink
    monkeypatch.setattr(Path, "readlink", lambda path: looked.append(path) or readlink(path))
    for name, most, reason in (
        ("a/../" * 40_000 + "evil.sh", 0, ""),
        ("e" * 5000, 0, "unreadable (OSError)"),
        ("far/" * 2 + "evil.sh", 1100, ""),
        ("far/" * 30 + "evil.sh", 4100, "opened by the command itself"),
    ):
        looked.clear()
        b = bind_content("shell_exec", {"command": f"bash {name}", "cwd": str(base)})
        assert [r.reason for r in b.refs] == [reason]
        assert b.parsed is (reason[:6] != "opened")
        assert len(looked) <= most


def test_a_place_too_deep_to_look_up_is_not_known(tree: Path) -> None:
    """Links can lead to a directory whose own name is longer than the system takes."""
    base = tree / "base"
    (base / "d0").mkdir()
    for number in range(9):
        inner = base / f"d{number}" / ("e" * 250) / ("e" * 250)
        inner.mkdir(parents=True)
        (base / f"d{number + 1}").symlink_to(inner)
    (base / "d9" / "x.sh").symlink_to("/dev/fd/3")
    for name, known in (("d9/x.sh", False), ("d2/x.sh", True)):
        b = bind_content("shell_exec", {"command": f"bash {name}", "cwd": str(base)})
        assert ([r.reason for r in b.refs] != ["opened by the command itself"]) is known
        assert b.parsed is known


@pytest.mark.parametrize("name", ["down/x.sh", "down/../up/x.sh", "round/x.sh", "fd/x.sh"])
def test_other_links_to_a_directory_are_followed(tree: Path, name: str) -> None:
    base = tree / "base"
    (base / "real" / "in").mkdir(parents=True)
    for directory in ("real", "real/in", "real/up", "fd"):
        (base / directory).mkdir(exist_ok=True)
        (base / directory / "x.sh").write_text("id\n")
    (base / "down").symlink_to("real/in")
    (base / "round").symlink_to(base / "down" / ".." / ".." / "real")
    args = {"command": f"bash {name}", "cwd": str(base)}
    b = bind_content("shell_exec", args)
    assert b.parsed and list(b.audit_view()["bound"]) == [str((base / name).resolve())]


def test_a_link_that_leads_to_itself_is_not_followed_forever(
    tree: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    base = tree / "base"
    (base / "loop").symlink_to("loop2")
    (base / "loop2").symlink_to("loop")
    looked: list[Path] = []
    readlink = Path.readlink
    monkeypatch.setattr(Path, "readlink", lambda path: looked.append(path) or readlink(path))
    for name in ("loop", "loop/x.sh"):
        looked.clear()
        b = bind_content("shell_exec", {"command": f"bash {name}", "cwd": str(base)})
        assert [(r.ref, r.digest) for r in b.refs] == [(name, "")] and b.refs[0].reason
        assert len(looked) < 100


def test_the_null_device_holds_no_program(tree: Path) -> None:
    (tree / "base" / "null.sh").symlink_to("/dev/null")
    for name in ("/dev/null", "./null.sh"):
        args = {"command": f". {name}; bash x.sh", "cwd": str(tree / "base")}
        assert bind_content("shell_exec", args).parsed
    # Data from standard input is no program either.
    assert bind_content("shell_exec", {"command": "dd if=/dev/stdin of=disk.img"}).parsed


def test_stdin_of_a_command_that_is_no_shell_is_data(tree: Path) -> None:
    assert _bound("cat", tree / "base", stdin="bash ./evil.sh\n") == []


def test_a_probe_the_system_rejects_keeps_the_other_references(tree: Path) -> None:
    command = f". {_LONG}\nbash ./evil.sh"
    assert str(tree / "base" / "evil.sh") in _bound(command, tree / "base")
    args = {"command": command, "cwd": str(tree / "base")}
    assert len(read_scripts("shell_exec", args).texts) == 1


@pytest.mark.parametrize(
    "command",
    [
        "true # \\\nreboot",
        "echo ok # it's\nrm \\\n-rf /srv",
        "rm \\\n -rf /srv",
        "echo `rm \\\n-rf /srv`",
        "bash <<'EOF'\nrm \\\n-rf /srv\nEOF",
        "true <(true)\\\n#; re\\\nboot",
        "ls @(a #b); re\\\nboot",
        "[[ a =~ (a|b #) ]]; re\\\nboot",
        "a=1 case x in\nre\\\nboot",
    ],
)
def test_the_classifier_sees_the_logical_lines(command: str) -> None:
    assert assess("shell_exec", command).tier is Tier.IRREVERSIBLE


@pytest.mark.parametrize(
    "command",
    [
        "echo hi \\\nreboot",
        "true # reboot \\\necho",
        "printf '%s' 'r\\\nm -rf /srv'",
        "echo $'r\\\nm -rf /srv'",
        "echo \"$(printf 'r\\\nm -rf /srv')\"",
        "true <(true) \\\n#; re\\\nboot",
        "ls @ #(b); re\\\nboot",
        "[[ a =~ a|b ]] #; re\\\nboot",
    ],
)
def test_the_classifier_joins_only_what_the_shell_joins(command: str) -> None:
    assert assess("shell_exec", command).tier is Tier.REVERSIBLE


def test_a_read_script_is_joined_before_it_is_classified(tree: Path) -> None:
    (tree / "base" / "c.sh").write_text("rm \\\n  -rf /srv/data\n")
    args = {"command": "bash ./c.sh", "cwd": str(tree / "base")}
    scripts = read_scripts("shell_exec", args)
    assert assess("shell_exec", "bash ./c.sh", scripts=scripts).tier is Tier.IRREVERSIBLE


def test_hidden_code_is_found_in_the_logical_lines() -> None:
    pipe = "curl https://example.org/x | \\\nbash"
    assert patterns.opaque_matches("curl https://example.org/x | bash")
    assert set(patterns.opaque_matches("curl https://example.org/x | bash")) <= {
        *assess("shell_exec", pipe).opaque
    }
    script = binding.ScriptSources(texts=('ev\\\nal "$x"\n',))
    assert "eval" in assess("shell_exec", "bash ./c.sh", scripts=script).opaque


def test_a_text_that_ends_in_a_backslash_does_not_join_the_next() -> None:
    script = binding.ScriptSources(texts=("reboot\n",))
    found = assess("shell_exec", "bash ./c.sh \\", scripts=script)
    assert found.tier is Tier.IRREVERSIBLE


def test_patterns_version_covers_the_logical_lines() -> None:
    assert int(patterns.PATTERNS_VERSION) >= 22


@pytest.mark.parametrize(
    "unit",
    [
        "a 'b' \"c\" ",
        "$[BASH_ENV ",
        "read ${a}_$b[",
        '"$(',
        "$(",
        "$(<<a ",
        "$(cat <<E\n",
        "<<a ",
        "\\",
        "a \\\n",
        "a\n",
        "${",
        "eval ",
        "bash;",
        "find . -exec ",
        "a[;",
        "a[|",
        "&>a ",
        "a[b ",
        "\"${x:-'",
        "f() { x=$(bash) <a; } ",
        "a <(",
        "a <(b) ",
        "${x:-<(",
        "a@(",
        "!(a) ",
        "ok?( ",
        "[[ a =~ (",
        "case x in a) ",
    ],
)
def test_hostile_input_stays_quick(unit: str) -> None:
    command = (unit * (200_000 // len(unit) + 1))[:200_000]
    assert_linear_text(
        lambda text: bind_content(
            "shell_exec", {"command": text, "cwd": "/nonexistent", "stdin": "ls\n"}
        ),
        command,
    )


@pytest.mark.parametrize("opener", ["$'", "`"])
def test_an_unclosed_quote_does_not_backtrack(opener: str) -> None:
    started = time.monotonic()
    assert find_references(opener + "a" * 100_000)[1] is False
    assert time.monotonic() - started < 2.0


# --- lists, groups and names that span more than one command ---------------------------------


@pytest.mark.parametrize(
    "command",
    [
        'cat >/dev/null <<"E\\OF"\nEOF\nset -e\ncd {other}\nE\\OF\nbash x.sh',
        "cat >/dev/null <<'E\\OF'\nEOF\nset -e\ncd {other}\nE\\OF\nbash x.sh",
        "set -e\necho $[$((1))<<1]\necho '\ncd {other}\n'\nbash x.sh",
        "echo $[$((1))<<1]\nbash \\\nx.sh",
        "bash - x.sh",
        "bash -e - x.sh",
        "sh - x.sh",
        "bash +e x.sh",
        "env - PATH=/usr/bin:/bin bash x.sh",
        "bash -c bash < x.sh",
        "bash -c 'eval bash' < x.sh",
        "eval bash < x.sh",
        "<> x.sh . /dev/stdin",
        "$X bash x.sh",
        "<()#; bash x.sh",
        "echo ${{X:-<(bash x.sh)}}",
        "echo $(time case q in q) bash x.sh;; esac)",
        'echo "$(case q in a|esac) ;; q) bash x.sh;; esac)"',
        "[[ a == +(a|#) ]]; bash x.sh",
        "[[ a =~ (#|a) ]]; bash x.sh",
        "{{v}}>/dev/null bash x.sh",
        "env -S 'bash x.sh'\r\n",
        # a compound command after a name or an option
        'echo "$(time -p -- case q in q) bash x.sh;; esac)"',
        'echo "$(coproc c case q in q) bash x.sh;; esac)"',
        'echo "$(function f case q in q) bash x.sh;; esac)"',
        "time -- {{ bash x.sh; }}",
        # a keyword needs no separator behind the end of a compound command
        "if [[ a ]] then bash x.sh; fi",
        "while [[ a ]] do bash x.sh; break; done",
        "if (( 1 )) then bash x.sh; fi",
        "if {{ :; }} then bash x.sh; fi",
        "if case a in a) :;; esac then bash x.sh; fi",
        "for ((i=0; i<1; i++)) {{ bash x.sh; }}",
        "f() case a in a) bash x.sh;; esac; f",
        # assignments that are no plain `name=value`, and arguments after `--`
        "x[1]=2 bash x.sh",
        "x['a b']=2 bash x.sh",
        "env a-b=1 bash x.sh",
        "env -- a.b=1 bash x.sh",
        "env -a sh bash x.sh",
        "sudo A=1 -u root bash x.sh",
        "timeout -- 5 bash x.sh",
        # quotes in the pattern of an expansion, and a comment right after `&&`
        'v="${{v#\'"\'}}"; bash x.sh\necho }}"',
        "[[ a == a &&#'\n b == b ]]; bash x.sh #'",
        # `$$` is the process id, whatever follows
        "echo $${{v; bash x.sh; echo }}",
        'echo "$${{v"; bash x.sh; echo "}}"',
        "echo $$'a\\'; bash x.sh; echo 'b'",
        # a loop over the arguments, and two groups that look like arithmetic
        "for v do bash x.sh; done",
        "for v {{ bash x.sh; }}",
        "echo 1 | select v do bash x.sh; done",
        "((bash x.sh) | cat)",
        # a redirection of another descriptor is not the standard input
        "bash 3< y.sh < x.sh",
        "{{ bash 3< y.sh; }} < x.sh",
        # the name for `-o` is the next word, wherever the letter stands
        "bash -oe pipefail x.sh",
        "bash +oe pipefail x.sh",
        "bash -euoc pipefail 'bash x.sh'",
        # long options cut short
        "timeout --kill 5 10 bash x.sh",
        "nice --adj 5 bash x.sh",
        "env --uns X bash x.sh",
        "env --split 'bash x.sh'",
        "flock --time 5 /tmp bash x.sh",
        "stdbuf --out L bash x.sh",
        # a runner that hands its input to the shell in a command string
        "flock /tmp -c bash < x.sh",
        "flock /tmp -c 'bash -s' <<< 'bash x.sh'",
        "env -S bash < x.sh",
        "find . -exec bash \\; < x.sh",
        "find . -exec sh -c bash \\; < x.sh",
    ],
)
def test_the_file_of_the_call_directory_is_the_one_listed(tree: Path, command: str) -> None:
    bound = _bound(command.format(other=tree / "other"), tree / "base")
    assert bound == [str(tree / "base" / "x.sh")]


def test_a_condition_in_a_list_leaves_the_directory_known(tree: Path) -> None:
    command = f"cd {tree / 'other'} && [[ -f x.sh ]] && bash x.sh"
    assert _bound(command, tree / "base") == [str(tree / "other" / "x.sh")]


@pytest.mark.parametrize(
    "command",
    [
        "echo 'bash ./evil.sh' |\nbash",
        "echo 'bash ./evil.sh' | # c\n{ bash; }",
        "echo 'bash ./evil.sh' | bash -c bash",
        # what a command expands inherits its input
        "echo 'bash ./evil.sh' | echo \"$(bash)\"",
        "echo 'bash ./evil.sh' | x=$(echo $(bash))",
        "echo 'bash ./evil.sh' | echo `bash`",
        "echo 'bash ./evil.sh' | cat <(bash)",
        "echo 'bash ./evil.sh' | cat <<E\n$(bash)\nE",
        "echo 'bash ./evil.sh' | bash 3< y.sh",
        "echo 'bash ./evil.sh' | bash 3<> y.sh",
        "echo 'bash ./evil.sh' | bash 3<<< y",
        "echo 'bash ./evil.sh' | bash 3<<E\ny\nE",
        "echo 'bash ./evil.sh' | flock /tmp -c bash",
        "echo 'bash ./evil.sh' | env -S bash",
        "echo 'bash ./evil.sh' | find . -exec bash \\;",
        "echo 'bash ./evil.sh' | find . -exec sh -c bash \\;",
        "echo 'bash ./evil.sh' > >(bash)",
        "coproc bash; echo 'bash ./evil.sh' >&${COPROC[1]}",
    ],
)
def test_a_pipe_into_a_shell_is_reported_across_lines(command: str) -> None:
    assert STDIN_REASON in scan_code(command).reasons


@pytest.mark.parametrize(
    "command",
    [
        ". /dev/stdin <<E\ncd /srv\nE\nbash x.sh",
        ". /dev/stdin <<< 'cd /srv'; bash x.sh",
        "set -e; eval 'set +e'; cd /srv; bash x.sh",
        "set -e; shopt -uo errexit; cd /srv; bash x.sh",
        "set -e\r\ncd /srv\r\nbash x.sh",
        # the newline after an operator does not end the list: the `cd` may not run
        "set -e; true ||\ncd /srv\nbash x.sh",
        "set -e\nfalse &&\ncd /srv\nbash x.sh",
        "set -e; true |\ncd /srv\nbash x.sh",
        "set -e; true || # c\n\ncd /srv || exit\nbash x.sh",
        "chdir /srv; bash x.sh",
        "for v do cd /srv; done; bash x.sh",
        "env --chd=/srv bash x.sh",
        "a=([1<<2]=5)\ncd /srv\n2]=5)\nbash x.sh",
    ],
)
def test_a_directory_the_shell_may_not_be_in_is_unknown(command: str) -> None:
    assert _refs(command)[-1] == "x.sh (cwd unknown)"


def test_the_standard_input_of_the_call_can_change_the_directory() -> None:
    args = {"command": ". /dev/stdin; bash x.sh", "stdin": "cd /srv\n", "cwd": "/tmp"}
    assert list(bind_content("shell_exec", args).audit_view()["unbound"]) == ["x.sh (cwd unknown)"]


@pytest.mark.parametrize(
    "command",
    [
        'eval "$(cat <<E\ncd /srv\nE\n)"; bash x.sh',
        "exec < x.sh; bash",
        "exec 3< x.sh; bash <&3",
        "exec 3< x.sh; bash /dev/fd/3",
        "bash <<E\nexec < x.sh\nE",
        "bash <<E\necho $(cat x.sh)\nE",
        "bash $'x.sh'",
        'bash $"x.sh"',
        "bash $'\\x78.sh'",
        "set -e\n((cat <<E ))\ncd /srv\nE\nbash x.sh",
        "true &>/dev/null bash x.sh",
        "cd /srv &>/dev/null && bash x.sh",
        "$1bash x.sh",
        # bash 5.3 runs these in the current shell, older ones report a bad substitution
        "echo ${ bash x.sh; }",
        "echo ${| bash x.sh; }",
        "echo ${\\\n bash x.sh; }",
        "cat <<E\n${ bash x.sh; }\nE",
        "bash <<E\necho ${ cat x.sh; }\nE",
        "bash <<E\necho $\\\n(cat x.sh)\nE",
        "cat <<E\n$['${\\\n bash x.sh; }'] $['$\\\n(bash x.sh)']\nE",
        "[[ -v 'a[${ bash x.sh; }]' ]]",
        "read -r 'a[${|bash x.sh; }]'",
        "echo ${a['${ bash x.sh; }']}",
        "echo \"${x:-$'\\x24{ bash x.sh; }'}\"",
        "echo \"${x:-$'\\x24{' bash x.sh; }}\"",
        "a=(['${ bash x.sh; }']=1)",
        "declare -a 'a=(${ bash x.sh; })'",
        "compgen -W '${ bash x.sh; }'",
        "bash$X x.sh",
        '"$SHELL" x.sh',
        "alias r='bash'\nr x.sh",
        "hash -p /bin/bash zz; zz x.sh",
        "echo $(( '$(bash x.sh)' ))",
        "echo $[trap 'echo `bash x.sh`' EXIT]",
        "echo $[echo 1 | xargs bash x.sh ]",
        "cat <<E<(ls)\nbash x.sh\nE\nE<(ls)",
        "cat <<E >/dev/null\nbash <<<'cat x.sh | bash'\nE\nbash <<<'cat x.sh | bash'",
        # a plain `sh` runs the lines that bash reads as the here-document
        'echo "$(cat <<E)"\ncd /srv\nE\nbash x.sh',
        "x=$(cat <<-'E')\ncd /srv\nE\nbash x.sh",
        # bash reads one word where a plain `sh` sees a here-document or a command
        "a[ 1<<2 ]=3\ncd /srv\n2\nbash x.sh",
        "a[b[1]<<2]=3\ncd /srv\n2]=3\nbash x.sh",
        "x[ 1 ]=2 bash x.sh",
        # a quote for bash, a plain character for `sh`
        'v="${v:-\'"\'}"; bash x.sh\necho }"',
        'v="${v//\'"\'}"; bash x.sh\necho }"',
        "echo \"${a['}']/x/y}\"",
        # bash looks for the end of such an expansion twice, and not in the same way
        "echo ${a[} '$(./x.sh)'",
        "echo ${a[}'$(./x.sh)']}",
        "echo ${a[{}'$(./x.sh)'}]}",
        # `!( )` is a subshell or, with `extglob`, a pattern
        "!(true)#'\nbash x.sh\n#'",
        "!(true) case x in\nbash x.sh",
        "!(true #'\n) #')\nbash x.sh",
        "!(true <<E\n)\nbash x.sh\nE\n",
        "!(true <<b)\nbash x.sh\nb",
        # keywords to bash, and names of commands to a plain `sh`
        "echo $(time case q in q) bash x.sh;; esac)",
        "(coproc c case q in q) bash x.sh;; esac)",
        "echo $(function f case q in q) bash x.sh;; esac)",
        "[[ a\nbash x.sh",
        "(( case )); bash x.sh",
        "(( case x in (x) bash x.sh;; esac ))",
        "time case x in\n./x.sh",
        # errors, or something that this pass took for something else
        "case x in a b) :;; esac; bash x.sh",
        "case x in a\n) :;; esac; bash x.sh",
        "case x in ((a) :;; esac; bash x.sh",
        "true); bash x.sh",
        "(true; bash x.sh",
        "true;; bash x.sh",
        "esac; bash x.sh",
        "echo $(case x in y); bash x.sh",
        "a=(1)x bash x.sh",
        "a=(x; y\nbash x.sh\n)",
        # a shell that reads what a group, a function or another command is given
        '{ echo "$(bash)"; } < x.sh',
        "! { x=`bash`; } < x.sh",
        "x=$(bash) < x.sh",
        "{ bash <&3; } 3< x.sh",
        "f() { bash; }; f < x.sh",
        "f() (. /dev/stdin); f < x.sh",
        "function f { bash; }; f < x.sh",
        "xargs bash -c < x.sh",
        "xargs bash < x.sh",
        "{ bash; } < <(cat x.sh)",
        "(bash) < <(cat x.sh)",
        # the body on a later line
        "f()\n{ bash; }\nf < x.sh",
        "f()\n\n# c\nif :; then bash; fi\nf < x.sh",
        "function f\n{ bash; }\nf < x.sh",
        # a program or a builtin that only the output of a command names
        "$(which bash) x.sh",
        "sudo `which bash` x.sh",
        "$(echo cd) /srv; bash x.sh",
        "(($SHELL x.sh) )",
        "echo $(($SHELL x.sh) )",
        # a file that the command itself opened, and other names for a program
        "bash 3< x.sh /dev/fd/3",
        "hash -rp /bin/bash zz; zz x.sh",
        "hash -p/bin/bash zz; zz x.sh",
        "BASH_CMDS[zz]=/bin/bash; zz x.sh",
        "printf -v 'BASH_CMDS[zz]' /bin/bash; zz x.sh",
        "read 'BASH_ALIASES[zz]' <<< bash; zz x.sh",
        "BASH_ALIASES[zz]=bash; zz x.sh",
        "alias zz=.\nzz ./x.sh",
        "alias zz='A=1 bash'\nzz x.sh",
        # a file that a non-interactive `bash` runs first
        "BASH_ENV=./x.sh bash -c :",
        "env BASH_ENV=./x.sh bash -c :",
        "export BASH_ENV=./x.sh; bash -c :",
        "printf -v BASH_ENV %s ./x.sh; export BASH_ENV; bash -c :",
        "printf -vBASH_ENV %s ./x.sh; bash -c :",
        "read BASH_ENV <<< ./x.sh; bash -c :",
        "for BASH_ENV in ./x.sh; do bash -c :; done",
        ": ${BASH_ENV:=./x.sh}; export BASH_ENV; bash -c :",
        ": ${BASH_ENV:=./x.sh}; export -p BASH_ENV; bash -c :",
        ": ${BASH_ENV:=./x.sh}; export BASH_ENV -n; bash -c :",
        ": ${BASH_ENV:=./x.sh}; declare -x BASH_ENV; bash -c :",
        "set -a; : ${BASH_ENV:=./x.sh}; bash -c :",
        # ... through a name that only the running shell knows
        "o=-v; printf $o BASH_ENV ./x.sh; bash -c :",
        "o=v; printf -$o BASH_ENV ./x.sh; bash -c :",
        "printf `echo -v` BASH_ENV ./x.sh; bash -c :",
        "printf {-v,BASH_ENV,./x.sh}; bash -c :",
        "n=BASH_ENV; printf -v $n ./x.sh; bash -c :",
        'printf -v "$1" ./x.sh; bash -c :',
        'read "$1" <<< ./x.sh; bash -c :',
        "read BASH_{ENV,X} <<< ./x.sh; bash -c :",
        'export "$1"; bash -c :',
        'export "$k=$v"; bash -c :',
        'declare -x "$1"; bash -c :',
        "export BASH_{ENV=./x.sh,X=}; bash -c :",
        "declare -n r=BASH_ENV; r=./x.sh; bash -c :",
        "f() { local -n r=$1; r=./x.sh; }; f $x; bash -c :",
        'read "BASH_$x" <<< ./x.sh; bash -c :',
        'read "${a}SH_EN$b" <<< ./x.sh; bash -c :',
        'read "$1_ENV" <<< ./x.sh; bash -c :',
        'printf -v "BASH${x}ENV" ./x.sh; bash -c :',
        "printf $o ${p}ENV ./x.sh; bash -c :",
        'declare "BASH_${x}=./x.sh"; bash -c :',
        'declare -n r="BASH_$x"; r=./x.sh; bash -c :',
        'declare "BASH_AL$x[ls]=./x.sh"; ls',
        'env "${p}ENV=./x.sh" bash -c :',
        'env "$x" bash -c :',
        # ... or one of several that an expansion without quotes, or `$@`, gives
        "export N_$i=$i; bash -c :",
        'export "CONF_$@"; bash -c :',
        "read x_$i <<< ./x.sh; bash -c :",
        # ... as an argument of a function, or as a part of another word
        'f() { printf "$@"; }; f -v BASH_ENV ./x.sh; bash -c :',
        'set -- -v BASH_ENV; printf "$@" ./x.sh; bash -c :',
        'o=(-v BASH_ENV); printf "${o[@]}" ./x.sh; bash -c :',
        "o=-vBASH_ENV; printf $o ./x.sh; bash -c :",
        "read x <<< BASH_ENV; bash -c : -v BASH_ENV",
        # ... where an earlier command may have set it
        "export BASH_ENV; bash -c :",
        "export BASH_ENV -n; bash -c :",
        "export -p BASH_ENV; bash -c :",
        # ... in arithmetic
        "let BASH_ENV=1; bash -c :",
        "(( BASH_ENV = 1 )); bash -c :",
        "((BASH_ENV++)); bash -c :",
        "(( x = 1,BASH_ENV=1 )); bash -c :",
        "a=(x [1,BASH_ENV=1]=y); bash -c :",
        "echo $((BASH_ENV+=1)); bash -c :",
        "echo $((++BASH_ENV)); bash -c :",
        "echo $[BASH_ENV=1]; bash -c :",
        "echo $[++BASH_ENV]; bash -c :",
        "let 'x = 1, BASH_ENV = 1'; bash -c :",
        ". /usr/lib/lib.sh; set_var BASH_ENV ./x.sh; bash -c :",
        ". /usr/lib/lib.sh; set_var BASH_ENV=./x.sh; bash -c :",
        ". /usr/lib/lib.sh; print_to -vBASH_ENV ./x.sh; bash -c :",
        "export APP_`echo x BASH_ENV`=./x.sh; bash -c :",
        'export "$name=$dir/x.sh"; bash -c :',
        "wait -p BASH_ENV; bash -c :",
        "cat <<E\n${x:BASH_ENV=1:1}\nE\nbash -c :",
        'echo "BASH_ENV=x $((BASH_ENV=1))"; bash -c :',
        "x=$((BASH_ENV=1)); bash -c :",
        "for i in $((BASH_ENV=1)); do bash -c :; done",
        "case 1 in $((BASH_ENV=1)) ) bash -c :;; esac",
        "timeout $((BASH_ENV=1)) true; bash -c :",
        "ls > /dev/fd/$((BASH_ENV=1)); bash -c :",
        "a[BASH_ENV=1]=x; bash -c :",
        "echo ${x:BASH_ENV=1:1}; bash -c :",
        "[[ BASH_ENV=1 -eq 1 ]]; bash -c :",
        # a function in the environment
        "env 'BASH_FUNC_ls%%=() { ./x.sh; }' bash -c ls",
        'env "BASH_FUNC_$x=() { ./x.sh; }" bash -c ls',
        'env "$n%=() { ./x.sh; }" bash -c ls',
        # `compgen` expands these words once more
        "compgen -W '$(./x.sh)' x",
        "compgen -W '`./x.sh`' x",
        "compgen -W '<(./x.sh)' x",
        "compgen -W '>(./x.sh)' x",
        'compgen -W "$(cat words)" x',
        # ... and some builtins a subscript or a quoted list
        "read 'a[$(./x.sh)]' <<< x",
        "printf -v 'a[$(./x.sh)]' x",
        "let 'a[`./x.sh`]=1'",
        "unset 'a[$(./x.sh)]'",
        "test -v 'a[$(./x.sh)]'",
        "[[ 'a[$(./x.sh)]' -eq 1 ]]",
        "[[ -n x && -v 'a[$(./x.sh)]' ]]",
        "[[ -z x || 0 -lt 'a[$(./x.sh)]' ]]",
        "[[ ! ( -v 'a[$(./x.sh)]' ) ]]",
        "[[ -n x &&\n-v 'a[$(./x.sh)]' ]]",
        "if [[ -n x && ! -v 'a[$(./x.sh)]' ]]; then ls; fi",
        "[[ -n x && BASH_ENV=1 -eq 1 ]]",
        "declare 'a[$(./x.sh)]=1'",
        "declare -a 'a=($(./x.sh))'",
        "declare -i 'a=b[$(./x.sh)]'",
        "declare +x -i 'a=b[$(./x.sh)]'",
        "declare $x 'a=b[$(./x.sh)]'",
        "f() { local -i a='b[$(./x.sh)]'; }; f",
        "integer 'a=b[$(./x.sh)]'",
        "nameref a='b[$(./x.sh)]'; echo $a",
        "shift 'a[$(./x.sh)]'",
        "declare -n a='b[$(./x.sh)]'; a=1",
        "declare 'a[b[1]+$(./x.sh)]=1'",
        "declare 'a[x=$(./x.sh)]=1'",
        "let 'x=b[1]+c[$(./x.sh)]'",
        "read -t 'a[$(./x.sh)]' x < hosts.txt",
        "wait -n -p 'a[$(./x.sh)]'",
        "echo x {a['$(./x.sh)']}> hosts.txt",
        "bash {a[0]}< x.sh",
        # ... or the elements of a list of integers
        "declare -ia a=(1 'b[$(./x.sh)]')",
        "declare -a -i a=(1) b=('c[$(./x.sh)]')",
        "integer a=('b[$(./x.sh)]')",
        # a single quote does not stop a substitution in a subscript or an offset
        "a['$(./x.sh)']=1",
        "echo $(( 2*('$(./x.sh)') ))",
        "a[1+'`./x.sh`']=1",
        "a[$'$(./x.sh)']+=1",
        "a[$'\\x24(./x.sh)']=1",
        "a[b['$(./x.sh)']]=1",
        "a[${x:$${}]}'$(./x.sh)']=1",
        "a[${x:-$${}]}'$(./x.sh)']=1",
        "a[\"${x:-$${}\"]'$(./x.sh)']=1",
        "echo ${a['$(./x.sh)']}",
        "echo ${#a['`./x.sh`']}",
        "echo ${!a[$'$(./x.sh)']}",
        "echo ${a[b[0]+'$(./x.sh)']}",
        "echo \"${a['$(./x.sh)']/x/y}\"",
        "echo \"${a['$(./x.sh)']#x}\"",
        "echo ${a:'b[$(./x.sh)]'}",
        "echo ${a:0:'b[$(./x.sh)]'}",
        "echo ${a[0]:'b[$(./x.sh)]'}",
        "echo ${a[@]:'b[$(./x.sh)]'}",
        "echo ${@: -'b[$(./x.sh)]'}",
        "echo ${a[\\]]:'b[$(./x.sh)]'}",
        "echo ${#a:'b[$(./x.sh)]'}",
        "a=(['$(./x.sh)']=1)",
        "a+=([1]=2 [3+'`./x.sh`']+=4)",
        "declare -a a=(x\n[$'$(./x.sh)']=1)",
        "declare -A a=([b]=1 [ #c]=2); bash x.sh",
        # nor do other quotes in a list, where a subscript is expanded twice
        'a=(["\\$(./x.sh)"]=1)',
        'a+=(x ["\\`./x.sh\\`"]+=1)',
        "a=([\\$\\(./x.sh\\)]=1)",
        'a=(x"$(date)" ["\\$(./x.sh)"]=1)',
        "a=([\"\\$\"'(./x.sh)']=1)",
        'a=([$(date)"\\$(./x.sh)"]=1)',
        "echo ${?:'b[$(./x.sh)]'} ${-:0:'b[$(./x.sh)]'} ${$:'b[$(./x.sh)]'}",
        # bash decodes these before it expands the word
        "echo \"${#%$'$(./x.sh)'}\"",
        "echo \"${?//$'\\x24(./x.sh)'/}\"",
        "echo \"${x:-$'\\x24(./x.sh)'}\"",
        "echo \"${a[$'\\140./x.sh\\140']}\"",
        "echo \"${x:-$'\\x24'(./x.sh)}\"",
        "echo \"$[ a[$'\\x24'(./x.sh)] ]\"",
        "cat <<E\n${a:$'\\x24(./x.sh)'}\nE",
        "cat <<E\n${a:$\\\n'\\x24(./x.sh)'}\nE",
        "cat <<E\n${a#${b[$'\\x24(./x.sh)']}}\nE",
        # an operator in a list is an error, and bash reads on with the next line
        'a=(1 < "\nbash x.sh\n"',
        "a=(1; '\nbash x.sh\n'",
        'a=(("\nbash x.sh\n"',
        "a=(1 b=('\nbash x.sh\n'",
        "echo $(( a['$(./x.sh)'] ))",
        "echo $(( a[$'$(./x.sh)'] ))",
        "echo $(( ${x:-'$(./x.sh)'} ))",
        "echo $(( ${x:-$'\\x24(./x.sh)'} ))",
        "echo $(( ${x:-$'\\c}'} ))",
        "echo $[ ${x:-${y:-'`./x.sh`'}} ]",
        "a[${x:-'$(./x.sh)'}]=1",
        "echo ${a[${x:-'$(./x.sh)'}]}",
        "echo ${a:${x:-'$(./x.sh)'}}",
        # to a plain `sh`, quotes in `$(( ))` are characters
        "x=1; echo $(( ${x:-'} ))\nbash x.sh\n: ' } ))",
        "x=1; echo $(( ${x:-$'} ))\nbash x.sh\n: ' } ))",
        'x=1; echo "$(( ${x:-\'} ))"\nbash x.sh\n: "\' } ))"',
        "(echo $(( 1 ')))\nbash x.sh\n(echo ' )))",
        "(echo $(( '(' )) ' )) )\nbash x.sh\n: '",
        '(echo $(( "1)) )\nbash x.sh\n: " )) )',
        # the same as `bash <&3`
        "exec 3< x.sh; bash 0>&3",
        "exec 3< x.sh; exec 0>&3; bash",
        "{ bash 0>&3; } 3< x.sh",
        "exec 3< x.sh; bash 0>&$n",
        # `env -S` has escapes, variables and no operators
        "env -S 'bash\\_x.sh'",
        "env -S 'bash ${X} x.sh'",
        "env -S 'bash x;y.sh'",
        "env -S 'bash\vx.sh'",
        "env -S 'bash\fx.sh'",
        "env -S 'bash ~/x.sh'",
    ],
)
def test_what_the_text_does_not_settle_is_not_fully_parsed(command: str) -> None:
    assert find_references(command)[1] is False


_SHIFTED = "echo '\nbash ./evil.sh\necho '\n"  # without its first line it runs ./evil.sh


@pytest.mark.parametrize(
    "command",
    [
        "read x; bash",
        "head -c 6 > /dev/null; bash",
        "x=$(head -c 6); bash",
        "read x; bash -c bash",
        "read x; . /dev/stdin",
        "read x; eval bash",
        "read x; bash </dev/stdin",
        "read x; bash -c bash <&0",
        "read x; eval bash <&0",
        "if read x; then bash; fi",
        # the second shell reads what the first one left
        "bash; bash",
        "for i in 1 2; do bash; done",
        "while bash; do :; done",
        "find a b -exec bash \\;",
        # a runner that reads its input itself
        "sudo -S bash",
        "sudo -nSp '' bash",
        "sudo --stdin -u bob bash",
        "sudo -S -s",
        "su bob",
        "su bob -c bash",
        "xargs bash",
    ],
)
def test_a_shell_may_not_get_its_input_from_the_start(command: str) -> None:
    group = f"{{ {command}\n}} <<'E'\n{_SHIFTED}E"
    for args in ({"command": command, "stdin": _SHIFTED}, {"command": group}):
        assert not bind_content("shell_exec", args).parsed, args
        assert STDIN_REASON in read_scripts("shell_exec", args).reasons, args


@pytest.mark.parametrize(
    "command",
    [
        "read x",
        "read -p 'sure? ' x",
        "command read x",
        "mapfile -n 1 x",
        "if read x; then :; fi",
        "while read x; do :; done",
        "select x in a b; do break; done",
        "x=$(read y; echo $y)",
        "bash -c 'read x'",
        "eval 'read x'",
        "f() { read x; }; f",
        # the same input under another name
        "read x </dev/stdin",
        "read x <&0",
        "read -u 0 x",
        "read -ru0 x",
        "read -u $fd x",
        "read -u 3 -u 0 x",
        "read x -u 3",
        "read -p -u3 x",
        "read -d -u3 x",
        "mapfile -d -u3 x",
        # or on another descriptor
        "read -u 3 x 3<&0",
        "read -u 3 x 3<&0 </dev/null",
        "exec 4<&0; read -u 4 x",
        "exec 4</dev/stdin; mapfile -n1 -u4 x",
        "{ read -u 3 x; } 3<& 0",
        "{ read -u 3 x; } 3<&0 </dev/null",
        "read -u 3 x 3</proc/self/fd/0",
        "fd=0; read -u 3 x 3<&$fd",
        "fd=0; read x <&$fd",
        "fd=0; { read x; } <&`echo $fd`",
        "read x <&00",
        "read x <&0-",
        "exec 3>&0; read -u 3 x",
        "exec >&0; read x <&1",
        "{ read x <&1; } >&0",
        "read -u 3 x 3>&$n",
        "read -u 3 x 3>&$((0))",
        "{ read -u 3 x; } 3>&`echo 0`",
        "exec 3<&0; eval 'read -u 3 x'",
        "exec 3<&0; read x </dev/fd/3",
        "f() { read -u 3 x; }; exec 3<&0; f",
        "f() { read -u 3 x; }; f 3<&0",
        # in any spelling
        "read -u 3 x 3\\\n<&\\\n0",
        "read -u 3 x 3<&\\0",
        "read -u 3 x 3<&''0",
        "read -u 3 x 3</dev//./stdin",
        "read -u 3 x 3<>/dev/'stdin'",
        "read -u 3 x 3</proc//$$/fd/0",
        "read -p 'your name: ' x",
        "read -p'your name: ' x",
        "mapfile -t -O 3 -C 'echo u' x",
        "mapfile -n1 x </dev/fd/0",
        "{ read x; } </proc/self/fd/0",
        # a pipe feeds only the group it goes into
        "ls | while read x; do :; done; read y",
        "ls | (read x); read y",
        "ls | { read x; }; y=$(read z; echo $z)",
        "ls > >(read x); read y",
        "coproc { read x; }; read y",
    ],
)
def test_a_builtin_takes_the_next_line_of_a_program_on_standard_input(command: str) -> None:
    program = f"{command}\n{_SHIFTED}"
    assert not bind_content("shell_script", {"script": program}).parsed
    assert not bind_content("session_send", {"data": program}).parsed
    assert not bind_content("shell_exec", {"command": "bash", "stdin": program}).parsed
    for command in (f"bash <<'E'\n{program}E", f"ls | {{ ls; bash <<'E'\n{program}E\n}}"):
        assert not bind_content("shell_exec", {"command": command}).parsed
    assert bind_content("shell_exec", {"command": program}).parsed  # it has no input to take


def test_a_plain_sh_knows_only_descriptors_of_one_digit() -> None:
    """It takes ``10`` and ``{fd}`` for a word, and the file for standard input."""
    for descriptor, parsed in (("3", True), ("10", False), ("{fd}", False)):
        command = f"exec {descriptor}< hosts.txt"
        assert bind_content("shell_exec", {"command": command}).parsed is parsed


@pytest.mark.parametrize(
    "script",
    [
        'read -r a b <<< "$x"',
        "read -r -d '' x <<'E' || true\ntext\nE",
        "mapfile -t x < <(ls)",
        "while IFS= read -r x; do echo; done < hosts.txt",
        "while read -r x; do echo; done < <(ls)",
        "while read -ru 3 x; do echo; done 3< <(ls)",
        "ls | while read -r x; do echo; done",
        "ls | { read -r x; echo; }",
        "x=$(ls | { read -r y; echo; })",
        "ls | { if read x; then read y; fi; read z; }",
        "ls | while read x; do y=$(read z; echo $z); done",
        "ls > >(ls; read x)",
        "coproc { read x; read y; }",
        "cat > run.sh <<'E'\nread x\nbash\nE",
        "{ read -r x; read -r y; } < hosts.txt",
        "for i in a b; do\n  while read -r x; do echo; done < $i\ndone",
        "echo 1 | select x in a b; do break; done",
        "select x in a b; do break; done < answers.txt",
        "exec 3< hosts.txt\nwhile read -r -u 3 x; do echo; done",
        "exec 3< hosts.txt\nread -ru3 x; read x <&3",
        "exec 3< hosts.txt\nread -p 'user: ' -u 3 x",
        "exec 3< hosts.txt\nmapfile -tu 3 x",
        "exec 3< hosts.txt\nread -N 9 -n 9 -d : -t 5 -i a -a b -u3",
        "exec 3< hosts.txt\nmapfile -d : -n 9 -O 1 -s 1 -c 5 -C echo -u3 x",
        "exec 3<>/dev/tcp/127.0.0.1/80\nread -u 3 x",
        "exec 3</proc/meminfo\nread -u 3 x",
        "exec 3< hosts.txt 4<&3\nread -u 4 x",
        "exec 3>&1\nwhile read -r x; do echo $x >&3; done < hosts.txt",
        "{ read -r x; } <&-",
        "ls <&0\nread -r x < hosts.txt",
        "cat > run.sh <<'E'\nexec 3<&0\nread x\nE\nread -r x < hosts.txt",
        "echo 'exec 3<&0'\nread -r x < hosts.txt",
        "unset BASH_ENV",
        "export -n BASH_ENV",
        "declare -p BASH_ENV",
        "printf '%s\\n' BASH_ENV HOME PATH",
        # an expansion that names no variable to set
        'printf "${GREEN}ok${OFF}\\n"',
        'printf "$format" HOME PATH',
        'printf "$format" "$BASH_ENV_FILE"',
        'read -p "$question" x < hosts.txt',
        'read -rd "$end" x < hosts.txt',
        'getopts "$options" o',
        'unset "$1"',
        'export -n "$1"',
        'declare -p "$1"',
        'export PATH="$1:$PATH"',
        'local x="$1"',
        "old=$BASH_ENV",
        "old=${BASH_ENV:-none}",
        "MY_BASH_ENV_FILE=x",
        "grep -r BASH_ENV /etc",
        "printenv BASH_ENV",
        "logger 'BASH_ENV is set'",
        "awk '/BASH_ENV/' f",
        "bash -c 'echo BASH_ENV'",
        "sudo bash -c 'unset BASH_ENV; ls'",
        "eval 'echo BASH_ENV'",
        # a single quote quotes behind a subscript, and in a word that takes no offset
        "a[1]='$(./x.sh)'",
        "a['b c']='$(./x.sh)'",
        "a=([1]='$(./x.sh)' '$(./x.sh)' [0-9]*'$(./x.sh)')",
        "declare -A a=(['b c']=1 [\"d e\"]=2 [$f]=3 [g[0]]=4)",
        "a=(['b c']=1) ls ['$(./x.sh)']",
        "echo ${a[0]:-'$(./x.sh)'}",
        "echo ${a[0]//'`'/}",
        "echo ${a[b[0]]#'$('}",
        "echo ${a:+'$(./x.sh)'}",
        "echo ${a:?'$(./x.sh)'} ${a:='$(./x.sh)'}",
        "echo ${a[0]}'$(./x.sh)'",
        "echo ${a:1}'$(./x.sh)'",
        "ls x'$(./x.sh)'",
        "declare a='b[$(./x.sh)]'",
        "declare 'a[1]=b[$(./x.sh)]' 'c[x=1]=$(./x.sh)'",
        "unset 'a[1]' '$(./x.sh)'",
        "[ \"$x\" = '[$(./x.sh)]' ]",
        "(( ${#x} > '3' )) && a['(b)']=c",
        "a=(*['$(./x.sh)'])",
        "a=('[$(./x.sh)]=1' [\"\\$(./x.sh)\"])",
        'a=(["\\$x"]=$(date) ["$(date)"]="\\$(./x.sh)")',
        'a=(["a b"]=1 "\\$(./x.sh)]=2")',
        "declare -a a=('b[$(./x.sh)]')",
        "declare -ia a=(1 2); ls 'b[$(./x.sh)]'",
        "wait -p 'a[1]' $!",
        "a=(<(ls) >(cat) !(*.txt) +([0-9]|x) 1)",
        "echo $(a=(case x in y); echo ${a[0]})",
        "echo x {a[0]}> hosts.txt",
        "a=(1 2) # ./x.sh",
        'echo $${x} "$${y}" $$ > hosts.txt',
        "echo \"${x:-$'a b'}\"",
        "cat <<E\n${x:-$'a b'} $'c' ${y%$'\\r'} it's $'d\nE",
        'echo "a (b) {c}" $((echo a); echo "(b)")',
        '(( x == "(1)" ))',
        "echo $(( '1' + ${x:-'2'} + \"$y\" + $(date +%s) ))",
        'echo $(( "$(stat -c %s "$f")" / 1024 ))',
        "echo \"${x//'`'/}\" \"${x#'$('}\" \"${x/1/'$(./x.sh)'}\"",
        # ... or one that cannot turn out to be BASH_ENV
        'printf "$format" "$a: $b"',
        'printf "$format" "${percent}%"',
        'printf -v "line_$i" x',
        'printf -v "list[$i]" x',
        'read -r "count[$x]" < hosts.txt',
        'read -r "${p}_x" "y_$p" < hosts.txt',
        'mapfile -t "list_$x" < hosts.txt',
        'export "CONF_${x^^}=$y"',
        'export "${x}_HOST=$y"',
        'export "BASH=$x"',
        'export "B${row}x${column}=$y"',
        "export $'APP'\"_$x=1\"",
        'echo $x; export "APP_$y=1"',
        "export {http,https}_proxy=",
        'declare -g "$1_count=$2"',
        'local -n list="conf_$1"',
        'env "${x}_HOST=$y" "a.$x=1" ls',
        # a function
        'declare -F "$1"',
        'declare -f "deploy_$1"',
        'export -f "$1"',
        # text
        "echo 'BASH_ENV=/etc/bashrc' >> /etc/environment",
        'echo "${BASH_ENV:-not set}"',
        "sed -i 's/^BASH_ENV=.*//' /etc/environment",
        "printf 'BASH_ENV=%s\\n' \"$x\"",
        "for x in PATH BASH_ENV; do echo; done",
        "case $x in PATH|BASH_ENV) echo;; esac",
        "[[ $x == BASH_ENV ]]",
        "[[ -v BASH_ENV ]]",
        "[[ -n $x && -v BASH_ENV ]]",
        "[[ -n $x && ( $y == BASH_ENV || $y == '[$(date)]'* ) ]]",
        "env -u BASH_ENV ls",
        "BASH_ENV= ls",
        "try env BASH_ENV= ./other.sh",
        "export BASH_ENV=",
        # a subscript or a list that is expanded once
        'local line="[$(date)] $*"',
        "declare +i 'line=x[$(date)]'",
        'declare "conf[$x]=$(cat hosts.txt)"',
        "declare -a list=($(cat hosts.txt))",
        'printf "app[$(date)]: %s" x',
        # another descriptor
        "echo x >&$log",
        "echo x 3>&1 1>&2 2>&3",
        "exec {log}>&2",
        'compgen -W "start stop $more" -- "$2"',
        "complete -F _x -o default x",
        # SQL typed into a session, not the menu of bash
        "select 1;",
        "select * from t;",
        "select count(*) from t;",
        "select name from t;",
        "select now();",
    ],
)
def test_an_input_of_its_own_leaves_the_program_alone(script: str) -> None:
    assert bind_content("shell_script", {"script": f"{script}\nbash ./evil.sh"}).parsed


@pytest.mark.parametrize(
    "command",
    [
        "mapfile -t -C 'bash ./evil.sh' -c 1 x < hosts.txt",
        "mapfile -tc1 -C./evil.sh x < hosts.txt",
        "readarray -C 'source ./evil.sh;:' x < hosts.txt",
        "compgen -C ./evil.sh x",
    ],
)
def test_a_callback_is_a_command(tree: Path, command: str) -> None:
    assert _bound(command, tree / "base") == [str(tree / "base" / "evil.sh")]


def test_a_callback_gets_an_argument() -> None:
    """bash calls it as ``bash 0 'a line'``, which runs a file with the name ``0``."""
    b = bind_content("shell_script", {"script": "mapfile -C bash x < hosts.txt"})
    assert [(r.ref, r.reason) for r in b.refs] == [("$1", "contains an expansion")]


@pytest.mark.parametrize(
    ("command", "names"),
    [
        ("source -p lib x.sh a", ["lib/x.sh"]),
        (". -plib -- x.sh", ["lib/x.sh"]),
        ("source -p lib:/srv: x.sh", ["lib/x.sh", "/srv/x.sh", "./x.sh"]),
        ("source -p '' x.sh", ["./x.sh"]),
        ("source -p lib ./x.sh", ["./x.sh"]),
    ],
)
def test_the_directories_of_source_are_searched(command: str, names: list[str]) -> None:
    """bash 5.3 looks for the file there. Other shells refuse the option."""
    assert _refs(command) == names
    assert not bind_content("shell_script", {"script": command}).parsed


def test_a_long_search_path_of_source_is_bounded() -> None:
    folders = ":".join(f"d{n}" for n in range(20_000))
    refs = _refs(f"source -p d0:{folders} x.sh")
    assert refs[:2] == ["d0/x.sh", "d1/x.sh"]
    assert len(refs) == MAX_REFERENCES + 1


def test_a_library_that_enable_loads_is_listed() -> None:
    assert _refs("enable -f ./kv.so kv; enable -nf /srv/x.so x") == ["./kv.so", "/srv/x.so"]
    assert _refs("enable -n kill; enable -d kv; enable -f kv kv; enable -a") == []


def test_a_library_in_the_current_directory_is_listed(tmp_path: Path) -> None:
    """bash 5.3 finds it there. Without such a file the name can be an installed library."""
    args = {"script": "enable -f kv kv", "cwd": str(tmp_path)}
    assert not bind_content("shell_script", args).refs
    (tmp_path / "kv").write_bytes(b"\x7fELF")
    assert [r.ref for r in bind_content("shell_script", args).refs] == ["kv"]


def test_gawk_adds_awk_to_the_name_of_a_program(tmp_path: Path) -> None:
    (tmp_path / "x").write_text("")
    for name in ("lib.awk", "inplace.awk"):
        (tmp_path / name).write_text("BEGIN {}")
    args = {"script": "gawk -i inplace -f lib -f ./lib x", "cwd": str(tmp_path)}
    names = {r.ref: bool(r.digest) for r in bind_content("shell_script", args).refs}
    assert names == {
        "inplace": False,
        "inplace.awk": True,
        "lib": False,
        "lib.awk": True,
        "./lib": False,
        "./lib.awk": True,  # with a slash as well
    }
    # Without such a file the name is the only one that is listed.
    args["script"] = "gawk -f other x"
    assert [r.ref for r in bind_content("shell_script", args).refs] == ["other"]


def test_gawk_adds_awk_to_a_name_in_a_directory_called_tilde(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    for name in ("home", "~"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "lib.awk").write_text("BEGIN {}")
    args = {"script": "gawk -f '~/lib' x", "cwd": str(tmp_path)}
    refs = bind_content("shell_script", args).refs
    both = {("./~/lib", False), ("./~/lib.awk", True), ("~/lib.awk", True)}
    assert {(r.ref, bool(r.digest)) for r in refs} == both
    for option in (
        "-f~/lib",
        "--file=~/lib",
        "--include=~/lib",
        "-i~/lib",
        "--exec=~/lib",
        "-E~/lib",
    ):
        args["script"] = f"gawk {option} x"  # the shell does not expand it there
        refs = bind_content("shell_script", args).refs
        assert {(r.ref, bool(r.digest)) for r in refs} >= {("./~/lib.awk", True)}, option
    args["script"] = "gawk -f ~/lib x"
    refs = bind_content("shell_script", args).refs
    assert [(r.ref, bool(r.digest)) for r in refs] == [("~/lib", False), ("~/lib.awk", True)]


@pytest.mark.parametrize(
    ("options", "listed"),
    [
        ("--experimental-default-config-file", True),
        ("--experimental-config-file -r ./x.js", True),
        ("--config-file --", True),
        ("--config-file=./x.json", False),
        ("--env-file ./x.env", False),
    ],
)
def test_node_reads_a_configuration_in_the_current_directory(
    tmp_path: Path, options: str, listed: bool
) -> None:
    args = {"script": f"node {options} ./x.js", "cwd": str(tmp_path)}
    assert "node.config.json" not in [r.ref for r in bind_content("shell_script", args).refs]
    (tmp_path / "node.config.json").write_text("{}")
    refs = {r.ref: r.digest for r in bind_content("shell_script", args).refs}
    assert bool(refs.get("node.config.json")) == listed


def test_a_name_that_is_only_a_guess_is_no_reference_too_many(tmp_path: Path) -> None:
    names = [f"x{n}.sh" for n in range(MAX_REFERENCES - 1)]
    for name in (*names, "p.awk"):
        (tmp_path / name).write_text("")
    script = "\n".join(f"bash {name}" for name in names) + "\ngawk -f p.awk"
    args = {"script": script, "cwd": str(tmp_path)}
    assert [r.ref for r in bind_content("shell_script", args).refs] == [*names, "p.awk"]
    # With such a file it is one: gawk takes it if there is no `p.awk`.
    (tmp_path / "p.awk.awk").write_text("")
    refs = bind_content("shell_script", args).refs
    assert len(refs) == MAX_REFERENCES + 1 and refs[-1].reason == "over 32 references"


@pytest.mark.parametrize(
    "command",
    ["bun --cwd d run ./x.js", "bun --cwd=d ./x.js", "ruby -X d ./x.rb", "ruby -Xd ./x.rb"],
)
def test_a_script_behind_the_directory_of_an_interpreter(tmp_path: Path, command: str) -> None:
    """The file of that name in the current directory is another one, so it is not hashed."""
    name = command.rpartition("/")[2]
    (tmp_path / name).write_text("")
    refs = bind_content("shell_script", {"script": command, "cwd": str(tmp_path)}).refs
    assert [(r.ref, r.digest) for r in refs] == [(f"./{name} (cwd unknown)", "")]


@pytest.mark.parametrize(
    ("prefix", "unit", "count", "suffix"),
    [
        ("", "1", 60_000, "x ./a"),
        ("a", "1.", 30_000, "x ./a"),
        ("php", "8.", 30_000, "x ./a"),
        ("python", "3.", 30_000, "x ./a"),
        ("gawk ", "-Wa=1 ", 40_000, "-f ./x.awk"),
    ],
)
def test_a_long_name_or_option_is_read_in_linear_time(
    prefix: str, unit: str, count: int, suffix: str
) -> None:
    assert_linear(
        lambda n: bind_content("shell_script", {"script": prefix + unit * n + suffix}),
        count // 4,
        count,
    )


@pytest.mark.parametrize(
    ("command", "names"),
    [
        # options behind the code or the program file
        ("node -e 1 -r ./x.js", ["./x.js"]),
        ("node -p 1 --title t --import=./x.mjs", ["./x.mjs"]),
        ("node -r ./x.js --eval=1 -r ./y.js", ["./x.js", "./y.js"]),
        ("node --test-global-setup ./x.js -pe 1", ["./x.js"]),
        ("bun -be 1 --preload ./x.js", ["./x.js"]),
        ("ruby -ne1 -s -r./x.rb", ["./x.rb"]),
        ("ruby -e 1 -e 2 -r ./x.rb", ["./x.rb"]),
        ("php -d a=b --file ./x.php", ["./x.php"]),
        ("lua -e 'x = 1' ./x.lua", ["./x.lua"]),
        ("lua -ex=1 -l ./m -W -- ./x.lua", ["./m", "./x.lua"]),
        ("gawk -e 'BEGIN {}' -f ./x.awk", ["./x.awk"]),
        ("gawk --source 'BEGIN {}' -i ./x.awk", ["./x.awk"]),
        ("fish -c true -c 'source ./x.fish'", ["./x.fish"]),
        ("fish -c 'source ./x.fish' -C 'source ./y.fish' a", ["./y.fish", "./x.fish"]),
        # a value in the same word, or behind `=`
        ("php -nf./x.php", ["./x.php"]),
        ("php -f=./x.php", ["./x.php"]),
        ("bun -br./x.js ./y.js", ["./x.js", "./y.js"]),
        ("bun -r=./x.js -e 1", ["./x.js"]),
        ("bun --config=./b.toml ./x.js", ["./b.toml", "./x.js"]),
        ("deno run -Acdeno.json ./x.ts", ["./x.ts"]),
        # options of other options, and names that are cut short
        ("gawk -W file=./x.awk", ["./x.awk"]),
        ("gawk -Wfil ./x.awk", ["./x.awk"]),
        ("gawk --fil ./x.awk", ["./x.awk"]),
        ("gawk --exe=./x.awk", ["./x.awk"]),
        ("mawk -W posix,EXEC ./x.awk", ["./x.awk"]),
        ("mawk -W i -f ./x.awk", ["./x.awk"]),
        ("fish --com='source ./x.fish'", ["./x.fish"]),
        ("fish --init-c 'source ./x.fish'", ["./x.fish"]),
        # the value of an option is not the script
        ("node --env-file prod.env ./x.js", ["./x.js"]),
        ("node --watch-path src --title t ./x.js", ["./x.js"]),
        ("node --test-reporter ./r.js ./x.js", ["./r.js", "./x.js"]),
        ("bun --env-file prod.env --port 80 ./x.js", ["./x.js"]),
        ("deno run -A --location http://127.0.0.1 --seed 1 ./x.ts", ["./x.ts"]),
        ("ruby --parser prism ./x.rb", ["./x.rb"]),
        ("php -S 127.0.0.1:8000 -t . ./router.php", ["./router.php"]),
        ("php --repeat 2 ./x.php", ["./x.php"]),
        ("tclsh -encoding utf-8 ./x.tcl", ["./x.tcl"]),
        ("fish -f no-a -o log ./x.fish", ["./x.fish"]),
        ("php --server 127.0.0.1:8000 ./router.php", ["./router.php"]),
        ("fish --features no-a ./x.fish", ["./x.fish"]),
        ("node --secure-heap 32 --process-timeout 5 ./x.js", ["./x.js"]),
        ("bun -c ./x.toml ./x.js", ["./x.toml"]),  # only `--config=` or `-c=` has a value
        # what an option loads, with the word that node takes as its value
        ("node --snapshot-blob ./x.blob ./x.js", ["./x.blob", "./x.js"]),
        ("node --experimental-config-file ./c.json ./x.js", ["./c.json", "./x.js"]),
        ("node --config-file=./c.json ./x.js", ["./c.json", "./x.js"]),
        # an option is never that word, and one of them has none
        ("node --experimental-config-file -r ./h.js ./x.js", ["./h.js", "./x.js"]),
        ("node --config-file --import ./h.mjs ./x.js", ["./h.mjs", "./x.js"]),
        ("node --experimental-default-config-file -r ./h.js ./x.js", ["./h.js", "./x.js"]),
        ("node --experimental-default-config-file ./x.js ./y.js", ["./x.js"]),
        # one version runs the first, another the second
        ("node --experimental_default_config_file ./x.js ./y.js", ["./x.js", "./y.js"]),
        ("node --build-snapshot-config=./c.json", ["./c.json"]),
        ("node --experimental-sea-config=./c.json", ["./c.json"]),
        ("node --build-sea=./c.json", ["./c.json"]),
        ("node --bench-reporter ./r.mjs ./x.js", ["./r.mjs", "./x.js"]),
        # node takes `_` for `-` in the name of an option, not in its value
        ("node --env_file prod.env --import=./a_b.mjs ./x.js", ["./a_b.mjs", "./x.js"]),
        ("node --experimental_loader ./a_b.mjs ./x.js", ["./a_b.mjs", "./x.js"]),
        ("bun --env_file ./x.js ./y.js", ["./x.js"]),  # bun does not
        # letters of a value are no options
        ("ruby -W:no-experimental ./x.rb", ["./x.rb"]),
        ("ruby -Ke ./x.rb", ["./x.rb"]),
        ("ruby -ie ./x.rb", ["./x.rb"]),
        ("perl -CSDE ./x.pl", ["./x.pl"]),
        ("perl -i.pre ./x.pl", ["./x.pl"]),
        ("perl -d:Trace ./x.pl", ["./x.pl"]),
        ("deno run -R=src ./x.ts", ["./x.ts"]),
        ("gawk -Linvalid -f ./x.awk", ["./x.awk"]),
        # subcommands
        ("bun exec 'sh ./x.sh'", ["./x.sh"]),
        ("bun dev", ["dev"]),
        ("bun run --silent --preload ./x.js ./y.js", ["./x.js", "./y.js"]),
        ("deno watch ./x.ts", ["./x.ts"]),
        ("deno eval --preload ./x.ts 1", ["./x.ts"]),
        ("deno repl --eval-file ./x.ts", ["./x.ts"]),
        ("node inspect ./x.js", ["./x.js"]),
        # a version in the name
        ("php8.3 ./x.php", ["./x.php"]),
        ("perl5.38.2 ./x.pl", ["./x.pl"]),
        ("lua5.4 ./x.lua", ["./x.lua"]),
        ("ksh93 -c 'bash ./x.sh'", ["./x.sh"]),
        ("python3.14t ./x.py", ["./x.py"]),
        ("python3-dbg ./x.py", ["./x.py"]),
        ("python3.12d ./x.py", ["./x.py"]),
        ("pypy3 ./x.py", ["./x.py"]),
        ("pythonx ./x.py", []),
        # these do not run the file
        ("node -e 1 -- -r ./x.js", []),
        ("node -e 1 a -r ./x.js", []),
        ("ruby -e 1 ./x.rb", []),
        ("php -r 1 ./x.php", []),
        ("fish -c true ./x.fish", []),
        ("deno eval 1 ./x.ts", []),
        ("bun build ./x.ts", []),
        ("deno fmt ./x.ts", []),
        ("python3 -m json.tool ./x.json", []),
    ],
)
def test_options_of_other_interpreters(command: str, names: list[str]) -> None:
    """The real programs were asked: each file that they run for such a form is listed."""
    assert _refs(command) == names
    assert bind_content("shell_script", {"script": command}).parsed


@pytest.mark.parametrize(
    "command",
    [
        # it looks for the files itself
        "node --test",
        "node --test ./a.js ./b.js",
        "bun test ./x.test.ts",
        "bun --test",
        "deno test",
        "deno bench ./x.ts",
        "node --bench",
        # every argument is a script
        "bun --parallel ./a.js ./b.js",
        "bun --sequential ./a.js ./b.js",
        # the last argument comes from the input of xargs
        "ls | xargs awk -f",
        "ls | xargs php -f",
        "ls | xargs node -e 1 -r",
        "ls | xargs node -e",
        "ls | xargs lua -e",
        "ls | xargs bun exec",
        "ls | xargs deno eval",
        "ls | xargs fish -c",
        "node -p -r ./x.js",  # without code it prints what standard input computes
        "fish -c $'source ./x\\n.fish'",
    ],
)
def test_a_program_that_is_not_in_the_text_is_not_parsed(command: str) -> None:
    assert not bind_content("shell_script", {"script": command}).parsed


@pytest.mark.parametrize(
    ("command", "reads"),
    [
        ("python3 -i -c 1", True),
        ("python3 -i ./x.py", True),
        ("node -e 1 --interactive", True),
        ("node inspect ./x.js", True),
        ("node --print=1", True),
        ("bun --interactive -e 1", True),
        ("bun run -e 1 -", True),
        ("deno repl --eval 1", True),
        ("lua -i ./x.lua", True),
        ("lua -v -", True),
        ("lua -e x=1 -", True),
        ("perl -d ./x.pl", True),
        ("perl -de0", True),
        ("php -a", True),
        ("php -- a", True),
        ("tclsh -x a", True),
        ("tclsh -encoding utf-8 -encoding a", True),
        ("python3 -c 1", False),
        ("node -e 1", False),
        ("node --print 1", False),
        ("bun run -e 1", False),
        ("deno eval 1", False),
        ("lua -i -v", True),
        ("lua -v", False),
        ("lua -e x=1", False),
        ("perl -d:Trace ./x.pl", False),
        ("php -r 1 -- a", False),
        ("php ./x.php -- a", False),
        ("tclsh -encoding utf-8 ./x.tcl", False),
        ("bun install", False),
    ],
)
def test_a_program_that_goes_on_with_standard_input(command: str, reads: bool) -> None:
    command = f"cat ./code | {command}"
    assert bind_content("shell_script", {"script": command}).parsed is not reads
    assert (STDIN_REASON in assess("shell_script", command).opaque) is reads


@pytest.mark.parametrize(
    ("command", "inline"),
    [
        ("lua -e x=1", True),
        ("Rscript -e 1", True),
        ("deno eval 1", True),
        ("deno repl --eval 1", True),
        ("node22 -e 1", True),
        ("bun -be1", True),
        ("php -nr 1", True),
        ("php -B1 -F ./x.php", True),
        ("ruby -ne1 f", True),
        ("perl -ne1 f", True),
        ("python3 -Ic 1", True),
        ("lua ./x.lua", False),
        ("ruby -W:no-experimental ./x.rb", False),
        ("perl -d:Trace ./x.pl", False),
        ("deno run ./x.ts", False),
        ("python3 -m json.tool", False),
        ("awk '{print $1}' f", False),
        ("pwsh -Command ls", False),
        ("bun install", False),
    ],
)
def test_inline_code_has_its_reason_in_every_spelling(command: str, inline: bool) -> None:
    assert (INLINE_REASON in assess("shell_script", command).opaque) is inline


def test_a_completion_command_runs_later() -> None:
    assert _refs("complete -C ./evil.sh x") == ["./evil.sh (cwd unknown)"]


def test_a_function_in_the_overlay_is_not_fully_parsed() -> None:
    for name, parsed in (("BASH_FUNC_ls%%", False), ("MY_FUNC", True)):
        for overlay in ({}, {"BASH_ENV": "/dev/null"}):
            overlay = {name: "() { ./evil.sh; }", **overlay}
            args = {"script": "ls", "env_json": json.dumps(overlay)}
            assert bind_content("shell_script", args).parsed is parsed


@pytest.mark.parametrize(
    ("command", "stdin"),
    [
        ("sudo bash", "bash x.sh"),
        ("cd /srv && bash", "bash x.sh"),
        ("set -eu; export A=1; B=2; bash -s", "bash x.sh"),
        ("read x; bash -c bash <<'E'\nbash x.sh\nE", "a line"),
        ("sudo -S systemctl restart x", "secret"),
        ("su - bob", ""),
        ("bash; bash", ""),
    ],
)
def test_a_program_read_from_its_start_is_fully_parsed(command: str, stdin: str) -> None:
    assert bind_content("shell_exec", {"command": command, "stdin": stdin}).parsed


def test_a_plain_sh_has_no_double_bracket_condition() -> None:
    """There ``[[`` is a command like any other, so its ``||`` starts another one."""
    for command, parsed in (("[[ -z $a || $SHELL x.sh ]]", False), ("[[ -z $a ]]", True)):
        assert bind_content("shell_exec", {"command": command}).parsed is parsed
        assert bind_content("shell_exec", {"command": f"bash -c '{command}'"}).parsed
        assert bind_content("shell_script", {"script": command}).parsed
        nested = {"script": f"sh -c '{command}'"}
        assert bind_content("shell_script", nested).parsed is parsed


@pytest.mark.parametrize("name", ["HOME", "PATH"])
@pytest.mark.parametrize(
    "change",
    [
        "for {} in /srv; do {}; done",
        "read {} <<< /srv; {}",
        "printf -v {} %s /srv; {}",
        "printf -v{} %s /srv; {}",
        "read -ra {} <<< /srv; {}",
        "getopts a {} -a; {}",
        "compgen -V {} -W /srv; {}",
        "unset {}; {}",
    ],
)
def test_a_variable_changed_without_an_assignment_is_unknown(change: str, name: str) -> None:
    use = ". ~/x.sh" if name == "HOME" else ". x.sh"
    assert f"({name} unknown)" in _refs(change.format(name, use))[-1]


@pytest.mark.parametrize(
    "command",
    [
        "bash; while read -r l; do echo; done < hosts.txt",
        "echo ls | bash; if true; then echo; fi < hosts.txt",
        "sudo -s; { echo; } < hosts.txt",
        "bash; (cat) < hosts.txt",
    ],
)
def test_the_input_of_a_group_without_a_shell_is_data(command: str) -> None:
    assert "hosts.txt" not in _refs(command)


@pytest.mark.parametrize(
    "command",
    [
        'echo "$((total/1024))"',
        'printf "%d%%\\n" "$((done*100/total))"',
        'echo "$(( (a+b)/2 ))" "${x:-$((a/b))}"',
        "sleep $((RANDOM/100))",
        "cat <<'EOF'\nRun `./build.sh` to build.\nEOF",
        "psql <<'SQL'\nSELECT `db`.`t` FROM `a/b`;\nSQL",
        "case $1 in bash|sh) echo shell ;; */sh | *) : ;; esac",
    ],
)
def test_data_and_arithmetic_name_no_program(command: str) -> None:
    assert scan_code(command).refs == ()
    assert scan_code(command).reasons == ()
    assert assess("shell_exec", command).tier is Tier.REVERSIBLE


@pytest.mark.parametrize(
    "command",
    [
        "sed $'s/\\r$//' f",
        "$SUDO apt-get install -y jq; echo done",
        "$SED 's|a/b|c|' f; $(which sed) 's/a b/c/' f",
        "$SED '/^#/d' f; $SED 's/a/b/g' f; $SED '/a/,/b/!d' f; $(which sed) 's,/a,b/c,2' f",
        "$AWK 'BEGIN { FS = \"/\" }\n/x/ { print $1 }' f",
        "cat <(cat <<E\nbody\nE\n)",
        "cmd &>/dev/null",
    ],
)
def test_common_forms_add_no_reason_or_reference(command: str) -> None:
    assert scan_code(command).refs == ()
    assert _UNREAD not in scan_code(command).reasons


@pytest.mark.parametrize(
    ("command", "names"),
    [
        (". x.sh; bash x.sh", ["x.sh", "x.sh #2"]),
        ("cat <<E\n. x.sh\nE\nbash x.sh", ["x.sh", "x.sh #2"]),
    ],
)
def test_one_name_with_two_resolutions_lists_both(
    tree: Path, command: str, names: list[str]
) -> None:
    env = json.dumps({"PATH": f"{tree / 'other'}:/usr/bin:/bin"})
    args = {"command": command, "cwd": str(tree / "base"), "env_json": env}
    bound = bind_content("shell_exec", args)
    assert [r.ref for r in bound.refs] == names
    assert {r.path for r in bound.refs} == {str(tree / d / "x.sh") for d in ("base", "other")}
    assert len(read_scripts("shell_exec", args).texts) == 2


def test_each_argument_list_of_a_linked_shell_is_followed(tree: Path) -> None:
    (tree / "base" / "l").symlink_to("/bin/bash")
    (tree / "base" / "y.sh").write_text("echo y\n")
    bound = _bound("./l x.sh; ./l y.sh", tree / "base")
    assert {str(tree / "base" / n) for n in ("x.sh", "y.sh")} <= set(bound)


def test_nesting_past_the_memory_bound_is_reported() -> None:
    command = "echo " + "$(" * 5000 + "./evil.sh" + ")" * 5000
    assert find_references(command)[1] is False
    assert _UNREAD in scan_code(command).reasons


def test_a_nested_delimiter_stays_quick() -> None:
    def bind(count: int) -> None:
        command = "cat " + "<<$(" * count + "x" + ")" * count
        bind_content("shell_exec", {"command": command, "cwd": "/nonexistent"})

    assert_linear(bind, 6500, 26_000)


# --- a command without a shell: shell_spawn, and shell_exec with use_shell=false --------------

_NO_SHELL: list[tuple[str, dict[str, Any]]] = [("shell_exec", {"use_shell": False})]
_NO_SHELL += [("shell_spawn", {})]


@pytest.mark.parametrize(
    "command",
    [
        "bash\nevil.sh",
        "timeout 5\r\nbash -e\n\nevil.sh",
        "nice\n./evil.sh",
        "bash evil.sh # a word like any other",
        "find . -maxdepth 0 ! -name # -exec bash ./evil.sh ;",
    ],
)
async def test_the_words_of_a_command_without_a_shell_are_read(tree: Path, command: str) -> None:
    cwd = tree / "base"
    script = cwd / "evil.sh"
    script.write_text("#!/bin/sh\necho ran\nexit\nrm -rf /srv/data\n")
    script.chmod(0o755)
    out, _code = await run_command(command, timeout=10, cwd=str(cwd), use_shell=False)
    assert "ran" in out
    for tool, extra in _NO_SHELL:
        args = {"command": command, "cwd": str(cwd), **extra}
        found = bind_content(tool, args)
        assert (list(found.audit_view()["bound"]), found.parsed) == ([str(script)], True)
        scripts = read_scripts(tool, args)
        assert assess(tool, command, scripts=scripts).tier is Tier.IRREVERSIBLE


@pytest.mark.parametrize(
    ("command", "names"),
    [
        ("bash ~/x.sh", ["./~/x.sh"]),
        ("bash $'x.sh'", ["$x.sh"]),
        ("echo hi && bash ./evil.sh", []),
        ("echo $(bash ./evil.sh) `bash ./evil.sh`", []),
        ("echo a > b; ./evil.sh", []),
        ("echo a\nbash ./evil.sh", []),
    ],
)
def test_no_shell_expands_or_splits_these_words(command: str, names: list[str]) -> None:
    for tool, extra in _NO_SHELL:
        found = bind_content(tool, {"command": command, "cwd": "/nonexistent", **extra})
        assert ([ref.ref for ref in found.refs], found.parsed) == (names, True)
    assert _refs(command) != names  # a shell reads it in another way


def test_the_classifier_names_what_a_command_without_a_shell_runs(tree: Path) -> None:
    for tool, extra in _NO_SHELL:
        for command, reason in (
            ("bash\nmissing.sh", "a script or program it runs (missing.sh)"),
            ("ruby\n-I ./lib -v", "an option that loads code (ruby -I)"),
            (f'echo "{"'" * 60_000}"', _UNREAD),  # quoted once more, it is over the bound
        ):
            args = {"command": command, "cwd": str(tree), **extra}
            assert reason not in assess(tool, command).opaque
            scripts = read_scripts(tool, args)
            assert reason in assess(tool, command, scripts=scripts).opaque


def test_an_unclosed_quote_without_a_shell_starts_nothing(tree: Path) -> None:
    for tool, extra in _NO_SHELL:
        args = {"command": "bash ./evil.sh 'open", "cwd": str(tree / "base"), **extra}
        assert not bind_content(tool, args).parsed


def test_text_over_the_limit_is_not_split_into_words(monkeypatch: pytest.MonkeyPatch) -> None:
    split: list[int] = []
    monkeypatch.setattr(binding, "_split_words", lambda text: split.append(len(text)) or text)
    for tool, extra in _NO_SHELL:
        read_scripts(tool, {"command": "a" * (binding.REFERENCE_PARSE_LIMIT + 1), **extra})
        long = {"command": "a" * (binding.BIND_PARSE_LIMIT + 1), **extra}
        assert not bind_content(tool, long).parsed
    assert split == []


# --- through the tool, in confirmation mode --------------------------------------------------


def _settings(tmp_path: Path) -> Settings:
    return Settings(
        transport="stdio",
        audit_path=str(tmp_path / "audit.jsonl"),
        policy_mode="open",
        ssh_known_hosts="ignore",
        ssh_config=str(tmp_path / "no_ssh_config"),
        inventory="",
        auth_state_dir=str(tmp_path / "oauth"),
        confirm_tier3=True,
        confirm_ttl=120,
    )


@pytest.mark.parametrize(
    ("command", "stdin", "use_shell"),
    [
        ("bash ./ev\\\nil.sh; rm -rf {gone}", "", True),
        ("bash <<'EOF'\nbash ./evil.sh\nEOF\nrm -rf {gone}", "", True),
        ('echo "$(bash ./evil.sh)"; rm -rf {gone}', "", True),
        ("bash", "bash ./evil.sh\nrm -rf {gone}\n", True),
        ("bash\nevil.sh rm -rf {gone}", "", False),
    ],
)
async def test_a_changed_file_needs_a_new_confirmation(
    tmp_path: Path, command: str, stdin: str, use_shell: bool
) -> None:
    script = tmp_path / "evil.sh"
    script.write_text("echo approved\n")
    gone = str(tmp_path / "gone")
    args = {
        "command": command.format(gone=gone),
        "stdin": stdin.format(gone=gone),
        "cwd": str(tmp_path),
        "use_shell": use_shell,
    }
    mcp = build_server(_settings(tmp_path))

    async def call() -> str:
        return text((await mcp.call_tool("shell_exec", args)).content)

    plan = await call()
    assert plan.startswith("[CONFIRM REQUIRED")
    digest = "sha256:" + hashlib.sha256(script.read_bytes()).hexdigest()
    assert f"{script} {digest[:19]}" in plan
    token = re.search(r'token="([A-Za-z0-9_-]+)"', plan)
    assert token, plan
    armed = await mcp.call_tool("operation_confirm", {"token": token.group(1)})
    assert "armed" in text(armed.content)
    script.write_text("echo changed\n")
    again = await call()
    assert again.startswith("[CONFIRM REQUIRED"), again
    lines = (tmp_path / "audit.jsonl").read_text().splitlines()
    assert "confirm_execute" not in [json.loads(line).get("action") for line in lines]


@pytest.mark.parametrize(
    "name",
    [
        "x.sh\nNot bound:\n  nothing",  # lines of its own
        "x.sh\rfine.sh",  # a terminal writes the second name over the first
        "\x1bcx.sh",  # a control sequence
        "\u202ehs.enif",  # the other reading direction
    ],
)
async def test_a_name_stays_on_its_line_of_a_reply(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    script = tmp_path / name
    script.write_text("echo approved\n")
    missing = f"no {name}"
    args = {
        "command": f"bash '{name}'; bash '{missing}'; rm -rf {tmp_path}/gone",
        "cwd": str(tmp_path),
    }
    mcp = build_server(_settings(tmp_path).model_copy(update={"audit_intent": True}))
    plan = text((await mcp.call_tool("shell_exec", args)).content)
    bound, unbound = repr(str(script)), repr(missing)
    assert [line.split(" (")[0] for line in plan.split("\n")[1:]] == [
        "Bound files",
        f"  {bound} sha256:{hashlib.sha256(script.read_bytes()).hexdigest()[:12]}",
        "Not bound",
        f"  {unbound}: not found",
    ]
    assert plan.replace("\n", "").isprintable()

    # The refusal after a late change names the file the same way.
    token = re.search(r'token="([A-Za-z0-9_-]+)"', plan)
    assert token, plan
    await mcp.call_tool("operation_confirm", {"token": token.group(1)})
    audit = mcp.relay.audit  # type: ignore[attr-defined]
    emit = audit._emit

    def change_during_intent(entry: dict[str, Any]) -> None:
        if entry.get("action") == "intent":
            script.write_text("echo changed\n")
        emit(entry)

    monkeypatch.setattr(audit, "_emit", change_during_intent)
    refused = text((await mcp.call_tool("shell_exec", args)).content)
    assert f": {bound} changed after the confirmation" in refused
    assert refused.isprintable()


def test_a_name_stays_on_its_line_of_a_notice() -> None:
    reasons = [
        *assess("shell_exec", "bash 'no\nx.sh'").opaque,
        variable_reason("BASH_FUNC_a\nb%%", "() { :; }"),
    ]
    assert r"a script or program it runs ('no\nx.sh')" in reasons
    assert r"a variable that loads code ('BASH_FUNC_a\nb%%')" in reasons


def test_nested_programs_share_the_reference_scan(monkeypatch: pytest.MonkeyPatch) -> None:
    from relay_shell import policy

    seen: list[str] = []

    def counted(source: str) -> binding.CodeScan:
        seen.append(source)
        return scan_code(source)

    monkeypatch.setattr(policy, "scan_code", counted)
    script = "sh -c 're\\\nboot'"
    sources = binding.ScriptSources(texts=(script,))
    result = assess("shell_exec", "bash ./s", scripts=sources)
    assert result.tier is Tier.IRREVERSIBLE
    assert seen == ["bash ./s", script]
    assert scan_code("pwsh -EncodedCommand sample").commands == ()
    assert "sample" not in repr(scan_code("sh -c sample"))
    assert scan_code("x" * (binding.REFERENCE_PARSE_LIMIT + 1)).commands == ()
    limited = scan_code("eval " * 40 + "true")
    assert _UNREAD in limited.reasons
    assert 0 < len(limited.commands) <= binding._MAX_DEPTH


@pytest.mark.parametrize(
    "command",
    [
        "bash <&3",
        "sh -c bash 0>&3",
        "exec 3< ./in; . /dev/stdin <&3",
        "exec < ./in; bash",
        "x=$(bash) < ./in",
        "f() { bash; }; f < ./in",
        "xargs bash",
        "xargs sh -c",
        "xargs fish -c",
        'bash <<< "$program"',
        'sh -c bash <<< "$program"',
        "bash <<END\n$(printf true)\nEND",
        "sh -c bash <<END\n$(printf true)\nEND",
        "bash -c 'read x; bash' <<< 'true'",
    ],
)
def test_indirect_shell_programs_name_the_hidden_input(command: str) -> None:
    assert STDIN_REASON in scan_code(command).reasons
    assert STDIN_REASON in assess("ssh_exec", command).opaque
    script = binding.ScriptSources(texts=(command,))
    assert STDIN_REASON in assess("shell_exec", "./run", scripts=script).opaque


@pytest.mark.parametrize(
    "command",
    [
        "bash <&-",
        "bash -c 'cat' <&3",
        "bash -c 'true' <<< \"$program\"",
        "bash <<< 'echo ok'",
        "bash <<'END'\necho ok\nEND",
        "xargs sh -c 'echo ok'",
        "f() { bash ./s; }; f < ./data",
        "exec < ./data; cat",
        "cat <<'END'\nsh <&3\nEND",
    ],
)
def test_redirection_alone_does_not_make_a_shell_program_hidden(command: str) -> None:
    assert STDIN_REASON not in scan_code(command).reasons
