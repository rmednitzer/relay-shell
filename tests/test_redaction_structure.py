"""PATTERNS_VERSION 19: redaction never hides shell structure, and covers more shapes.

AU-1: the bare ``Authorization:`` value ran to the end of the line, and the other bare
values ran through ``>``, ``$(``, backticks and ``)``, so a command glued to a secret
vanished from the audit record and from the signed confirmation challenge.
CF-1: a quoted value or a fake key block could wrap a sub-command in a secret-shaped
span. AU-6: secret shapes that reached the record verbatim. Review R1-R3: a backslash in
a bare password, a quoted header value over 4096 characters, and literal data fields
(`env_json`) lexed as shell. A24-S14: a control key typed into a session ends a value, as
shell syntax does. A24-S15: a value is on the line of its keyword, and a continued line is
one line. A24-S16: the command behind an assignment or a redirect is not a value. Synthetic
secrets only.
"""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

import pytest

from helpers import assert_linear, assert_linear_text, audit_lines
from relay_shell import patterns
from relay_shell.config import Settings
from relay_shell.redaction import (
    SHELL_FIELDS,
    _scrub_str,
    redact,
    redact_args,
    redact_args_counted,
    redact_counted,
)
from relay_shell.server import _shell_fields, build_server

SECRET = "Zq7xK9pLm2Vb"
# Shell syntax a redacted span must never swallow (`$(` counts as `$` and `(`).
_SYNTAX = ";&|<>()`$\n\t"


def _syntax(text: str) -> Counter[str]:
    return Counter(c for c in text if c in _SYNTAX)


# --- AU-1: a command glued to a secret stays visible ---------------------------------


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        (
            "curl -sH Authorization:x http://127.0.0.1:9/;rm -rf /tmp/victim",
            "curl -sH Authorization:[REDACTED] http://127.0.0.1:9/;rm -rf /tmp/victim",
        ),
        (
            "curl -H Authorization:x http://h&&rm -rf /srv",
            "curl -H Authorization:[REDACTED] http://h&&rm -rf /srv",
        ),
        ("curl -H Authorization:x http://h|sh", "curl -H Authorization:[REDACTED] http://h|sh"),
        ("curl -H Authorization:x http://h&", "curl -H Authorization:[REDACTED] http://h&"),
        (
            "curl -H Authorization:x http://h>/etc/passwd",
            "curl -H Authorization:[REDACTED] http://h>/etc/passwd",
        ),
        (
            "curl -H Authorization:x$(rm -rf /srv)",
            "curl -H Authorization:[REDACTED]$(rm -rf /srv)",
        ),
        ("curl -H Authorization:x`rm -rf /srv`", "curl -H Authorization:[REDACTED]`rm -rf /srv`"),
        ("Authorization: x\trm -rf /srv", "Authorization: [REDACTED]\trm -rf /srv"),
        (
            "(curl -H Proxy-Authorization:x http://h)",
            "(curl -H Proxy-Authorization:[REDACTED] http://h)",
        ),
        (
            "curl -H Authorization:x -X DELETE https://api.example.com/db",
            "curl -H Authorization:[REDACTED] -X DELETE https://api.example.com/db",
        ),
        ("echo token=x>/etc/passwd", "echo token=[REDACTED]>/etc/passwd"),
        ("echo token=x$(rm -rf /srv)", "echo token=[REDACTED]$(rm -rf /srv)"),
        ("echo token=x`rm -rf /srv`", "echo token=[REDACTED]`rm -rf /srv`"),
        ("echo token=x)", "echo token=[REDACTED])"),
        ("echo token=x<in", "echo token=[REDACTED]<in"),
        ("cmd --password x>/etc/shadow", "cmd --password [REDACTED]>/etc/shadow"),
        ("mysql -pab$(id) db", "mysql -p[REDACTED]$(id) db"),
        ("curl http://u:p@h;ssh${IFS}root@box", "curl http://[REDACTED];ssh${IFS}root@box"),
        # The quote-closed value alternative is checked against the real quoting: the `;`
        # here is live (the quotes after it are an empty string), so the value ends there.
        ("echo DB_PASSWORD=ab;reboot;echo''", "echo DB_PASSWORD=[REDACTED];reboot;echo''"),
        # An apostrophe in a here-document body or a comment does not open a quote.
        (
            "cat <<EOF\nit's\nEOF\ntoken=x;reboot;echo'x'",
            "cat <<EOF\nit's\nEOF\ntoken=[REDACTED];reboot;echo'x'",
        ),
        (
            "# it's a comment\ntoken=x;reboot;echo'x'",
            "# it's a comment\ntoken=[REDACTED];reboot;echo'x'",
        ),
    ],
)
def test_a_glued_command_stays_visible(command: str, expected: str) -> None:
    assert redact(command) == expected


# --- CF-1: a secret-shaped span cannot wrap a sub-command ----------------------------


def test_a_fake_key_block_does_not_hide_the_commands_inside_it() -> None:
    command = (
        "echo -----BEGIN PRIVATE KEY----- ; touch T/PWNED ; rm -rf T/cache ; "
        "echo -----END PRIVATE KEY-----"
    )
    out = redact(command)
    assert "touch T/PWNED ; rm -rf T/cache ; echo -----END PRIVATE KEY-----" in out


def test_a_substitution_in_a_quoted_secret_is_shown() -> None:
    command = 'echo --password "$(touch T/PWNED; rm -rf T/cache)"'
    assert redact(command) == command
    # A literal before the substitution is still a secret; the substitution stays.
    assert (
        redact('echo --password "ab$(touch T/PWNED)"')
        == 'echo --password "[REDACTED]$(touch T/PWNED)"'
    )
    assert redact('curl -H "Authorization: Bearer $(cat t)" h') == (
        'curl -H "Authorization: [REDACTED]$(cat t)" h'
    )
    assert redact('mysql -p"$(cat pw)" db') == 'mysql -p"$(cat pw)" db'


@pytest.mark.parametrize(
    "command",
    ["${ reboot; }", "${\treboot; }", "${\nreboot\n}", "${| reboot; }", "${ echo } a; reboot; }"],
)
def test_a_command_in_braces_is_shown(command: str) -> None:
    # bash 5.3 runs `${ command; }`, also in double quotes.
    for field in ("command", "script", "data", "line", ""):
        for text in (
            f'token="{command}" ls',
            f'curl -H "Authorization: Bearer {command}" h',
            f'mysql -p"{command}" db',
            f"PASSWORD=x{command} ls",
            f"cat <<E\ntoken='{command}'\nE",
        ):
            assert command in redact(text, field=field)


@pytest.mark.parametrize("opening", ["$\\\n{ ", "${\\\n ", "$\\\n{\\\n|"])
def test_a_line_can_end_in_the_start_of_a_command(opening: str) -> None:
    for field in ("command", "script", "data", "line", ""):
        assert " reboot; }" in redact(f'curl --password "{opening} reboot; }}" h', field=field)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ('token="${x:-a;b c}" ls', 'token="[REDACTED]" ls'),
        ('token="a${x}b;c" ls', 'token="[REDACTED]" ls'),
        ("token='a${ x; }b' ls", "token='[REDACTED]' ls"),
        ('token="a\\${ x; }b" ls', 'token="[REDACTED]" ls'),
        # The end of the command is certain behind plain words and strings.
        ('x=${ date; }; token="a;b" ls', 'x=${ date; }; token="[REDACTED]" ls'),
        ('x="${ date; }"; token="a;b" ls', 'x="${ date; }"; token="[REDACTED]" ls'),
        ('x="${ date\n}"; token="a;b" ls', 'x="${ date\n}"; token="[REDACTED]" ls'),
        ('x="${| a=1; }"; token="a;b" ls', 'x="${| a=1; }"; token="[REDACTED]" ls'),
        (
            'x="${ ls "$d" ${e} \'f g\' | wc -l; }"; token="a;b" ls',
            'x="${ ls "$d" ${e} \'f g\' | wc -l; }"; token="[REDACTED]" ls',
        ),
        ('x="${ a=1; token="a;b" ls; }"; ls', 'x="${ a=1; token="[REDACTED]" ls; }"; ls'),
        ('x="${ date; } token=a;b"; ls', 'x="${ date; } token=[REDACTED]"; ls'),
        (
            'v="${ cat v; }"\ncurl -H "X-Api-Key: ab" h',
            'v="${ cat v; }"\ncurl -H "X-Api-Key: [REDACTED]" h',
        ),
        (
            'echo "v ${ cat v; }"\ncurl -H "Authorization: token ab" h',
            'echo "v ${ cat v; }"\ncurl -H "Authorization: [REDACTED]" h',
        ),
        (
            'x="${ date; }"; curl -d \'{"password": "a b"}\' h',
            'x="${ date; }"; curl -d \'{"password": "[REDACTED]"}\' h',
        ),
        (
            'x="${ echo Authorization: Basic ab; reboot; }"; ls',
            'x="${ echo Authorization: [REDACTED]; reboot; }"; ls',
        ),
        # In any other case shells differ, or only a parser finds it. No quote behind the start
        # counts then, so a value ends at the first operator or blank.
        ('x=${ a="}"; }; token="a;b" ls', 'x=${ a="}"; }; token="[REDACTED];b" ls'),
        ('x=${ date # now\n}; token="a;b" ls', 'x=${ date # now\n}; token="[REDACTED];b" ls'),
        ('x=${ cat <<E\nE\n}; token="a;b" ls', 'x=${ cat <<E\nE\n}; token="[REDACTED];b" ls'),
        ('x="${ a=(b\n}); }"; token="a;b" ls', 'x="${ a=(b\n}); }"; token="[REDACTED];b" ls'),
        ('x="${ a; #;}\n}"; token="a;b" ls', 'x="${ a; #;}\n}"; token="[REDACTED];b" ls'),
        ('x="${ a \\;}; }"; token="a;b" ls', 'x="${ a \\;}; }"; token="[REDACTED];b" ls'),
        ('x="${ a \'}\' ;}"; token="a;b" ls', 'x="${ a \'}\' ;}"; token="[REDACTED];b" ls'),
        ('x="${ a \'$b\' ;}"; token="a;b" ls', 'x="${ a \'$b\' ;}"; token="[REDACTED];b" ls'),
        ('x="${ a \'"\' ;}"; token="a;b" ls', 'x="${ a \'"\' ;}"; token="[REDACTED];b" ls'),
        ('x="${ echo } a; }"; token="a;b" ls', 'x="${ echo } a; }"; token="[REDACTED];b" ls'),
        ('x="${ ls }"; token="a;b" ls', 'x="${ ls }"; token="[REDACTED];b" ls'),
        (
            'x="${ cat "$(f)"; }"; token="a;b" ls',
            'x="${ cat "$(f)"; }"; token="[REDACTED];b" ls',
        ),
        (
            'x="${ case a in\n}) b;; esac; }"; token="a;b" ls',
            'x="${ case a in\n}) b;; esac; }"; token="[REDACTED];b" ls',
        ),
        # `$$` is the process ID, and no command starts with its second character.
        ('token="a$${ home }b;c" ls', 'token="[REDACTED]" ls'),
        # Outside `${...}` a `<(` in quotes is only text.
        ('token="a<(b);c" ls', 'token="[REDACTED]" ls'),
    ],
)
def test_a_secret_near_braces_is_masked(text: str, expected: str) -> None:
    for field in ("command", "script", "data", "line", ""):
        assert redact(text, field=field) == expected


@pytest.mark.parametrize(
    "command",
    ["$$${ reboot; }", "$\\\n$${ reboot; }", "$$\\\n${ reboot; }", "$$$(reboot)", "$$`reboot`"],
)
def test_a_command_behind_the_process_id_is_shown(command: str) -> None:
    for field in ("command", "script", "data", "line", ""):
        for text in (f'token="{command}" ls', f'curl -H "X-Api-Key: {command}" h'):
            shown = redact(text, field=field)
            assert "reboot" in shown and shown.endswith(text[text.index("reboot") :])


@pytest.mark.parametrize("value", ["$$(b) token:", "${ date -u; } token:", "${ date; } $$ token:"])
def test_the_word_behind_a_quoted_keyword_is_shown(value: str) -> None:
    for field in ("command", "script", "data", "line", ""):
        assert redact(f'A="{value}" reboot', field=field) == f'A="{value}" reboot'


@pytest.mark.parametrize("start", ["$$(", "$$$$(", "$$\\\n(", "$\\\n$(", "$$`"])
def test_a_command_in_a_makefile_is_shown(start: str) -> None:
    # `make` passes `$$(` on as `$(`, and its shell runs that.
    end = "`" if start[-1] == "`" else ")"
    for value in ('PASSWORD="', 'curl -H "Authorization: Bearer ', 'mysql -p"'):
        text = f'run:\n\t{value}{start}reboot{end}" ls\n'
        for field in ("command", "script", "stdin", "data", "line", ""):
            assert redact(text, field=field).endswith(f'{start[-1]}reboot{end}" ls\n')


@pytest.mark.parametrize(
    "braces",
    [
        "${ #}",
        "${| a; #}",
        "${x:-${ #}}",
        "${ a ${x} #}",
        "${ a ${ b; } #}",
        "${ a '}' #}",
        '${ a "}" #}',
        "${ a \\} #}",
    ],
)
def test_an_older_shell_ends_the_braces_early(braces: str) -> None:
    # It knows no command there, so it reads no comment and goes on behind the first `}`.
    text = f'false && x={braces}; TOKEN="$(reboot)"'
    for field in ("command", "script", "data", "line", ""):
        assert redact(text, field=field) == text


@pytest.mark.parametrize(
    "text",
    [
        # A quote in `"${...}"` is a character there, or opens a string of its own.
        """v="${v#'"'}"; grep '^TOKEN=' f; reboot; echo 'ok'""",
        '''v="${v%"'"}"; echo 'TOKEN='; reboot; echo "'"''',
        """v="$\\\n{v#'"'}"; grep '^TOKEN=' f; reboot; echo 'ok'""",
        """v="${v#$(echo })'"'}"; grep '^TOKEN=' f; reboot; echo 'ok'""",
        """echo "${x:-'"'}"TOKEN=' }"; reboot; echo 'x'""",
        # bash runs a process substitution in it.
        'x=a; TOKEN="${x#<(reboot)}"',
        'x=a; curl -H "X-Api-Key: ${x/a/>(reboot)}" h',
        'x=a; echo --password "${x#<\\\n(reboot)}"',
        # Two lines can be one.
        'echo --password "$\\\n(reboot)"',
        # The `#` starts no comment.
        "echo ${x:- #} 'token='; reboot; echo 'x'",
        "[[ x =~ ^($|#) ]] || echo 'TOKEN='; reboot; echo 'x'",
        "((a # b && `>token: reboot`))",
        "((a # `>token: reboot`\n))",
        "(\\\n(a # `>token: reboot`\n))",
        ": $((1) # `>token: reboot`\n))",
        "cat <(true)#'token='; reboot; echo 'y'",
        "cat <\\\n(true)#'token='; reboot; echo 'y'",
        "echo $(true)\\\n#'token='; reboot; echo 'y'",
        "a=(1)\\\n#'token='; reboot; echo 'y'",
        "a=(1)#'token='; reboot; echo 'y'",
        "echo @(a)#'token='; reboot; echo 'y'",
        # The parenthesis does not end the substitution.
        """echo "$(echo ${x%)} 'token='; reboot; echo 'x')\"""",
        """x="$(case a in a) echo 'token='; reboot; echo 'z';; esac)\"""",
        """echo "$(ca\\\nse a in a) echo 'token='; reboot; echo 'z';; esac)\"""",
        "a=($(case a in a) echo x;; esac) )#'\nTOKEN='; reboot",
        # A quote in arithmetic may be none.
        """((1 ' )); echo 'token='; reboot; echo "'\"""",
        """((1 ' )); echo 'token='; reboot; echo 'x'""",
        """((1 $' )); echo 'token='; reboot; echo "'\"""",
        """((1 $' )); echo ' )) '; echo 'token='; reboot; echo 'x'""",
        """(( (1 ' ) )); echo 'token='; reboot; echo "'\"""",
        """((1 " )); echo Cookie: a=b; reboot; echo " ))\"""",
        # A here-document starts behind the substitution that was open at the end of its line.
        'cat <<E; x=$(true\nE\n)\n"\nE\n: "; PASSWORD="; reboot\n',
        'cat <<E; x="$(true\nE\n)"\n"\nE\n: "; mysql -p"; reboot; : ""\n',
        'cat <<E; x=$((1\nE\n))\n"\nE\n: "; PASSWORD="; reboot\n',
        'cat <<E; cat <(true\nE\n)\n"\nE\n: "; PASSWORD="; reboot\n',
        'cat <<E; x=${y-true\nE\n}\n"\nE\n: "; PASSWORD="; reboot\n',
        'cat <<E; x=$(case a in a) true\nE\n;; esac)\n"\nE\n: "; PASSWORD="; reboot',
        # Or none starts, because it is a shift. A plain `sh` finds one in the last two.
        '((x = 1<<2))\necho "\n2\nPASSWORD="; reboot\n',
        'for ((i=1<<2; i<1; i++)); do :; done\necho "\n2\nPASSWORD="; reboot\n',
        'a[1<<2]=1\necho "\n2]=1\nPASSWORD="; reboot\n',
        'a_[1<<2]=1\necho "\n2]=1\nPASSWORD="; reboot\n',
        'a[1][1<<2]=1\necho "\n2]=1\nPASSWORD="; reboot\n',
        'a\\\n[1<<2]=1\necho "\n2]=1\nPASSWORD="; reboot\n',
        ': $[1<<2]\necho "\n2]\nPASSWORD="; reboot\n',
        'a[1 +\n1<<2]=1\necho "\n2]=1\nPASSWORD="; reboot\n',
        'a[b[1]<<2]=1\necho "\n2]=1\nPASSWORD="; reboot\n',
        'a[${b[0]}<<2]=1\necho "\n2]=1\nPASSWORD="; reboot\n',
        "((x=1<<2))\nTOKEN='$(reboot)'\n",
        "a[1<<2]=1\nTOKEN='$(reboot)'\n",
        "[ 1 <<2 ]\nTOKEN='$(reboot)'\n",
        # Its end can be a part of a longer line.
        'cat <<E\na\\\nE\n"\nE\n: "\nPASSWORD="; reboot\n',
        'cat <<-E\na\\\n\tE\n"\nE\n: "\nPASSWORD="; reboot\n',
        'cat <<EOF\nEO\\\nF\necho "\nEOF\nPASSWORD="; reboot\n',
        'cat <<EOF\nE\\\nO\\\nF\necho "\nEOF\nPASSWORD="; reboot\n',
        # A plain `sh` reads a command in it first, and the end of the document can be in that.
        'cat <<E\n$(true\nE\n)\n"\nE\n: "\nPASSWORD="; reboot\n',
        'cat <<E\n$\\\n(true\nE\n)\n"\nE\n: "\nPASSWORD="; reboot\n',
        'cat <<E\n\\\\$(true\nE\n)\n"\nE\n: "\nPASSWORD="; reboot\n',
        'cat <<E\n$((1 + $(echo 1\nE\n)))\n"\nE\n: "\nPASSWORD="; reboot\n',
        'cat <<E\n$(echo \')\'\nE\n)\n"\nE\n: "\nPASSWORD="; reboot\n',
        'cat <<E\n$(true # )\nE\n)\n"\nE\n: "\nPASSWORD="; reboot\n',
        'cat <<E\n$(echo $(true)\nE\n)\n"\nE\n: "\nPASSWORD="; reboot\n',
        'cat <<E\n$(cat <<F\n)\nF\nE\n)\n"\nE\n: "\nPASSWORD="; reboot\n',
        'cat <<E\n$(case a in a) true\nE\n;; esac)\n"\nE\n: "\nPASSWORD="; reboot\n',
        'cat <<E\n$(ca\\\nse a in a) true\nE\n;; esac)\n"\nE\n: "\nPASSWORD="; reboot\n',
        'cat <<E\n$(echo ")"\nE\n)\n"\nE\n: "\nPASSWORD="; reboot\n',
        'cat <<E\n$(echo "\\")"\nE\n)\n"\nE\n: "\nPASSWORD="; reboot\n',
        'cat <<E\n$(echo "$(true)\nE\n")\nE\n: "\nPASSWORD="; reboot\n',
        'cat <<E\n$(echo "$(echo ")"\nE\n)")\nE\n: "\nPASSWORD="; reboot\n',
        "cat <<E\n$(echo ${x#'}'} ')'\nE\n)\n\"\nE\n: \"\nPASSWORD=\"; reboot\n",
        'cat <<E\n$(echo ${x#"}"} ")"\nE\n)\n"\nE\n: "\nPASSWORD="; reboot\n',
        'cat <<E\n$(echo \\)\nE\n)\n"\nE\n: "\nPASSWORD="; reboot\n',
        'cat <<E\n$( (true)\nE\n)\n"\nE\n: "\nPASSWORD="; reboot\n',
        'cat <<E\n$(echo ${x%)}\nE\n)\n"\nE\n: "\nPASSWORD="; reboot\n',
        'cat <<E\n$(echo `true # )`\nE\n)\n"\nE\n: "\nPASSWORD="; reboot\n',
        'cat <<E\n$(cat <\\\n<F\n)\nF\nE\n)\n"\nE\n: "\nPASSWORD="; reboot\n',
        'cat <<E\n${x:-\'$(true\nE\n)\'}\n"\nE\n: "\nPASSWORD="; reboot\n',
        'false && cat <<E\n$(echo ${x:})\nE\n})\n"\nE\n: "\nPASSWORD="; reboot\n',
        # In front of that one is the process ID, a pattern with a string, or arithmetic.
        "cat <<E\n$$('$(echo ')\nE\n')\n\"\nE\n: \"\nPASSWORD=\"; reboot\n",
        "cat <<E\n${x#'}$('}$(echo ')\nE\n')\n\"\nE\n: \"\nPASSWORD=\"; reboot\n",
        "false && cat <<E\n$((1 ' ))$(echo ' ))\nE\n')\n\"\nE\n: \"\nPASSWORD=\"; reboot\n",
        # busybox knows this string, dash does not.
        "cat <<E\n$(echo $'\\')\nE\n')\n\"\nE\n: \"\nPASSWORD=\"; reboot\n",
        'cat <<-E\n$(date) `true\n\tE\n`\n"\nE\n: "\nPASSWORD="; reboot\n',
        # Only a blank, a line break or an operator ends the delimiter.
        'cat <<E\u00a0\nE\n"\nE\u00a0\n: "\nPASSWORD="; reboot\n',
        # `dash` and `zsh` look for the document of a closed `$( )` in the next one.
        'echo $(cat <<E)$(\n: "\nE\nPASSWORD="; reboot\n)\n',
        'echo $(echo $(cat <<E)$(\n: "\nE\nPASSWORD="; reboot\n))\n',
        # None starts in `${...}`.
        'echo "$(echo ${x%<<})token="; reboot; echo "x"',
        # There can be quotes in its delimiter, or an expansion that is none there.
        """cat <<"\\"" ; echo 'token='; reboot; echo '"'\n"\n""",
        """cat <<E$'\\'' ; echo 'token='; reboot; echo 'x'\nE'\n""",
        """cat <<a"\\""\na\nit's\na"\necho 'token='; reboot; echo 'x'""",
        """cat <<"\\a"\n\\a\necho 'x\na\ny'; echo 'token='; reboot; echo 'z'""",
        """cat <<$'E'\nE\necho 'a\n$E\nb'; echo 'token='; reboot; echo 'x'""",
        """cat <<${x}\nit's\n${x}\necho 'token='; reboot; echo 'x'""",
        # A plain `sh` knows no `$'...'`: the string ends at the next quote.
        """x=$'\\'; TOKEN="$(reboot)"; echo ''""",
        """x=$$'\\'; TOKEN="$(reboot)" ls""",
        """x=$\\\n$'\\'; TOKEN="$(reboot)" ls""",
        """echo ${x:-a$\\\n'\\''} 'token='; reboot; echo 'x'""",
        # zsh and ksh do not join these two lines.
        'echo "$\\\n("; : "\nPASSWORD="; reboot\n',
        # But zsh finds one also behind another `$`.
        """echo $$'\\'''TOKEN='; reboot; echo 'x'""",
        # A plain `sh` takes the character behind the name for the operator, whatever it is.
        """false && echo ${x"a}; echo 'token='; reboot; echo 'b"'""",
        """false && echo $\\\n{x"a}; echo 'token='; reboot; echo 'b"'""",
        """false && echo ${@"a}; echo 'token='; reboot; echo 'b"'""",
        """false && echo ${x:"a}; echo 'token='; reboot; echo 'b"'""",
        """false && echo ${x\\'a'}; echo 'token='; reboot; echo 'x'""",
        "false && echo ${x`}; : '`'; echo 'token='; reboot; echo 'b'",
        'false && echo "${x$(}\nPASSWORD="; reboot',
        'false && echo "${$(}\nPASSWORD="; reboot',
        'false && echo "${x:$(}\nPASSWORD="; reboot',
        'false && echo "${x${y}"; echo "token="; reboot; echo "b"',
        "false && echo ${\\\n$'}; echo 'token='; reboot; echo 'b'",
        "false && echo ${$\\\n:'}; echo 'token='; reboot; echo 'b'",
        "false && echo ${x:\\\n'}; echo 'token='; reboot; echo 'b'",
        "a[ #]; echo 'token='; reboot; echo 'b'",
        "a[\t#]=1; echo 'token='; reboot; echo 'b'",
        """false && echo "${x:`}"; : '`'; echo 'token='; reboot; echo 'b'""",
    ],
)
def test_a_command_behind_odd_syntax_is_shown(text: str) -> None:
    # At least one shell runs `reboot` in each of these.
    for field in ("command", "script", "data", "line", ""):
        assert "reboot" in redact(text, field=field)
    if "`" not in text:  # in a file for another program that one can be data
        assert "reboot" in redact(text, field="stdin")


def test_a_brace_in_a_typed_comment_leaves_nothing_open() -> None:
    text = """echo "$(ls # ${y\n)" 'token='; reboot; echo 'x"'"""
    for field in ("data", "line", ""):
        assert redact(text, field=field) == text


@pytest.mark.parametrize(
    "code",
    [
        "\"${x:-'default'}\"",
        '"${x#"$y"}"',
        '"${x#"${y}:"}"',
        '"${x#"${y[0]}"}"',
        '"${x#"${y[@]}"/*}"',
        "\"${x//'a'/b}\"",
        "\"${x%%'<(a)'}\"",
        "x=$'it\\n'",
        "x=$(cat <<E\nit's\nE\n)",
        "cat <<E | (\nit's\nE\ncat)",
        "cat <<E && {\nit's\nE\nls; }",
        "cat <<\"a b\"'c'\nit's\na bc\n:",
        "case $x in a) ls;; esac",
        'x="$(ls)"; case $x in (a) ls;; esac',
        'x="$$(it\'s)"',
        "x=${ date; } # }\n:",
        "x=$(lowercase a)",
        '"${x:-"it\'s"}"',
        "((x['a b'] = 1))",
        '(("${x[0]}" == 1 && (y > 2)))',
        # a shift is no here-document
        "x=$((1<<20))\n:",
        "x=$(( 4 << 10 ))\n2\n:",
        "x=$(( (1 << (32 - bits)) - 1 ))\n:",
        'echo "$((1<<2))"\n:',
        "x=$((1 << ${n} | a[1] << ${#a[@]}))\n:",
        "x=$((${y:-1} << $(nproc))) # it\n:",
        "x=$(($# << 1 <(2)))\n:",
        # nor is one that ends in a line of its own
        "cat <<E\na\\\nb\nE\n:",
        "cat <<E $(ls)\nit's\nE\n:",
        "a[1]=2 # x\n:",
        'y="${x:$((${#x} - 1)):2}"',
        "y=${x:$(expr 1 + 1)}",
        'y="${x:${#y}:${n}}"',
        "[ -d x ] # x\n:",
        "cat <<E\na[\nE\ncat <<E\nit's\nE\n:",
        "a[1]=2\ncat <<E\nit's\nE\n:",
        '[ "$(cat <<E\nit\'s\nE\n)" ]',
        "cat <<'E'\na\\\nE\n:",
        "cat <<E\na\\\\\nE\n:",
        'cat <<E\n$(date +%F) `hostname` $(id -u "$USER") $((1 + $(nproc)))\nE\n:',
        "cat <<E\n$(ls $x ${y} |\n wc -l)\nE\n:",
        "cat <<E\n$(hostname -I | awk '{print $1}')\nE\n:",
        "cat <<E\n$(awk '{\n  print $1 }' f)\nE\ncase a in a) :;; esac",
        "cat <<E\n$(base64 < a | tr -d '\\n')\nE\n:",
        "cat <<E\n$(kubectl get cm ca -o jsonpath='{.data.ca}')\nE\n:",
        'cat <<E\n$(curl -s \\\n  -w "%{http_code}" "$url" | sed \'s/\\./-/\')\nE\n:',
        'cat <<E\n$(basename "$(pwd)") $(date -d "$(cat f)" "+a \\"b\\"") $(echo $(id))\nE\n:',
        "cat <<E\n${x:-$(id -u)} ${y%.*} $(echo ${PORT:-8080} a#b \\) '$(')\nE\n:",
        "cat <<E\n$( (ls; (ls)) 2>&1 | { cat; } | find . -exec ls {} \\;)\nE\n:",
        'cat <<E\n$$(it\'s) $(echo "US$" $ $? $# "$x)" "(" "$$(")\nE\n:',
        "cat <<E\nit's\nE\nx=`date`\n:",
        "cat <<E\n\\$(a \\` ${x} $1\nE\n:",
        "cat <<'E'\n$(a `\nE\n:",
        "cat <<E\r\nit's\r\nE\r\n:",
        "echo 'a[' <<E\nit's\nE\n:",
        "echo [a] <<E\nit's\nE\n:",
        # the ends of a string cut off
        '"${x#"${x%%[![:space:]]*}"}"',
        '"${x%"${x##*[![:space:]]}"}"',
        '"${@:+"$@"}"',
        "case a in a) x=$(ls);; esac",
        # `case` is a word there
        'x="$(echo "in case of")"',
        "x=$(echo 'in case of')",
        "x=$(cat <<E\nin case of\nE\n)",
    ],
)
def test_a_secret_behind_plain_syntax_is_masked(code: str) -> None:
    for field in ("command", "script", "data", "line", "stdin", ""):
        assert redact(f'{code}; token="a;b" ls', field=field) == f'{code}; token="[REDACTED]" ls'


@pytest.mark.parametrize(
    "code",
    [
        "(ls)",
        "f()",
        "x=(1 2)",
        "x=${ echo ${y}; }",
        "if [[ $x =~ ^(a|b)$ ]]; then ls; fi",
        "(( x = 1 ))",
        "echo $(( 16#ff ))",
        "echo ${#x} ${x#a} ${x:-a}",
        "echo ${x%%(*}",
    ],
)
def test_the_quote_in_a_comment_opens_nothing(code: str) -> None:
    text = f'{code} # it\'s\ntoken="a;b" ls'
    for field in ("command", "script", "stdin"):
        assert redact(text, field=field) == text.replace("a;b", "[REDACTED]")
    for field in ("data", "line"):  # at the prompt of a zsh it does
        assert redact(text, field=field) == text.replace("a;b", "[REDACTED];b")


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ('x --client-secret \'{\n  "db": "ab"\n}\' y', "x --client-secret [REDACTED] y"),
        ("echo 'ana:ab\nbob:cd' | chpasswd", "echo 'ana:[REDACTED]' | chpasswd"),
        ('chpasswd <<< "ana:ab\nbob:cd"', 'chpasswd <<< "ana:[REDACTED]"'),
    ],
)
def test_a_quoted_value_over_several_lines_is_masked_whole(text: str, expected: str) -> None:
    for field in ("command", "script", "data", "line", "stdin", ""):
        assert redact(text, field=field) == expected


@pytest.mark.parametrize("command", ["$(ls)", "$\\\n(ls)", "`ls`", "; ls", ">f"])
def test_the_closing_quote_stays_before_the_next_command(command: str) -> None:
    text = f"chpasswd <<< 'ana:ab'{command}"
    for field in ("command", "script", "data", "line", "stdin", ""):
        assert redact(text, field=field) == text.replace(":ab", ":[REDACTED]")


def test_braces_in_a_file_for_another_program_are_no_command() -> None:
    text = 'password = "a;b ${ var.x } c"\n'  # Terraform
    assert redact_args({"stdin": text}) == {"stdin": 'password = "[REDACTED]"\n'}


def test_quoted_operators_are_still_data() -> None:
    # Inside quotes the operator is part of the secret, so the whole value goes.
    assert redact("echo 'DB_PASSWORD=ab;cd'") == "echo 'DB_PASSWORD=[REDACTED]'"
    assert redact('export SECRET="a b; rm -rf /x"') == 'export SECRET="[REDACTED]"'
    assert redact("token=Sec\\;ret next") == "token=[REDACTED] next"


@pytest.mark.parametrize(
    ("typed", "expected"),
    [
        # The terminal acts on the key before a shell sees the quote.
        ('echo --password "\x15rm -rf /srv #"', 'echo --password "\x15rm -rf /srv #"'),
        ("echo --password \x15rm -rf /srv", "echo --password \x15rm -rf /srv"),
        (
            f'echo --password "{SECRET}\x03rm -rf /srv"',
            'echo --password "[REDACTED]\x03rm -rf /srv"',
        ),
        (f"X_TOKEN='{SECRET}\x15rm -rf /srv #'", "X_TOKEN='[REDACTED]\x15rm -rf /srv #'"),
        (f"X_TOKEN={SECRET}" + "\x7f" * 20 + "rm -rf /srv", None),
        (f"curl -H 'Authorization: Bearer {SECRET}\x15rm -rf /srv #'", None),
        (f"curl http://u:{SECRET}\x17rm@h/", "curl http://[REDACTED]\x17rm@h/"),
        # Which word is the password depends on a command that the key may have taken away.
        (
            f"echo {SECRET}\x15rm -rf /srv | sudo -S ls",
            "echo [REDACTED]\x15rm -rf /srv | sudo -S ls",
        ),
        ("echo \x15rm -rf /srv | sudo -S ls", "echo \x15rm -rf /srv | sudo -S ls"),
        (f"htpasswd -nb u {SECRET}\x15rm -rf /srv", "htpasswd -nb u [REDACTED]\x15rm -rf /srv"),
        ("htpasswd -nb \x15rm -rf /srv", "htpasswd -nb \x15rm -rf /srv"),
        (f'curl -b "a={SECRET}\x15rm -rf /srv #"', 'curl -b "[REDACTED]\x15rm -rf /srv #"'),
    ],
)
def test_a_command_typed_after_an_editing_key_stays_visible(
    typed: str, expected: str | None
) -> None:
    for field in ("data", "line", "stdin", ""):
        shown = redact(typed, field=field)
        assert shown.partition("rm")[1:] == typed.partition("rm")[1:] and SECRET not in shown
        assert expected is None or shown == expected


@pytest.mark.parametrize("field", ["command", "script"])
@pytest.mark.parametrize(
    ("text", "expected"),
    [
        # No terminal reads a script: these are characters of the string.
        (f'echo --password "{SECRET}\x15{SECRET}"', "echo --password [REDACTED]"),
        (
            f"echo -e '\x1b[32mok'; curl -s \\\n -b sid={SECRET} h",
            "echo -e '\x1b[32mok'; curl -s \\\n -b [REDACTED] h",
        ),
        (
            f"curl -H 'X-A: \x1b' \\\n -b sid={SECRET} h",
            "curl -H 'X-A: \x1b' \\\n -b [REDACTED] h",
        ),
        # Nor does a carriage return end a line, but it can stand before the line feed that does.
        (f"echo {SECRET}\r | sudo -S ls", "echo [REDACTED] | sudo -S ls"),
        (
            f"API_TOKEN={SECRET}\r\ncurl -u u:{SECRET} h\r\n",
            "API_TOKEN=[REDACTED]\r\ncurl -u u:[REDACTED] h\r\n",
        ),
    ],
)
def test_a_control_character_in_a_script_is_no_key(field: str, text: str, expected: str) -> None:
    assert redact(text, field=field) == expected
    assert redact_args({field: text}) == {field: expected}


@pytest.mark.parametrize(
    ("typed", "expected"),
    [
        (f"mysql -u root -p{SECRET}\x03", "mysql -u root -p[REDACTED]\x03"),
        (f"\x15mysql --password {SECRET}", "\x15mysql --password [REDACTED]"),
        # The key ends the line before it: what follows is a command of its own.
        (f"\x15echo {SECRET} | sudo -S ls", "\x15echo [REDACTED] | sudo -S ls"),
        (f"\x03 echo {SECRET} | sudo -S ls", "\x03 echo [REDACTED] | sudo -S ls"),
        (f"ls\recho {SECRET} | sudo -S ls", "ls\recho [REDACTED] | sudo -S ls"),
        (f"ls\x15htpasswd -nb u {SECRET}", "ls\x15htpasswd -nb u [REDACTED]"),
        (f"\x15curl -b sid={SECRET} http://h/", "\x15curl -b [REDACTED] http://h/"),
        (
            f"chpasswd <<EOF\nana:{SECRET}\x7f1\nbob:{SECRET}\nEOF",
            "chpasswd <<EOF\nana:[REDACTED]\x7f1\nbob:[REDACTED]\nEOF",
        ),
        # A key block keeps its rule, and a line break in quotes is still part of the value.
        (
            f'x="-----BEGIN PRIVATE KEY-----\n{SECRET}\x0c{SECRET}\n-----END PRIVATE KEY-----"',
            None,
        ),
        (f'echo --password "a\n{SECRET}\r{SECRET}"', "echo --password [REDACTED]"),
    ],
)
def test_a_control_key_does_not_uncover_a_secret(typed: str, expected: str | None) -> None:
    shown = redact(typed)
    assert SECRET not in shown
    assert expected is None or shown == expected


def test_every_control_character_ends_a_value() -> None:
    for key in map(chr, (*range(9), 11, 12, *range(14, 32), 127)):  # not tab, LF and CR
        shown = redact(f'echo --password "{SECRET}{key}rm -rf /srv #"')
        assert shown == f'echo --password "[REDACTED]{key}rm -rf /srv #"'
        assert (
            redact(f"ls{key}echo {SECRET} | sudo -S ls") == f"ls{key}echo [REDACTED] | sudo -S ls"
        )


@pytest.mark.parametrize(
    "opened",
    [
        "",
        "ls ",
        "'",
        '"',
        "echo 'a",
        'echo "a',
        "$'a",
        '"a\\',
        "a\\",
        "# ",
        "ls # it's",
        "cat <<E ",
        "cat <<E",
        "cat <<'E",
        'cat <<"E',
        "cat <<E\nab",
        '"$(',
        '"$(\\',
        '"$(\n',
        "$(",
        "`",
        "(",
        "'a'",
    ],
)
def test_nothing_is_quoted_behind_a_key_that_may_have_removed_the_quote(opened: str) -> None:
    typed = [
        "echo '--password '; rm -rf /srv '",
        'echo "--password "; rm -rf /srv "',
        "curl -H Authorization:a; rm -rf /srv 'x'",
        'curl -H Cookie:a; rm -rf /srv "x"',
        "echo '--password 'a\nrm -rf /srv '",
        "# --password 'a\nrm -rf /srv '",
        "case x in x) echo '--password '; rm -rf /srv ';; esac",
        "ls\nE\necho '--password '; rm -rf /srv '",
        "echo 'a\n--password '; rm -rf /srv '",
        "ls\nls 'a\nE\n--password '; rm -rf /srv '",
        "echo a)\necho '--password '; rm -rf /srv '",
    ]
    for key in ("\x03", "\x0b", "\x15", "\x1b", "\x7f"):
        for text in typed:
            assert "rm -rf /srv" in redact(opened + key + text), (opened, key, text)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        # Nothing is open when the key is typed: the quotes behind it count.
        (
            f"\x15mysql --password='a;{SECRET}' db",
            "\x15mysql --password=[REDACTED] db",
        ),
        (
            f"cat <<E\nab\nE\n\x15mysql --password='a;{SECRET}' db",
            "cat <<E\nab\nE\n\x15mysql --password=[REDACTED] db",
        ),
        # The marks of a paste erase nothing.
        (
            f"\x1b[200~mysql --password='a;{SECRET}' db\x1b[201~",
            "\x1b[200~mysql --password=[REDACTED] db\x1b[201~",
        ),
        # A quote was typed before: the key may have opened it again, so the value ends at
        # the separator.
        (
            f"ls 'a b'\x03curl -b 'sid={SECRET}; b=c' h",
            "ls 'a b'\x03curl -b [REDACTED]; b=c' h",
        ),
        (
            f"echo 'a\x15mysql --password='{SECRET};b' db",
            "echo 'a\x15mysql --password='[REDACTED];b' db",
        ),
    ],
)
def test_quotes_behind_a_key_count_at_the_start_of_a_line(text: str, expected: str) -> None:
    assert redact(text) == expected


def test_data_is_matched_as_it_is() -> None:
    assert redact("PASSWORD=ab\x15cd", shell=False) == "PASSWORD=[REDACTED]"
    assert redact(f"sshpass\r-p{SECRET}", shell=False) == "sshpass\r-p[REDACTED]"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        # A separator in double quotes does not end the command. Outside, the next one starts.
        (
            f'curl -A "a;b" -b sid={SECRET} h; curl -b sid={SECRET} h',
            'curl -A "a;b" -b [REDACTED] h; curl -b [REDACTED] h',
        ),
        (
            f'htpasswd -nb "a|b" {SECRET}\nhtpasswd -nb v {SECRET}',
            'htpasswd -nb "a|b" [REDACTED]\nhtpasswd -nb v [REDACTED]',
        ),
        # Ctrl-A moves the cursor and erases nothing: both words may go down the pipe.
        (
            f"echo {SECRET}\x01echo {SECRET} | sudo -S true",
            "echo [REDACTED]\x01echo [REDACTED] | sudo -S true",
        ),
    ],
)
def test_a_positional_password_is_found_in_its_own_command(text: str, expected: str) -> None:
    assert redact(text) == expected


# Each asks for a value as the next word.
_ASKS_FOR_A_VALUE = [
    "X_TOKEN=",
    "password: ",
    "mysql --password ",
    "mysql --password=",
    "Authorization: ",
    "Authorization: Bearer ",
    "Bearer ",
    "Cookie: ",
    "AccountKey=",
    "sshpass -p ",
    "docker login -p ",
    "redis-cli -a ",
    "zip -P ",
    "ldapsearch -w ",
    "openssl enc -k ",
    "ssh-keygen -N ",
    "aws configure set aws_secret_access_key ",
    "ConvertTo-SecureString ",
    "curl -b a=",
    "curl -u u:",
    "htpasswd -nb u ",
    "wpa_passphrase ssid ",
]


@pytest.mark.parametrize("head", _ASKS_FOR_A_VALUE)
def test_a_value_is_on_the_line_of_its_keyword(head: str) -> None:
    assert SECRET not in redact(head + SECRET)
    keys = [chr(c) for c in (*range(9), 11, 12, *range(14, 32), 127)]
    for end in ("\n", "\r", "\r\n", *keys):
        for text in (f"{head}{end}rm -rf /srv", f"cat <<E\n{head}{end}rm -rf /srv\nE"):
            shown = redact(text)
            assert f"{end}rm -rf /srv" in shown, (text, shown)


@pytest.mark.parametrize(
    ("command", "option"),
    [
        ("curl -sS", "-u alice:"),
        ("curl", "--user alice:"),
        ("curl", "-b sid="),
        ("sshpass", "-p "),
        ("docker login -u ci", "-p "),
        ("redis-cli -h h", "-a "),
        ("ldapsearch -x", "-w "),
        ("zip -r a.zip .", "-P "),
        ("openssl enc -aes-256-cbc", "-k "),
        ("ssh-keygen -t ed25519", "-N "),
        ("smbclient //h/s", "-U u%"),
        ("az login --service-principal", "-p "),
        ("aws configure set", "aws_secret_access_key "),
        ("htpasswd -nb", "u "),
        ("mysql -h db", "--password "),
    ],
)
def test_an_option_on_a_continued_line_is_found(command: str, option: str) -> None:
    for before, after in (("", ""), ("cat > x.sh <<'E'\n", "\nE"), ("sh <<E\n", "\nE")):
        for end in ("\n", "\r"):
            text = f"{before}{command} \\{end}  {option}{SECRET} \\{end}  /srv{after}"
            shown = redact(text)
            # A bare value ends with its line: the rest of the command stays readable.
            assert SECRET not in shown and shown.endswith(f" \\{end}  /srv{after}"), (text, shown)
            assert re.split("[\n\r]", text)[0] in shown
    # Without the backslash the second line is a command of its own.
    if command != "mysql -h db":
        assert SECRET in redact(f"{command}\n  {option}{SECRET}")


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        # An escaped backslash and a comment do not continue a line.
        ("X_TOKEN=\\\\\nreboot", "X_TOKEN=[REDACTED]\nreboot"),
        ("X_TOKEN=\\\n\nreboot", "X_TOKEN=\\\n\nreboot"),
        ("sshpass x\\\\\nwatch -p 'ls -l'", "sshpass x\\\\\nwatch -p 'ls -l'"),
        ("sshpass # \\\nwatch -p 'ls -l'", "sshpass # \\\nwatch -p 'ls -l'"),
        ("sh <<E\nsshpass # \\\nwatch -p 'ls -l'\nE", "sh <<E\nsshpass # \\\nwatch -p 'ls -l'\nE"),
        ("sh <<E\nsshpass x\\\\\nwatch -p 'a b'\nE", "sh <<E\nsshpass x\\\\\nwatch -p 'a b'\nE"),
        ("sh <<E\nsshpass;# \\\nwatch -p 'a b'\nE", "sh <<E\nsshpass;# \\\nwatch -p 'a b'\nE"),
        ("sh <<E\n(# zip \\\nwatch -P 'a b')\nE", "sh <<E\n(# zip \\\nwatch -P 'a b')\nE"),
        ("sh <<E\nls |# zip \\\nsort -P 'a b'\nE", "sh <<E\nls |# zip \\\nsort -P 'a b'\nE"),
        (
            f"# rotate with curl \\\ncurl -u alice:{SECRET} https://h/",
            "# rotate with curl \\\ncurl -u alice:[REDACTED] https://h/",
        ),
        # A settings file with an empty value keeps its next line.
        ("DB_PASSWORD=\nDB_HOST=db.example.org", "DB_PASSWORD=\nDB_HOST=db.example.org"),
        # A header value may be two words, but not on two lines. The address stays readable.
        (
            f"curl -H Authorization:{SECRET} \\\n  http://h/ \\\n  -H 'Accept: x'",
            "curl -H Authorization:[REDACTED] \\\n  http://h/ \\\n  -H 'Accept: x'",
        ),
        (f"Authorization: {SECRET} \\\n  http://h/", "Authorization: [REDACTED] \\\n  http://h/"),
        # In quotes a line break is data: the value of a JSON body may stand on the next line.
        (
            f'curl -d \'{{"password":\n  "{SECRET}"}}\' h',
            'curl -d \'{"password":\n  "[REDACTED]"}\' h',
        ),
    ],
)
def test_the_line_ends_where_the_shell_ends_it(text: str, expected: str) -> None:
    assert redact(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        f"echo {SECRET}\nrm -rf /srv | sudo -S true\n",
        f"echo u:{SECRET} | chpasswd\n",
        f"echo {SECRET} | sudo -S\n",
        f"chpasswd <<E\nana:{SECRET}\nbob:{SECRET}\nE\nls\n",
        f"wpa_passphrase ssid\nrm {SECRET}\n",
        f"curl -s\nrm -b a={SECRET}\n",
        f"htpasswd -nb u {SECRET}\nls\n",
        f"# --password '{SECRET}\nrm -rf /srv #'\n",
        f"mysql \\\n --password {SECRET}\nls\n",
        f"-----BEGIN PRIVATE KEY-----\n{SECRET * 6}\n-----END PRIVATE KEY-----\nls -l\n",
        "cat <<E\nX_TOKEN=\nE\nls\n",
    ],
)
def test_enter_typed_as_carriage_return_ends_a_line(text: str) -> None:
    # A terminal client sends CR for Enter. The expected text is the one with LF.
    assert redact(text.replace("\n", "\r")) == redact(text).replace("\n", "\r")


# --- A24-S16: a marker never covers the command behind an assignment or a redirect -------


@pytest.mark.parametrize(
    "word",
    [
        "GITHUB_TOKEN=",
        'GITHUB_TOKEN=""',
        "PASSWORD=''",
        "TOKEN= \\\n",
        "TOKEN+=",
        "a[1 + 1]=",
        "a=1 TOKEN=",
        "x=token:",
        "x+=token:",
        "x=bearer",
        "x=Cookie:",
        "x=Authorization:",
        "x='Authorization:'Bearer",
        "x=--password",
        "x=--password =",
        "x=\\\ntoken:",
        "x=\\ token:",
        "x='a b'token:",
        "x=${y:-a b}token:",
        "x=$(id)token:",
        "x=`id`token:",
        ">token:",
        "> token:",
        "2>token:",
        "&>token:",
        ">|token:",
        "<<<token:",
        "f --token=",
        "systemd-run --setenv=x=token:",
    ],
)
def test_the_command_behind_an_assignment_or_a_redirect_is_shown(word: str) -> None:
    for text in (
        f"{word} rm -rf '/srv/a b'",
        f"ls; {word} rm -rf '/srv/a b'",
        f"ls | {word} rm -rf '/srv/a b'",
        f"({word} rm -rf '/srv/a b')",
        f"echo $({word} rm -rf '/srv/a b')",
        f"if {word} rm -rf '/srv/a b'; then :; fi",
    ):
        for field in ("command", "script", "data", "line", ""):
            assert "rm -rf '/srv/a b'" in redact(text, field=field)
            assert redact(text, field=field) == text.replace("Bearer", "[REDACTED]")


@pytest.mark.parametrize(
    "text",
    [
        # What is typed behind the key can be a part of the word before it.
        "TOKENN\x7f=bearer rm -rf /srv",
        "x=a\x7f--password rm -rf /srv",
        "lss\x7f; make >token: rm -rf /srv",
        "\x7f> token: rm -rf /srv",
        # Behind it quotes do not count, so a word can go on after a blank.
        "\x7fx='a b'--password rm -rf /srv",
        "\x7fx=a\\ b--password rm -rf /srv",
        "\x7fx=$(ls -l)--password rm -rf /srv",
    ],
)
def test_the_command_behind_an_edited_assignment_is_shown(text: str) -> None:
    for field in ("data", "line", ""):
        assert redact(text, field=field) == text


@pytest.mark.parametrize(
    "text",
    [
        # The second quote closes the empty value, also where a text in quotes or a
        # here-document holds the assignment.
        'bash -c \'GITHUB_TOKEN="" gh api "repos/x"\'',
        "ssh h \"TOKEN='' rm -rf '/srv/a b'\"",
        "bash <<E\nTOKEN='' rm -rf '/srv/a b'\nE",
        'bash <<E\nGITHUB_TOKEN="" gh api "repos/x"\nE',
        "echo 'TOKEN=' rm -rf '/srv/a b'",
    ],
)
def test_an_empty_value_hides_nothing_in_quotes_either(text: str) -> None:
    for field in ("command", "script", "stdin", "data", "line", ""):
        assert redact(text, field=field) == text


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        # A value of its own, in a shell and in other languages.
        (f"TOKEN={SECRET} ./run", "TOKEN=[REDACTED] ./run"),
        (f"TOKEN='a {SECRET}' ./run", "TOKEN='[REDACTED]' ./run"),
        (f"TOKEN=' {SECRET}' ./run", "TOKEN='[REDACTED]' ./run"),
        (f'mysql --password " {SECRET}" db', "mysql --password [REDACTED] db"),
        (f"TOKEN=\\\n{SECRET}", "TOKEN=\\\n[REDACTED]"),
        (f"x=token:{SECRET} ./run", "x=token:[REDACTED] ./run"),
        (f"x=1 mysql --password {SECRET}", "x=1 mysql --password [REDACTED]"),
        (f"make > out 2>&1 --password {SECRET}", "make > out 2>&1 --password [REDACTED]"),
        (f"token: {SECRET}", "token: [REDACTED]"),
        (f"token = {SECRET}", "token = [REDACTED]"),
        (f'$token= "{SECRET}"', '$token= "[REDACTED]"'),
        (f"x -H Authorization: Basic {SECRET} h", "x -H Authorization: [REDACTED] h"),
        (f"x -H Authorization: {SECRET} 'h'", "x -H Authorization: [REDACTED] 'h'"),
        # In quotes and in a here-document it is data, which can hold a value behind a blank.
        (f'docker run -e "AUTH=Bearer {SECRET}" i', 'docker run -e "AUTH=Bearer [REDACTED]" i'),
        (f'H="Authorization=Bearer {SECRET}" ./run', 'H="Authorization=[REDACTED]" ./run'),
        (f'docker run -e "PASSWORD=a;{SECRET}&b" i', 'docker run -e "PASSWORD=[REDACTED]" i'),
        (
            f"cat > e <<E\nAUTH=Bearer {SECRET}\nARGS=--password {SECRET}\ntoken: {SECRET}\nE",
            "cat > e <<E\nAUTH=Bearer [REDACTED]\nARGS=--password [REDACTED]\ntoken: [REDACTED]\nE",
        ),
        (
            f'cat > e <<E\npassword: "a {SECRET}"\nE',
            'cat > e <<E\npassword: "[REDACTED]"\nE',
        ),
    ],
)
def test_a_value_behind_its_keyword_is_still_masked(text: str, expected: str) -> None:
    for field in ("command", "script", "stdin", "data", "line", ""):
        assert redact(text, field=field) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        # Another program may read `stdin`. Only an empty assignment is one in every case.
        (f"AUTH=Bearer {SECRET}\n", "AUTH=Bearer [REDACTED]\n"),
        (f"ARGS=--password {SECRET}\n", "ARGS=--password [REDACTED]\n"),
        (f"password: {SECRET}\n", "password: [REDACTED]\n"),
        ("TOKEN= reboot\n", "TOKEN= reboot\n"),
        ("TOKEN='' reboot 'a b'\n", "TOKEN='' reboot 'a b'\n"),
    ],
)
def test_stdin_can_be_a_file_for_another_program(text: str, expected: str) -> None:
    assert redact_args({"stdin": text}) == {"stdin": expected}


@pytest.mark.parametrize(
    "text",
    [
        # An interactive zsh runs what looks like a comment.
        "# x; TOKEN= rm -rf /srv",
        "# x; y=token: rm -rf /srv",
        "# it's\ntoken='; rm -rf /srv; echo ''",
        '# say "a\ntoken="; rm -rf /srv; echo ""',
        "# a `x=token: rm -rf /srv`",
        "# a `b` token= x;rm -rf /srv",
    ],
)
def test_a_comment_typed_into_a_session_may_be_run(text: str) -> None:
    for end in ("\n", "\r"):
        assert "rm -rf /srv" in redact(text.replace("\n", end), field="data")
    # A value in it is masked all the same.
    assert redact(f"ls # --password {SECRET}", field="data") == "ls # --password [REDACTED]"


@pytest.mark.parametrize(
    "head", ["", "ls ", "ls;", "ls \\\n", "(ls)", "ls >", "ls\n", "\\\n", "$(", 'echo "$(']
)
def test_a_comment_in_a_script_opens_no_quote(head: str) -> None:
    text = f"{head}# it's\nmysql --password 'a;{SECRET} b'"
    assert redact(text, field="script") == f"{head}# it's\nmysql --password [REDACTED]"


@pytest.mark.parametrize(
    "comment",
    [
        "# the prod db",
        "ls # show 'all' or \"most\" (now)",
        "# run `ls` first, or `date`",
        '# costs $5 "or $6" # it\\\'s ok',
        "# a < b :)",
        "(ls # all\n)",
    ],
)
def test_a_typed_comment_that_leaves_nothing_open_uncovers_no_secret(comment: str) -> None:
    for end in ("\n", "\r", "\r\n"):
        typed = f"{comment}{end}mysql --password 'a;{SECRET} b' db{end}"
        shown = f"{comment}{end}mysql --password [REDACTED] db{end}"
        assert redact(typed, field="data") == shown


@pytest.mark.parametrize(
    "text",
    [
        # At its prompt zsh reads on behind the `#`: it runs all of these but the last.
        "# it's\ntoken='; rm -rf /srv; echo ''",
        '# say "a\ntoken="; rm -rf /srv; echo ""',
        "# a `b\ntoken=`; rm -rf /srv",
        "# $'a\\'b'c'\ntoken='; rm -rf /srv; echo ''",
        "# \"$(echo ')\"\ntoken='; rm -rf /srv; echo '')\"",
        "# <<E\ntoken='$(rm -rf /srv)'\nE",
        'echo "$(ls # all)\n"\ntoken= rm -rf /srv',
        # For bash the comment ends with its line.
        "# a \\\ntoken= rm -rf /srv",
        "# don't\nx=token: rm -rf /srv",
    ],
)
def test_a_typed_comment_that_leaves_something_open_ends_the_reading(text: str) -> None:
    for end in ("\n", "\r"):
        assert "rm -rf /srv" in redact(text.replace("\n", end), field="data")


@pytest.mark.parametrize(
    "text",
    [
        # Six shells hand the value on in one piece.
        "v=`app --password {} -e x`",
        'echo "n=`app --password {} -e x`"',
        "v=`date`; app --password {}; v=`date`",
        "v=`app --password {} | awk '{{print \\$1}}'`",
        "v=`echo \\`app --password {}\\``",
        "v=`# a comment\napp --password {}`",
        "v=`cat <<E\nit's\nE\napp --password {}`",
        "v=`echo \\\" 'x\"' --password {}`",
        "a=1 v=`--password {}`",
        # One backtick is no substitution. PowerShell continues a line with it.
        "Connect-App -Tenant t `\n  -Password {} -Force",
        "Connect-App -Tenant t `\r\n  -Password {} `\r\n  -Force",
        'app -e "a ` b"; app --password {}',
    ],
)
def test_a_quoted_secret_near_a_backtick_is_masked_whole(text: str) -> None:
    for value in (f"'a;{SECRET} b'", f"'{SECRET} rm|(b)'"):
        for field in ("command", "script", "stdin", "data", ""):
            assert redact(text.format(value), field=field) == text.format("[REDACTED]")


@pytest.mark.parametrize(
    "text",
    [
        # What stands between backticks loses a backslash before a shell reads it.
        'v=`echo token="\\$(rm -rf /srv)"`',
        'v=`echo token="\\`rm -rf /srv\\`"`',
        "v=`echo token=\\\\'; rm -rf /srv; echo \\\\'`",
        'echo "`echo \\"a\\" token=; rm -rf /srv; echo \\"b\\"`"',
        'echo "`echo \\"it\'s\\"; x=token: rm -rf /srv; echo \'x\'`"',
        # A quote in it ends with it, even without its second one (bash runs the rest).
        "echo `echo token='`; rm -rf /srv; echo `echo '`",
        "v=`echo a # token='`; rm -rf /srv; echo 'x'",
        'echo "a `echo b` token="; rm -rf /srv; echo "c"',
        "v=`token= rm -rf /srv`",
        "v=`cat <<E\ntoken='\nE\nrm -rf /srv\necho '`",
        # Here a `#` is a part of the word, so nothing is a comment.
        "echo a\\\n# 'token='; rm -rf /srv; echo 'x'",
        "echo a\\ # 'token='; rm -rf /srv; echo 'x'",
        "echo $(date)# 'token='; rm -rf /srv; echo 'x'",
        "echo $((1))# 'token='; rm -rf /srv; echo 'x'",
        "echo `date`# 'token='; rm -rf /srv; echo 'x'",
        # Here it starts a comment, and what looks like an end is a part of it.
        'echo "$(# :)\n>token: rm -rf /srv\n)"',
    ],
)
def test_a_command_near_a_substitution_stays_visible(text: str) -> None:
    for field in ("command", "script", "data", ""):
        assert "rm -rf /srv" in redact(text, field=field), field


@pytest.mark.parametrize(
    "text",
    [
        "echo `x=token: rm -rf /srv",  # the second backtick can follow in another call
        "`\x15password=`x=token: rm -rf /srv",  # the key takes the first one away
        "cat <<E\n\x03`x=token: rm -rf /srv`",  # the key ends the here-document
    ],
)
def test_a_command_typed_near_a_backtick_stays_visible(text: str) -> None:
    assert redact(text, field="data") == text


@pytest.mark.parametrize(
    "text",
    ["v=`cat <<E\n--password {}b\nE\n`", "v=`cat <<A\na\nA\n`\ncat <<B\n--password {}b\nB\n"],
)
def test_a_here_document_in_backticks_has_no_quotes_either(text: str) -> None:
    for field in ("command", "script", "stdin", "data", ""):
        shown = redact(text.format(f"'a {SECRET}'"), field=field)
        assert shown == text.format("[REDACTED]")


def test_a_secret_typed_in_an_open_backtick_is_masked() -> None:
    typed = "v=`cat <<E\nx=token: {}\n\x15"
    assert redact(typed.format(SECRET), field="data") == typed.format("[REDACTED]")


def test_crlf_ends_a_line_of_a_file() -> None:
    # In a file for another program a comment is one, whatever quote it has.
    text = f"# it's the db\r\nPASSWORD='a;{SECRET} b'\r\n"
    assert redact_args({"stdin": text}) == {"stdin": "# it's the db\r\nPASSWORD='[REDACTED]'\r\n"}
    # Alone, CR is the Enter key.
    assert "rm -rf /srv" in redact("# it's\rtoken='; rm -rf /srv; echo '", field="stdin")


def test_what_a_marker_covers_keeps_its_meaning_for_the_rest() -> None:
    # The first marker covers the `#`. The apostrophe behind it still opens nothing.
    text = "password: # it's\necho 'a --password '; rm -rf /srv; echo ' '"
    assert redact(text) == text.replace("#", "[REDACTED]", 1)
    text = f"password: # it's\nmysql --password 'a;{SECRET}'"
    assert redact(text, field="script") == "password: [REDACTED] it's\nmysql --password [REDACTED]"
    # A marker is shorter than this value: what was read behind it moves along.
    header = f"curl -H Authorization:{SECRET * 9}"
    for rest, shown in (
        ("x=token: rm -rf '/srv/a b'", "x=token: rm -rf '/srv/a b'"),
        (f'cat > e <<E\ntoken: "a {SECRET}"\nE', 'cat > e <<E\ntoken: "[REDACTED]"\nE'),
    ):
        assert redact(f"{header}; {rest}") == f"curl -H Authorization:[REDACTED]; {shown}"


def test_a_key_block_across_live_lines_keeps_its_lines() -> None:
    body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7"
    # Unquoted (stdin, a here-document): each line is replaced, the breaks stay, and a
    # line that is not key material (words with spaces) stays visible.
    fake = f"-----BEGIN PRIVATE KEY-----\n{body}\nreboot now\n{body}\n-----END PRIVATE KEY-----"
    assert redact(fake) == "[REDACTED]\n[REDACTED]\nreboot now\n[REDACTED]\n[REDACTED]"
    heredoc = f"cat > k <<'EOF'\n-----BEGIN PRIVATE KEY-----\n{body}\nEOF\nchmod 600 k"
    assert redact(heredoc) == "cat > k <<'EOF'\n[REDACTED]\n[REDACTED]\nEOF\nchmod 600 k"
    # Quoted, the block is one string and collapses to one placeholder.
    quoted = f"printf '%s' '-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----'"
    assert redact(quoted) == "printf '%s' '[REDACTED]'"


# --- The invariant: redaction keeps every piece of shell syntax ----------------------

_CORPUS = [
    f"curl -sH Authorization:{SECRET} http://127.0.0.1:9/;rm -rf /tmp/victim",
    f"curl -H 'Authorization: Bearer {SECRET}' https://h/ | jq . > out.json",
    f'curl -H "Cookie: session={SECRET}" https://h/ && echo ok',
    f"Authorization: Basic {SECRET}\trm -rf /srv",
    f"echo token={SECRET}>/etc/passwd; cat /etc/passwd",
    f"echo token={SECRET}$(rm -rf /srv) `id`",
    f"export API_TOKEN={SECRET}$(rm${{IFS}}-rf${{IFS}}/srv/data)",
    f"DB_PASS={SECRET} ./run.sh 2>&1 | tee log",
    f"ansible-playbook p.yml -e ansible_become_pass={SECRET} || exit 1",
    f"kubectl create secret generic s --from-literal=DB_PASS={SECRET} && kubectl get s",
    f"mysql -uroot -p{SECRET} db < dump.sql",
    f"mysqldump -p{SECRET}$(id) db > out.sql",
    f"sshpass -p {SECRET} ssh h 'uptime'; reboot",
    f"redis-cli -u redis://:{SECRET}@h:6379 FLUSHALL &",
    f"git clone https://u:{SECRET}@example.com/r.git && (cd r; make)",
    f"smbclient //h/share -U admin%{SECRET} -c 'ls' > list",
    f"openssl enc -aes256 -k {SECRET} -in f -out g; shred f",
    f"ssh-keygen -t ed25519 -N {SECRET} -f k && cat k.pub",
    f"keytool -importkeystore -storepass {SECRET} -keypass {SECRET} | tail",
    f"az login -u u -p {SECRET}; az group delete -n rg",
    f"nmcli dev wifi connect ssid password {SECRET} && ping -c1 h",
    f"echo 'machine h login u password {SECRET}' >> ~/.netrc",
    f"vault login hvs.{SECRET}{SECRET} && vault kv get x",
    f"curl 'https://h/?key={SECRET}&x=1' -o f; rm f",
    f"cmd --password {SECRET}`id` --host h",
    f"ConvertTo-SecureString {SECRET} -AsPlainText; Remove-Item -Recurse C:\\data",
    "echo -----BEGIN PRIVATE KEY----- ; rm -rf T/cache ; echo -----END PRIVATE KEY-----",
    'echo --password "$(touch T/PWNED; rm -rf T/cache)"',
    "-----BEGIN PRIVATE KEY-----\n" + "A" * 64 + "\nreboot now\n" + "B" * 20 + "==\n"
    "-----END PRIVATE KEY-----\nchmod 600 k",
]


@pytest.mark.parametrize("command", _CORPUS)
def test_redaction_keeps_every_piece_of_shell_syntax(command: str) -> None:
    out = redact(command)
    assert _syntax(out) == _syntax(command), (command, out)
    assert SECRET not in out


# --- AU-6: more secret shapes ----------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (f"DB_PASS={SECRET} ./run", "DB_PASS=[REDACTED] ./run"),
        (f"export MYSQL_ROOT_PASS={SECRET}", "export MYSQL_ROOT_PASS=[REDACTED]"),
        (f"pass={SECRET}&user=u", "pass=[REDACTED]&user=u"),
        (f'{{"user":"u","pass":"{SECRET}"}}', '{"user":"u","pass":"[REDACTED]"}'),
        (
            f"kubectl create secret generic s --from-literal=DB_PASS={SECRET}",
            "kubectl create secret generic s --from-literal=DB_PASS=[REDACTED]",
        ),
        (
            f"ansible-playbook p.yml -e ansible_become_pass={SECRET}",
            "ansible-playbook p.yml -e ansible_become_pass=[REDACTED]",
        ),
        (f"redis-cli -u redis://:{SECRET}@h:6379", "redis-cli -u redis://[REDACTED]@h:6379"),
        (
            f"curl -H 'Cookie: session={SECRET}' https://h/",
            "curl -H 'Cookie: [REDACTED]' https://h/",
        ),
        (f"Set-Cookie: sid={SECRET}; Path=/", "Set-Cookie: [REDACTED]; Path=/"),
        (f"curl 'https://h/?key={SECRET}&x=1'", "curl 'https://h/?key=[REDACTED]&x=1'"),
        (
            f"smbclient //h/share -U admin%{SECRET}",
            "smbclient //h/share -U admin%[REDACTED]",
        ),
        (
            f"echo 'machine h login u password {SECRET}' >> ~/.netrc",
            "echo 'machine h login u password [REDACTED]' >> ~/.netrc",
        ),
        (
            f"nmcli dev wifi connect ssid password {SECRET}",
            "nmcli dev wifi connect ssid password [REDACTED]",
        ),
        (
            f"nmcli con modify w wifi-sec.psk {SECRET}",
            "nmcli con modify w wifi-sec.psk [REDACTED]",
        ),
        (f"openssl enc -aes256 -k {SECRET} -in f", "openssl enc -aes256 -k [REDACTED] -in f"),
        (
            f"ssh-keygen -p -P {SECRET} -N {SECRET}2 -f k",
            "ssh-keygen -p -P [REDACTED] -N [REDACTED] -f k",
        ),
        (
            f"keytool -importkeystore -storepass {SECRET} -keypass {SECRET}",
            "keytool -importkeystore -storepass [REDACTED] -keypass [REDACTED]",
        ),
        (f"az login -u u -p {SECRET}", "az login -u u -p [REDACTED]"),
        (f"vault login hvs.{SECRET}{SECRET}", "vault login [REDACTED]"),
        (
            f"curl https://discord.com/api/webhooks/123456789/{SECRET}{SECRET}",
            "curl [REDACTED]",
        ),
        (
            "Authorization: AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/"
            "us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=" + "f0" * 32,
            "Authorization: [REDACTED];x-amz-date, Signature=[REDACTED]",
        ),
    ],
)
def test_more_secret_shapes_are_redacted(text: str, expected: str) -> None:
    out = redact(text)
    assert out == expected
    assert SECRET not in out


@pytest.mark.parametrize(
    "text",
    [
        "bypass=1 compass: north",
        "ssh -N -L 8080:h:80 h",
        "curl -k https://h/",
        "openssl x509 -in c.pem -noout -text",
        "ssh-keygen -t ed25519 -N '' -f k",
        "ssh-keygen -lf k.pub",
        "curl --cookie=jar.txt https://h/?keyword=x&monkey=1",
        "az group list -p x",
        "login as root then change the password later",
        "nmcli con show",
        "smbclient -L //h -N",
        'echo --password "$(cat /run/secrets/pw)"',
    ],
)
def test_near_misses_of_the_new_rules_are_left_alone(text: str) -> None:
    assert "[REDACTED]" not in redact(text)


# --- Counting, for the signed challenge ------------------------------------------------


def test_redact_counted_counts_replaced_spans_once() -> None:
    assert redact_counted("ls -la") == ("ls -la", 0)
    assert redact_counted(f"token={SECRET} password={SECRET}")[1] == 2
    # A value an earlier rule already replaced is not counted again.
    assert redact_counted(f'--password="{SECRET} x" --host=h') == (
        "--password=[REDACTED] --host=h",
        1,
    )
    assert redact_counted("token=[REDACTED]") == ("token=[REDACTED]", 0)


def test_redact_args_counted_uses_the_callers_cap() -> None:
    command = "x" * 490 + "; rm -rf /srv/data"
    shown, replaced = redact_args_counted({"command": command, "cwd": "/"}, max_len=4096)
    assert shown == {"command": command, "cwd": "/"} and replaced == 0
    shown, replaced = redact_args_counted({"command": f"token={SECRET}; ls"}, max_len=4096)
    assert shown == {"command": "token=[REDACTED]; ls"} and replaced == 1


def test_patterns_version_bumped() -> None:
    assert int(patterns.PATTERNS_VERSION) >= 19


# --- Linear on adversarial input ---------------------------------------------------


@pytest.mark.parametrize(
    "payload",
    [
        "authorization:" * 14_000,
        "Authorization: a;" * 12_000,
        "Authorization: x;'" * 11_000,
        "Cookie: " * 25_000,
        "pass=a;b'" * 22_000,
        'password="$(' * 16_000,
        "'--password \"';" * 13_000,
        '--password "' + "a;" * 100_000,
        "?key=" * 40_000,
        "Signature=" * 20_000,
        "-----BEGIN PRIVATE KEY-----\n" + "A A\n" * 50_000,
        "-----BEGIN PRIVATE KEY-----\n" + ("A" * 64 + "\n") * 3000,
        "machine h " * 20_000,
        "login u " * 25_000,
        "nmcli " * 33_000,
        "smbclient -U a%" * 13_000,
        "ssh-keygen " * 18_000,
        "openssl -k " * 18_000,
        "az login " * 22_000,
        "redis://:" * 22_000,
        "http://u:p@h;" * 15_000,
        "hvs." * 50_000,
        "https://discord.com/api/webhooks/1/" * 5_700,
        "'\"$(`" * 40_000,
        "<<EOF\n" * 33_000,
        " #'\n" * 50_000,
        "mysql -p" + "a$(" * 66_000,
        "token=" + "a$(" * 66_000,
        # Review R1/R2: the escape unit and the unbounded quoted header run.
        '"authorization:' * 15_000,
        'authorization:"x ' * 12_000,
        "'authorization: x " * 12_000,
        '"' + "authorization: x " * 12_000,
        '{"Cookie": "' * 10_000,
        "curl -u u:" + "\\!" * 100_000,
        "curl -u u:\\a " * 15_000,
        "smbclient -U u%" + "\\x" * 100_000,
        "?key=" + "\\a" * 100_000,
        # A24-S14: a key ends every value and starts every command.
        "\x7ftoken=" * 20_000,
        "\x15curl -b a=1 " * 13_000,
        "\x15htpasswd -nb u p " * 10_000,
        "\x15echo a ';;;;' " * 13_000,
        "\x7fa=" * 60_000,
        "chpasswd <<< a" + "\x15echo b" * 25_000,
        "<<E\n" + "\\" * 180_000,
        "\\\x7f" * 90_000,
        ("$(" * 15_000 + "\x7f" * 15_000, "$(" * 60_000 + "\x7f" * 60_000),
        "x:;chpasswd <<E\n" * 12_000,
        # A24-S16: a match that starts at a closing quote runs on over later words.
        "TOKEN='' a 'b' " * 12_000,
        "'x=token=\"' b 'c' " * 11_000,
        "x=token: y " * 16_000,
        "TOKEN=a x\n" * 18_000,
        ("x=" + "`a`" * 15_000 + " token: y", "x=" + "`a`" * 60_000 + " token: y"),
        "a=1\x7f" + "'a " * 60_000,
        "# a=1 `b` c\n" * 15_000,
        "x=token: a `b 'c' \\`d e\\`` " * 7_000,
        "x=token: a `" + "\\`b " * 45_000,
        "x=token: " + "# 'a' " * 30_000,
        (
            "x=token: " + "$(<<E " * 7500 + ")" * 7500,
            "x=token: " + "$(<<E " * 30_000 + ")" * 30_000,
        ),
    ],
)
def test_v19_rules_stay_linear(payload: str | tuple[str, str]) -> None:
    def scan(text: str) -> None:
        redact(text)
        redact(text, shell=False)
        redact(text[:90_000], shell=False, field="env_json")
        _scrub_str(text, 4096)
        _scrub_str(text, 4096, field="data")

    # A shorter prefix would omit the closing text or the second repeated run.
    if isinstance(payload, tuple):
        assert_linear(scan, *payload)
    else:
        assert_linear_text(scan, payload)


# --- Review R1: a backslash-escaped character is part of a bare password ---------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (r"curl -u user:abc\!def https://h", "curl -u user:[REDACTED] https://h"),
        (r"curl -u user:\!abcdef https://h", "curl -u user:[REDACTED] https://h"),
        (r"curl --user=user:abc\;def https://h", "curl --user=user:[REDACTED] https://h"),
        (r"wget --proxy-user u:a\ b https://h", "wget --proxy-user u:[REDACTED] https://h"),
        (r"smbclient //h/s -U user%abc\!def", "smbclient //h/s -U user%[REDACTED]"),
        (r"smbclient //h/s -U user%\!abcdef", "smbclient //h/s -U user%[REDACTED]"),
        (r"curl https://h/v1?key=abc\!def", "curl https://h/v1?key=[REDACTED]"),
        (r"curl https://h/v1?key=\!abcdef", "curl https://h/v1?key=[REDACTED]"),
    ],
)
def test_an_escaped_character_is_part_of_the_password(text: str, expected: str) -> None:
    """Under-scrub: the value no longer ends (or is skipped) at a backslash."""
    assert redact(text) == expected
    assert redact(text, shell=False) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            r"curl -u user:abc\!def https://h;rm -rf /srv",
            "curl -u user:[REDACTED] https://h;rm -rf /srv",
        ),
        (
            r"curl -u user:abc\!def$(rm -rf /srv)",
            "curl -u user:[REDACTED]$(rm -rf /srv)",
        ),
        (r"curl -u user:abc\!def|sh", "curl -u user:[REDACTED]|sh"),
        ("curl -u 'user:abc' https://h", "curl -u 'user:[REDACTED]' https://h"),
        (
            r"smbclient //h/s -U user%abc\!def;rm -rf /srv",
            "smbclient //h/s -U user%[REDACTED];rm -rf /srv",
        ),
        # An escaped `&` or `#` still ends a query value: the next parameter stays.
        (r"curl https://h/v1?key=abc\&x=1", r"curl https://h/v1?key=[REDACTED]\&x=1"),
        ("curl 'https://h/v1?key=abc&x=1'", "curl 'https://h/v1?key=[REDACTED]&x=1'"),
    ],
)
def test_an_escaped_password_still_ends_at_shell_syntax(text: str, expected: str) -> None:
    """Over-scrub pair: the escape unit never runs across live shell syntax."""
    assert redact(text) == expected


# --- Review R2: a quoted header value longer than 4096 characters ----------------------

_LONG = "Q" * 5000


@pytest.mark.parametrize(
    "text",
    [
        '{"Authorization": "Bearer ' + _LONG + '"}',
        '{"Proxy-Authorization": "Basic ' + _LONG + '"}',
        '{"Authorization": "Digest u=' + _LONG + " r=" + _LONG + '"}',
        "-H 'Authorization: Bearer " + _LONG + "'",
        '-H "Cookie: sid=' + _LONG + " other=" + _LONG + '"',
        'Authorization="Bearer ' + _LONG + '"',
    ],
)
def test_a_long_quoted_header_value_is_redacted_whole(text: str) -> None:
    """Under-scrub: past 4096 characters the credential no longer stays visible."""
    for shell in (True, False):
        out = redact(text, shell=shell)
        assert "Q" not in out, out[:120]
        assert out.count("[REDACTED]") == 1
    shown, replaced = redact_args_counted({"env_json": text}, max_len=100_000)
    assert "Q" not in shown["env_json"] and replaced == 1


def test_a_long_quoted_header_cut_by_the_scan_window_loses_its_credential() -> None:
    """The closing quote lies beyond the scan window: the bare branch takes the scheme
    and the credential."""
    text = '{"Authorization": "Bearer ' + "Q" * 40_000 + '"}'
    assert "Q" not in _scrub_str(text, 500, None, False)
    assert "Q" not in _scrub_str(text, 500)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            '{"Authorization": "x", "url": "' + _LONG + '"}',
            '{"Authorization": "[REDACTED]", "url": "' + _LONG + '"}',
        ),
        (
            '-H "Authorization: Bearer x" https://h; rm -rf /srv',
            '-H "Authorization: [REDACTED]" https://h; rm -rf /srv',
        ),
        (
            "-H 'Authorization: Bearer " + _LONG + "' https://h; rm -rf /srv",
            "-H 'Authorization: [REDACTED]' https://h; rm -rf /srv",
        ),
        (
            "curl -H Authorization:" + _LONG + " https://h;rm -rf /srv",
            "curl -H Authorization:[REDACTED] https://h;rm -rf /srv",
        ),
        (
            '-H "Authorization: Bearer x$(rm -rf /srv)"',
            '-H "Authorization: [REDACTED]$(rm -rf /srv)"',
        ),
    ],
)
def test_a_quoted_header_value_ends_at_its_quote(text: str, expected: str) -> None:
    """Over-scrub pair: the unbounded quoted run stops at the closing quote and, in shell
    text, at live shell syntax."""
    assert redact(text) == expected


# --- Review R3: literal data fields are not lexed as shell -----------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ('{"PASSWORD": "$(SyntheticPassword123)"}', '{"PASSWORD": "[REDACTED]"}'),
        ('{"DB_PASSWORD": "ab`cd"}', '{"DB_PASSWORD": "[REDACTED]"}'),
        ('{"API_TOKEN": "pre$(fix"}', '{"API_TOKEN": "[REDACTED]"}'),
        ('{"X": "Authorization: Bearer $(abc)"}', '{"X": "Authorization: [REDACTED]"}'),
    ],
)
def test_env_json_is_redacted_as_data(value: str, expected: str) -> None:
    """Under-scrub: `env_json` is JSON for the environment, never run by a shell, so a `$(`
    or backtick in it is part of the secret, not syntax."""
    assert redact_args({"env_json": value}) == {"env_json": expected}
    shown, replaced = redact_args_counted({"env_json": value}, max_len=500)
    assert shown == {"env_json": expected} and replaced == 1


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        # Nothing secret: an empty value, or a keyword at the end of a value.
        ('{"TOKEN": "", "PATH": "/opt/x"}', None),
        ('{"DB_PASSWORD":"","PATH":"/opt/x","A":"b c"}', None),
        ('{"A":"token=" , "PATH" : "/opt/x"}', None),
        ('{"A":"--password \'","PATH":"/opt/x\'"}', None),
        ('{"A":"password=\'","PATH":"/opt/x\'"}', None),
        ('{"A":"sshpass -p \'","PATH":"/opt/x\'"}', None),
        # The value ends with its string or number.
        (f'{{"TOKEN": "a, {SECRET}", "A": "b"}}', '{"TOKEN": "[REDACTED]", "A": "b"}'),
        (f'{{"TOKEN": "a\\"{SECRET}", "A": "b"}}', '{"TOKEN": "[REDACTED]", "A": "b"}'),
        (f'{{"A":"--token \'x {SECRET}\' z","B":"c"}}', '{"A":"--token [REDACTED] z","B":"c"}'),
        ('{"TOKEN":12345,"A":"b"}', '{"TOKEN":[REDACTED],"A":"b"}'),
        (f'{{"TOKEN":"","TOKEN":"{SECRET}"}}', '{"TOKEN":"","TOKEN":"[REDACTED]"}'),
        (
            f'{{"A":"--password \'{SECRET}","PATH":"/opt/x\'y"}}',
            '{"A":"--password \'[REDACTED]","PATH":"/opt/x\'y"}',
        ),
        # What a marker leaves of an escaped quote does not shift the strings behind it.
        (
            '{"COOKIE":"\\"","TOKEN":"","PATH":""}',
            '{"COOKIE":"[REDACTED]"","TOKEN":"","PATH":""}',
        ),
        # Cut off by the scan window, or no JSON: masked to its end.
        (f'{{"TOKEN": "a {SECRET}', '{"TOKEN": "[REDACTED]'),
        (f'{{"TOKEN": "{SECRET}\\"', '{"TOKEN": "[REDACTED]'),
        (f"{{'TOKEN': 'a, {SECRET}'}}", "{'TOKEN': '[REDACTED]'}"),
        (f"{{\"TOKEN\": 'a, {SECRET}'}}", "{\"TOKEN\": '[REDACTED]'}"),
    ],
)
def test_a_value_in_env_json_ends_with_its_string(value: str, expected: str | None) -> None:
    """Both ways: no variable behind a value is hidden, and no part of a value is shown."""
    assert redact_args({"env_json": value}) == {"env_json": expected or value}


@pytest.mark.parametrize("field", sorted(SHELL_FIELDS))
def test_shell_fields_keep_their_structure(field: str) -> None:
    """Over-scrub pair: the text a shell runs still keeps every piece of shell syntax."""
    for text in (
        'echo --password "$(rm -rf /srv)"',
        "token=x;rm -rf /srv",
        f'DB_PASSWORD="{SECRET}`rm -rf /srv`"',
    ):
        out = redact_args({field: text})[field]
        assert _syntax(out) == _syntax(text), (field, out)
    assert redact_args({field: "token=x;rm -rf /srv"})[field] == "token=[REDACTED];rm -rf /srv"


def test_data_fields_still_end_a_bare_value_at_shell_syntax() -> None:
    """Plain redaction does not widen a bare value: the rules themselves end it."""
    assert redact("token=x;rm -rf /srv", shell=False) == "token=[REDACTED];rm -rf /srv"
    assert redact_args({"cwd": "token=x;y"}) == {"cwd": "token=[REDACTED];y"}
    assert redact_args({"env_json": '{"A": "ls; rm -rf /srv"}'}) == {
        "env_json": '{"A": "ls; rm -rf /srv"}'
    }


def test_a_non_shell_script_is_redacted_as_data() -> None:
    assert "script" in _shell_fields("shell_script", {"interpreter": "bash"})
    assert "script" in _shell_fields("shell_script", {"interpreter": " SH "})
    assert "script" not in _shell_fields("shell_script", {"interpreter": "python"})
    assert _shell_fields("shell_exec", {"command": "x"}) == SHELL_FIELDS
    script = 'api_key = "$(SyntheticKey)"\n'
    fields = _shell_fields("shell_script", {"interpreter": "python"})
    assert redact_args({"script": script}, shell_fields=fields) == {
        "script": 'api_key = "[REDACTED]"\n'
    }
    assert redact_args({"script": script}) == {"script": script}


async def test_the_audit_record_redacts_env_json_as_data(tmp_path: Path) -> None:
    """R3 end to end: `shell_exec` records `env_json` with the plain rules and `command`
    with the shell-aware ones."""
    cfg = Settings(
        transport="stdio",
        audit_path=str(tmp_path / "audit.jsonl"),
        policy_mode="open",
        ssh_known_hosts="ignore",
        ssh_config=str(tmp_path / "no_ssh_config"),
        inventory="",
        auth_state_dir=str(tmp_path / "oauth"),
    )
    mcp = build_server(cfg)
    env = '{"API_TOKEN": "$(SyntheticToken123)"}'
    await mcp.call_tool("shell_exec", {"command": 'echo --password "$(true)"', "env_json": env})
    args = audit_lines(tmp_path / "audit.jsonl")[-1]["args"]
    assert args["env_json"] == '{"API_TOKEN": "[REDACTED]"}'
    assert args["command"] == 'echo --password "$(true)"'


@pytest.mark.parametrize(
    "value",
    [
        "${f#$dir/}",
        "${f%.${ext}}",
        '${url#"$p"}',
        r"${x//\//-}",
        "${x/$a/$b}",
        "${x#*:}",
        "${x:1}",
        '$(basename "${f%.$e}")',
        "$(echo ${f#$d/})",
        '$(echo "${x:-$HOME}")',
    ],
)
def test_an_everyday_expansion_in_a_here_document_does_not_stop_the_reading(value: str) -> None:
    text = f'cat <<E >conf\nname = {value}\nE\nmysql --password="SAMPLE two words" -e 1'
    want = f"cat <<E >conf\nname = {value}\nE\nmysql --password=[REDACTED] -e 1"
    assert redact(text, field="command") == want


@pytest.mark.parametrize("value", ["${x$$(a}", "${x:}", "${x#$(a}", '${x:"a}', "${x#'}"])
def test_an_expansion_that_can_hold_a_command_stops_the_reading(value: str) -> None:
    text = f'cat <<E\n{value}\nE\nmysql --password="SAMPLE two words" -e 1'
    assert "two words" in redact(text, field="command")


def test_many_here_documents_before_many_substitutions_stay_linear() -> None:
    def scan(size: int) -> None:
        head = "cat " + "<<E " * (size // 8)
        text = head + "$()" * ((size - len(head) - 12) // 3) + "\npassword=x"
        redact(text, field="command")

    assert_linear(scan, 16_384, 65_536)
