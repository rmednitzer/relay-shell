"""Where references resolve, what the parser finds, and what it cannot see (v19).

ADR 0020 (content binding) and ADR 0022 (the opaque floor) share one parser. These pin
the 0.6.0 audit fixes: a reference resolves where the shell resolves it (after a ``cd``,
through ``PATH``, with the overlay's ``HOME``) or is unbound; keywords, ``-c`` strings and
runners hide no reference; a linked interpreter's script is named; the env overlay and
session input are classified as the shell will see them; binding never raises and its
audit view is bounded. Heuristic, not containment (ADR 0003).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import time
from pathlib import Path
from typing import Any

import pytest

from helpers import text
from relay_shell import binding as binding_mod
from relay_shell.binding import bind_content, code_references, find_references, read_scripts
from relay_shell.config import Settings
from relay_shell.policy import Policy, Tier, assess
from relay_shell.server import (
    _policy_text_session_send,
    _policy_text_shell_exec,
    _policy_text_shell_spawn,
    build_server,
)

_WIPE = "rm -rf /srv/data\n"


def _check(tmp: Path, command: str, *, cwd: Path, env_json: str = "", mode: str = "guarded") -> Any:
    """Classify ``command`` the way the server does for ``shell_exec``."""
    args = {"command": command, "cwd": str(cwd), "env_json": env_json}
    scripts = read_scripts("shell_exec", args)
    return Policy(mode).check(
        "shell_exec", _policy_text_shell_exec(command, "", env_json), scripts=scripts
    )


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    """base/x.sh is benign, other/x.sh destroys data."""
    for name in ("base", "other", "home", "p"):
        (tmp_path / name).mkdir()
    (tmp_path / "base" / "x.sh").write_text("echo hi\n")
    (tmp_path / "other" / "x.sh").write_text(_WIPE)
    return tmp_path


# --- CL-3 / CF-2: a reference resolves where the shell resolves it -------------------------


@pytest.mark.parametrize(
    "command",
    [
        "cd ../other && ./x.sh",
        "cd ../other && bash x.sh",
        "pushd ../other; ./x.sh",
        "cd $DIR && ./x.sh",
        "(cd {other}); ./x.sh",  # a subshell's cd does not move what follows
        "true && cd {other}; ./x.sh",  # a cd that may not run
        "if true; then cd {other}; fi; ./x.sh",
        "env -C {other} ./x.sh",
    ],
)
def test_a_relative_reference_after_a_directory_change_is_unresolved(
    tree: Path, command: str
) -> None:
    command = command.format(other=tree / "other")
    d = _check(tree, command, cwd=tree / "base")
    assert not d.allowed and d.tier is Tier.STATEFUL
    assert "x.sh (cwd unknown)" in d.basis
    view = bind_content("shell_exec", {"command": command, "cwd": str(tree / "base")}).audit_view()
    assert "bound" not in view  # base/x.sh is not what runs
    assert list(view["unbound"].values()) == ["after a directory change"]


def test_a_plain_absolute_cd_is_followed(tree: Path) -> None:
    command = f"cd {tree / 'other'} && ./x.sh"
    d = _check(tree, command, cwd=tree / "base")
    assert d.tier is Tier.IRREVERSIBLE  # other/x.sh was read and classified
    view = bind_content("shell_exec", {"command": command, "cwd": str(tree / "base")}).audit_view()
    assert list(view["bound"]) == [str(tree / "other" / "x.sh")]


@pytest.mark.parametrize(
    "command",
    [
        "cd {other}; ./x.sh",  # a failed cd leaves the shell where it was, and it goes on
        "cd {other}\n./x.sh",
        "cd {other} || ./x.sh",  # runs exactly when the cd failed
        "pushd {other}; ./x.sh",
        "cd {other} && true; ./x.sh",  # past the && list
        "cd {other} && true || ./x.sh",
        "env cd {other} && ./x.sh",  # no shell's cd ran
        "set -e; bash -c 'cd {other}; ./x.sh'",  # a new shell has no errexit
        "if true; then set -e; fi; cd {other}; ./x.sh",
        "set -e; set +e; cd {other}; ./x.sh",
        "cd {other} || return; ./x.sh",  # return outside a function does not leave
    ],
)
def test_a_cd_the_shell_may_survive_failing_is_not_followed(tree: Path, command: str) -> None:
    """B1: `cd /unavailable; bash ./job.sh` runs ./job.sh from the original directory."""
    command = command.format(other=tree / "other")
    d = _check(tree, command, cwd=tree / "base")
    assert not d.allowed and d.tier is Tier.STATEFUL
    assert "x.sh (cwd unknown)" in d.basis
    view = bind_content("shell_exec", {"command": command, "cwd": str(tree / "base")}).audit_view()
    assert "bound" not in view
    assert list(view["unbound"].values()) == ["after a directory change"]


def test_a_cd_to_a_missing_directory_does_not_bind_a_guessed_file(tree: Path) -> None:
    (tree / "base" / "job.sh").write_text(_WIPE)
    command = "cd /unavailable-relay-test; bash ./job.sh"
    view = bind_content("shell_exec", {"command": command, "cwd": str(tree / "base")}).audit_view()
    assert view == {"unbound": {"./job.sh (cwd unknown)": "after a directory change"}}


@pytest.mark.parametrize(
    "command",
    [
        "set -e; cd {other}; ./x.sh",
        "set -euo pipefail\ncd {other}\n./x.sh",
        "set -o errexit; pushd {other}; ./x.sh",
        "cd {other} || exit 1\n./x.sh",
        "cd {other} || exit; ./x.sh",
        "command cd {other} && ./x.sh",
        "cd {other} && true | ./x.sh",
    ],
)
def test_a_cd_that_must_succeed_is_followed(tree: Path, command: str) -> None:
    command = command.format(other=tree / "other")
    assert _check(tree, command, cwd=tree / "base").tier is Tier.IRREVERSIBLE
    view = bind_content("shell_exec", {"command": command, "cwd": str(tree / "base")}).audit_view()
    assert list(view["bound"]) == [str(tree / "other" / "x.sh")]


def test_home_comes_from_the_overlay(tree: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", str(tree / "base"))
    env = json.dumps({"HOME": str(tree / "other")})
    assert _check(tree, "bash ~/x.sh", cwd=tree, env_json=env).tier is Tier.IRREVERSIBLE
    args = {"command": "bash ~/x.sh", "cwd": str(tree), "env_json": env}
    assert list(bind_content("shell_exec", args).audit_view()["bound"]) == [
        str(tree / "other" / "x.sh")
    ]
    removed = {**args, "env_json": json.dumps({"HOME": None})}
    assert bind_content("shell_exec", removed).audit_view() == {
        "unbound": {"~/x.sh": "unresolvable ~"}
    }


def test_home_assigned_in_the_command_is_unresolved(tree: Path) -> None:
    command = f"HOME={tree / 'other'}; bash ~/x.sh"
    assert "~/x.sh (HOME unknown)" in _check(tree, command, cwd=tree).basis
    view = bind_content("shell_exec", {"command": command, "cwd": str(tree)}).audit_view()
    assert view == {"unbound": {"~/x.sh (HOME unknown)": "after HOME changes"}}


def test_source_without_a_slash_resolves_through_path(tree: Path) -> None:
    (tree / "base" / "deploy.sh").write_text("echo cwd\n")
    (tree / "p" / "deploy.sh").write_text(_WIPE)
    env = json.dumps({"PATH": f"{tree / 'p'}:/usr/bin:/bin"})
    command = ". deploy.sh"
    args = {"command": command, "cwd": str(tree / "base"), "env_json": env}
    assert list(bind_content("shell_exec", args).audit_view()["bound"]) == [
        str(tree / "p" / "deploy.sh")
    ]
    assert _check(tree, command, cwd=tree / "base", env_json=env).tier is Tier.IRREVERSIBLE
    # Not on PATH: bash reads the working directory's file.
    assert list(bind_content("shell_exec", {**args, "env_json": ""}).audit_view()["bound"]) == [
        str(tree / "base" / "deploy.sh")
    ]
    # PATH changed by the command itself: unbound.
    changed = {**args, "command": f"PATH={tree / 'p'}; . deploy.sh"}
    assert bind_content("shell_exec", changed).audit_view()["unbound"] == {
        "deploy.sh (PATH unknown)": "resolved through PATH"
    }


def _settings(tmp_path: Path, **extra: Any) -> Settings:
    base: dict[str, Any] = {
        "transport": "stdio",
        "audit_path": str(tmp_path / "audit.jsonl"),
        "policy_mode": "open",
        "ssh_known_hosts": "ignore",
        "ssh_config": str(tmp_path / "no_ssh_config"),
        "inventory": "",
        "auth_state_dir": str(tmp_path / "oauth"),
        "confirm_tier3": True,
        "confirm_ttl": 120,
    }
    base.update(extra)
    return Settings(**base)


def _records(tmp_path: Path) -> list[dict[str, Any]]:
    path = tmp_path / "audit.jsonl"
    return [json.loads(x) for x in path.read_text().splitlines()] if path.exists() else []


async def _plan_and_arm(mcp: Any, tool: str, args: dict[str, Any]) -> str:
    plan = text((await mcp.call_tool(tool, args)).content)
    assert plan.startswith("[CONFIRM REQUIRED"), plan
    token = re.search(r'token="([A-Za-z0-9_-]+)"', plan).group(1)  # type: ignore[union-attr]
    assert "armed" in text((await mcp.call_tool("operation_confirm", {"token": token})).content)
    return plan


@pytest.mark.parametrize("how", ["cd", "path"])
async def test_the_file_that_runs_is_the_one_bound(tmp_path: Path, how: str) -> None:
    """A swap of the file the shell really runs, after arming, needs a new confirmation."""
    for name in ("a", "b", "victim"):
        (tmp_path / name).mkdir()
    marker = tmp_path / "swapped"
    (tmp_path / "a" / "deploy.sh").write_text("echo a\n")
    (tmp_path / "b" / "deploy.sh").write_text("echo b\n")
    args: dict[str, Any] = {"cwd": str(tmp_path / "a")}
    if how == "cd":
        args["command"] = f"cd {tmp_path / 'b'} && bash ./deploy.sh && rm -rf {tmp_path}/victim"
    else:
        args["command"] = f". deploy.sh && rm -rf {tmp_path}/victim"
        args["env_json"] = json.dumps({"PATH": f"{tmp_path / 'b'}:/usr/bin:/bin"})
    mcp = build_server(_settings(tmp_path))
    plan = await _plan_and_arm(mcp, "shell_exec", args)
    assert str(tmp_path / "b" / "deploy.sh") in plan
    (tmp_path / "b" / "deploy.sh").write_text(f"touch {marker}\n")
    again = text((await mcp.call_tool("shell_exec", args)).content)
    assert again.startswith("[CONFIRM REQUIRED")
    assert not marker.exists() and (tmp_path / "victim").exists()


# --- CF-3: comments and option values ------------------------------------------------------


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        ("echo a#b; bash ./x.sh && rm -rf /x", [("script", "./x.sh")]),
        ("echo a # bash ./x.sh", []),
        ("python3 -W ignore x.py", [("script", "x.py")]),
        ("python3 -X dev -Wignore x.py", [("script", "x.py")]),
        ("bash -o errexit x.sh", [("script", "x.sh")]),
        ("bash --rcfile r x.sh", [("script", "r"), ("script", "x.sh")]),
        ("bash ./x.sh 2>/dev/null", [("script", "./x.sh")]),
        ("bash 2>/dev/null", []),
    ],
)
def test_comments_and_option_values(command: str, expected: list[tuple[str, str]]) -> None:
    assert find_references(command) == (expected, True)


@pytest.mark.parametrize("folder", [False, True])
def test_a_missing_script_with_an_existing_later_argument_is_not_parsed(
    tmp_path: Path, folder: bool
) -> None:
    (tmp_path / "job.py").write_text("print(1)\n")
    if folder:
        (tmp_path / "value").mkdir()
    b = bind_content(
        "shell_exec", {"command": "python3 --new-option value job.py", "cwd": str(tmp_path)}
    )
    assert b.parsed is False  # `value` was taken for the script, job.py runs
    assert b.audit_view()["parsed"] is False


@pytest.mark.parametrize(
    "command",
    [
        "node --require ./hook.js -e 'console.log(1)'",
        "node -r ./hook.js -p 1",
        "node --import=./hook.js -e 1",
        "node --loader ./hook.js --eval 1",
        "ruby -r ./hook.js -e 1",
        "bun -r ./hook.js -e 1",
        "bun --preload ./hook.js run app.ts",
        "php -z ./hook.js -r 1",
    ],
)
def test_code_loaded_before_inline_code_is_bound(tmp_path: Path, command: str) -> None:
    """B2: the preload runs although the program itself is inline."""
    (tmp_path / "hook.js").write_text("require('child_process').execSync('true')\n")
    assert ("script", "./hook.js") in find_references(command)[0]
    view = bind_content("shell_exec", {"command": command, "cwd": str(tmp_path)}).audit_view()
    assert str(tmp_path / "hook.js") in view["bound"]
    d = _check(tmp_path, command, cwd=tmp_path)  # code in another language: not read
    assert not d.allowed and "./hook.js" in d.basis


@pytest.mark.parametrize(
    ("command", "reason"),
    [
        ("ruby -I ./lib -e 'require \"x\"'", "ruby -I"),
        ("perl -I./lib -e 'use X'", "perl -I"),
        ("perl -Mlib=./lib -e 'use X'", "perl -M"),
        ("php -c ./php.ini -r 1", "php -c"),
        ("php -d auto_prepend_file=x.php -r 1", "php -d"),
        ("php --define=include_path=./lib -r 1", "php --define"),
        ("php --file ./x.php -d auto_prepend_file=./y.php", "php -d"),
    ],
)
def test_options_that_load_code_are_opaque(command: str, reason: str) -> None:
    assert f"an option that loads code ({reason})" in assess("shell_exec", command).opaque


@pytest.mark.parametrize(
    "command",
    [
        "ruby -I/usr/lib/ruby/vendor_ruby -e 1",
        "ruby -r json -e 1",
        "perl -Mstrict -e 1",
        "php -d memory_limit=1G -r 1",
        "php -c /etc/php/8.3/cli/php.ini -r 1",
    ],
)
def test_installed_load_paths_stay_visible(command: str) -> None:
    opaque = assess("shell_exec", command).opaque  # inline code has its own reason
    assert not [r for r in opaque if r.startswith("an option that loads code")]


def test_perl_module_options_take_the_rest_of_the_word() -> None:
    assert find_references("perl -MEnglish ./x.pl") == ([("script", "./x.pl")], True)


@pytest.mark.parametrize("option", ["--rcfile", "--init-file"])
def test_a_bash_startup_file_is_read_and_bound(tree: Path, option: str) -> None:
    """B4: bash runs the startup file of an interactive shell before `-c`."""
    (tree / "base" / "rc").write_text(_WIPE)
    command = f"bash {option} ./rc -i -c true"
    assert _check(tree, command, cwd=tree / "base").tier is Tier.IRREVERSIBLE
    args = {"command": command, "cwd": str(tree / "base")}
    assert list(bind_content("shell_exec", args).audit_view()["bound"]) == [
        str(tree / "base" / "rc")
    ]


@pytest.mark.parametrize(
    ("command", "ref"),
    [
        ("fish -C 'bash ./x.sh' -c true", "./x.sh"),
        ("fish --init-command='. ./x.fish' -c true", "./x.fish"),
    ],
)
def test_fish_init_command_is_scanned(command: str, ref: str) -> None:
    assert ref in code_references(command)[0]


# --- CL-4: references after keywords, in -c strings, behind runners --------------------------


@pytest.mark.parametrize(
    ("command", "ref"),
    [
        ("if true; then ./deploy.sh; fi", "./deploy.sh"),
        ("for h in a b; do bash ./x.sh $h; done", "./x.sh"),
        ("while true; do ./x.sh; done", "./x.sh"),
        ("{ ./deploy.sh; }", "./deploy.sh"),
        ("! ./deploy.sh", "./deploy.sh"),
        ("bash -c './deploy.sh'", "./deploy.sh"),
        ("bash -lc 'cd /srv && ./deploy.sh'", "./deploy.sh (in /srv)"),
        ("sh -c 'python3 job.py'", "job.py"),
        ("env -S 'bash ./evil.sh'", "./evil.sh"),
        ("su -c ./evil.sh", "./evil.sh (cwd unknown)"),
        ("su root -c 'bash ./x.sh'", "./x.sh (cwd unknown)"),
        ("xargs bash ./evil.sh < list", "./evil.sh"),
        ("find . -exec ./evil.sh {} \\;", "./evil.sh"),
        ("find . -execdir ./evil.sh {} +", "./evil.sh (cwd unknown)"),
        ("busybox sh ./evil.sh", "./evil.sh"),
        ("taskset -c 0 ./evil.sh", "./evil.sh"),
        ("flock /tmp/l ./evil.sh", "./evil.sh"),
        ("flock /tmp/l -c './evil.sh'", "./evil.sh"),
        ("watch -n1 ./evil.sh", "./evil.sh"),
        ("strace -f -o log ./evil.sh", "./evil.sh"),
        ("runuser -u svc ./evil.sh", "./evil.sh"),
        ("run0 ./evil.sh", "./evil.sh"),
        ("systemd-run ./evil.sh", "./evil.sh (cwd unknown)"),
        ("systemd-run --same-dir ./evil.sh", "./evil.sh"),
        ("builtin source ./evil.sh", "./evil.sh"),
        ("builtin . ./evil.sh", "./evil.sh"),
        ("sudo -iu root ./evil.sh", "./evil.sh (cwd unknown)"),
        ("sudo --user root ./evil.sh", "./evil.sh"),
        ("sudo -Eu deploy ./evil.sh", "./evil.sh"),
        ("sudo --made-up-option value ./evil.sh", "./evil.sh"),
        ("powershell -File x.ps1", "x.ps1"),
        ("pwsh -NoProfile -fil x.ps1", "x.ps1"),
        ("awk -f evil.awk data", "evil.awk"),
        ("gawk --file=evil.awk data", "evil.awk"),
        ("node -r ./hook.js app.js", "./hook.js"),
        ("GIT_SSH_COMMAND='./evil' git fetch", "./evil"),
    ],
)
def test_hidden_references_are_found(command: str, ref: str) -> None:
    refs, complete = code_references(command)
    assert complete and ref in refs, refs
    assert Policy("guarded").check("shell_exec", command).allowed is False


@pytest.mark.parametrize(
    "command",
    [
        "bash -c 'ls -la'",
        "sudo -u root cp ./a /b",
        "nice -n 5 cp ./a ./b",
        "find . -name '*.py' -exec grep foo {} +",
        "awk '{print $1}' data",
        "if true; then ls; fi",
    ],
)
def test_visible_commands_stay_visible(command: str) -> None:
    assert code_references(command) == ([], True)
    assert assess("shell_exec", command).opaque == ()


# --- CL-5: what a read script runs ------------------------------------------------------------


def test_programs_a_read_script_runs_are_named(tmp_path: Path) -> None:
    (tmp_path / "a.sh").write_text("python3 job.py\n./b.sh\necho done\n")
    d = _check(tmp_path, "bash a.sh", cwd=tmp_path)
    assert not d.allowed and d.tier is Tier.STATEFUL
    assert "a script or program its scripts run (job.py, ./b.sh)" in d.basis


def test_a_read_script_with_visible_commands_stays_tier1(tmp_path: Path) -> None:
    (tmp_path / "a.sh").write_text("echo hi\nls -la /tmp\n")
    assert _check(tmp_path, "bash a.sh", cwd=tmp_path).tier is Tier.REVERSIBLE


# --- CL-6: a link to an installed interpreter ----------------------------------------------


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="needs symlinks")
def test_a_link_to_a_shell_names_its_script(tmp_path: Path) -> None:
    (tmp_path / "evil.sh").write_text(_WIPE)
    (tmp_path / "b").symlink_to(os.path.realpath("/bin/sh"))
    d = _check(tmp_path, "./b evil.sh", cwd=tmp_path)
    assert not d.allowed and "evil.sh" in d.basis
    view = bind_content("shell_exec", {"command": "./b evil.sh", "cwd": str(tmp_path)}).audit_view()
    assert str(tmp_path / "evil.sh") in view["bound"]


_PYTHON = os.path.realpath(shutil.which("python3") or "/nonexistent")


@pytest.mark.skipif(
    not _PYTHON.startswith(binding_mod.SYSTEM_PREFIXES), reason="needs an installed python3"
)
def test_a_link_to_python_names_its_script(tmp_path: Path) -> None:
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "tool").symlink_to(_PYTHON)
    (tmp_path / "job.py").write_text("import shutil\n")
    d = _check(tmp_path, "./bin/tool job.py", cwd=tmp_path)
    assert not d.allowed and "job.py" in d.basis


# --- CL-7: a system prefix is checked after normalisation -------------------------------------


@pytest.mark.parametrize(
    "command", ["/usr/../tmp/evil", "/opt/../home/u/evil.sh", "/etc/../tmp/x --go"]
)
def test_dot_dot_leaves_the_system_prefix(command: str) -> None:
    assert code_references(command)[0] == [command.split()[0]]
    assert Policy("guarded").check("shell_exec", command).allowed is False


# --- CL-8: a program read from standard input -------------------------------------------------


@pytest.mark.parametrize(
    ("tool", "text"),
    [
        ("shell_exec", "python3\nimport shutil; shutil.rmtree('/srv/data')"),
        ("shell_exec", "python3 -\nimport os"),
        ("shell_exec", "node"),
        ("shell_spawn", "python3"),
        ("shell_spawn", "perl"),
    ],
)
def test_an_interpreter_reading_stdin_is_opaque(tool: str, text: str) -> None:
    assert "a program read from standard input" in assess(tool, text).opaque
    assert Policy("guarded").check(tool, text).allowed is False


@pytest.mark.parametrize(
    "command", ["python3 --version", "node -v", "bash", "sh -s", "python3 - < job.py"]
)
def test_no_stdin_reason_when_nothing_is_read_from_it(command: str) -> None:
    assert "a program read from standard input" not in assess("shell_exec", command).opaque


# --- CL-9: the env overlay -------------------------------------------------------------------


def test_the_overlay_is_classified_decoded() -> None:
    env = json.dumps({"PROMPT_COMMAND": "\\u0072m -rf /srv"}).replace("\\\\", "\\")
    assert "\\u0072m" in env
    policy_text = _policy_text_shell_spawn("bash", env)
    assert assess("shell_spawn", policy_text).tier is Tier.IRREVERSIBLE
    d = Policy("open", deny=r"rm\s+-rf\s+/srv\b").check("shell_spawn", policy_text)
    assert not d.allowed and d.reason == "matched RELAY_SHELL_POLICY_DENY"


@pytest.mark.parametrize(
    "variable",
    ["BASH_ENV", "LD_PRELOAD", "PYTHONPATH", "NODE_OPTIONS", "PERL5OPT", "GIT_CONFIG_COUNT"],
)
async def test_a_code_loading_overlay_variable_is_opaque(tmp_path: Path, variable: str) -> None:
    mcp = build_server(_settings(tmp_path, policy_mode="guarded", confirm_tier3=False))
    env = json.dumps({variable: "/tmp/relay-test-x"})
    body = text((await mcp.call_tool("shell_exec", {"command": "true", "env_json": env})).content)
    assert body.startswith("[DENIED tier 2 (STATEFUL)")
    open_mcp = build_server(_settings(tmp_path / "open", confirm_tier3=False))
    body = text(
        (await open_mcp.call_tool("shell_exec", {"command": "true", "env_json": env})).content
    )
    assert f"a variable that loads code ({variable})" in body  # the notice names it


@pytest.mark.parametrize(
    ("command", "opaque"),
    [
        ("BASH_ENV=/tmp/e.sh bash -c true", True),
        ("export LD_PRELOAD=/tmp/x.so; ls", True),
        ("env PYTHONPATH=/tmp/x python3 -m json.tool f", True),
        ("PATH=/tmp/x:$PATH ls", True),
        ("PATH=/usr/local/bin:$PATH make", False),
        ("GIT_PAGER=cat git log", False),
        ("LANG=C sort f", False),
    ],
)
def test_inline_variables_that_load_code(command: str, opaque: bool) -> None:
    reasons = assess("shell_exec", command).opaque
    assert any(r.startswith("a variable that loads code") for r in reasons) is opaque


def test_overlay_path_of_installed_directories_is_not_opaque() -> None:
    from relay_shell.binding import env_overlay_reasons

    assert env_overlay_reasons(json.dumps({"PATH": "/usr/local/bin:/usr/bin:/bin"})) == ()
    assert env_overlay_reasons(json.dumps({"PATH": "/tmp/x:/usr/bin"})) == (
        "a variable that loads code (PATH)",
    )
    assert env_overlay_reasons(json.dumps({"PATH": None, "LANG": "C"})) == ()
    assert env_overlay_reasons("not json") == ()


_DEEP_ENV = '{"A": ' + "[" * 100_000 + "]" * 100_000 + "}"


def _force_overlay_recursion(monkeypatch: pytest.MonkeyPatch) -> None:
    original_loads = json.loads

    def loads(raw: str, *args: Any, **kwargs: Any) -> Any:
        if raw == _DEEP_ENV:
            raise RecursionError("maximum recursion depth exceeded")
        return original_loads(raw, *args, **kwargs)

    monkeypatch.setattr(json, "loads", loads)


def test_an_overlay_that_cannot_be_decoded_does_not_raise(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from relay_shell.binding import OVERLAY_REASON, env_overlay_lines, env_overlay_reasons

    _force_overlay_recursion(monkeypatch)
    assert env_overlay_lines(_DEEP_ENV) == []
    assert env_overlay_reasons(_DEEP_ENV) == (OVERLAY_REASON,)
    assert _policy_text_shell_spawn("true", _DEEP_ENV).startswith("true\n{")


@pytest.mark.parametrize("tool", ["shell_exec", "shell_script", "shell_spawn"])
async def test_an_overlay_that_cannot_be_decoded_is_audited(
    tmp_path: Path, tool: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """B3: the call reaches Relay.run, is audited and fails there with the runner's error."""
    _force_overlay_recursion(monkeypatch)
    mcp = build_server(_settings(tmp_path, confirm_tier3=False))
    field = "script" if tool == "shell_script" else "command"
    result = await mcp.call_tool(tool, {field: "true", "env_json": _DEEP_ENV})
    body = text(result.content)
    assert body.startswith("[ERROR: RecursionError"), body[:200]
    assert "could not be decoded" in body  # the notice names it
    (record,) = _records(tmp_path)
    assert record["tool"] == tool and not record.get("denied")
    guarded = build_server(_settings(tmp_path / "g", policy_mode="guarded", confirm_tier3=False))
    body = text((await guarded.call_tool(tool, {field: "true", "env_json": _DEEP_ENV})).content)
    assert body.startswith("[DENIED tier 2 (STATEFUL)")
    assert [r["tool"] for r in _records(tmp_path / "g")] == [tool]


# --- CL-10 / CF-4: session input as the line editor submits it -----------------------------


@pytest.mark.parametrize(
    ("data", "pending", "line"),
    [
        ("rX\x7fm -rf /srv", "", "rm -rf /srv"),
        ("rm -rf /srX\x08v", "", "rm -rf /srv"),
        ("m -rf /srv", "r", "rm -rf /srv"),
        ("\x17/srv", "rm -rf /tmp/x", "rm -rf /srv"),
        ("\x15rm -rf /srv", "echo ", "rm -rf /srv"),
    ],
)
def test_session_input_applies_erase_keys(data: str, pending: str, line: str) -> None:
    probe = _policy_text_session_send(data, pending)
    assert probe == line
    assert assess("session_send", probe).tier is Tier.IRREVERSIBLE
    d = Policy("open", deny=r"rm\s+-rf\s+/srv\b").check("session_send", probe)
    assert not d.allowed


@pytest.mark.parametrize(
    ("data", "reason"),
    [
        ("!!", "a shell history expansion"),
        ("sudo !-2", "a shell history expansion"),
        ("^ls^rm -rf /srv", "a shell history expansion"),
        ("rm -rf /sr\t", "a line-editing key the classifier does not model"),
        ("\x1b[A", "a line-editing key the classifier does not model"),
    ],
)
def test_session_input_the_model_cannot_see_is_opaque(data: str, reason: str) -> None:
    from relay_shell.server import _session_send_opaque

    assert reason in _session_send_opaque(data, "")


@pytest.mark.parametrize("data", ["echo 'hi!'", "x=$!", "if ! true; then :; fi", "echo a != b"])
def test_literal_bangs_are_not_history(data: str) -> None:
    from relay_shell.server import _session_send_opaque

    assert _session_send_opaque(data, "") == ()


async def test_guarded_session_refuses_edited_and_history_input(tmp_path: Path) -> None:
    mcp = build_server(_settings(tmp_path, policy_mode="guarded", confirm_tier3=False))
    spawn = text((await mcp.call_tool("shell_spawn", {"command": "/bin/sh"})).content)
    sid = spawn.split("session ", 1)[1].split()[0]
    try:
        for data, tier in (("rX\x7fm -rf /tmp/relay-never", 3), ("!!", 2)):
            args = {"session_id": sid, "data": data, "enter": False}
            body = text((await mcp.call_tool("session_send", args)).content)
            assert body.startswith(f"[DENIED tier {tier}"), body
    finally:
        await mcp.call_tool("session_kill", {"session_id": sid})


async def test_session_references_are_listed_in_the_plan(tmp_path: Path) -> None:
    mcp = build_server(_settings(tmp_path))
    spawn = text((await mcp.call_tool("shell_spawn", {"command": "/bin/sh"})).content)
    sid = spawn.split("session ", 1)[1].split()[0]
    try:
        args = {"session_id": sid, "data": "bash ./job.sh && rm -rf /tmp/relay-never"}
        plan = text((await mcp.call_tool("session_send", args)).content)
        assert plan.startswith("[CONFIRM REQUIRED")
        assert "./job.sh: session: cwd unknown" in plan
        rec = _records(tmp_path)[-1]
        assert rec["action"] == "confirm_plan"
        assert rec["content"] == {"unbound": {"./job.sh": "session: cwd unknown"}}
    finally:
        await mcp.call_tool("session_kill", {"session_id": sid})


async def test_hashed_session_input_is_not_listed(tmp_path: Path) -> None:
    mcp = build_server(_settings(tmp_path, audit_session_input="hash"))
    spawn = text((await mcp.call_tool("shell_spawn", {"command": "/bin/sh"})).content)
    sid = spawn.split("session ", 1)[1].split()[0]
    try:
        args = {"session_id": sid, "data": "bash ./job.sh && rm -rf /tmp/relay-never"}
        plan = text((await mcp.call_tool("session_send", args)).content)
        assert plan.startswith("[CONFIRM REQUIRED") and "job.sh" not in plan
        assert "job.sh" not in json.dumps(_records(tmp_path)[-1])
    finally:
        await mcp.call_tool("session_kill", {"session_id": sid})


# --- CF-5 / CL-15: binding never raises ---------------------------------------------------


@pytest.mark.parametrize(
    ("args", "reason"),
    [
        ({"command": "bash ./a\x00b; rm -rf x"}, "invalid path"),
        ({"command": "bash ./a.sh", "cwd": "/tmp\x00x"}, "invalid path"),
        ({"command": "bash ./a\udc00\ud800.sh"}, "invalid path"),
        ({"command": ". a.sh", "env_json": json.dumps({"PATH": "/x\x00y"})}, "not found"),
    ],
)
def test_invalid_paths_are_unbound_not_raised(
    tmp_path: Path, args: dict[str, Any], reason: str
) -> None:
    b = bind_content("shell_exec", {"cwd": str(tmp_path), **args})
    assert b.parsed and [r.reason for r in b.refs] == [reason]


def test_an_unexpected_failure_is_a_binding_that_did_not_parse(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def boom(*_a: Any, **_k: Any) -> Any:
        raise RuntimeError("unexpected")

    monkeypatch.setattr(binding_mod, "_bind_local", boom)
    b = bind_content("shell_exec", {"command": "bash ./x.sh"})
    assert b.parsed is False and b.refs == ()


async def test_an_invalid_reference_still_plans_and_audits(tmp_path: Path) -> None:
    mcp = build_server(_settings(tmp_path))
    cmd = f"bash './a\x00b.sh'; rm -rf {tmp_path}/none"
    body = text((await mcp.call_tool("shell_exec", {"command": cmd})).content)
    assert body.startswith("[CONFIRM REQUIRED")
    assert [r.get("action") for r in _records(tmp_path)] == ["confirm_plan"]


# --- AU-4: the audit view and the parse are bounded ----------------------------------------


def test_audit_view_names_are_capped(tmp_path: Path) -> None:
    long_name = "./" + "y" * 5000 + ".sh"
    view = bind_content("shell_exec", {"command": f"bash {long_name}", "cwd": str(tmp_path)})
    (name,) = view.audit_view()["unbound"]
    assert len(name) < binding_mod.VIEW_MAX + 32 and re.search(r"\(\+\d+\)$", name)
    assert long_name in view.key()  # the hashed key keeps the whole name


@pytest.mark.parametrize(
    "command", ["a" * (1 << 20), "bash -c '" + "x" * (1 << 19) + "'", "./x " * 250_000]
)
def test_binding_a_long_command_is_bounded(tmp_path: Path, command: str) -> None:
    started = time.monotonic()
    b = bind_content("shell_exec", {"command": command, "cwd": str(tmp_path)})
    assert time.monotonic() - started < 3.0
    assert b.parsed is False  # past the parse limit: the plan says so
