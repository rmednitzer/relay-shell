"""Control planes, HTTP APIs and hidden code (PATTERNS_VERSION 18, ADR 0022).

Heuristic, not containment (ADR 0003): these pin what the tables and the opaque floor
see, and what they must leave alone.
"""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from helpers import audit_lines, text
from relay_shell import binding as binding_mod
from relay_shell import patterns
from relay_shell.binding import (
    MAX_SCRIPT_BYTES,
    REFERENCE_PARSE_LIMIT,
    ScriptSources,
    code_references,
    read_scripts,
)
from relay_shell.config import Settings
from relay_shell.notices import call_notices, config_warnings
from relay_shell.policy import BASIS_OPAQUE, Policy, Tier, assess, opaque_reasons
from relay_shell.server import build_server

# --- tier tables -------------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "aws ec2 terminate-instances --instance-ids i-0abc",
        "aws rds delete-db-instance --db-instance-identifier prod --skip-final-snapshot",
        "aws s3 rb s3://prod-backups --force",
        "gcloud projects delete my-prod",
        "gsutil rm -r gs://bucket/path",
        "az group delete -n prod-rg --yes",
        "sudo -u ops doctl compute droplet delete web-1",
        "hcloud server delete web-1",
        "helm uninstall payments -n prod",
        "gh repo delete owner/repo --yes",
        "gh release delete v1.0 --yes",
        "gh api -X DELETE repos/o/r/git/refs/heads/x",
        "vault kv metadata delete secret/app",
        "kubectl delete namespace prod",
        "kubectl --context prod delete ns/payments",
        "kubectl -n data delete pvc --all",
        "kubectl delete crd widgets.example.com",
        "kubectl delete pods -A --field-selector=status.phase=Failed",
        "mongosh --eval 'db.dropDatabase()'",
        "psql -c 'DROP SCHEMA app CASCADE'",
        "curl -X DELETE https://api.example.com/v1/projects/42",
        "curl --request DELETE https://api.example.com/v1/x",
        "xh delete api.example.com/v1/x",
        "http DELETE api.example.com/v1/x",
        "wget --method=DELETE https://api.example.com/v1/x",
        "Invoke-RestMethod -Uri https://api.example.com/x -Method Delete",
    ],
)
def test_destructive_control_plane_commands_are_tier3(command: str) -> None:
    assert assess("shell_exec", command).tier is Tier.IRREVERSIBLE


@pytest.mark.parametrize(
    "command",
    [
        "aws ec2 stop-instances --instance-ids i-1",
        "aws s3 cp ./a s3://b/a",
        "gcloud compute instances create vm1 --zone europe-west3-a",
        "az vm restart -g rg -n vm1",
        "gh pr merge 12 --squash",
        "gh release create v1.2.0 --notes x",
        "gh workflow run ci.yml",
        "kubectl run web --image=nginx",
        "vault kv put secret/app key=value",
        "helm upgrade --install app ./chart",
        "kubectl delete pod web-1",
        "curl -X POST https://api.example.com/v1/refunds",
        "curl -sS -d @body.json https://api.example.com/v1",
        "curl --json '{\"a\":1}' https://api.example.com/v1",
        "curl -F file=@x https://api.example.com/upload",
        "http POST api.example.com/items name=a",
        "wget --post-data 'a=1' https://api.example.com/x",
        "gh api repos/o/r/issues -f title=x",
        "Invoke-WebRequest -Uri https://x -Method Post -Body $b",
    ],
)
def test_changing_control_plane_commands_are_tier2(command: str) -> None:
    assert assess("shell_exec", command).tier is Tier.STATEFUL


@pytest.mark.parametrize(
    "command",
    [
        "aws ec2 describe-instances",
        "aws s3 ls s3://bucket",
        "gcloud compute instances list",
        "kubectl get pods -A",
        "gh pr view 12",
        "gh release view v1.2.0",
        "gh release list --limit 5",
        "gh run list --workflow ci.yml",
        "gh run view 123 --log-failed",
        "gh run watch 123",
        "helm list -A",
        "vault kv get secret/app",
        "curl -sS https://api.example.com/v1/items",
        "curl -o out.bin https://example.com/f",
        "curl -D headers.txt https://example.com",
        "curl -x http://proxy:3128 https://example.com",
        "grep -r delete src/",
        "echo 'gh repo delete is dangerous'",
        "man aws",
    ],
)
def test_reading_commands_stay_tier1(command: str) -> None:
    a = assess("shell_exec", command)
    assert a.tier is Tier.REVERSIBLE
    assert a.opaque == ()


# --- the opaque floor ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("command", "reason"),
    [
        ('eval "$(ssh-agent)"', "eval"),
        ("x=rm; $x -rf /srv", "a command name built at run time"),
        ('"${TOOL}" --apply', "a command name built at run time"),
        ("$(which rm) -rf /srv", "a command name built at run time"),
        ("echo cm0gLXJmIC9zcnYK | base64 -d | sh", "a program read from a pipe"),
        ("cat x.py | python3 -", "a program read from a pipe"),
        ("bash <(cat ./x)", "a program from process substitution"),
        ("sh -c $CMD", "a shell program from an expansion"),
        ("python3 -c 'import shutil; shutil.rmtree(\"/srv\")'", "inline code"),
        ('node -e \'require("fs").rmSync("/x")\'', "inline code"),
        ("perl -pi -e 's/a/b/' f", "inline code"),
        ("ruby -e 'File.delete(\"x\")'", "inline code"),
        ("pwsh -EncodedCommand ZQBjAGgAbwA=", "inline code"),
        ("python3 - <<'EOF'\nprint(1)\nEOF", "a here-document program"),
        ("bash ./cleanup.sh", "a script or program it runs (./cleanup.sh)"),
        ("./deploy --prod", "a script or program it runs (./deploy)"),
        ("source ./env.sh", "a script or program it runs (./env.sh)"),
    ],
)
def test_hidden_code_is_named(command: str, reason: str) -> None:
    assert reason in assess("shell_exec", command).opaque


@pytest.mark.parametrize(
    "command",
    [
        "ls -la",
        "echo $HOME",
        "x=$(date); echo $x",
        "jq . f.json | python3 -m json.tool",
        "/usr/bin/env python3 --version",
        "/usr/local/bin/tool --list",
        "python3 -m pytest -q",
        "find . -name '*.py' | xargs grep foo",
        "bash -c 'ls -la'",
        "git log --oneline",
    ],
)
def test_visible_commands_have_no_opaque_reason(command: str) -> None:
    assert assess("shell_exec", command).opaque == ()


def test_floor_raises_and_names_the_reason() -> None:
    d = Policy("open").check("shell_exec", "bash ./x.sh")
    assert d.tier is Tier.STATEFUL
    assert d.basis.startswith(BASIS_OPAQUE)
    assert "./x.sh" in d.basis


def test_floor_never_lowers_a_pattern_tier() -> None:
    d = Policy("open").check("shell_exec", "bash ./x.sh; rm -rf /srv")
    assert d.tier is Tier.IRREVERSIBLE
    assert not d.basis.startswith(BASIS_OPAQUE)


@pytest.mark.parametrize(("floor", "expected"), [(1, Tier.REVERSIBLE), (3, Tier.IRREVERSIBLE)])
def test_floor_is_configurable(floor: int, expected: Tier) -> None:
    assert Policy("open", opaque_tier=Tier(floor)).check("shell_exec", "./run").tier is expected


def test_guarded_refuses_hidden_code_and_allow_admits_it() -> None:
    assert not Policy("guarded").check("shell_exec", "python3 -c 'print(1)'").allowed
    allowed = Policy("guarded", allow=r"^shell_exec \./scripts/build\.sh\b")
    assert allowed.check("shell_exec", "./scripts/build.sh").allowed


def test_remote_scripts_stay_opaque() -> None:
    d = Policy("open").check("ssh_exec", "./maintenance.sh\nweb1")
    assert d.tier is Tier.STATEFUL
    assert "./maintenance.sh" in d.basis


def test_session_input_is_checked() -> None:
    assert Policy("guarded").check("session_send", "$EDITOR notes.txt").allowed is False


def test_non_command_tools_get_no_floor() -> None:
    assert assess("ssh_upload", "upload ./a.sh /tmp/a.sh").opaque == ()
    assert assess("server_info").opaque == ()


def test_tool_supplied_reason_applies() -> None:
    d = Policy("open").check("shell_script", "print(1)", opaque=("a python script",))
    assert d.tier is Tier.STATEFUL
    assert "a python script" in d.basis


def test_long_command_is_opaque() -> None:
    reasons = opaque_reasons("ls\n" * (REFERENCE_PARSE_LIMIT // 3 + 1))
    assert "a command too long to check for scripts" in reasons


def test_many_scripts_are_summarised() -> None:
    reasons = opaque_reasons("; ".join(f"./s{i}.sh" for i in range(6)))
    assert reasons == ["a script or program it runs (./s0.sh, ./s1.sh, ./s2.sh and 3 more)"]


# --- reading local scripts ------------------------------------------------------------


def test_script_content_is_classified(tmp_path: Path) -> None:
    (tmp_path / "wipe.sh").write_text("#!/bin/sh\nrm -rf /srv/data\n")
    (tmp_path / "hi.sh").write_text("echo hi\n")
    pol = Policy("open")
    for name, tier in (("wipe.sh", Tier.IRREVERSIBLE), ("hi.sh", Tier.REVERSIBLE)):
        args = {"command": f"bash {name}", "cwd": str(tmp_path)}
        scripts = read_scripts("shell_exec", args)
        assert scripts.resolved == frozenset({name})
        d = pol.check("shell_exec", args["command"], scripts=scripts)
        assert d.tier is tier, name


@pytest.mark.parametrize(
    "command",
    ["python3 job.py", "perl job.py", "python3 < job.py", "bash job.py; python3 job.py"],
)
def test_scripts_of_other_languages_stay_opaque(tmp_path: Path, command: str) -> None:
    # Python text read as shell would look harmless and hide the call from the floor.
    (tmp_path / "job.py").write_text("import shutil\nshutil.rmtree('/srv/data')\n")
    scripts = read_scripts("shell_exec", {"command": command, "cwd": str(tmp_path)})
    assert "job.py" not in scripts.resolved and scripts.texts == ()
    d = Policy("open").check("shell_exec", command, scripts=scripts)
    assert d.tier is Tier.STATEFUL and "job.py" in d.basis


@pytest.mark.parametrize(
    ("shebang", "resolved"),
    [
        ("#!/usr/bin/env python3", False),
        ("#!/usr/bin/perl -w", False),
        ("#!/bin/sh", True),
        ("#!/usr/bin/env -S bash -e", True),
        ("#!/usr/bin/env LC_ALL=C sh", True),
        ("", True),  # no #! line: the shell runs it
    ],
)
def test_a_program_runs_in_the_language_its_shebang_names(
    tmp_path: Path, shebang: str, resolved: bool
) -> None:
    (tmp_path / "tool").write_text(f"{shebang}\necho hi\n")
    scripts = read_scripts("shell_exec", {"command": "./tool", "cwd": str(tmp_path)})
    assert (scripts.resolved == frozenset({"./tool"})) is resolved


def test_a_fifo_script_never_blocks_the_reader(tmp_path: Path) -> None:
    os.mkfifo(tmp_path / "s.sh")
    out: list[ScriptSources] = []
    args = {"command": "bash s.sh", "cwd": str(tmp_path)}
    worker = threading.Thread(target=lambda: out.append(read_scripts("shell_exec", args)))
    worker.daemon = True
    worker.start()
    worker.join(timeout=10)
    assert not worker.is_alive(), "reading a FIFO script blocked"
    assert out == [ScriptSources()]


def test_reads_never_pass_the_remaining_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "a.sh").write_text("#" * 90 + "\n")
    (tmp_path / "b.sh").write_text("#" * 50_000 + "\n")
    monkeypatch.setattr(binding_mod, "MAX_SCRIPT_TOTAL", 100)
    sizes: list[int] = []
    real_fdopen = os.fdopen

    class _Recorder:
        def __init__(self, handle: Any) -> None:
            self._handle = handle

        def __enter__(self) -> _Recorder:
            self._handle.__enter__()
            return self

        def __exit__(self, *exc: object) -> None:
            self._handle.__exit__(*exc)

        def fileno(self) -> int:
            return int(self._handle.fileno())

        def read(self, size: int = -1) -> bytes:
            sizes.append(size)
            data: bytes = self._handle.read(size)
            return data

    monkeypatch.setattr(binding_mod.os, "fdopen", lambda *a, **k: _Recorder(real_fdopen(*a, **k)))
    args = {"command": "bash a.sh; bash b.sh", "cwd": str(tmp_path)}
    scripts = read_scripts("shell_exec", args)
    assert scripts.resolved == frozenset({"a.sh"})
    assert all(size >= 0 for size in sizes), sizes  # read(-1) would read the whole file


def test_references_past_the_read_bound_stay_opaque(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for i in range(3):
        (tmp_path / f"s{i}.sh").write_text("echo hi\n")
    monkeypatch.setattr(binding_mod, "MAX_REFERENCES", 2)
    command = "bash s0.sh; bash s1.sh; bash s2.sh"
    refs, complete = code_references(command)
    assert complete and refs == ["s0.sh", "s1.sh", "s2.sh"]  # all listed, none dropped
    scripts = read_scripts("shell_exec", {"command": command, "cwd": str(tmp_path)})
    assert scripts.resolved == frozenset({"s0.sh", "s1.sh"})
    assert assess("shell_exec", command, scripts=scripts).opaque == (
        "a script or program it runs (s2.sh)",
    )


@pytest.mark.parametrize("interpreter", ["BASH", " bash ", "Sh"])
def test_script_interpreter_is_normalized_like_the_executor(
    tmp_path: Path, interpreter: str
) -> None:
    (tmp_path / "hi.sh").write_text("echo hi\n")
    args = {"script": "bash hi.sh", "interpreter": interpreter, "cwd": str(tmp_path)}
    assert read_scripts("shell_script", args).resolved == frozenset({"hi.sh"})


def test_hidden_code_inside_a_script_is_named(tmp_path: Path) -> None:
    (tmp_path / "x.sh").write_text("echo cm0gLXJmIC8K | base64 -d | sh\n")
    scripts = read_scripts("shell_exec", {"command": "./x.sh", "cwd": str(tmp_path)})
    d = Policy("open").check("shell_exec", "./x.sh", scripts=scripts)
    assert d.tier is Tier.STATEFUL
    assert "a program read from a pipe" in d.basis


@pytest.mark.parametrize(
    "setup",
    ["missing", "binary", "too_big", "expansion", "directory"],
)
def test_unreadable_scripts_stay_opaque(tmp_path: Path, setup: str) -> None:
    ref = "./s.sh"
    if setup == "binary":
        (tmp_path / "s.sh").write_bytes(b"\x7fELF\0\0")
    elif setup == "too_big":
        (tmp_path / "s.sh").write_text("#" * (MAX_SCRIPT_BYTES + 1))
    elif setup == "expansion":
        ref = "./$NAME.sh"
    elif setup == "directory":
        (tmp_path / "s.sh").mkdir()
    scripts = read_scripts("shell_exec", {"command": ref, "cwd": str(tmp_path)})
    assert scripts == ScriptSources()
    assert Policy("open").check("shell_exec", ref, scripts=scripts).tier is Tier.STATEFUL


def test_scripts_are_read_only_for_local_tools(tmp_path: Path) -> None:
    (tmp_path / "s.sh").write_text("echo hi\n")
    args = {"command": "./s.sh", "cwd": str(tmp_path)}
    assert read_scripts("ssh_exec", args) == ScriptSources()
    py = {"script": "./s.sh", "interpreter": "python", "cwd": str(tmp_path)}
    assert read_scripts("shell_script", py) == ScriptSources()


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="needs symlinks")
def test_link_to_an_installed_program_is_resolved(tmp_path: Path) -> None:
    # A virtualenv's `bin/python` is a link to the installed interpreter.
    (tmp_path / "py").symlink_to(os.path.realpath("/bin/sh"))
    scripts = read_scripts("shell_exec", {"command": "./py -c true", "cwd": str(tmp_path)})
    assert scripts.resolved == frozenset({"./py"})
    assert scripts.texts == ()
    assert Policy("open").check("shell_exec", "./py", scripts=scripts).tier is Tier.REVERSIBLE


def test_installed_programs_are_not_code_references() -> None:
    refs, complete = code_references("/usr/bin/python3 ./job.py; /opt/tool/bin/run; ./x")
    assert complete
    assert refs == ["./job.py", "./x"]


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="needs symlinks")
def test_symlinked_script_reads_its_target(tmp_path: Path) -> None:
    (tmp_path / "real.sh").write_text("rm -rf /srv\n")
    (tmp_path / "link.sh").symlink_to(tmp_path / "real.sh")
    scripts = read_scripts("shell_exec", {"command": "bash link.sh", "cwd": str(tmp_path)})
    assert Policy("open").check("shell_exec", "bash link.sh", scripts=scripts).tier is (
        Tier.IRREVERSIBLE
    )


# --- server wiring -----------------------------------------------------------------


def _settings(tmp_path: Path, **extra: Any) -> Settings:
    base: dict[str, Any] = {
        "transport": "stdio",
        "audit_path": str(tmp_path / "audit.jsonl"),
        "policy_mode": "open",
        "ssh_known_hosts": "ignore",
        "ssh_config": str(tmp_path / "no_ssh_config"),
        "inventory": "",
        "auth_state_dir": str(tmp_path / "oauth"),
    }
    base.update(extra)
    return Settings(**base)


async def test_guarded_server_refuses_a_hidden_command(tmp_path: Path) -> None:
    mcp = build_server(_settings(tmp_path, policy_mode="guarded"))
    body = text((await mcp.call_tool("shell_exec", {"command": "python3 -c 'print(1)'"})).content)
    assert body.startswith("[DENIED tier 2 (STATEFUL)")
    assert audit_lines(tmp_path / "audit.jsonl")[-1]["tier"] == 2


async def test_guarded_server_runs_a_script_it_can_read(tmp_path: Path) -> None:
    (tmp_path / "hi.sh").write_text("echo hi-from-script\n")
    mcp = build_server(_settings(tmp_path, policy_mode="guarded"))
    args = {"command": "bash hi.sh", "cwd": str(tmp_path)}
    body = text((await mcp.call_tool("shell_exec", args)).content)
    assert "hi-from-script" in body


async def test_guarded_server_refuses_a_python_script(tmp_path: Path) -> None:
    mcp = build_server(_settings(tmp_path, policy_mode="guarded"))
    args = {"script": "print(1)", "interpreter": "python"}
    body = text((await mcp.call_tool("shell_script", args)).content)
    assert body.startswith("[DENIED tier 2")


async def test_open_server_notices_the_floor(tmp_path: Path) -> None:
    mcp = build_server(_settings(tmp_path))
    body = text((await mcp.call_tool("shell_exec", {"command": "x=echo; $x hi"})).content)
    assert "hi" in body
    assert "[NOTICE tier 2 (STATEFUL), runs code the classifier cannot see" in body
    assert "the tier is a floor, not an assessment" in body


async def test_server_info_reports_the_floor_and_version(tmp_path: Path) -> None:
    mcp = build_server(_settings(tmp_path, policy_opaque_tier=3))
    info = json.loads(text((await mcp.call_tool("server_info", {})).content))
    assert info["policy_opaque_tier"] == 3
    assert info["patterns_version"] == patterns.PATTERNS_VERSION


def test_opaque_notice_and_warning() -> None:
    d = Policy("open").check("shell_exec", "./run")
    (note,) = call_notices(d, {})
    assert "the tier is a floor, not an assessment" in note
    guarded_off = Settings(policy_mode="guarded", policy_opaque_tier=1)
    assert any("OPAQUE_TIER=1" in w for w in config_warnings(guarded_off, euid=1000))
    assert not any("OPAQUE_TIER" in w for w in config_warnings(Settings(), euid=1000))


def test_opaque_tier_setting_is_bounded() -> None:
    with pytest.raises(ValueError, match="policy_opaque_tier"):
        Settings(policy_opaque_tier=0)
    with pytest.raises(ValueError, match="policy_opaque_tier"):
        Settings(policy_opaque_tier=4)


# --- linear scans ----------------------------------------------------------------


@pytest.mark.parametrize(
    "unit",
    [
        "aws x ",
        "kubectl delete x ",
        "curl -X ",
        "| sh ",
        "$x ",
        "python3 -u -c ",
        "http ",
        "gh api ",
        "eval ",
        "bash <( ",
        # An assignment word repeated in one long word (v19, CL-1): quadratic in v18.
        ";a=",
        "&&a=",
        "|a=",
        "(a=",
        "$(a=",
        "`a=",
        "\na=",
    ],
)
def test_new_patterns_stay_linear(unit: str) -> None:
    payload = unit * (200_000 // len(unit))
    t0 = time.perf_counter()
    assess("shell_exec", payload)
    for _name, pattern in patterns.OPAQUE_PATTERNS:
        pattern.search(payload)
    elapsed = time.perf_counter() - t0
    assert elapsed < 3.0, f"{unit!r}: {elapsed:.1f}s, possible ReDoS regression"


def test_patterns_version_is_at_least_18() -> None:
    assert int(patterns.PATTERNS_VERSION) >= 18
