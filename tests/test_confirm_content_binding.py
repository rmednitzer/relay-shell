"""Tier-3 confirmations bind the local files a command runs or reads (ADR 0020)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any

import pytest

from helpers import text
from relay_shell import binding as binding_mod
from relay_shell.approval import build_challenge
from relay_shell.binding import ContentBinding, bind_content, find_references
from relay_shell.config import Settings
from relay_shell.server import build_server

# --- finding references --------------------------------------------------------


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        ("bash ./cleanup.sh && rm -rf /var/cache/app", [("script", "./cleanup.sh")]),
        ("dd if=./disk.img of=/dev/sdb bs=4M", [("input", "./disk.img")]),
        (
            "sudo -u root env A=1 timeout 30 python3 -u ./m.py --x",
            [("script", "./m.py")],
        ),
        ("python3 -c 'print(1)'; ./run", [("program", "./run")]),
        ("python3 -m http.server", []),
        ("perl -e 'unlink q(x)'", []),
        ("sh < install.sh", [("script", "install.sh")]),
        ("source ~/.env; . ./lib.sh", [("script", "~/.env"), ("script", "./lib.sh")]),
        (
            "/usr/bin/bash /opt/x/wipe.sh",
            [("program", "/usr/bin/bash"), ("script", "/opt/x/wipe.sh")],
        ),
        ("pwsh -File ./a.ps1", [("script", "./a.ps1")]),
        ("rm -rf /x 2>&1 | tee log", []),
        ("ls -la /tmp", []),
        ("FOO=1 nice -n 5 ./job --now\n./job --now", [("program", "./job")]),
        ("bash $SCRIPT", [("script", "$SCRIPT")]),
    ],
)
def test_find_references(command: str, expected: list[tuple[str, str]]) -> None:
    found, parsed = find_references(command)
    assert parsed
    assert found == expected


def test_unparsable_line_is_reported_not_raised() -> None:
    found, parsed = find_references("echo 'unbalanced\n./after.sh")
    assert not parsed
    assert found == [("program", "./after.sh")]


# --- binding files ---------------------------------------------------------------


def _sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def test_local_script_is_hashed_relative_to_cwd(tmp_path: Path) -> None:
    (tmp_path / "go.sh").write_bytes(b"echo hi\n")
    b = bind_content("shell_exec", {"command": "bash go.sh; rm -rf /x", "cwd": str(tmp_path)})
    assert b.audit_view() == {"bound": {str(tmp_path / "go.sh"): _sha(b"echo hi\n")}}


def test_symlink_binds_its_target(tmp_path: Path) -> None:
    real = tmp_path / "real.sh"
    real.write_text("echo 1\n")
    (tmp_path / "link.sh").symlink_to(real)
    b = bind_content("shell_exec", {"command": "bash ./link.sh", "cwd": str(tmp_path)})
    assert list(b.audit_view()["bound"]) == [str(real)]


def test_unbindable_references_are_listed(tmp_path: Path) -> None:
    (tmp_path / "dir").mkdir()
    cmd = "bash ./missing.sh; bash ./dir; bash $X; dd if=/dev/zero of=/dev/null"
    view = bind_content("shell_exec", {"command": cmd, "cwd": str(tmp_path)}).audit_view()
    assert view == {
        "unbound": {
            "./missing.sh": "not found",
            "./dir": "not a regular file",
            "$X": "contains an expansion",
            "/dev/zero": "not a regular file",
        }
    }


def test_size_and_count_bounds(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "big.img").write_bytes(b"x" * 100)
    monkeypatch.setattr(binding_mod, "MAX_FILE_BYTES", 10)
    view = bind_content(
        "shell_exec", {"command": "dd if=big.img of=/dev/sdz", "cwd": str(tmp_path)}
    ).audit_view()
    assert view["unbound"]["big.img"] == "larger than 10 bytes"

    monkeypatch.setattr(binding_mod, "MAX_REFERENCES", 2)
    b = bind_content("shell_exec", {"command": "./a; ./b; ./c; ./d", "cwd": str(tmp_path)})
    assert len(b.refs) == 3 and b.refs[-1].ref == "+2 more"


def test_remote_references_are_never_hashed(tmp_path: Path) -> None:
    (tmp_path / "x.sh").write_text("local file with the same name\n")
    b = bind_content("ssh_exec", {"command": "bash x.sh; rm -rf /", "cwd": str(tmp_path)})
    assert b.audit_view() == {"unbound": {"x.sh": "on the remote host"}}


def test_tools_without_a_shell_command_have_no_binding() -> None:
    assert not bind_content("shell_script", {"script": "import os", "interpreter": "python3"})
    assert not bind_content("session_send", {"input": "./x.sh"})
    assert ContentBinding().key() == ""


_TOKEN_NAME = "ghp_" + "a1B2" * 9  # a GitHub-token-shaped name (synthetic)


def test_audit_view_redacts_secret_shaped_names(tmp_path: Path) -> None:
    (tmp_path / f"{_TOKEN_NAME}.sh").write_text("echo hi\n")
    cmd = f"bash ./{_TOKEN_NAME}.sh; bash ./missing-{_TOKEN_NAME}.sh; rm -rf ./absent"
    b = bind_content("shell_exec", {"command": cmd, "cwd": str(tmp_path)})
    view = json.dumps(b.audit_view())
    # The audit record and the signed challenge never carry the raw name ...
    assert _TOKEN_NAME not in view and "[REDACTED]" in view
    # ... while the token binding still tells the two files apart by their real names.
    assert _TOKEN_NAME in b.key()


def test_a_symlink_loop_is_unbound_not_raised(tmp_path: Path) -> None:
    (tmp_path / "loop").symlink_to("loop")
    b = bind_content(
        "shell_exec", {"command": "bash ./loop; rm -rf ./absent", "cwd": str(tmp_path)}
    )
    assert "./loop" in b.audit_view()["unbound"]


def test_a_fifo_is_never_opened_blocking(tmp_path: Path) -> None:
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    # A FIFO swapped in after the stat check: the open must not wait for a writer.
    with pytest.raises(OSError, match="changed while hashing"):
        binding_mod._hash_file(str(fifo), 0)


def test_a_growing_file_is_not_read_past_its_admitted_size(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "grows.img"
    target.write_bytes(b"x" * 33)
    real_fstat = os.fstat

    def fstat(fd: int) -> os.stat_result:  # the file had 8 bytes when it was admitted
        st = real_fstat(fd)
        return os.stat_result((*st[:6], 8, *st[7:10]))

    monkeypatch.setattr(binding_mod.os, "fstat", fstat)
    with pytest.raises(OSError, match="changed while hashing"):
        binding_mod._hash_file(str(target), 8)


@pytest.mark.parametrize("interpreter", ["BASH", " bash ", "Sh"])
def test_script_interpreter_is_normalized_like_the_executor(
    tmp_path: Path, interpreter: str
) -> None:
    (tmp_path / "step.sh").write_text("echo hi\n")
    args = {
        "script": "bash ./step.sh; rm -rf ./absent",
        "interpreter": interpreter,
        "cwd": str(tmp_path),
    }
    assert bind_content("shell_script", args).audit_view() == {
        "bound": {str(tmp_path / "step.sh"): _sha(b"echo hi\n")}
    }


def test_references_are_deduplicated_in_order() -> None:
    found, parsed = find_references("./b; ./a; ./b; bash ./a; ./c; ./a")
    assert parsed
    assert found == [("program", "./b"), ("program", "./a"), ("script", "./a"), ("program", "./c")]


def test_changed_names_the_file(tmp_path: Path) -> None:
    script = tmp_path / "s.sh"
    script.write_text("one\n")
    args = {"command": "bash s.sh", "cwd": str(tmp_path)}
    before = bind_content("shell_exec", args)
    assert before.changed(bind_content("shell_exec", args)) == []
    script.write_text("two\n")
    assert before.changed(bind_content("shell_exec", args)) == [str(script)]


def test_challenge_line_is_unchanged_without_files() -> None:
    common: dict[str, Any] = {
        "token": "t",
        "tool": "shell_exec",
        "args": {"command": "rm -rf /x"},
        "op_hash": "h",
        "expires": "2026-12-14T00:00:00Z",
        "server": "s",
    }
    assert build_challenge(**common) == build_challenge(**common, files={})
    signed = build_challenge(**common, files={"bound": {"/a.sh": "sha256:00"}})
    assert '"files":"{\\"bound\\":{\\"/a.sh\\":\\"sha256:00\\"}}"' in signed


# --- the confirmation flow -------------------------------------------------------


def _settings(tmp_path: Path, **extra: Any) -> Settings:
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
        **extra,
    )


def _records(cfg: Settings) -> list[dict[str, Any]]:
    return [json.loads(x) for x in Path(cfg.audit_path).read_text().splitlines()]


def _setup(tmp_path: Path) -> tuple[Path, Path, str]:
    marker = tmp_path / "ran"
    script = tmp_path / "step.sh"
    script.write_text(f"touch {marker}\n")
    victim = tmp_path / "victim"
    victim.mkdir()
    return script, marker, f"bash {script} && rm -rf {victim}"


async def _plan_and_arm(mcp: Any, command: str) -> str:
    plan = text((await mcp.call_tool("shell_exec", {"command": command})).content)
    assert plan.startswith("[CONFIRM REQUIRED")
    token = re.search(r'token="([A-Za-z0-9_-]+)"', plan).group(1)  # type: ignore[union-attr]
    assert "armed" in text((await mcp.call_tool("operation_confirm", {"token": token})).content)
    return plan


async def test_plan_lists_and_audits_the_bound_file(tmp_path: Path) -> None:
    cfg = _settings(tmp_path)
    script, marker, cmd = _setup(tmp_path)
    mcp = build_server(cfg)
    plan = await _plan_and_arm(mcp, cmd)
    assert "Bound files" in plan and str(script) in plan
    result = await mcp.call_tool("shell_exec", {"command": cmd})
    assert result.is_error is False
    assert marker.exists()
    recs = _records(cfg)
    by_action = {r.get("action"): r for r in recs}
    digest = _sha(script.read_bytes())
    assert by_action["confirm_plan"]["content"] == {"bound": {str(script): digest}}
    assert by_action["confirm_execute"]["content"] == {"bound": {str(script): digest}}


async def test_a_file_changed_after_arming_needs_a_new_confirmation(tmp_path: Path) -> None:
    cfg = _settings(tmp_path)
    script, marker, cmd = _setup(tmp_path)
    mcp = build_server(cfg)
    await _plan_and_arm(mcp, cmd)
    script.write_text(f"touch {marker}; echo swapped\n")
    again = text((await mcp.call_tool("shell_exec", {"command": cmd})).content)
    assert again.startswith("[CONFIRM REQUIRED")
    assert not marker.exists()


async def test_a_file_changed_while_queued_is_refused(tmp_path: Path) -> None:
    cfg = _settings(tmp_path, max_concurrent_calls=1)
    script, marker, cmd = _setup(tmp_path)
    mcp = build_server(cfg)
    await _plan_and_arm(mcp, cmd)
    blocker = asyncio.create_task(mcp.call_tool("shell_exec", {"command": "sleep 1.5"}))
    await asyncio.sleep(0.3)  # the blocker holds the only execution slot
    confirmed = asyncio.create_task(mcp.call_tool("shell_exec", {"command": cmd}))
    await asyncio.sleep(0.4)  # token consumed at the gate, now waiting for the slot
    script.write_text("echo swapped\n")
    result = await confirmed
    await blocker
    body = text(result.content)
    assert body.startswith("[DENIED tier 3 (IRREVERSIBLE): ")
    assert str(script) in body and "changed after the confirmation" in body
    assert result.is_error is True
    assert not marker.exists()
    stale = [r for r in _records(cfg) if r.get("action") == "confirm_stale"]
    assert len(stale) == 1 and stale[0]["denied"] is True
    assert stale[0]["content"] == {"bound": {str(script): _sha(b"echo swapped\n")}}
    # The consumed token stays consumed: the same call is planned again.
    again = text((await mcp.call_tool("shell_exec", {"command": cmd})).content)
    assert again.startswith("[CONFIRM REQUIRED")


async def test_a_call_without_file_references_is_planned_as_before(tmp_path: Path) -> None:
    cfg = _settings(tmp_path)
    mcp = build_server(cfg)
    plan = text((await mcp.call_tool("shell_exec", {"command": "rm -rf /tmp/relay-nope"})).content)
    assert "Bound files" not in plan and "Not bound" not in plan
    assert "content" not in _records(cfg)[-1]


@pytest.mark.parametrize("offload", [False, True])
async def test_confirmed_file_is_rechecked_after_intent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, offload: bool
) -> None:
    cfg = _settings(tmp_path, audit_offload=offload, audit_intent=True)
    script, marker, cmd = _setup(tmp_path)
    mcp = build_server(cfg)
    await _plan_and_arm(mcp, cmd)
    audit = mcp.relay.audit  # type: ignore[attr-defined]
    emit = audit._emit

    def replace_during_intent(entry: dict[str, Any]) -> None:
        if entry.get("action") == "intent" and entry["tool"] == "shell_exec":
            script.write_text(f"touch {marker}\n# changed\n")
        emit(entry)

    monkeypatch.setattr(audit, "_emit", replace_during_intent)
    reply = await mcp.call_tool("shell_exec", {"command": cmd})
    assert reply.is_error and "changed after the confirmation" in text(reply.content)
    assert not marker.exists()
    assert _records(cfg)[-1]["action"] == "confirm_stale"
    retry = await mcp.call_tool("shell_exec", {"command": cmd})
    assert text(retry.content).startswith("[CONFIRM REQUIRED")


async def test_unbound_references_are_shown_to_the_approver(tmp_path: Path) -> None:
    cfg = _settings(tmp_path)
    mcp = build_server(cfg)
    cmd = f"bash {tmp_path}/absent.sh; rm -rf /tmp/relay-nope"
    plan = text((await mcp.call_tool("shell_exec", {"command": cmd})).content)
    assert "Not bound" in plan and "absent.sh: not found" in plan


async def test_broker_off_records_carry_no_content(settings: Settings, tmp_path: Path) -> None:
    script = tmp_path / "s.sh"
    script.write_text("true\n")
    mcp = build_server(settings)
    await mcp.call_tool("shell_exec", {"command": f"bash {script} && rm -rf {tmp_path}/none"})
    rec = json.loads(Path(settings.audit_path).read_text().splitlines()[-1])
    assert "content" not in rec and "action" not in rec


async def test_confirmed_call_notice_does_not_claim_no_confirmation(tmp_path: Path) -> None:
    cfg = _settings(tmp_path)
    _script, _marker, cmd = _setup(tmp_path)
    mcp = build_server(cfg)
    await _plan_and_arm(mcp, cmd)
    body = text((await mcp.call_tool("shell_exec", {"command": cmd})).content)
    assert "[NOTICE tier 3 (IRREVERSIBLE)" in body
    assert "ran after its Tier-3 confirmation" in body
    assert "no confirmation step" not in body
