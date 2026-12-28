from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from helpers import audit_lines, text
from relay_shell.binding import REFERENCE_PARSE_LIMIT, ScriptSources
from relay_shell.config import Settings
from relay_shell.policy import Policy, Tier, classify
from relay_shell.server import build_server


def test_classify_read_only() -> None:
    assert classify("server_info") is Tier.READ_ONLY
    assert classify("ssh_hosts") is Tier.READ_ONLY
    assert classify("ssh_forward_list") is Tier.READ_ONLY


def test_classify_tiers() -> None:
    assert classify("shell_exec", "rm -rf /var/tmp/x") is Tier.IRREVERSIBLE
    assert classify("shell_exec", "systemctl restart nginx") is Tier.STATEFUL
    assert classify("shell_exec", "sudo ls -la /root") is Tier.STATEFUL
    assert classify("shell_exec", "ls -la") is Tier.REVERSIBLE
    assert classify("ssh_upload", "upload a b") is Tier.STATEFUL


def test_open_mode_allows_but_classifies() -> None:
    p = Policy("open")
    d = p.check("shell_exec", "rm -rf /data")
    assert d.allowed is True
    assert d.tier is Tier.IRREVERSIBLE


def test_deny_list_wins_even_in_open() -> None:
    p = Policy("open", deny=r"forkbomb|:\(\)\s*\{")
    d = p.check("shell_exec", "forkbomb now")
    assert d.allowed is False


def test_readonly_mode() -> None:
    p = Policy("readonly")
    assert p.check("server_info").allowed is True
    assert p.check("shell_exec", "ls").allowed is False


def test_guarded_mode_requires_allow() -> None:
    p = Policy("guarded", allow=r"systemctl restart nginx")
    assert p.check("shell_exec", "systemctl restart nginx").allowed is True
    assert p.check("shell_exec", "systemctl restart postgres").allowed is False
    assert p.check("shell_exec", "ls -la").allowed is True  # Tier 1 ok


def test_classify_session_send_payload() -> None:
    """Keystrokes written to a live PTY are classified by *content*.

    ``session_send`` stays at the interactive-input default (Tier 1) only when
    the payload carries no higher-tier token. A destructive payload (the same
    ``rm -rf`` / privilege tokens the one-shot executors escalate on) escalates
    too, because the runner feeds the written bytes
    (``_policy_text_session_send``) through the same classifier. Without this,
    spawning a shell (Tier 1) and typing anything would be a blind Tier-1 path.
    """
    assert classify("session_send", "rm -rf /") is Tier.IRREVERSIBLE
    assert classify("session_send", "sudo ls -la /root") is Tier.STATEFUL  # priv-esc
    assert classify("session_send", "systemctl restart nginx") is Tier.STATEFUL
    # Benign input gets the keystroke default.
    assert classify("session_send", "ls -la") is Tier.REVERSIBLE
    assert classify("session_send", "") is Tier.REVERSIBLE


def test_guarded_refuses_tier3_session_send_payload() -> None:
    """Guarded mode's Tier-2+ ceiling applies to interactive input, not just
    one-shot commands: a destructive ``session_send`` payload is refused while
    benign keystrokes (Tier 1) still pass.

    NOTE: classification is per-call, so a payload fragmented across several
    ``session_send`` calls (``"rm -rf "`` then ``"/"``) evades this exactly like
    shell obfuscation evades the deny list (the ADR 0003 "heuristic, advisory,
    defence-in-depth" caveat). Enforce hard prohibitions with the deny list on
    the spawn tools (``^shell_spawn`` / ``^ssh_spawn``), ``readonly`` mode, or
    OS controls.
    """
    p = Policy("guarded")
    assert p.check("session_send", "rm -rf /").allowed is False
    assert p.check("session_send", "ls -la").allowed is True  # Tier 1 keystrokes pass


def test_policy_checks_shell_exec_stdin_payload() -> None:
    p = Policy("open", deny=r"rm\s+-rf")
    d = p.check("shell_exec", "bash\nrm -rf /tmp/victim")
    assert d.allowed is False
    assert d.tier is Tier.IRREVERSIBLE


def test_policy_checks_shell_exec_env_payload() -> None:
    p = Policy("open", deny=r"rm\s+-rf")
    d = p.check("shell_exec", 'bash -c "$PAYLOAD"\n{"PAYLOAD":"rm -rf /tmp/victim"}')
    assert d.allowed is False
    assert d.tier is Tier.IRREVERSIBLE


@pytest.mark.parametrize(
    ("tool", "command"),
    [
        ("shell_exec", "pri\\\nntf report"),
        ("shell_script", "pri\\\r\nntf report"),
        ("shell_spawn", "sh -c 'printf report'"),
        ("ssh_exec", "sh -c 'pri\\\nntf report'\nexample.org"),
        ("ssh_spawn", "pri`\r\nntf report"),
        ("ssh_fanout", "sh -c 'printf report'\nexample.org"),
        ("session_send", "pri`\nntf report"),
        ("shell_exec", "pwsh -Command 'pri`\nntf report'"),
    ],
)
def test_logical_deny_is_additive_and_opt_in(tool: str, command: str) -> None:
    deny = f"^{tool} printf report$"
    raw = Policy("open", deny=deny).check(tool, command)
    assert raw.allowed
    enabled = Policy("open", deny=deny, deny_logical=True)
    decision = enabled.check(tool, command)
    assert not decision.allowed and decision.reason == "matched RELAY_SHELL_POLICY_DENY"
    assert (decision.tier, decision.basis) == (raw.tier, raw.basis)
    assert enabled.check(tool, command.replace("report", "reports")).allowed


@pytest.mark.parametrize("mode", ["open", "guarded", "readonly"])
def test_logical_deny_wins_before_mode_and_allow(mode: str) -> None:
    policy = Policy(mode, deny=r"^shell_exec printf report$", allow=".*", deny_logical=True)
    decision = policy.check("shell_exec", "sh -c 'printf report'")
    assert not decision.allowed and decision.reason == "matched RELAY_SHELL_POLICY_DENY"


def test_logical_deny_keeps_raw_checks_and_never_extends_allow() -> None:
    command = "systemctl res\\\ntart example"
    original = Policy("open", deny=r"\\\n", deny_logical=True)
    assert not original.check("shell_exec", command).allowed
    guarded = Policy("guarded", deny="unrelated", allow="systemctl restart", deny_logical=True)
    assert not guarded.check("shell_exec", command).allowed
    assert guarded.check("shell_exec", "systemctl restart example").allowed
    assert (
        not Policy("open", deny="report", deny_logical=True).check("ssh_exec", "ls\nreport").allowed
    )


def test_logical_deny_keeps_interactive_readings_separate() -> None:
    policy = Policy("open", deny=r"^session_send printf report$", deny_logical=True)
    decision = policy.check("session_send", "echo", also=("echo", "pri\\\nntf report"))
    assert not decision.allowed
    assert policy.check("session_send", "pri", also=("ntf report",)).allowed


def test_logical_deny_uses_command_input_only() -> None:
    policy = Policy("open", deny="printf report", deny_logical=True)
    assert policy.check("shell_exec", "echo 'pri\\\nntf report'").allowed
    assert policy.check("shell_exec", "pri`\nntf report").allowed
    assert policy.check("ssh_upload", "upload pri\\\nntf report").allowed
    scripts = ScriptSources(texts=("sh -c 'printf report'",))
    assert policy.check("shell_exec", "bash example.sh", scripts=scripts).allowed
    assert Policy("open", deny_logical=True).check("shell_exec", "pri\\\nntf report").allowed


def test_logical_deny_preserves_raw_checks_past_the_reader_limit() -> None:
    text = "x" * REFERENCE_PARSE_LIMIT + " marker"
    policy = Policy("open", deny="marker", deny_logical=True)
    assert not policy.check("shell_exec", text).allowed
    assert not policy.check("shell_exec", "sh -c 'marker").allowed


async def test_logical_deny_reaches_the_runner(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("RELAY_SHELL_POLICY_DENY_LOGICAL", "true")
    assert Settings(_env_file=None).policy_deny_logical
    cfg = settings.model_copy(
        update={"policy_deny": r"^shell_exec printf report$", "policy_deny_logical": True}
    )
    server = build_server(cfg)
    launch = AsyncMock(side_effect=AssertionError("unexpected execution"))
    monkeypatch.setattr("relay_shell.server.run_command", launch)
    result = await server.call_tool("shell_exec", {"command": "sh -c 'printf report'"})
    assert result.is_error and "matched RELAY_SHELL_POLICY_DENY" in text(result.content)
    launch.assert_not_called()
    record = json.loads(Path(cfg.audit_path).read_text())
    assert record["tool"] == "shell_exec" and record["denied"] is True


async def test_storage_action_respects_mode_and_confirmation(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    command = "restic prune"
    assert Policy("open").check("shell_exec", command).allowed
    assert not Policy("readonly").check("shell_exec", command).allowed
    assert not Policy("guarded").check("shell_exec", command).allowed
    assert Policy("guarded", allow="restic prune").check("shell_exec", command).allowed
    cfg = settings.model_copy(update={"confirm_tier3": True})
    launch = AsyncMock(side_effect=AssertionError("unexpected execution"))
    monkeypatch.setattr("relay_shell.server.run_command", launch)
    server = build_server(cfg)
    plan = await server.call_tool("shell_exec", {"command": command})
    assert "CONFIRM REQUIRED" in text(plan.content)
    blocked = build_server(cfg.model_copy(update={"policy_deny": "restic", "policy_allow": ".*"}))
    denied = await blocked.call_tool("shell_exec", {"command": command})
    assert denied.is_error and "matched RELAY_SHELL_POLICY_DENY" in text(denied.content)
    launch.assert_not_called()
    planned, refused = audit_lines(Path(cfg.audit_path))
    assert planned["tier"] == 3 and planned["action"] == "confirm_plan"
    assert refused["tier"] == 3 and refused["denied"] and "action" not in refused
