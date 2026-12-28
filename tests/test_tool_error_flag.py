"""The MCP ``isError`` flag on tool results (ADR 0016).

A call that did not do what was asked (refused, waiting for confirmation, failed
or timed out) carries ``is_error=True``; a call that completed does not, whatever
the command's own exit status. The result text is the documented string either way.
"""

from __future__ import annotations

import asyncio
import re
from pathlib import Path

import httpx
import pytest

from helpers import text
from relay_shell import outcome
from relay_shell.config import Settings
from relay_shell.server import build_server


async def test_completed_calls_are_not_errors(settings: Settings) -> None:
    mcp = build_server(settings)
    ok = await mcp.call_tool("shell_exec", {"command": "echo hi"})
    assert text(ok.content).startswith("[exit 0]") and ok.is_error is False
    # A non-zero exit is the command's result, not a tool failure.
    failed_cmd = await mcp.call_tool("shell_exec", {"command": "exit 3"})
    assert text(failed_cmd.content).startswith("[exit 3]") and failed_cmd.is_error is False
    info = await mcp.call_tool("server_info", {})
    assert info.is_error is False


async def test_policy_denial_is_an_error_with_unchanged_text(settings: Settings) -> None:
    mcp = build_server(settings.model_copy(update={"policy_mode": "readonly"}))
    result = await mcp.call_tool("shell_exec", {"command": "touch /tmp/relay-never-created"})
    body = text(result.content)
    assert body.startswith("[DENIED tier ") and body.endswith("]")
    assert result.is_error is True
    # Structured content (when the SDK builds it) still mirrors the text exactly.
    if result.structured_content is not None:
        assert result.structured_content == {"result": body}


async def test_input_cap_denial_is_an_error(settings: Settings) -> None:
    mcp = build_server(settings.model_copy(update={"max_input": 1024}))
    result = await mcp.call_tool("shell_exec", {"command": "echo " + "x" * 2048})
    assert "over RELAY_SHELL_MAX_INPUT" in text(result.content)
    assert result.is_error is True


async def test_timeout_is_an_error(settings: Settings) -> None:
    mcp = build_server(settings)
    result = await mcp.call_tool("shell_exec", {"command": "sleep 5", "timeout": 1})
    assert text(result.content).startswith("[TIMEOUT after 1s]")
    assert result.is_error is True


async def test_contained_failure_is_an_error(settings: Settings) -> None:
    mcp = build_server(settings)
    unknown = await mcp.call_tool("session_recv", {"session_id": "sess-does-not-exist"})
    assert text(unknown.content).startswith("[ERROR: ")
    assert unknown.is_error is True
    closed = await mcp.call_tool("ssh_forward_close", {"forward_id": "fwd-does-not-exist"})
    assert text(closed.content).startswith("[ERROR: ")
    assert closed.is_error is True


async def test_session_output_is_never_read_as_a_failure(settings: Settings) -> None:
    # session_recv passes a program's output through verbatim: output that happens to
    # start like a relay failure is still a completed call (ADR 0016).
    mcp = build_server(settings)
    started = text(
        (
            await mcp.call_tool(
                "shell_spawn",
                {"command": "sh -c 'printf \"[ERROR: from the program]\"; sleep 3'"},
            )
        ).content
    )
    match = re.search(r"session (\S+) started", started)
    assert match is not None
    sid = match.group(1)
    try:
        out = await mcp.call_tool("session_recv", {"session_id": sid, "timeout": 3})
        assert text(out.content).startswith("[ERROR: from the program]")
        assert out.is_error is False
    finally:
        await mcp.call_tool("session_kill", {"session_id": sid, "signal_name": "KILL"})


async def test_confirmation_request_is_an_error_until_armed(
    settings: Settings, tmp_path: Path
) -> None:
    mcp = build_server(settings.model_copy(update={"confirm_tier3": True}))
    target = tmp_path / "scratch-dir"
    target.mkdir()
    call = {"command": f"rm -rf {target}"}
    planned = await mcp.call_tool("shell_exec", call)
    body = text(planned.content)
    assert body.startswith("[CONFIRM REQUIRED tier 3") and planned.is_error is True
    token = body.split('token="', 1)[1].split('"', 1)[0]
    armed = await mcp.call_tool("operation_confirm", {"token": token})
    assert armed.is_error is False
    executed = await mcp.call_tool("shell_exec", call)
    assert text(executed.content).startswith("[exit 0]") and executed.is_error is False
    assert not target.exists()


async def test_concurrent_calls_keep_their_own_flag(settings: Settings) -> None:
    mcp = build_server(settings.model_copy(update={"policy_mode": "readonly"}))
    denied, allowed = await asyncio.gather(
        mcp.call_tool("shell_exec", {"command": "touch /tmp/relay-never-created"}),
        mcp.call_tool("server_info", {}),
    )
    assert denied.is_error is True
    assert allowed.is_error is False


async def test_flag_reaches_the_wire(tmp_path: Path) -> None:
    cfg = Settings(
        transport="http",
        http_host="127.0.0.1",
        audit_path=str(tmp_path / "audit.jsonl"),
        auth_enabled=False,
        ssh_config=str(tmp_path / "no-ssh-config"),
        auth_state_dir=str(tmp_path / "oauth"),
        policy_mode="readonly",
    )
    mcp = build_server(cfg)
    app = mcp.streamable_http_app(stateless_http=True, json_response=True)
    headers = {
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": "2025-03-26",
    }

    def call(request_id: int, tool: str, arguments: dict[str, str]) -> dict[str, object]:
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "method": "tools/call",
            "params": {"name": tool, "arguments": arguments},
        }

    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://127.0.0.1:8080",
            headers=headers,
        ) as client,
    ):
        denied = (
            await client.post("/mcp", json=call(1, "shell_exec", {"command": "touch /tmp/x"}))
        ).json()
        # readonly admits Tier-0 tools only; server_info is one.
        allowed = (await client.post("/mcp", json=call(2, "server_info", {}))).json()
        disabled = (
            await client.post("/mcp", json=call(3, "operation_confirm", {"token": "test"}))
        ).json()
    assert denied["result"]["isError"] is True
    assert denied["result"]["content"][0]["text"].startswith("[DENIED tier ")
    assert not allowed["result"].get("isError", False)
    assert '"name": "relay-shell"' in allowed["result"]["content"][0]["text"]
    assert disabled["result"]["isError"] is True
    assert disabled["result"]["content"][0]["text"] == (
        "[confirmation broker disabled (RELAY_SHELL_CONFIRM_TIER3 is off)]"
    )


def test_mark_failed_outside_a_call_is_a_no_op() -> None:
    outcome.mark_failed()  # must not raise


def test_tracked_outcomes_nest_and_reset() -> None:
    with outcome.track() as outer:
        with outcome.track() as inner:
            outcome.mark_failed()
        assert inner.failed is True
        assert outer.failed is False
        outcome.mark_failed()
    assert outer.failed is True
    outcome.mark_failed()  # the outer context was reset: no-op again


@pytest.mark.parametrize(
    ("body", "failed"),
    [
        ("[ERROR: X: y]", True),
        ("[TIMEOUT after 5s] outcome unknown", True),
        ("[exit 0]\n[ERROR: printed by the command]", False),
        ("ERROR: no bracket", False),
    ],
)
def test_failed_prefixes(body: str, failed: bool) -> None:
    assert body.startswith(outcome.FAILED_PREFIXES) is failed
