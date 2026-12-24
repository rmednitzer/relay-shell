"""End-to-end: launch the server as a subprocess and speak MCP over stdio.

This exercises the real transport, the MCPServer wiring, the audited runner, and
an actual tool call - no mocks.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from relay_shell import __version__


@pytest.mark.asyncio
async def test_stdio_initialize_list_and_call(tmp_path: Path) -> None:
    # Keep a developer's service settings and working-directory .env out of
    # the subprocess. The SDK supplies a minimal platform environment.
    env = {
        name: os.environ[name]
        for name in ("COVERAGE_PROCESS_START", "COVERAGE_FILE", "PYTHONPATH", "TMPDIR")
        if name in os.environ
    }
    env["RELAY_SHELL_AUDIT_PATH"] = str(tmp_path / "audit.jsonl")
    env["RELAY_SHELL_SSH_CONFIG"] = str(tmp_path / "no_cfg")
    params = StdioServerParameters(
        command=sys.executable, args=["-m", "relay_shell"], env=env, cwd=tmp_path
    )

    async with stdio_client(params) as (read, write), ClientSession(read, write) as session:
        initialized = await session.initialize()
        assert initialized.server_info.version == __version__

        listed = await session.list_tools()
        names = {t.name for t in listed.tools}
        assert "shell_exec" in names
        assert "ssh_exec" in names
        assert len(names) == 22

        info = await session.call_tool("server_info", {})
        info_text = "".join(
            block.text for block in info.content if getattr(block, "type", "") == "text"
        )
        state = json.loads(info_text)
        assert state["name"] == "relay-shell"
        assert state["version"] == initialized.server_info.version
        assert state["transport"] == "stdio" and state["policy_mode"] == "open"
        assert state["confirm"]["tier3"] is False
        assert "runtime" in state and not state["audit"]["degraded"]

        # The command (an argument) is deliberately audited; the OUTPUT body is
        # not - only its hash. Use a value that appears solely in the output.
        ran = await session.call_tool("shell_exec", {"command": "echo body-$((21 + 21))-only"})
        out = "".join(block.text for block in ran.content if getattr(block, "type", "") == "text")
        assert "body-42-only" in out
        assert "[exit 0]" in out

    audit = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
    assert '"tool": "server_info"' in audit
    assert '"tool": "shell_exec"' in audit
    assert '"output_sha256"' in audit
    # Output body must never be written - only the expanded result proves this.
    assert "body-42-only" not in audit

    # Stdio has no authenticated OAuth principal to attribute.
    records = [json.loads(line) for line in audit.splitlines()]
    assert all(record.get("client_id", "") == "" for record in records)
    assert [record["tool"] for record in records] == ["server_info", "shell_exec"]
    for record, output in zip(records, (info_text, out), strict=True):
        body = output.encode("utf-8")
        assert record["output_len"] == len(body)
        assert record["output_sha256"] == hashlib.sha256(body).hexdigest()
