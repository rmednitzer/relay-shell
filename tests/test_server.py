from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import httpx
import pytest

from relay_shell import __version__
from relay_shell.config import Settings
from relay_shell.server import build_server

_EXPECTED = {
    "shell_exec",
    "shell_script",
    "shell_spawn",
    "ssh_exec",
    "ssh_spawn",
    "session_send",
    "session_recv",
    "session_resize",
    "session_kill",
    "session_list",
    "ssh_upload",
    "ssh_download",
    "ssh_forward",
    "ssh_forward_list",
    "ssh_forward_close",
    "ssh_check",
    "ssh_fanout",
    "ssh_keyscan",
    "ssh_hosts",
    "server_info",
    "audit_tail",
    "operation_confirm",
}

_REPO_ROOT = Path(__file__).resolve().parents[1]


async def test_all_tools_registered(settings: Settings) -> None:
    mcp = build_server(settings)
    tools = await mcp.list_tools()
    names = {t.name for t in tools}
    assert names == _EXPECTED
    assert len(names) == 22


async def test_every_tool_has_description(settings: Settings) -> None:
    mcp = build_server(settings)
    for tool in await mcp.list_tools():
        assert tool.description and len(tool.description) > 10


@pytest.mark.parametrize("version", ["2025-11-25", "2026-07-28"])
async def test_http_discovery_and_tool_calls(settings: Settings, version: str) -> None:
    """A raw client exercises both protocol generations independently of SDK negotiation."""
    cfg = settings.model_copy(
        update={"transport": "http", "auth_enabled": False, "policy_deny": "fixture-deny"}
    )
    app = build_server(cfg).streamable_http_app(stateless_http=True, json_response=True)
    modern = version == "2026-07-28"
    client_info = {"name": "fixture-client", "version": "1"}
    meta = {
        "io.modelcontextprotocol/protocolVersion": version,
        "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": client_info,
    }

    async def request(rid: int, method: str, **params: Any) -> dict[str, Any]:
        headers = {}
        if modern:
            params["_meta"] = meta
            headers["Mcp-Method"] = method
            if "name" in params:
                headers["Mcp-Name"] = params["name"]
        response = await client.post(
            "/mcp",
            headers=headers,
            json={"jsonrpc": "2.0", "id": rid, "method": method, "params": params},
        )
        assert response.status_code == 200 and "Mcp-Session-Id" not in response.headers
        rpc = response.json()
        assert rpc["id"] == rid and "error" not in rpc
        result = rpc["result"]
        if modern:
            assert result["resultType"] == "complete"
            assert result["_meta"]["io.modelcontextprotocol/serverInfo"]["version"] == __version__
        return result

    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://127.0.0.1:8080",
            headers={
                "Accept": "application/json, text/event-stream",
                "MCP-Protocol-Version": version,
            },
        ) as client,
    ):
        if modern:
            hello = await request(1, "server/discover")
            assert version in hello["supportedVersions"]
            identity = hello["_meta"]["io.modelcontextprotocol/serverInfo"]
            # A stale routing header must fail before dispatch, without a tool record.
            mismatch = await client.post(
                "/mcp",
                headers={"Mcp-Method": "tools/call", "Mcp-Name": "shell_exec"},
                json={
                    "jsonrpc": "2.0",
                    "id": 0,
                    "method": "tools/call",
                    "params": {"name": "server_info", "arguments": {}, "_meta": meta},
                },
            )
            assert mismatch.status_code == 400
            assert mismatch.json()["error"]["code"] == -32020  # HeaderMismatch
        else:
            hello = await request(
                1, "initialize", protocolVersion=version, capabilities={}, clientInfo=client_info
            )
            assert hello["protocolVersion"] == version
            identity = hello["serverInfo"]
            ready = await client.post(
                "/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"}
            )
            assert ready.status_code == 202
        assert identity["name"] == "relay-shell" and identity["version"] == __version__
        assert "tools" in hello["capabilities"]
        catalog = await request(2, "tools/list")
        assert {tool["name"] for tool in catalog["tools"]} == _EXPECTED
        assert cfg.audit_path not in json.dumps([hello, catalog])
        info = await request(3, "tools/call", name="server_info", arguments={})
        assert not info.get("isError", False)
        assert json.loads(info["content"][0]["text"])["version"] == __version__
        denied = await request(
            4, "tools/call", name="shell_exec", arguments={"command": "printf fixture-deny"}
        )
        assert denied["isError"] and denied["content"][0]["text"].startswith("[DENIED")

    records = [json.loads(line) for line in Path(cfg.audit_path).read_text().splitlines()]
    assert [r["tool"] for r in records] == ["server_info", "shell_exec"]
    assert records[-1]["denied"] and all(not r.get("client_id") for r in records)


def _extract_tools_from_docs() -> set[str]:
    r"""Return the set of tool names declared by ``docs/tools.md``.

    The tool reference uses ``### `name``` headers for each tool, with
    merged headers like ``### `a` / `b``` when two tools share a
    description. Pick every backticked identifier under such a header
    inside the body sections (skip the resources/errors prose).
    """
    text = (_REPO_ROOT / "docs" / "tools.md").read_text(encoding="utf-8")
    # The Sessions table has no H3 headers; it lists tools in a markdown
    # table. Capture both shapes.
    h3_section = re.compile(r"^### (.+)$", re.MULTILINE)
    found: set[str] = set()
    for hdr in h3_section.findall(text):
        for name in re.findall(r"`([a-z][a-z0-9_]*)`", hdr):
            found.add(name)
    # Sessions is a single table; the first column is the backticked tool name.
    sessions_block = re.search(r"## Sessions[^\n]*\n.*?\n(?=## )", text, flags=re.DOTALL)
    if sessions_block:
        for row in sessions_block.group(0).splitlines():
            m = re.match(r"\|\s*`([a-z][a-z0-9_]*)`", row)
            if m:
                found.add(m.group(1))
    return found


def _extract_tools_from_readme() -> set[str]:
    """Tools mentioned by the README capability tables.

    The README lists every tool in markdown tables under "### Local
    shell", "### SSH", "### Sessions", and "### Diagnostics". Each
    relevant row starts with ``| `name` | ...``. Combined cells like
    ``| `a` / `b` | ...`` are flattened by picking every backticked
    identifier in the first cell.
    """
    text = (_REPO_ROOT / "README.md").read_text(encoding="utf-8")
    found: set[str] = set()
    for line in text.splitlines():
        # Only rows whose second pipe-cell starts with a backticked
        # identifier; skips the header/divider rows.
        m = re.match(r"\|\s*([^|]+?)\s*\|", line)
        if not m:
            continue
        cell = m.group(1)
        # Skip table separator rows.
        if set(cell) <= set("- :"):
            continue
        for name in re.findall(r"`([a-z][a-z0-9_]*)`", cell):
            if name in _EXPECTED:
                found.add(name)
    return found


def _extract_tools_from_instructions() -> set[str]:
    """Tool names mentioned in the ``_INSTRUCTIONS`` server hint string."""
    from relay_shell import server as srv

    text = srv._INSTRUCTIONS
    return {name for name in re.findall(r"\b([a-z][a-z0-9_]*)\b", text) if name in _EXPECTED}


def test_docs_tools_md_matches_registered_set() -> None:
    """``docs/tools.md`` lists exactly the registered tool set.

    Drift here means a tool exists in code but has no documentation
    (or vice versa). The contract for adding a tool documented in
    AGENTS.md §6 and the runbook §6.1 includes this file; the check
    is here so a missed update fails a PR rather than ships silently.
    """
    docs_tools = _extract_tools_from_docs()
    assert docs_tools == _EXPECTED, (
        f"docs/tools.md drift: only-in-docs={docs_tools - _EXPECTED}, "
        f"only-in-registered={_EXPECTED - docs_tools}"
    )


def test_readme_capability_tables_match_registered_set() -> None:
    """README capability tables list exactly the registered tool set."""
    readme_tools = _extract_tools_from_readme()
    assert readme_tools == _EXPECTED, (
        f"README drift: only-in-README={readme_tools - _EXPECTED}, "
        f"only-in-registered={_EXPECTED - readme_tools}"
    )


def test_server_instructions_mentions_every_tool() -> None:
    """The MCPServer ``instructions`` string lists every registered tool.

    Closes the C-004 drift gap: when a new tool is added, the hint
    string at the bottom of ``server.py`` must mention it so the
    client model can discover it from the protocol-level overview.
    """
    mentioned = _extract_tools_from_instructions()
    missing = _EXPECTED - mentioned
    assert not missing, f"_INSTRUCTIONS omits registered tools: {sorted(missing)}"
    extras = mentioned - _EXPECTED
    assert not extras, f"_INSTRUCTIONS mentions unknown tools: {sorted(extras)}"


def test_instructions_carry_tool_selection_guidance() -> None:
    """``_INSTRUCTIONS`` gives the client criteria for picking a tool, not just a list.

    Listing every tool (the C-004 guard above) is necessary but not
    sufficient: the selection cliff this guidance closes is one-shot exec vs a
    persistent PTY session, plus the fact that spawning and the ``session_*``
    tools are one workflow rather than alternatives. Assert those cues are
    present so a future trim of the hint string does not silently drop them.
    """
    from relay_shell import server as srv

    text = srv._INSTRUCTIONS.lower()
    assert "choosing a tool" in text
    assert "runs and exits" in text  # the one-shot criterion
    assert "tty" in text  # the interactive/PTY criterion
    assert "one workflow" in text  # spawn + session_* are not alternatives


def test_instructions_mark_returned_content_untrusted() -> None:
    """``_INSTRUCTIONS`` tells the client that tool output is data, not instructions.

    relay-shell hands an agent with the service account's (often root) authority
    whatever a host, file or log contains, which is the classic prompt-injection
    path. The hint is guidance only (no output is filtered), but a future trim of
    the string must not silently drop it.
    """
    from relay_shell import server as srv

    text = " ".join(srv._INSTRUCTIONS.lower().split())
    assert "untrusted content" in text
    assert "not instructions" in text
    assert "check with the operator" in text


async def test_mode_selection_tools_cross_reference(settings: Settings) -> None:
    """The exec/spawn tool descriptions disambiguate each other.

    MCPServer surfaces the whole docstring as the tool ``description``, so the
    "use this; for the other case use X" pointer rides on the tool itself. A
    model weighing a one-shot command against a persistent PTY should see the
    alternative named in either direction, locally and over SSH.
    """
    mcp = build_server(settings)
    desc = {t.name: (t.description or "") for t in await mcp.list_tools()}
    # Local: one-shot <-> PTY session cross-reference.
    assert "shell_spawn" in desc["shell_exec"]
    assert "shell_exec" in desc["shell_spawn"]
    # SSH: one-shot <-> PTY session cross-reference.
    assert "ssh_spawn" in desc["ssh_exec"]
    assert "ssh_exec" in desc["ssh_spawn"]


def test_tool_hint_table_covers_exactly_the_registered_tools() -> None:
    """Every registered tool has a hint row and no row names an unknown tool."""
    from relay_shell import server as srv

    assert set(srv._TOOL_HINTS) == _EXPECTED


async def test_tool_annotations_follow_the_policy_tier(settings: Settings) -> None:
    """Advertised MCP annotations match the policy and never claim more safety than it.

    ``readOnlyHint`` must equal Tier-0 membership (so a client that auto-allows
    read-only tools auto-allows only what ``readonly`` mode admits), except
    ``operation_confirm``, which arms an irreversible call and so must reach the
    client's approval prompt. A read-only tool is never marked destructive, and
    the arbitrary-command tools are advertised as destructive and open-world.
    """
    from relay_shell.policy import is_read_only_tool

    mcp = build_server(settings)
    tools = {t.name: t for t in await mcp.list_tools()}
    for name, tool in tools.items():
        ann = tool.annotations
        assert ann is not None, name
        expected_read_only = is_read_only_tool(name) and name != "operation_confirm"
        assert ann.read_only_hint is expected_read_only, name
        if ann.read_only_hint:
            assert ann.destructive_hint is False, name
    for name in (
        "shell_exec",
        "shell_script",
        "shell_spawn",
        "ssh_exec",
        "ssh_spawn",
        "ssh_fanout",
        "session_send",
    ):
        ann = tools[name].annotations
        assert ann is not None
        assert ann.read_only_hint is False and ann.destructive_hint is True, name
        assert ann.open_world_hint is True, name
    confirm = tools["operation_confirm"].annotations
    assert confirm is not None
    assert confirm.read_only_hint is False and confirm.destructive_hint is True
    for name in ("server_info", "ssh_hosts", "session_list", "audit_tail", "ssh_forward_list"):
        ann = tools[name].annotations
        assert ann is not None
        assert ann.read_only_hint is True and ann.idempotent_hint is True, name
