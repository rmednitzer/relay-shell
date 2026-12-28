"""End-to-end: launch the server as a subprocess and speak MCP over stdio.

This exercises the real transport, the MCPServer wiring, the audited runner, and
an actual tool call - no mocks.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import coverage
import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from relay_shell import __version__


def _stdio_env(tmp_path: Path) -> dict[str, str]:
    # Keep a developer's service settings and working-directory .env out of
    # the subprocess. The SDK supplies a minimal platform environment.
    env = {
        name: os.environ[name]
        for name in ("COVERAGE_PROCESS_START", "COVERAGE_FILE", "PYTHONPATH", "TMPDIR")
        if name in os.environ
    }
    if "COVERAGE_PROCESS_START" in env:
        # Keep child fragments with the parent's even when CI uses the default data file.
        env["COVERAGE_PROCESS_START"] = str(Path(env["COVERAGE_PROCESS_START"]).absolute())
        env["COVERAGE_FILE"] = str(Path(env.get("COVERAGE_FILE", ".coverage")).absolute())
    env["RELAY_SHELL_AUDIT_PATH"] = str(tmp_path / "audit.jsonl")
    env["RELAY_SHELL_SSH_CONFIG"] = str(tmp_path / "no_cfg")
    return env


def test_cli_coverage_from_a_different_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = Path(__file__).resolve().parents[1]
    config = root / "pyproject.toml"
    child = tmp_path / "child"
    child.mkdir()
    with monkeypatch.context() as parent:
        parent.chdir(tmp_path)
        parent.delenv("COVERAGE_FILE", raising=False)  # Like CI, collect in the parent directory.
        parent.setenv("COVERAGE_PROCESS_START", str(config))
        env = _stdio_env(child)
    # Start explicitly so this also works with coverage versions without a .pth hook.
    rcfile = env.pop("COVERAGE_PROCESS_START")
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "coverage",
            "run",
            "--rcfile",
            rcfile,
            "-m",
            "relay_shell",
            "--version",
        ],
        env=env,
        cwd=child,
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    assert __version__ in result.stdout
    report = coverage.Coverage(config_file=str(config), data_file=str(tmp_path / ".coverage"))
    report.combine(strict=True, keep=True)
    data = report.get_data()
    package = root / "src" / "relay_shell"
    assert data.has_arcs() and data.lines(str(package / "__main__.py"))
    # Collecting only imported files would silently weaken the gate.
    assert {str(p) for p in package.rglob("*.py")} <= data.measured_files()
    assert not data.lines(str(package / "auth" / "admin.py"))


@pytest.mark.asyncio
async def test_stdio_initialize_list_and_call(tmp_path: Path) -> None:
    env = _stdio_env(tmp_path)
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
        assert state["protocol_version"] == initialized.protocol_version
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


@pytest.mark.parametrize("stop", ["term", "eof"])
async def test_stdio_shutdown_reaps_child_with_one_signal_or_eof(tmp_path: Path, stop: str) -> None:
    env = _stdio_env(tmp_path)
    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        "relay_shell",
        cwd=tmp_path,
        env=env,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    assert proc.stdin and proc.stdout and proc.stderr
    stdin, stdout = proc.stdin, proc.stdout

    def request(num: int, method: str, **params: object) -> bytes:
        return json.dumps(
            {"jsonrpc": "2.0", "id": num, "method": method, "params": params}
        ).encode()

    try:
        # A frame larger than a pipe buffer still goes through the SDK intact.
        stdin.write(
            request(
                1,
                "initialize",
                protocolVersion="2025-11-25",
                capabilities={},
                clientInfo={"name": "x" * 90000, "version": "0"},
            )
            + b"\n"
        )
        await asyncio.wait_for(stdin.drain(), 20)
        assert "result" in json.loads(await asyncio.wait_for(stdout.readline(), 20))
        stdin.write(b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
        stdin.write(
            request(
                2,
                "tools/call",
                name="shell_spawn",
                arguments={"command": "sh -c 'echo $$; exec sleep 45'"},
            )
            + b"\n"
        )
        await stdin.drain()
        reply = json.loads(await asyncio.wait_for(stdout.readline(), 20))
        assert not reply["result"].get("isError"), reply
        sid = reply["result"]["content"][0]["text"].split()[1]
        stdin.write(
            request(
                3, "tools/call", name="session_recv", arguments={"session_id": sid, "timeout": 10}
            )
            + b"\n"
        )
        await stdin.drain()
        reply = json.loads(await asyncio.wait_for(stdout.readline(), 20))
        pid = int(reply["result"]["content"][0]["text"])
        os.kill(pid, 0)
        if stop == "term":
            # Never close the client's pipe or send another signal to make the test pass.
            stdin.write(
                request(4, "tools/call", name="shell_spawn", arguments={"command": "touch late"})
            )
            await stdin.drain()
            proc.terminate()
        else:
            stdin.close()
        assert await asyncio.wait_for(proc.wait(), 12) == 0
        assert not (tmp_path / "late").exists()
        with pytest.raises(ProcessLookupError):
            os.kill(pid, 0)
        assert await stdout.read() == b""
        assert b"Traceback" not in await proc.stderr.read()
    finally:
        stdin.close()
        if proc.returncode is None:
            try:
                await asyncio.wait_for(proc.wait(), 3)
            except TimeoutError:
                proc.kill()
                await proc.wait()
