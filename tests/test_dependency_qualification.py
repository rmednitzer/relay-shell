"""Bounded cancellation and transport regressions for the qualified SDK closure."""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
import threading
from pathlib import Path

import anyio
import httpx
import pytest
from mcp.types import ElicitResult
from pydantic import ValidationError

from relay_shell.config import Settings
from relay_shell.server import build_server


@pytest.mark.parametrize("abandon", [False, True])
async def test_native_cancellation_keeps_worker_capacity_until_completion(abandon: bool) -> None:
    """A cancelled waiter cannot admit another worker while its thread still runs."""
    entered, release, finished = threading.Event(), threading.Event(), threading.Event()
    limiter = anyio.CapacityLimiter(1)

    def worker() -> None:
        entered.set()
        try:
            if not release.wait(5):
                raise TimeoutError("synthetic worker was not released")
        finally:
            finished.set()

    task = asyncio.create_task(
        anyio.to_thread.run_sync(worker, abandon_on_cancel=abandon, limiter=limiter)
    )
    try:
        assert await asyncio.to_thread(entered.wait, 3)
        task.cancel()
        # Give native cancellation several turns without releasing the worker.
        for _ in range(10):
            await asyncio.sleep(0)
        assert not finished.is_set()
        assert task.done() is abandon
        assert limiter.borrowed_tokens == 1
        with pytest.raises(anyio.WouldBlock):
            limiter.acquire_nowait()
    finally:
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, 5)
        assert await asyncio.to_thread(finished.wait, 3)
    async with asyncio.timeout(3):
        async with limiter:
            assert limiter.borrowed_tokens == 1
    assert limiter.borrowed_tokens == 0


@pytest.mark.parametrize(
    "tail,code,request_id",
    [
        (b'"params":', -32700, None),
        (b'"params":' + b"[" * 220 + b"0" + b"]" * 220 + b"}", -32700, 37),
        (b'"params":{},"method":123}', -32600, 37),
    ],
    ids=["truncated", "nested", "invalid-envelope"],
)
async def test_modern_parse_failure_keeps_identity_and_never_dispatches(
    settings: Settings, tail: bytes, code: int, request_id: int | None
) -> None:
    cfg = settings.model_copy(update={"transport": "http", "auth_enabled": False})
    app = build_server(cfg).streamable_http_app(stateless_http=True, json_response=True)
    async with (
        asyncio.timeout(5),
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://127.0.0.1:8080",
            trust_env=False,
            headers={
                "Accept": "application/json, text/event-stream",
                "Content-Type": "application/json",
                "MCP-Protocol-Version": "2026-07-28",
                "Mcp-Method": "tools/call",
                "Mcp-Name": "shell_exec",
            },
        ) as client,
    ):
        response = await client.post(
            "/mcp", content=b'{"jsonrpc":"2.0","id":37,"method":"tools/call",' + tail
        )
        assert response.status_code == 400
        reply = response.json()
        # A truncated document has no recoverable identity; a valid deep one does.
        assert reply["id"] == request_id and reply["error"]["code"] == code
        assert len(response.content) < 512
        # No tool audit row, even when the carrier names an execution tool.
        audit = Path(cfg.audit_path)
        assert not audit.exists() or not audit.read_text().strip()
        # The same entry point remains usable after a bounded rejection.
        valid = await client.post(
            "/mcp",
            headers={"Mcp-Method": "server/discover"},
            content=json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 38,
                    "method": "server/discover",
                    "params": {
                        "_meta": {
                            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                            "io.modelcontextprotocol/clientCapabilities": {},
                            "io.modelcontextprotocol/clientInfo": {
                                "name": "fixture",
                                "version": "1",
                            },
                        }
                    },
                }
            ),
        )
        assert valid.status_code == 200 and valid.json()["id"] == 38


def test_elicitation_multiselect_limit_preserves_the_boundary() -> None:
    accepted = ElicitResult.model_validate(
        {"action": "accept", "content": {"selected": ["fixture"] * 1000}}
    )
    assert accepted.content is not None and len(accepted.content["selected"]) == 1000
    with pytest.raises(ValidationError):
        ElicitResult.model_validate(
            {"action": "accept", "content": {"selected": ["fixture"] * 1001}}
        )


@pytest.mark.parametrize("fallback", [False, True])
def test_sdk_log_format_bounds_messages_in_a_fresh_process(fallback: bool) -> None:
    code = """
import logging, sys
if sys.argv[1] == "fallback":
    sys.modules["rich"] = None
from mcp.server.mcpserver.utilities.logging import configure_logging
configure_logging()
logging.getLogger("mcp.qualification").warning("x" * 5000 + "END_OF_FIXTURE")
"""
    result = subprocess.run(
        [sys.executable, "-I", "-c", code, "fallback" if fallback else "rich"],
        capture_output=True,
        timeout=10,
        check=True,
    )
    assert not result.stdout
    assert result.stderr.count(b"x") == 4096
    assert b"END_OF_FIXTURE" not in result.stderr
