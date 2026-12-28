"""Legacy HTTP cancellation must be bounded and isolated by OAuth grant."""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path

import httpx
import pytest
from mcp.shared.auth import OAuthClientInformationFull

from relay_shell.auth.oauth import make_oauth_provider
from relay_shell.config import Settings
from relay_shell.notices import config_warnings
from relay_shell.server import build_server, http_transport_kwargs

_ORIGIN = "http://127.0.0.1:8080"
_LEGACY = "2025-11-25"
_INIT = {
    "jsonrpc": "2.0",
    "id": 0,
    "method": "initialize",
    "params": {
        "protocolVersion": _LEGACY,
        "clientInfo": {"name": "local", "version": "1"},
        "capabilities": {},
    },
}
_INITIALIZED = {"jsonrpc": "2.0", "method": "notifications/initialized"}
_LIST = {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
_CANCEL = {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 1}}
_SESSION = "Mcp-Session-Id"


def _headers(token: str, session: str = "") -> dict[str, str]:
    return {
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": _LEGACY,
        "Authorization": "Bearer " + token,
        **({_SESSION: session} if session else {}),
    }


async def _open(http: httpx.AsyncClient, token: str) -> str:
    response = await http.post("/mcp", headers=_headers(token), json=_INIT)
    assert response.status_code == 200 and response.json()["result"]["protocolVersion"] == _LEGACY
    sid = response.headers[_SESSION]
    ready = await http.post("/mcp", headers=_headers(token, sid), json=_INITIALIZED)
    assert ready.status_code == 202
    return sid


@pytest.fixture
def cfg(tmp_path: Path) -> Settings:
    return Settings(
        _env_file=None,
        transport="http",
        auth_enabled=True,
        http_legacy_sessions=True,
        auth_issuer=_ORIGIN,
        auth_state_dir=str(tmp_path / "state"),
        audit_path=str(tmp_path / "audit.jsonl"),
        ssh_config=str(tmp_path / "none"),
    )


def test_opt_in_requires_oauth_even_with_exposure_override(cfg: Settings) -> None:
    for transport, auth in (("stdio", True), ("http", False)):
        with pytest.raises(ValueError, match="http_legacy_sessions"):
            Settings(
                _env_file=None,
                transport=transport,
                auth_enabled=auth,
                allow_unauth_network=True,
                http_legacy_sessions=True,
            )
    default = cfg.model_copy(update={"http_legacy_sessions": False})
    assert http_transport_kwargs(default)["stateless_http"] is True
    server = build_server(default)
    server.streamable_http_app()
    assert server.session_manager.stateless
    with pytest.raises(ValueError, match="http_legacy_sessions"):
        server.streamable_http_app(stateless_http=False)
    assert http_transport_kwargs(cfg)["stateless_http"] is False
    flag = "RELAY_SHELL_HTTP_LEGACY_SESSIONS"
    assert flag in " ".join(config_warnings(cfg))
    assert flag not in " ".join(config_warnings(default))


@pytest.mark.parametrize("old_ledger", [False, True])
async def test_only_the_grant_that_opened_the_session_can_use_it(
    cfg: Settings, caplog: pytest.LogCaptureFixture, old_ledger: bool
) -> None:
    provider = make_oauth_provider(cfg)
    first, other, sibling = [
        provider._issue(name, ["mcp:tools"]) for name in ("owner", "owner", "sibling")
    ]
    if old_ledger:
        records = provider._tokens.load()
        for record in records.values():
            record.pop("family_id")
        provider._tokens.save(records)
    server = build_server(cfg)
    app = server.streamable_http_app(json_response=True)
    manager = server.session_manager
    caplog.set_level(logging.DEBUG, logger="mcp.server")
    unknown = "unknown-session-marker"
    async with (
        asyncio.timeout(15),
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            base_url=_ORIGIN, transport=httpx.ASGITransport(app=app), trust_env=False
        ) as http,
    ):
        assert (await http.post("/mcp", json=_INIT)).status_code == 401
        assert not manager._server_instances
        sid = await _open(http, first.access_token)
        for token in (other.access_token, sibling.access_token):
            wrong = _headers(token, sid)
            for msg in (_LIST, _CANCEL):
                assert (await http.post("/mcp", headers=wrong, json=msg)).status_code == 404
            assert (await http.delete("/mcp", headers=wrong)).status_code == 404
        assert (
            await http.delete("/mcp", headers=_headers(first.access_token, unknown))
        ).status_code == 404
        owner = _headers(first.access_token, sid)
        dup = [*owner.items(), (_SESSION, unknown)]
        assert (await http.post("/mcp", headers=dup, json=_CANCEL)).status_code == 400
        assert (await http.get("/mcp", headers=owner)).status_code == 405
        assert (await http.post("/mcp", headers=owner, json=_LIST)).status_code == 200

        client = OAuthClientInformationFull(client_id="owner")
        assert first.refresh_token
        refresh = await provider.load_refresh_token(client, first.refresh_token)
        assert refresh
        new = await provider.exchange_refresh_token(client, refresh, ["mcp:tools"])
        rotated = _headers(new.access_token, sid)
        assert (await http.post("/mcp", headers=rotated, json=_LIST)).status_code == (
            404 if old_ledger else 200
        )
        verified = await provider.load_access_token(new.access_token)
        assert verified
        await provider.revoke_token(verified)
        assert (await http.post("/mcp", headers=rotated, json=_LIST)).status_code == 401
        assert len(manager._server_instances) == 1
    assert not manager._server_instances and not manager._session_owners
    assert manager._task_group is None
    assert sid not in caplog.text and unknown not in caplog.text
    assert first.access_token not in caplog.text


async def test_legacy_capacity_expiry_deletion_and_shutdown(
    cfg: Settings, caplog: pytest.LogCaptureFixture
) -> None:
    token = make_oauth_provider(cfg)._issue("owner", ["mcp:tools"]).access_token
    server = build_server(cfg)
    app = server.streamable_http_app(json_response=True)
    manager = server.session_manager
    assert manager.max_sessions == 32 and manager.session_idle_timeout == 300
    caplog.set_level(logging.DEBUG, logger="mcp.server")
    async with (
        asyncio.timeout(20),
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            base_url=_ORIGIN, transport=httpx.ASGITransport(app=app), trust_env=False
        ) as http,
    ):
        headers = _headers(token)
        assert (await http.post("/mcp", headers=headers, content=b"{")).is_client_error
        assert not manager._server_instances and not manager._session_owners
        live = [await _open(http, token) for _ in range(32)]
        assert len(set(live)) == len(manager._session_owners) == 32
        assert (await http.post("/mcp", headers=headers, json=_INIT)).status_code == 503
        active = _headers(token, live[0])
        assert (await http.post("/mcp", headers=active, json=_LIST)).status_code == 200
        assert (await http.delete("/mcp", headers=active)).status_code == 200
        assert (await http.delete("/mcp", headers=active)).status_code == 404
        manager.session_idle_timeout = 0.25  # accelerate only the new transport
        expired = await _open(http, token)
        while expired in manager._server_instances:  # noqa: ASYNC110 - no expiry signal
            await asyncio.sleep(0.01)
        assert expired not in manager._session_owners
        stale = await http.post("/mcp", headers=_headers(token, expired), json=_CANCEL)
        assert stale.status_code == 404
        assert len(manager._server_instances) == len(manager._session_owners) == 31
    assert not manager._server_instances and not manager._session_owners
    assert not any(key in caplog.text for key in [*live, expired, token])
    assert not [rec.levelno for rec in caplog.records if rec.levelno >= logging.ERROR]


async def test_one_cancel_with_overlapping_request_ids(
    cfg: Settings, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    provider = make_oauth_provider(cfg)
    owner, other = (provider._issue("shared", ["mcp:tools"]).access_token for _ in range(2))
    server = build_server(cfg)
    app = server.streamable_http_app(json_response=True)
    caplog.set_level(logging.DEBUG, logger="mcp.server")
    audit = Path(cfg.audit_path)
    release = tmp_path / "release"

    async with (
        asyncio.timeout(20),
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            base_url=_ORIGIN, transport=httpx.ASGITransport(app=app), trust_env=False
        ) as http,
        asyncio.TaskGroup() as group,
    ):
        left, right = await _open(http, owner), await _open(http, owner)
        assert left != right
        calls = []
        for sid, marker in ((left, "left"), (right, "right")):
            arguments = {
                "command": f"touch {marker}; while [ ! -e release ]; do sleep 0.05; done",
                "cwd": str(tmp_path),
                "timeout": 12,
            }
            msg = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "shell_exec", "arguments": arguments},
            }
            calls.append(
                group.create_task(http.post("/mcp", headers=_headers(owner, sid), json=msg))
            )
        try:
            ready = (tmp_path / "left", tmp_path / "right")
            while not all(p.exists() for p in ready):  # noqa: ASYNC110 - waiting for children
                await asyncio.sleep(0.01)
            bad = await http.post("/mcp", headers=_headers(other, left), json=_CANCEL)
            assert bad.status_code == 404 and not any(task.done() for task in calls)
            ok = await http.post("/mcp", headers=_headers(owner, left), json=_CANCEL)
            assert ok.status_code == 202
            cancelled = await calls[0]
            assert cancelled.status_code == 200 and "error" in cancelled.json()
            assert not calls[1].done()
        finally:
            release.touch()
        assert "result" in (await calls[1]).json()
    rows = [json.loads(line) for line in audit.read_text().splitlines()]
    assert len(rows) == 2 and all(r["client_id"] == "shared" for r in rows)
    cancelled, completed = rows
    assert cancelled["action"] == "cancelled" and cancelled["exit_code"] is None
    assert completed["exit_code"] == 0 and "action" not in completed
    assert not any(s in caplog.text + audit.read_text() for s in (left, right, owner, other))
