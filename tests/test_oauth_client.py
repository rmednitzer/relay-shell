"""Exercise the locked MCP client against the relay without an external transport."""

from __future__ import annotations

from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx2
import pytest
from mcp.client.oauth import Challenge, InMemoryOAuthStore, OAuthApp, Tokens, UserAuth

from relay_shell.auth import oauth
from relay_shell.auth.admin import approve_client, list_clients
from relay_shell.config import Settings
from relay_shell.server import build_server

_ORIGIN = "http://127.0.0.1:8080"
_RESOURCE = _ORIGIN + "/mcp"
_LIST = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
_ACCEPT = {"Accept": "application/json, text/event-stream"}


async def test_sdk_clients_refresh_after_expiry_and_restart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = str(tmp_path / "oauth")
    cfg = Settings(
        _env_file=None,
        transport="http",
        auth_enabled=True,
        auth_single_client=False,
        auth_require_approval=True,
        auth_issuer=_ORIGIN,
        auth_resource_url=_RESOURCE,
        auth_state_dir=directory,
        auth_access_ttl=600,
        audit_path=str(tmp_path / "audit.jsonl"),
        ssh_config=str(tmp_path / "none"),
    )
    now = oauth._now()
    monkeypatch.setattr(oauth, "_now", lambda: now)
    events: list[tuple[str, int]] = []

    class Local(httpx2.ASGITransport):
        async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
            assert str(request.url).startswith(_ORIGIN + "/")
            result = await super().handle_async_request(request)
            events.append((request.url.path, result.status_code))
            return result

    def http() -> httpx2.AsyncClient:
        return httpx2.AsyncClient(transport=Local(app=app), trust_env=False)

    async def enroll(name: str) -> tuple[str, UserAuth, Tokens]:
        auth = OAuthApp(
            name,
            store=InMemoryOAuthStore(),
            redirect_uri=f"http://127.0.0.1:51312/{{issuer_hash}}/{name}",
            http_client_factory=http,
        ).auth(_RESOURCE, user_id="operator")
        async with http() as browser:
            prompt = await browser.post(_RESOURCE, json=_LIST, headers=_ACCEPT)
            assert prompt.status_code == 401
            challenge = Challenge.from_response(prompt, _RESOURCE)
            assert challenge and challenge.scopes == ("mcp:tools",)
            flow = await auth.start_authorization(challenge, session_id=name)
            (row,) = [row for row in list_clients(directory) if row.status == "pending"]
            assert parse_qs(urlsplit(flow.url).query)["client_id"] == [row.client_id]
            assert approve_client(directory, row.client_id)
            response = await browser.get(flow.url)
            assert response.status_code == 302
            callback = response.headers["location"]
            fields = parse_qs(urlsplit(callback).query, keep_blank_values=True)
            assert fields["iss"] == [_ORIGIN + "/"] and fields["state"] == [flow.state]
            await auth.finish_authorization(callback, session_id=name)
            tokens = await auth.get_tokens()
            assert tokens and tokens.refresh_token and tokens.resource == _RESOURCE
            return row.client_id, auth, tokens

    app = build_server(cfg).streamable_http_app(stateless_http=True, json_response=True)
    async with app.router.lifespan_context(app):
        clients = [await enroll(name) for name in ("first", "second", "third")]
    assert len({client_id for client_id, _, _ in clients}) == 3

    # Only the server clock advances. The SDK must handle an actual rejection,
    # retry the read with the rotated grant and preserve the other clients.
    now += cfg.auth_access_ttl + 1
    app = build_server(cfg).streamable_http_app(stateless_http=True, json_response=True)
    async with app.router.lifespan_context(app), http() as browser:
        rotated: list[Tokens] = []
        for _, auth, old in clients:
            events.clear()
            tools = await browser.post(_RESOURCE, json=_LIST, headers=_ACCEPT, auth=auth)
            assert tools.status_code == 200 and tools.json()["result"]["tools"]
            assert events == [("/mcp", 401), ("/token", 200), ("/mcp", 200)]
            new = await auth.get_tokens()
            assert new and new.refresh_token and new.refresh_token != old.refresh_token
            assert new.access_token != old.access_token
            rotated.append(new)

        async def read(tokens: Tokens) -> int:
            headers = {**_ACCEPT, "Authorization": "Bearer " + tokens.access_token}
            return (await browser.post(_RESOURCE, json=_LIST, headers=headers)).status_code

        first, second, third = rotated
        (owner, _, original), (other, second_auth, _), _ = clients
        now += 11  # Past the ten-second reuse grace period.
        # A foreign client cannot trigger revocation by replaying the owner's token.
        for client_id, expected_access in ((other, 200), (owner, 401)):
            replay = await browser.post(
                _ORIGIN + "/token",
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": original.refresh_token,
                    "client_id": client_id,
                    "resource": _RESOURCE,
                },
            )
            assert replay.status_code == 400 and replay.json()["error"] == "invalid_grant"
            assert await read(first) == expected_access
        assert await read(second) == 200
        assert await second_auth.delete_tokens()
        assert await read(second) == 401
        assert await read(third) == 200
