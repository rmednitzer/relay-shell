"""Resource binding is enforced at issuance, renewal and actual HTTP admission."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlparse

import httpx
import pytest
from mcp.server.auth.provider import RegistrationError, TokenError
from mcp.shared.auth import InvalidRedirectUriError, OAuthClientInformationFull
from pydantic import AnyUrl
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import RedirectResponse
from starlette.routing import Route

from relay_shell.auth.oauth import (
    FileOAuthProvider,
    _hashed,
    build_auth_settings,
    make_oauth_provider,
)
from relay_shell.auth.resource import (
    TokenResourceMiddleware,
    _install_response_issuer,
    normalize_resource,
)
from relay_shell.config import Settings
from relay_shell.server import build_server

RESOURCE = "http://127.0.0.1:8080/mcp"


def provider(path: Path) -> FileOAuthProvider:
    return FileOAuthProvider(
        str(path),
        single_client=False,
        access_ttl=3600,
        refresh_ttl=7200,
        code_ttl=300,
        require_approval=False,
        resource_url=RESOURCE,
    )


def test_resource_settings_are_explicit_and_keep_legacy_identifier_default() -> None:
    old = build_auth_settings("https://example.org")
    assert old.validate_token_resource is True
    assert str(old.resource_server_url) == "https://example.org/"
    new = build_auth_settings("https://auth.example.org", RESOURCE)
    assert str(new.resource_server_url) == RESOURCE


@pytest.mark.parametrize(
    "bad", ["", "/mcp", "javascript:evil", "https://x/#fragment", "https://u:p@x/mcp"]
)
def test_reject_unsafe_resource_identifier(bad: str) -> None:
    with pytest.raises(ValueError):
        normalize_resource(bad)


async def test_access_and_refresh_reject_missing_or_foreign_binding(tmp_path: Path) -> None:
    p = provider(tmp_path)
    client = OAuthClientInformationFull(
        client_id="client", redirect_uris=["https://client.example/cb"]
    )
    issued = p._issue("client", ["mcp:tools"])
    assert issued.refresh_token
    access = await p.load_access_token(issued.access_token)
    refresh = await p.load_refresh_token(client, issued.refresh_token)
    assert access and access.resource == RESOURCE
    assert refresh and refresh.resource == RESOURCE
    valid = p._tokens.load()
    for target in (None, "https://wrong.example/mcp", ""):
        records = json.loads(json.dumps(valid))
        for rec in records.values():
            if target is None:
                rec.pop("resource")
            else:
                rec["resource"] = target
        p._tokens.save(records)
        assert await p.load_access_token(issued.access_token) is None
        assert await p.load_refresh_token(client, issued.refresh_token) is None
    p._tokens.save(valid)
    replacement = await p.exchange_refresh_token(client, refresh, ["mcp:tools"])
    bound = await p.load_access_token(replacement.access_token)
    assert bound and bound.resource == RESOURCE
    assert await p.load_refresh_token(client, issued.refresh_token) is None


async def test_refresh_does_not_trust_forged_scope_or_audience_object(tmp_path: Path) -> None:
    p = provider(tmp_path)
    client = OAuthClientInformationFull(
        client_id="client", redirect_uris=["https://client.example/cb"]
    )
    issued = p._issue("client", ["mcp:tools"])
    refresh = await p.load_refresh_token(client, issued.refresh_token or "")
    assert refresh
    forged = refresh.model_copy(update={"resource": "https://wrong.example", "scopes": ["admin"]})
    try:
        await p.exchange_refresh_token(client, forged, ["admin"])
    except TokenError as exc:
        assert exc.error == "invalid_scope"
    else:
        pytest.fail("Unrecorded scope accepted")
    # The stored grant, never caller object fields, determines the resource.
    second = p._issue("client", ["mcp:tools"])
    refresh2 = await p.load_refresh_token(client, second.refresh_token or "")
    assert refresh2
    renewed = await p.exchange_refresh_token(
        client, refresh2.model_copy(update={"resource": "https://wrong.example"}), []
    )
    access = await p.load_access_token(renewed.access_token)
    assert access and access.resource == RESOURCE


@pytest.mark.parametrize("limit", [0, 12])
async def test_real_http_pkce_binding_and_wrong_resource_rejection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, limit: int
) -> None:
    cfg = Settings(
        transport="http",
        auth_enabled=True,
        auth_issuer="http://127.0.0.1:8080",
        auth_resource_url=RESOURCE,
        auth_requests_per_minute=limit,
        auth_state_dir=str(tmp_path / "oauth"),
        audit_path=str(tmp_path / "audit.jsonl"),
        ssh_config=str(tmp_path / "none"),
        # This test exercises PKCE and resource binding, not the operator
        # approval gate (covered in tests/test_oauth_approval.py).
        auth_require_approval=False,
    )
    p = make_oauth_provider(cfg)
    monkeypatch.setattr("relay_shell.auth.make_oauth_provider", lambda _cfg: p)
    app = build_server(cfg).streamable_http_app(stateless_http=True, json_response=True)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://127.0.0.1:8080",
            headers={"Accept": "application/json, text/event-stream"},
        ) as c,
    ):
        challenge_response = await c.post("/mcp", json={})
        assert challenge_response.status_code == 401
        challenge_fields = challenge_response.headers["www-authenticate"]
        assert 'scope="mcp:tools"' in challenge_fields
        assert (
            'resource_metadata="http://127.0.0.1:8080/.well-known/oauth-protected-resource/mcp"'
            in challenge_fields
        )
        assert "error=" not in challenge_fields
        registration = await c.post(
            "/register",
            json={
                "redirect_uris": ["https://client.example/cb"],
                "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
            },
        )
        assert registration.status_code == 201
        cid = registration.json()["client_id"]
        verifier = "v" * 64
        challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
            .decode()
            .rstrip("=")
        )
        args = {
            "response_type": "code",
            "client_id": cid,
            "redirect_uri": "https://client.example/cb",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "scope": "mcp:tools",
            "state": "fixture",
            "resource": RESOURCE,
        }
        wrong_auth = await c.get(
            "/authorize", params={**args, "resource": "https://wrong.example/mcp"}
        )
        assert "code=" not in wrong_auth.headers.get("location", "")
        failure = parse_qs(urlparse(wrong_auth.headers["location"]).query)
        assert failure["error"] == ["invalid_target"]
        assert failure["state"] == ["fixture"]
        assert failure["iss"] == ["http://127.0.0.1:8080/"]
        ok = await c.get("/authorize", params=args)
        assert ok.status_code in (302, 303)
        success = parse_qs(urlparse(ok.headers["location"]).query)
        assert success["iss"] == failure["iss"]
        assert success["state"] == ["fixture"]
        code = success["code"][0]
        form = {
            "grant_type": "authorization_code",
            "client_id": cid,
            "code": code,
            "redirect_uri": "https://client.example/cb",
            "code_verifier": verifier,
            "resource": RESOURCE,
        }
        for bad in (
            "https://wrong.example/mcp",
            RESOURCE + "-other",
            RESOURCE + "?x=1",
            RESOURCE + "#x",
            "",
        ):
            denied = await c.post("/token", data={**form, "resource": bad})
            assert denied.status_code == 400
            assert "access_token" not in denied.text
        duplicate = urlencode(form) + "&resource=" + RESOURCE
        assert (
            await c.post(
                "/token",
                content=duplicate,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
        ).status_code == 400
        valid = await c.post("/token", data=form)
        assert valid.status_code == 200, valid.text
        tokens = valid.json()
        call = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "server_info", "arguments": {}},
        }
        reply = await c.post(
            "/mcp", json=call, headers={"Authorization": "Bearer " + tokens["access_token"]}
        )
        assert reply.status_code == 200 and "result" in reply.json()
        wrong_refresh = await c.post(
            "/token",
            data={
                "grant_type": "refresh_token",
                "client_id": cid,
                "refresh_token": tokens["refresh_token"],
                "resource": "https://wrong.example",
            },
        )
        assert wrong_refresh.status_code == 400
        renewed = await c.post(
            "/token",
            data={
                "grant_type": "refresh_token",
                "client_id": cid,
                "refresh_token": tokens["refresh_token"],
                "resource": RESOURCE,
            },
        )
        assert renewed.status_code == 200
        assert (await c.post("/token", data=form)).status_code == 400
        records = p._tokens.load()
        records[_hashed(tokens["access_token"])]["resource"] = "https://wrong.example"
        p._tokens.save(records)
        refused = await c.post(
            "/mcp", json=call, headers={"Authorization": "Bearer " + tokens["access_token"]}
        )
        assert refused.status_code == 401
        metadata = await c.get("/.well-known/oauth-protected-resource/mcp")
        assert metadata.status_code == 200 and metadata.json()["resource"] == RESOURCE
        # A rate-limited revocation must leave the token live. The identical
        # request after the window must reach the provider and remove it.
        now = 0
        monkeypatch.setattr("relay_shell.auth.resource.monotonic_ns", lambda: now)
        current = renewed.json()["access_token"]
        revocation = {"client_id": cid, "token": current}
        assert await p.load_access_token(current) is not None
        if limit:
            for _ in range(limit):
                assert (await c.post("/revoke")).status_code == 401
            blocked = await c.post("/revoke", data=revocation)
            assert blocked.status_code == 429 and blocked.headers["retry-after"] == "60"
            assert await p.load_access_token(current) is not None
            now += 60_000_000_000
        assert (await c.post("/revoke", data=revocation)).status_code == 200
        assert await p.load_access_token(current) is None
        assert not p._tokens.load()
        assert (await c.post("/revoke", data=revocation)).status_code == 200
        assert not p._tokens.load()
    log = Path(cfg.audit_path).read_text()
    assert tokens["access_token"] not in log and tokens["refresh_token"] not in log
    assert current not in log


async def test_token_guard_bounds_body_and_preserves_other_paths() -> None:
    calls = []

    async def downstream(scope, receive, send):
        calls.append(scope["path"])

    app = TokenResourceMiddleware(downstream, resource_url=RESOURCE)
    sent = []

    async def send(message):
        sent.append(message)

    async def receive():
        return {"type": "http.request", "body": b"x" * 65537, "more_body": False}

    scope = {"type": "http", "path": "/token", "method": "POST", "headers": []}
    await app(scope, receive, send)
    assert not calls and sent[0]["status"] == 413
    await app({**scope, "path": "/mcp"}, receive, send)
    assert calls == ["/mcp"]

    async def disconnect():
        return {"type": "http.disconnect"}

    await app(scope, disconnect, send)
    assert calls == ["/mcp"]


@pytest.mark.parametrize(
    "uri",
    [
        "http://client.example.org/cb",
        "http://192.0.2.1:8080/cb",
        "http://[2001:db8::1]:8080/cb",
        "http://localhost.example.org/cb",
        "http://example.org@127.0.0.1/cb",
        "http://127.0.0.1:0/cb",
        "http://[::1]:8080/cb#fragment",
        "https://client.example.org/cb#fragment",
        "https://client.example.org/cb?iss=https://other.example.org",
        "http://127.0.0.1:9000/cb?mode=app&%69ss=",
        "example:/cb?iss",
    ],
)
async def test_bad_callback_cannot_be_registered_or_selected_from_old_state(
    tmp_path: Path, uri: str
) -> None:
    p = provider(tmp_path)
    info = OAuthClientInformationFull(client_id="new", redirect_uris=[uri, "https://example.org/"])
    with pytest.raises(RegistrationError) as error:
        await p.register_client(info)
    assert error.value.error == "invalid_redirect_uri"
    assert not p._clients.load() and not p._approvals.load()
    p._clients.save({"old": {"client_id": "old", "redirect_uris": [uri]}})
    old = await p.get_client("old")
    assert old
    for target in (AnyUrl(uri), None):
        with pytest.raises(InvalidRedirectUriError):
            old.validate_redirect_uri(target)


@pytest.mark.parametrize("registered", ["http://localhost:9000/cb", "https://127.0.0.1:9000/cb"])
async def test_no_port_exception_for_hostname_or_https(tmp_path: Path, registered: str) -> None:
    p = provider(tmp_path)
    await p.register_client(OAuthClientInformationFull(client_id="one", redirect_uris=[registered]))
    client = await p.get_client("one")
    assert client
    assert client.validate_redirect_uri(None) == AnyUrl(registered)
    assert client.validate_redirect_uri(AnyUrl(registered)) == AnyUrl(registered)
    with pytest.raises(InvalidRedirectUriError):
        client.validate_redirect_uri(AnyUrl(registered.replace(":9000", ":9001")))


@pytest.mark.parametrize("address", ["127.0.0.1", "127.1.2.3", "[::1]"])
async def test_callback_port_is_chosen_only_at_authorization(tmp_path: Path, address: str) -> None:
    cfg = Settings(
        transport="http",
        auth_enabled=True,
        auth_issuer="http://127.0.0.1:8080",
        auth_resource_url=RESOURCE,
        auth_state_dir=str(tmp_path / "oauth"),
        auth_require_approval=False,
        audit_path=str(tmp_path / "audit.jsonl"),
        ssh_config=str(tmp_path / "none"),
    )
    app = build_server(cfg).streamable_http_app(stateless_http=True, json_response=True)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8080"
        ) as c,
    ):
        metadata = {
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
        }
        bad = await c.post(
            "/register", json={**metadata, "redirect_uris": ["http://example.org/cb"]}
        )
        assert bad.status_code == 400 and bad.json()["error"] == "invalid_redirect_uri"
        registered = f"http://{address}:9000/cb?mode=app"
        reg = await c.post("/register", json={**metadata, "redirect_uris": [registered]})
        assert reg.status_code == 201
        verifier = "v" * 64
        digest = hashlib.sha256(verifier.encode()).digest()
        chosen = f"http://{address}:49152/cb?mode=app"
        args = {
            "response_type": "code",
            "client_id": reg.json()["client_id"],
            "redirect_uri": chosen,
            "code_challenge": base64.urlsafe_b64encode(digest).decode().rstrip("="),
            "code_challenge_method": "S256",
            "resource": RESOURCE,
        }
        for uri in (
            chosen.replace(address, "127.9.9.9"),
            chosen.replace("/cb", "/cb2"),
            chosen.replace("mode=app", "mode=web"),
            chosen.replace("http:", "https:"),
            chosen + "#extra",
        ):
            denied = await c.get("/authorize", params={**args, "redirect_uri": uri})
            assert denied.status_code == 400 and "location" not in denied.headers
        granted = await c.get("/authorize", params=args)
        location = urlparse(granted.headers["location"])
        assert location.netloc == f"{address}:49152" and location.path == "/cb"
        query = parse_qs(location.query)
        assert query["mode"] == ["app"]
        assert query["iss"] == ["http://127.0.0.1:8080/"] and "state" not in query
        form = {
            "grant_type": "authorization_code",
            "client_id": args["client_id"],
            "code": query["code"][0],
            "code_verifier": verifier,
            "resource": RESOURCE,
        }
        for target in (registered, chosen.replace(":49152", ":49153"), None):
            denied = await c.post(
                "/token", data={**form, "redirect_uri": target} if target else form
            )
            assert denied.status_code == 400 and "access_token" not in denied.json()
        valid = await c.post("/token", data={**form, "redirect_uri": chosen})
        assert valid.status_code == 200 and valid.json()["access_token"]
        assert (await c.post("/token", data={**form, "redirect_uri": chosen})).status_code == 400


@pytest.mark.parametrize(
    "issuer", ["https://login.example.org/team", "https://login.example.org/team%20one/"]
)
async def test_mounted_authorization_response_issuer(tmp_path: Path, issuer: str) -> None:
    """The issuer is from discovery, independent of Host, resource and client input."""
    cfg = Settings(
        _env_file=None,
        transport="http",
        auth_enabled=True,
        auth_issuer=issuer,
        auth_resource_url=RESOURCE,
        auth_state_dir=str(tmp_path / "oauth"),
        auth_require_approval=False,
        audit_path=str(tmp_path / "audit.jsonl"),
        ssh_config=str(tmp_path / "none"),
    )
    callback = "https://client.example.org/cb?tag=one&tag=two&label=iss"
    provider = make_oauth_provider(cfg)
    await provider.register_client(
        OAuthClientInformationFull(client_id="fixture", redirect_uris=[callback], scope="mcp:tools")
    )
    app = build_server(cfg).streamable_http_app()
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, root_path="/mounted"),
            base_url="http://127.0.0.1:8080/mounted",
        ) as client,
    ):
        discovery = "/.well-known/oauth-authorization-server"
        origin = {"Origin": "https://client.example.org"}
        preflight = await client.options(
            discovery, headers={**origin, "Access-Control-Request-Method": "GET"}
        )
        assert (
            preflight.status_code == 200 and preflight.headers["access-control-allow-origin"] == "*"
        )
        response = await client.get(discovery, headers=origin)
        assert response.status_code == 200
        assert response.headers["access-control-allow-origin"] == "*"
        assert response.headers["cache-control"] == "public, max-age=3600"
        metadata = response.json()
        assert metadata["issuer"] == issuer
        assert metadata["authorization_response_iss_parameter_supported"] is True
        assert metadata["scopes_supported"] == ["mcp:tools"]
        assert metadata["code_challenge_methods_supported"] == ["S256"]
        for field, path in (
            ("authorization", "/authorize"),
            ("token", "/token"),
            ("registration", "/register"),
            ("revocation", "/revoke"),
        ):
            assert metadata[field + "_endpoint"] == issuer.rstrip("/") + path
        resource = (await client.get("/.well-known/oauth-protected-resource/mcp")).json()
        assert resource["resource"] == RESOURCE and resource["authorization_servers"] == [issuer]
        assert "authorization_response_iss_parameter_supported" not in resource

        args = {
            "response_type": "code",
            "client_id": "fixture",
            "redirect_uri": callback,
            "code_challenge": "v" * 43,
            "code_challenge_method": "S256",
            "state": "opaque +/?&iss=client#state",
            "resource": RESOURCE,
            "iss": "https://other.example.org",
        }
        for change in ({"client_id": "unknown"}, {"redirect_uri": callback + "&iss=other"}):
            direct = await client.post("/authorize", data={**args, **change})
            assert direct.status_code == 400 and "location" not in direct.headers
        assert not provider._codes.load()
        for scope in ("unknown", "mcp:tools"):
            result = await client.post("/authorize", data={**args, "scope": scope}, headers=origin)
            assert result.status_code == 302 and result.headers["cache-control"] == "no-store"
            assert "access-control-allow-origin" not in result.headers
            url = urlparse(result.headers["location"])
            assert url._replace(query="").geturl() == "https://client.example.org/cb"
            fields = parse_qs(url.query, keep_blank_values=True)
            assert fields["iss"] == [metadata["issuer"]] and fields["state"] == [args["state"]]
            assert fields["tag"] == ["one", "two"] and fields["label"] == ["iss"]
            if scope == "unknown":
                assert fields["error"] == ["invalid_scope"] and "code" not in fields
                assert not provider._codes.load()
            else:
                assert len(fields["code"]) == 1 and "error" not in fields
                (record,) = provider._codes.load().values()
                assert record["redirect_uri"] == callback


@pytest.mark.parametrize(
    ("status", "fields", "issued"),
    [
        (302, "code=a%2Bb", "iss=old&iss=old"),
        (303, "error=access_denied", "%69ss=&i%73s=other&iss"),
        (302, "error=invalid_scope", "iss=https%3A%2F%2Flogin.example.org%2F"),
    ],
)
async def test_sdk_issuer_fields_are_replaced_once(status: int, fields: str, issued: str) -> None:
    """Model an SDK that already includes issuer fields after callback validation."""
    issuer = "https://login.example.org/"
    prefix = "https://client.example.org/cb?tag=&tag=one&"
    rest = fields + "&state=a%2bb%26iss%3Dold&ISS=label&%2569ss=data"

    async def redirect(_request: Request) -> RedirectResponse:
        return RedirectResponse(prefix + issued + "&" + rest, status_code=status)

    discovery = "/.well-known/oauth-authorization-server"
    app = Starlette(routes=[Route(discovery, redirect), Route("/authorize", redirect)])
    _install_response_issuer(app, build_auth_settings(issuer, RESOURCE))
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://login.example.org"
    ) as client:
        advertised = (await client.get(discovery)).json()
        result = await client.get("/authorize")
    assert result.status_code == status
    (location,) = result.headers.get_list("location")
    assert parse_qs(urlparse(location).query, keep_blank_values=True)["iss"] == [
        advertised["issuer"]
    ]
    assert location == prefix + rest + "&" + urlencode({"iss": issuer})


@pytest.mark.parametrize(
    "issuer", ["https://user@example.org", "https://example.org/?", "https://example.org/#"]
)
def test_response_issuer_excludes_userinfo_query_and_fragment(issuer: str) -> None:
    with pytest.raises(ValueError):
        build_auth_settings(issuer, RESOURCE)
