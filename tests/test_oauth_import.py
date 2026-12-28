"""Offline operator enrollment. Only synthetic profiles, no remote resolver."""

from __future__ import annotations

import json
import os
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx2
import pytest
from mcp.client.oauth import (
    Challenge,
    InMemoryOAuthStore,
    OAuthApp,
    RegisteredClient,
    ServerSettings,
    issuer_hash,
)
from mcp.server.auth.provider import RegistrationError
from mcp.shared.auth import OAuthClientInformationFull

from relay_shell import __main__ as cli
from relay_shell.auth import oauth
from relay_shell.auth.admin import list_clients
from relay_shell.config import Settings
from relay_shell.server import build_server

_ORIGIN = "http://127.0.0.1:8080"
_RESOURCE = _ORIGIN + "/mcp"
_ID = "https://client.example.org/metadata.json"
_CALLBACK = "https://client.example.org/return/{issuer_hash}"
_URI = _CALLBACK.format(issuer_hash=issuer_hash(_ORIGIN))
_CLIENT = {
    "client_name": "Example client",
    "client_id": _ID,
    "redirect_uris": [_URI],
    "token_endpoint_auth_method": "none",
}


@pytest.fixture
def cfg(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Settings:
    settings = Settings(
        _env_file=None,
        transport="http",
        auth_enabled=True,
        auth_issuer=_ORIGIN,
        auth_resource_url=_RESOURCE,
        auth_require_approval=True,
        auth_single_client=True,
        auth_state_dir=str(tmp_path / "oauth"),
        audit_path=str(tmp_path / "audit.jsonl"),
        ssh_config=str(tmp_path / "none"),
    )
    oauth.make_oauth_provider(settings)
    monkeypatch.setattr(cli, "get_settings", lambda: settings)
    return settings


@pytest.fixture
def document(tmp_path: Path) -> Path:
    path = tmp_path / "reviewed.json"
    path.write_text(json.dumps(_CLIENT), encoding="utf-8")
    return path


def enroll(path: Path, identifier: str = _ID) -> int:
    return cli.main(["--auth-import-client", identifier, str(path)])


def snapshot(cfg: Settings) -> dict[str, bytes]:
    return {f.name: f.read_bytes() for f in Path(cfg.auth_state_dir).iterdir()}


async def test_offline_client_with_real_sdk_and_operator_gate(
    cfg: Settings, document: Path
) -> None:
    seen: list[str] = []

    class Local(httpx2.ASGITransport):
        async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
            assert str(request.url).startswith(_ORIGIN + "/")
            seen.append(request.url.path)
            return await super().handle_async_request(request)

    def http() -> httpx2.AsyncClient:
        return httpx2.AsyncClient(transport=Local(app=app), trust_env=False)

    auth = OAuthApp(
        "Example client",
        store=InMemoryOAuthStore(),
        redirect_uri=_CALLBACK,
        server_settings={
            _RESOURCE: ServerSettings(
                client=RegisteredClient(
                    issuer=_ORIGIN + "/", client_id=_ID, token_endpoint_auth_method="none"
                )
            )
        },
        http_client_factory=http,
    ).auth(_RESOURCE, user_id="operator")
    headers = {"Accept": "application/json, text/event-stream"}
    read = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
    app = build_server(cfg).streamable_http_app(stateless_http=True, json_response=True)
    async with app.router.lifespan_context(app), http() as browser:
        meta = (await browser.get(_ORIGIN + "/.well-known/oauth-authorization-server")).json()
        assert meta["issuer"] == _ORIGIN + "/"
        assert not meta.get("client_id_metadata_document_supported")
        challenge = Challenge.from_response(
            await browser.post(_RESOURCE, json=read, headers=headers), _RESOURCE
        )
        assert challenge and challenge.scopes == ("mcp:tools",)
        flow = await auth.start_authorization(challenge, session_id="operator")
        fields = parse_qs(urlsplit(flow.url).query)
        assert fields["client_id"] == [_ID] and fields["redirect_uri"] == [_URI]
        assert fields["code_challenge_method"] == ["S256"]
        assert (await browser.get(flow.url)).status_code == 400
        assert not list_clients(cfg.auth_state_dir)
        assert enroll(document) == 0
        (row,) = list_clients(cfg.auth_state_dir)
        assert row.status == "pending" and row.redirect_uris == (_URI,) and not row.legacy
        denied = await browser.get(flow.url)
        assert denied.status_code == 302
        params = parse_qs(urlsplit(denied.headers["location"]).query)
        assert params["error"] == ["access_denied"] and "code" not in params
        assert params["iss"] == [meta["issuer"]]
        assert cli.main(["--auth-approve", _ID]) == 0

    app = build_server(cfg).streamable_http_app(stateless_http=True, json_response=True)
    async with app.router.lifespan_context(app), http() as browser:
        for changes in ({"client_id": _ID + "/"}, {"redirect_uri": _URI + "/other"}):
            bad = {k: v[0] for k, v in fields.items()} | changes
            assert (await browser.get(_ORIGIN + "/authorize", params=bad)).status_code == 400
        allowed = await browser.get(flow.url)
        assert allowed.status_code == 302
        await auth.finish_authorization(allowed.headers["location"], session_id="operator")
        tokens = await auth.get_tokens()
        assert tokens and tokens.refresh_token and tokens.resource == _RESOURCE
        ok = await browser.post(_RESOURCE, json=read, headers=headers, auth=auth)
        assert ok.status_code == 200 and ok.json()["result"]["tools"]
        assert "/register" not in seen and seen.count("/token") == 1
        assert cli.main(["--auth-reject", _ID]) == 0
        after = await browser.post(
            _RESOURCE,
            json=read,
            headers={**headers, "Authorization": "Bearer " + tokens.access_token},
        )
        assert after.status_code == 401
        assert not list_clients(cfg.auth_state_dir)
        assert all(not json.loads(data) for data in snapshot(cfg).values())


@pytest.mark.parametrize(
    "change",
    [
        {"client_id": _ID.upper()},
        {"client_name": ""},
        {"client_name": "line\nbreak"},
        {"client_name": "x" * 129},
        {"client_name": None},
        {"token_endpoint_auth_method": "client_secret_basic"},
        {"token_endpoint_auth_method": None},
        {"client_secret": "fixture-marker"},
        {"jwks_uri": _ID},
        {"_relay_pending_since": 1},
        {"scope": "mcp:tools extra"},
        {"response_types": ["token"]},
        {"grant_types": ["authorization_code"]},
        {"grant_types": ["password"]},
        {"application_type": "native"},
        {"redirect_uris": _URI},
        {"redirect_uris": []},
        {"redirect_uris": [None]},
        {"redirect_uris": [_URI, _URI]},
        {"redirect_uris": [_URI + str(i) for i in range(9)]},
    ],
)
def test_invalid_metadata(
    cfg: Settings, document: Path, capsys: pytest.CaptureFixture[str], change: dict
) -> None:
    document.write_text(json.dumps(_CLIENT | change))
    assert enroll(document) == 2
    capture = capsys.readouterr()
    assert "fixture-marker" not in capture.err + capture.out
    assert _ID not in capture.err + capture.out and not snapshot(cfg)


@pytest.mark.parametrize(
    "uri",
    [
        "http://127.0.0.1/cb",
        "https://localhost/cb",
        "https://127.0.0.1/cb",
        "https://[::1]/cb",
        "file:///reviewed.json",
        "https://client.example.org",
        "https://client.example.org/",
        "https://client.example.org:443/cb",
        "https://client.example.org//cb",
        "https://*.example.org/cb",
        "https://user@client.example.org/cb",
        "https://CLIENT.example.org/cb",
        "https://client.example.org/../cb",
        "https://client.example.org/%2e%2e/cb",
        "https://client.example.org:0/cb",
        _URI + "#",
        _URI + "?%69ss=test",
        _URI + "?",
        _URI + "a" * 2048,
    ],
)
def test_require_exact_https_web_urls(cfg: Settings, document: Path, uri: str) -> None:
    document.write_text(json.dumps(_CLIENT | {"client_id": uri}))
    assert enroll(document, uri) == 2
    document.write_text(json.dumps(_CLIENT | {"redirect_uris": [uri]}))
    assert enroll(document) == 2
    assert not snapshot(cfg)


def test_require_bounded_unambiguous_local_json(
    cfg: Settings, document: Path, tmp_path: Path
) -> None:
    valid = document.read_bytes()
    for payload in (
        b"[]",
        b"\xff",
        b"[" * 8000,
        b'{"client_na\\u006de":"other",' + valid[1:],
        valid.ljust(16_385),
    ):
        document.write_bytes(payload)
        assert enroll(document) == 2
    document.write_bytes(valid.ljust(16_384))
    link = tmp_path / "link"
    link.symlink_to(document)
    folder = tmp_path / "alias"
    folder.symlink_to(tmp_path, target_is_directory=True)
    pipe = tmp_path / "pipe"
    os.mkfifo(pipe)
    for path in (link, folder / document.name, tmp_path, pipe, tmp_path / "missing"):
        assert enroll(path) == 2
    link.unlink()
    link.hardlink_to(document)
    assert enroll(document) == 2
    assert not snapshot(cfg)
    link.unlink()
    assert enroll(document) == 0


def test_explicit_metadata_and_stale_or_damaged_state(cfg: Settings, document: Path) -> None:
    document.write_text(
        json.dumps(
            _CLIENT
            | {
                "application_type": "web",
                "scope": "mcp:tools",
                "grant_types": ["refresh_token", "authorization_code"],
                "response_types": ["code"],
                "redirect_uris": [_URI, _URI + "/alt"],
            }
        )
    )
    state = Path(cfg.auth_state_dir)
    (state / "tokens.json").write_text("{")
    assert enroll(document) == 2
    assert list(snapshot(cfg)) == ["tokens.json"]
    (state / "tokens.json").write_text("{}")
    assert enroll(document) == 0
    (row,) = list_clients(cfg.auth_state_dir)
    assert row.redirect_uris == (_URI, _URI + "/alt") and row.status == "pending"


@pytest.mark.parametrize("single", [True, False])
async def test_import_never_updates_or_auto_approves(
    cfg: Settings, document: Path, single: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = cfg.model_copy(update={"auth_single_client": single})
    monkeypatch.setattr(cli, "get_settings", lambda: cfg)
    for change in (
        {"auth_enabled": False},
        {"auth_require_approval": False},
        {"transport": "stdio"},
    ):
        with monkeypatch.context() as mp:
            mp.setattr(cli, "get_settings", lambda: cfg.model_copy(update=change))
            assert enroll(document) == 2
    assert not snapshot(cfg)
    assert enroll(document) == 0
    before = snapshot(cfg)
    disabled = cfg.model_copy(update={"auth_require_approval": False})
    provider = oauth.make_oauth_provider(disabled)
    assert not provider._is_approved(_ID)
    document.write_text(json.dumps(_CLIENT | {"redirect_uris": [_URI + "/other"]}))
    assert enroll(document) == 2
    with pytest.raises(RegistrationError):
        await provider.register_client(OAuthClientInformationFull.model_validate(_CLIENT))
    assert snapshot(cfg) == before
    assert cli.main(["--auth-approve", _ID]) == 0
    approved = snapshot(cfg)
    assert enroll(document) == 2
    assert snapshot(cfg) == approved
    other = _ID + "/other"
    document.write_text(json.dumps(_CLIENT | {"client_id": other}))
    assert enroll(document, other) == (2 if single else 0)
    if not single:
        now = oauth._now()
        monkeypatch.setattr(oauth, "_now", lambda: now + 86_400)
        assert cli.main(["--auth-approve", other]) == 2
        expired = snapshot(cfg)
        assert enroll(document, other) == 2
        assert snapshot(cfg) == expired
    (Path(cfg.auth_state_dir) / "approvals.json").unlink()
    restarted = oauth.make_oauth_provider(cfg)
    assert not restarted._is_approved(_ID)


def test_partial_insert_is_only_a_pending_flag(
    cfg: Settings, document: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    save = oauth._Store.save

    def interrupt(store: oauth._Store, records: dict) -> None:
        if store._path.name == "clients.json":
            raise OSError("fixture-marker")
        save(store, records)

    provider = oauth.make_oauth_provider(cfg)
    with provider._clients.registration_lock():
        assert enroll(document) == 2
    assert not snapshot(cfg)
    with monkeypatch.context() as mp:
        mp.setattr(oauth._Store, "save", interrupt)
        assert enroll(document) == 2
    assert list(snapshot(cfg)) == ["approvals.json"]
    assert provider._approvals.load() == {_ID: {"approved": False}}
    assert cli.main(["--auth-approve", _ID]) == 2
    assert enroll(document) == 0
    assert not provider._is_approved(_ID)


def test_refuse_ambiguous_prior_state_and_full_queue(
    cfg: Settings, document: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = cfg.model_copy(update={"auth_single_client": False})
    monkeypatch.setattr(cli, "get_settings", lambda: cfg)
    provider = oauth.make_oauth_provider(cfg)
    provider._approvals.save({_ID: {"approved": True}})
    assert enroll(document) == 2
    provider._approvals.save({})
    provider._issue(_ID, ["mcp:tools"])
    prior = snapshot(cfg)
    assert enroll(document) == 2 and prior == snapshot(cfg)
    provider._tokens.save({})
    records = {
        str(i): {"client_id": str(i), "_relay_pending_since": oauth._now()} for i in range(128)
    }
    provider._clients.save(records)
    assert enroll(document) == 2
    provider._approvals.save({cid: {"approved": False} for cid in records})
    prior = snapshot(cfg)
    assert enroll(document) == 2 and prior == snapshot(cfg)
