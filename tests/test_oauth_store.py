"""OAuth state-store hardening (audit M8, 2026-10-04).

Regressions covered: secrets stored as the dictionary keys of ``tokens.json`` /
``codes.json`` (and repeated in a ``token`` / ``code`` field), so any copy of the
state directory yielded usable bearer credentials; expired records removed only
when presented; and every authenticated request reading the whole file on the
event loop.
"""

from __future__ import annotations

import json
import os
import stat
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from mcp.server.auth.provider import (
    AuthorizationParams,
    AuthorizeError,
    RegistrationError,
    TokenError,
)
from mcp.shared.auth import OAuthClientInformationFull

from relay_shell.auth.admin import approve_client, reject_client
from relay_shell.auth.oauth import FileOAuthProvider, StoreUnreadableError, _hashed, _Store
from relay_shell.config import Settings
from relay_shell.server import build_server

RESOURCE = "https://relay.example.org"
REDIRECT = "https://client.example/cb"


def _provider(tmp_path: Path) -> FileOAuthProvider:
    return FileOAuthProvider(
        str(tmp_path / "oauth"),
        single_client=False,
        access_ttl=3600,
        refresh_ttl=86400,
        code_ttl=300,
        require_approval=False,
        resource_url=RESOURCE,
    )


def _client() -> OAuthClientInformationFull:
    return OAuthClientInformationFull(
        client_id="client-a", redirect_uris=[REDIRECT], token_endpoint_auth_method="none"
    )


def _file(tmp_path: Path, name: str) -> Path:
    return tmp_path / "oauth" / name


def _params() -> AuthorizationParams:
    return AuthorizationParams(
        state="s",
        scopes=["mcp:tools"],
        code_challenge="c" * 43,
        redirect_uri=REDIRECT,  # type: ignore[arg-type]
        redirect_uri_provided_explicitly=True,
        resource=RESOURCE,
    )


async def test_no_raw_secret_is_written_to_disk(tmp_path: Path) -> None:
    p = _provider(tmp_path)
    client = _client()
    await p.register_client(client)
    issued = p._issue("client-a", ["mcp:tools"], resource=RESOURCE)
    url = await p.authorize(client, _params())
    code = parse_qs(urlparse(url).query)["code"][0]

    tokens_text = _file(tmp_path, "tokens.json").read_text()
    codes_text = _file(tmp_path, "codes.json").read_text()
    assert issued.access_token not in tokens_text
    assert (issued.refresh_token or "") not in tokens_text
    assert code not in codes_text

    tokens = json.loads(tokens_text)
    assert set(tokens) == {
        _hashed(issued.access_token),
        "refresh:" + _hashed(issued.refresh_token or ""),
    }
    assert all("token" not in rec for rec in tokens.values())
    (codes,) = [json.loads(codes_text)]
    assert set(codes) == {_hashed(code)}
    assert all("code" not in rec for rec in codes.values())


async def test_hashed_storage_still_authenticates_and_rotates(tmp_path: Path) -> None:
    p = _provider(tmp_path)
    client = _client()
    await p.register_client(client)

    url = await p.authorize(client, _params())
    code = parse_qs(urlparse(url).query)["code"][0]
    loaded = await p.load_authorization_code(client, code)
    assert loaded is not None and loaded.code == code
    issued = await p.exchange_authorization_code(client, loaded)
    assert await p.load_authorization_code(client, code) is None  # single use

    access = await p.load_access_token(issued.access_token)
    assert access is not None and access.token == issued.access_token
    refresh = await p.load_refresh_token(client, issued.refresh_token or "")
    assert refresh is not None and refresh.token == issued.refresh_token
    rotated = await p.exchange_refresh_token(client, refresh, [])
    assert await p.load_refresh_token(client, issued.refresh_token or "") is None
    assert await p.load_access_token(rotated.access_token) is not None

    await p.revoke_token(access)
    assert await p.load_access_token(issued.access_token) is None


async def test_a_stored_hash_cannot_be_replayed_as_a_bearer_secret(tmp_path: Path) -> None:
    p = _provider(tmp_path)
    client = _client()
    await p.register_client(client)
    issued = p._issue("client-a", ["mcp:tools"], resource=RESOURCE)
    url = await p.authorize(client, _params())
    code = parse_qs(urlparse(url).query)["code"][0]

    stored_access = _hashed(issued.access_token)  # what a copy of the state dir reveals
    stored_refresh = _hashed(issued.refresh_token or "")
    stored_code = _hashed(code)
    digest = stored_access.removeprefix("sha256:")

    assert await p.load_access_token(stored_access) is None
    assert await p.load_access_token("refresh:" + stored_refresh) is None
    assert await p.load_access_token(digest) is None
    assert await p.load_refresh_token(client, stored_refresh) is None
    assert await p.load_refresh_token(client, digest) is None
    assert await p.load_authorization_code(client, stored_code) is None
    assert await p.load_authorization_code(client, stored_code.removeprefix("sha256:")) is None


async def test_malformed_secrets_are_refused_without_a_lookup(tmp_path: Path) -> None:
    p = _provider(tmp_path)
    client = _client()
    for bad in ("", "a:b", "x" * 600, "has space", "new\nline"):
        assert await p.load_access_token(bad) is None
        assert await p.load_refresh_token(client, bad) is None
        assert await p.load_authorization_code(client, bad) is None


async def test_records_from_before_hashing_are_migrated_on_start(tmp_path: Path) -> None:
    state = tmp_path / "oauth"
    state.mkdir(mode=0o700)
    now = int(time.time())
    legacy_tokens: dict[str, Any] = {
        "legacyAccessTokenAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA": {
            "token": "legacyAccessTokenAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "client_id": "client-a",
            "scopes": ["mcp:tools"],
            "resource": RESOURCE,
            "expires_at": now + 600,
        },
        "refresh:legacyRefreshTokenBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB": {
            "token": "legacyRefreshTokenBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
            "client_id": "client-a",
            "scopes": ["mcp:tools"],
            "resource": RESOURCE,
            "expires_at": now + 600,
        },
        "legacyExpired": {
            "token": "legacyExpired",
            "client_id": "client-a",
            "scopes": ["mcp:tools"],
            "resource": RESOURCE,
            "expires_at": now - 10,
        },
    }
    (state / "tokens.json").write_text(json.dumps(legacy_tokens))
    legacy_codes = {
        "legacyCodeCCCC": {
            "code": "legacyCodeCCCC",
            "client_id": "client-a",
            "scopes": ["mcp:tools"],
            "expires_at": now + 100,
            "code_challenge": "c" * 43,
            "redirect_uri": REDIRECT,
            "redirect_uri_provided_explicitly": True,
            "resource": RESOURCE,
        }
    }
    (state / "codes.json").write_text(json.dumps(legacy_codes))
    access_raw = next(
        k for k in legacy_tokens if not k.startswith("refresh:") and "Expired" not in k
    )
    refresh_raw = next(k for k in legacy_tokens if k.startswith("refresh:")).removeprefix(
        "refresh:"
    )

    p = _provider(tmp_path)  # construction migrates

    on_disk = (state / "tokens.json").read_text() + (state / "codes.json").read_text()
    for secret in (access_raw, refresh_raw, "legacyCodeCCCC", "legacyExpired"):
        assert secret not in on_disk, secret
    assert all(
        k.startswith(("sha256:", "refresh:sha256:"))
        for k in json.loads((state / "tokens.json").read_text())
    )
    # Credentials issued before the upgrade keep working; the expired one is gone.
    assert await p.load_access_token(access_raw) is not None
    client = _client()
    assert await p.load_refresh_token(client, refresh_raw) is not None
    assert await p.load_authorization_code(client, "legacyCodeCCCC") is not None
    assert len(json.loads((state / "tokens.json").read_text())) == 2

    again = (state / "tokens.json").read_text()
    _provider(tmp_path)  # idempotent: a second start changes nothing
    assert (state / "tokens.json").read_text() == again


async def test_expired_records_are_purged_when_new_ones_are_written(tmp_path: Path) -> None:
    p = _provider(tmp_path)
    old = p._issue("client-a", ["mcp:tools"], resource=RESOURCE)
    tokens_file = _file(tmp_path, "tokens.json")
    records = json.loads(tokens_file.read_text())
    for rec in records.values():
        rec["expires_at"] = int(time.time()) - 5
    tokens_file.write_text(json.dumps(records))

    new = p._issue("client-a", ["mcp:tools"], resource=RESOURCE)  # never presenting `old`
    remaining = json.loads(tokens_file.read_text())
    assert set(remaining) == {
        _hashed(new.access_token),
        "refresh:" + _hashed(new.refresh_token or ""),
    }
    assert _hashed(old.access_token) not in remaining


async def test_access_token_lookup_does_not_block_the_event_loop(tmp_path: Path) -> None:
    p = _provider(tmp_path)
    issued = p._issue("client-a", ["mcp:tools"], resource=RESOURCE)
    seen: list[int] = []
    real_load = p._tokens.load

    def spy(*args: Any, **kwargs: Any) -> dict[str, Any]:
        seen.append(threading.get_ident())
        return real_load(*args, **kwargs)

    p._tokens.load = spy  # type: ignore[method-assign]
    assert await p.load_access_token(issued.access_token) is not None
    assert seen
    assert threading.get_ident() not in seen  # the file read ran on a worker thread


def test_store_rejects_symlink_state_file(tmp_path: Path) -> None:
    outside = tmp_path / "outside.json"
    outside.write_text('{"sentinel": true}')
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    (state / "clients.json").symlink_to(outside)
    store = _Store(state / "clients.json")
    with pytest.raises(StoreUnreadableError, match="linked"):
        store.load()
    with pytest.raises(StoreUnreadableError, match="linked"):
        store.save({"changed": True})
    assert outside.read_text() == '{"sentinel": true}'


@pytest.mark.parametrize("name", ["//", "//.", "~", "~/", "state/..", "bad\0path"])
def test_state_directory_rejects_aliases_before_opening(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    from relay_shell.auth.oauth import _state_path

    monkeypatch.setenv("HOME", str(tmp_path))
    with pytest.raises(StoreUnreadableError):
        _state_path(name)


@pytest.mark.parametrize("name", ["", "  ", ".", "/"])
def test_state_directory_must_be_dedicated(name: str) -> None:
    with pytest.raises(StoreUnreadableError):
        FileOAuthProvider(name, single_client=True, access_ttl=60, refresh_ttl=60, code_ttl=60)


def test_linked_directory_is_rejected_before_tightening_or_creating(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    outside.chmod(0o750)
    link = tmp_path / "oauth"
    link.symlink_to(outside, target_is_directory=True)
    for path in (tmp_path, link):
        with pytest.raises(StoreUnreadableError):
            _provider(path)
    assert not list(outside.iterdir())
    assert stat.S_IMODE(outside.stat().st_mode) == 0o750


def test_replaced_directory_cannot_redirect_a_save(tmp_path: Path) -> None:
    p = _provider(tmp_path)
    state = tmp_path / "oauth"
    state.rename(tmp_path / "original")
    state.mkdir(mode=0o700)
    with pytest.raises(StoreUnreadableError):
        p._tokens.save({})
    assert not list(state.iterdir())


@pytest.mark.parametrize("kind", ["fifo", "hardlink"])
def test_non_private_leaf_never_read_or_overwritten(tmp_path: Path, kind: str) -> None:
    p = _provider(tmp_path)
    leaf = tmp_path / "oauth" / "clients.json"
    if kind == "fifo":
        os.mkfifo(leaf)
    else:
        outside = tmp_path / "outside"
        outside.write_text("{}")
        os.link(outside, leaf)
    with pytest.raises(StoreUnreadableError):
        p._clients.load()
    with pytest.raises(StoreUnreadableError):
        p._clients.save({})
    with pytest.raises(StoreUnreadableError):
        _provider(tmp_path)


@pytest.mark.parametrize("name", ["clients", "approvals", "tokens", "codes"])
@pytest.mark.parametrize(
    "content",
    [b"\xff", b"[]", b'{"a":', b'{"a":false}', b'{"a":{},"a":{}}', b'{"a":{"client_id":"b"}}'],
)
def test_malformed_state_stops_startup_before_writes(
    tmp_path: Path, name: str, content: bytes
) -> None:
    state = tmp_path / "oauth"
    state.mkdir(mode=0o700)
    (state / "clients.json").write_text('{"c":{"client_id":"c"}}')
    (state / f"{name}.json").write_bytes(content)
    before = {f.name: f.read_bytes() for f in state.iterdir()}
    with pytest.raises(StoreUnreadableError):
        _provider(tmp_path)
    assert before == {f.name: f.read_bytes() for f in state.iterdir()}


@pytest.mark.parametrize("name", ["clients", "approvals", "tokens", "codes"])
async def test_reject_preflights_every_store_before_removing_grants(
    tmp_path: Path, name: str
) -> None:
    p = _provider(tmp_path)
    await p.register_client(_client())
    p._issue("client-a", ["mcp:tools"])
    await p.authorize(_client(), _params())
    state = tmp_path / "oauth"
    (state / f"{name}.json").write_bytes(b"\xff")
    before = {f.name: f.read_bytes() for f in state.iterdir()}
    with pytest.raises(StoreUnreadableError):
        reject_client(str(state), "client-a")
    if name == "approvals":
        with pytest.raises(RegistrationError):
            await p.register_client(
                OAuthClientInformationFull(client_id="new", redirect_uris=[REDIRECT])
            )
    assert before == {f.name: f.read_bytes() for f in state.iterdir()}


@pytest.mark.parametrize("name", ["clients", "approvals", "tokens", "codes"])
async def test_interrupted_rejection_is_retryable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    p = _provider(tmp_path)
    await p.register_client(_client())
    p._issue("client-a", ["mcp:tools"])
    other = p._issue("other", ["mcp:tools"])
    await p.authorize(_client(), _params())
    state = tmp_path / "oauth"
    original = os.replace

    def fail(src: str, dest: str, **kwargs: Any) -> None:
        if dest == f"{name}.json":
            raise OSError("fixture disk failure")
        original(src, dest, **kwargs)

    with monkeypatch.context() as mp:
        mp.setattr(os, "replace", fail)
        with pytest.raises(StoreUnreadableError):
            reject_client(str(state), "client-a")
    assert await p.get_client("client-a")
    assert reject_client(str(state), "client-a")
    assert not await p.get_client("client-a")
    assert not p._approvals.load() and not p._codes.load()
    assert {r["client_id"] for r in p._tokens.load().values()} == {"other"}
    assert await p.load_access_token(other.access_token)
    assert not list(state.glob("*.tmp"))


async def test_refresh_grant_survives_invalid_scope_and_failed_replace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    p = _provider(tmp_path)
    pair = p._issue("client-a", ["mcp:tools"])
    assert pair.refresh_token
    grant = await p.load_refresh_token(_client(), pair.refresh_token)
    assert grant
    path = tmp_path / "oauth" / "tokens.json"
    before = path.read_bytes()
    with pytest.raises(TokenError):
        await p.exchange_refresh_token(_client(), grant, ["other"])
    assert path.read_bytes() == before

    def fail(*args: object, **kwargs: object) -> None:
        raise OSError("fixture disk failure")

    with monkeypatch.context() as mp:
        mp.setattr(os, "replace", fail)
        with pytest.raises(StoreUnreadableError):
            await p.exchange_refresh_token(_client(), grant, [])
    assert path.read_bytes() == before and not list(path.parent.glob("*.tmp"))
    assert await p.load_refresh_token(_client(), pair.refresh_token)
    saved: list[str] = []
    real = os.replace

    def record(src: str, dest: str, **kwargs: Any) -> None:
        saved.append(dest)
        real(src, dest, **kwargs)

    monkeypatch.setattr(os, "replace", record)
    new = await p.exchange_refresh_token(_client(), grant, [])
    assert saved == ["tokens.json"]
    assert new.refresh_token and await p.load_refresh_token(_client(), new.refresh_token)
    assert await p.load_refresh_token(_client(), pair.refresh_token) is None


async def test_cli_and_server_do_not_overwrite_busy_state(tmp_path: Path) -> None:
    p = _provider(tmp_path)
    await p.register_client(_client())
    pair = p._issue("client-a", ["mcp:tools"])
    state = str(tmp_path / "oauth")
    with p._clients.registration_lock():
        with pytest.raises(StoreUnreadableError):
            approve_client(state, "client-a")
        with pytest.raises(StoreUnreadableError):
            reject_client(state, "client-a")
        with pytest.raises(RegistrationError):
            await p.register_client(_client())
        with pytest.raises(StoreUnreadableError):
            await p.load_access_token(pair.access_token)
    assert await p.load_access_token(pair.access_token)


async def test_damaged_token_store_does_not_report_revocation_success(tmp_path: Path) -> None:
    cfg = Settings(
        transport="http",
        auth_enabled=True,
        auth_issuer="http://127.0.0.1:8080",
        auth_state_dir=str(tmp_path / "oauth"),
        audit_path=str(tmp_path / "audit.jsonl"),
        ssh_config=str(tmp_path / "none"),
    )
    app = build_server(cfg).streamable_http_app(stateless_http=True, json_response=True)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8080"
        ) as client,
    ):
        result = await client.post(
            "/register", json={"redirect_uris": [REDIRECT], "token_endpoint_auth_method": "none"}
        )
        assert result.status_code == 201
        state = tmp_path / "oauth" / "tokens.json"
        state.write_bytes(b'{"synthetic-record":')
        result = await client.post(
            "/revoke", data={"client_id": result.json()["client_id"], "token": "fixture"}
        )
        assert result.status_code == 503
        assert result.json() == {"error": "temporarily_unavailable"}
        assert result.headers["cache-control"] == "no-store"
        assert state.read_bytes() == b'{"synthetic-record":'


async def test_missing_known_file_is_not_a_fresh_store(tmp_path: Path) -> None:
    p = _provider(tmp_path)
    await p.register_client(_client())
    approvals = tmp_path / "oauth" / "approvals.json"
    approvals.unlink()
    with pytest.raises(RegistrationError):
        await p.register_client(
            OAuthClientInformationFull(client_id="new", redirect_uris=[REDIRECT])
        )
    assert not approvals.exists() and list(p._clients.load()) == ["client-a"]


async def test_stale_client_cannot_be_authorized_after_reject_or_update(tmp_path: Path) -> None:
    p = _provider(tmp_path)
    await p.register_client(_client())
    old = await p.get_client("client-a")
    assert old
    await p.register_client(
        OAuthClientInformationFull(client_id="client-a", redirect_uris=["https://example.org/new"])
    )
    with pytest.raises(AuthorizeError):
        await p.authorize(old, _params())
    assert reject_client(str(tmp_path / "oauth"), "client-a")
    with pytest.raises(AuthorizeError):
        await p.authorize(old, _params())
    assert not p._codes.load()


def test_nonfinite_and_invalid_keys_do_not_migrate(tmp_path: Path) -> None:
    state = tmp_path / "oauth"
    state.mkdir()
    path = state / "tokens.json"
    row = '{"client_id":"c","scopes":["mcp:tools"],"expires_at":1900000000}'
    for value in ("NaN", "Infinity", "1e9999", "false"):
        text = '{"test":' + row.replace("1900000000", value) + "}"
        path.write_text(text)
        with pytest.raises(StoreUnreadableError):
            _provider(tmp_path)
        assert path.read_text() == text
    for key in ("sha256:abc", "refresh:", "sha256:spent:bad"):
        text = '{"' + key + '":' + row + "}"
        path.write_text(text)
        with pytest.raises(StoreUnreadableError):
            _provider(tmp_path)
        assert path.read_text() == text
