"""Operator approval gate for OAuth clients (audit H4, 2026-10-04).

Dynamic registration is open to whoever can reach ``/register``, and the
authorization endpoint issues a code to any registered client with no login step.
Without the gate, the first party to register obtains tokens (shell execution as
the service user), and a corrupt ``clients.json`` reads as "no clients", which
reopens registration and lets a caller replace the real client.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from mcp.server.auth.provider import AuthorizationParams, AuthorizeError, RegistrationError
from mcp.shared.auth import OAuthClientInformationFull

from relay_shell.__main__ import main
from relay_shell.auth import oauth
from relay_shell.auth.admin import approve_client, list_clients, reject_client
from relay_shell.auth.oauth import FileOAuthProvider, StoreUnreadableError, make_oauth_provider
from relay_shell.config import Settings, get_settings
from relay_shell.server import build_server

RESOURCE = "https://relay.example.org"
REDIRECT = "https://client.example/cb"


def _provider(tmp_path: Path, *, approval: bool, single: bool = True) -> FileOAuthProvider:
    return FileOAuthProvider(
        str(tmp_path / "oauth"),
        single_client=single,
        access_ttl=3600,
        refresh_ttl=86400,
        code_ttl=300,
        resource_url=RESOURCE,
        require_approval=approval,
    )


def _client(cid: str = "client-a", redirect: str = REDIRECT) -> OAuthClientInformationFull:
    return OAuthClientInformationFull(
        client_id=cid, redirect_uris=[redirect], token_endpoint_auth_method="none"
    )


def _params(redirect: str = REDIRECT) -> AuthorizationParams:
    return AuthorizationParams(
        state="s",
        scopes=["mcp:tools"],
        code_challenge="c" * 43,
        redirect_uri=redirect,  # type: ignore[arg-type]
        redirect_uri_provided_explicitly=True,
        resource=RESOURCE,
    )


async def test_new_client_is_pending_until_the_operator_approves(tmp_path: Path) -> None:
    p = _provider(tmp_path, approval=True)
    await p.register_client(_client())
    with pytest.raises(AuthorizeError) as exc:
        await p.authorize(_client(), _params())
    assert exc.value.error == "access_denied"

    assert approve_client(str(tmp_path / "oauth"), "client-a") is True
    url = await p.authorize(_client(), _params())  # takes effect without a restart
    assert "code=" in url


async def test_the_gate_is_off_for_a_directly_built_provider_by_default(tmp_path: Path) -> None:
    p = _provider(tmp_path, approval=False)
    await p.register_client(_client())
    assert "code=" in await p.authorize(_client(), _params())


def test_settings_default_requires_approval_and_reaches_the_provider(tmp_path: Path) -> None:
    cfg = Settings(audit_path=str(tmp_path / "a"), auth_state_dir=str(tmp_path / "o"))
    assert cfg.auth_require_approval is True
    assert make_oauth_provider(cfg)._require_approval is True
    off = cfg.model_copy(update={"auth_require_approval": False})
    assert make_oauth_provider(off)._require_approval is False


async def test_clients_registered_before_the_gate_are_carried_over_as_approved(
    tmp_path: Path,
) -> None:
    old = _provider(tmp_path, approval=False)  # an install from before the gate existed
    await old.register_client(_client())
    (tmp_path / "oauth" / "approvals.json").unlink()  # what such an install has on disk

    upgraded = _provider(tmp_path, approval=True)
    assert "code=" in await upgraded.authorize(_client(), _params())
    (row,) = list_clients(str(tmp_path / "oauth"))
    assert (row.status, row.legacy) == ("approved", True)


async def test_a_second_registrant_is_still_refused_and_stays_pending(tmp_path: Path) -> None:
    p = _provider(tmp_path, approval=True)
    await p.register_client(_client("first", "https://evil.example/cb"))
    with pytest.raises(RegistrationError, match="closed"):
        await p.register_client(_client("legit", REDIRECT))
    assert [r.client_id for r in list_clients(str(tmp_path / "oauth"))] == ["first"]


async def test_identical_reregistration_does_not_reset_an_approval(tmp_path: Path) -> None:
    p = _provider(tmp_path, approval=True)
    await p.register_client(_client())
    approve_client(str(tmp_path / "oauth"), "client-a")
    await p.register_client(_client())  # a client re-running DCR with the same metadata
    assert "code=" in await p.authorize(_client(), _params())


async def test_corrupt_clients_file_refuses_registration_and_is_left_intact(
    tmp_path: Path,
) -> None:
    p = _provider(tmp_path, approval=True)
    await p.register_client(_client("real", REDIRECT))
    clients = tmp_path / "oauth" / "clients.json"
    clients.write_text('{"real": {"client_id"', encoding="utf-8")  # truncated mid-write

    with pytest.raises(RegistrationError, match="unreadable"):
        await p.register_client(_client("attacker", "https://evil.example/cb"))
    assert clients.read_text(encoding="utf-8") == '{"real": {"client_id"'  # not overwritten
    assert await p.get_client("real") is None  # and nothing authenticates as it


async def test_corrupt_approvals_file_fails_closed(tmp_path: Path) -> None:
    p = _provider(tmp_path, approval=True)
    await p.register_client(_client())
    approve_client(str(tmp_path / "oauth"), "client-a")
    (tmp_path / "oauth" / "approvals.json").write_text("not json", encoding="utf-8")
    with pytest.raises(AuthorizeError):
        await p.authorize(_client(), _params())


def test_admin_list_approve_reject(tmp_path: Path) -> None:
    async def seed() -> None:
        p = _provider(tmp_path, approval=True, single=False)
        await p.register_client(_client("a", "https://a.example/cb"))
        await p.register_client(_client("b", "https://b.example/cb"))
        p._issue("a", ["mcp:tools"], resource=RESOURCE)
        p._issue("b", ["mcp:tools"], resource=RESOURCE)

    asyncio.run(seed())
    state = str(tmp_path / "oauth")
    assert {(r.client_id, r.status) for r in list_clients(state)} == {
        ("a", "pending"),
        ("b", "pending"),
    }
    assert approve_client(state, "nope") is False
    assert reject_client(state, "nope") is False

    assert approve_client(state, "a") is True
    assert {(r.client_id, r.status) for r in list_clients(state)} == {
        ("a", "approved"),
        ("b", "pending"),
    }

    assert reject_client(state, "b") is True
    assert [r.client_id for r in list_clients(state)] == ["a"]
    tokens = json.loads((tmp_path / "oauth" / "tokens.json").read_text())
    assert {rec["client_id"] for rec in tokens.values()} == {"a"}  # b's tokens are gone, a's stay
    approvals = json.loads((tmp_path / "oauth" / "approvals.json").read_text())
    assert set(approvals) == {"a"}


async def test_rejecting_the_only_client_reopens_registration(tmp_path: Path) -> None:
    p = _provider(tmp_path, approval=True)
    await p.register_client(_client("squatter", "https://evil.example/cb"))
    assert reject_client(str(tmp_path / "oauth"), "squatter") is True
    await p.register_client(_client("legit", REDIRECT))  # the intended client can now register
    assert [r.client_id for r in list_clients(str(tmp_path / "oauth"))] == ["legit"]


def test_admin_surfaces_an_unreadable_store(tmp_path: Path) -> None:
    _provider(tmp_path, approval=True)
    (tmp_path / "oauth" / "clients.json").write_text("{", encoding="utf-8")
    with pytest.raises(StoreUnreadableError):
        list_clients(str(tmp_path / "oauth"))
    with pytest.raises(FileNotFoundError):
        list_clients(str(tmp_path / "missing"))


def test_cli_list_approve_reject(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    state = tmp_path / "oauth"
    monkeypatch.setenv("RELAY_SHELL_AUTH_STATE_DIR", str(state))
    get_settings.cache_clear()
    try:
        asyncio.run(_provider(tmp_path, approval=True).register_client(_client()))

        assert main(["--auth-list"]) == 0
        assert "client-a  pending" in capsys.readouterr().out
        assert main(["--auth-list", "--json"]) == 0
        (row,) = json.loads(capsys.readouterr().out)
        assert row["status"] == "pending" and row["redirect_uris"] == [REDIRECT]

        assert main(["--auth-approve", "client-a"]) == 0
        assert main(["--auth-list"]) == 0
        assert "client-a  approved" in capsys.readouterr().out
        assert main(["--auth-approve", "ghost"]) == 2
        assert "no such client" in capsys.readouterr().err

        assert main(["--auth-reject", "client-a"]) == 0
        assert main(["--auth-list"]) == 0
        assert "no clients registered" in capsys.readouterr().out
        assert main(["--auth-reject", "client-a"]) == 2

        (state / "clients.json").write_text("{", encoding="utf-8")
        assert main(["--auth-list"]) == 2  # an unreadable store is an error, not "empty"
    finally:
        get_settings.cache_clear()


async def test_http_flow_pending_client_gets_no_code_until_approved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = Settings(
        transport="http",
        auth_enabled=True,
        auth_issuer="http://127.0.0.1:8080",
        auth_resource_url=RESOURCE,
        auth_state_dir=str(tmp_path / "oauth"),
        audit_path=str(tmp_path / "audit.jsonl"),
        ssh_config=str(tmp_path / "none"),
    )
    assert cfg.auth_require_approval is True  # the shipped default, not overridden here
    provider = make_oauth_provider(cfg)
    monkeypatch.setattr("relay_shell.auth.make_oauth_provider", lambda _cfg: provider)
    app = build_server(cfg).streamable_http_app(stateless_http=True, json_response=True)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://127.0.0.1:8080",
            headers={"Accept": "application/json, text/event-stream"},
        ) as c,
    ):
        reg = await c.post(
            "/register",
            json={
                "redirect_uris": [REDIRECT],
                "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
            },
        )
        assert reg.status_code == 201  # registration itself is still open
        cid = reg.json()["client_id"]
        verifier = "v" * 64
        challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
            .decode()
            .rstrip("=")
        )
        args = {
            "response_type": "code",
            "client_id": cid,
            "redirect_uri": REDIRECT,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "scope": "mcp:tools",
            "state": "fixture",
            "resource": RESOURCE,
        }
        pending = await c.get("/authorize", params=args)
        location = pending.headers.get("location", "")
        assert "code=" not in location
        refusal = parse_qs(urlparse(location).query)
        assert refusal.get("error") == ["access_denied"]
        assert refusal["state"] == ["fixture"] and refusal["iss"] == ["http://127.0.0.1:8080/"]

        assert approve_client(str(tmp_path / "oauth"), cid) is True
        approved = await c.get("/authorize", params=args)
        assert "code=" in approved.headers["location"]
        assert parse_qs(urlparse(approved.headers["location"]).query)["iss"] == refusal["iss"]


# --- Multi-client pending registrations (A24-A1) ---


async def test_last_pending_slot_and_http_refusal(tmp_path: Path) -> None:
    p = _provider(tmp_path, approval=True, single=False)
    state = str(tmp_path / "oauth")
    await p.register_client(_client("approved"))
    assert approve_client(state, "approved")
    for n in range(127):
        await p.register_client(_client(str(n)))
    results = await asyncio.gather(
        p.register_client(_client("one")),
        p.register_client(_client("two")),
        return_exceptions=True,
    )
    assert results.count(None) == 1
    assert sum(isinstance(e, RegistrationError) for e in results) == 1
    assert sum(r.status == "pending" for r in list_clients(state)) == 128
    await p.register_client(_client("0"))  # no new slot
    assert "code=" in await p.authorize(_client("approved"), _params())

    cfg = Settings(
        transport="http",
        auth_enabled=True,
        auth_single_client=False,
        auth_issuer="http://127.0.0.1:8080",
        auth_resource_url=RESOURCE,
        auth_state_dir=state,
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
        request = {"redirect_uris": [REDIRECT], "token_endpoint_auth_method": "none"}
        before = (p._clients.load(), p._approvals.load())
        refused = await client.post("/register", json=request)
        assert refused.status_code == 400
        assert refused.json()["error"] == "invalid_client_metadata"
        assert before == (p._clients.load(), p._approvals.load())
        assert approve_client(state, "0")
        admitted = await client.post("/register", json=request)
        assert admitted.status_code == 201
        assert "_relay_pending_since" not in admitted.json()
    assert sum(r.status == "pending" for r in list_clients(state)) == 128


async def test_pending_expiry_survives_retries_restart_and_operator_delay(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = 1_900_000_000
    monkeypatch.setattr(oauth, "_now", lambda: now)
    state = str(tmp_path / "oauth")
    p = _provider(tmp_path, approval=True, single=False)
    client = _client("retry").model_copy(update={"client_id_issued_at": now + 86400})
    await p.register_client(client)
    await p.register_client(_client("ok"))
    now += 86_399
    await p.register_client(client)
    await p.register_client(_client("retry", "https://other.example.org/cb"))
    p = _provider(tmp_path, approval=True, single=False)
    assert await p.get_client("retry") is not None
    assert approve_client(state, "ok")
    now += 1
    assert await p.get_client("retry") is None
    assert not approve_client(state, "retry")
    assert {r.client_id: r.status for r in list_clients(state)} == {
        "retry": "expired",
        "ok": "approved",
    }
    with pytest.raises(RegistrationError):
        await p.register_client(client)
    await p.register_client(_client("next"))
    assert set(p._clients.load()) == set(p._approvals.load()) == {"ok", "next"}
    assert "code=" in await p.authorize(_client("ok"), _params())


async def test_pending_cleanup_keeps_clients_with_live_grants(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = 1_900_000_000
    monkeypatch.setattr(oauth, "_now", lambda: now)
    p = _provider(tmp_path, approval=True, single=False)
    for cid in ("token", "code", "unused"):
        await p.register_client(_client(cid))
    # A previous configuration could issue a grant while approval was off.
    previous = _provider(tmp_path, approval=False, single=False)
    now += 86_400 - 300
    issued = previous._issue("token", ["mcp:tools"], resource=RESOURCE)
    await previous.authorize(_client("code"), _params())
    before = (p._tokens.load(), p._codes.load())
    now += 300  # pending expiry and the last valid second for the code
    assert next(iter(before[1].values()))["expires_at"] == now
    await p.register_client(_client("next"))
    assert await p.get_client("token") is not None
    assert await p.get_client("code") is not None
    assert await p.get_client("unused") is None
    assert (p._tokens.load(), p._codes.load()) == before
    assert await p.load_access_token(issued.access_token)
    assert not approve_client(str(tmp_path / "oauth"), "token")
    now += 86_400
    await p.register_client(_client("again"))
    assert set(p._clients.load()) == {"again"}


@pytest.mark.parametrize(("single", "approval"), [(True, True), (False, False)])
async def test_limits_apply_only_to_pending_multi_client_registrations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, single: bool, approval: bool
) -> None:
    now = 1_900_000_000
    monkeypatch.setattr(oauth, "_now", lambda: now)
    p = _provider(tmp_path, approval=approval, single=single)
    await p.register_client(_client())
    now += 86_401
    assert await p.get_client("client-a")
    if single:
        with pytest.raises(RegistrationError, match="closed"):
            await p.register_client(_client("other"))
        assert approve_client(str(tmp_path / "oauth"), "client-a")
    else:
        for i in range(128):
            await p.register_client(_client(str(i)))
    assert "code=" in await p.authorize(_client(), _params())


@pytest.mark.parametrize("filename", ["approvals.json", "codes.json", "tokens.json"])
async def test_pending_cleanup_refuses_ambiguous_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, filename: str
) -> None:
    now = 1_900_000_000
    monkeypatch.setattr(oauth, "_now", lambda: now)
    p = _provider(tmp_path, approval=True, single=False)
    await p.register_client(_client())
    state = tmp_path / "oauth"
    (state / filename).write_text("{", encoding="utf-8")
    before = {f.name: f.read_bytes() for f in state.iterdir()}
    now += 86_400
    with pytest.raises(RegistrationError, match="unreadable"):
        await p.register_client(_client("other"))
    assert before == {f.name: f.read_bytes() for f in state.iterdir()}


async def test_pending_migration_and_clock_reversal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = 1_900_000_000
    monkeypatch.setattr(oauth, "_now", lambda: now)
    # A pending record without a timestamp gets one grace period on migration.
    old = _provider(tmp_path, approval=True)
    await old.register_client(_client())
    p = _provider(tmp_path, approval=True, single=False)
    now -= 1
    with pytest.raises(RegistrationError):
        await p.register_client(_client("other"))
    assert set(p._clients.load()) == {"client-a"}
    now += 86_401
    p = _provider(tmp_path, approval=True, single=False)
    assert await p.get_client("client-a") is None
    await p.register_client(_client("after"))
    assert set(p._clients.load()) == {"after"}


async def test_pending_interrupted_insert_does_not_consume_a_slot_or_grant_approval(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    p = _provider(tmp_path, approval=True, single=False)

    def interrupted(_records: object) -> None:
        raise OSError("synthetic failure")

    with monkeypatch.context() as mp:
        mp.setattr(p._clients, "save", interrupted)
        with pytest.raises(RegistrationError):
            await p.register_client(_client("incomplete"))
    p = _provider(tmp_path, approval=True, single=False)
    await p.register_client(_client("fresh"))
    assert set(p._clients.load()) == set(p._approvals.load()) == {"fresh"}
    (tmp_path / "oauth" / "approvals.json").unlink()
    p = _provider(tmp_path, approval=True, single=False)
    with pytest.raises(AuthorizeError):
        await p.authorize(_client("fresh"), _params())
    with pytest.raises(RegistrationError):
        await p.register_client(_client("other"))


async def test_approval_and_expiry_cannot_overwrite_each_other(tmp_path: Path) -> None:
    p = _provider(tmp_path, approval=True, single=False)
    await p.register_client(_client())
    state = str(tmp_path / "oauth")
    with p._clients.registration_lock():
        with pytest.raises(StoreUnreadableError):
            approve_client(state, "client-a")
        with pytest.raises(StoreUnreadableError):
            reject_client(state, "client-a")
        with pytest.raises(RegistrationError):
            await p.register_client(_client("other"))
    assert not p._is_approved("client-a")
    assert approve_client(state, "client-a")


def test_cli_refuses_expired_older_sdk_registration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    now = 1_900_000_000
    monkeypatch.setattr(oauth, "_now", lambda: now)
    state = tmp_path / "oauth"
    old = _provider(tmp_path, approval=True)
    client = _client().model_copy(update={"client_id_issued_at": now - 86_400})
    asyncio.run(old.register_client(client))
    _provider(tmp_path, approval=True, single=False)
    monkeypatch.setenv("RELAY_SHELL_AUTH_STATE_DIR", str(state))
    get_settings.cache_clear()
    try:
        assert main(["--auth-list", "--json"]) == 0
        assert json.loads(capsys.readouterr().out)[0]["status"] == "expired"
        assert main(["--auth-approve", "client-a"]) == 2
        assert "expired" in capsys.readouterr().err
        assert not old._is_approved("client-a")
    finally:
        get_settings.cache_clear()


async def test_interrupted_expiry_cannot_resurrect_a_client(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = 1_900_000_000
    monkeypatch.setattr(oauth, "_now", lambda: now)
    p = _provider(tmp_path, approval=True, single=False)
    await p.register_client(_client("keep"))
    assert approve_client(str(tmp_path / "oauth"), "keep")
    await p.register_client(_client("old"))
    now += 86_400

    def fail(_data: object) -> None:
        raise OSError("synthetic failure")

    monkeypatch.setattr(p._approvals, "save", fail)
    with pytest.raises(RegistrationError):
        await p.register_client(_client("new"))
    p = _provider(tmp_path, approval=True, single=False)
    assert await p.get_client("old") is None
    assert await p.get_client("new") is None
    assert p._is_approved("keep")
    await p.register_client(_client("retry"))
    assert set(p._clients.load()) == set(p._approvals.load()) == {"keep", "retry"}
