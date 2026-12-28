"""A14-A11b: refresh-token reuse detection, trailing-newline secrets, fail-closed approval."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from mcp.server.auth.provider import TokenError
from mcp.shared.auth import OAuthClientInformationFull

from relay_shell.auth import oauth
from relay_shell.auth.oauth import FileOAuthProvider, make_oauth_provider


def _provider(tmp_path: Path, **kw: object) -> FileOAuthProvider:
    return FileOAuthProvider(
        str(tmp_path / "oauth"),
        single_client=False,
        access_ttl=3600,
        refresh_ttl=86400,
        code_ttl=300,
        require_approval=False,
        **kw,  # type: ignore[arg-type]
    )


def _client(cid: str = "client-a") -> OAuthClientInformationFull:
    return OAuthClientInformationFull(client_id=cid, redirect_uris=["https://x/cb"])


async def _rotate(p: FileOAuthProvider, cid: str = "client-a") -> tuple[str, str, str]:
    """Issue a pair and rotate it once; return (old_access, old_refresh, new_access)."""
    issued = p._issue(cid, ["mcp:tools"])
    assert issued.refresh_token is not None
    refresh = await p.load_refresh_token(_client(cid), issued.refresh_token)
    assert refresh is not None
    rotated = await p.exchange_refresh_token(_client(cid), refresh, ["mcp:tools"])
    return issued.access_token, issued.refresh_token, rotated.access_token


async def test_replayed_refresh_token_after_the_grace_window_revokes_one_family(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    p = _provider(tmp_path)
    old_access, old_refresh, new_access = await _rotate(p)
    # Keep both a sibling authorization and another client's tokens.
    other = p._issue("client-b", ["mcp:tools"])
    sibling = p._issue("client-a", ["mcp:tools"])
    assert await p.load_access_token(old_access) is not None, "valid until expiry or reuse"

    real_now = oauth._now()
    monkeypatch.setattr(oauth, "_now", lambda: real_now + oauth._REUSE_GRACE_SECONDS + 5)
    assert await p.load_refresh_token(_client(), old_refresh) is None

    assert await p.load_access_token(old_access) is None
    assert await p.load_access_token(new_access) is None, "the whole family is revoked"
    assert await p.load_access_token(other.access_token) is not None
    assert await p.load_access_token(sibling.access_token) is not None
    assert sibling.refresh_token and await p.load_refresh_token(_client(), sibling.refresh_token)


async def test_replay_inside_the_grace_window_is_refused_but_revokes_nothing(
    tmp_path: Path,
) -> None:
    p = _provider(tmp_path)
    _old_access, old_refresh, new_access = await _rotate(p)
    assert await p.load_refresh_token(_client(), old_refresh) is None
    assert await p.load_access_token(new_access) is not None


async def test_a_replay_by_another_client_id_does_not_revoke_the_owner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    p = _provider(tmp_path)
    _old_access, old_refresh, new_access = await _rotate(p)
    real_now = oauth._now()
    monkeypatch.setattr(oauth, "_now", lambda: real_now + 60)
    assert await p.load_refresh_token(_client("client-b"), old_refresh) is None
    assert await p.load_access_token(new_access) is not None


async def test_spent_markers_hold_no_raw_token_and_expire_with_the_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    p = _provider(tmp_path)
    _old_access, old_refresh, _new_access = await _rotate(p)
    text = (tmp_path / "oauth" / "tokens.json").read_text(encoding="utf-8")
    assert old_refresh not in text
    spent = [k for k in json.loads(text) if k.startswith(oauth._SPENT_PREFIX)]
    assert len(spent) == 1
    # A later issue after the refresh lifetime purges the marker like any expired record.
    real_now = oauth._now()
    monkeypatch.setattr(oauth, "_now", lambda: real_now + 86400 + 10)
    p._issue("client-a", ["mcp:tools"])
    assert not [k for k in p._tokens.load() if k.startswith(oauth._SPENT_PREFIX)]


async def test_marker_survives_the_legacy_record_migration(tmp_path: Path) -> None:
    p = _provider(tmp_path)
    await _rotate(p)
    before = {k for k in p._tokens.load() if k.startswith(oauth._SPENT_PREFIX)}
    p._migrate_secret_storage()
    assert {k for k in p._tokens.load() if k.startswith(oauth._SPENT_PREFIX)} == before


async def test_secrets_with_a_trailing_newline_are_not_valid(tmp_path: Path) -> None:
    p = _provider(tmp_path)
    issued = p._issue("client-a", ["mcp:tools"])
    assert await p.load_access_token(issued.access_token) is not None
    assert await p.load_access_token(issued.access_token + "\n") is None
    assert await p.load_refresh_token(_client(), (issued.refresh_token or "") + "\n") is None
    assert oauth._SECRET_RE.match("abc\n") is None


def test_approval_is_required_unless_explicitly_turned_off(tmp_path: Path) -> None:
    default = FileOAuthProvider(
        str(tmp_path / "a"), single_client=False, access_ttl=60, refresh_ttl=60, code_ttl=60
    )
    assert default._require_approval is True
    # A settings object that lacks the field must not open the gate either.
    bare = SimpleNamespace(
        auth_state_dir=str(tmp_path / "b"),
        auth_single_client=False,
        auth_access_ttl=60,
        auth_refresh_ttl=60,
        auth_code_ttl=60,
        auth_issuer="https://relay.example.org",
    )
    assert make_oauth_provider(bare)._require_approval is True
    bare.auth_require_approval = False  # type: ignore[attr-defined]
    assert make_oauth_provider(bare)._require_approval is False


async def test_marker_outlives_a_descendant_rotated_late_in_the_token_lifetime(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A thief who rotates near the end of the TTL holds a fresh full-TTL family."""
    p = _provider(tmp_path)
    issued = p._issue("client-a", ["mcp:tools"])
    assert issued.refresh_token is not None
    real_now = oauth._now()
    late = real_now + 86400 - 100  # just before the stolen token's own deadline
    monkeypatch.setattr(oauth, "_now", lambda: late)
    refresh = await p.load_refresh_token(_client(), issued.refresh_token)
    assert refresh is not None
    thief = await p.exchange_refresh_token(_client(), refresh, ["mcp:tools"])
    assert thief.refresh_token is not None

    # Past the stolen token's original deadline the thief rotates the descendant; the
    # issue path purges expired records, but the marker must still be there.
    after = real_now + 86400 + 50
    monkeypatch.setattr(oauth, "_now", lambda: after)
    child = await p.load_refresh_token(_client(), thief.refresh_token)
    assert child is not None
    rotated = await p.exchange_refresh_token(_client(), child, ["mcp:tools"])
    assert any(k.startswith(oauth._SPENT_PREFIX) for k in p._tokens.load())

    # The legitimate client's later replay of the original token still revokes the family.
    monkeypatch.setattr(oauth, "_now", lambda: after + oauth._REUSE_GRACE_SECONDS + 5)
    assert await p.load_refresh_token(_client(), issued.refresh_token) is None
    assert await p.load_access_token(rotated.access_token) is None


async def test_reuse_after_many_rotations_survives_restart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    p = _provider(tmp_path)
    now = oauth._now()
    monkeypatch.setattr(oauth, "_now", lambda: now)
    issued = p._issue("client-a", ["mcp:tools"])
    token = issued.refresh_token
    assert token
    first = token
    for _ in range(70):
        refresh = await p.load_refresh_token(_client(), token)
        assert refresh is not None
        pair = await p.exchange_refresh_token(_client(), refresh, [])
        assert pair.refresh_token
        token = pair.refresh_token
    p = _provider(tmp_path)
    assert await p.load_refresh_token(_client(), token)
    assert len([k for k in p._tokens.load() if k.startswith(oauth._SPENT_PREFIX)]) == 70
    now += oauth._REUSE_GRACE_SECONDS + 1
    assert not await p.load_refresh_token(_client(), first)
    assert not await p.load_refresh_token(_client(), token)
    assert not await p.load_access_token(pair.access_token)
    assert not p._tokens.load()


async def test_family_rotation_limit_requires_fresh_authorization(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    p = _provider(tmp_path)
    now = oauth._now()
    monkeypatch.setattr(oauth, "_now", lambda: now)
    pair = p._issue("client-a", ["mcp:tools"])
    assert pair.refresh_token
    refresh = await p.load_refresh_token(_client(), pair.refresh_token)
    assert refresh
    data = p._tokens.load()
    family = next(iter(data.values()))["family_id"]
    # Seed the boundary directly so the test does not rewrite a growing file 4095 times.
    for i in range(4095):
        data[oauth._SPENT_PREFIX + oauth.sha256_hex(f"fixture_{i}")] = {
            "client_id": "client-a",
            "family_id": family,
            "spent_at": now,
            "expires_at": now + 60,
        }
    p._tokens.save(data)
    last = await p.exchange_refresh_token(_client(), refresh, [])
    assert last.refresh_token
    blocked = await p.load_refresh_token(_client(), last.refresh_token)
    assert blocked
    before = p._tokens.load()
    assert len([k for k in before if k.startswith(oauth._SPENT_PREFIX)]) == 4096
    with pytest.raises(TokenError) as exc:
        await p.exchange_refresh_token(_client(), blocked, [])
    assert exc.value.error == "invalid_grant"
    assert exc.value.error_description == "Authorize again to renew this grant"
    assert p._tokens.load() == before

    fresh = p._issue("client-a", ["mcp:tools"])
    assert fresh.refresh_token
    now += 61
    assert not await p.load_refresh_token(_client(), "fixture_0")
    assert not await p.load_access_token(last.access_token)
    new = await p.load_refresh_token(_client(), fresh.refresh_token)
    assert new and await p.exchange_refresh_token(_client(), new, [])


async def test_legacy_replay_has_no_authority_over_fresh_grants(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    p = _provider(tmp_path)
    old_access, old_refresh, _ = await _rotate(p)
    records = p._tokens.load()
    for rec in records.values():
        del rec["family_id"]
    p._tokens.save(records)
    p = _provider(tmp_path)
    new = p._issue("client-a", ["mcp:tools"])
    now = oauth._now()
    monkeypatch.setattr(oauth, "_now", lambda: now + 60)
    assert not await p.load_refresh_token(_client(), old_refresh)
    assert not await p.load_access_token(old_access)
    assert await p.load_access_token(new.access_token)
    assert len(p._tokens.load()) == 2


async def test_delayed_exchange_and_longer_access_lifetime(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    p = FileOAuthProvider(
        str(tmp_path), single_client=False, access_ttl=7200, refresh_ttl=600, code_ttl=60
    )
    now = oauth._now()
    monkeypatch.setattr(oauth, "_now", lambda: now)
    pair = p._issue("client-a", ["mcp:tools"])
    assert pair.refresh_token
    old = await p.load_refresh_token(_client(), pair.refresh_token)
    assert old
    next_pair = await p.exchange_refresh_token(_client(), old, [])
    now += 601
    fresh = p._issue("client-a", ["mcp:tools"])
    with pytest.raises(TokenError):
        await p.exchange_refresh_token(_client(), old, [])
    assert not await p.load_access_token(next_pair.access_token)
    assert await p.load_access_token(fresh.access_token)


async def test_invalid_scope_does_not_consume_refresh(tmp_path: Path) -> None:
    p = _provider(tmp_path)
    pair = p._issue("client-a", ["mcp:tools"])
    assert pair.refresh_token
    grant = await p.load_refresh_token(_client(), pair.refresh_token)
    assert grant
    records = p._tokens.load()
    with pytest.raises(TokenError):
        await p.exchange_refresh_token(_client(), grant, ["new"])
    assert records == p._tokens.load()
    assert await p.exchange_refresh_token(_client(), grant, [])


@pytest.mark.parametrize("kind", ["access", "refresh"])
async def test_explicit_revocation_removes_one_grant(tmp_path: Path, kind: str) -> None:
    p = _provider(tmp_path)
    pair = p._issue("client-a", ["mcp:tools"])
    assert pair.refresh_token
    refresh = await p.load_refresh_token(_client(), pair.refresh_token)
    assert refresh
    rotated = await p.exchange_refresh_token(_client(), refresh, ["mcp:tools"])
    assert rotated.refresh_token
    sibling = p._issue("client-a", ["mcp:tools"])
    other = p._issue("client-b", ["mcp:tools"])
    # Scope the on-disk family to a client even if two family IDs coincide.
    records = p._tokens.load()
    family = records[oauth._hashed(pair.access_token)]["family_id"]
    for row in records.values():
        if row["client_id"] == "client-b":
            row["family_id"] = family
    p._tokens.save(records)
    expected = {
        k: v
        for k, v in records.items()
        if not (v["client_id"] == "client-a" and v["family_id"] == family)
    }
    token = (
        await p.load_access_token(pair.access_token)
        if kind == "access"
        else await p.load_refresh_token(_client(), rotated.refresh_token)
    )
    assert token
    await p.revoke_token(token)
    await p.revoke_token(token)
    reopened = _provider(tmp_path)
    assert reopened._tokens.load() == expected
    assert await reopened.load_access_token(pair.access_token) is None
    assert await reopened.load_access_token(rotated.access_token) is None
    assert await reopened.load_refresh_token(_client(), rotated.refresh_token) is None
    for keep, owner in ((sibling, _client()), (other, _client("client-b"))):
        assert await reopened.load_access_token(keep.access_token)
        assert keep.refresh_token and await reopened.load_refresh_token(owner, keep.refresh_token)


@pytest.mark.parametrize("rotate_first", [False, True])
async def test_refresh_and_revoke_serialize_across_providers(
    tmp_path: Path, rotate_first: bool
) -> None:
    first, second = _provider(tmp_path), _provider(tmp_path)
    issued = first._issue("client-a", ["mcp:tools"])
    assert issued.refresh_token
    # The SDK loads a token before it calls revoke_token. Another writer
    # can rotate the loaded refresh token between those two steps.
    refresh = await first.load_refresh_token(_client(), issued.refresh_token)
    assert refresh
    if rotate_first:
        await second.exchange_refresh_token(_client(), refresh, ["mcp:tools"])
    await first.revoke_token(refresh)
    if not rotate_first:
        with pytest.raises(TokenError) as err:
            await second.exchange_refresh_token(_client(), refresh, ["mcp:tools"])
        assert err.value.error == "invalid_grant"
    assert not second._tokens.load()


async def test_explicit_revocation_rechecks_owner_kind_and_key(tmp_path: Path) -> None:
    p = _provider(tmp_path)
    pair = p._issue("client-a", ["mcp:tools"])
    assert pair.refresh_token
    before = p._tokens.load()
    token = await p.load_access_token(pair.access_token)
    assert token
    for spoof in (
        {"client_id": "client-b"},
        {"token": pair.refresh_token},
        {"token": oauth._hashed(pair.access_token)},
        {"token": "refresh:" + oauth._hashed(pair.refresh_token)},
        {"token": "unknown"},
    ):
        await p.revoke_token(token.model_copy(update=spoof))
        assert p._tokens.load() == before


@pytest.mark.parametrize("raw", [False, True])
async def test_explicit_revocation_preserves_other_legacy_tokens(tmp_path: Path, raw: bool) -> None:
    p = _provider(tmp_path)
    pair = p._issue("client-a", ["mcp:tools"])
    assert pair.refresh_token
    records = p._tokens.load()
    for rec in records.values():
        rec.pop("family_id")
    if raw:
        records[pair.access_token] = records.pop(oauth._hashed(pair.access_token))
        records["refresh:" + pair.refresh_token] = records.pop(
            "refresh:" + oauth._hashed(pair.refresh_token)
        )
    p._tokens.save(records)
    token = await p.load_access_token(pair.access_token)
    assert token
    await p.revoke_token(token)
    assert await p.load_access_token(pair.access_token) is None
    assert await p.load_refresh_token(_client(), pair.refresh_token)
    assert len(p._tokens.load()) == 1


async def test_failed_grant_revoke_keeps_the_complete_set(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    p = _provider(tmp_path)
    original, _, _ = await _rotate(p)
    before = p._tokens.load()
    token = await p.load_access_token(original)
    assert token
    replace = oauth.os.replace
    writes = []

    def track(src: str, dst: str, **kwargs: int) -> None:
        writes.append(dst)
        if len(writes) == 1:
            raise OSError("unavailable")
        replace(src, dst, **kwargs)

    monkeypatch.setattr(oauth.os, "replace", track)
    with pytest.raises(oauth.StoreUnreadableError):
        await p.revoke_token(token)
    assert p._tokens.load() == before
    await p.revoke_token(token)
    await p.revoke_token(token)
    assert not p._tokens.load()
    assert writes == ["tokens.json", "tokens.json"]
