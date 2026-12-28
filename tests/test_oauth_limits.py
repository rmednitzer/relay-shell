"""Optional OAuth admission limits at the SDK boundary (ADR 0023)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx
import pytest
from mcp.server.mcpserver import MCPServer
from pydantic import ValidationError
from starlette.applications import Starlette

from relay_shell.auth import resource
from relay_shell.config import Settings
from relay_shell.notices import config_warnings
from relay_shell.server import build_server

SETTING = "RELAY_SHELL_AUTH_REQUESTS_PER_MINUTE"
ISSUER = "http://127.0.0.1:8080"
PREFLIGHT = {"Origin": "https://client.example", "Access-Control-Request-Method": "POST"}


def _settings(tmp_path: Path, limit: int = 1) -> Settings:
    return Settings(
        transport="http",
        auth_enabled=True,
        auth_issuer=ISSUER,
        auth_requests_per_minute=limit,
        auth_state_dir=str(tmp_path / "oauth"),
        audit_path=str(tmp_path / "audit.jsonl"),
        ssh_config=str(tmp_path / "none"),
    )


def test_limit_configuration_and_warning(clean_env: None, monkeypatch: pytest.MonkeyPatch) -> None:
    assert Settings().auth_requests_per_minute == 0
    for bad in ("-1", "1.5", "60001"):
        monkeypatch.setenv(SETTING, bad)
        with pytest.raises(ValidationError):
            Settings()
    for value in (0, 1, 60_000):
        monkeypatch.setenv(SETTING, str(value))
        cfg = Settings(transport="http", auth_enabled=True)
        assert cfg.auth_requests_per_minute == value
        assert any(SETTING in w for w in config_warnings(cfg)) == (value == 0)
        assert not any(SETTING in w for w in config_warnings(Settings()))


def test_rolling_window_rounds_up_and_refusals_do_not_extend_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = 0
    monkeypatch.setattr(resource, "monotonic_ns", lambda: now)
    budget = resource.OAuthRequestLimits(2)
    assert budget.retry_after("/token") == 0
    now = 2_000_000_000
    assert budget.retry_after("/token") == 0
    assert budget.retry_after("/token") == 58
    now = 59_999_999_999
    assert budget.retry_after("/token") == 1
    now += 1
    assert budget.retry_after("/token") == 0
    assert budget.retry_after("/token") == 2
    now = 62_000_000_000
    assert budget.retry_after("/token") == 0
    assert budget.retry_after("/token") == 58


def test_concurrent_requests_share_one_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(resource, "monotonic_ns", lambda: 10)
    budget = resource.OAuthRequestLimits(5)
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(budget.retry_after, ["/register"] * 32))
    assert sorted(results) == [0] * 5 + [60] * 27


@pytest.mark.parametrize("prefix", ["", "/mounted"])
async def test_independent_route_limits_on_sdk_app(tmp_path: Path, prefix: str) -> None:
    app = build_server(_settings(tmp_path)).streamable_http_app(stateless_http=True)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, root_path=prefix), base_url=ISSUER + prefix
        ) as client,
    ):
        for path, first_status in (("/register", 400), ("/token", 401), ("/revoke", 401)):
            assert (await client.get(path)).status_code == 405
            assert (await client.options(path, headers=PREFLIGHT)).status_code == 200
            assert (await client.post(path)).status_code == first_status
            refused = await client.post(path, headers={"X-Forwarded-For": "192.0.2.1"})
            assert refused.status_code == 429
            assert refused.json() == {"error": "too_many_requests"}
            assert 1 <= int(refused.headers["retry-after"]) <= 60
            assert refused.headers["cache-control"] == "no-store"
            assert refused.headers["access-control-allow-origin"] == "*"
            assert refused.headers["access-control-expose-headers"] == "Retry-After"
            assert (await client.options(path, headers=PREFLIGHT)).status_code == 200
            # A bare OPTIONS reaches the SDK handler. Only preflights are free.
            assert (await client.options(path)).status_code == 429
            headers = {**PREFLIGHT, "Authorization": "invalid"}
            assert (await client.options(path, headers=headers)).status_code == 429
        assert (await client.get("/authorize")).status_code == 400
        denied = await client.post("/authorize", params={"state": "opaque"})
        assert denied.status_code == 429 and "location" not in denied.headers
        assert "opaque" not in denied.text and "access-control-allow-origin" not in denied.headers
        assert (await client.head("/authorize")).status_code == 429
        for _ in range(2):
            assert (await client.get("/.well-known/oauth-authorization-server")).status_code == 200
            assert (await client.get("/healthz")).status_code == 200
            assert (await client.post("/mcp")).status_code == 401


async def test_denial_precedes_token_body_reads_even_after_app_rebuild(tmp_path: Path) -> None:
    server = build_server(_settings(tmp_path))
    first = server.streamable_http_app()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=first), base_url=ISSUER
    ) as client:
        assert (await client.post("/token", content=b"x" * 65537)).status_code == 413

    async def unreadable():
        pytest.fail("A rejected request must not be read")
        yield b""

    rebuilt = server.streamable_http_app()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=rebuilt), base_url=ISSUER) as c:
        assert (await c.post("/token", content=unreadable())).status_code == 429


async def test_disabled_limiter_leaves_oauth_unchanged(tmp_path: Path) -> None:
    app = build_server(_settings(tmp_path, 0)).streamable_http_app()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ISSUER) as client:
        for _ in range(3):
            assert (await client.post("/register")).status_code == 400


@pytest.mark.parametrize(("transport", "enabled"), [("http", False), ("stdio", True)])
def test_no_limiter_without_http_oauth(tmp_path: Path, transport: str, enabled: bool) -> None:
    cfg = _settings(tmp_path).model_copy(update={"transport": transport, "auth_enabled": enabled})
    app = build_server(cfg).streamable_http_app()
    assert all(m.cls is not resource.OAuthRateLimitMiddleware for m in app.user_middleware)


@pytest.mark.parametrize("limit", [0, 1])
def test_missing_sdk_routes_prevent_startup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, limit: int
) -> None:
    def missing_routes(_server: object, *, stateless_http: bool) -> Starlette:
        assert stateless_http is True
        return Starlette()

    monkeypatch.setattr(MCPServer, "streamable_http_app", missing_routes)
    with pytest.raises(RuntimeError, match="OAuth routes"):
        build_server(_settings(tmp_path, limit)).streamable_http_app()


def test_missing_sdk_session_guard_prevents_startup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unguarded(_server: object, *, stateless_http: bool, **options: object) -> Starlette:
        assert stateless_http is False
        assert options == {"max_sessions": 32, "session_idle_timeout": 300, "json_response": True}
        return Starlette()

    monkeypatch.setattr(MCPServer, "streamable_http_app", unguarded)
    config = _settings(tmp_path).model_copy(update={"http_legacy_sessions": True})
    with pytest.raises(RuntimeError, match="session authentication"):
        build_server(config).streamable_http_app()
