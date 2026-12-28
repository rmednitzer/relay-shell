"""HTTP OAuth limits, response issuer, resource binding and optional session checks."""

from __future__ import annotations

import logging
import re
from collections import deque
from threading import Lock
from time import monotonic_ns
from typing import Any
from urllib.parse import unquote_plus, urlencode

from mcp.server.auth.handlers.metadata import MetadataHandler
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser, RequireAuthMiddleware
from mcp.server.auth.routes import AUTHORIZATION_PATH, build_metadata, cors_middleware
from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from mcp.server.mcpserver import MCPServer
from pydantic import AnyHttpUrl
from starlette.applications import Starlette
from starlette.datastructures import Headers, MutableHeaders
from starlette.exceptions import HTTPException
from starlette.formparsers import MultiPartException
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Match, Route
from starlette.types import ASGIApp, Message, Receive, Scope, Send

_OAUTH_PATHS = ("/register", "/authorize", "/token", "/revoke")
_SECOND = 1_000_000_000


class StoreUnreadableError(Exception):
    """OAuth state is damaged, unavailable, or could not be updated."""


class _StateErrors:
    """A failed token lookup or revoke must not look like a successful operation."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        try:
            await self.app(scope, receive, send)
        except StoreUnreadableError:
            if scope["type"] != "http":
                raise
            response = JSONResponse(
                {"error": "temporarily_unavailable"},
                status_code=503,
                headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
            )
            await response(scope, receive, send)


class OAuthRequestLimits:
    """Keep the last N admissions per SDK route on this server (ADR 0023)."""

    def __init__(self, limit: int) -> None:
        self._windows = {path: deque[int](maxlen=limit) for path in _OAUTH_PATHS}
        self._lock = Lock()

    def retry_after(self, path: str) -> int:
        """Admit and return zero, or return the whole seconds to wait."""
        with self._lock:
            now = monotonic_ns()
            window = self._windows[path]
            if len(window) == window.maxlen:
                remaining = window[0] + 60 * _SECOND - now
                if remaining > 0:
                    return (remaining + _SECOND - 1) // _SECOND
            # At capacity the oldest timestamp is now expired. A bounded
            # deque drops it on append, so even a full window needs no scan.
            window.append(now)
            return 0


class OAuthRateLimitMiddleware:
    """Check admission before the SDK or token resource guard can read a body."""

    def __init__(self, app: ASGIApp, *, limits: OAuthRequestLimits, routes: list[Route]) -> None:
        self.app = app
        self.limits = limits
        self.routes = routes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            for route in self.routes:
                if route.matches(scope)[0] is not Match.FULL:
                    continue
                if scope["method"] == "OPTIONS":
                    # Check names only. Bare OPTIONS reaches the handler and
                    # an Authorization header can trigger bearer verification
                    # before the SDK's CORS middleware handles a preflight.
                    headers = Headers(scope=scope)
                    if (
                        "origin" in headers
                        and "access-control-request-method" in headers
                        and "authorization" not in headers
                    ):
                        break
                delay = self.limits.retry_after(route.path)
                if delay:
                    await self._reject(scope, receive, send, route.path, delay)
                    return
                break
        await self.app(scope, receive, send)

    @staticmethod
    async def _reject(scope: Scope, receive: Receive, send: Send, path: str, delay: int) -> None:
        headers = {"Cache-Control": "no-store", "Pragma": "no-cache", "Retry-After": str(delay)}
        if path != "/authorize":  # The SDK permits CORS only on client-facing routes.
            headers["Access-Control-Allow-Origin"] = "*"
            headers["Access-Control-Expose-Headers"] = "Retry-After"
        response = JSONResponse({"error": "too_many_requests"}, status_code=429, headers=headers)
        await response(scope, receive, send)


def normalize_resource(value: str) -> str:
    url = AnyHttpUrl(value)
    if url.fragment is not None or url.username is not None or url.password is not None:
        raise ValueError("Resource must not contain credentials or a fragment")
    return str(url).removesuffix("/")


class TokenResourceMiddleware:
    """Validate what the SDK token handler parses but does not pass to providers.

    Preserve the SDK's authentication, PKCE, scope, CORS and body-limit wrappers.
    Only the token endpoint is inspected, using a bounded, replayable body.
    No credentials, submitted resource values or form bodies are logged.
    """

    def __init__(self, app: ASGIApp, *, resource_url: str) -> None:
        self.app = app
        self.resource = normalize_resource(resource_url)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if (
            scope["type"] != "http"
            or scope.get("path") != "/token"
            or scope.get("method") != "POST"
        ):
            await self.app(scope, receive, send)
            return
        chunks: list[bytes] = []
        size = 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            size += len(chunk)
            if size > 65536:
                await self._reject(scope, receive, send, "invalid_request", 413)
                return
            chunks.append(chunk)
            if not message.get("more_body", False):
                break
        body = b"".join(chunks)
        consumed = False

        async def replay() -> Message:
            nonlocal consumed
            if not consumed:
                consumed = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        request = Request(scope, replay)
        try:
            async with request.form(max_files=0, max_fields=32) as form:
                values = form.getlist("resource")
                if len(values) > 1 or (
                    values
                    and (
                        not isinstance(values[0], str)
                        or normalize_resource(values[0]) != self.resource
                    )
                ):
                    await self._reject(scope, receive, send, "invalid_target", 400)
                    return
        except (ValueError, HTTPException, MultiPartException):
            await self._reject(scope, receive, send, "invalid_request", 400)
            return
        consumed = False
        await self.app(scope, replay, send)

    @staticmethod
    async def _reject(scope: Scope, receive: Receive, send: Send, error: str, status: int) -> None:
        response = JSONResponse(
            {"error": error},
            status_code=status,
            headers={
                "Cache-Control": "no-store",
                "Pragma": "no-cache",
                "Access-Control-Allow-Origin": "*",
            },
        )
        await response(scope, receive, send)


def _install_response_issuer(app: Starlette, auth: AuthSettings) -> None:
    """Pair the RFC 9207 metadata flag with the SDK's success and error redirects."""

    def route(path: str) -> Route:
        matches = [r for r in app.routes if isinstance(r, Route) and r.path == path]
        if len(matches) != 1:
            raise RuntimeError("Unexpected SDK OAuth routes for authorization response issuer")
        return matches[0]

    discovery = route("/.well-known/oauth-authorization-server")
    authorize = route(AUTHORIZATION_PATH)
    # MCP 2.4 exposes the metadata field but no AuthSettings switch. Reuse
    # its builder, response encoding, cache headers and CORS policy.
    metadata = build_metadata(
        auth.issuer_url,
        auth.service_documentation_url,
        auth.client_registration_options or ClientRegistrationOptions(),
        auth.revocation_options or RevocationOptions(),
        supports_identity_assertion=auth.identity_assertion_enabled,
    )
    metadata.authorization_response_iss_parameter_supported = True
    discovery.app = cors_middleware(MetadataHandler(metadata).handle, ["GET", "OPTIONS"])

    # The provider and SDK both select a validated, fragment-free callback.
    # An SDK that starts supplying iss must not introduce a second value.
    original = authorize.app
    issuer_field = urlencode({"iss": str(metadata.issuer)})

    def identify(location: str) -> str:
        # Decode names only. Preserve the SDK's exact code, state and other fields.
        base, _, query = location.partition("?")
        fields = [
            field
            for field in query.split("&")
            if field and unquote_plus(field.partition("=")[0]) != "iss"
        ]
        fields.append(issuer_field)
        return base + "?" + "&".join(fields)

    async def with_issuer(scope: Scope, receive: Receive, send: Send) -> None:
        async def send_response(message: Message) -> None:
            if message["type"] == "http.response.start" and message["status"] in (302, 303):
                headers = MutableHeaders(scope=message)
                headers["location"] = identify(headers["location"])
            await send(message)

        await original(scope, receive, send_response)

    authorize.app = with_issuer


def _protect_session_logs(record: logging.LogRecord) -> bool:
    # SDK 2.4 logs both generated UUIDs and arbitrary unknown IDs. Preserve
    # severity and event type, including failed ownership checks and crashes.
    if str(record.msg).startswith("Rejected request with unknown or expired session ID"):
        record.msg, record.args = "Unknown or expired MCP session", ()
    else:
        text = record.getMessage()
        safe = re.sub(r"\b[0-9a-f]{32}\b", "[MCP session]", text)
        if safe != text:
            record.msg, record.args = safe, ()
    return True


def _restrict_sessions(app: Starlette) -> None:
    # Guard the SDK's MCP route inside bearer authentication, including
    # mounted apps. Leave discovery, OAuth, metrics and health routes alone.
    guards = [
        r.endpoint
        for r in app.routes
        if isinstance(r, Route) and isinstance(r.endpoint, RequireAuthMiddleware)
    ]
    if len(guards) != 1:
        raise RuntimeError("Unexpected SDK session authentication")
    guard = guards[0]
    transport: ASGIApp = guard.app

    async def dispatch(scope: Scope, receive: Receive, send: Send) -> None:
        user = scope.get("user")
        headers = Headers(scope=scope)
        if not isinstance(user, AuthenticatedUser) or not user.access_token.subject:
            response = JSONResponse({"error": "invalid_token"}, status_code=401)
        elif any(
            len(headers.getlist(key)) > 1
            for key in ("authorization", "mcp-session-id", "mcp-protocol-version")
        ):
            response = JSONResponse({"error": "ambiguous headers"}, status_code=400)
        elif scope["method"] not in ("POST", "DELETE"):
            # A standalone SSE GET would keep a session alive indefinitely.
            response = JSONResponse(
                {"error": "method not allowed"}, status_code=405, headers={"Allow": "POST, DELETE"}
            )
        else:
            await transport(scope, receive, send)
            return
        await response(scope, receive, send)

    guard.app = dispatch
    for name in ("mcp.server.streamable_http", "mcp.server.streamable_http_manager"):
        logging.getLogger(name).addFilter(_protect_session_logs)


class ResourceBoundMCPServer(MCPServer[Any]):
    """Apply the relay's OAuth checks to the SDK HTTP application."""

    oauth_limits: OAuthRequestLimits | None = None
    legacy_sessions: bool = False

    def streamable_http_app(self, **kwargs: Any) -> Starlette:
        auth = self.settings.auth
        stateful = not kwargs.setdefault("stateless_http", not self.legacy_sessions)
        if stateful:
            if not self.legacy_sessions or auth is None or kwargs.get("event_store") is not None:
                raise ValueError("http_legacy_sessions requires OAuth and no replay store")
            kwargs.update(max_sessions=32, session_idle_timeout=300, json_response=True)
        app = super().streamable_http_app(**kwargs)
        if stateful:
            _restrict_sessions(app)
        if auth is not None and auth.resource_server_url is not None:
            app.add_middleware(TokenResourceMiddleware, resource_url=str(auth.resource_server_url))
        if self.oauth_limits is not None:
            routes = [r for r in app.routes if isinstance(r, Route) and r.path in _OAUTH_PATHS]
            if sorted(r.path for r in routes) != sorted(_OAUTH_PATHS):
                raise RuntimeError("Unexpected SDK OAuth routes for request limiting")
            # Starlette runs the last middleware added first.
            app.add_middleware(OAuthRateLimitMiddleware, limits=self.oauth_limits, routes=routes)
        if auth is not None:
            _install_response_issuer(app, auth)
            app.add_middleware(_StateErrors)
        return app
