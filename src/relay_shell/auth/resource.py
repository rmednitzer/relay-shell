"""HTTP OAuth request limits and exact resource binding for token requests."""

from __future__ import annotations

from collections import deque
from threading import Lock
from time import monotonic_ns
from typing import Any

from mcp.server.mcpserver import MCPServer
from pydantic import AnyHttpUrl
from starlette.applications import Starlette
from starlette.datastructures import Headers
from starlette.exceptions import HTTPException
from starlette.formparsers import MultiPartException
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Match, Route
from starlette.types import ASGIApp, Message, Receive, Scope, Send

_OAUTH_PATHS = ("/register", "/authorize", "/token", "/revoke")
_SECOND = 1_000_000_000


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


class ResourceBoundMCPServer(MCPServer[Any]):
    """Apply the relay's OAuth checks to the SDK HTTP application."""

    oauth_limits: OAuthRequestLimits | None = None

    def streamable_http_app(self, **kwargs: Any) -> Starlette:
        app = super().streamable_http_app(**kwargs)
        auth = self.settings.auth
        if auth is not None and auth.resource_server_url is not None:
            app.add_middleware(TokenResourceMiddleware, resource_url=str(auth.resource_server_url))
        if self.oauth_limits is not None:
            routes = [r for r in app.routes if isinstance(r, Route) and r.path in _OAUTH_PATHS]
            if sorted(r.path for r in routes) != sorted(_OAUTH_PATHS):
                raise RuntimeError("Unexpected SDK OAuth routes for request limiting")
            # Starlette runs the last middleware added first.
            app.add_middleware(OAuthRateLimitMiddleware, limits=self.oauth_limits, routes=routes)
        return app
