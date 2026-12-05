"""HTTP hardening and authentication: one pure-ASGI middleware (no per-request thread hop).

Applied to every request in this order:

1. **Body size limit**: request bodies over ``ACTIONGUARD_MAX_BODY`` bytes (default 64 KB) get 413, whether
   or not a Content-Length header is sent.
2. **Rate limit**: a per-IP sliding window on the state-changing routes (``/tool-call``, ``/demo/*``,
   ``/approvals/*``, ``/recover/*``) and on ``/auth/token`` (password guessing): over the limit returns 429
   with ``Retry-After`` and a reason.
3. **Authentication**: every route except ``/health``, ``/auth/token`` and the static ``/ui`` needs
   ``Authorization: Bearer <token>`` (signature, expiry, role, revocation). The verified claims go into
   ``scope["state"]["claims"]``, the only place routes take the caller's identity from. A missing or invalid
   token gets 401 with ``WWW-Authenticate: Bearer`` and the reason.
4. **Response headers**: CSP without ``unsafe-inline``, nosniff, frame denial, no referrer, a locked-down
   Permissions-Policy, COOP/CORP, HSTS behind HTTPS, and Cache-Control (API: no-store; versioned UI
   assets: one year, immutable).

Every rejection is ``core.errors.error_body``: ``{"detail": ..., "reason": ...}`` (Rule 7).
"""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable, MutableMapping
from dataclasses import dataclass, field
from http import HTTPStatus
from typing import Any

from core.constants import BEARER_REALM
from core.errors import AuthError, SecretConfigError, error_body
from core.settings import get_settings
from routes.rate_limit import SlidingWindowLimiter
from services import auth

__all__ = ["SecurityMiddleware", "cache_control", "client_ip", "needs_token"]

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]
Headers = list[tuple[bytes, bytes]]

CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; "
       "connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
SECURITY_HEADERS: Headers = [
    (b"content-security-policy", CSP.encode()),
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()"),
    (b"cross-origin-opener-policy", b"same-origin"),
    (b"cross-origin-resource-policy", b"same-origin"),
]
HSTS = (b"strict-transport-security", b"max-age=31536000; includeSubDomains")
RATE_LIMITED_PREFIXES = ("/tool-call", "/demo/", "/approvals/", "/recover/", "/auth/")
OPEN_PATHS = ("/health", "/auth/token")          # no bearer token needed
UI_PREFIX = "/ui"
ASSET_SUFFIXES = (".css", ".js", ".svg", ".woff2")
BODY_METHODS = ("POST", "PUT", "PATCH")
ASSET_CACHE = b"public, max-age=31536000, immutable"
BEARER_CHALLENGE = (b"www-authenticate", BEARER_REALM.encode())


@dataclass(frozen=True)
class Rejection:
    """An early response: status, reason and any extra headers."""

    status: int
    detail: str
    headers: Headers = field(default_factory=list)


def _header(scope: Scope, name: bytes) -> str | None:
    for key, value in scope.get("headers") or []:
        if key == name:
            return bytes(value).decode("latin-1")
    return None


def client_ip(scope: Scope) -> str:
    """Return the caller's IP.

    Behind a trusted proxy (``ACTIONGUARD_TRUST_PROXY=1``, Cloud Run) it is the rightmost proxy-appended
    X-Forwarded-For hop, else the socket peer.

    Args:
        scope: The ASGI scope.

    Returns:
        The IP, or ``unknown``.
    """
    forwarded = _header(scope, b"x-forwarded-for") if get_settings().http.trust_proxy else None
    if forwarded:
        return forwarded.split(",")[-1].strip()
    client = scope.get("client")
    return str(client[0]) if client else "unknown"


async def _reject(send: Send, rejection: Rejection) -> None:
    body = json.dumps(error_body(rejection.detail)).encode()
    headers = [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()),
               (b"cache-control", b"no-store"), *SECURITY_HEADERS, *rejection.headers]
    await send({"type": "http.response.start", "status": rejection.status, "headers": headers})
    await send({"type": "http.response.body", "body": body})


def cache_control(path: str, query: str) -> bytes:
    """Choose the cache policy: versioned UI assets for a year, the UI page revalidated, the API never stored.

    Args:
        path: The request path.
        query: The query string.

    Returns:
        The Cache-Control value.
    """
    if path.startswith(UI_PREFIX):
        return ASSET_CACHE if path.endswith(ASSET_SUFFIXES) and "v=" in query else b"no-cache"
    return b"no-store"


def needs_token(path: str) -> bool:
    """Tell whether a path needs a bearer token (all but the health check, sign-in and the dashboard).

    Args:
        path: The request path.

    Returns:
        True if it does.
    """
    return not (path in OPEN_PATHS or path == UI_PREFIX or path.startswith(UI_PREFIX + "/"))


def authenticate(scope: Scope) -> Rejection | None:
    """Verify the bearer token and store its claims in ``scope["state"]``; reject (401/503) if that fails."""
    if not needs_token(scope["path"]):
        return None
    try:
        claims = auth.authenticate(_header(scope, b"authorization"))
    except AuthError as e:
        return Rejection(HTTPStatus.UNAUTHORIZED, str(e), [BEARER_CHALLENGE])
    except SecretConfigError as e:
        return Rejection(HTTPStatus.SERVICE_UNAVAILABLE, f"Authentication unavailable: {e}")
    scope.setdefault("state", {})["claims"] = claims
    return None


async def read_body(receive: Receive, max_body: int) -> tuple[bytes | None, Rejection | None]:
    """Read the whole (small) body, bounded by ``max_body``; (None, None) if the client disconnected."""
    chunks, size, has_more = [], 0, True
    while has_more:
        message = await receive()
        if message["type"] == "http.disconnect":
            return None, None
        chunk = message.get("body", b"")
        size += len(chunk)
        if size > max_body:
            return None, Rejection(HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                                   f"Request body exceeds the limit of {max_body} bytes.")
        chunks.append(chunk)
        has_more = message.get("more_body", False)
    return b"".join(chunks), None


def replaying(body: bytes, receive: Receive) -> Receive:
    """A receive() that first returns the buffered body, then defers to the real one (disconnects)."""
    is_sent = False

    async def replay() -> Message:
        nonlocal is_sent
        if is_sent:
            return await receive()
        is_sent = True
        return {"type": "http.request", "body": body, "more_body": False}

    return replay


def with_security_headers(scope: Scope, send: Send) -> Send:
    """Wrap send() so every response gets the security headers and the cache policy for its path."""
    is_https = scope.get("scheme") == "https" or _header(scope, b"x-forwarded-proto") == "https"
    cache = cache_control(scope["path"], scope.get("query_string", b"").decode("latin-1"))

    async def send_with_headers(message: Message) -> None:
        if message["type"] == "http.response.start":
            headers = [(key, value) for key, value in message.get("headers", []) if key.lower() != b"cache-control"]
            headers += [*SECURITY_HEADERS, (b"cache-control", cache), *([HSTS] if is_https else [])]
            message["headers"] = headers
        await send(message)

    return send_with_headers


class SecurityMiddleware:
    """Body limit, rate limit, bearer authentication and security headers (see the module docstring)."""

    def __init__(self, app: ASGIApp, limiter: SlidingWindowLimiter, max_body: int) -> None:
        """Wrap an app.

        Args:
            app: The ASGI app.
            limiter: The shared rate limiter (tests and operators can reset it).
            max_body: The largest request body accepted, in bytes.
        """
        self.app, self.limiter, self.max_body = app, limiter, max_body

    def check_declared_size(self, scope: Scope) -> Rejection | None:
        """Reject (413) straight away when Content-Length already says the body is too big.

        Args:
            scope: The ASGI scope.

        Returns:
            The rejection, or None.
        """
        declared = _header(scope, b"content-length")
        if declared and declared.isdigit() and int(declared) > self.max_body:
            return Rejection(HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                             f"Request body is {declared} bytes; the limit is {self.max_body} bytes.")
        return None

    def check_rate_limit(self, scope: Scope) -> Rejection | None:
        """Reject (429 with Retry-After) when this client is over the limit on a rate-limited route.

        Args:
            scope: The ASGI scope.

        Returns:
            The rejection, or None.
        """
        path = scope["path"]
        if scope["method"] == "GET" or not path.startswith(RATE_LIMITED_PREFIXES):
            return None
        is_allowed, retry = self.limiter.hit(client_ip(scope))
        if is_allowed:
            return None
        wait = max(1, round(retry))
        return Rejection(HTTPStatus.TOO_MANY_REQUESTS,
                         f"Rate limit: at most {self.limiter.limit} requests per {self.limiter.window_s:.0f} s "
                         f"per client on {path}; retry in {wait} s.", [(b"retry-after", str(wait).encode())])

    async def _buffer_body(self, scope: Scope, receive: Receive, send: Send) -> Receive | None:
        """Read a POST/PUT/PATCH body within the limit; None when the request already got its answer."""
        too_big = self.check_declared_size(scope)
        body, too_big = (None, too_big) if too_big else await read_body(receive, self.max_body)
        if body is not None:
            return replaying(body, receive)
        if too_big:
            await _reject(send, too_big)
        return None

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Handle one ASGI connection: limits and authentication first, then the app with security headers.

        Args:
            scope: The ASGI scope.
            receive: The ASGI receive channel.
            send: The ASGI send channel.
        """
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        if scope["method"] in BODY_METHODS:
            buffered = await self._buffer_body(scope, receive, send)
            if buffered is None:
                return
            receive = buffered
        rejection = self.check_rate_limit(scope) or authenticate(scope)
        if rejection:
            await _reject(send, rejection)
            return
        await self.app(scope, receive, with_security_headers(scope, send))
