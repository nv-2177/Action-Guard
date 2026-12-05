"""Bearer-token authentication and sign-in.

``POST /auth/token`` issues short-lived tokens; every other API route (except ``/health`` and the static
``/ui``) needs ``Authorization: Bearer <token>``. The caller's identity and role come only from a verified
token, never from a request header the caller can set. Tokens live 15 minutes by default
(``ACTIONGUARD_TOKEN_TTL``, clamped to 1-60 minutes) and are sent in a header, never a cookie, so cross-site
request forgery has nothing to ride on.

Two sign-in grants:

* ``password``: the bootstrap admin (``ACTIONGUARD_ADMIN_USER``) with ``ACTIONGUARD_ADMIN_PASSWORD``. The
  admin may ask for any role (to act with less privilege); the default is Admin.
* ``demo``: only when demo sign-in is on (``ACTIONGUARD_DEMO_AUTH``; on by default outside production), for
  the role picked in the dashboard's role switcher. If ``ACTIONGUARD_DEMO_PASSCODE`` is set it must be sent.

Wrong credentials get 401 with a reason that does not say which part was wrong.
"""

from __future__ import annotations

import re
import time
from typing import Any

from core.constants import ADMIN_PASSWORD_ENV, DEMO_PASSCODE_ENV
from core.enums import Role, TokenGrant
from core.errors import AuthError, CredentialsRejectedError, InvalidRequestError, PermissionDeniedError
from core.logging import get_logger
from core.settings import get_settings
from domain import tokens
from domain.models import TokenRequest, new_id
from domain.tokens import Claims, password_matches
from services.secrets import hmac_key, secret
from storage.repositories.revoked_tokens import RevokedTokenRepository

__all__ = ["Claims", "authenticate", "bearer_token", "is_revoked", "issue_token", "password_matches", "revoke_token",
           "sign_in", "sign_out", "token_key", "token_ttl", "verify_token"]

BEARER_RE = re.compile(r"^Bearer ([A-Za-z0-9_.-]+)$")
BAD_CREDENTIALS = "Invalid credentials."
_revoked = RevokedTokenRepository()
_log = get_logger("auth")


def token_ttl() -> int:
    """Return the token lifetime.

    Returns:
        Seconds (``ACTIONGUARD_TOKEN_TTL``, clamped to 60-3600).
    """
    return get_settings().token_ttl_s


def token_key() -> bytes:
    """Return the token-signing key, derived from the server's HMAC key.

    Returns:
        The key.
    """
    return tokens.derive_token_key(hmac_key())


def issue_token(sub: str, role: Role, ttl: int | None = None, now: float | None = None) -> tuple[str, Claims]:
    """Sign a token for a user acting as a role.

    Args:
        sub: The user id.
        role: The role.
        ttl: Lifetime in seconds; the configured one when None.
        now: The issue time; the current time when None.

    Returns:
        The token and its claims.

    Raises:
        AuthError: The user id is not a valid subject.
    """
    tokens.check_subject(sub)
    issued_at = int(time.time() if now is None else now)
    claims = Claims(sub=sub, role=role, iat=issued_at, exp=issued_at + (ttl or token_ttl()), jti=new_id("jti_"))
    return tokens.encode(token_key(), claims), claims


def revoke_token(jti: str, exp: float) -> None:
    """Record a token as revoked until after it expires.

    Args:
        jti: The token id.
        exp: Its expiry time.
    """
    _revoked.revoke(jti, exp)


def is_revoked(jti: str) -> bool:
    """Tell whether a token was revoked.

    Args:
        jti: The token id.

    Returns:
        True if revoked.
    """
    return _revoked.is_revoked(jti)


def verify_token(token: str, now: float | None = None) -> Claims:
    """Verify a bearer token: signature, claims, expiry, subject and revocation.

    Args:
        token: The bearer token.
        now: The current time; the clock when None.

    Returns:
        The verified claims.

    Raises:
        AuthError: With the client-facing reason.
    """
    claims = tokens.decode(token_key(), token, time.time() if now is None else now)
    if is_revoked(claims.jti):
        raise AuthError("Token has been revoked; request a new one from POST /auth/token.")
    return claims


def bearer_token(header: str | None) -> str:
    """Extract the token from an ``Authorization`` header value.

    Args:
        header: The header value.

    Returns:
        The token.

    Raises:
        AuthError: Missing, or not a Bearer token.
    """
    if not header:
        raise AuthError("Missing Authorization header: send 'Authorization: Bearer <token>' "
                        "(get a token from POST /auth/token).")
    match = BEARER_RE.match(header.strip())
    if not match:
        raise AuthError("Malformed Authorization header: expected 'Bearer <token>'.")
    return match.group(1)


def authenticate(header: str | None, now: float | None = None) -> Claims:
    """Verify an ``Authorization`` header value.

    Args:
        header: The header value.
        now: The current time; the clock when None.

    Returns:
        The verified claims.

    Raises:
        AuthError: With the reason.
    """
    return verify_token(bearer_token(header), now)


def _password_grant(body: TokenRequest) -> Role:
    expected = secret(ADMIN_PASSWORD_ENV)
    if not expected:
        raise CredentialsRejectedError("Password sign-in is disabled: ACTIONGUARD_ADMIN_PASSWORD is not configured.")
    is_admin = password_matches(body.user_id, get_settings().admin_user)
    if not (password_matches(body.password or "", expected) and is_admin):
        raise CredentialsRejectedError(BAD_CREDENTIALS)
    return body.role or Role.ADMIN


def _demo_grant(body: TokenRequest) -> Role:
    if not get_settings().demo_auth_enabled:
        raise PermissionDeniedError("Demo sign-in is disabled on this server (ACTIONGUARD_DEMO_AUTH); "
                                    "use grant 'password'.")
    passcode = secret(DEMO_PASSCODE_ENV)
    if passcode and not password_matches(body.password or "", passcode):
        raise CredentialsRejectedError("Demo sign-in needs the server's demo passcode." if not body.password
                                       else BAD_CREDENTIALS)
    if body.role is None:
        raise InvalidRequestError("Demo sign-in needs a role.")
    return body.role


def sign_in(body: TokenRequest) -> dict[str, Any]:
    """Exchange credentials for a bearer token.

    Args:
        body: The grant, user id, role and password.

    Returns:
        ``{access_token, token_type, expires_in, expires_at, sub, role, reason}``.

    Raises:
        CredentialsRejectedError: Wrong or unconfigured credentials (401).
        PermissionDeniedError: Demo sign-in is off (403).
        InvalidRequestError: No role for a demo sign-in, or an invalid user id (422).
    """
    role = _password_grant(body) if body.grant == TokenGrant.PASSWORD else _demo_grant(body)
    try:
        token, claims = issue_token(body.user_id, role)
    except AuthError as e:
        raise InvalidRequestError(str(e)) from None
    _log.info("token issued", extra={"fields": {"sub": claims.sub, "role": role.value, "grant": body.grant.value,
                                                "jti": claims.jti}})
    lifetime = claims.exp - claims.iat
    return {"access_token": token, "token_type": "Bearer", "expires_in": lifetime, "expires_at": claims.exp,
            "sub": claims.sub, "role": role.value,
            "reason": f"Token for {claims.sub} as {role.value} ({body.grant.value} sign-in), valid for {lifetime} s"}


def sign_out(claims: Claims) -> dict[str, Any]:
    """Revoke the caller's current token by its ``jti``.

    Args:
        claims: The verified claims of the token to revoke.

    Returns:
        ``{revoked, jti, reason}``.
    """
    revoke_token(claims.jti, float(claims.exp))
    _log.info("token revoked", extra={"fields": {"sub": claims.sub, "jti": claims.jti}})
    return {"revoked": True, "jti": claims.jti, "reason": f"Token {claims.jti} revoked for {claims.sub}."}
