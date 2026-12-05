"""Bearer-token format and checks (pure: the key and the clock are passed in).

Format ``agt1.<payload>.<signature>``, both parts base64url without padding:

* payload: canonical JSON ``{"sub", "role", "iat", "exp", "jti"}``;
* signature: ``HMAC-SHA256(token_key, "agt1." + payload)``, where ``token_key`` is derived from the server's
  HMAC key with a fixed label, so a token signature can never be replayed as an intent-anchor or ledger
  signature (domain separation).

Verification checks, in order: shape, signature (constant-time), JSON and claim types, expiry, issue time and
subject; each failure raises ``AuthError`` with the reason the client gets in its 401.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
from dataclasses import dataclass
from typing import Any

from core.constants import MAX_TOKEN_TTL_S, TOKEN_PREFIX
from core.enums import Role
from core.errors import AuthError

TOKEN_PARTS = 3
TOKEN_KEY_LABEL = b"actionguard/bearer-token/v1"
CLOCK_SKEW_S = 60                 # an iat this far in the future is still accepted
MAX_TOKEN_CHARS = 1024
CLAIMS = ("sub", "role", "iat", "exp", "jti")
TEXT_CLAIMS = ("sub", "role", "jti")
TIME_CLAIMS = ("iat", "exp")
ROLE_PREVIEW_CHARS = 32
SUBJECT_PREVIEW_CHARS = 40
SUBJECT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@:-]{0,127}$")


@dataclass(frozen=True)
class Claims:
    """The verified identity of one request."""

    sub: str
    role: Role
    iat: int
    exp: int
    jti: str


def derive_token_key(hmac_key: bytes) -> bytes:
    """Derive the token-signing key from the server's HMAC key.

    Args:
        hmac_key: The server key.

    Returns:
        The token key.
    """
    return hmac.new(hmac_key, TOKEN_KEY_LABEL, hashlib.sha256).digest()


def b64encode(raw: bytes) -> str:
    """Encode bytes as unpadded base64url.

    Args:
        raw: The bytes.

    Returns:
        ASCII text.
    """
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def sign(token_key: bytes, signing_input: str) -> str:
    """Sign ``"agt1.<payload>"``.

    Args:
        token_key: The derived token key.
        signing_input: The text to sign.

    Returns:
        The base64url HMAC-SHA256 signature.
    """
    return b64encode(hmac.new(token_key, signing_input.encode("ascii"), hashlib.sha256).digest())


def check_subject(sub: str) -> None:
    """Check a user id is a valid token subject.

    Args:
        sub: The user id.

    Raises:
        AuthError: The id has invalid characters or length.
    """
    if not SUBJECT_RE.match(sub):
        raise AuthError(f"Invalid user id {sub[:SUBJECT_PREVIEW_CHARS]!r}: use 1-128 letters, digits, '_', '.', "
                        "'@', ':' or '-'.")


def encode(token_key: bytes, claims: Claims) -> str:
    """Serialise and sign claims.

    Args:
        token_key: The derived token key.
        claims: The claims.

    Returns:
        The bearer token.
    """
    payload = json.dumps({"sub": claims.sub, "role": claims.role.value, "iat": claims.iat, "exp": claims.exp,
                          "jti": claims.jti}, separators=(",", ":"), sort_keys=True)
    signing_input = f"{TOKEN_PREFIX}.{b64encode(payload.encode())}"
    return f"{signing_input}.{sign(token_key, signing_input)}"


def _payload(token_key: bytes, token: str) -> dict[str, Any]:
    """The payload of a well-formed token with a valid signature (AuthError otherwise)."""
    if len(token) > MAX_TOKEN_CHARS:
        raise AuthError("Invalid token: too long.")
    parts = token.split(".")
    if len(parts) != TOKEN_PARTS or parts[0] != TOKEN_PREFIX:
        raise AuthError(f"Invalid token: expected {TOKEN_PREFIX}.<payload>.<signature>.")
    if not hmac.compare_digest(sign(token_key, f"{parts[0]}.{parts[1]}"), parts[2]):
        raise AuthError("Invalid token: signature check failed (forged, altered or signed with another key).")
    try:
        data = json.loads(_b64decode(parts[1]))
    except (binascii.Error, UnicodeDecodeError, ValueError):
        raise AuthError("Invalid token: unreadable payload.") from None
    if not isinstance(data, dict) or sorted(data) != sorted(CLAIMS):
        raise AuthError(f"Invalid token: claims must be exactly {list(CLAIMS)}.")
    return data


def _claims(data: dict[str, Any]) -> Claims:
    """Typed claims from a verified payload (AuthError for a wrong type or an unknown role)."""
    has_text = all(isinstance(data[name], str) for name in TEXT_CLAIMS)
    has_times = all(type(data[name]) is int for name in TIME_CLAIMS)
    if not (has_text and has_times):
        raise AuthError("Invalid token: claim types are wrong.")
    try:
        role = Role(data["role"])
    except ValueError:
        raise AuthError(f"Invalid token: unknown role '{data['role'][:ROLE_PREVIEW_CHARS]}'.") from None
    return Claims(sub=data["sub"], role=role, iat=data["iat"], exp=data["exp"], jti=data["jti"])


def decode(token_key: bytes, token: str, now: float) -> Claims:
    """Verify a token's signature, claims, expiry and subject (not revocation).

    Args:
        token_key: The derived token key.
        token: The bearer token.
        now: The current time.

    Returns:
        The verified claims.

    Raises:
        AuthError: With the client-facing reason.
    """
    claims = _claims(_payload(token_key, token))
    if now >= claims.exp:
        raise AuthError(f"Token expired {int(now - claims.exp)} s ago; request a new one from POST /auth/token.")
    if claims.iat > now + CLOCK_SKEW_S or claims.exp - claims.iat > MAX_TOKEN_TTL_S:
        raise AuthError("Invalid token: issue time or lifetime out of range.")
    if not SUBJECT_RE.match(claims.sub):
        raise AuthError("Invalid token: malformed subject.")
    return claims


def password_matches(given: str, expected: str) -> bool:
    """Compare passwords in constant time (hashing first, so lengths leak nothing either).

    Args:
        given: What the caller sent.
        expected: The configured value.

    Returns:
        True when they are equal.
    """
    return hmac.compare_digest(hashlib.sha256(given.encode()).digest(), hashlib.sha256(expected.encode()).digest())
