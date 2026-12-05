"""The ActionGuard error model: domain exceptions and the one JSON error shape they become.

Services raise these exceptions; ``routes.errors`` maps every one of them to an HTTP response with the same
body, ``{"detail": <what went wrong>, "reason": <one human-readable sentence>}`` (Rule 7: every answer has a
reason). No layer below ``routes`` builds HTTP responses itself.
"""

from __future__ import annotations

from http import HTTPStatus
from typing import Any

from core.constants import BEARER_REALM, MAX_FIELD_ERRORS, WWW_AUTHENTICATE

GENERIC_REASON = "Request failed."


def error_body(detail: object, reason: str | None = None) -> dict[str, Any]:
    """Build the one error shape.

    Args:
        detail: What went wrong: a sentence, or structured validation errors.
        reason: A plain sentence; defaults to ``detail`` when that is text.

    Returns:
        ``{"detail": detail, "reason": reason}``.
    """
    return {"detail": detail, "reason": reason or (detail if isinstance(detail, str) else GENERIC_REASON)}


def validation_reason(errors: list[dict[str, Any]]) -> str:
    """Summarise request-validation errors as one sentence.

    Args:
        errors: Pydantic-style error dicts with ``loc`` and ``msg``.

    Returns:
        ``"Invalid request: <field>: <message>; ..."`` for the first few errors.
    """
    parts = [f"{'.'.join(str(p) for p in e.get('loc', ())[1:]) or 'body'}: {e.get('msg', 'invalid')}"
             for e in errors[:MAX_FIELD_ERRORS]]
    more = f" (+{len(errors) - MAX_FIELD_ERRORS} more)" if len(errors) > MAX_FIELD_ERRORS else ""
    return f"Invalid request: {'; '.join(parts)}{more}"


class ActionGuardError(Exception):
    """Base class for every error a client can see; carries its HTTP status and extra headers."""

    status: HTTPStatus = HTTPStatus.BAD_REQUEST

    def __init__(self, detail: str, headers: dict[str, str] | None = None) -> None:
        """Create the error.

        Args:
            detail: The client-facing sentence (also used as the reason).
            headers: Extra response headers, e.g. ``WWW-Authenticate``.
        """
        super().__init__(detail)
        self.detail = detail
        self.headers = headers or {}


class InvalidRequestError(ActionGuardError):
    """The request is well-formed JSON but asks for something invalid (422)."""

    status = HTTPStatus.UNPROCESSABLE_ENTITY


class NotAuthenticatedError(ActionGuardError):
    """No valid credentials (401, with a Bearer challenge)."""

    status = HTTPStatus.UNAUTHORIZED

    def __init__(self, detail: str) -> None:
        """Create the error with the Bearer challenge header.

        Args:
            detail: Why authentication failed.
        """
        super().__init__(detail, {WWW_AUTHENTICATE: BEARER_REALM})


class CredentialsRejectedError(ActionGuardError):
    """Wrong credentials at sign-in (401, no challenge header)."""

    status = HTTPStatus.UNAUTHORIZED


class PermissionDeniedError(ActionGuardError):
    """The caller's role may not do this (403)."""

    status = HTTPStatus.FORBIDDEN


class NotFoundError(ActionGuardError):
    """The named resource does not exist (404)."""

    status = HTTPStatus.NOT_FOUND


class ConflictError(ActionGuardError):
    """The resource is in a state that forbids the request (409)."""

    status = HTTPStatus.CONFLICT


class ServiceUnavailableError(ActionGuardError):
    """A required server-side dependency is misconfigured or down (503)."""

    status = HTTPStatus.SERVICE_UNAVAILABLE


class AuthError(Exception):
    """A missing, malformed, forged, expired or wrong-role token; ``str(e)`` is the client-facing reason."""


class SecretConfigError(RuntimeError):
    """The HMAC secret is missing in production or shorter than the minimum length."""


class TeammateFailure(Exception):  # noqa: N818 - a long-standing public name in the teammate contract
    """A teammate module raised, timed out, or broke its return-type contract."""
