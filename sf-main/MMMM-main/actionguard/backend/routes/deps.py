"""Shared request dependencies: the authenticated caller and strict id parameters.

The caller comes only from the bearer token that ``routes.middleware.SecurityMiddleware`` verified (its claims
are in ``request.state.claims``). No header the client sets can name a user or a role.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import Depends, Path, Query, Request

from core.constants import ID_PATTERN, MAX_ID
from core.errors import NotAuthenticatedError
from domain.caller import Caller
from domain.tokens import Claims

__all__ = ["CurrentCaller", "PathId", "QueryId", "get_caller", "request_claims"]

NOT_AUTHENTICATED = "Not authenticated: send 'Authorization: Bearer <token>'."

# Ids in paths and query strings follow the same strict pattern as ids in request bodies.
PathId = Annotated[str, Path(min_length=1, max_length=MAX_ID, pattern=ID_PATTERN)]
QueryId = Annotated[str | None, Query(min_length=1, max_length=MAX_ID, pattern=ID_PATTERN)]


def request_claims(request: Request) -> Claims | None:
    """Return the claims the security middleware verified for this request.

    Args:
        request: The request.

    Returns:
        The claims, or None.
    """
    claims = getattr(request.state, "claims", None)
    return claims if isinstance(claims, Claims) else None


def get_caller(request: Request) -> Caller:
    """FastAPI dependency: the caller from the verified bearer token.

    Args:
        request: The request.

    Returns:
        The caller.

    Raises:
        NotAuthenticatedError: The middleware verified no token (401 with a Bearer challenge).
    """
    claims = request_claims(request)
    if claims is None:
        raise NotAuthenticatedError(NOT_AUTHENTICATED)
    return Caller(claims.sub, claims.role)


CurrentCaller = Annotated[Caller, Depends(get_caller)]
