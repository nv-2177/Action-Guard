"""Sign-in: ``POST /auth/token`` issues the short-lived bearer tokens every other route requires.

Two grants:

* ``password``: the bootstrap admin (``ACTIONGUARD_ADMIN_USER``, default ``admin``) with
  ``ACTIONGUARD_ADMIN_PASSWORD`` (environment or Secret Manager ``actionguard-admin-password``). The admin
  may ask for any role (to act with less privilege); the default is Admin.
* ``demo``: only when demo sign-in is on (``ACTIONGUARD_DEMO_AUTH``; on by default outside production). The
  dashboard uses it to get a token for the role picked in its role switcher. If ``ACTIONGUARD_DEMO_PASSCODE``
  is set, the request must carry it as ``password``.

Wrong credentials get 401 with a reason that does not say which part was wrong; the route is rate limited
with the other state-changing routes.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request

from core.errors import CredentialsRejectedError
from domain.models import TokenRequest
from routes.deps import request_claims
from services import auth

router = APIRouter()


@router.post("/auth/token")
def create_token(body: TokenRequest) -> dict[str, Any]:
    """Exchange credentials for a bearer token: ``{access_token, token_type, expires_in, expires_at, ...}``."""
    return auth.sign_in(body)


@router.post("/auth/logout")
def logout(request: Request) -> dict[str, Any]:
    """Revoke the current bearer token by its ``jti``."""
    claims = request_claims(request)
    if claims is None:
        raise CredentialsRejectedError("Not authenticated.")
    return auth.sign_out(claims)
