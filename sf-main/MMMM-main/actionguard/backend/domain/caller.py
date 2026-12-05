"""The authenticated caller of one request and the endpoint permission check."""

from __future__ import annotations

from dataclasses import dataclass

from core.enums import Role
from core.errors import PermissionDeniedError


@dataclass(frozen=True)
class Caller:
    """The authenticated caller of one request: user id and role (from a verified bearer token only)."""

    user_id: str
    role: Role


def require(caller: Caller, allowed: set[Role], action: str) -> None:
    """Check the caller's role may perform an action.

    Args:
        caller: The caller.
        allowed: The roles that may.
        action: What they try to do, for the message ("approve actions").

    Raises:
        PermissionDeniedError: The role is not allowed (403).
    """
    if caller.role not in allowed:
        raise PermissionDeniedError(f"Role {caller.role.value} may not {action}.")
