"""Role-based access to tools (RBAC) and the sensitive-resource rule of the policy floor."""

from __future__ import annotations

from functools import lru_cache
from typing import Any

from core.constants import ANY_TOOL, SENSITIVE_PATTERNS
from core.enums import Role

__all__ = ["ROLE_TOOLS", "check_tool_permission", "is_sensitive", "roles_for_tool"]

ROLE_TOOLS: dict[Role, set[str]] = {
    Role.ADMIN: {ANY_TOOL},
    Role.OPERATOR: {"read_file", "send_email", "http_get"},
    Role.ANALYST: {"read_file", "http_get"},
    Role.AUDITOR: set(),                       # read-only: may view logs, not run tools
}


@lru_cache(maxsize=256)
def check_tool_permission(role: Role | str, tool: str) -> tuple[bool, str]:
    """Tell whether a role may call a tool (cached; ``services.rbac.invalidate_rbac_cache`` clears it).

    Args:
        role: The caller's role.
        tool: The tool name.

    Returns:
        (allowed, reason).

    Raises:
        ValueError: ``role`` is not a known role.
    """
    caller_role = Role(role)
    allowed = ROLE_TOOLS[caller_role]
    if ANY_TOOL in allowed or tool in allowed:
        return True, f"Role {caller_role.value} may call {tool}."
    return False, f"RBAC: role {caller_role.value} is not permitted to call '{tool}'."


def roles_for_tool(tool: str, role_order: list[Role]) -> list[str]:
    """List the roles that may call a tool, most privileged first.

    Args:
        tool: The tool name.
        role_order: Roles in display order.

    Returns:
        Role names.
    """
    return [role.value for role in role_order if ANY_TOOL in ROLE_TOOLS[role] or tool in ROLE_TOOLS[role]]


def is_sensitive(params: dict[str, Any]) -> tuple[bool, str]:
    """Tell whether any parameter value names a sensitive resource (case-insensitive substring match).

    Args:
        params: The call's parameters.

    Returns:
        (sensitive, reason naming the parameter and pattern).
    """
    for key, value in (params or {}).items():
        text = str(value).lower()
        pattern = next((p for p in SENSITIVE_PATTERNS if p in text), None)
        if pattern is not None:
            return True, f"param '{key}'='{value}' matches sensitive pattern '{pattern}'"
    return False, "no sensitive resource in params"
