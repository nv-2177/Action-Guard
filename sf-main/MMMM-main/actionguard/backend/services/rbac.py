"""The tool catalogue and the access-control matrix the dashboard shows."""

from __future__ import annotations

from functools import lru_cache
from typing import Any

from core.constants import (
    CAN_ADMIN,
    CAN_APPROVE,
    CAN_RECOVER,
    CAN_RUN,
    CAN_VIEW,
    EGRESS_TOOLS,
    ROLE_ORDER,
    SENSITIVE_ACCESS_TOOLS,
)
from core.enums import Role
from domain.policy import check_tool_permission, roles_for_tool
from services.sandbox import TOOLS, tool_params

CAPABILITIES: list[tuple[str, str, set[Role]]] = [
    ("run", "Start tasks and run demos", CAN_RUN), ("approve", "Approve or deny escalations", CAN_APPROVE),
    ("recover", "Trigger recovery", CAN_RECOVER), ("view", "View audit, graphs and stats", CAN_VIEW),
    ("admin", "Change the risk budget, release paths, restore privileges", CAN_ADMIN)]
EGRESS_NOTE = "sends data out of the system: blocked when tainted"
SENSITIVE_NOTE = "can read local data that may hold secrets: sensitive paths are policy-checked"


def _tool_entry(name: str) -> dict[str, Any]:
    roles = roles_for_tool(name, ROLE_ORDER)
    is_egress, is_sensitive = name in EGRESS_TOOLS, name in SENSITIVE_ACCESS_TOOLS
    notes = ([EGRESS_NOTE] if is_egress else []) + ([SENSITIVE_NOTE] if is_sensitive else [])
    return {"name": name, "params": list(tool_params(name)), "egress": is_egress, "sensitive": is_sensitive,
            "roles": roles, "reason": f"{name}: " + ("; ".join(notes) or "no special risk flags")
                                      + f"; callable by {', '.join(roles)}"}


def tool_catalogue() -> list[dict[str, Any]]:
    """List every tool the guard knows, its risk flags and the roles that may call it.

    Returns:
        One entry per tool.
    """
    return [_tool_entry(name) for name in TOOLS]


@lru_cache(maxsize=1)
def rbac_matrix() -> dict[str, Any]:
    """Build the access-control matrix once from ``ROLE_TOOLS`` and the ``CAN_*`` sets.

    Returns:
        ``{roles, columns, matrix, reason}``.
    """
    columns = [{"key": f"tool:{tool}", "label": tool, "kind": "tool"} for tool in TOOLS] + \
              [{"key": key, "label": label, "kind": "action"} for key, label, _ in CAPABILITIES]
    matrix = {}
    for role in ROLE_ORDER:
        row = {f"tool:{tool}": check_tool_permission(role, tool)[0] for tool in TOOLS}
        row.update({key: role in allowed for key, _, allowed in CAPABILITIES})
        matrix[role.value] = row
    return {"roles": [role.value for role in ROLE_ORDER], "columns": columns, "matrix": matrix,
            "reason": "Built from guard.policy.ROLE_TOOLS and main.CAN_*; a forbidden tool call is "
                      "logged as BLOCK, a forbidden endpoint returns 403"}


def invalidate_rbac_cache() -> None:
    """Clear the matrix and per-call permission caches (after changing ``ROLE_TOOLS`` or a ``CAN_*`` set)."""
    rbac_matrix.cache_clear()
    check_tool_permission.cache_clear()
