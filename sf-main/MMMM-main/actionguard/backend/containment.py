"""Compatibility shim for the M3 containment contract: the service now lives in ``services.containment``.

Contract (docs/API_CONTRACT.md): ``contain(event, reason)``, ``is_contained(agent_id)``,
``authorize_operation(agent_id, operation, ...)``, ``filter_injection(params)`` and ``active_state()``.
``apply_containment`` keeps its original keyword form here. New code imports ``services.containment``; the
guard calls that module, so patch it, not this one.
"""

from __future__ import annotations

from typing import Any, NotRequired, TypedDict, Unpack

from domain.models import ActionEvent
from services.containment import (
    ContainmentRequest,
    active_state,
    assess_severity,
    authorize_operation,
    contain,
    containment_history,
    downgrade_privileges,
    filter_injection,
    is_contained,
    is_quarantined,
    list_quarantined_paths,
    quarantine_path,
    release_quarantined_path,
    restore_privileges,
    restricted_agents,
)
from services.containment import apply_containment as _apply_containment

__all__ = [
    "active_state", "apply_containment", "assess_severity", "authorize_operation", "contain", "containment_history",
    "downgrade_privileges", "filter_injection", "is_contained", "is_quarantined", "list_quarantined_paths",
    "quarantine_path", "release_quarantined_path", "restore_privileges", "restricted_agents",
]


class ContainmentFields(TypedDict):
    """The keyword arguments of ``apply_containment``."""

    agent_id: str
    task_id: NotRequired[str | None]
    severity: NotRequired[object]
    reason: NotRequired[str]
    target: NotRequired[str | None]
    event: NotRequired[ActionEvent | None]


def apply_containment(**fields: Unpack[ContainmentFields]) -> dict[str, Any]:
    """Apply the graduated response (the original keyword form of ``services.containment.apply_containment``).

    Args:
        **fields: ``agent_id`` and optionally ``task_id``, ``severity``, ``reason``, ``target``, ``event``.

    Returns:
        ``services.containment.apply_containment``'s result.
    """
    return _apply_containment(ContainmentRequest(**fields))
