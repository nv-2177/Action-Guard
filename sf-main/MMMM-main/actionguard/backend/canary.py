"""Compatibility shim for the M3 canary contract: the service now lives in ``services.canary``.

Contract (docs/API_CONTRACT.md): ``check(event) -> (hit, canary_id, reason)`` and ``plant_canary(kind, location)``.
``check_canary`` keeps its original keyword form here. New code imports ``services.canary``; the guard calls
``services.canary.check``, so patch that module, not this one.
"""

from __future__ import annotations

from typing import Any, NotRequired, TypedDict, Unpack

from services.canary import DetectionOrigin, check, detection_history, list_alerts, list_canaries, plant_canary
from services.canary import check_canary as _check_canary

__all__ = ["check", "check_canary", "detection_history", "list_alerts", "list_canaries", "plant_canary"]


class OriginFields(TypedDict):
    """Who produced the content, and whether a hit should contain the agent."""

    agent_id: NotRequired[str | None]
    task_id: NotRequired[str | None]
    contain: NotRequired[bool]


def check_canary(content: object, detection_source: str = "content", **origin: Unpack[OriginFields],
                 ) -> dict[str, Any]:
    """Inspect nested content for a canary (the original keyword form of ``services.canary.check_canary``).

    Args:
        content: The content.
        detection_source: Where it came from.
        **origin: ``agent_id``, ``task_id`` and ``contain`` (contain the agent on a hit; default True).

    Returns:
        ``services.canary.check_canary``'s result.
    """
    return _check_canary(content, DetectionOrigin(source=detection_source, **origin))
