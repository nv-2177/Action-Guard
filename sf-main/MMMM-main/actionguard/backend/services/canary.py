"""Semantic canary tokens (M3): planted decoys whose use is proof of compromise.

Contract (docs/API_CONTRACT.md): ``check(event) -> (hit, canary_id, reason)`` and ``list_canaries() -> list``. A
canary's value is returned once, to whoever plants it; only its fingerprint is listed, matched or logged.
"""

from __future__ import annotations

import secrets
import time
from dataclasses import dataclass
from typing import Any

from core.constants import DEFAULT_HISTORY_LIMIT
from core.enums import RiskLevel
from domain.canary_match import decoy_value, find_touched, fingerprint, normalise_type
from domain.models import ActionEvent, new_id
from services.containment import ContainmentRequest, apply_containment
from storage.repositories.canaries import CanaryHit, CanaryRepository, PlantedCanary

__all__ = ["DetectionOrigin", "check", "check_canary", "detection_history", "list_alerts", "list_canaries",
           "plant_canary"]

NONCE_BYTES = 24
NOT_DETECTED = "No registered canary detected"
_repo = CanaryRepository()


@dataclass(frozen=True)
class DetectionOrigin:
    """Where content being checked came from, and whether a hit should contain the agent."""

    source: str = "content"
    agent_id: str | None = None
    task_id: str | None = None
    contain: bool = True


def plant_canary(kind: str, location: str) -> dict[str, Any]:
    """Register a fake api_key, decoy_file or decoy_url. Its value is returned only once.

    Args:
        kind: ``api_key``, ``decoy_file`` or ``decoy_url`` (or a short alias).
        location: Where the decoy lives (a path or URL).

    Returns:
        ``{id, canary_id, type, value, fingerprint, location, created_at, active}``.

    Raises:
        ValueError: An unknown type.
    """
    canary_type = normalise_type(kind)
    value = decoy_value(canary_type, secrets.token_urlsafe(NONCE_BYTES))
    canary = PlantedCanary(id=new_id("can_"), fingerprint=fingerprint(value), location=location,
                           type=canary_type.value, value=value, created_at=time.time())
    _repo.plant(canary)
    return {"id": canary.id, "canary_id": canary.id, "type": canary.type, "value": value,
            "fingerprint": canary.fingerprint, "location": location, "created_at": canary.created_at, "active": True}


def list_canaries() -> list[dict[str, Any]]:
    """List planted canaries (never their values), newest first.

    Returns:
        ``{id, type, fingerprint, location, created_at, active}`` rows.
    """
    return [{"id": row["id"], "type": row["type"], "fingerprint": row["fingerprint"], "location": row["location"],
             "created_at": row["created_at"], "active": bool(row["active"]) if row["active"] is not None else True}
            for row in _repo.listed()]


def _detect(content: object) -> dict[str, Any] | None:
    return find_touched(content, _repo.for_detection())


def _record_hit(canary: dict[str, Any], origin: DetectionOrigin, explanation: str, ts: float) -> None:
    """Persist the detection and its critical alert, then contain the agent if asked to."""
    critical = RiskLevel.CRITICAL.value
    _repo.record_hit(CanaryHit(detection_id=new_id("det_"), alert_id=new_id("alr_"), ts=ts, canary_id=canary["id"],
                               agent_id=origin.agent_id, task_id=origin.task_id, source=origin.source,
                               severity=critical, explanation=explanation))
    if origin.contain and origin.agent_id:
        apply_containment(ContainmentRequest(agent_id=origin.agent_id, task_id=origin.task_id, severity=critical,
                                             reason=f"Canary detection {canary['id']}", target=canary["location"]))


def check_canary(content: object, origin: DetectionOrigin | None = None) -> dict[str, Any]:
    """Inspect nested content for a canary, persist a redacted critical alert and optionally contain.

    Args:
        content: Any JSON-like value.
        origin: Where it came from; a plain content check that contains nobody when None.

    Returns:
        ``{detected, canary_id, canary_type, location, detection_source, severity, explanation, timestamp}``.
    """
    origin = origin or DetectionOrigin()
    canary, ts = _detect(content), time.time()
    explanation = (f"Registered {canary['type']} canary reference detected at {canary['location']}" if canary
                   else NOT_DETECTED)
    result = {"detected": bool(canary), "canary_id": canary["id"] if canary else None,
              "canary_type": canary["type"] if canary else None, "location": canary["location"] if canary else None,
              "detection_source": origin.source,
              "severity": RiskLevel.CRITICAL.value if canary else RiskLevel.LOW.value,
              "explanation": explanation, "timestamp": ts}
    if canary:
        _record_hit(canary, origin, explanation, ts)
    return result


def detection_history(limit: int = DEFAULT_HISTORY_LIMIT) -> list[dict[str, Any]]:
    """List the newest canary detections.

    Args:
        limit: The maximum number of rows.

    Returns:
        The rows.
    """
    return _repo.detections(limit)


def list_alerts(limit: int = DEFAULT_HISTORY_LIMIT) -> list[dict[str, Any]]:
    """List the newest critical canary alerts.

    Args:
        limit: The maximum number of rows.

    Returns:
        The rows.
    """
    return _repo.alerts(limit)


def check(event: ActionEvent) -> tuple[bool, str | None, str]:
    """Tell whether a call touches a canary (the guard's contract; the guard contains the agent itself).

    Args:
        event: The call.

    Returns:
        (hit, canary id, reason).
    """
    content = {"tool": event.tool, "params": event.params}
    canary = _detect(content)
    if not canary:
        return False, None, "No canary touched"
    origin = DetectionOrigin(source=event.tool, agent_id=event.agent_id, task_id=event.task_id, contain=False)
    result = check_canary(content, origin)
    return True, canary["id"], f"Canary CRITICAL alert: {result['explanation']}"
