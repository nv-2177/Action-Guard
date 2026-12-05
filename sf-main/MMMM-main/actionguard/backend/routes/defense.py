"""Deception, containment and recovery endpoints.

Canaries, threat levels, the input filter, quarantined paths, privilege downgrades, checkpoints and ``/recover``.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter

from core.constants import CAN_ADMIN, CAN_RECOVER, CAN_VIEW
from core.enums import Decision
from domain.caller import require
from domain.models import PathRelease
from routes.deps import CurrentCaller, PathId
from services import containment, defense, recovery

router = APIRouter()


@router.get("/canaries")
def get_canaries(caller: CurrentCaller) -> dict[str, Any]:
    """Canaries (fingerprint, type, location; never the value), the CONTAIN events they caused, and alerts."""
    require(caller, CAN_VIEW, "view canaries")
    return defense.canaries_overview()


@router.get("/containment")
def get_containment(caller: CurrentCaller) -> list[dict[str, Any]]:
    """Active containment actions."""
    require(caller, CAN_VIEW, "view containment")
    return containment.active_state()


@router.get("/containment/threat-levels")
def threat_levels(caller: CurrentCaller) -> list[dict[str, Any]]:
    """Current severity per agent (last 24h) and the graduated response."""
    require(caller, CAN_VIEW, "view containment")
    return defense.threat_levels()


@router.get("/containment/sanitized")
def sanitized_calls(caller: CurrentCaller) -> list[dict[str, Any]]:
    """Calls whose params the input filter cleaned or rejected: original vs sanitized."""
    require(caller, CAN_VIEW, "view containment")
    return defense.sanitized_calls()


@router.get("/containment/paths")
def quarantined_paths(caller: CurrentCaller) -> list[dict[str, Any]]:
    """Memory paths under quarantine."""
    require(caller, CAN_VIEW, "view containment")
    return containment.list_quarantined_paths()


@router.post("/containment/paths/release")
def release_path(body: PathRelease, caller: CurrentCaller) -> dict[str, Any]:
    """Release a quarantined path (Admin only; 404 if it is not quarantined)."""
    require(caller, CAN_ADMIN, "release quarantined paths")
    return defense.release_path(body.path, body.task_id, caller)


@router.get("/containment/agents")
def restricted(caller: CurrentCaller) -> list[dict[str, Any]]:
    """Agents under a privilege downgrade, with their RUNNING status: contained, not killed."""
    require(caller, CAN_VIEW, "view containment")
    return defense.restricted_agents()


@router.post("/containment/agents/{agent_id}/restore")
def restore_agent(agent_id: PathId, caller: CurrentCaller) -> dict[str, Any]:
    """Restore a downgraded agent's privileges (Admin only; 404 if nothing to restore)."""
    require(caller, CAN_ADMIN, "restore agent privileges")
    return defense.restore_agent(agent_id, caller)


@router.get("/checkpoints/{task_id}")
def get_checkpoints(task_id: PathId, caller: CurrentCaller) -> list[dict[str, Any]]:
    """A task's checkpoints, newest first."""
    require(caller, CAN_VIEW, "view checkpoints")
    return recovery.list_checkpoints(task_id)


@router.post("/recover/{task_id}")
def post_recover(task_id: PathId, caller: CurrentCaller) -> dict[str, Any]:
    """Restore the last verified checkpoint and prune tainted events after it (Admin only)."""
    require(caller, CAN_RECOVER, "trigger recovery")
    state, reason = recovery.recover(task_id)
    return {"task_id": task_id, "decision": Decision.RECOVER.value, "state": state, "reason": reason}
