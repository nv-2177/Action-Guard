"""Attack-trail evidence: per-task and 24h provenance graphs, detected chains, intent anchors."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Query

from core.constants import CAN_VIEW, DEFAULT_CHAIN_HOURS, MAX_CHAIN_HOURS
from domain.caller import require
from routes.deps import CurrentCaller, PathId
from services import provenance

router = APIRouter()


@router.get("/provenance/day")  # declared before /{task_id} so 'day' isn't read as a task id
def provenance_day(caller: CurrentCaller) -> dict[str, Any]:
    """Correlated instructions: every task of the last 24h, task lanes, cross-task links, detected chains."""
    require(caller, CAN_VIEW, "view provenance")
    return provenance.day_view()


@router.get("/provenance/{task_id}")
def task_provenance(task_id: PathId, caller: CurrentCaller) -> dict[str, Any]:
    """One task's provenance graph and the attack chains detected in it."""
    require(caller, CAN_VIEW, "view provenance")
    return provenance.task_view(task_id)


@router.get("/chains")
def get_chains(caller: CurrentCaller,
               hours: Annotated[float, Query(gt=0, le=MAX_CHAIN_HOURS)] = DEFAULT_CHAIN_HOURS,
               ) -> list[dict[str, Any]]:
    """Detected attack chains (rule, linked steps, note) in the last ``hours`` hours."""
    require(caller, CAN_VIEW, "view attack chains")
    return provenance.recent_chains(hours)


@router.get("/intent/{task_id}")
def get_intent(task_id: PathId, caller: CurrentCaller) -> dict[str, Any]:
    """The signed intent anchor (never the secret) and every call's MATCH / DRIFT / VIOLATION against it."""
    require(caller, CAN_VIEW, "view intent anchors")
    return provenance.intent_view(task_id)
