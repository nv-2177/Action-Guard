"""The audit ledger and statistics: ``/audit``, ``/audit/verify``, ``/stats``."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Query

from core.constants import CAN_VIEW
from domain.caller import require
from domain.models import AuditQuery
from routes.deps import CurrentCaller
from services import audit, stats

router = APIRouter()


@router.get("/audit")
def get_audit(query: Annotated[AuditQuery, Query()], caller: CurrentCaller) -> list[dict[str, Any]]:
    """Logged events, newest first, filtered by task, decision, tool or agent (limit clamped to 1-5000)."""
    require(caller, CAN_VIEW, "view the audit log")
    return audit.search_audit(query)


@router.get("/audit/verify")
def verify_audit(caller: CurrentCaller) -> dict[str, Any]:
    """Recompute the SHA-256 hash chain over every logged event and sign its head."""
    require(caller, CAN_VIEW, "verify the audit log")
    return audit.verify_ledger()


@router.get("/stats")
def get_stats(caller: CurrentCaller) -> dict[str, Any]:
    """Counts by decision, risk level and intent result, taint, pending approvals and guard latency."""
    require(caller, CAN_VIEW, "view stats")
    return stats.get_stats()
