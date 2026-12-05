"""Tools, the access-control matrix and the risk budget."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter

from core.constants import CAN_ADMIN, CAN_VIEW
from domain.caller import require
from domain.models import RiskBudgetRequest
from routes.deps import CurrentCaller
from services import rbac, risk_budget

router = APIRouter()


@router.get("/tools")
def get_tools(caller: CurrentCaller) -> list[dict[str, Any]]:
    """Every tool the guard knows, its risk flags, and which roles may call it."""
    require(caller, CAN_VIEW, "view tools")
    return rbac.tool_catalogue()


@router.get("/rbac")
def get_rbac(caller: CurrentCaller) -> dict[str, Any]:
    """The access-control matrix (cached; invalidated by ``services.rbac.invalidate_rbac_cache``)."""
    require(caller, CAN_VIEW, "view access control")
    return rbac.rbac_matrix()


@router.get("/policy/risk-budget")
def read_risk_budget(caller: CurrentCaller) -> dict[str, Any]:
    """The Admin-set escalate and block thresholds."""
    require(caller, CAN_VIEW, "view the risk budget")
    return risk_budget.get_risk_budget()


@router.put("/policy/risk-budget")
def write_risk_budget(body: RiskBudgetRequest, caller: CurrentCaller) -> dict[str, Any]:
    """Change the thresholds (Admin only; 422 if escalate_at is above block_at)."""
    require(caller, CAN_ADMIN, "change the risk budget")
    return risk_budget.set_risk_budget(body.escalate_at, body.block_at, caller.user_id)
