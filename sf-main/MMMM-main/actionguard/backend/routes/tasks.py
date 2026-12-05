"""Tasks and the guard: ``POST /task/start``, ``POST /tool-call`` and the human approvals after an ESCALATE."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter

from core.constants import CAN_APPROVE, CAN_RUN, CAN_VIEW
from domain.caller import require
from domain.models import ApprovalDecision, TaskStartRequest, TaskStartResponse, ToolCallRequest, ToolCallResponse
from guard import approval_flow
from guard.pipeline import intercept
from routes.deps import CurrentCaller, PathId
from services import approvals, tasks

router = APIRouter()


@router.post("/task/start", response_model=TaskStartResponse)
def task_start(body: TaskStartRequest, caller: CurrentCaller) -> TaskStartResponse:
    """Sign the user's request and scope into an intent anchor and record the prompt node."""
    require(caller, CAN_RUN, "start tasks")
    return tasks.start_task(body, caller)


@router.post("/tool-call", response_model=ToolCallResponse)
def tool_call(body: ToolCallRequest, caller: CurrentCaller) -> ToolCallResponse:
    """Decide one tool call (ALLOW, ESCALATE, BLOCK or CONTAIN); the tool runs only on ALLOW."""
    return intercept(body, caller.user_id, caller.role.value)


@router.get("/approvals")
def get_approvals(caller: CurrentCaller) -> list[dict[str, Any]]:
    """Pending, unexpired approvals joined with the event that asked for them."""
    require(caller, CAN_VIEW, "view approvals")
    return approvals.pending_approvals()


@router.post("/approvals/{approval_id}")
def decide_approval(approval_id: PathId, body: ApprovalDecision, caller: CurrentCaller) -> dict[str, Any]:
    """Approve (run the original call, log ALLOW) or deny (log BLOCK) an escalated call, once, within its TTL."""
    require(caller, CAN_APPROVE, "approve actions")
    return approval_flow.decide_approval(approval_id, body, caller)
