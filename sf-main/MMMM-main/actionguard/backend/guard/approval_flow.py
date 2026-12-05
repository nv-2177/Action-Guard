"""Deciding an approval: a reviewer's ALLOW or BLOCK for a call the guard ESCALATEd.

Each approval can be decided once, within its TTL, only for an event the guard itself ESCALATEd (never a BLOCK
or CONTAIN), and never by the person who made the request. Approving runs the original tool call (with the input
filter's sanitized parameters) and logs a new ALLOW event; denying logs a new BLOCK event. The original event is
never changed.
"""

from __future__ import annotations

import time
from typing import Any

from core.constants import ESCALATION_PREVIEW_CHARS
from core.enums import Decision, Stage
from core.errors import ConflictError, TeammateFailure
from domain.caller import Caller
from domain.models import ActionEvent, ApprovalDecision
from guard.contracts import check_is_contained_result
from guard.provenance import record_provenance
from guard.teammates import call_teammate, save_checkpoint_after_allow
from services import approvals, audit, containment
from services.sandbox import run_tool

__all__ = ["decide_approval"]


def _check_agent_not_contained(agent_id: str) -> None:
    """Refuse to run a tool for an agent that has since been contained (fail closed)."""
    try:
        is_contained, why = call_teammate("containment.is_contained (M3)",
                                          lambda: containment.is_contained(agent_id), check_is_contained_result)
    except TeammateFailure as failure:
        raise ConflictError(f"Cannot approve, failing closed: {failure}.") from None
    if is_contained:
        raise ConflictError(f"Cannot approve: {why}.")


def _human_trace(original: dict[str, Any], approval_id: str, reviewer_id: str, verdict_line: str,
                 ) -> dict[str, Any]:
    """The trace of a reviewer's decision: who decided, why, and the escalated call behind it."""
    return {"stage": Stage.HUMAN_APPROVAL.value, "approval_id": approval_id, "reviewer": reviewer_id,
            "escalated_event": original["id"], "sanitized": (original.get("trace") or {}).get("sanitized"),
            "why": [verdict_line, f"The original call {original['id']} was escalated: "
                                  f"{original['reason'][:ESCALATION_PREVIEW_CHARS]}"]}


def _human_decision(original: dict[str, Any], approval_id: str, decision: ApprovalDecision, reviewer: Caller,
                    ) -> ActionEvent:
    """The new ALLOW or BLOCK event a reviewer's decision creates."""
    verb = "Approved" if decision.approve else "Denied"
    event = ActionEvent(task_id=original["task_id"], agent_id=original["agent_id"], user_id=original["user_id"],
                        tool=original["tool"], params=original["params"], inputs=original["inputs"],
                        provenance_ref=original["provenance_ref"], taint=original["taint"],
                        risk_score=original["risk_score"], risk_level=original["risk_level"],
                        intent_result=original["intent_result"],
                        decision=Decision.ALLOW if decision.approve else Decision.BLOCK, role=reviewer.role.value,
                        risk_factors=original.get("risk_factors") or [],
                        reason=f"{verb} by {reviewer.user_id}: {decision.reason} (approval {approval_id})")
    verdict_line = (f"{event.decision.value} by human reviewer {reviewer.user_id} ({reviewer.role.value}): "
                    f"{decision.reason}.")
    event.trace = _human_trace(original, approval_id, reviewer.user_id, verdict_line)
    return event


def _execute_decision(event: ActionEvent, original_id: str, is_approved: bool) -> tuple[Any, str | None]:
    """Run the tool on approval (with sanitized params), log, checkpoint and record provenance."""
    cleaned = (event.trace.get("sanitized") or {}).get("sanitized")
    exec_params = cleaned if cleaned is not None else event.params
    result = run_tool(event.tool, exec_params) if is_approved else None
    audit.log_decision(event)
    if is_approved:
        save_checkpoint_after_allow(event)
    relation = "approved_from" if is_approved else "denied_from"
    return result, record_provenance(event, result, link_from=original_id, relation=relation)


def decide_approval(approval_id: str, decision: ApprovalDecision, reviewer: Caller) -> dict[str, Any]:
    """Apply a reviewer's decision to a pending approval.

    Args:
        approval_id: The approval.
        decision: Approve or deny, and why.
        reviewer: Who decides.

    Returns:
        ``{id, status, event_id, decision, reason, result, output_node_id}``.

    Raises:
        NotFoundError: No such approval.
        ConflictError: Already decided, expired, not an ESCALATE, or the agent is contained.
        PermissionDeniedError: The reviewer made the request.
    """
    approval = approvals.pending_approval(approval_id)
    original = approvals.escalated_event(approval, reviewer)
    now = time.time()
    approvals.check_not_expired(approval, now)
    if decision.approve:
        _check_agent_not_contained(original["agent_id"])
    status = approvals.claim(approval, decision, reviewer, now)
    event = _human_decision(original, approval_id, decision, reviewer)
    result, output_node_id = _execute_decision(event, original["id"], decision.approve)
    return {"id": approval_id, "status": status.value, "event_id": event.id, "decision": event.decision.value,
            "reason": event.reason, "result": result, "output_node_id": output_node_id}
