"""Approvals: the human decision an ESCALATEd call waits for (decided once, within its time limit)."""

from __future__ import annotations

import time
from typing import Any

from core.constants import APPROVAL_TTL_SECONDS
from core.enums import ApprovalStatus, Decision
from core.errors import ConflictError, NotFoundError, PermissionDeniedError
from domain.caller import Caller
from domain.models import ActionEvent, ApprovalDecision, new_id
from services import audit
from storage.repositories.approvals import ApprovalRepository

SECONDS_PER_MINUTE = 60
_approvals = ApprovalRepository()


def open_approval(event: ActionEvent) -> str:
    """Open an approval for an escalated call; it must be decided within the TTL.

    Args:
        event: The escalated call.

    Returns:
        The approval id.
    """
    approval_id = new_id("apr_")
    _approvals.create(approval_id, {"id": event.id, "ts": event.ts, "task_id": event.task_id},
                      event.ts + APPROVAL_TTL_SECONDS)
    return approval_id


def pending_approvals() -> list[dict[str, Any]]:
    """List pending, unexpired approvals joined with the event that asked for them.

    Returns:
        The rows, newest first.
    """
    return _approvals.pending(time.time())


def pending_approval(approval_id: str) -> dict[str, Any]:
    """Return an approval that is still waiting for a decision.

    Args:
        approval_id: The approval id.

    Returns:
        The row.

    Raises:
        NotFoundError: No such approval.
        ConflictError: It was already decided.
    """
    approval = _approvals.by_id(approval_id)
    if approval is None:
        raise NotFoundError(f"No approval with id '{approval_id}'.")
    if approval["status"] != ApprovalStatus.PENDING:
        reviewer = f" by {approval['reviewer']}." if approval["reviewer"] else "."
        raise ConflictError(f"Approval {approval_id} was already decided: {approval['status']}{reviewer}")
    return approval


def escalated_event(approval: dict[str, Any], caller: Caller) -> dict[str, Any]:
    """Return the ESCALATE event behind an approval.

    Args:
        approval: The approval row.
        caller: The reviewer.

    Returns:
        The decoded event.

    Raises:
        ConflictError: The event is missing or was not an ESCALATE.
        PermissionDeniedError: The reviewer made the request themselves.
    """
    original = audit.get_event(approval["event_id"])
    if original is None or original["decision"] != Decision.ESCALATE.value:
        got = original["decision"] if original else "missing"
        raise ConflictError(f"Approval {approval['id']} refers to an event with decision {got}; "
                            f"only ESCALATE events can be approved.")
    if caller.user_id == original["user_id"]:
        raise PermissionDeniedError(f"User {caller.user_id} requested this action and cannot decide their own "
                                    "approval.")
    return original


def check_not_expired(approval: dict[str, Any], now: float) -> None:
    """Fail (and mark the approval EXPIRED) once its TTL has passed.

    Args:
        approval: The approval row.
        now: The current time.

    Raises:
        ConflictError: It expired.
    """
    if approval["expires_at"] is not None and now < approval["expires_at"]:
        return
    _approvals.expire(approval["id"], now)
    raise ConflictError(f"Approval {approval['id']} expired; it had to be decided within "
                        f"{APPROVAL_TTL_SECONDS // SECONDS_PER_MINUTE} minutes of the request. Re-run the tool "
                        f"call to get a new one.")


def claim(approval: dict[str, Any], decision: ApprovalDecision, caller: Caller, now: float) -> ApprovalStatus:
    """Atomically mark the approval decided, so two reviewers can't both decide it.

    Args:
        approval: The approval row.
        decision: The reviewer's decision.
        caller: The reviewer.
        now: The decision time.

    Returns:
        APPROVED or DENIED.

    Raises:
        ConflictError: Someone else decided it first, or it expired meanwhile.
    """
    status = ApprovalStatus.APPROVED if decision.approve else ApprovalStatus.DENIED
    claimed = _approvals.claim(approval["id"], {"status": status.value, "reviewer": caller.user_id,
                                                "reason": decision.reason}, now)
    if not claimed:
        raise ConflictError(f"Approval {approval['id']} was decided by someone else or expired.")
    return status
