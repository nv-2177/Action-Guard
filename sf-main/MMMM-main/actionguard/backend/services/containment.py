"""Adaptive, reversible containment (M3): quarantined paths, privilege downgrades and containment actions.

Contract (docs/API_CONTRACT.md): ``contain(event, reason) -> (ContainmentAction, str)``,
``is_contained(agent_id) -> (bool, str)``, ``authorize_operation(agent_id, operation, ...) -> (bool, str)``,
``filter_injection(params) -> dict``, ``active_state() -> list``. A contained agent is downgraded to
READ_ONLY and keeps RUNNING: it is never killed.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

from core.constants import DEFAULT_HISTORY_LIMIT
from core.enums import AgentStatus, PrivilegeLevel, RiskLevel
from domain.input_filter import filter_injection
from domain.models import ActionEvent, ContainmentAction, new_id
from domain.severity import CONTAINING_POLICIES, RESPONSE, assess_severity
from storage.repositories.containment import ContainmentRepository

__all__ = [
    "ContainmentRequest", "active_state", "apply_containment", "assess_severity", "authorize_operation", "contain",
    "containment_history", "downgrade_privileges", "filter_injection", "is_contained", "is_quarantined",
    "list_quarantined_paths", "quarantine_path", "release_quarantined_path", "restore_privileges",
    "restricted_agents",
]

DOWNGRADE_LEVELS = {PrivilegeLevel.READ_ONLY.value, PrivilegeLevel.RESTRICTED.value}
WRITE_OPERATIONS = {"write", "delete", "send", "send_email", "upload", "http_post"}
DEFAULT_QUARANTINE_REASON = "Suspicious memory path"
CANARY_MARKER = "canary"
_repo = ContainmentRepository()


@dataclass(frozen=True)
class ContainmentRequest:
    """What to contain: the agent, its task, how severe, why, and the path to quarantine."""

    agent_id: str
    task_id: str | None = None
    severity: object = RiskLevel.HIGH.value
    reason: str = "Risk policy"
    target: str | None = None
    event: ActionEvent | None = None


def quarantine_path(task_id: str | None, path: str, reason: str = DEFAULT_QUARANTINE_REASON) -> dict[str, Any]:
    """Quarantine a memory path for a task (idempotent).

    Args:
        task_id: The task (None: every task).
        path: The path.
        reason: Why.

    Returns:
        The active quarantine row.
    """
    existing = _repo.active_quarantine(task_id, path)
    if existing:
        return existing
    record = {"id": new_id("qpath_"), "ts": time.time(), "task_id": task_id, "path": path, "reason": reason,
              "active": 1}
    _repo.add_quarantine(record)
    return record


def is_quarantined(path: str, task_id: str | None = None) -> bool:
    """Tell whether a path is quarantined for a task (or for every task).

    Args:
        path: The path.
        task_id: The task.

    Returns:
        True if an active quarantine covers it.
    """
    return _repo.is_quarantined(path, task_id)


def release_quarantined_path(path: str, task_id: str | None = None) -> bool:
    """Release a quarantined path.

    Args:
        path: The path.
        task_id: The task it was quarantined for.

    Returns:
        True if one was released.
    """
    return _repo.release(path, task_id)


def list_quarantined_paths(active_only: bool = True) -> list[dict[str, Any]]:
    """List quarantined paths, newest first.

    Args:
        active_only: Skip released ones.

    Returns:
        The rows.
    """
    return _repo.quarantined_paths(active_only)


def downgrade_privileges(agent_id: str, level: str = PrivilegeLevel.READ_ONLY.value) -> dict[str, Any]:
    """Downgrade an agent's privileges (it keeps RUNNING).

    Args:
        agent_id: The agent.
        level: READ_ONLY or RESTRICTED.

    Returns:
        ``{agent_id, original, current, status}``.

    Raises:
        ValueError: Any other level.
    """
    level = level.upper()
    if level not in DOWNGRADE_LEVELS:
        raise ValueError("level must be READ_ONLY or RESTRICTED")
    prior = _repo.privilege(agent_id)
    original = prior["original"] if prior else PrivilegeLevel.FULL.value
    _repo.set_privilege(agent_id, original, level, time.time())
    return {"agent_id": agent_id, "original": original, "current": level, "status": AgentStatus.RUNNING.value}


def restore_privileges(agent_id: str) -> dict[str, Any]:
    """Restore an agent's original privileges and end its reversible containment.

    Args:
        agent_id: The agent.

    Returns:
        ``{agent_id, restored, permissions, status}``, or ``{agent_id, restored: False, reason}``.
    """
    prior = _repo.privilege(agent_id)
    if not prior:
        return {"agent_id": agent_id, "restored": False, "reason": "No saved privilege state"}
    _repo.restore_privilege(agent_id, time.time())
    return {"agent_id": agent_id, "restored": True, "permissions": prior["original"],
            "status": AgentStatus.RUNNING.value}


def restricted_agents() -> list[dict[str, Any]]:
    """List agents whose privileges are below FULL.

    Returns:
        The privilege rows, most recently changed first.
    """
    return _repo.restricted_agents()


def authorize_operation(agent_id: str, operation: str, target: str | None = None,
                        task_id: str | None = None) -> tuple[bool, str]:
    """Decide one operation of a possibly restricted agent; reads stay allowed during a restriction.

    Args:
        agent_id: The agent.
        operation: The tool or operation.
        target: The path or URL it touches.
        task_id: The task.

    Returns:
        (allowed, reason).
    """
    if target and is_quarantined(target, task_id):
        return False, f"Memory path {target} is quarantined"
    state = _repo.privilege(agent_id)
    is_read_only = state is not None and state["current"] == PrivilegeLevel.READ_ONLY.value
    if is_read_only and operation.lower() in WRITE_OPERATIONS:
        return False, f"{operation} blocked: agent {agent_id} is READ_ONLY"
    return True, f"{operation} allowed for agent {agent_id}; status RUNNING"


def _record(kind: str, request: ContainmentRequest, before: dict[str, Any], after: dict[str, Any]
            ) -> ContainmentAction:
    action = ContainmentAction(type=kind, target=request.agent_id, before_state=before, after_state=after,
                               reversible=True)
    _repo.record_action(action, {"task_id": request.task_id, "agent_id": request.agent_id, "reason": request.reason})
    return action


def _read_only(request: ContainmentRequest, kind: str, extra: dict[str, Any]) -> ContainmentAction:
    """Downgrade the agent to READ_ONLY and record the action."""
    privilege = downgrade_privileges(request.agent_id, PrivilegeLevel.READ_ONLY.value)
    running = AgentStatus.RUNNING.value
    return _record(kind, request, {"permissions": privilege["original"], "status": running},
                   {"permissions": PrivilegeLevel.READ_ONLY.value, "status": running, **extra})


def apply_containment(request: ContainmentRequest) -> dict[str, Any]:
    """Apply the graduated response for a severity: LOG, ESCALATE, CONTAIN or CONTAIN_ALERT.

    Args:
        request: What to contain.

    Returns:
        ``{action, policy, severity, agent_status, reason}``; ``action`` is None unless it contained.
    """
    severity = assess_severity(request.severity)
    policy = RESPONSE[severity]
    outcome: dict[str, Any] = {"action": None, "policy": policy, "severity": severity,
                               "agent_status": AgentStatus.RUNNING.value, "reason": request.reason}
    if policy not in CONTAINING_POLICIES:
        return outcome
    if request.target:
        quarantine_path(request.task_id, request.target, request.reason)
    action = _read_only(request, "adaptive_containment", {"severity": severity})
    return {**outcome, "action": action.model_dump(mode="json")}


def contain(event: ActionEvent, reason: str) -> tuple[ContainmentAction, str]:
    """Quarantine only the affected agent, keeping it operational READ_ONLY (the guard's contract).

    Args:
        event: The call that triggered containment.
        reason: Why.

    Returns:
        The containment action and a reason.
    """
    severity = RiskLevel.CRITICAL.value if CANARY_MARKER in reason.lower() else event.risk_level
    request = ContainmentRequest(agent_id=event.agent_id, task_id=event.task_id, severity=severity, reason=reason,
                                 target=event.params.get("path") or event.params.get("url"), event=event)
    outcome = apply_containment(request)
    if outcome["action"] is None:
        action = _read_only(request, "agent_read_only", {})
    else:
        action = ContainmentAction.model_validate(outcome["action"])
    return action, f"Agent {event.agent_id} restricted to READ_ONLY and remains RUNNING: {reason}"


def is_contained(agent_id: str) -> tuple[bool, str]:
    """Tell whether an agent is under active containment.

    Args:
        agent_id: The agent.

    Returns:
        (contained, reason).
    """
    active = _repo.active_action_for(agent_id)
    if active:
        return True, f"Agent {agent_id} is quarantined under active containment ({active['id']})"
    return False, f"Agent {agent_id} has no active containment"


def active_state() -> list[dict[str, Any]]:
    """List active containment actions with their details.

    Returns:
        The decoded rows, newest first.
    """
    return _repo.active_actions()


def containment_history(limit: int = DEFAULT_HISTORY_LIMIT) -> list[dict[str, Any]]:
    """List containment actions, active or not.

    Args:
        limit: The maximum number of rows.

    Returns:
        The decoded rows, newest first.
    """
    return _repo.history(limit)
