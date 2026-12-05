"""Read models and Admin actions for the deception and containment surfaces.

Canaries, threat levels, the input filter's results, quarantined paths and restricted agents.
"""

from __future__ import annotations

import time
from typing import Any

from core.constants import DAY_EVENT_LIMIT, DAY_SECONDS
from core.errors import NotFoundError
from domain.caller import Caller
from domain.threat import agent_activity, containment_severities, sort_threats, threat_row
from services import canary, containment
from services.audit import query_events
from storage.connection import from_json
from storage.repositories.events import EventRepository

_events = EventRepository()


def canaries_overview() -> dict[str, Any]:
    """List canaries (never their values), the CONTAIN events they caused and the critical alerts.

    Returns:
        ``{canaries, alerts, critical_alerts}``.
    """
    return {"canaries": canary.list_canaries(), "alerts": _events.canary_containments(),
            "critical_alerts": canary.list_alerts()}


def threat_levels() -> list[dict[str, Any]]:
    """Rate every agent seen in the last 24 hours and name its graduated response.

    Returns:
        Threat rows, most severe first.
    """
    events = query_events(since=time.time() - DAY_SECONDS, limit=DAY_EVENT_LIMIT)
    privileges = {row["agent_id"]: row for row in containment.restricted_agents()}
    extra = containment_severities(containment.active_state())
    rows = [threat_row(activity, extra.get(agent_id, []), privileges.get(agent_id),
                       containment.is_contained(agent_id))
            for agent_id, activity in agent_activity(events).items()]
    return sort_threats(rows)


def sanitized_calls() -> list[dict[str, Any]]:
    """List calls whose parameters the input filter cleaned or rejected: original vs sanitized.

    Returns:
        The newest 100.
    """
    found = []
    for row in _events.with_sanitized_params():
        trace = from_json(row["trace"], {})
        sanitized = trace.get("sanitized") if isinstance(trace, dict) else None
        if isinstance(sanitized, dict) and sanitized:
            found.append({"event_id": row["id"], "ts": row["ts"], "agent_id": row["agent_id"],
                          "task_id": row["task_id"], "tool": row["tool"], "decision": row["decision"], **sanitized})
    return found


def release_path(path: str, task_id: str | None, caller: Caller) -> dict[str, Any]:
    """Release a quarantined path.

    Args:
        path: The path.
        task_id: The task it was quarantined for.
        caller: The Admin.

    Returns:
        ``{path, task_id, released, reason}``.

    Raises:
        NotFoundError: The path is not quarantined.
    """
    if not containment.release_quarantined_path(path, task_id):
        raise NotFoundError(f"No active quarantine for path '{path}' (task {task_id}).")
    return {"path": path, "task_id": task_id, "released": True,
            "reason": f"Path {path} released from quarantine by {caller.user_id}"}


def restricted_agents() -> list[dict[str, Any]]:
    """List downgraded agents with their RUNNING status: contained, not killed.

    Returns:
        Privilege rows with ``contained`` and ``reason``.
    """
    rows = []
    for row in containment.restricted_agents():
        contained, why = containment.is_contained(row["agent_id"])
        rows.append({**row, "contained": contained, "reason": why})
    return rows


def restore_agent(agent_id: str, caller: Caller) -> dict[str, Any]:
    """Restore a downgraded agent's privileges.

    Args:
        agent_id: The agent.
        caller: The Admin.

    Returns:
        The restored state with a reason.

    Raises:
        NotFoundError: Nothing to restore.
    """
    restored = containment.restore_privileges(agent_id)
    if not restored.get("restored"):
        raise NotFoundError(f"Cannot restore {agent_id}: {restored.get('reason', 'no saved privilege state')}.")
    return {**restored, "reason": f"Agent {agent_id} restored to {restored['permissions']} by {caller.user_id}; "
                                  f"status {restored['status']}"}
