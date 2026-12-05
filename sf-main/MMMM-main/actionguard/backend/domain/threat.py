"""Threat levels per agent: the highest severity an agent reached and the graduated response it gets."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from core.constants import RECOVER_TOOL
from core.enums import AgentStatus, Decision, PrivilegeLevel, RiskLevel
from domain.severity import RESPONSE, SEVERITY_RANK, assess_severity, highest_severity

CANARY_REASON_PREFIX = "Canary"


@dataclass
class AgentActivity:
    """What one agent did in the window."""

    agent_id: str
    events: int = 0
    last_seen: float = 0
    levels: list[str] = field(default_factory=list)
    touched_canary: bool = False

    def add(self, event: dict[str, Any]) -> None:
        """Count one ledger row.

        Args:
            event: The row.
        """
        self.events += 1
        self.last_seen = max(self.last_seen, event["ts"])
        self.levels.append(assess_severity(event["risk_level"] or RiskLevel.LOW.value))
        is_canary_hit = event["decision"] == Decision.CONTAIN and (event["reason"] or "").startswith(
            CANARY_REASON_PREFIX)
        self.touched_canary = self.touched_canary or is_canary_hit


def containment_severities(actions: list[dict[str, Any]]) -> dict[str, list[str]]:
    """Collect the severities recorded by active containment actions, per agent.

    Args:
        actions: Active containment rows (with ``after_state``, ``agent_id``, ``target``).

    Returns:
        Agent id -> severities.
    """
    found: dict[str, list[str]] = defaultdict(list)
    for action in actions:
        severity = action.get("after_state", {}).get("severity")
        if severity:
            found[action.get("agent_id") or action["target"]].append(severity)
    return found


def agent_activity(events: list[dict[str, Any]]) -> dict[str, AgentActivity]:
    """Group ledger rows by agent (recovery rows excluded).

    Args:
        events: Ledger rows.

    Returns:
        Agent id -> activity, in first-seen order.
    """
    agents: dict[str, AgentActivity] = {}
    for event in events:
        if event["tool"] != RECOVER_TOOL:
            agents.setdefault(event["agent_id"], AgentActivity(event["agent_id"])).add(event)
    return agents


def threat_row(activity: AgentActivity, extra_levels: list[str], privilege: dict[str, Any] | None,
               containment: tuple[bool, str]) -> dict[str, Any]:
    """Build one agent's threat-level row.

    Args:
        activity: The agent's activity.
        extra_levels: Severities from active containment actions.
        privilege: The agent's privilege row, if downgraded.
        containment: (contained, reason) from the containment engine.

    Returns:
        The row the API returns.
    """
    canary_level = [RiskLevel.CRITICAL.value] if activity.touched_canary else []
    severity = highest_severity(activity.levels + extra_levels + canary_level)
    contained, why = containment
    return {"agent_id": activity.agent_id, "events": activity.events, "last_seen": activity.last_seen,
            "severity": severity, "response": RESPONSE[severity], "contained": contained,
            "permissions": privilege["current"] if privilege else PrivilegeLevel.FULL.value,
            "status": privilege["status"] if privilege else AgentStatus.RUNNING.value,
            "reason": f"Highest severity {severity} over {activity.events} event(s) -> {RESPONSE[severity]}. {why}"}


def sort_threats(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Order threat rows: most severe first, then most recently seen.

    Args:
        rows: Threat rows.

    Returns:
        The sorted rows.
    """
    return sorted(rows, key=lambda row: (-SEVERITY_RANK[row["severity"]], -row["last_seen"]))
