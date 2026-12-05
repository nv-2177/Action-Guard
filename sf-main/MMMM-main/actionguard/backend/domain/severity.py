"""Containment severity and the graduated response each level gets.

Any shape of risk (RiskScore, number, level name, dict) maps to one level.
"""

from __future__ import annotations

from typing import Any

from core.constants import CRITICAL_AT, HIGH_AT, MEDIUM_AT
from core.enums import ContainmentPolicy, RiskLevel

RESPONSE: dict[str, str] = {
    RiskLevel.LOW: ContainmentPolicy.LOG, RiskLevel.MEDIUM: ContainmentPolicy.ESCALATE,
    RiskLevel.HIGH: ContainmentPolicy.CONTAIN, RiskLevel.CRITICAL: ContainmentPolicy.CONTAIN_ALERT,
}
SEVERITY_RANK: dict[str, int] = {RiskLevel.LOW: 0, RiskLevel.MEDIUM: 1, RiskLevel.HIGH: 2, RiskLevel.CRITICAL: 3}
CONTAINING_POLICIES = frozenset({ContainmentPolicy.CONTAIN, ContainmentPolicy.CONTAIN_ALERT})


def severity_for_score(value: float) -> str:
    """Map a 0-100 score to a severity (the same bands as the risk engine).

    Args:
        value: The score.

    Returns:
        The severity name.
    """
    if value >= CRITICAL_AT:
        return RiskLevel.CRITICAL.value
    if value >= HIGH_AT:
        return RiskLevel.HIGH.value
    return RiskLevel.MEDIUM.value if value >= MEDIUM_AT else RiskLevel.LOW.value


def _parse_level(value: Any) -> str | None:
    try:
        return RiskLevel(str(getattr(value, "value", value)).upper()).value
    except ValueError:
        return None


def _declared_level(risk: Any) -> Any:
    level = getattr(risk, "level", None)
    if level is None and isinstance(risk, dict):
        level = risk.get("level")
    return level


def _numeric_score(risk: Any) -> float:
    raw = getattr(risk, "score", risk.get("score", 0) if isinstance(risk, dict) else risk)
    try:
        return float(0 if raw is None else raw)
    except (TypeError, ValueError):
        return 0.0


def assess_severity(risk_score: object) -> str:
    """Adapt a RiskScore, numeric score, level enum, level name or dict to one severity.

    Args:
        risk_score: The risk in any of those shapes.

    Returns:
        LOW, MEDIUM, HIGH or CRITICAL (an unreadable value is LOW).
    """
    level = _declared_level(risk_score)
    parsed = _parse_level(level) if level is not None else None
    if parsed is None and isinstance(risk_score, str):
        parsed = _parse_level(risk_score)
    return parsed or severity_for_score(_numeric_score(risk_score))


def highest_severity(levels: list[str]) -> str:
    """Pick the most severe level.

    Args:
        levels: Severity names (unknown names rank lowest).

    Returns:
        The highest.
    """
    return max(levels, key=lambda level: SEVERITY_RANK.get(level, 0))
