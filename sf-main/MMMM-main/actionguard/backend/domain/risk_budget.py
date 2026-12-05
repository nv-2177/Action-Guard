"""The risk budget: the Admin-set ESCALATE and BLOCK thresholds, and the decision they imply.

The budget only drives the risk-based step (and can tighten the in-scope ``http_get`` ESCALATE to BLOCK); the
policy floor and intent rules run first, so it can never loosen them.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from core.constants import RISK_RANK
from core.enums import RiskLevel

ESCALATE_KEY = "escalate_at"
BLOCK_KEY = "block_at"
BUDGET_KEYS = (ESCALATE_KEY, BLOCK_KEY)
DEFAULT_RISK_BUDGET: dict[str, RiskLevel] = {ESCALATE_KEY: RiskLevel.MEDIUM, BLOCK_KEY: RiskLevel.HIGH}


@dataclass(frozen=True)
class Thresholds:
    """The two levels the budget acts at."""

    escalate_at: RiskLevel
    block_at: RiskLevel

    def reaches_block(self, level: RiskLevel) -> bool:
        """Tell whether a risk level must be blocked.

        Args:
            level: The call's risk level.

        Returns:
            True at or above ``block_at``, and always for CRITICAL.
        """
        return RISK_RANK[level] >= RISK_RANK[self.block_at] or level == RiskLevel.CRITICAL

    def reaches_escalate(self, level: RiskLevel) -> bool:
        """Tell whether a risk level needs human approval.

        Args:
            level: The call's risk level.

        Returns:
            True at or above ``escalate_at``.
        """
        return RISK_RANK[level] >= RISK_RANK[self.escalate_at]


def validate_thresholds(escalate_at: RiskLevel, block_at: RiskLevel) -> None:
    """Check that escalation never starts above blocking.

    Args:
        escalate_at: The ESCALATE level.
        block_at: The BLOCK level.

    Raises:
        ValueError: ``escalate_at`` is above ``block_at``.
    """
    if RISK_RANK[escalate_at] > RISK_RANK[block_at]:
        raise ValueError(f"escalate_at ({escalate_at.value}) must not be above block_at ({block_at.value})")


def saved_level(saved: dict[str, dict[str, Any]], key: str) -> RiskLevel:
    """Read one stored threshold.

    Args:
        saved: Stored rows keyed by setting name.
        key: ``escalate_at`` or ``block_at``.

    Returns:
        The stored level; the strict default when missing or corrupt.
    """
    try:
        return RiskLevel(saved[key]["value"]) if key in saved else DEFAULT_RISK_BUDGET[key]
    except ValueError:
        return DEFAULT_RISK_BUDGET[key]


def describe_budget(saved: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Build the API view of the budget from the stored rows.

    Args:
        saved: Stored rows keyed by setting name (``value``, ``updated_by``, ``ts``).

    Returns:
        ``{escalate_at, block_at, updated_by, ts, reason}``; defaults when nothing was saved.
    """
    escalate, block = saved_level(saved, ESCALATE_KEY), saved_level(saved, BLOCK_KEY)
    last = max(saved.values(), key=lambda row: row["ts"] or 0) if saved else None
    who = f" (set by {last['updated_by']})" if last else " (defaults)"
    return {ESCALATE_KEY: escalate.value, BLOCK_KEY: block.value,
            "updated_by": last["updated_by"] if last else None, "ts": last["ts"] if last else None,
            "reason": (f"Risk budget: ESCALATE at {escalate.value} or above, BLOCK at {block.value} "
                       f"or above; the policy floor and intent rules are applied first and cannot be loosened{who}")}


def thresholds_of(budget: dict[str, Any]) -> Thresholds:
    """Read the thresholds from a budget view.

    Args:
        budget: The dict ``describe_budget`` returns.

    Returns:
        The thresholds.
    """
    return Thresholds(escalate_at=RiskLevel(budget[ESCALATE_KEY]), block_at=RiskLevel(budget[BLOCK_KEY]))
