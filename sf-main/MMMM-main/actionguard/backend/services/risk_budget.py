"""The Admin-set risk budget, stored in ``policy_settings``."""

from __future__ import annotations

import time
from typing import Any

from core.enums import RiskLevel
from core.errors import InvalidRequestError
from domain.risk_budget import BLOCK_KEY, ESCALATE_KEY, describe_budget, validate_thresholds
from storage.repositories.policy_settings import PolicySettingsRepository

_settings = PolicySettingsRepository()


def get_risk_budget() -> dict[str, Any]:
    """Return the current budget.

    Returns:
        ``{escalate_at, block_at, updated_by, ts, reason}``; defaults when nothing was saved.
    """
    return describe_budget(_settings.risk_budget())


def set_risk_budget(escalate_at: RiskLevel, block_at: RiskLevel, user_id: str) -> dict[str, Any]:
    """Save new thresholds.

    Args:
        escalate_at: The ESCALATE level.
        block_at: The BLOCK level.
        user_id: The Admin changing them.

    Returns:
        The saved budget.

    Raises:
        InvalidRequestError: ``escalate_at`` is above ``block_at`` (422).
    """
    try:
        validate_thresholds(escalate_at, block_at)
    except ValueError as e:
        raise InvalidRequestError(str(e)) from e
    _settings.save({ESCALATE_KEY: escalate_at.value, BLOCK_KEY: block_at.value}, user_id, time.time())
    return get_risk_budget()
