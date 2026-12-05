"""What a valid answer from each teammate engine looks like (docs/API_CONTRACT.md).

Each ``check_*`` returns ``(valid, reason)``: whether a return value matches the contract, and why (Rule 7). The
guard checks every teammate answer with these before using it, and ``tests/test_contracts.py`` uses the same
functions, so the guard and the contract tests agree on what a valid answer is.
"""

from __future__ import annotations

from core.constants import MAX_RISK_SCORE
from domain.models import Checkpoint, ContainmentAction, RiskScore

__all__ = [
    "check_authorize_operation_result", "check_canary_result", "check_chain_result", "check_contain_result",
    "check_filter_result", "check_is_contained_result", "check_risk_result", "check_save_checkpoint_result",
]

FILTER_KEYS = ("sanitized", "detected", "rejected", "explanation")


def _as_tuple(out: object, size: int) -> tuple[object, ...] | str:
    """The value as a tuple of this size, or why it is not one."""
    if not isinstance(out, tuple) or len(out) != size:
        return f"{type(out).__name__} {out!r:.80}, expected a {size}-tuple"
    return out


def _reason_problem(reason: object) -> str | None:
    return None if isinstance(reason, str) and reason.strip() else f"reason {reason!r:.40} (must be a non-empty str)"


def _verdict(problem: str | None, ok_reason: str) -> tuple[bool, str]:
    return (False, problem) if problem else (True, ok_reason)


def check_risk_result(out: object) -> tuple[bool, str]:
    """Check that a teammate's answer is a valid RiskScore (0-100, with a reason).

    Args:
        out: The return value.

    Returns:
        (valid, reason).
    """
    if not isinstance(out, RiskScore):
        return False, f"{type(out).__name__}, expected RiskScore"
    if not 0 <= out.score <= MAX_RISK_SCORE:
        return False, f"score {out.score}, expected 0-{MAX_RISK_SCORE}"
    return _verdict(_reason_problem(out.reason), f"valid RiskScore ({out.level.value}, {out.score:.0f})")


def check_canary_result(out: object) -> tuple[bool, str]:
    """Check that a teammate's answer is a valid (hit, canary_id, reason) tuple.

    Args:
        out: The return value.

    Returns:
        (valid, reason).
    """
    values = _as_tuple(out, 3)
    if isinstance(values, str):
        return False, values
    hit, canary_id, reason = values
    if not isinstance(hit, bool):
        return False, f"hit {hit!r}, expected bool"
    if not (canary_id is None or isinstance(canary_id, str)) or (hit and not canary_id):
        return False, f"canary_id {canary_id!r}, expected str when hit (else str or None)"
    return _verdict(_reason_problem(reason), f"valid (hit, canary_id, reason) with hit={hit}")


def check_chain_result(out: object) -> tuple[bool, str]:
    """Check that a teammate's answer is a valid (bool, reason) tuple.

    Args:
        out: The return value.

    Returns:
        (valid, reason).
    """
    values = _as_tuple(out, 2)
    if isinstance(values, str):
        return False, values
    flag, reason = values
    if not isinstance(flag, bool):
        return False, f"flag {flag!r}, expected bool"
    return _verdict(_reason_problem(reason), f"valid (bool, reason) with flag={flag}")


def check_is_contained_result(out: object) -> tuple[bool, str]:
    """Check that a teammate's answer is a valid is_contained (bool, reason) tuple.

    Args:
        out: The return value.

    Returns:
        (valid, reason).
    """
    return check_chain_result(out)


def check_authorize_operation_result(out: object) -> tuple[bool, str]:
    """Check that a teammate's answer is a valid authorize_operation (bool, reason) tuple.

    Args:
        out: The return value.

    Returns:
        (valid, reason).
    """
    return check_chain_result(out)


def check_filter_result(out: object) -> tuple[bool, str]:
    """Check that a teammate's answer is a valid input-filter dict (sanitized, detected, rejected, explanation).

    Args:
        out: The return value.

    Returns:
        (valid, reason).
    """
    if not isinstance(out, dict):
        return False, f"{type(out).__name__}, expected a dict"
    missing = [key for key in FILTER_KEYS if key not in out]
    if missing:
        return False, f"dict without {missing}"
    if not isinstance(out["detected"], bool) or not isinstance(out["rejected"], bool):
        return False, "detected/rejected must be bool"
    if out["detected"] and not out["rejected"] and not isinstance(out["sanitized"], dict):
        return False, f"sanitized {out['sanitized']!r:.40}, expected the cleaned params dict"
    return _verdict(_reason_problem(out["explanation"]), f"valid filter result with detected={out['detected']}")


def check_contain_result(out: object) -> tuple[bool, str]:
    """Check that a teammate's answer is a valid (ContainmentAction, reason) tuple.

    Args:
        out: The return value.

    Returns:
        (valid, reason).
    """
    values = _as_tuple(out, 2)
    if isinstance(values, str):
        return False, values
    action, reason = values
    if not isinstance(action, ContainmentAction):
        return False, f"{type(action).__name__}, expected ContainmentAction"
    return _verdict(_reason_problem(reason), f"valid (ContainmentAction, reason) for {action.target}")


def check_save_checkpoint_result(out: object) -> tuple[bool, str]:
    """Check that a teammate's answer is a valid (Checkpoint, reason) tuple.

    Args:
        out: The return value.

    Returns:
        (valid, reason).
    """
    values = _as_tuple(out, 2)
    if isinstance(values, str):
        return False, values
    checkpoint, reason = values
    if not isinstance(checkpoint, Checkpoint):
        return False, f"{type(checkpoint).__name__}, expected Checkpoint"
    return _verdict(_reason_problem(reason), f"valid (Checkpoint, reason) {checkpoint.id}")
