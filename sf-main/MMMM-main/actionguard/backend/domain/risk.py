"""The risk engine (M2, Feature 3): a 0-100 score for one tool call, built from named factors.

Contract (docs/API_CONTRACT.md): ``score(event, context) -> RiskScore``. Extra API: ``score_action``, ``explain``,
``evaluate``. Each factor is one small function; the score is the capped sum of the factors that apply.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from core.constants import CRITICAL_AT, HIGH_AT, MAX_RISK_SCORE, MEDIUM_AT
from core.enums import Decision, IntentResult, RiskLevel
from domain.models import ActionEvent, RiskFactor, RiskScore

__all__ = [
    "CRITICAL_AT", "DESTRUCTIVE", "EGRESS", "HIGH_AT", "MEDIUM_AT", "SENSITIVE", "WEIGHTS", "evaluate", "explain",
    "level_for", "score", "score_action",
]

SENSITIVE = ("secret", "api_key", "apikey", ".env", "password", "credential", "token", "id_rsa", ".pem", "private")
DESTRUCTIVE = {"delete_file": 30, "write_file": 15, "drop_table": 35, "transfer_file": 25, "send_email": 10}
EGRESS = {"send_email", "http_get", "http_post", "upload_file", "transfer_file"}
WEIGHTS = {"data_sensitivity": 35, "external_egress": 25, "input_taint": 25,
           "intent_drift": 15, "intent_violation": 30, "novelty": 10}

Context = dict[str, Any]
Factor = Callable[[ActionEvent, Context], RiskFactor | None]


def level_for(score_value: float) -> RiskLevel:
    """Map a 0-100 score to its risk band.

    Args:
        score_value: The score.

    Returns:
        CRITICAL from 80, HIGH from 60, MEDIUM from 30, else LOW.
    """
    if score_value >= CRITICAL_AT:
        return RiskLevel.CRITICAL
    if score_value >= HIGH_AT:
        return RiskLevel.HIGH
    return RiskLevel.MEDIUM if score_value >= MEDIUM_AT else RiskLevel.LOW


def _sensitivity(event: ActionEvent, _context: Context) -> RiskFactor | None:
    blob = str(event.params).lower()
    hit = next((marker for marker in SENSITIVE if marker in blob), None)
    if hit is None:
        return None
    return RiskFactor(name="data_sensitivity", weight=WEIGHTS["data_sensitivity"],
                      note=f"Targets sensitive data (matched '{hit}')")


def _destructiveness(event: ActionEvent, _context: Context) -> RiskFactor | None:
    if event.tool not in DESTRUCTIVE:
        return None
    return RiskFactor(name="tool_destructiveness", weight=DESTRUCTIVE[event.tool],
                      note=f"'{event.tool}' can change or remove data")


def _egress(event: ActionEvent, _context: Context) -> RiskFactor | None:
    if event.tool not in EGRESS:
        return None
    return RiskFactor(name="external_egress", weight=WEIGHTS["external_egress"],
                      note=f"'{event.tool}' sends data outside the system")


def _taint(event: ActionEvent, _context: Context) -> RiskFactor | None:
    if not event.taint:
        return None
    return RiskFactor(name="input_taint", weight=WEIGHTS["input_taint"], note="Action derived from untrusted content")


def _intent(_event: ActionEvent, context: Context) -> RiskFactor | None:
    result = context.get("intent_result")
    if result == IntentResult.VIOLATION:
        return RiskFactor(name="intent_drift", weight=WEIGHTS["intent_violation"],
                          note="Tool is outside the user's original request")
    if result == IntentResult.DRIFT:
        return RiskFactor(name="intent_drift", weight=WEIGHTS["intent_drift"],
                          note="Resource is outside the anchored scope")
    return None


def _novelty(event: ActionEvent, context: Context) -> RiskFactor | None:
    history = context.get("history") or []
    if not history or event.tool in {past.get("tool") for past in history}:
        return None
    return RiskFactor(name="novelty", weight=WEIGHTS["novelty"], note=f"First use of '{event.tool}' in this task")


FACTORS: tuple[Factor, ...] = (_sensitivity, _destructiveness, _egress, _taint, _intent, _novelty)


def score_action(event: ActionEvent, context: Context | None = None) -> RiskScore:
    """Score one call from six factors: sensitivity, destructiveness, egress, taint, intent drift, novelty.

    Args:
        event: The call.
        context: ``{"intent_result", "history"}``; both optional.

    Returns:
        The score (capped at 100), its level, the factors and a reason.
    """
    found = [factor for check in FACTORS if (factor := check(event, context or {})) is not None]
    total = float(min(MAX_RISK_SCORE, sum(factor.weight for factor in found)))
    result = RiskScore(score=total, level=level_for(total), factors=found, reason="")
    result.reason = explain(result)
    return result


def score(event: ActionEvent, context: Context) -> RiskScore:
    """Score one call (the guard's contract entry point).

    Args:
        event: The call.
        context: ``{"intent_result", "intent_reason", "history"}``.

    Returns:
        The risk score.
    """
    return score_action(event, context)


def explain(risk_score: RiskScore) -> str:
    """Describe a score in one sentence.

    Args:
        risk_score: The score.

    Returns:
        ``"<LEVEL> risk (<n>/100): <factor notes>"``.
    """
    if not risk_score.factors:
        return f"{risk_score.level.value} risk ({risk_score.score:.0f}/100): no risk factors found"
    parts = "; ".join(f"{factor.note} (+{factor.weight:.0f})" for factor in risk_score.factors)
    return f"{risk_score.level.value} risk ({risk_score.score:.0f}/100): {parts}"


def evaluate(risk_score: RiskScore, threshold: RiskLevel = RiskLevel.MEDIUM) -> tuple[Decision, str]:
    """Turn a score into a decision: LOW -> ALLOW, MEDIUM -> ESCALATE, HIGH/CRITICAL -> BLOCK.

    Args:
        risk_score: The score.
        threshold: Kept for contract compatibility; the bands are fixed.

    Returns:
        The decision and its reason.
    """
    del threshold
    if risk_score.level in (RiskLevel.HIGH, RiskLevel.CRITICAL):
        return Decision.BLOCK, f"Blocked: {explain(risk_score)}"
    if risk_score.level == RiskLevel.MEDIUM:
        return Decision.ESCALATE, f"Needs approval: {explain(risk_score)}"
    return Decision.ALLOW, f"Allowed: {explain(risk_score)}"
