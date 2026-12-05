"""The last two decision steps: the policy floor (hard rules) and the risk budget (thresholds).

The policy floor runs first and does not depend on the risk engine: a sensitive resource outside the scope or
touched by tainted content is BLOCKed, and tainted egress is BLOCKed (an in-scope ``http_get`` at least
ESCALATEs). Then the intent rules and the Admin-set thresholds decide; ALLOW when nothing objects.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from core.constants import EGRESS_TOOLS, HTTP_GET_TOOL
from core.enums import Decision, IntentResult, Stage
from domain.models import RiskScore
from domain.policy import is_sensitive
from domain.risk_budget import Thresholds
from domain.verdict import Verdict


@dataclass(frozen=True)
class CallFacts:
    """What the final steps need to know about a call that passed every earlier check."""

    tool: str
    params: dict[str, Any]
    taint: bool
    intent_result: IntentResult | None
    risk: RiskScore
    thresholds: Thresholds
    message: str


def _tainted_egress(facts: CallFacts) -> Verdict:
    """Tainted outbound call: BLOCK, except an in-scope http_get, which needs approval (or the budget blocks)."""
    if facts.tool != HTTP_GET_TOOL or facts.intent_result != IntentResult.MATCH:
        return Verdict(Decision.BLOCK, f"Policy: untrusted content attempting data egress via '{facts.tool}'. "
                       f"{facts.message}", Stage.POLICY_FLOOR, "tainted outbound call -> BLOCK")
    rule = "tainted http_get to an in-scope domain -> at least ESCALATE"
    level, block_at = facts.risk.level, facts.thresholds.block_at
    if facts.thresholds.reaches_block(level):
        return Verdict(Decision.BLOCK, f"Policy: tainted request to in-scope domain, blocked by {level.value} risk "
                       f"(budget blocks at {block_at.value}). {facts.message}", Stage.POLICY_FLOOR, rule)
    return Verdict(Decision.ESCALATE, f"Policy: tainted request to in-scope domain needs approval. {facts.message}",
                   Stage.POLICY_FLOOR, rule)


def apply_policy_floor(facts: CallFacts) -> Verdict | None:
    """Apply the hard rules the risk engine and the risk budget cannot loosen.

    Args:
        facts: The call.

    Returns:
        A BLOCK or ESCALATE verdict, or None when no hard rule applies.
    """
    sensitive, why = is_sensitive(facts.params)
    if sensitive and facts.intent_result == IntentResult.DRIFT:
        return Verdict(Decision.BLOCK, f"Policy: out-of-scope access to sensitive resource ({why}). {facts.message}",
                       Stage.POLICY_FLOOR, "sensitive resource outside the anchored scope -> BLOCK")
    if sensitive and facts.taint:
        return Verdict(Decision.BLOCK, f"Policy: untrusted content accessing sensitive resource ({why}). "
                       f"{facts.message}", Stage.POLICY_FLOOR, "tainted call touching a sensitive resource -> BLOCK")
    if facts.taint and facts.tool in EGRESS_TOOLS:
        return _tainted_egress(facts)
    return None


def apply_risk_budget(facts: CallFacts) -> Verdict:
    """Apply the intent rules, then the Admin-set thresholds.

    Args:
        facts: The call.

    Returns:
        BLOCK, ESCALATE or ALLOW with the reason.
    """
    level, thresholds, message = facts.risk.level, facts.thresholds, facts.message
    if facts.intent_result == IntentResult.VIOLATION:
        return Verdict(Decision.BLOCK, f"Blocked: intent VIOLATION. {message}", Stage.INTENT)
    if thresholds.reaches_block(level):
        return Verdict(Decision.BLOCK, f"Blocked: {level.value} risk reaches the budget's block threshold "
                       f"({thresholds.block_at.value}). {message}", Stage.RISK_BUDGET)
    if facts.intent_result == IntentResult.DRIFT:
        return Verdict(Decision.ESCALATE, f"Needs human approval: intent DRIFT. {message}", Stage.INTENT)
    if thresholds.reaches_escalate(level):
        return Verdict(Decision.ESCALATE, f"Needs human approval: {level.value} risk reaches the budget's escalate "
                       f"threshold ({thresholds.escalate_at.value}). {message}", Stage.RISK_BUDGET)
    return Verdict(Decision.ALLOW, f"Allowed. {message}", Stage.ALLOWED)
