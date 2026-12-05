"""The decision pipeline for every tool call.

``intercept`` is a short orchestrator over the named, single-purpose steps in ``guard.steps``, which share one
``InterceptionContext`` (``guard.context``)::

  check_tool_and_rbac -> [check_containment -> run_input_filter -> verify_intent_step -> run_canary
  -> score_risk -> detect_chains] -> apply_policy_floor -> apply_risk_budget -> finalize

The bracketed steps call the teammates' engines; a ``TeammateFailure`` in any of them means BLOCK (fail
closed). ``finalize`` records the decision, contains the agent or opens an approval, runs the tool only on
ALLOW (with the input filter's sanitized params), logs the event, checkpoints and records provenance. Every
path sets a reason (Rule 7).
"""

from __future__ import annotations

import time
from collections.abc import Sequence

from core.constants import FAIL_CLOSED_SCORE, MS_PER_SECOND, TAINT_PREFIX
from core.enums import Decision, RiskLevel, Stage
from core.errors import TeammateFailure
from domain.explain import explain_decision
from domain.models import RiskScore, ToolCallRequest, ToolCallResponse
from domain.verdict import Verdict
from guard.context import InterceptionContext, Step, new_context
from guard.contracts import check_contain_result
from guard.provenance import record_provenance
from guard.steps import (
    apply_policy_floor,
    apply_risk_budget,
    check_containment,
    check_tool_and_rbac,
    detect_chains,
    run_canary,
    run_input_filter,
    score_risk,
    verify_intent_step,
)
from guard.teammates import call_teammate, save_checkpoint_after_allow
from services import audit, containment
from services.approvals import open_approval
from services.sandbox import run_tool

__all__ = ["TEAMMATE_STEPS", "finalize", "first_verdict", "intercept", "run_teammate_steps"]

LATENCY_DIGITS = 3

TEAMMATE_STEPS: tuple[Step, ...] = (check_containment, run_input_filter, verify_intent_step, run_canary,
                                    score_risk, detect_chains)


def _record_verdict(context: InterceptionContext, verdict: Verdict) -> None:
    """Copy the verdict, risk and explanation onto the event."""
    event, risk = context.event, context.risk
    event.decision, event.reason = verdict.decision, verdict.reason
    event.risk_score, event.risk_level, event.risk_factors = risk.score, risk.level, list(risk.factors)
    context.trace["stage"], context.trace["floor_rule"] = verdict.stage.value, verdict.floor_rule
    context.trace["why"] = explain_decision(event, risk, context.trace)
    event.trace = context.trace


def _contain_agent(context: InterceptionContext) -> None:
    """Ask M3 to contain the agent; the decision stays CONTAIN even if that fails."""
    event = context.event
    try:
        _, outcome = call_teammate("containment.contain (M3)", lambda: containment.contain(event, event.reason),
                                   check_contain_result)
    except TeammateFailure as failure:
        outcome = f"containment failed: {failure}"
    event.reason += f" | {outcome}"


def _apply_side_effects(context: InterceptionContext) -> None:
    """CONTAIN: contain the agent. ESCALATE: open an approval that must be decided within the TTL."""
    if context.event.decision == Decision.CONTAIN:
        _contain_agent(context)
    elif context.event.decision == Decision.ESCALATE:
        context.approval_id = open_approval(context.event)


def _append_inherited_taint(context: InterceptionContext) -> None:
    """Make sure an inherited-taint reason reaches the event's reason."""
    first = context.reasons[0] if context.reasons else ""
    if first.startswith(TAINT_PREFIX) and first not in context.event.reason:
        context.event.reason += f" | {first}"


def finalize(context: InterceptionContext, verdict: Verdict) -> ToolCallResponse:
    """Apply the verdict: side effects, the tool (ALLOW only), the ledger, a checkpoint and provenance.

    Args:
        context: The call.
        verdict: The decision.

    Returns:
        The response for the agent.
    """
    event = context.event
    _record_verdict(context, verdict)
    _apply_side_effects(context)
    elapsed_ms = (time.perf_counter() - context.started_at) * MS_PER_SECOND
    event.latency_ms = round(elapsed_ms, LATENCY_DIGITS)   # guard overhead, excludes the tool
    is_allowed = verdict.decision == Decision.ALLOW
    result = run_tool(event.tool, context.exec_params) if is_allowed else None
    _append_inherited_taint(context)
    event.reason += f" ({event.latency_ms:.1f} ms)"
    audit.log_decision(event)
    if is_allowed:
        save_checkpoint_after_allow(event)
    output_node_id = record_provenance(event, result)
    return ToolCallResponse(event_id=event.id, decision=verdict.decision, reason=event.reason, risk=context.risk,
                            intent_result=event.intent_result, approval_id=context.approval_id, result=result,
                            output_node_id=output_node_id)


def first_verdict(context: InterceptionContext, steps: Sequence[Step]) -> Verdict | None:
    """Run steps in order until one returns a verdict.

    Args:
        context: The call.
        steps: The steps.

    Returns:
        The first verdict, or None.
    """
    for step in steps:
        verdict = step(context)
        if verdict:
            return verdict
    return None


def run_teammate_steps(context: InterceptionContext) -> Verdict | None:
    """Run the steps that call M2/M3; any ``TeammateFailure`` means BLOCK with a CRITICAL risk (fail closed).

    Args:
        context: The call.

    Returns:
        A verdict, or None.
    """
    try:
        return first_verdict(context, TEAMMATE_STEPS)
    except TeammateFailure as failure:
        context.risk = RiskScore(score=FAIL_CLOSED_SCORE, level=RiskLevel.CRITICAL, reason=f"Fail closed: {failure}")
        return Verdict(Decision.BLOCK, f"Fail closed: {failure}. {context.message}", Stage.FAIL_CLOSED)


def intercept(request: ToolCallRequest, user_id: str, role: str) -> ToolCallResponse:
    """Decide one tool call through the whole pipeline (see the module docstring) and log it.

    Args:
        request: The call the agent wants to make.
        user_id: The caller (the token's subject).
        role: The caller's role (from the token).

    Returns:
        The decision, its reason, the risk score, the intent result, and the tool output only on ALLOW.
    """
    context = new_context(request, user_id, role)
    verdict = (check_tool_and_rbac(context) or run_teammate_steps(context) or apply_policy_floor(context)
               or apply_risk_budget(context))
    return finalize(context, verdict)
