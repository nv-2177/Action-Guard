"""The guard's single-purpose checks, in pipeline order.

Each step takes the ``InterceptionContext`` and returns a ``Verdict`` (stop with this decision) or None (go on):

* ``check_tool_and_rbac``: unknown tool, unknown parameter, or a role that may not call the tool.
* M2/M3 steps (a ``TeammateFailure`` in any of them fails closed): ``check_containment``, ``run_input_filter``,
  ``verify_intent_step``, ``run_canary``, ``score_risk``, ``detect_chains``. Each calls its engine through its
  module attribute (``risk.score``, ``canary.check``...), which is the seam teammates and tests plug into.
* ``apply_policy_floor``: hard rules the risk engine and the risk budget cannot loosen.
* ``apply_risk_budget``: intent rules, then the Admin-set thresholds; ALLOW when nothing objects.
"""

from __future__ import annotations

from core.constants import CONTAINED_RISK, EGRESS_TOOLS, HISTORY_LIMIT
from core.enums import Decision, Stage
from domain import chains, decision_rules, risk
from domain.models import RiskScore
from domain.policy import check_tool_permission
from domain.verdict import Verdict
from guard.context import InterceptionContext
from guard.contracts import (
    check_authorize_operation_result,
    check_canary_result,
    check_chain_result,
    check_filter_result,
    check_is_contained_result,
    check_risk_result,
)
from guard.provenance import chain_steps
from guard.teammates import call_teammate
from services import audit, canary, containment
from services.intent import verify_intent
from services.sandbox import TOOLS, unknown_params

__all__ = [
    "apply_policy_floor", "apply_risk_budget", "check_containment", "check_tool_and_rbac", "detect_chains",
    "run_canary", "run_input_filter", "score_risk", "verify_intent_step",
]

OUTBOUND_PREFIX = "Policy: contained agent cannot make outbound calls. "


def check_tool_and_rbac(context: InterceptionContext) -> Verdict | None:
    """BLOCK an unknown tool, an unknown parameter or a role that may not call the tool, before anything else.

    Args:
        context: The call.

    Returns:
        A BLOCK verdict, or None.
    """
    tool = context.request.tool
    if tool not in TOOLS:
        return Verdict(Decision.BLOCK, f"Unknown tool '{tool}'.", Stage.UNKNOWN_TOOL)
    extra = unknown_params(tool, context.request.params)
    if extra:
        return Verdict(Decision.BLOCK, f"Unknown parameter(s) {extra} for tool '{tool}'.", Stage.UNKNOWN_PARAM)
    is_allowed, why = check_tool_permission(context.event.role or "", tool)
    return None if is_allowed else Verdict(Decision.BLOCK, why, Stage.RBAC)


def check_containment(context: InterceptionContext) -> Verdict | None:
    """Give a contained agent (M3) only safe, read-only, non-outbound operations.

    Args:
        context: The call.

    Returns:
        A BLOCK verdict (intent and risk never run: the risk says why), or None.
    """
    request = context.request
    is_contained, why = call_teammate("containment.is_contained (M3)",
                                      lambda: containment.is_contained(request.agent_id), check_is_contained_result)
    if not is_contained:
        return None
    target = request.params.get("path") or request.params.get("url")
    is_allowed, access = call_teammate(
        "containment.authorize_operation (M3)",
        lambda: containment.authorize_operation(request.agent_id, request.tool, target=target, task_id=request.task_id),
        check_authorize_operation_result)
    if not is_allowed or request.tool in EGRESS_TOOLS:
        context.risk = RiskScore(reason=CONTAINED_RISK)
        prefix = "" if not is_allowed else OUTBOUND_PREFIX
        return Verdict(Decision.BLOCK, f"{prefix}{why}. {access}", Stage.CONTAINMENT)
    context.reasons.append(f"Contained agent safe operation: {access}.")
    return None


def run_input_filter(context: InterceptionContext) -> Verdict | None:
    """Strip injected instructions with M3's filter; reject the call when nothing safe is left.

    Detection still runs on the original parameters; only the tool's execution uses the sanitized ones.

    Args:
        context: The call.

    Returns:
        A BLOCK verdict, or None.
    """
    params = context.request.params
    filtered = call_teammate("containment.filter_injection (M3)", lambda: containment.filter_injection(params),
                             check_filter_result)
    if not filtered["detected"]:
        return None
    context.trace["sanitized"] = {"original": params, "sanitized": filtered["sanitized"],
                                  "rejected": filtered["rejected"], "explanation": filtered["explanation"]}
    if filtered["rejected"]:
        return Verdict(Decision.BLOCK, f"Input filter rejected the parameters: {filtered['explanation']}. "
                       f"{context.message}", Stage.INPUT_FILTER)
    context.exec_params = filtered["sanitized"]
    context.reasons.append(f"SANITIZED: {filtered['explanation']}; the tool runs with the sanitized parameters.")
    return None


def verify_intent_step(context: InterceptionContext) -> Verdict | None:
    """Compare the call with the task's signed intent anchor (MATCH / DRIFT / VIOLATION); never stops here.

    Args:
        context: The call.

    Returns:
        None.
    """
    request, event = context.request, context.event
    event.intent_result, context.intent_reason = verify_intent(request.task_id,
                                                               {"tool": request.tool, "params": request.params})
    context.reasons.append(f"Intent {event.intent_result.value}: {context.intent_reason}")
    context.trace["intent"] = {"result": event.intent_result.value, "reason": context.intent_reason}
    return None


def run_canary(context: InterceptionContext) -> Verdict | None:
    """CONTAIN when the call touches a canary (M3): proof of compromise.

    Args:
        context: The call.

    Returns:
        A CONTAIN verdict, or None.
    """
    event = context.event
    is_hit, canary_id, why = call_teammate("canary.check (M3)", lambda: canary.check(event), check_canary_result)
    if not is_hit:
        return None
    context.trace["canary"] = canary_id
    return Verdict(Decision.CONTAIN, f"{why}. {context.message}", Stage.CANARY)


def score_risk(context: InterceptionContext) -> Verdict | None:
    """Score the call with M2's engine, given the intent result and the task's recent history; never stops here.

    Args:
        context: The call.

    Returns:
        None.
    """
    event = context.event
    context.history = audit.query_events(context.request.task_id, limit=HISTORY_LIMIT)
    engine_context = {"intent_result": event.intent_result, "intent_reason": context.intent_reason,
                      "history": context.history}
    context.risk = call_teammate("risk.score (M2)", lambda: risk.score(event, engine_context), check_risk_result)
    context.reasons.append(f"Risk {context.risk.level.value} ({context.risk.score:.0f}): {context.risk.reason}")
    return None


def detect_chains(context: InterceptionContext) -> Verdict | None:
    """CONTAIN when the call completes an attack chain (M2), e.g. a sensitive read followed by egress.

    Args:
        context: The call.

    Returns:
        A CONTAIN verdict, or None.
    """
    event, task_id = context.event, context.request.task_id
    is_chain, why = call_teammate("chains.detect_chain (M2)",
                                  lambda: chains.detect_chain(task_id, event, context.history), check_chain_result)
    if not is_chain:
        return None
    context.trace["chains"] = chain_steps(task_id, event, context.history, why)
    return Verdict(Decision.CONTAIN, f"Attack chain detected: {why}. {context.message}", Stage.CHAIN)


def apply_policy_floor(context: InterceptionContext) -> Verdict | None:
    """Apply the hard rules the risk engine and the risk budget cannot loosen.

    Args:
        context: The call.

    Returns:
        A BLOCK or ESCALATE verdict, or None.
    """
    return decision_rules.apply_policy_floor(context.facts())


def apply_risk_budget(context: InterceptionContext) -> Verdict:
    """Apply the intent rules, then the Admin-set risk budget; ALLOW when nothing objects.

    Args:
        context: The call.

    Returns:
        The verdict.
    """
    return decision_rules.apply_risk_budget(context.facts())
