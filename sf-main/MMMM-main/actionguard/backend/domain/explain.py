"""Explainability: plain sentences built from what the guard actually evaluated (the decision trace)."""

from __future__ import annotations

from typing import Any

from core.constants import NOT_EVALUATED
from core.enums import Stage
from domain.models import ActionEvent, RiskScore

STAGE_TEXT: dict[str, str] = {
    Stage.UNKNOWN_TOOL: "the tool check (the tool is not registered)",
    Stage.UNKNOWN_PARAM: "the parameter check (the tool does not take that parameter)",
    Stage.RBAC: "the role check (RBAC)", Stage.CONTAINMENT: "the containment check (the agent is contained)",
    Stage.INPUT_FILTER: "the input filter", Stage.CANARY: "the canary check", Stage.CHAIN: "attack-chain detection",
    Stage.FAIL_CLOSED: "a failing security module (fail closed)", Stage.POLICY_FLOOR: "the policy floor",
    Stage.RISK_BUDGET: "the risk budget", Stage.INTENT: "intent verification", Stage.ALLOWED: "every check passing",
}
Trace = dict[str, Any]


def _risk_sentences(risk: RiskScore, trace: Trace) -> list[str]:
    if risk.reason.startswith(NOT_EVALUATED) or risk.reason == "":
        return [f"Risk was not scored: {risk.reason or 'the call was stopped before scoring'}."]
    thresholds = trace.get("thresholds") or {}
    return [f"Risk score {risk.score:.0f}/100 ({risk.level.value}) from {len(risk.factors)} factor(s); the risk "
            f"budget escalates at {thresholds.get('escalate_at', '?')} and blocks at "
            f"{thresholds.get('block_at', '?')}.",
            *(f"Risk factor {factor.name}: {factor.note} (+{factor.weight:.0f})." for factor in risk.factors)]


def _taint_sentence(event: ActionEvent, trace: Trace) -> str:
    if trace.get("taint_sources"):
        return f"Tainted: it used output of untrusted input(s) {', '.join(trace['taint_sources'])}."
    if event.taint:
        return "Tainted: the caller marked the call as derived from untrusted content."
    return "Not tainted: no untrusted input fed this call."


def _evidence_sentences(trace: Trace) -> list[str]:
    """Chains, canary and input-filter findings."""
    why = [f"Attack chain rule '{chain.get('rule')}' matched (steps: {', '.join(chain.get('steps') or [])}): "
           f"{chain.get('note', '')}" for chain in trace.get("chains") or []]
    if trace.get("canary"):
        why.append(f"A canary token ({trace['canary']}) was touched: proof of compromise.")
    sanitized = trace.get("sanitized")
    if sanitized:
        tail = (" Nothing safe was left, so the call was rejected." if sanitized.get("rejected")
                else " The tool runs only with the sanitized parameters.")
        why.append(f"Input filter: {sanitized['explanation']}.{tail}")
    return why


def explain_decision(event: ActionEvent, risk: RiskScore, trace: Trace) -> list[str]:
    """Explain a decision in plain sentences.

    Args:
        event: The decided call.
        risk: Its risk score (possibly "not evaluated").
        trace: The decision trace (stage, floor rule, intent, taint sources, chains, canary, sanitizer).

    Returns:
        One sentence per fact, starting with the deciding stage.
    """
    stage = str(trace.get("stage") or "an unknown stage")
    why = [f"{event.decision.value} was decided at {STAGE_TEXT.get(stage, stage)}."]
    if trace.get("floor_rule"):
        why.append(f"Policy floor rule fired: {trace['floor_rule']}. The risk budget cannot loosen this rule.")
    why += _risk_sentences(risk, trace)
    intent = trace.get("intent")
    why.append(f"Intent {intent['result']}: {intent['reason']}" if intent
               else "Intent was not evaluated: the call was stopped before the intent check.")
    why.append(_taint_sentence(event, trace))
    return why + _evidence_sentences(trace)
