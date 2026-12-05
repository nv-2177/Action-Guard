"""The state one tool call carries through the guard's pipeline."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from core.constants import TAINT_PREFIX
from domain.decision_rules import CallFacts
from domain.models import ActionEvent, RiskScore, ToolCallRequest
from domain.risk_budget import thresholds_of
from domain.verdict import Verdict
from services.provenance import get_nodes
from services.risk_budget import get_risk_budget

__all__ = ["TAINT_PREFIX", "InterceptionContext", "Step", "Verdict", "new_context"]


@dataclass
class InterceptionContext:
    """The state one tool call carries through the pipeline."""

    request: ToolCallRequest
    event: ActionEvent
    budget: dict[str, Any]
    trace: dict[str, Any]
    started_at: float
    reasons: list[str] = field(default_factory=list)
    risk: RiskScore = field(default_factory=lambda: RiskScore(reason="not evaluated"))
    exec_params: dict[str, Any] = field(default_factory=dict)
    intent_reason: str = ""
    history: list[dict[str, Any]] = field(default_factory=list)
    approval_id: str | None = None

    @property
    def message(self) -> str:
        """Join every reason collected so far.

        Returns:
            The reasons, space-separated.
        """
        return " ".join(self.reasons)

    def facts(self) -> CallFacts:
        """Summarise the call for the policy floor and the risk budget.

        Returns:
            The call facts.
        """
        return CallFacts(tool=self.request.tool, params=self.request.params, taint=self.event.taint,
                         intent_result=self.event.intent_result, risk=self.risk,
                         thresholds=thresholds_of(self.budget), message=self.message)


Step = Callable[[InterceptionContext], Verdict | None]


def _initial_trace(budget: dict[str, Any], tainted_inputs: list[str]) -> dict[str, Any]:
    return {"stage": None, "floor_rule": None, "intent": None, "taint_sources": tainted_inputs, "chains": [],
            "canary": None, "sanitized": None,
            "thresholds": {"escalate_at": budget["escalate_at"], "block_at": budget["block_at"]}}


def new_context(request: ToolCallRequest, user_id: str, role: str) -> InterceptionContext:
    """Start a call's context; a call fed by a tainted node is tainted, whatever the caller says.

    Args:
        request: The call.
        user_id: The caller.
        role: The caller's role.

    Returns:
        The context.
    """
    event = ActionEvent(task_id=request.task_id, agent_id=request.agent_id, user_id=user_id, role=str(role),
                        tool=request.tool, params=request.params, inputs=request.inputs, taint=request.taint,
                        provenance_ref=request.task_id)
    budget = get_risk_budget()
    tainted_inputs = [node_id for node_id, node in get_nodes(request.inputs).items() if node["tainted"]]
    context = InterceptionContext(request=request, event=event, budget=budget,
                                  trace=_initial_trace(budget, tainted_inputs), started_at=time.perf_counter(),
                                  exec_params=request.params)
    if tainted_inputs and not event.taint:
        event.taint = True
        context.reasons.append(f"{TAINT_PREFIX} from tainted input(s) {tainted_inputs}.")
    return context
