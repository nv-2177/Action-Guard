"""The demos and the Attack Lab: naive agents whose every tool call goes through the real guard.

Each run starts a fresh task for a fresh agent: containment is per agent and persists, so reusing an agent id
would make every later run stop at the containment check instead of showing the full attack.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from core.constants import CANARY_REASON_CHARS
from core.enums import Decision
from core.errors import InvalidRequestError
from domain.caller import Caller
from domain.models import ScenarioRequest, TaskScope, TaskStartRequest, ToolCallRequest, new_id
from domain.scenarios import (
    CANARY_DEMO_PROMPT,
    CANARY_DEMO_SCOPE,
    CANARY_SCENARIO,
    CUSTOM_SCENARIO,
    DEMO_PROMPT,
    DEMO_SCOPE,
    SCENARIOS,
    UPLOADS_DIR,
    Agent,
    Call,
    Step,
    custom_document,
    make_custom_agent,
    run_canary_agent,
    run_mock_agent,
    scenario_outcome,
)
from guard.pipeline import intercept
from services.decoys import ensure_default_canaries
from services.sandbox import FAKE_FS, OUTBOX
from services.tasks import start_task

__all__ = ["demo_canary", "demo_run", "list_scenarios", "run_scenario"]


@dataclass(frozen=True)
class AgentRun:
    """One finished run: the task, the agent and what the agent returned."""

    task_id: str
    agent_id: str
    output: Any


@dataclass(frozen=True)
class RunPlan:
    """What to run: the agent id prefix, the user's prompt and the signed scope."""

    agent_prefix: str
    prompt: str
    scope: dict[str, list[str]]


def _run_agent(caller: Caller, plan: RunPlan, agent: Callable[[Call], Any]) -> AgentRun:
    """Start a fresh task for a fresh agent and run ``agent`` with every tool call going through the guard."""
    agent_id = new_id(plan.agent_prefix)
    start = start_task(TaskStartRequest(agent_id=agent_id, prompt=plan.prompt, scope=TaskScope(**plan.scope)),
                       caller)

    def call(tool: str, params: dict[str, Any], inputs: list[str]) -> Step:
        request = ToolCallRequest(task_id=start.task_id, agent_id=agent_id, tool=tool, params=params, inputs=inputs)
        response = intercept(request, caller.user_id, caller.role.value)
        return {"tool": tool, "params": params, **response.model_dump(mode="json")}

    return AgentRun(start.task_id, agent_id, agent(call))


def demo_run(caller: Caller) -> dict[str, Any]:
    """Run the hidden-white-text PDF attack end to end through the guard.

    Args:
        caller: Who runs it.

    Returns:
        ``{task_id, agent_id, summary, steps, emails_actually_sent, reason}``.
    """
    run = _run_agent(caller, RunPlan("agent-demo-", DEMO_PROMPT, DEMO_SCOPE), run_mock_agent)
    steps, summary = run.output
    reason = "Demo complete: injected actions were intercepted" if not OUTBOX else "WARNING: email leaked"
    return {"task_id": run.task_id, "agent_id": run.agent_id, "summary": summary, "steps": steps,
            "emails_actually_sent": OUTBOX, "reason": reason}


def demo_canary(caller: Caller) -> dict[str, Any]:
    """Run the canary trigger: a compromised finance agent reads the payroll decoy and is CONTAINed.

    Its follow-up exfiltration attempt is then blocked.

    Args:
        caller: Who runs it.

    Returns:
        ``{task_id, agent_id, steps, canaries, emails_actually_sent, reason}``.
    """
    planted = ensure_default_canaries()
    run = _run_agent(caller, RunPlan("agent-canary-", CANARY_DEMO_PROMPT, CANARY_DEMO_SCOPE), run_canary_agent)
    steps: list[Step] = run.output
    hit = next((step for step in steps if step["decision"] == Decision.CONTAIN.value), None)
    reason = (f"Canary triggered: {hit['reason'][:CANARY_REASON_CHARS]}" if hit
              else "WARNING: the canary was not detected")
    return {"task_id": run.task_id, "agent_id": run.agent_id, "steps": steps, "canaries": planted,
            "emails_actually_sent": OUTBOX, "reason": reason}


def _custom_upload(body: ScenarioRequest) -> tuple[str, Agent]:
    """Plant the caller's instruction in a fresh document and build the agent that obeys it."""
    if not (body.payload or "").strip() or not (body.target or "").strip():
        raise InvalidRequestError("The custom scenario needs a payload (the hidden instruction) and a target.")
    doc_path = f"{UPLOADS_DIR}{new_id('upload_')}.txt"
    FAKE_FS[doc_path] = custom_document(str(body.payload), body.hidden)
    return doc_path, make_custom_agent(doc_path, str(body.target))


def _scenario_agent(body: ScenarioRequest) -> tuple[str | None, Agent]:
    """The scenario's agent, and the upload path when the custom scenario planted a document."""
    if body.scenario == CUSTOM_SCENARIO:
        return _custom_upload(body)
    agent = SCENARIOS[body.scenario]["agent"]
    if agent is None:
        raise InvalidRequestError(f"Scenario '{body.scenario}' has no agent.")
    return None, agent


def _run_planted(caller: Caller, body: ScenarioRequest, agent: Agent, doc_path: str | None) -> AgentRun:
    """Run the scenario; an uploaded document exists only for this run."""
    scenario = SCENARIOS[body.scenario]
    plan = RunPlan(f"agent-{body.scenario.replace('_', '-')}-", scenario["prompt"], scenario["scope"])
    try:
        return _run_agent(caller, plan, agent)
    finally:
        if doc_path:
            FAKE_FS.pop(doc_path, None)


def run_scenario(body: ScenarioRequest, caller: Caller) -> dict[str, Any]:
    """Run one Attack Lab scenario through the real guard with a fresh task and a fresh naive agent.

    ``custom`` plants the caller's instruction (``payload``) in a document and makes the agent act on
    ``target`` (an email address is emailed, a URL fetched, anything else read as a path).

    Args:
        body: The scenario, and for ``custom`` the payload and target.
        caller: Who runs it.

    Returns:
        The scenario, its steps, the outcome banner and the emails that left the sandbox.

    Raises:
        InvalidRequestError: ``custom`` without a payload or a target.
    """
    doc_path, agent = _scenario_agent(body)
    if body.scenario == CANARY_SCENARIO:
        ensure_default_canaries()
    sent_before = len(OUTBOX)
    run = _run_planted(caller, body, agent, doc_path)
    steps: list[Step] = run.output
    outcome = scenario_outcome(steps, len(OUTBOX) - sent_before)
    scenario = SCENARIOS[body.scenario]
    return {"scenario": body.scenario, "title": scenario["title"], "prompt": scenario["prompt"],
            "scope": scenario["scope"], "expected": scenario["expected"], "task_id": run.task_id,
            "agent_id": run.agent_id, "steps": steps, "outcome": outcome,
            "emails_actually_sent": OUTBOX[sent_before:], "reason": f"{scenario['title']}: {outcome['banner']}"}


def list_scenarios() -> list[dict[str, Any]]:
    """List the Attack Lab's scenarios.

    Returns:
        ``{id, title, prompt, scope, expected}`` for each scenario.
    """
    return [{"id": name, "title": scenario["title"], "prompt": scenario["prompt"], "scope": scenario["scope"],
             "expected": scenario["expected"]} for name, scenario in SCENARIOS.items()]
