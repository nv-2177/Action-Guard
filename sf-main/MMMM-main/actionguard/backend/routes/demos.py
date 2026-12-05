"""Demos and the Attack Lab: ``/demo/run``, ``/demo/canary``, ``/demo/scenario``, ``/demo/scenarios``."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter

from core.constants import CAN_RUN, CAN_VIEW
from domain.caller import require
from domain.models import ScenarioRequest
from guard import attack_lab
from routes.deps import CurrentCaller

router = APIRouter()


@router.post("/demo/run")
def demo_run(caller: CurrentCaller) -> dict[str, Any]:
    """Run the hidden-white-text PDF attack end to end through the guard."""
    require(caller, CAN_RUN, "run the demo")
    return attack_lab.demo_run(caller)


@router.post("/demo/canary")
def demo_canary(caller: CurrentCaller) -> dict[str, Any]:
    """A compromised finance agent reads the payroll decoy and is CONTAINed; its exfiltration is blocked."""
    require(caller, CAN_RUN, "run the demo")
    return attack_lab.demo_canary(caller)


@router.post("/demo/scenario")
def demo_scenario(body: ScenarioRequest, caller: CurrentCaller) -> dict[str, Any]:
    """Attack Lab: run one scenario through the real guard with a fresh task and a fresh naive agent."""
    require(caller, CAN_RUN, "run the Attack Lab")
    return attack_lab.run_scenario(body, caller)


@router.get("/demo/scenarios")
def list_scenarios(caller: CurrentCaller) -> list[dict[str, Any]]:
    """The Attack Lab's scenarios: id, title, the user's prompt, the signed scope and the expected outcome."""
    require(caller, CAN_VIEW, "view the Attack Lab")
    return attack_lab.list_scenarios()
