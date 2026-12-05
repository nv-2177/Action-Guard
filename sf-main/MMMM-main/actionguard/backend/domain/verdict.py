"""The guard's verdict on one call: the decision, why, at which stage, and the policy-floor rule if one fired."""

from __future__ import annotations

from dataclasses import dataclass

from core.enums import Decision, Stage


@dataclass(frozen=True)
class Verdict:
    """A step's decision: what, why, at which stage, and the policy-floor rule if one fired."""

    decision: Decision
    reason: str
    stage: Stage
    floor_rule: str | None = None
