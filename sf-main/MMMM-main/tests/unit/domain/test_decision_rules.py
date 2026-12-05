"""The last two decision steps on their own: the policy floor and the risk budget (no database, no HTTP)."""

from __future__ import annotations

from typing import Any

import pytest

from core.enums import Decision, IntentResult, RiskLevel, Stage
from domain.decision_rules import CallFacts, apply_policy_floor, apply_risk_budget
from domain.models import RiskScore
from domain.risk_budget import Thresholds

DEFAULT_THRESHOLDS = Thresholds(escalate_at=RiskLevel.MEDIUM, block_at=RiskLevel.HIGH)


def make_facts(**fields: Any) -> CallFacts:
    """A CallFacts factory: a clean, in-scope, low-risk read unless overridden."""
    defaults: dict[str, Any] = {"tool": "read_file", "params": {"path": "docs/a.txt"}, "taint": False,
                                "intent_result": IntentResult.MATCH, "risk": RiskScore(reason="low"),
                                "thresholds": DEFAULT_THRESHOLDS, "message": "context."}
    return CallFacts(**{**defaults, **fields})


def test_policy_floor_clean_read_applies_no_rule() -> None:
    assert apply_policy_floor(make_facts()) is None


def test_policy_floor_sensitive_drift_blocks() -> None:
    verdict = apply_policy_floor(make_facts(params={"path": "secrets/api_keys.env"},
                                            intent_result=IntentResult.DRIFT))
    assert verdict is not None and verdict.decision == Decision.BLOCK and verdict.stage == Stage.POLICY_FLOOR
    assert verdict.reason.startswith("Policy: out-of-scope access to sensitive resource")


def test_policy_floor_tainted_sensitive_read_blocks() -> None:
    verdict = apply_policy_floor(make_facts(params={"path": "secrets/api_keys.env"}, taint=True))
    assert verdict is not None and verdict.decision == Decision.BLOCK
    assert verdict.floor_rule == "tainted call touching a sensitive resource -> BLOCK"


def test_policy_floor_tainted_email_blocks() -> None:
    verdict = apply_policy_floor(make_facts(tool="send_email", params={"to": "x@evil.net"}, taint=True))
    assert verdict is not None and verdict.decision == Decision.BLOCK
    assert "data egress via 'send_email'" in verdict.reason


def test_policy_floor_tainted_in_scope_http_get_escalates() -> None:
    verdict = apply_policy_floor(make_facts(tool="http_get", params={"url": "https://example.com"}, taint=True))
    assert verdict is not None and verdict.decision == Decision.ESCALATE


def test_policy_floor_tainted_in_scope_http_get_with_high_risk_blocks() -> None:
    risky = RiskScore(score=70, level=RiskLevel.HIGH, reason="high")
    verdict = apply_policy_floor(make_facts(tool="http_get", params={"url": "https://example.com"}, taint=True,
                                            risk=risky))
    assert verdict is not None and verdict.decision == Decision.BLOCK and "budget blocks at HIGH" in verdict.reason


@pytest.mark.parametrize(("intent", "level", "expected", "stage"), [
    (IntentResult.VIOLATION, RiskLevel.LOW, Decision.BLOCK, Stage.INTENT),
    (IntentResult.MATCH, RiskLevel.HIGH, Decision.BLOCK, Stage.RISK_BUDGET),
    (IntentResult.DRIFT, RiskLevel.LOW, Decision.ESCALATE, Stage.INTENT),
    (IntentResult.MATCH, RiskLevel.MEDIUM, Decision.ESCALATE, Stage.RISK_BUDGET),
    (IntentResult.MATCH, RiskLevel.LOW, Decision.ALLOW, Stage.ALLOWED),
])
def test_risk_budget_intent_and_level_pick_the_decision(intent: IntentResult, level: RiskLevel,
                                                        expected: Decision, stage: Stage) -> None:
    verdict = apply_risk_budget(make_facts(intent_result=intent, risk=RiskScore(level=level, reason="r")))
    assert (verdict.decision, verdict.stage) == (expected, stage)
    assert verdict.reason.endswith("context.")


def test_risk_budget_critical_blocks_even_with_lenient_thresholds() -> None:
    lenient = Thresholds(escalate_at=RiskLevel.CRITICAL, block_at=RiskLevel.CRITICAL)
    verdict = apply_risk_budget(make_facts(thresholds=lenient, risk=RiskScore(level=RiskLevel.CRITICAL, reason="r")))
    assert verdict.decision == Decision.BLOCK
