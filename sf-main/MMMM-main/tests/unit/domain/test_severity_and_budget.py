"""Containment severity mapping and the risk-budget thresholds."""

from __future__ import annotations

import pytest

from core.enums import RiskLevel
from domain.models import RiskScore
from domain.risk_budget import Thresholds, validate_thresholds
from domain.severity import RESPONSE, assess_severity, highest_severity, severity_for_score


@pytest.mark.parametrize(("score", "expected"), [(0, "LOW"), (29.9, "LOW"), (30, "MEDIUM"), (60, "HIGH"),
                                                 (80, "CRITICAL"), (100, "CRITICAL")])
def test_severity_for_score_uses_the_risk_bands(score: float, expected: str) -> None:
    assert severity_for_score(score) == expected


@pytest.mark.parametrize(("risk", "expected"), [
    (RiskScore(score=85, level=RiskLevel.CRITICAL, reason="r"), "CRITICAL"),
    (RiskLevel.HIGH, "HIGH"), ("medium", "MEDIUM"), (75, "HIGH"), ({"score": 10}, "LOW"),
])
def test_assess_severity_any_risk_shape_maps_to_one_level(risk: object, expected: str) -> None:
    assert assess_severity(risk) == expected


def test_graduated_response_every_level_has_a_policy() -> None:
    assert RESPONSE == {"LOW": "LOG", "MEDIUM": "ESCALATE", "HIGH": "CONTAIN", "CRITICAL": "CONTAIN_ALERT"}
    assert highest_severity(["LOW", "CRITICAL", "MEDIUM"]) == "CRITICAL"


def test_thresholds_block_at_or_above_block_level() -> None:
    thresholds = Thresholds(escalate_at=RiskLevel.MEDIUM, block_at=RiskLevel.HIGH)
    assert thresholds.reaches_block(RiskLevel.HIGH) and not thresholds.reaches_block(RiskLevel.MEDIUM)
    assert thresholds.reaches_escalate(RiskLevel.MEDIUM) and not thresholds.reaches_escalate(RiskLevel.LOW)


def test_validate_thresholds_escalate_above_block_raises() -> None:
    with pytest.raises(ValueError, match="escalate_at"):
        validate_thresholds(RiskLevel.HIGH, RiskLevel.MEDIUM)
