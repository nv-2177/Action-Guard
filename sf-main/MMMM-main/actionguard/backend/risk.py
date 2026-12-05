"""Compatibility shim for the M2 risk-engine contract: the engine now lives in ``domain.risk``.

Contract (docs/API_CONTRACT.md): ``score(event, context) -> RiskScore``. New code imports ``domain.risk``; the guard
calls ``domain.risk.score``, so patch that module, not this one.
"""

from domain.risk import evaluate, explain, level_for, score, score_action

__all__ = ["evaluate", "explain", "level_for", "score", "score_action"]
