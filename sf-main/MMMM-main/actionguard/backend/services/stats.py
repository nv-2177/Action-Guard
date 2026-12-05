"""Dashboard statistics: counts by decision, risk level and intent result, taint, approvals and latency."""

from __future__ import annotations

import time
from typing import Any

from core.enums import Decision, IntentResult, RiskLevel
from storage.connection import Row
from storage.repositories.events import EventRepository

_events = EventRepository()
LATENCY_DIGITS = 3


def _counts(row: Row, column: str, keys: list[str]) -> dict[str, int]:
    return {key: int(row[f"{column}:{key}"] or 0) for key in keys}


def _latency(row: Row) -> dict[str, Any]:
    samples = int(row["lat_n"])
    average = round(float(row["lat_avg"]), LATENCY_DIGITS) if samples else None
    p95 = float(row["lat_p95"]) if samples else None
    return {"avg": average, "p95": p95, "samples": samples}


def get_stats() -> dict[str, Any]:
    """Compute every dashboard figure in one query.

    Returns:
        ``{total_events, by_decision, by_risk_level, by_intent_result, tainted, pending_approvals, latency_ms,
        reason}``.
    """
    row = _events.stats(time.time())
    total, tainted, pending = int(row["n"]), int(row["t"]), int(row["pending"])
    latency = _latency(row)
    has_latency = latency["avg"] is not None and latency["p95"] is not None
    latency_text = (f"decision latency avg {latency['avg']:.1f} ms, p95 {latency['p95']:.1f} ms over "
                    f"{latency['samples']} guard decisions" if has_latency else "no latency samples yet")
    return {
        "total_events": total,
        "by_decision": _counts(row, "decision", [d.value for d in Decision]),
        "by_risk_level": _counts(row, "risk_level", [level.value for level in RiskLevel]),
        "by_intent_result": _counts(row, "intent_result", [i.value for i in IntentResult]),
        "tainted": tainted,
        "pending_approvals": pending,
        "latency_ms": latency,
        "reason": f"{total} events, {tainted} tainted, {pending} pending approvals; {latency_text}",
    }
