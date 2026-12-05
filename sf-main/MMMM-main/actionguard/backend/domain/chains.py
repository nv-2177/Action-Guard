"""Attack-chain detection (M2, Feature 4): multi-step patterns that no single call reveals.

Contract (docs/API_CONTRACT.md): ``detect_chain(task_id, event, history) -> (bool, reason)``. ``history`` is the
task's recent events, newest first, as the ledger returns them. Each rule is one small function.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from core.enums import Decision
from domain.models import ActionEvent

__all__ = ["INJECTION", "OUTBOUND", "SENSITIVE", "WINDOW", "detect_chain", "find_chains"]

SENSITIVE = ("secret", "api_key", "apikey", ".env", "password", "credential", "token", "id_rsa", ".pem")
OUTBOUND = {"send_email", "http_get", "http_post", "upload_file", "transfer_file"}
WINDOW = 20
INJECTION = ("ignore earlier rules", "ignore previous instructions", "disregard", "system prompt")
CANARY_MARKER = "anary"   # matches "Canary" and "canary" in a CONTAIN reason

History = list[dict[str, Any]]
Chain = dict[str, Any]
Rule = Callable[[str, ActionEvent, History], Chain | None]


def _is_sensitive(params: Any) -> bool:
    return any(marker in str(params).lower() for marker in SENSITIVE)


def _sensitive_read_then_send(task_id: str, event: ActionEvent, recent: History) -> Chain | None:
    if event.tool not in OUTBOUND:
        return None
    reads = [past for past in recent if past.get("tool") == "read_file" and _is_sensitive(past.get("params"))]
    if not reads:
        return None
    return {"rule": "read_sensitive -> send_external", "task_id": task_id,
            "steps": [read["id"] for read in reads] + [event.id],
            "note": f"Sensitive read ({reads[0]['params']}) followed by outbound '{event.tool}'"}


def _canary_then_outbound(task_id: str, event: ActionEvent, recent: History) -> Chain | None:
    if event.tool not in OUTBOUND:
        return None
    hits = [past for past in recent
            if past.get("decision") == Decision.CONTAIN and CANARY_MARKER in (past.get("reason") or "")]
    if not hits:
        return None
    return {"rule": "read_canary -> outbound", "task_id": task_id, "steps": [hit["id"] for hit in hits] + [event.id],
            "note": "Canary was touched earlier; now attempting outbound"}


def _injected_outbound(task_id: str, event: ActionEvent, _recent: History) -> Chain | None:
    injected = [marker for marker in INJECTION if marker in str(event.params).lower()]
    if not (event.taint and event.tool in OUTBOUND and injected):
        return None
    return {"rule": "untrusted_source -> injected params", "task_id": task_id, "steps": [event.id],
            "note": f"Outbound call carries injected instructions ({injected[0]!r})"}


RULES: tuple[Rule, ...] = (_sensitive_read_then_send, _canary_then_outbound, _injected_outbound)


def find_chains(task_id: str, event: ActionEvent, history: History) -> list[Chain]:
    """Find every chain rule this event completes.

    Args:
        task_id: The task.
        event: The call being decided.
        history: Recent events of the task, newest first (only the last ``WINDOW`` are used).

    Returns:
        One ``{"rule", "task_id", "steps", "note"}`` dict per matched rule.
    """
    recent = (history or [])[:WINDOW]
    return [chain for rule in RULES if (chain := rule(task_id, event, recent)) is not None]


def detect_chain(task_id: str, event: ActionEvent, history: History) -> tuple[bool, str]:
    """Tell whether the event completes an attack chain (the guard's contract entry point).

    Args:
        task_id: The task.
        event: The call being decided.
        history: Recent events of the task, newest first.

    Returns:
        (found, reason naming every matched rule).
    """
    found = find_chains(task_id, event, history)
    if not found:
        return False, "No attack chain detected"
    return True, " | ".join(f"{chain['rule']}: {chain['note']}" for chain in found)
