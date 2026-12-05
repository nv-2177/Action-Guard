"""The audit ledger: append decided calls, verify the hash chain, sign its head and query events.

Parameters, reasons and traces are redacted before they are hashed and stored, so secrets an agent tried to
send out never land in the ledger. SQLite is the source of truth; when ``GOOGLE_CLOUD_PROJECT`` is set each
event is also exported to Cloud Logging in the background, and an export failure never fails a request.
"""

from __future__ import annotations

import hmac
from typing import Any

from core.constants import CLOUD_LOG_NAME, DEFAULT_HISTORY_LIMIT, MAX_AUDIT_LIMIT
from core.settings import get_settings
from domain import ledger
from domain.models import ActionEvent, AuditQuery
from domain.redaction import redact, redact_params, redact_text
from integrations import cloud_logging
from services.secrets import hmac_key
from storage.connection import to_json
from storage.repositories.events import ChainSpec, EventFilter, EventRepository

__all__ = [
    "CLOUD_LOG_NAME",
    "GENESIS_HASH",
    "chain_hash",
    "flush_cloud_logging",
    "get_event",
    "log_decision",
    "query_events",
    "seal_unchained_events",
    "search_audit",
    "sign_head",
    "verify_chain",
    "verify_head_signature",
    "verify_ledger",
]

GENESIS_HASH = ledger.GENESIS_HASH
CHAIN = ChainSpec(genesis=ledger.GENESIS_HASH, hash_row=ledger.chain_hash, version=ledger.LEDGER_VERSION)
_events = EventRepository()
chain_hash = ledger.chain_hash


def _ledger_row(event: ActionEvent) -> dict[str, Any]:
    """The redacted ledger fields of an event, in ``LEDGER_FIELDS`` order."""
    values = (event.id, event.ts, event.task_id, event.agent_id, event.user_id, event.tool,
              to_json(redact_params(event.params)), to_json(event.inputs), event.provenance_ref,
              event.risk_score, event.risk_level.value, event.intent_result.value if event.intent_result else None,
              event.decision.value, redact_text(event.reason), int(event.taint), event.latency_ms,
              event.role, to_json([factor.model_dump() for factor in event.risk_factors]), to_json(redact(event.trace)))
    return dict(zip(ledger.LEDGER_FIELDS, values, strict=True))


def log_decision(event: ActionEvent) -> str:
    """Append one event to the ledger (chained onto the previous one) and queue it for Cloud Logging.

    Args:
        event: The decided call.

    Returns:
        A reason naming the decision and the export.
    """
    _events.append(_ledger_row(event), CHAIN)
    exported = cloud_logging.export_event(event, get_settings().google.project)
    return f"Logged {event.decision.value} for {event.tool} ({event.id}){exported}"


def flush_cloud_logging(timeout: float = cloud_logging.FLUSH_TIMEOUT_S) -> None:
    """Wait until every queued Cloud Logging export has run (tests, and on shutdown).

    Args:
        timeout: Seconds to wait.
    """
    cloud_logging.flush(timeout)


def seal_unchained_events() -> str:
    """Give a chain hash to events logged before the ledger existed (startup, after the migration).

    Returns:
        A reason saying how many were sealed.
    """
    sealed = _events.seal_unchained(CHAIN)
    if sealed is None:
        return "Ledger: every event already sealed"
    return f"Ledger: sealed {sealed} event(s) logged before hash chaining"


def verify_chain() -> dict[str, Any]:
    """Recompute the hash chain over all events and compare it with the stored hashes.

    Returns:
        ``{valid, head_hash, count, first_invalid, reason}``.
    """
    return ledger.verify_rows(_events.all_in_order())


def sign_head(head_hash: str, count: int) -> str:
    """Sign the ledger head and its length with a key derived from the server's HMAC key.

    Args:
        head_hash: The last chain hash.
        count: The number of events.

    Returns:
        The hex signature.
    """
    return ledger.sign_head(hmac_key(), head_hash, count)


def verify_head_signature(head_hash: str, count: int, signature: str) -> bool:
    """Check a head signature in constant time.

    Args:
        head_hash: The head hash it claims to sign.
        count: The ledger length it claims to sign.
        signature: The signature.

    Returns:
        True if it signs exactly this head and length.
    """
    return hmac.compare_digest(sign_head(head_hash, count), signature)


def verify_ledger() -> dict[str, Any]:
    """Verify the chain and sign its head (the signature only when the chain is valid).

    Returns:
        ``verify_chain()`` plus ``head_signature`` and ``signature_alg``.
    """
    result = verify_chain()
    result["signature_alg"] = ledger.SIGNATURE_ALG
    result["head_signature"] = sign_head(result["head_hash"], result["count"]) if result["valid"] else None
    if result["valid"]:
        result["reason"] += "; head signed with the server key (keep head_signature to detect a rewritten ledger)"
    return result


def get_event(event_id: str) -> dict[str, Any] | None:
    """Return one decoded event.

    Args:
        event_id: The event id.

    Returns:
        The event, or None.
    """
    return _events.by_id(event_id)


def query_events(task_id: str | None = None, *, since: float | None = None,
                 limit: int = DEFAULT_HISTORY_LIMIT) -> list[dict[str, Any]]:
    """Return decoded events, newest first, for a task and/or since a time.

    Args:
        task_id: Only this task's events.
        since: Only events at or after this time.
        limit: The maximum number of events.

    Returns:
        The events.
    """
    return _events.query(EventFilter(task_id=task_id, since=since, limit=limit))


def search_events(flt: EventFilter) -> list[dict[str, Any]]:
    """Return decoded events, newest first, with every filter (the ``/audit`` endpoint).

    Args:
        flt: The filters.

    Returns:
        The events.
    """
    return _events.query(flt)


def search_audit(query: AuditQuery) -> list[dict[str, Any]]:
    """Return logged events for ``GET /audit``, newest first, with the limit clamped to 1-5000.

    Args:
        query: The filters and limit.

    Returns:
        The events.
    """
    decision = query.decision.value if query.decision else None
    limit = max(1, min(query.limit, MAX_AUDIT_LIMIT))
    return search_events(EventFilter(task_id=query.task_id, decision=decision, tool=query.tool,
                                     agent_id=query.agent_id, limit=limit))
