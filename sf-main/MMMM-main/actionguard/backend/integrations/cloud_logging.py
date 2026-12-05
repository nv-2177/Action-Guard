"""Google Cloud Logging export of audit events (log ``actionguard-audit``), in the background.

The SQLite ledger is the source of truth: an export never blocks or fails a request. One worker keeps the
export order. The client and the worker pool are created on first use, never at import time.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from functools import cache
from typing import Any, Protocol

from core.constants import CLOUD_LOG_NAME, CLOUD_PARAM_CHARS
from core.logging import get_logger
from domain.models import ActionEvent
from domain.redaction import redact_params, redact_text

FLUSH_TIMEOUT_S = 5.0
DEFAULT_SEVERITY = "DEFAULT"
SEVERITY = {"ALLOW": "INFO", "ESCALATE": "NOTICE", "RECOVER": "NOTICE", "BLOCK": "WARNING", "CONTAIN": "CRITICAL"}
_log = get_logger("integrations.cloud_logging")


class CloudLogger(Protocol):
    """The ``google.cloud.logging.Logger`` surface ActionGuard uses."""

    def log_struct(self, info: dict[str, Any], *, severity: str) -> None:
        """Write one structured entry.

        Args:
            info: The payload.
            severity: The Cloud Logging severity.
        """


class _CloudLogger:
    """The lazily created Cloud Logging logger."""

    instance: CloudLogger | None = None


@cache
def export_pool() -> ThreadPoolExecutor:
    """Return the single-worker export pool (one worker keeps the order).

    Returns:
        The pool.
    """
    return ThreadPoolExecutor(max_workers=1, thread_name_prefix="actionguard-cloud-logging")


def get_cloud_logger(project: str) -> CloudLogger:
    """Return the shared Cloud Logging logger (created on first use).

    Args:
        project: The Google Cloud project.

    Returns:
        The ``actionguard-audit`` logger.
    """
    if _CloudLogger.instance is None:
        import google.cloud.logging  # imported lazily: SQLite-only installs don't need it
        _CloudLogger.instance = google.cloud.logging.Client(project=project).logger(CLOUD_LOG_NAME)
    return _CloudLogger.instance


def cloud_log_entry(event: ActionEvent) -> dict[str, Any]:
    """Build the structured payload for one event: redacted, parameter values truncated to 200 characters.

    Args:
        event: The decided call.

    Returns:
        The payload.
    """
    return {
        "event_id": event.id, "ts": event.ts, "task_id": event.task_id, "agent_id": event.agent_id,
        "user_id": event.user_id, "tool": event.tool,
        "params": {key: str(value)[:CLOUD_PARAM_CHARS] for key, value in redact_params(event.params).items()},
        "inputs": event.inputs, "decision": event.decision.value, "reason": redact_text(event.reason),
        "risk_score": event.risk_score, "risk_level": event.risk_level.value,
        "intent_result": event.intent_result.value if event.intent_result else None,
        "taint": event.taint, "latency_ms": event.latency_ms, "role": event.role,
        "stage": (event.trace or {}).get("stage"),
    }


def send_entry(project: str, payload: dict[str, Any], severity: str) -> None:
    """Send one entry.

    Fail-safe boundary: any SDK, auth or network failure is logged (by exception ``__name__`` only) and
    dropped; it never reaches a request.

    Args:
        project: The Google Cloud project.
        payload: The entry.
        severity: The Cloud Logging severity.
    """
    try:
        get_cloud_logger(project).log_struct(payload, severity=severity)
    except Exception as e:
        _log.warning("Cloud Logging export failed for %s: %s", payload.get("event_id"), type(e).__name__)


def export_event(event: ActionEvent, project: str | None) -> str:
    """Queue an event for Cloud Logging when a project is configured. Never raises, never blocks.

    Args:
        event: The decided call.
        project: The Google Cloud project, or None (export off).

    Returns:
        A suffix for the ledger's reason (empty when export is off).
    """
    if not project:
        return ""
    try:
        export_pool().submit(send_entry, project, cloud_log_entry(event),
                             SEVERITY.get(event.decision.value, DEFAULT_SEVERITY))
    except RuntimeError as e:            # the export pool is shut down (process exiting)
        return f"; Cloud Logging skipped ({type(e).__name__})"
    return "; queued for Cloud Logging"


def flush(timeout: float = FLUSH_TIMEOUT_S) -> None:
    """Wait until every queued export has run (tests, and on shutdown).

    Args:
        timeout: Seconds to wait.
    """
    export_pool().submit(lambda: None).result(timeout=timeout)
