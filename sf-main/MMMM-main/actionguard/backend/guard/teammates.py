"""Calls into the teammates' engines (M2: risk, chains, recovery; M3: canary, containment).

The engines are pluggable code with fixed signatures (docs/API_CONTRACT.md). The guard never trusts them: every
call runs on a shared thread pool with a 200 ms timeout and its return value is checked against the contract
(``guard.contracts``). An exception, a timeout or a wrong type raises ``TeammateFailure``, which the pipeline
turns into BLOCK (fail closed), naming the module.
"""

from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from functools import cache

from core.constants import MS_PER_SECOND, TEAMMATE_TIMEOUT_S
from core.errors import TeammateFailure
from core.logging import get_logger
from domain.models import ActionEvent
from domain.redaction import redact_params
from guard.contracts import check_save_checkpoint_result
from services import recovery

__all__ = ["TEAMMATE_TIMEOUT_S", "TeammateFailure", "call_teammate", "guarded", "save_checkpoint_after_allow"]

POOL_WORKERS = 16
PREVIEW_CHARS = 80
_log = get_logger("guard.teammates")
Check = Callable[[object], tuple[bool, str]]


@cache
def _pool() -> ThreadPoolExecutor:
    """The shared worker pool for teammate calls (created on first use)."""
    return ThreadPoolExecutor(max_workers=POOL_WORKERS, thread_name_prefix="actionguard-teammate")


def guarded[T](fn: Callable[[], T], fallback: Callable[[str], T], label: str) -> T:
    """Run teammate code; on any exception return ``fallback(reason)`` instead of crashing the guard.

    Fail-closed boundary: teammate code may raise anything, so the catch is deliberately broad. Only the
    exception type (``__name__``) is logged, never its message, which could echo parameters.

    Args:
        fn: The teammate call.
        fallback: Builds the replacement value from the failure reason.
        label: The module and function, for the log.

    Returns:
        What ``fn`` returned, or the fallback.
    """
    try:
        return fn()
    except Exception as e:
        _log.warning("%s failed: %s", label, type(e).__name__)
        return fallback(f"{label} error: {e}")


def call_teammate[T](label: str, fn: Callable[[], T], check: Check) -> T:
    """Run a teammate function on the shared pool with a timeout and a return-type check.

    Fail-closed boundary: any exception from teammate code becomes ``TeammateFailure`` (logged by exception
    ``__name__`` only), which the pipeline turns into BLOCK.

    Args:
        label: The module and function, for the reason.
        fn: The teammate call.
        check: The contract check for its return value.

    Returns:
        The teammate's valid return value.

    Raises:
        TeammateFailure: With a reason naming the module, instead of returning a bad value.
    """
    future = _pool().submit(fn)
    try:
        out = future.result(timeout=TEAMMATE_TIMEOUT_S)
    except FutureTimeout:
        future.cancel()
        raise TeammateFailure(f"{label} timed out after {TEAMMATE_TIMEOUT_S * MS_PER_SECOND:.0f} ms") from None
    except Exception as e:
        _log.warning("%s raised %s", label, type(e).__name__)
        raise TeammateFailure(f"{label} raised {type(e).__name__}: {e}") from None
    ok, why = check(out)
    if not ok:
        raise TeammateFailure(f"{label} returned {why}")
    return out


def save_checkpoint_after_allow(event: ActionEvent) -> str:
    """Checkpoint state after an ALLOW (params redacted). Never raises and never changes the decision.

    Args:
        event: The allowed call.

    Returns:
        The checkpoint's reason, or why it was not saved.
    """
    state = {"last_event_id": event.id, "tool": event.tool, "params": redact_params(event.params)}
    return guarded(lambda: str(call_teammate("recovery.save_checkpoint (M2)",
                                             lambda: recovery.save_checkpoint(event.task_id or "", state),
                                             check_save_checkpoint_result)[1]),
                   lambda message: f"checkpoint not saved: {message}", "recovery")
