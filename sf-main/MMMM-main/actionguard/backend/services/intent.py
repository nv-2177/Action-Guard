"""Intent anchoring (Feature 0): sign the user's request when a task starts and check every call against it.

The prompt is hashed and the (task, prompt hash, scope) triple HMAC-signed and stored, so text injected from
a PDF or web page cannot widen what the agent may do. Verified anchors are cached by the stored row's
*content* (and the key's digest), so the HMAC check and JSON parsing run once per anchor while any change to
the stored row (tampering) is still a cache miss and is detected.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from functools import lru_cache
from typing import Any

from core.enums import IntentResult
from domain.intent import check_plan, hash_prompt, scope_json, sign_anchor
from domain.models import IntentAnchor, TaskScope, now
from services.secrets import hmac_key
from storage.repositories.intent_anchors import IntentAnchorRepository

KEY_DIGEST_CHARS = 16
VALID_REASON = "Signed intent anchor is valid (HMAC-SHA256)"
INVALID_REASON = "Signature check FAILED: the anchored scope was changed after the task started"
_anchors = IntentAnchorRepository()


def anchor_intent(task_id: str, prompt: str, scope: TaskScope, owner: dict[str, str] | None = None
                  ) -> tuple[IntentAnchor, str]:
    """Hash the prompt, sign (task, prompt hash, scope) and store the anchor.

    Args:
        task_id: The new task.
        prompt: The user's request.
        scope: What the user authorised.
        owner: ``{"agent_id", "user_id"}`` (empty strings when None).

    Returns:
        The anchor and a reason listing the signed scope.
    """
    prompt_hash, scope_text = hash_prompt(prompt), scope_json(scope)
    anchor = IntentAnchor(task_id=task_id, prompt_hash=prompt_hash, scope_json=scope_text,
                          signature=sign_anchor(hmac_key(), task_id, prompt_hash, scope_text))
    _anchors.save(anchor, owner or {"agent_id": "", "user_id": ""}, now())
    return anchor, (f"Intent anchored for task {task_id}: tools={scope.allowed_tools}, "
                    f"paths={scope.allowed_paths}, domains={scope.allowed_domains}, "
                    f"recipients={scope.allowed_recipients}")


def get_anchor(task_id: str) -> IntentAnchor | None:
    """Return the stored anchor of a task.

    Args:
        task_id: The task.

    Returns:
        The anchor, or None.
    """
    row = _anchors.by_task(task_id)
    if row is None:
        return None
    return IntentAnchor(task_id=row["task_id"], prompt_hash=row["prompt_hash"], scope_json=row["scope_json"],
                        signature=row["signature"] or "")


def _key_digest() -> str:
    return hashlib.sha256(hmac_key()).hexdigest()[:KEY_DIGEST_CHARS]


@lru_cache(maxsize=4096)
def _verified_scope(anchor: IntentAnchor, key_digest: str) -> TaskScope | None:
    """The parsed scope if the signature is valid for exactly these stored values, else None.

    ``key_digest`` (a hash of the HMAC key) is part of the cache key, so rotating the key invalidates it.
    """
    del key_digest
    expected = sign_anchor(hmac_key(), anchor.task_id, anchor.prompt_hash, anchor.scope_json)
    if not hmac.compare_digest(anchor.signature, expected):
        return None
    return TaskScope(**json.loads(anchor.scope_json))


def verified_scope(anchor: IntentAnchor) -> TaskScope | None:
    """Verify an anchor's signature (cached by content).

    Args:
        anchor: The stored anchor.

    Returns:
        Its scope, or None when the signature does not match.
    """
    return _verified_scope(anchor, _key_digest())


def verify_intent(task_id: str, current_plan: dict[str, Any]) -> tuple[IntentResult, str]:
    """Check one planned tool call against the task's signed anchor.

    Args:
        task_id: The task the call belongs to.
        current_plan: ``{"tool": str, "params": dict}``.

    Returns:
        VIOLATION (no or tampered anchor, a tool the user never authorised, or an unsafe path), DRIFT (an
        authorised tool pointed outside the scope) or MATCH, with a reason.
    """
    anchor = get_anchor(task_id)
    if anchor is None:
        return IntentResult.VIOLATION, f"No intent anchor exists for task '{task_id}'; call POST /task/start first."
    scope = verified_scope(anchor)
    if scope is None:
        return IntentResult.VIOLATION, "Intent anchor signature is invalid; the task scope was tampered with."
    return check_plan(scope, str(current_plan.get("tool", "")), current_plan.get("params") or {})


def anchor_status(task_id: str) -> dict[str, Any] | None:
    """Describe the anchor as the UI may see it: never the secret, and not the signature itself.

    Args:
        task_id: The task.

    Returns:
        ``{task_id, prompt_hash, scope, agent_id, user_id, ts, signature_valid, reason}``, or None.
    """
    row = _anchors.by_task(task_id)
    if row is None:
        return None
    anchor = IntentAnchor(task_id=row["task_id"], prompt_hash=row["prompt_hash"], scope_json=row["scope_json"],
                          signature=row["signature"] or "")
    is_valid = verified_scope(anchor) is not None
    return {"task_id": task_id, "prompt_hash": row["prompt_hash"], "scope": json.loads(row["scope_json"]),
            "agent_id": row["agent_id"], "user_id": row["user_id"], "ts": row["ts"], "signature_valid": is_valid,
            "reason": VALID_REASON if is_valid else INVALID_REASON}
