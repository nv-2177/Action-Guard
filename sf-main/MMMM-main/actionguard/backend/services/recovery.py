"""Selective recovery (M2, Feature 6): checkpoints after every ALLOW, and a restore that prunes tainted events.

Contract (docs/API_CONTRACT.md): ``save_checkpoint(task_id, state) -> (Checkpoint, str)``,
``list_checkpoints(task_id) -> list``, ``recover(task_id) -> (state, reason)``.

Pruning never edits a logged event (the audit ledger is a hash chain): each pruned event gets a NEW RECOVER
event (tool ``recover``, inputs = [pruned event id]), so the ledger stays valid and the original BLOCK /
CONTAIN decisions, and the threat counts built from them, are never lost.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from core.constants import RECOVER_TOOL, RECOVERY_REASON_CHARS
from core.enums import Decision, Stage
from domain.models import ActionEvent, Checkpoint
from services import audit
from storage.repositories.checkpoints import CheckpointRepository
from storage.repositories.events import EventRepository

__all__ = ["list_checkpoints", "recover", "save_checkpoint"]

STATE_DIGEST_CHARS = 16
RECOVERY_USER = "recovery"
SYSTEM_ROLE = "system"
_checkpoints = CheckpointRepository()
_events = EventRepository()


def _digest(state_json: str) -> str:
    return hashlib.sha256(state_json.encode()).hexdigest()[:STATE_DIGEST_CHARS]


def _is_valid_state(state_json: str) -> bool:
    try:
        return isinstance(json.loads(state_json), dict)
    except (TypeError, ValueError):     # not a string, or not JSON
        return False


def save_checkpoint(task_id: str, state: dict[str, Any]) -> tuple[Checkpoint, str]:
    """Save a verified checkpoint of an agent's state.

    Args:
        task_id: The task.
        state: The state to restore later.

    Returns:
        The checkpoint and a reason.
    """
    checkpoint = Checkpoint(agent_state_json=json.dumps(state, sort_keys=True, default=str), verified=True)
    _checkpoints.save(task_id, checkpoint)
    return checkpoint, f"Checkpoint {checkpoint.id} saved and verified for task {task_id}"


def list_checkpoints(task_id: str) -> list[dict[str, Any]]:
    """List a task's checkpoints, newest first.

    Args:
        task_id: The task.

    Returns:
        The checkpoint rows.
    """
    return _checkpoints.for_task(task_id)


def _prune_event(task_id: str, pruned: dict[str, Any], checkpoint_id: str) -> None:
    """Log the RECOVER event that marks one tainted event as pruned."""
    reason = (f"Pruned by recovery to checkpoint {checkpoint_id}: {pruned['decision']} {pruned['tool']} "
              f"({(pruned['reason'] or '')[:RECOVERY_REASON_CHARS]})")
    audit.log_decision(ActionEvent(
        task_id=task_id, agent_id=pruned["agent_id"], user_id=RECOVERY_USER, role=SYSTEM_ROLE, tool=RECOVER_TOOL,
        params={"pruned_event": pruned["id"], "pruned_tool": pruned["tool"], "checkpoint": checkpoint_id},
        inputs=[pruned["id"]], provenance_ref=task_id, taint=False, decision=Decision.RECOVER, reason=reason,
        trace={"stage": Stage.RECOVERY.value, "checkpoint": checkpoint_id, "pruned_event": pruned["id"]}))


def recover(task_id: str) -> tuple[dict[str, Any], str]:
    """Restore the last good checkpoint and prune the tainted events after it.

    Args:
        task_id: The task.

    Returns:
        (the restored state, a reason); ``({}, reason)`` when no verified checkpoint exists.
    """
    good = [row for row in list_checkpoints(task_id) if row["verified"] and _is_valid_state(row["agent_state_json"])]
    if not good:
        return {}, f"No verified checkpoint for task {task_id}; nothing restored"
    checkpoint = good[0]
    already = _events.pruned_by_recovery(task_id)
    tainted = [row for row in _events.tainted_after(task_id, checkpoint["ts"]) if row["id"] not in already]
    for row in tainted:
        _prune_event(task_id, row, checkpoint["id"])
    earlier = f"; {len(already)} already pruned earlier" if already else ""
    return json.loads(checkpoint["agent_state_json"]), (
        f"Restored (state sha {_digest(checkpoint['agent_state_json'])}) task {task_id} to checkpoint "
        f"{checkpoint['id']}; pruned {len(tainted)} tainted event(s) after it{earlier}")
