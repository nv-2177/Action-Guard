"""The ``intent_anchors`` table: the signed scope of every task."""

from __future__ import annotations

from domain.models import IntentAnchor
from storage.connection import Row, fetch_one, run

UPSERT_SQL = "INSERT OR REPLACE INTO intent_anchors VALUES (?,?,?,?,?,?,?)"
BY_TASK_SQL = "SELECT * FROM intent_anchors WHERE task_id=?"


class IntentAnchorRepository:
    """Stores and reads intent anchors."""

    def save(self, anchor: IntentAnchor, owner: Row, ts: float) -> None:
        """Store (or replace) a task's anchor.

        Args:
            anchor: The signed anchor.
            owner: ``{"agent_id", "user_id"}``.
            ts: When it was signed.
        """
        run(UPSERT_SQL, (anchor.task_id, ts, owner["agent_id"], owner["user_id"], anchor.prompt_hash,
                         anchor.scope_json, anchor.signature))

    def by_task(self, task_id: str) -> Row | None:
        """Return a task's stored anchor row.

        Args:
            task_id: The task.

        Returns:
            The row, or None.
        """
        return fetch_one(BY_TASK_SQL, (task_id,))
