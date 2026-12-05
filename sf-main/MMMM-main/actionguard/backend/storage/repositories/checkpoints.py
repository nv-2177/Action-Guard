"""The ``checkpoints`` table: agent states recovery can restore."""

from __future__ import annotations

from domain.models import Checkpoint
from storage.connection import Row, fetch_all, run

INSERT_SQL = "INSERT INTO checkpoints VALUES (?,?,?,?,?)"
FOR_TASK_SQL = "SELECT * FROM checkpoints WHERE task_id=? ORDER BY ts DESC"


class CheckpointRepository:
    """Saves and lists checkpoints."""

    def save(self, task_id: str, checkpoint: Checkpoint) -> None:
        """Store one checkpoint.

        Args:
            task_id: The task.
            checkpoint: The checkpoint.
        """
        run(INSERT_SQL, (checkpoint.id, checkpoint.ts, task_id, checkpoint.agent_state_json,
                         int(checkpoint.verified)))

    def for_task(self, task_id: str) -> list[Row]:
        """Return a task's checkpoints, newest first.

        Args:
            task_id: The task.

        Returns:
            The rows.
        """
        return fetch_all(FOR_TASK_SQL, (task_id,))
