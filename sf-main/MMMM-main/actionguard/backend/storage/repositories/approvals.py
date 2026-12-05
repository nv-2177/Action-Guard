"""The ``approvals`` table: human decisions on ESCALATEd calls."""

from __future__ import annotations

from core.enums import ApprovalStatus
from storage.connection import Row, fetch_all, fetch_one, run

INSERT_SQL = "INSERT INTO approvals (id, ts, event_id, task_id, expires_at) VALUES (?,?,?,?,?)"
PENDING_SQL = """SELECT a.*, e.tool, e.params, e.reason AS event_reason, e.risk_level
                 FROM approvals a JOIN events e ON e.id=a.event_id
                 WHERE a.status=? AND a.expires_at > ? ORDER BY a.ts DESC"""
BY_ID_SQL = "SELECT * FROM approvals WHERE id=?"
EXPIRE_SQL = "UPDATE approvals SET status=?, decided_ts=? WHERE id=? AND status=?"
CLAIM_SQL = """UPDATE approvals SET status=?, reviewer=?, reason=?, decided_ts=?
               WHERE id=? AND status=? AND expires_at > ?"""


class ApprovalRepository:
    """Creates, lists and decides approvals."""

    def create(self, approval_id: str, event: Row, expires_at: float) -> None:
        """Open an approval for an escalated event.

        Args:
            approval_id: The new approval's id.
            event: ``{"id", "ts", "task_id"}`` of the escalated event.
            expires_at: When it must be decided by.
        """
        run(INSERT_SQL, (approval_id, event["ts"], event["id"], event["task_id"], expires_at))

    def pending(self, now: float) -> list[Row]:
        """Return pending, unexpired approvals joined with their event, newest first.

        Args:
            now: The current time.

        Returns:
            The rows.
        """
        return fetch_all(PENDING_SQL, (ApprovalStatus.PENDING.value, now))

    def by_id(self, approval_id: str) -> Row | None:
        """Return one approval.

        Args:
            approval_id: The approval id.

        Returns:
            The row, or None.
        """
        return fetch_one(BY_ID_SQL, (approval_id,))

    def expire(self, approval_id: str, now: float) -> None:
        """Mark a pending approval EXPIRED.

        Args:
            approval_id: The approval id.
            now: The decision time.
        """
        run(EXPIRE_SQL, (ApprovalStatus.EXPIRED.value, now, approval_id, ApprovalStatus.PENDING.value))

    def claim(self, approval_id: str, decision: Row, now: float) -> bool:
        """Atomically record a reviewer's decision on a pending, unexpired approval.

        Args:
            approval_id: The approval id.
            decision: ``{"status", "reviewer", "reason"}``.
            now: The decision time.

        Returns:
            True if this call decided it (False: someone else did, or it expired).
        """
        return bool(run(CLAIM_SQL, (decision["status"], decision["reviewer"], decision["reason"], now, approval_id,
                                    ApprovalStatus.PENDING.value, now)))
