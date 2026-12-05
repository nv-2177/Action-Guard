"""The containment tables: quarantined paths, agent privileges and reversible containment actions."""

from __future__ import annotations

from core.enums import AgentStatus, PrivilegeLevel
from domain.models import ContainmentAction
from storage.connection import Row, fetch_all, fetch_one, from_json, run, to_json

ACTIVE_PATH_SQL = "SELECT * FROM containment_paths WHERE task_id IS ? AND path=? AND active=1"
INSERT_PATH_SQL = "INSERT INTO containment_paths VALUES (?,?,?,?,?,1)"
IS_QUARANTINED_SQL = ("SELECT id FROM containment_paths WHERE path=? AND active=1 "
                      "AND (task_id IS NULL OR task_id IS ?)")
RELEASE_PATH_SQL = "UPDATE containment_paths SET active=0 WHERE path=? AND task_id IS ? AND active=1"
PATHS_SQL = "SELECT * FROM containment_paths WHERE (? = 0 OR active=1) ORDER BY ts DESC"
PRIVILEGE_SQL = "SELECT * FROM agent_privileges WHERE agent_id=?"
SET_PRIVILEGE_SQL = ("INSERT INTO agent_privileges VALUES (?,?,?,?,?) ON CONFLICT(agent_id) DO UPDATE SET "
                     "current=excluded.current,status=?,updated_at=excluded.updated_at")
RESTORE_PRIVILEGE_SQL = "UPDATE agent_privileges SET current=original,status=?,updated_at=? WHERE agent_id=?"
DEACTIVATE_ACTIONS_SQL = "UPDATE containment_state SET active=0 WHERE target=? AND active=1 AND reversible=1"
RESTRICTED_SQL = ("SELECT agent_id,original,current,status,updated_at FROM agent_privileges WHERE current!=? "
                  "ORDER BY updated_at DESC")
INSERT_ACTION_SQL = ("INSERT INTO containment_state (id,ts,type,target,before_state,after_state,reversible,active) "
                     "VALUES (?,?,?,?,?,?,?,1)")
INSERT_DETAILS_SQL = "INSERT INTO containment_details VALUES (?,?,?,?)"
ACTIVE_FOR_TARGET_SQL = "SELECT id FROM containment_state WHERE target=? AND active=1"
ACTIVE_ACTIONS_SQL = ("SELECT c.*, d.task_id, d.agent_id, d.reason FROM containment_state c "
                      "LEFT JOIN containment_details d ON d.id=c.id WHERE c.active=1 ORDER BY c.ts DESC")
HISTORY_SQL = ("SELECT c.*, d.task_id,d.agent_id,d.reason FROM containment_state c "
               "LEFT JOIN containment_details d ON d.id=c.id ORDER BY c.ts DESC LIMIT ?")
STATE_COLUMNS = ("before_state", "after_state")


def _decode_action(row: Row) -> Row:
    for column in STATE_COLUMNS:
        row[column] = from_json(row[column], {})
    return row


class ContainmentRepository:
    """Stores quarantines, privilege downgrades and containment actions."""

    def active_quarantine(self, task_id: str | None, path: str) -> Row | None:
        """Return the active quarantine of a path for a task.

        Args:
            task_id: The task (None: any-task quarantine).
            path: The path.

        Returns:
            The row, or None.
        """
        return fetch_one(ACTIVE_PATH_SQL, (task_id, path))

    def add_quarantine(self, record: Row) -> None:
        """Store an active quarantine.

        Args:
            record: ``{"id", "ts", "task_id", "path", "reason"}``.
        """
        run(INSERT_PATH_SQL, (record["id"], record["ts"], record["task_id"], record["path"], record["reason"]))

    def is_quarantined(self, path: str, task_id: str | None) -> bool:
        """Tell whether a path is quarantined for a task (or for every task).

        Args:
            path: The path.
            task_id: The task.

        Returns:
            True if an active quarantine covers it.
        """
        return bool(fetch_all(IS_QUARANTINED_SQL, (path, task_id)))

    def release(self, path: str, task_id: str | None) -> bool:
        """Release an active quarantine.

        Args:
            path: The path.
            task_id: The task it was quarantined for.

        Returns:
            True if one was released.
        """
        return bool(run(RELEASE_PATH_SQL, (path, task_id)))

    def quarantined_paths(self, active_only: bool) -> list[Row]:
        """Return quarantined paths, newest first.

        Args:
            active_only: Skip released ones.

        Returns:
            The rows.
        """
        return fetch_all(PATHS_SQL, (int(active_only),))

    def privilege(self, agent_id: str) -> Row | None:
        """Return an agent's privilege row.

        Args:
            agent_id: The agent.

        Returns:
            The row, or None if never downgraded.
        """
        return fetch_one(PRIVILEGE_SQL, (agent_id,))

    def set_privilege(self, agent_id: str, original: str, level: str, ts: float) -> None:
        """Downgrade an agent (it keeps RUNNING).

        Args:
            agent_id: The agent.
            original: Its privileges before the first downgrade.
            level: The new level.
            ts: When.
        """
        running = AgentStatus.RUNNING.value
        run(SET_PRIVILEGE_SQL, (agent_id, original, level, running, ts, running))

    def restore_privilege(self, agent_id: str, ts: float) -> None:
        """Restore an agent's original privileges and end its reversible containment actions.

        Args:
            agent_id: The agent.
            ts: When.
        """
        run(RESTORE_PRIVILEGE_SQL, (AgentStatus.RUNNING.value, ts, agent_id))
        run(DEACTIVATE_ACTIONS_SQL, (agent_id,))

    def restricted_agents(self) -> list[Row]:
        """Return agents whose privileges are below FULL, most recently changed first.

        Returns:
            The rows.
        """
        return fetch_all(RESTRICTED_SQL, (PrivilegeLevel.FULL.value,))

    def record_action(self, action: ContainmentAction, details: Row) -> None:
        """Store a containment action and who/why it concerns.

        Args:
            action: The action.
            details: ``{"task_id", "agent_id", "reason"}``.
        """
        run(INSERT_ACTION_SQL, (action.id, action.ts, action.type, action.target, to_json(action.before_state),
                                to_json(action.after_state), int(action.reversible)))
        run(INSERT_DETAILS_SQL, (action.id, details["task_id"], details["agent_id"], details["reason"]))

    def active_action_for(self, target: str) -> Row | None:
        """Return an active containment action on a target.

        Args:
            target: The agent id.

        Returns:
            ``{"id"}``, or None.
        """
        return fetch_one(ACTIVE_FOR_TARGET_SQL, (target,))

    def active_actions(self) -> list[Row]:
        """Return active containment actions with their details, newest first.

        Returns:
            The decoded rows.
        """
        return [_decode_action(row) for row in fetch_all(ACTIVE_ACTIONS_SQL)]

    def history(self, limit: int) -> list[Row]:
        """Return containment actions (active or not), newest first.

        Args:
            limit: The maximum number of rows.

        Returns:
            The decoded rows.
        """
        return [_decode_action(row) for row in fetch_all(HISTORY_SQL, (limit,))]
