"""The ``events`` table: the append-only, hash-chained audit ledger and every query over it."""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass

from core.constants import SANITIZED_LIST_LIMIT
from core.enums import ApprovalStatus, Decision
from storage.connection import Row, fetch_all, fetch_one, from_json, get_conn

INSERT_EVENT_SQL = (
    "INSERT INTO events (id, ts, task_id, agent_id, user_id, tool, params, inputs, provenance_ref, risk_score, "
    "risk_level, intent_result, decision, reason, taint, latency_ms, role, risk_factors, trace, chain_hash, "
    "chain_v) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
)
LAST_HASH_SQL = "SELECT chain_hash FROM events WHERE chain_hash IS NOT NULL ORDER BY rowid DESC LIMIT 1"
FIRST_UNSEALED_SQL = "SELECT rowid FROM events WHERE chain_hash IS NULL LIMIT 1"
ALL_WITH_ROWID_SQL = "SELECT rowid, * FROM events ORDER BY rowid"
ALL_IN_ORDER_SQL = "SELECT * FROM events ORDER BY rowid"
SEAL_SQL = "UPDATE events SET chain_hash=?, chain_v=? WHERE rowid=?"
BY_ID_SQL = "SELECT * FROM events WHERE id=?"
# Two static queries: by task (uses idx_events_task) or by time (uses idx_events_ts). The optional filters are
# `? IS NULL OR col = ?` terms, so no SQL text is ever built from request values.
EVENTS_BY_TASK_SQL = ("SELECT * FROM events WHERE task_id=? AND ts>=? "
                      "AND (? IS NULL OR decision=?) AND (? IS NULL OR tool=?) AND (? IS NULL OR agent_id=?) "
                      "ORDER BY ts DESC LIMIT ?")
EVENTS_SQL = ("SELECT * FROM events WHERE ts>=? "
              "AND (? IS NULL OR decision=?) AND (? IS NULL OR tool=?) AND (? IS NULL OR agent_id=?) "
              "ORDER BY ts DESC LIMIT ?")
CANARY_CONTAIN_SQL = "SELECT * FROM events WHERE decision='CONTAIN' AND reason LIKE 'Canary%' ORDER BY ts DESC"
SANITIZED_SQL = ("SELECT id, ts, agent_id, task_id, tool, decision, trace FROM events "
                 "WHERE trace LIKE '%\"sanitized\": {%' ORDER BY ts DESC LIMIT ?")
RECOVERY_INPUTS_SQL = "SELECT inputs FROM events WHERE task_id=? AND decision=? AND tool='recover'"
TAINTED_AFTER_SQL = ("SELECT * FROM events WHERE task_id=? AND ts>? AND taint=1 AND decision!=? ORDER BY ts")
# Every count, the latency average and the nearest-rank p95 in ONE static statement (instead of a query per
# breakdown). A test checks the column list stays in step with the Decision / RiskLevel / IntentResult enums.
STATS_SQL = """
SELECT COUNT(*) AS n, COALESCE(SUM(taint), 0) AS t,
  SUM(decision='ALLOW') AS "decision:ALLOW", SUM(decision='ESCALATE') AS "decision:ESCALATE",
  SUM(decision='BLOCK') AS "decision:BLOCK", SUM(decision='CONTAIN') AS "decision:CONTAIN",
  SUM(decision='RECOVER') AS "decision:RECOVER",
  SUM(risk_level='LOW') AS "risk_level:LOW", SUM(risk_level='MEDIUM') AS "risk_level:MEDIUM",
  SUM(risk_level='HIGH') AS "risk_level:HIGH", SUM(risk_level='CRITICAL') AS "risk_level:CRITICAL",
  SUM(intent_result='MATCH') AS "intent_result:MATCH", SUM(intent_result='DRIFT') AS "intent_result:DRIFT",
  SUM(intent_result='VIOLATION') AS "intent_result:VIOLATION",
  COUNT(latency_ms) AS lat_n, AVG(latency_ms) AS lat_avg,
  (SELECT latency_ms FROM events WHERE latency_ms IS NOT NULL ORDER BY latency_ms LIMIT 1 OFFSET
     (SELECT MAX(0, (95 * COUNT(*) + 99) / 100 - 1) FROM events WHERE latency_ms IS NOT NULL)) AS lat_p95,
  (SELECT COUNT(*) FROM approvals WHERE status=? AND expires_at > ?) AS pending
FROM events
"""
HashFor = Callable[[str, Row, int], str]


@dataclass(frozen=True)
class ChainSpec:
    """How the ledger chains rows: the hash before the first row, the hash function and the current version."""

    genesis: str
    hash_row: HashFor
    version: int


@dataclass(frozen=True)
class EventFilter:
    """Optional filters for an events query (None means "any")."""

    task_id: str | None = None
    decision: str | None = None
    tool: str | None = None
    agent_id: str | None = None
    since: float | None = None
    limit: int = 200


def decode_event(row: Row) -> Row:
    """Decode an event row's JSON columns.

    Args:
        row: The stored row.

    Returns:
        The same row with params, inputs, taint, risk_factors and trace decoded.
    """
    row["params"] = from_json(row["params"], {})
    row["inputs"] = from_json(row["inputs"], [])
    row["taint"] = bool(row["taint"])
    row["risk_factors"] = from_json(row.get("risk_factors"), [])
    row["trace"] = from_json(row.get("trace"), {})
    return row


class EventRepository:
    """Reads and appends ledger rows. Appends are serialised so each row chains onto the true previous one."""

    _write_lock = threading.Lock()

    def append(self, row: Row, chain: ChainSpec) -> str:
        """Insert one event, chained onto the last stored hash, in one transaction.

        Args:
            row: The ledger fields, in ``LEDGER_FIELDS`` order.
            chain: How to hash it.

        Returns:
            The new row's chain hash.
        """
        with self._write_lock, get_conn() as conn:
            last = conn.execute(LAST_HASH_SQL).fetchone()
            prev_hash = str(last["chain_hash"]) if last else chain.genesis
            row_hash = chain.hash_row(prev_hash, row, chain.version)
            conn.execute(INSERT_EVENT_SQL, (*row.values(), row_hash, chain.version))
        return row_hash

    def seal_unchained(self, chain: ChainSpec) -> int | None:
        """Give a chain hash to rows logged before hash chaining existed (sealed as they are now).

        Args:
            chain: How to hash them (rows without a version are version 1).

        Returns:
            How many rows were sealed, or None when every row already had a hash.
        """
        with self._write_lock, get_conn() as conn:
            if not conn.execute(FIRST_UNSEALED_SQL).fetchone():
                return None
            prev_hash, sealed = chain.genesis, 0
            for row in conn.execute(ALL_WITH_ROWID_SQL).fetchall():
                version = row["chain_v"] or 1
                row_hash = row["chain_hash"] or chain.hash_row(prev_hash, row, version)
                if row["chain_hash"] is None:
                    conn.execute(SEAL_SQL, (row_hash, version, row["rowid"]))
                    sealed += 1
                prev_hash = row_hash
        return sealed

    def all_in_order(self) -> list[Row]:
        """Return every row in insertion order (raw, for chain verification).

        Returns:
            The rows.
        """
        return fetch_all(ALL_IN_ORDER_SQL)

    def by_id(self, event_id: str) -> Row | None:
        """Return one decoded event.

        Args:
            event_id: The event id.

        Returns:
            The event, or None.
        """
        row = fetch_one(BY_ID_SQL, (event_id,))
        return decode_event(row) if row else None

    def query(self, flt: EventFilter) -> list[Row]:
        """Return decoded events, newest first.

        Args:
            flt: The filters.

        Returns:
            The matching events.
        """
        filters = (flt.decision or None, flt.decision, flt.tool or None, flt.tool, flt.agent_id or None,
                   flt.agent_id)
        if flt.task_id:
            found = fetch_all(EVENTS_BY_TASK_SQL, (flt.task_id, flt.since or 0, *filters, flt.limit))
        else:
            found = fetch_all(EVENTS_SQL, (flt.since or 0, *filters, flt.limit))
        return [decode_event(row) for row in found]

    def stats(self, now: float) -> Row:
        """Return every count and latency figure in one row.

        Args:
            now: The current time (pending approvals must not have expired).

        Returns:
            The ``STATS_SQL`` row.
        """
        return fetch_all(STATS_SQL, (ApprovalStatus.PENDING.value, now))[0]

    def canary_containments(self) -> list[Row]:
        """Return the CONTAIN events a canary caused, newest first (raw rows).

        Returns:
            The rows.
        """
        return fetch_all(CANARY_CONTAIN_SQL)

    def with_sanitized_params(self) -> list[Row]:
        """Return the newest events whose trace records an input-filter result (raw rows).

        Returns:
            Up to 100 rows.
        """
        return fetch_all(SANITIZED_SQL, (SANITIZED_LIST_LIMIT,))

    def pruned_by_recovery(self, task_id: str) -> set[str]:
        """Return the event ids that earlier recoveries already pruned (named in RECOVER rows' inputs).

        Args:
            task_id: The task.

        Returns:
            The pruned event ids.
        """
        pruned: set[str] = set()
        for row in fetch_all(RECOVERY_INPUTS_SQL, (task_id, Decision.RECOVER.value)):
            inputs = from_json(row["inputs"], [])
            if isinstance(inputs, list):
                pruned.update(str(event_id) for event_id in inputs)
        return pruned

    def tainted_after(self, task_id: str, since: float) -> list[Row]:
        """Return a task's tainted, non-recovery events after a time, oldest first (raw rows).

        Args:
            task_id: The task.
            since: Only events strictly after this time.

        Returns:
            The rows.
        """
        return fetch_all(TAINTED_AFTER_SQL, (task_id, since, Decision.RECOVER.value))

