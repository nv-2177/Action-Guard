"""The ``provenance_nodes`` and ``provenance_edges`` tables: the provenance graph."""

from __future__ import annotations

import json

from core.enums import NodeType
from domain.models import ProvenanceEdge, ProvenanceNode
from storage.connection import Row, fetch_all, fetch_one, run

INSERT_NODE_SQL = "INSERT OR REPLACE INTO provenance_nodes VALUES (?,?,?,?,?,?,?,?,?)"
INSERT_EDGE_SQL = "INSERT INTO provenance_edges (ts, task_id, from_id, to_id, relation) VALUES (?,?,?,?,?)"
NODES_BY_IDS_SQL = "SELECT * FROM provenance_nodes WHERE id IN (SELECT value FROM json_each(?))"
TASK_NODES_SQL = "SELECT * FROM provenance_nodes WHERE task_id=? ORDER BY ts LIMIT ?"
TASK_EDGES_SQL = "SELECT from_id, to_id, relation, task_id, ts FROM provenance_edges WHERE task_id=? ORDER BY id"
WINDOW_NODES_SQL = "SELECT * FROM provenance_nodes WHERE ts>=? ORDER BY ts LIMIT ?"
WINDOW_EDGES_SQL = "SELECT from_id, to_id, relation, task_id, ts FROM provenance_edges WHERE ts>=? ORDER BY id"
LABEL_SQL = "SELECT label FROM provenance_nodes WHERE id=?"
TAINTED_SOURCES_SQL = ("SELECT source FROM provenance_nodes WHERE task_id=? AND type=? AND tainted=1 "
                       "ORDER BY ts")


def _decode_node(row: Row) -> Row:
    row["tainted"] = bool(row["tainted"])
    return row


class ProvenanceRepository:
    """Stores and reads provenance nodes and edges."""

    def add_node(self, node: ProvenanceNode) -> None:
        """Insert (or replace) one node.

        Args:
            node: The node.
        """
        run(INSERT_NODE_SQL, (node.id, node.ts, node.task_id, node.type, node.label, int(node.tainted),
                              node.source, node.decision, node.reason))

    def add_edge(self, edge: ProvenanceEdge) -> None:
        """Insert one edge.

        Args:
            edge: The edge.
        """
        run(INSERT_EDGE_SQL, (edge.ts, edge.task_id, edge.from_id, edge.to_id, edge.relation))

    def nodes_by_ids(self, ids: list[str]) -> dict[str, Row]:
        """Return the nodes with these ids (one query; unknown ids are skipped).

        Args:
            ids: Node ids.

        Returns:
            Id -> node.
        """
        if not ids:
            return {}
        return {row["id"]: _decode_node(row) for row in fetch_all(NODES_BY_IDS_SQL, (json.dumps(ids),))}

    def task_graph(self, task_id: str, limit: int) -> tuple[list[Row], list[Row]]:
        """Return one task's nodes (oldest first) and edges.

        Args:
            task_id: The task.
            limit: The maximum number of nodes.

        Returns:
            (nodes, edges).
        """
        nodes = fetch_all(TASK_NODES_SQL, (task_id, limit))
        return [_decode_node(node) for node in nodes], fetch_all(TASK_EDGES_SQL, (task_id,))

    def window_graph(self, since: float, limit: int) -> tuple[list[Row], list[Row]]:
        """Return every task's nodes and edges since a time.

        Args:
            since: The start of the window.
            limit: The maximum number of nodes.

        Returns:
            (nodes, edges).
        """
        nodes = fetch_all(WINDOW_NODES_SQL, (since, limit))
        return [_decode_node(node) for node in nodes], fetch_all(WINDOW_EDGES_SQL, (since,))

    def label(self, node_id: str) -> str | None:
        """Return a node's label (a task's prompt node has the task's id).

        Args:
            node_id: The node id.

        Returns:
            The label, or None.
        """
        row = fetch_one(LABEL_SQL, (node_id,))
        return str(row["label"]) if row else None

    def tainted_document_sources(self, task_id: str) -> list[str]:
        """Return the sources of a task's tainted documents, oldest first.

        Args:
            task_id: The task.

        Returns:
            Source paths or URLs.
        """
        return [row["source"] for row in fetch_all(TAINTED_SOURCES_SQL, (task_id, NodeType.DOCUMENT.value))]
