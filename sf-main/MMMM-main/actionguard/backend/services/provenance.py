"""The provenance graph: record nodes and edges, and read per-task and 24-hour views with detected chains."""

from __future__ import annotations

import time
from typing import Any

from core.constants import DAY_EVENT_LIMIT, DAY_SECONDS, GRAPH_NODE_LIMIT, SECONDS_PER_HOUR, TASK_EVENT_LIMIT
from core.errors import NotFoundError
from domain.models import ProvenanceEdge, ProvenanceNode
from domain.provenance_views import correlate, detected_chains, intent_calls
from services.audit import query_events
from services.intent import anchor_status
from storage.repositories.provenance import ProvenanceRepository

_provenance = ProvenanceRepository()


def add_node(node: ProvenanceNode) -> str:
    """Insert (or replace) one node.

    Args:
        node: The node.

    Returns:
        A reason naming the node.
    """
    _provenance.add_node(node)
    return f"Provenance node {node.type} {node.id} recorded"


def add_edge(edge: ProvenanceEdge) -> str:
    """Insert one edge.

    Args:
        edge: The edge.

    Returns:
        A reason naming the edge.
    """
    _provenance.add_edge(edge)
    return f"Provenance edge {edge.from_id} -{edge.relation}-> {edge.to_id} recorded"


def get_nodes(ids: list[str]) -> dict[str, dict[str, Any]]:
    """Return the nodes with these ids (unknown ids are skipped).

    Args:
        ids: Node ids.

    Returns:
        Id -> node.
    """
    return _provenance.nodes_by_ids(ids)


def graph(task_id: str | None = None, since: float | None = None, limit: int = GRAPH_NODE_LIMIT) -> dict[str, Any]:
    """Return nodes and edges for one task, or for every task since a time.

    Edges are only returned when both ends are in the returned node set.

    Args:
        task_id: One task (takes precedence over ``since``).
        since: The start of the window when no task is given.
        limit: The maximum number of nodes.

    Returns:
        ``{nodes, edges, reason}``.
    """
    if task_id:
        nodes, edges = _provenance.task_graph(task_id, limit)
    else:
        nodes, edges = _provenance.window_graph(since or 0, limit)
    ids = {node["id"] for node in nodes}
    edges = [edge for edge in edges if edge["from_id"] in ids and edge["to_id"] in ids]
    tainted = sum(node["tainted"] for node in nodes)
    scope = f"task {task_id}" if task_id else "all tasks in the window"
    return {"nodes": nodes, "edges": edges,
            "reason": f"{len(nodes)} nodes, {len(edges)} edges, {tainted} tainted, for {scope}"}


def task_view(task_id: str) -> dict[str, Any]:
    """Return one task's graph and the attack chains detected in it.

    Args:
        task_id: The task.

    Returns:
        The graph plus ``chains``.
    """
    view = graph(task_id=task_id)
    view["chains"] = detected_chains(query_events(task_id, limit=TASK_EVENT_LIMIT))
    return view


def day_view() -> dict[str, Any]:
    """Return every task of the last 24 hours: graph, task lanes, cross-task links and detected chains.

    Returns:
        The correlated graph.
    """
    since = time.time() - DAY_SECONDS
    view = graph(since=since)
    events = query_events(since=since, limit=DAY_EVENT_LIMIT)
    view.update(correlate(view, events))
    view["chains"] = detected_chains(events)
    view["reason"] += (f" (last 24h): {len(view['lanes'])} task lane(s), {len(view['cross_links'])} cross-task "
                       f"link(s), {len(view['chains'])} detected chain(s)")
    return view


def recent_chains(hours: float) -> list[dict[str, Any]]:
    """Return the attack chains detected in the last hours.

    Args:
        hours: The window.

    Returns:
        Detected chains, newest first.
    """
    return detected_chains(query_events(since=time.time() - hours * SECONDS_PER_HOUR, limit=DAY_EVENT_LIMIT))


def intent_view(task_id: str) -> dict[str, Any]:
    """Return a task's signed intent anchor (never the secret) and every call's MATCH / DRIFT / VIOLATION.

    Args:
        task_id: The task.

    Returns:
        The anchor status plus ``calls``.

    Raises:
        NotFoundError: The task has no intent anchor.
    """
    status = anchor_status(task_id)
    if status is None:
        raise NotFoundError(f"No intent anchor for task '{task_id}'.")
    status["calls"] = intent_calls(query_events(task_id, limit=TASK_EVENT_LIMIT))
    return status
