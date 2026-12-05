"""Derived views over ledger events and provenance graphs: detected chains, cross-task links and task lanes."""

from __future__ import annotations

from collections import defaultdict
from itertools import pairwise
from typing import Any

from core.constants import RECOVER_TOOL
from core.enums import NodeType
from domain.incident_report import target_of

CHAIN_PREFIX = "Attack chain detected: "
Event = dict[str, Any]
Node = dict[str, Any]
NodeGroups = dict[tuple[str, str], list[Node]]


def _chains_from_reason(event: Event) -> list[dict[str, Any]]:
    """Chains parsed from the reason, for events logged before decision traces existed."""
    body = event["reason"][len(CHAIN_PREFIX):].split(". Taint")[0].split(". Intent")[0]
    return [{"rule": part.split(":")[0].strip(), "steps": [event["id"]], "note": part.strip()}
            for part in body.split(" | ")]


def _event_chains(event: Event) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = (event.get("trace") or {}).get("chains") or []
    if not found and (event.get("reason") or "").startswith(CHAIN_PREFIX):
        return _chains_from_reason(event)
    return found


def detected_chains(events: list[Event]) -> list[dict[str, Any]]:
    """List the attack chains (Feature 4) found in events, newest first.

    Args:
        events: Ledger rows.

    Returns:
        One row per matched rule: event, task, agent, time, decision, rule, linked steps and note.
    """
    found = [{"event_id": event["id"], "task_id": event["task_id"], "agent_id": event["agent_id"], "ts": event["ts"],
              "decision": event["decision"], "rule": chain.get("rule"), "steps": chain.get("steps") or [event["id"]],
              "note": chain.get("note", "")} for event in events for chain in _event_chains(event)]
    return sorted(found, key=lambda chain: chain["ts"], reverse=True)


def _group_nodes(nodes: list[Node], events: list[Event]) -> NodeGroups:
    """Nodes grouped by what they share: (relation, key) -> nodes, for agents, targets and documents."""
    by_id = {event["id"]: event for event in events}
    groups: NodeGroups = defaultdict(list)
    for node in nodes:
        if node["type"] == NodeType.DOCUMENT and node.get("source"):
            groups[("same_document", node["source"])].append(node)
        if node["type"] != NodeType.TOOL_CALL:
            continue
        if node.get("source"):
            groups[("same_agent", node["source"])].append(node)
        target = target_of((by_id.get(node["id"]) or {}).get("params"))
        if target:
            groups[("same_target", target)].append(node)
    return groups


def _first_node_per_task(nodes: list[Node]) -> list[Node]:
    first: dict[str, Node] = {}
    for node in sorted(nodes, key=lambda node: node["ts"] or 0):
        first.setdefault(node["task_id"], node)
    return list(first.values())


def _cross_links(groups: NodeGroups) -> list[dict[str, Any]]:
    """One link per task pair and key, first node of each task to the next task's (shared documents first)."""
    links: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for (relation, key), nodes in sorted(groups.items(), key=lambda item: (item[0][0] != "same_document", item[0])):
        for earlier, later in pairwise(_first_node_per_task(nodes)):
            pair = (earlier["task_id"], later["task_id"], key)
            if pair in seen:
                continue
            seen.add(pair)
            links.append({"from_id": earlier["id"], "to_id": later["id"], "relation": relation, "key": key,
                          "from_task": earlier["task_id"], "to_task": later["task_id"]})
    return links


def _lanes(nodes: list[Node]) -> list[dict[str, Any]]:
    """One lane per task in first-seen order, with its prompt label and the agents that acted in it."""
    by_node = {node["id"]: node for node in nodes}
    agents: dict[str, set[str]] = {}
    for node in sorted(nodes, key=lambda node: node["ts"] or 0):
        lane = agents.setdefault(node["task_id"], set())
        if node["type"] == NodeType.TOOL_CALL and node.get("source"):
            lane.add(node["source"])
    return [{"task_id": task, "label": by_node[task]["label"] if task in by_node else task, "agents": sorted(names)}
            for task, names in agents.items()]


def correlate(graph: dict[str, Any], events: list[Event]) -> dict[str, Any]:
    """Link tasks for the 24h view: the same agent, document or target seen in different tasks.

    Each key links the first node of each task to the next task's, in time order. Linear in the number of
    nodes (one pass to group, one to build lanes).

    Args:
        graph: ``{"nodes": [...], ...}``.
        events: The ledger rows of the same window.

    Returns:
        ``{"cross_links": [...], "lanes": [...]}``.
    """
    return {"cross_links": _cross_links(_group_nodes(graph["nodes"], events)), "lanes": _lanes(graph["nodes"])}


def _intent_reason(event: Event) -> str | None:
    reason: str | None = ((event.get("trace") or {}).get("intent") or {}).get("reason")
    if reason:
        return reason
    return None if event["intent_result"] else "not evaluated: stopped before the intent check"


def intent_calls(events: list[Event]) -> list[dict[str, Any]]:
    """List every decided call of a task with its intent result, oldest first.

    Args:
        events: The task's ledger rows.

    Returns:
        ``{event_id, ts, tool, target, intent_result, decision, reason}`` rows, without recovery rows.
    """
    ordered = sorted(events, key=lambda event: event["ts"])
    return [{"event_id": event["id"], "ts": event["ts"], "tool": event["tool"], "target": target_of(event["params"]),
             "intent_result": event["intent_result"], "decision": event["decision"], "reason": _intent_reason(event)}
            for event in ordered if event["tool"] != RECOVER_TOOL]
