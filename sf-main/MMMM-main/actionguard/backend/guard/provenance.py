"""Provenance recording for every decided call, and the attack-chain steps behind a CONTAIN.

``record_provenance`` adds the call's ``tool_call`` node with edges from the task prompt, from every input it
cites and (for a human decision) from the escalated event. For an ALLOWed ``read_file`` / ``http_get`` it also
adds a ``document`` node for the output, tainted when an injection is detected in it or the call itself was
tainted; that node's id is what the agent passes as ``inputs`` next, which is how taint propagates.
"""

from __future__ import annotations

from typing import Any

from core.constants import DOCUMENT_TOOLS
from core.enums import Decision, EdgeRelation, NodeType
from domain import chains
from domain.models import ActionEvent, ProvenanceEdge, ProvenanceNode, new_id
from guard.teammates import guarded
from services import detection
from services.provenance import add_edge, add_node, get_nodes

__all__ = ["DOCUMENT_TOOLS", "chain_steps", "record_provenance"]


def _edge(from_id: str, event: ActionEvent, relation: str) -> None:
    add_edge(ProvenanceEdge(from_id=from_id, to_id=event.id, relation=relation, task_id=event.task_id))


def _link_call(event: ActionEvent, link_from: str | None, relation: str | None) -> None:
    """The tool_call node and its incoming edges."""
    add_node(ProvenanceNode(id=event.id, type=NodeType.TOOL_CALL.value, label=f"{event.tool} -> {event.decision.value}",
                            tainted=event.taint, source=event.agent_id, task_id=event.task_id,
                            decision=event.decision.value, reason=event.reason))
    if event.task_id:
        _edge(event.task_id, event, EdgeRelation.TRIGGERED.value)
    for node_id in get_nodes(event.inputs):
        _edge(node_id, event, EdgeRelation.INFLUENCED.value)
    if link_from:
        _edge(link_from, event, relation or EdgeRelation.LINKED.value)


def _record_document(event: ActionEvent, result: str) -> str:
    """The document node for an allowed read's output, tainted by a detected injection or a tainted call."""
    is_injected, why = detection.detect_injection(result)
    source = str(event.params.get("path") or event.params.get("url") or "")
    reason = why + (" (produced by a tainted call)" if event.taint else "")
    document = ProvenanceNode(id=new_id("doc_"), type=NodeType.DOCUMENT.value, label=f"{event.tool}: {source}",
                              tainted=is_injected or event.taint, source=source, task_id=event.task_id, reason=reason)
    add_node(document)
    add_edge(ProvenanceEdge(from_id=event.id, to_id=document.id, relation=EdgeRelation.PRODUCED.value,
                            task_id=event.task_id))
    return document.id


def record_provenance(event: ActionEvent, result: object = None, link_from: str | None = None,
                      relation: str | None = None) -> str | None:
    """Record a decided call in the provenance graph.

    Args:
        event: The decided call.
        result: The tool's output (only on ALLOW).
        link_from: An earlier node this one follows from (the escalated event, for a human decision).
        relation: The relation of that link.

    Returns:
        The output's document node id, for an ALLOWed read_file / http_get that returned text; else None.
    """
    _link_call(event, link_from, relation)
    if event.decision != Decision.ALLOW or event.tool not in DOCUMENT_TOOLS or not isinstance(result, str):
        return None
    return _record_document(event, result)


def chain_steps(task_id: str, event: ActionEvent, history: list[dict[str, Any]], why: str) -> list[dict[str, Any]]:
    """Name the rule that fired and the events it links (M2's ``find_chains``); falls back to the reason alone.

    Args:
        task_id: The task.
        event: The call that completed the chain.
        history: The task's recent events, newest first.
        why: The chain detector's reason.

    Returns:
        ``{"rule", "steps", "note"}`` per matched rule.
    """
    def fallback(_message: str) -> list[dict[str, Any]]:
        return [{"rule": why.split(":", maxsplit=1)[0], "steps": [event.id], "note": why}]

    found = guarded(lambda: chains.find_chains(task_id, event, history), fallback, "chains.find_chains")
    if not isinstance(found, list) or not all(isinstance(chain, dict) for chain in found):
        return fallback("bad result")
    return [{"rule": str(chain.get("rule")), "steps": [str(step) for step in chain.get("steps") or []],
             "note": str(chain.get("note", ""))} for chain in found] or fallback("empty")
