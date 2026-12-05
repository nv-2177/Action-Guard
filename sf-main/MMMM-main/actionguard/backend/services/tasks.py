"""Starting a task: sign the user's request into an intent anchor and record the prompt node."""

from __future__ import annotations

from core.constants import PROMPT_LABEL_CHARS
from core.enums import NodeType
from domain.caller import Caller
from domain.models import ProvenanceNode, TaskStartRequest, TaskStartResponse, new_id
from services.intent import anchor_intent
from services.provenance import add_node

USER_SOURCE = "user"


def _prompt_label(prompt: str) -> str:
    return prompt if len(prompt) <= PROMPT_LABEL_CHARS else prompt[:PROMPT_LABEL_CHARS - 3] + "..."


def start_task(body: TaskStartRequest, caller: Caller) -> TaskStartResponse:
    """Start a task.

    Args:
        body: The prompt, the scope and the agent.
        caller: Who starts it.

    Returns:
        The task id, the prompt hash and a reason.
    """
    task_id = new_id("task_")
    anchor, reason = anchor_intent(task_id, body.prompt, body.scope,
                                   {"agent_id": body.agent_id, "user_id": caller.user_id})
    add_node(ProvenanceNode(id=task_id, type=NodeType.PROMPT.value, label=_prompt_label(body.prompt), tainted=False,
                            source=USER_SOURCE, task_id=task_id, reason=f"User prompt from {caller.user_id}. {reason}"))
    return TaskStartResponse(task_id=task_id, prompt_hash=anchor.prompt_hash, reason=reason)
