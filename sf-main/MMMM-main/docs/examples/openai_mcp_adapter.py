"""Minimal ActionGuard proxy adapter for OpenAI / MCP tool-calling agents (stdlib only).

Routes every proposed tool call through ``POST /tool-call`` before executing it locally;
only ``ALLOW`` runs the real tool handler.
"""

from __future__ import annotations

import json
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class ToolCall:
    """One tool call an agent proposes: its task, tool, parameters, agent and the provenance nodes it read."""

    task_id: str
    tool: str
    params: dict[str, Any]
    agent_id: str = "agent-1"
    inputs: list[str] = field(default_factory=list)


class ActionGuardProxy:
    """Client-side gatekeeper for live AI agent tool execution."""

    def __init__(self, base_url: str, token: str) -> None:
        """Create a proxy.

        Args:
            base_url: The ActionGuard server (http or https).
            token: A bearer token from ``POST /auth/token``.
        """
        if not base_url.startswith(("http://", "https://")):
            raise ValueError(f"base_url must be http(s), got {base_url!r}")
        self.base_url = base_url.rstrip("/")
        self.token = token

    def _post(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        req = urllib.request.Request(  # noqa: S310 - the scheme is checked in __init__
            f"{self.base_url}{path}",
            data=json.dumps(body).encode("utf-8"),
            headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310 - the scheme is checked in __init__
            return dict(json.loads(resp.read().decode("utf-8")))

    def start_task(self, prompt: str, scope: dict[str, list[str]], agent_id: str = "agent-1") -> str:
        """Anchor the user's intent and allowed scope before the agent runs.

        Args:
            prompt: What the user asked for.
            scope: The allowed tools, paths, domains and recipients.
            agent_id: The agent that will act.

        Returns:
            The task id.
        """
        res = self._post("/task/start", {"prompt": prompt, "scope": scope, "agent_id": agent_id})
        return str(res["task_id"])

    def execute_tool(self, call: ToolCall, handler: Callable[..., Any]) -> dict[str, Any]:
        """Inspect the tool call with ActionGuard; invoke ``handler`` only on ALLOW.

        Args:
            call: The proposed call.
            handler: The real tool, called with the call's parameters.

        Returns:
            ActionGuard's verdict, with ``executed`` and, on ALLOW, the tool's ``output``.
        """
        verdict = self._post("/tool-call", {"task_id": call.task_id, "agent_id": call.agent_id, "tool": call.tool,
                                            "params": call.params, "inputs": call.inputs})
        if verdict["decision"] != "ALLOW":
            return {"executed": False, **verdict}
        return {"executed": True, "output": handler(**call.params), **verdict}
