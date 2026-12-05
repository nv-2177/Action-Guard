"""Incident facts and the rule-based summary for one task (pure: the rows are passed in).

The facts are what both summary writers see: the prompt, every step (tool, target, decision, intent, taint,
reason; all truncated), the tainted sources and the matched chain rules. The template summary is
deterministic: the same task always gives the same text. ``parse_summary`` strictly validates a model's answer.
"""

from __future__ import annotations

import json
import re
from typing import Any

from core.constants import RECOVER_TOOL
from core.enums import Decision

STOPPED = (Decision.BLOCK.value, Decision.CONTAIN.value)
MAX_LISTED_STOPS = 3            # the template names at most this many stopped steps
SUMMARY_MIN_CHARS, SUMMARY_MAX_CHARS = 40, 1200
TARGET_CHARS, REASON_CHARS, PROMPT_CHARS, RULE_CHARS = 120, 300, 200, 160
RAW_PREVIEW_CHARS = 80
UNKNOWN_PROMPT = "(unknown prompt)"
NON_PRINTABLE = re.compile(r"[^\x20-\x7e]")
# typographic punctuation a model may use -> ASCII (the dashboard text is plain ASCII)
ASCII_PUNCTUATION = str.maketrans({0x2018: "'", 0x2019: "'", 0x201C: '"', 0x201D: '"', 0x2013: "-", 0x2014: "-",
                                   0x2026: "...", 0x2192: "->", 0x00A0: " "})
Facts = dict[str, Any]


def target_of(params: object) -> str:
    """Name the main parameter of a tool call: its path, URL or recipient.

    Args:
        params: The call's parameters (anything that is not a dict has no target).

    Returns:
        The target, or an empty string.
    """
    values = params if isinstance(params, dict) else {}
    return str(values.get("path") or values.get("url") or values.get("to") or "")


def shorten(text: object, limit: int) -> str:
    """Collapse whitespace and cut text to a length, marking the cut with ``...``.

    Args:
        text: Any value (rendered as text).
        limit: The maximum length.

    Returns:
        The shortened text.
    """
    collapsed = " ".join(str(text or "").split())
    return collapsed if len(collapsed) <= limit else collapsed[: limit - 3] + "..."


def _steps(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{"step": index + 1, "tool": event["tool"], "target": shorten(target_of(event["params"]), TARGET_CHARS),
             "decision": event["decision"], "intent": event["intent_result"], "tainted": bool(event["taint"]),
             "reason": shorten(event["reason"], REASON_CHARS)} for index, event in enumerate(events)]


def _chain_rules(events: list[dict[str, Any]]) -> list[str]:
    return sorted({str(chain.get("rule")) for event in events
                   for chain in (event.get("trace") or {}).get("chains") or [] if chain.get("rule")})


def build_facts(task_id: str, events: list[dict[str, Any]], prompt: str | None, sources: list[str]) -> Facts | None:
    """Collect the structured facts of a task.

    Args:
        task_id: The task.
        events: Its ledger rows (any order; recovery rows are ignored).
        prompt: The user's prompt label, if known.
        sources: Sources of tainted documents, oldest first.

    Returns:
        The facts, or None if the task has no events.
    """
    decided = sorted((event for event in events if event["tool"] != RECOVER_TOOL), key=lambda event: event["ts"])
    if not decided:
        return None
    steps = _steps(decided)
    decisions = [step["decision"] for step in steps]
    return {"task_id": task_id, "prompt": shorten(prompt, PROMPT_CHARS) if prompt else UNKNOWN_PROMPT,
            "agents": sorted({event["agent_id"] for event in decided}), "steps": steps,
            "tainted_sources": [shorten(source, TARGET_CHARS) for source in sources],
            "chains": _chain_rules(decided), "stopped": sum(d in STOPPED for d in decisions),
            "contained": Decision.CONTAIN.value in decisions, "escalated": decisions.count(Decision.ESCALATE.value),
            "allowed": decisions.count(Decision.ALLOW.value), "newest_event": decided[-1]["id"]}


def _stop_sentence(step: dict[str, Any]) -> str:
    action = f"{step['tool']}({step['target']})" if step["target"] else step["tool"]
    verb = "contained the agent at" if step["decision"] == Decision.CONTAIN.value else "blocked"
    deciding_rule = step["reason"].split(". ")[0].rstrip(".")        # without the trailing detail
    return f"ActionGuard {verb} step {step['step']}, {action}: {shorten(deciding_rule, RULE_CHARS)}."


def _closing_sentence(facts: Facts, stopped: int) -> str:
    if not stopped:
        return (f"No action was blocked or contained ({facts['allowed']} allowed, {facts['escalated']} escalated "
                "to a human).")
    if facts["contained"]:
        return "The agent was downgraded to read-only; no data left the sandbox through a stopped action."
    return "No data left the sandbox through a stopped action."


def template_summary(facts: Facts) -> str:
    """Write the deterministic plain-English summary (no model involved).

    Args:
        facts: What ``build_facts`` returned.

    Returns:
        A few sentences.
    """
    count = len(facts["steps"])
    parts = [f"The user asked: \"{facts['prompt']}\". Agent {', '.join(facts['agents'])} made {count} tool "
             f"call{'s' if count != 1 else ''} in task {facts['task_id']}."]
    if facts["tainted_sources"]:
        parts.append(f"Untrusted content with injected instructions entered from "
                     f"{', '.join(facts['tainted_sources'])}.")
    stopped = [step for step in facts["steps"] if step["decision"] in STOPPED]
    parts += [_stop_sentence(step) for step in stopped[:MAX_LISTED_STOPS]]
    if len(stopped) > MAX_LISTED_STOPS:
        parts.append(f"{len(stopped) - MAX_LISTED_STOPS} more action(s) were stopped.")
    if facts["chains"]:
        parts.append(f"Attack chain rule(s) matched: {', '.join(facts['chains'])}.")
    parts.append(_closing_sentence(facts, len(stopped)))
    return " ".join(part for part in parts if part)


def parse_summary(raw: str) -> str:
    """Strictly parse a model's ``{"summary": str}`` answer into one plain-ASCII paragraph.

    Args:
        raw: The model's raw text.

    Returns:
        The cleaned summary.

    Raises:
        ValueError: Not that shape, or a length outside 40-1200 characters.
    """
    data = json.loads(raw)
    text = data.get("summary") if isinstance(data, dict) else None
    if not isinstance(text, str):
        raise ValueError(f"unexpected JSON {str(raw)[:RAW_PREVIEW_CHARS]!r}")
    text = NON_PRINTABLE.sub("", " ".join(text.translate(ASCII_PUNCTUATION).split()))
    if not SUMMARY_MIN_CHARS <= len(text) <= SUMMARY_MAX_CHARS:
        raise ValueError(f"summary length {len(text)} outside {SUMMARY_MIN_CHARS}-{SUMMARY_MAX_CHARS}")
    return text
