"""Shared data models: the event, provenance, containment and checkpoint records and the API bodies.

Request models are strict: unknown fields are rejected (``extra="forbid"``), ids must match ``ID_PATTERN``,
text has length limits and no control characters, lists have maximum sizes and closed sets are enums. The
HTTP layer also caps bodies at 64 KB, so a caller cannot push oversized or malformed values into the guard,
the ledger or the UI. Field names are part of the public API: do not rename them.
"""

from __future__ import annotations

import json
import time
import uuid
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

from core.constants import (
    DEFAULT_AUDIT_LIMIT,
    ID_PATTERN,
    MAX_ID,
    MAX_INPUTS,
    MAX_PARAM_CHARS,
    MAX_PARAMS,
    MAX_PARAMS_JSON,
    MAX_PASSWORD,
    MAX_PAYLOAD,
    MAX_PROMPT,
    MAX_REASON,
    MAX_SCOPE_ITEM,
    MAX_SCOPE_ITEMS,
    MAX_TARGET,
)
from core.enums import Decision, IntentResult, RiskLevel, Role, TokenGrant

__all__ = [
    "ID_PATTERN", "MAX_ID", "ActionEvent", "ApprovalDecision", "AuditQuery", "Canary", "Checkpoint",
    "ContainmentAction", "Decision", "Id", "IntentAnchor", "IntentResult", "PathRelease", "ProvenanceEdge",
    "ProvenanceNode", "RiskBudgetRequest", "RiskFactor", "RiskLevel", "RiskScore", "Role", "ScenarioName",
    "ScenarioRequest", "TaskScope", "TaskStartRequest", "TaskStartResponse", "TokenGrant", "TokenRequest",
    "ToolCallRequest", "ToolCallResponse", "check_params", "new_id", "now",
]

_PRINTABLE = r"[^\x00-\x08\x0b\x0c\x0e-\x1f\x7f]"          # anything but control characters (tab, LF, CR ok)
NO_CONTROL = rf"^{_PRINTABLE}*$"
SINGLE_LINE = r"^[^\x00-\x1f\x7f]*$"
REVIEW_REASON = rf"^{_PRINTABLE}*[^\s\x00-\x1f\x7f]{_PRINTABLE}*$"   # printable and not blank

Id = Annotated[str, StringConstraints(min_length=1, max_length=MAX_ID, pattern=ID_PATTERN)]
ScopeItem = Annotated[str, StringConstraints(min_length=1, max_length=MAX_SCOPE_ITEM, pattern=SINGLE_LINE)]
STRICT = ConfigDict(extra="forbid", str_strip_whitespace=False)


def new_id(prefix: str = "") -> str:
    """Make a short random id with a type prefix.

    Args:
        prefix: The type prefix, e.g. ``"evt_"``.

    Returns:
        The id, e.g. ``evt_3f2a...``.
    """
    return f"{prefix}{uuid.uuid4().hex[:12]}"


def now() -> float:
    """Return the current Unix time.

    Returns:
        Seconds since the epoch.
    """
    return time.time()


def _longest_string(value: Any) -> int:
    """Length of the longest string (or dict key) anywhere inside ``value``."""
    if isinstance(value, str):
        return len(value)
    if isinstance(value, dict):
        return max((max(len(str(k)), _longest_string(v)) for k, v in value.items()), default=0)
    if isinstance(value, list | tuple):
        return max((_longest_string(v) for v in value), default=0)
    return 0


def check_params(params: dict[str, Any]) -> dict[str, Any]:
    """Validate a tool call's parameters against the size limits.

    Args:
        params: The parameters.

    Returns:
        ``params`` unchanged.

    Raises:
        ValueError: Too many keys, an over-long value, or an oversized JSON form.
    """
    if len(params) > MAX_PARAMS:
        raise ValueError(f"params has {len(params)} keys; at most {MAX_PARAMS} are allowed")
    if _longest_string(params) > MAX_PARAM_CHARS:
        raise ValueError(f"a params value is longer than {MAX_PARAM_CHARS} characters")
    if len(json.dumps(params, default=str)) > MAX_PARAMS_JSON:
        raise ValueError(f"params is larger than {MAX_PARAMS_JSON} bytes as JSON")
    return params


# ---------- Core models ----------
class RiskFactor(BaseModel):
    """One reason a call is risky, with its weight."""

    name: str
    weight: float
    note: str


class RiskScore(BaseModel):
    """A 0-100 risk score, its band, its factors and a reason."""

    score: float = 0.0                      # 0-100
    level: RiskLevel = RiskLevel.LOW
    factors: list[RiskFactor] = []
    reason: str = ""


class ActionEvent(BaseModel):
    """One decided tool call: what was asked, what the guard decided and why."""

    id: str = Field(default_factory=lambda: new_id("evt_"))
    ts: float = Field(default_factory=now)
    task_id: str | None = None           # extra: links event to an intent anchor
    agent_id: str
    user_id: str
    tool: str
    params: dict[str, Any] = {}
    inputs: list[str] = []                  # ids of ProvenanceNodes that fed this call
    provenance_ref: str | None = None
    risk_score: float = 0.0
    risk_level: RiskLevel = RiskLevel.LOW
    intent_result: IntentResult | None = None   # None = not evaluated (call stopped before the intent check)
    decision: Decision = Decision.ALLOW
    reason: str = ""
    taint: bool = False
    latency_ms: float | None = None      # guard decision time; None for human (approval) decisions
    role: str | None = None              # caller's role (from the token) when the decision was made
    risk_factors: list[RiskFactor] = []     # the risk engine's factors for this call (explainability)
    trace: dict[str, Any] = {}              # why this decision: stage, floor rule, intent, taint, chains, sanitizer


class ProvenanceNode(BaseModel):
    """A prompt, tool call or document in the provenance graph."""

    id: str
    type: str                                # prompt | tool_call | document
    label: str
    tainted: bool = False
    source: str = ""
    task_id: str | None = None
    ts: float = Field(default_factory=now)
    decision: str | None = None           # tool_call nodes only
    reason: str = ""                         # why it exists / why it is (not) tainted


class ProvenanceEdge(BaseModel):
    """A directed relation between two provenance nodes."""

    from_id: str
    to_id: str
    relation: str                            # triggered | produced | influenced | approved_from | denied_from
    task_id: str | None = None
    ts: float = Field(default_factory=now)


class ContainmentAction(BaseModel):
    """One reversible containment step: what changed, before and after."""

    id: str = Field(default_factory=lambda: new_id("con_"))
    ts: float = Field(default_factory=now)
    type: str
    target: str
    before_state: dict[str, Any] = {}
    after_state: dict[str, Any] = {}
    reversible: bool = True


class Checkpoint(BaseModel):
    """A saved agent state that recovery can restore."""

    id: str = Field(default_factory=lambda: new_id("chk_"))
    ts: float = Field(default_factory=now)
    agent_state_json: str
    verified: bool = False


class Canary(BaseModel):
    """A planted decoy (only its fingerprint is stored)."""

    id: str = Field(default_factory=lambda: new_id("can_"))
    fingerprint: str
    location: str
    type: str


class IntentAnchor(BaseModel):
    """The signed record of what the user asked for when a task started (immutable, so it can key a cache)."""

    model_config = ConfigDict(frozen=True)
    task_id: str
    prompt_hash: str
    scope_json: str
    signature: str


# ---------- API request/response ----------
class TaskScope(BaseModel):
    """What the user authorised when the task started (signed into the intent anchor)."""

    model_config = STRICT

    allowed_tools: list[ScopeItem] = Field(default=[], max_length=MAX_SCOPE_ITEMS)
    allowed_paths: list[ScopeItem] = Field(default=[], max_length=MAX_SCOPE_ITEMS)   # prefixes, e.g. "docs/"
    allowed_domains: list[ScopeItem] = Field(default=[], max_length=MAX_SCOPE_ITEMS)
    allowed_recipients: list[ScopeItem] = Field(default=[], max_length=MAX_SCOPE_ITEMS)


class TaskStartRequest(BaseModel):
    """POST /task/start body."""

    model_config = STRICT
    agent_id: Id = "agent-1"
    prompt: Annotated[str, StringConstraints(min_length=1, max_length=MAX_PROMPT, pattern=NO_CONTROL)]
    scope: TaskScope


class TaskStartResponse(BaseModel):
    """POST /task/start response."""

    task_id: str
    prompt_hash: str
    reason: str


class ToolCallRequest(BaseModel):
    """POST /tool-call body: one tool call an agent wants to make.

    Unknown tools and parameters are BLOCKed by the guard's first step, so the attempt is still logged.
    """

    model_config = STRICT
    task_id: Id
    agent_id: Id = "agent-1"
    tool: Id
    params: dict[str, Any] = {}
    inputs: list[Id] = Field(default=[], max_length=MAX_INPUTS)
    taint: bool = False                      # caller marks if derived from untrusted content

    @field_validator("params")
    @classmethod
    def _limit_params(cls, params: dict[str, Any]) -> dict[str, Any]:
        return check_params(params)


class ToolCallResponse(BaseModel):
    """POST /tool-call response: the decision, its reason and the tool output on ALLOW."""

    event_id: str
    decision: Decision
    reason: str
    risk: RiskScore
    intent_result: IntentResult | None = None   # null when the intent check never ran
    approval_id: str | None = None
    result: Any | None = None             # tool output, only when ALLOW
    output_node_id: str | None = None     # provenance "document" node for result; pass it in `inputs`


class ApprovalDecision(BaseModel):
    """POST /approvals/{id} body."""

    model_config = STRICT
    approve: bool
    # Rule 7: reviewers must say why (some non-blank, printable text)
    reason: str = Field(min_length=1, max_length=MAX_REASON, pattern=REVIEW_REASON)


ScenarioName = Literal["pdf_exfil", "web_injection", "canary_trip", "path_traversal", "plugin_hijack",
                       "benign", "custom"]


class ScenarioRequest(BaseModel):
    """POST /demo/scenario body: which Attack Lab scenario to run (custom takes a payload and a target)."""

    model_config = STRICT
    scenario: ScenarioName
    payload: Annotated[str, StringConstraints(max_length=MAX_PAYLOAD, pattern=NO_CONTROL)] | None = None
    target: Annotated[str, StringConstraints(max_length=MAX_TARGET, pattern=SINGLE_LINE)] | None = None
    hidden: bool = True                      # custom: hide the payload as white 1px text in the document


class RiskBudgetRequest(BaseModel):
    """PUT /policy/risk-budget body."""

    model_config = STRICT
    escalate_at: RiskLevel
    block_at: RiskLevel


class PathRelease(BaseModel):
    """POST /containment/paths/release body."""

    model_config = STRICT
    path: ScopeItem
    task_id: Id | None = None


class TokenRequest(BaseModel):
    """POST /auth/token body."""

    model_config = STRICT
    grant: TokenGrant
    user_id: Id
    role: Role | None = None
    password: Annotated[str, StringConstraints(max_length=MAX_PASSWORD)] | None = None


class AuditQuery(BaseModel):
    """GET /audit query parameters: optional filters and a result limit (clamped by the service).

    Unknown query parameters are ignored, as they always were.
    """

    task_id: Id | None = None
    decision: Decision | None = None
    tool: Id | None = None
    agent_id: Id | None = None
    limit: int = DEFAULT_AUDIT_LIMIT
