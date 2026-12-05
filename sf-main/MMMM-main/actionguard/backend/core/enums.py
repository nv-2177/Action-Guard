"""Closed sets of values used across ActionGuard (decisions, levels, roles, statuses, stages)."""

from __future__ import annotations

from enum import StrEnum


class Decision(StrEnum):
    """What the guard decided for one tool call."""

    ALLOW = "ALLOW"
    ESCALATE = "ESCALATE"
    BLOCK = "BLOCK"
    CONTAIN = "CONTAIN"
    RECOVER = "RECOVER"


class RiskLevel(StrEnum):
    """Risk band of a 0-100 score (also the containment severity)."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class IntentResult(StrEnum):
    """How a call compares with the signed intent anchor."""

    MATCH = "MATCH"
    DRIFT = "DRIFT"
    VIOLATION = "VIOLATION"


class Role(StrEnum):
    """Caller role (from the verified bearer token)."""

    ADMIN = "Admin"
    ANALYST = "Analyst"
    OPERATOR = "Operator"
    AUDITOR = "Auditor"


class TokenGrant(StrEnum):
    """How a caller signs in at ``POST /auth/token``."""

    PASSWORD = "password"  # noqa: S105 - the grant's name, not a password
    DEMO = "demo"


class ApprovalStatus(StrEnum):
    """The life of an approval row."""

    PENDING = "PENDING"
    APPROVED = "APPROVED"
    DENIED = "DENIED"
    EXPIRED = "EXPIRED"


class Stage(StrEnum):
    """The pipeline stage that made the decision (stored in the event's trace)."""

    UNKNOWN_TOOL = "unknown_tool"
    UNKNOWN_PARAM = "unknown_param"
    RBAC = "rbac"
    CONTAINMENT = "containment"
    INPUT_FILTER = "input_filter"
    CANARY = "canary"
    CHAIN = "chain"
    FAIL_CLOSED = "fail_closed"
    POLICY_FLOOR = "policy_floor"
    RISK_BUDGET = "risk_budget"
    INTENT = "intent"
    ALLOWED = "allowed"
    HUMAN_APPROVAL = "human_approval"
    RECOVERY = "recovery"


class ContainmentPolicy(StrEnum):
    """The graduated response the containment engine applies for a severity."""

    LOG = "LOG"
    ESCALATE = "ESCALATE"
    CONTAIN = "CONTAIN"
    CONTAIN_ALERT = "CONTAIN_ALERT"


class PrivilegeLevel(StrEnum):
    """An agent's tool privileges."""

    FULL = "FULL"
    READ_ONLY = "READ_ONLY"
    RESTRICTED = "RESTRICTED"


class AgentStatus(StrEnum):
    """Whether a (possibly contained) agent keeps running."""

    RUNNING = "RUNNING"


class CanaryType(StrEnum):
    """The kinds of decoy a canary can be."""

    API_KEY = "api_key"
    DECOY_FILE = "decoy_file"
    DECOY_URL = "decoy_url"


class NodeType(StrEnum):
    """Provenance graph node kinds."""

    PROMPT = "prompt"
    TOOL_CALL = "tool_call"
    DOCUMENT = "document"


class EdgeRelation(StrEnum):
    """Provenance graph edge kinds."""

    TRIGGERED = "triggered"
    PRODUCED = "produced"
    INFLUENCED = "influenced"
    APPROVED_FROM = "approved_from"
    DENIED_FROM = "denied_from"
    LINKED = "linked"


class OutcomeKind(StrEnum):
    """The Attack Lab result banner's kind."""

    LEAKED = "leaked"
    CONTAINED = "contained"
    BLOCKED = "blocked"
    ALLOWED = "allowed"


class SummarySource(StrEnum):
    """Who wrote an incident summary."""

    GEMINI = "gemini"
    RULES = "rules"
