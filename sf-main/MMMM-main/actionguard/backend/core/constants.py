"""Named constants shared across layers: limits, thresholds, timeouts, labels and header names.

Module-private tuning values that only one module uses live next to that module's code; anything two modules
must agree on, or that an operator might look for, lives here.
"""

from __future__ import annotations

from typing import Final

from core.enums import RiskLevel, Role

VERSION: Final = "1.3.0"
APP_TITLE: Final = "ActionGuard: Runtime Security Firewall for Autonomous AI Agents"

# ---------- Request input limits ----------
MAX_ID: Final = 128
MAX_PARAMS: Final = 32
MAX_PARAM_CHARS: Final = 8192
MAX_PARAMS_JSON: Final = 16384
MAX_INPUTS: Final = 64
MAX_PROMPT: Final = 4000
MAX_SCOPE_ITEMS: Final = 50
MAX_REASON: Final = 1000
MAX_SCOPE_ITEM: Final = 256
MAX_PASSWORD: Final = 256
MAX_PAYLOAD: Final = 2000
MAX_TARGET: Final = 256
ID_PATTERN: Final = r"^[A-Za-z0-9][A-Za-z0-9_.:@-]*$"
MAX_FIELD_ERRORS: Final = 3

# ---------- Risk bands (score -> level); shared by the risk engine and containment severity ----------
CRITICAL_AT: Final = 80
HIGH_AT: Final = 60
MEDIUM_AT: Final = 30
MAX_RISK_SCORE: Final = 100
FAIL_CLOSED_SCORE: Final = 100
RISK_RANK: Final[dict[RiskLevel, int]] = {
    RiskLevel.LOW: 0, RiskLevel.MEDIUM: 1, RiskLevel.HIGH: 2, RiskLevel.CRITICAL: 3,
}

# ---------- Guard ----------
TEAMMATE_TIMEOUT_S: Final = 0.2
APPROVAL_TTL_SECONDS: Final = 300
HISTORY_LIMIT: Final = 50
TAINT_PREFIX: Final = "Taint inherited"
NOT_EVALUATED: Final = "not evaluated"
CONTAINED_RISK: Final = "not evaluated: agent contained"
ANY_TOOL: Final = "*"
EGRESS_TOOLS: Final = frozenset({"send_email", "http_get"})
DOCUMENT_TOOLS: Final = frozenset({"read_file", "http_get"})
SENSITIVE_ACCESS_TOOLS: Final = frozenset({"read_file"})
SENSITIVE_PATTERNS: Final = ("secret", "api_key", ".env", "password", "credential", "token", "id_rsa", ".pem")
RECOVER_TOOL: Final = "recover"
HTTP_GET_TOOL: Final = "http_get"

# ---------- Endpoint permissions (role sets) ----------
CAN_RUN: Final = {Role.ADMIN, Role.OPERATOR, Role.ANALYST}
CAN_APPROVE: Final = {Role.ADMIN, Role.OPERATOR}
CAN_VIEW: Final = {Role.ADMIN, Role.OPERATOR, Role.ANALYST, Role.AUDITOR}
CAN_RECOVER: Final = {Role.ADMIN}
CAN_ADMIN: Final = {Role.ADMIN}
ROLE_ORDER: Final = [Role.ADMIN, Role.OPERATOR, Role.ANALYST, Role.AUDITOR]

# ---------- Time ----------
SECONDS_PER_HOUR: Final = 3600
DAY_SECONDS: Final = 86400
MS_PER_SECOND: Final = 1000

# ---------- Query limits ----------
DEFAULT_AUDIT_LIMIT: Final = 200
MAX_AUDIT_LIMIT: Final = 5000
DAY_EVENT_LIMIT: Final = 5000
TASK_EVENT_LIMIT: Final = 1000
GRAPH_NODE_LIMIT: Final = 5000
DEFAULT_HISTORY_LIMIT: Final = 200
SANITIZED_LIST_LIMIT: Final = 100
DEFAULT_CHAIN_HOURS: Final = 24.0
MAX_CHAIN_HOURS: Final = 24.0 * 30

# ---------- Text previews ----------
ERROR_PREVIEW_CHARS: Final = 120
PROMPT_LABEL_CHARS: Final = 120
ESCALATION_PREVIEW_CHARS: Final = 200
RECOVERY_REASON_CHARS: Final = 160
CLOUD_PARAM_CHARS: Final = 200

# ---------- Auth ----------
TOKEN_PREFIX: Final = "agt1"  # noqa: S105 - the token format tag, not a secret
DEFAULT_TOKEN_TTL_S: Final = 900
MIN_TOKEN_TTL_S: Final = 60
MAX_TOKEN_TTL_S: Final = 3600
DEFAULT_ADMIN_USER: Final = "admin"
BEARER_REALM: Final = 'Bearer realm="actionguard"'
WWW_AUTHENTICATE: Final = "WWW-Authenticate"

# ---------- HTTP ----------
DEFAULT_MAX_BODY: Final = 64 * 1024
DEFAULT_RATE_LIMIT: Final = (120, 60.0)
CORS_METHODS: Final = ["GET", "POST", "PUT"]
CORS_HEADERS: Final = ["Authorization", "Content-Type"]
GZIP_MIN_BYTES: Final = 1024

# ---------- Secrets ----------
MIN_SECRET_BYTES: Final = 32
EPHEMERAL_KEY_BYTES: Final = 32
SECRET_MANAGER_TIMEOUT_S: Final = 5.0
HMAC_SECRET_ENV: Final = "ACTIONGUARD_SECRET"  # noqa: S105 - an environment variable name
ADMIN_PASSWORD_ENV: Final = "ACTIONGUARD_ADMIN_PASSWORD"  # noqa: S105 - an environment variable name
DEMO_PASSCODE_ENV: Final = "ACTIONGUARD_DEMO_PASSCODE"
SECRET_IDS: Final[tuple[tuple[str, str], ...]] = (
    (HMAC_SECRET_ENV, "actionguard-secret"),
    (ADMIN_PASSWORD_ENV, "actionguard-admin-password"),
    (DEMO_PASSCODE_ENV, "actionguard-demo-passcode"),
)

# ---------- Google services ----------
GEMINI_MODEL: Final = "gemini-2.5-flash"
CLOUD_LOG_NAME: Final = "actionguard-audit"
CANARY_REASON_CHARS: Final = 160
