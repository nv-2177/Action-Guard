"""Secret redaction for everything ActionGuard stores or logs.

The guard decides on the raw parameters (it must see an exfiltration attempt to stop it), but the ledger, the
provenance graph, checkpoints, Cloud Logging and the dashboard only ever see a redacted copy:

* a value under a secret-looking key (``password``, ``token``, ``api_key``, ``secret``, ``authorization``,
  ``credential``, ``private_key``) becomes ``[REDACTED]``;
* inside any string, secret-looking values are replaced: provider keys (``sk-live-...``, ``AKIA...``,
  ``ghp_...``, ``xoxb-...``), bearer tokens (ours included), PEM private keys, ``NAME_KEY=value`` lines and
  ``?token=`` style query parameters (the name is kept, so the record still says *what* was sent).

Redaction happens before the ledger hash is computed, so the hash chain covers exactly what is stored.
"""

from __future__ import annotations

import re
from typing import Any

MASK = "[REDACTED]"
MAX_DEPTH = 8
SECRET_KEY_RE = re.compile(
    r"^(?:.*[_-])?(?:password|passwd|passphrase|secret|token|api[_-]?key|apikey|private[_-]?key|authorization|"
    r"credentials?|cookie)(?:[_-].*)?$", re.IGNORECASE)
# (pattern, replacement): replacements keep a leading name group where there is one
VALUE_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.DOTALL), MASK),
    (re.compile(r"(?im)^(\s*(?:export\s+)?[A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD)[A-Z0-9_]*\s*[=:]\s*)\S.*$"),
     rf"\g<1>{MASK}"),
    (re.compile(r"(?i)([?&](?:access_token|token|api_key|apikey|key|secret|password|sig)=)[^&#\s]+"), rf"\g<1>{MASK}"),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"), f"Bearer {MASK}"),
    (re.compile(r"\bagt1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"), MASK),
    (re.compile(r"\b(?:sk|pk|rk)[-_](?:live|test)[-_][A-Za-z0-9_-]{4,}"), MASK),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), MASK),
    (re.compile(r"\b(?:gh[pousr]|xox[abprs])[-_][A-Za-z0-9_-]{10,}"), MASK),
)


def is_secret_key(name: object) -> bool:
    """Tell whether a parameter or field name holds a secret (``api_key``, ``X-Password``, ``session_token``...).

    Args:
        name: The key.

    Returns:
        True for a secret-looking string key.
    """
    return isinstance(name, str) and bool(SECRET_KEY_RE.match(name))


def redact_text(text: str) -> str:
    """Replace every secret-looking value in a string.

    Args:
        text: Any text.

    Returns:
        ``text`` with secrets replaced by ``[REDACTED]``.
    """
    for pattern, replacement in VALUE_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def redact(value: object, depth: int = 0) -> object:
    """Make a redacted copy of a JSON-like value.

    Args:
        value: Dicts, lists, strings; other values are returned as they are.
        depth: The current nesting depth (values nested deeper than ``MAX_DEPTH`` are masked).

    Returns:
        The redacted copy.
    """
    if depth > MAX_DEPTH:
        return MASK
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        return {key: MASK if is_secret_key(key) and item not in (None, "") else redact(item, depth + 1)
                for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [redact(item, depth + 1) for item in value]
    return value


def redact_params(params: dict[str, Any] | None) -> dict[str, Any]:
    """Make a redacted copy of a tool call's parameters (the original is never changed).

    Args:
        params: The parameters, or None.

    Returns:
        The redacted parameters.
    """
    redacted = redact(params or {})
    return redacted if isinstance(redacted, dict) else {}
