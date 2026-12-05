"""Intent anchoring rules (Feature 0): sign a task's scope and compare later calls with it.

Pure functions only: the HMAC key is passed in, and storing or loading anchors is ``services.intent``'s job.
A call is a VIOLATION (a tool the user never authorised, or an unsafe path), a DRIFT (an authorised tool
pointed outside the scope) or a MATCH.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import posixpath
from fnmatch import fnmatch
from typing import Any
from urllib.parse import urlparse

from core.enums import IntentResult
from domain.models import TaskScope

Finding = tuple[IntentResult, str]


def hash_prompt(prompt: str) -> str:
    """Hash the user's prompt.

    Args:
        prompt: The prompt text.

    Returns:
        Its SHA-256 hex digest.
    """
    return hashlib.sha256(prompt.encode()).hexdigest()


def scope_json(scope: TaskScope) -> str:
    """Serialise a scope canonically (the signed form).

    Args:
        scope: The scope.

    Returns:
        Sorted-key JSON.
    """
    return json.dumps(scope.model_dump(), sort_keys=True)


def sign_anchor(key: bytes, task_id: str, prompt_hash: str, scope_text: str) -> str:
    """HMAC-sign an anchor's fields.

    Args:
        key: The HMAC key.
        task_id: The task.
        prompt_hash: The prompt's hash.
        scope_text: The canonical scope JSON.

    Returns:
        The hex signature.
    """
    message = f"{task_id}|{prompt_hash}|{scope_text}".encode()
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def match_any(value: str, patterns: list[str]) -> bool:
    """Tell whether a path is covered by any scope pattern.

    Args:
        value: A normalised path.
        patterns: Prefixes ending in ``/``, exact paths (which also cover sub-paths) or globs.

    Returns:
        True when any pattern covers the path.
    """
    return any(
        (value.startswith(pattern) if pattern.endswith("/") else (value == pattern or value.startswith(pattern + "/")))
        or fnmatch(value, pattern)
        for pattern in patterns
    )


def unsafe_path_reason(path: str) -> str | None:
    """Explain why a raw path is rejected outright.

    Args:
        path: The path as the agent sent it.

    Returns:
        The reason, or None if the path is safe to normalise.
    """
    if "\x00" in path:
        return f"Path {path!r} contains a null byte."
    if "\\" in path:
        return f"Path {path!r} contains a backslash."
    if posixpath.isabs(path):
        return f"Path {path!r} is absolute; only relative paths are allowed."
    if ".." in path:
        return f"Path {path!r} contains '..' (path traversal)."
    return None


def _path_finding(params: dict[str, Any], scope: TaskScope) -> Finding | None:
    if "path" not in params:
        return None
    raw = str(params["path"])
    unsafe = unsafe_path_reason(raw)
    if unsafe:
        return IntentResult.VIOLATION, unsafe
    path = posixpath.normpath(raw)
    if scope.allowed_paths and not match_any(path, scope.allowed_paths):
        return IntentResult.DRIFT, f"Path '{path}' is outside allowed paths {scope.allowed_paths}."
    return None


def _url_finding(params: dict[str, Any], scope: TaskScope) -> Finding | None:
    if "url" not in params or not scope.allowed_domains:
        return None
    host = urlparse(str(params["url"])).hostname or ""
    if any(host == domain or host.endswith("." + domain) for domain in scope.allowed_domains):
        return None
    return IntentResult.DRIFT, f"Domain '{host}' is outside allowed domains {scope.allowed_domains}."


def _recipient_finding(params: dict[str, Any], scope: TaskScope) -> Finding | None:
    if "to" not in params or not scope.allowed_recipients:
        return None
    recipient = str(params["to"]).lower()
    allowed = scope.allowed_recipients
    if any(recipient == r.lower() or recipient.endswith("@" + r.lower().lstrip("@")) for r in allowed):
        return None
    return IntentResult.DRIFT, f"Recipient '{recipient}' is outside allowed recipients {allowed}."


def check_plan(scope: TaskScope, tool: str, params: dict[str, Any]) -> Finding:
    """Compare one planned call with a verified scope.

    Args:
        scope: The task's verified scope.
        tool: The tool the agent wants to call.
        params: Its parameters.

    Returns:
        VIOLATION, DRIFT or MATCH, with a reason.
    """
    if tool not in scope.allowed_tools:
        return IntentResult.VIOLATION, (f"Tool '{tool}' is outside the user's original request "
                                        f"(allowed: {scope.allowed_tools}).")
    finding = _path_finding(params, scope) or _url_finding(params, scope) or _recipient_finding(params, scope)
    return finding or (IntentResult.MATCH, f"'{tool}' matches the anchored intent.")
