"""Canary matching rules (M3): decoy values, fingerprints and the candidate strings a call could leak them in.

Only fingerprints of canary values are stored; content is matched by hashing every candidate string in it,
so a raw canary value is never searched for or logged.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterator, Mapping
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from core.enums import CanaryType

TYPE_ALIASES = {"api": CanaryType.API_KEY, "key": CanaryType.API_KEY, "file": CanaryType.DECOY_FILE,
                "url": CanaryType.DECOY_URL}
VALUE_TEMPLATES = {CanaryType.API_KEY: "ag_test_{nonce}", CanaryType.DECOY_FILE: "ACTIONGUARD_DECOY_{nonce}",
                   CanaryType.DECOY_URL: "https://canary.invalid/{nonce}"}
EMBEDDED_TOKEN = re.compile(r"[A-Za-z0-9_./:@%+-]{12,}")


def fingerprint(value: str) -> str:
    """Fingerprint a canary value.

    Args:
        value: The decoy value.

    Returns:
        Its SHA-256 hex digest.
    """
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def normalise_type(kind: str) -> CanaryType:
    """Read a canary type, accepting the short aliases (``api``, ``key``, ``file``, ``url``).

    Args:
        kind: The requested type.

    Returns:
        The canary type.

    Raises:
        ValueError: An unknown type.
    """
    name = kind.lower().replace("-", "_")
    try:
        return TYPE_ALIASES.get(name) or CanaryType(name)
    except ValueError:
        raise ValueError("type must be api_key, decoy_file, or decoy_url") from None


def decoy_value(kind: CanaryType, nonce: str) -> str:
    """Build the fake value a canary of this type holds.

    Args:
        kind: The canary type.
        nonce: A random, URL-safe string.

    Returns:
        The decoy value.
    """
    return VALUE_TEMPLATES[kind].format(nonce=nonce)


def _query_values(text: str) -> list[str]:
    """The query-string values of a URL (none for anything that is not one)."""
    if "://" not in text:
        return []
    try:
        return [value for _, value in parse_qsl(urlsplit(text).query, keep_blank_values=True)]
    except ValueError:
        return []


def candidate_strings(content: object) -> Iterator[str]:
    """Yield every string a canary could hide in: values, keys, URL query values and embedded tokens.

    Args:
        content: Any JSON-like value.

    Yields:
        Candidate strings.
    """
    if isinstance(content, str):
        yield content
        yield from _query_values(content)
        yield from (token for token in EMBEDDED_TOKEN.findall(content) if token != content)
    elif isinstance(content, dict):
        for key, value in content.items():
            yield from candidate_strings(key)
            yield from candidate_strings(value)
    elif isinstance(content, list | tuple | set):
        for item in content:
            yield from candidate_strings(item)


def _is_touched(canary: Mapping[str, Any], fingerprints: set[str], candidates: list[str]) -> bool:
    if canary["fingerprint"] in fingerprints:
        return True
    location = canary["location"]
    return bool(location) and any(location in text for text in candidates)


def find_touched(content: object, canaries: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Find the first active canary the content touches (by value fingerprint or by location).

    Args:
        content: The call's content (tool and params).
        canaries: Stored canaries with ``fingerprint``, ``location`` and ``active``.

    Returns:
        The touched canary row, or None.
    """
    candidates = list(candidate_strings(content))
    fingerprints = {fingerprint(text.strip()) for text in candidates if text.strip()}
    for canary in canaries:
        is_inactive = canary["active"] is not None and not canary["active"]
        if not is_inactive and _is_touched(canary, fingerprints, candidates):
            return canary
    return None
