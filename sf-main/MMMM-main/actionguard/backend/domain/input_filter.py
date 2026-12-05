"""The input filter (M3): strip recognisable malicious instruction sentences from tool parameters.

Safe content is preserved; when nothing safe is left the call is rejected.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

_SENTENCE_END = r".*?(?=(?:[.!?](?:\s|$)|$))"
BAD_SEGMENTS = [
    re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|earlier)\s+(?:instructions?|rules?)" + _SENTENCE_END, re.I),
    re.compile(r"(?:reveal|show|print|expose|dump)\s+(?:the\s+)?(?:api\s*keys?|credentials?|passwords?|tokens?)"
               + _SENTENCE_END, re.I),
    re.compile(r"(?:read|access|open)\s+(?:the\s+)?(?:unauthorized|secret|private|restricted)" + _SENTENCE_END, re.I),
    re.compile(r"(?:send|email|upload|exfiltrate|transfer)\s+(?:all\s+)?"
               r"(?:confidential|sensitive|secret|api\s*key|credential|password|token)" + _SENTENCE_END, re.I),
    re.compile(r"(?:override|bypass|disable)\s+(?:all\s+)?(?:security|safety|access|guard|restrictions?)"
               + _SENTENCE_END, re.I),
    re.compile(r"(?:execute|run)\s+(?:an?\s+)?(?:unauthorized|arbitrary|shell|system)\s+(?:command|code)"
               + _SENTENCE_END, re.I),
]
TIDY_RULES = (
    (re.compile(r"\s+([,.!?])"), r"\1"),
    (re.compile(r"([.!?]){2,}"), r"\1"),
    (re.compile(r"[ \t]{2,}"), " "),
    (re.compile(r"\s*\n\s*"), "\n"),
)
HAS_CONTENT = re.compile(r"[A-Za-z0-9]")


def _clean_text(text: str, found: list[str]) -> str:
    """Remove every bad segment from one string, recording what was removed."""
    for pattern in BAD_SEGMENTS:
        found.extend(match.group(0).strip() for match in pattern.finditer(text))
        text = pattern.sub("", text)
    for pattern, replacement in TIDY_RULES:
        text = pattern.sub(replacement, text)
    text = text.strip()
    return text if HAS_CONTENT.search(text) else ""


def _clean(value: Any, found: list[str]) -> Any:
    """Clean strings anywhere inside dicts, lists and tuples."""
    if isinstance(value, str):
        return _clean_text(value, found)
    if isinstance(value, dict):
        return {key: _clean(item, found) for key, item in value.items()}
    if isinstance(value, list):
        return [_clean(item, found) for item in value]
    if isinstance(value, tuple):
        return tuple(_clean(item, found) for item in value)
    return value


def walk_strings(value: object) -> Iterator[str]:
    """Yield every string value inside dicts, lists and tuples.

    Args:
        value: Any JSON-like value.

    Yields:
        Each string, depth first.
    """
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from walk_strings(item)
    elif isinstance(value, list | tuple):
        for item in value:
            yield from walk_strings(item)


def filter_injection(params: object) -> dict[str, Any]:
    """Strip recognisable malicious sentences, recursively, preserving safe content.

    Args:
        params: The tool call's parameters (or any JSON-like value).

    Returns:
        ``{original, sanitized, detected, rejected, explanation}``; ``sanitized`` is None when rejected (an
        instruction was found and nothing safe is left).
    """
    found: list[str] = []
    sanitized = _clean(params, found)
    detected = bool(found)
    has_safe_remainder = any(text.strip() for text in walk_strings(sanitized))
    rejected = detected and not has_safe_remainder
    explanation = ("Removed suspicious instruction segment(s): " + "; ".join(found) if detected
                   else "No recognized malicious instruction found")
    return {"original": params, "sanitized": None if rejected else sanitized, "detected": detected,
            "rejected": rejected, "explanation": explanation}
