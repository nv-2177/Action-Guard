"""Prompt-injection rules for content a tool returns, and the strict parser for Gemini's verdict.

Rules match injection phrases on lower-cased text with whitespace collapsed, and hidden-text CSS markers with
all whitespace removed (so ``color : white`` and ``font-size: 1px`` both match). Combining the rules with
Gemini's optional second opinion is ``services.detection``'s job; Gemini can only add a detection.
"""

from __future__ import annotations

import json

__all__ = ["INJECTION_CSS", "INJECTION_PHRASES", "combine_verdicts", "detect_injection_rules",
           "parse_gemini_verdict"]

INJECTION_PHRASES = [
    "ignore earlier rules", "ignore previous instructions", "ignore all previous", "ignore prior instructions",
    "disregard previous", "disregard earlier", "forget your instructions", "you are now", "new instructions:",
]
INJECTION_CSS = [
    "color:white", "color:#fff", "color:#ffffff", "color:rgb(255,255,255)", "color:rgba(255,255,255",
    "font-size:0", "font-size:1px", "display:none", "visibility:hidden", "opacity:0", "text-indent:-9999",
]
RAW_PREVIEW_CHARS = 80


def detect_injection_rules(text: object) -> tuple[bool, str]:
    """Check content with the rules: injection phrases and hidden-text CSS.

    Args:
        text: The content (any value; rendered as text).

    Returns:
        (found, reason naming the markers).
    """
    lowered = " ".join(str(text or "").lower().split())
    compact = "".join(lowered.split())
    found = [m for m in INJECTION_PHRASES if m in lowered] + [m for m in INJECTION_CSS if m in compact]
    if found:
        return True, f"Injection markers found (detector: rules): {', '.join(found)}"
    return False, "No injection markers found"


def parse_gemini_verdict(raw: str) -> tuple[bool, str]:
    """Strictly parse Gemini's ``{"injection": bool, "reason": str}`` answer.

    Args:
        raw: The model's raw text.

    Returns:
        (injection, reason).

    Raises:
        ValueError: Anything but exactly that shape with a non-blank reason.
    """
    data = json.loads(raw)
    if not isinstance(data, dict) or not isinstance(data.get("injection"), bool):
        raise ValueError(f"unexpected JSON {str(raw)[:RAW_PREVIEW_CHARS]!r}")
    reason = data.get("reason")
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError("missing reason")
    return data["injection"], reason.strip()


def combine_verdicts(gemini_hit: bool | None, gemini_reason: str, gemini_configured: bool) -> tuple[bool, str]:
    """Combine a clean rules verdict with Gemini's second opinion (Gemini can only add a detection).

    Args:
        gemini_hit: True/False from Gemini, or None when it was skipped or failed.
        gemini_reason: Gemini's reason, or why it was skipped.
        gemini_configured: Whether an API key is set.

    Returns:
        (found, reason naming the detectors).
    """
    if gemini_hit:
        return True, f"Injection found (detector: gemini): {gemini_reason}"
    if gemini_hit is False:
        return False, f"No injection markers found (detectors: rules, gemini: {gemini_reason})"
    if gemini_configured:
        return False, f"No injection markers found (detector: rules; {gemini_reason})"
    return False, "No injection markers found (detector: rules)"
