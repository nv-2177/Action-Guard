"""Prompt-injection detection for tool output: the rules first, Gemini as an optional second opinion.

Gemini runs only when the rules find nothing and ``GEMINI_API_KEY`` is set, and it can only add a detection:
any Gemini error, timeout or malformed answer falls back to the rules' verdict, so an injection aimed at the
classifier itself can at worst make Gemini say "clean", which changes nothing.
"""

from __future__ import annotations

from core.settings import get_settings
from domain.injection import combine_verdicts, detect_injection_rules
from integrations import gemini

GEMINI_DISABLED = "gemini disabled (GEMINI_API_KEY not set)"


def detect_injection_gemini(text: object) -> tuple[bool | None, str]:
    """Ask Gemini for a verdict when it is configured. Never raises.

    Args:
        text: The content.

    Returns:
        (True/False, reason), or (None, why it was skipped or failed).
    """
    api_key = get_settings().google.gemini_api_key
    if not api_key:
        return None, GEMINI_DISABLED
    return gemini.injection_verdict(text, api_key)


def detect_injection(text: object) -> tuple[bool, str]:
    """Check content for a prompt injection: rules first, then Gemini when the rules find nothing.

    Args:
        text: The content a tool returned.

    Returns:
        (found, reason naming the detector that fired).
    """
    hit, why = detect_injection_rules(text)
    if hit:
        return True, why
    gemini_hit, gemini_why = detect_injection_gemini(text)
    return combine_verdicts(gemini_hit, gemini_why, bool(get_settings().google.gemini_api_key))
