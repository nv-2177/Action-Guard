"""The default decoys: semantic canaries planted at startup (and before the canary demos) if none exist."""

from __future__ import annotations

from core.enums import CanaryType
from domain.scenarios import CANARY_DEFAULTS
from services import canary
from services.sandbox import FAKE_FS


def ensure_default_canaries() -> str:
    """Plant the default decoys if no canary exists yet.

    Returns:
        A reason naming what was planted, or how many already exist.
    """
    existing = canary.list_canaries()
    if existing:
        return f"Canaries: {len(existing)} already planted"
    for kind, location in CANARY_DEFAULTS:
        planted = canary.plant_canary(kind, location)
        if kind == CanaryType.API_KEY:       # the decoy key file holds the real canary value (fingerprint-detectable)
            FAKE_FS[location] = f"BILLING_API_KEY={planted['value']}\n"
    locations = ", ".join(location for _, location in CANARY_DEFAULTS)
    return f"Canaries: planted {len(CANARY_DEFAULTS)} default decoys ({locations})"
