"""Service status: liveness and the Google Cloud integrations (``GET /health``, no token needed)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter

from services import system

router = APIRouter()


@router.get("/health")
def health() -> dict[str, Any]:
    """Liveness plus the status of the Google Cloud integrations (no token needed)."""
    return system.health()
