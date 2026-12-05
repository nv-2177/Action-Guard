"""The one typed configuration object, read from the environment once.

``Settings.from_env`` is the only place ActionGuard reads environment variables. The app factory loads it
(``get_settings``) and every layer asks ``get_settings()`` for the current value instead of reading
``os.environ``; tests that change the environment call ``reload_settings()``. Secret values in here are only
the environment fallbacks: ``services.secrets`` prefers Google Secret Manager when a project is set.
"""

from __future__ import annotations

import os
import threading
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from core.constants import (
    DEFAULT_ADMIN_USER,
    DEFAULT_MAX_BODY,
    DEFAULT_RATE_LIMIT,
    DEFAULT_TOKEN_TTL_S,
    MAX_TOKEN_TTL_S,
    MIN_TOKEN_TTL_S,
    SECRET_IDS,
)

PRODUCTION = "production"
TRUTHY = ("1", "true", "yes", "on")
ORIGIN_SLASHES = 2  # scheme://host[:port] has exactly two
DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent.parent / "data" / "actionguard.db"
_lock = threading.Lock()


def env_int(env: Mapping[str, str], name: str, default: int) -> int:
    """Read an integer variable.

    Args:
        env: The environment mapping.
        name: The variable name.
        default: The value when unset or not an integer.

    Returns:
        The parsed integer, or ``default``.
    """
    try:
        return int(env.get(name, default))
    except ValueError:
        return default


def parse_rate_limit(raw: str | None) -> tuple[int, float]:
    """Parse ``ACTIONGUARD_RATE_LIMIT`` (``"<requests>/<seconds>"``).

    Args:
        raw: The raw value, or None for the default.

    Returns:
        (requests, window seconds), each at least 1; the default when malformed.
    """
    try:
        count, window = (raw or "{}/{:g}".format(*DEFAULT_RATE_LIMIT)).split("/")
        return max(1, int(count)), max(1.0, float(window))
    except ValueError:
        return DEFAULT_RATE_LIMIT


def parse_cors_origins(raw: str) -> list[str]:
    """Parse the CORS allow-list (comma-separated exact origins). Empty means same-origin only.

    Args:
        raw: The raw ``ACTIONGUARD_CORS_ORIGINS`` value.

    Returns:
        The origins, without trailing slashes.

    Raises:
        ValueError: A wildcard, or an entry that is not an exact ``http(s)://host[:port]`` origin.
    """
    origins = [o.strip().rstrip("/") for o in raw.split(",") if o.strip()]
    for origin in origins:
        if "*" in origin or not origin.startswith(("https://", "http://")) or origin.count("/") != ORIGIN_SLASHES:
            raise ValueError(f"ACTIONGUARD_CORS_ORIGINS: {origin!r} is not an exact origin like "
                             "https://app.example.com (wildcards are not allowed)")
    return origins


def _is_production(env: Mapping[str, str]) -> bool:
    return (env.get("ENV") or env.get("ACTIONGUARD_ENV") or "").lower() == PRODUCTION


def _demo_auth(env: Mapping[str, str], is_production: bool) -> bool:
    raw = env.get("ACTIONGUARD_DEMO_AUTH")
    if raw is None:
        return not is_production
    return raw.strip().lower() in TRUTHY


def _secret_ids(env: Mapping[str, str]) -> dict[str, str]:
    return {name: env.get(f"{name}_SECRET_ID", default) for name, default in SECRET_IDS}


def _env_secrets(env: Mapping[str, str]) -> dict[str, str]:
    return {name: value for name, _ in SECRET_IDS if (value := env.get(name))}


@dataclass(frozen=True)
class GoogleSettings:
    """The optional Google Cloud integrations."""

    project: str | None = None
    gemini_api_key: str | None = field(default=None, repr=False)
    cloud_run_service: str | None = None
    cloud_run_revision: str | None = None
    secret_ids: dict[str, str] = field(default_factory=lambda: dict(SECRET_IDS))


@dataclass(frozen=True)
class HttpSettings:
    """HTTP hardening: limits, proxies and CORS."""

    rate_limit: tuple[int, float] = DEFAULT_RATE_LIMIT
    max_body: int = DEFAULT_MAX_BODY
    trust_proxy: bool = False
    cors_origins: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Settings:
    """Every configuration value ActionGuard uses."""

    is_production: bool = False
    db_path: str = str(DEFAULT_DB_PATH)
    log_level: str | None = None
    demo_auth_enabled: bool = True
    token_ttl_s: int = DEFAULT_TOKEN_TTL_S
    admin_user: str = DEFAULT_ADMIN_USER
    plant_default_canaries: bool = True
    http: HttpSettings = field(default_factory=HttpSettings)
    google: GoogleSettings = field(default_factory=GoogleSettings)
    env_secrets: dict[str, str] = field(default_factory=dict, repr=False)

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Settings:
        """Read every setting from an environment mapping.

        Args:
            env: The variables; ``os.environ`` when None.

        Returns:
            The settings.

        Raises:
            ValueError: ``ACTIONGUARD_CORS_ORIGINS`` holds a wildcard or an inexact origin.
        """
        env = os.environ if env is None else env
        production = _is_production(env)
        ttl = env_int(env, "ACTIONGUARD_TOKEN_TTL", DEFAULT_TOKEN_TTL_S)
        return cls(
            is_production=production, db_path=env.get("ACTIONGUARD_DB", str(DEFAULT_DB_PATH)),
            log_level=env.get("ACTIONGUARD_LOG_LEVEL"), demo_auth_enabled=_demo_auth(env, production),
            token_ttl_s=min(MAX_TOKEN_TTL_S, max(MIN_TOKEN_TTL_S, ttl)),
            admin_user=env.get("ACTIONGUARD_ADMIN_USER") or DEFAULT_ADMIN_USER,
            plant_default_canaries=env.get("ACTIONGUARD_DEFAULT_CANARIES", "1") != "0",
            http=_http_settings(env), google=_google_settings(env), env_secrets=_env_secrets(env))


def _http_settings(env: Mapping[str, str]) -> HttpSettings:
    return HttpSettings(rate_limit=parse_rate_limit(env.get("ACTIONGUARD_RATE_LIMIT")),
                        max_body=env_int(env, "ACTIONGUARD_MAX_BODY", DEFAULT_MAX_BODY),
                        trust_proxy=bool(env_int(env, "ACTIONGUARD_TRUST_PROXY", 0)),
                        cors_origins=parse_cors_origins(env.get("ACTIONGUARD_CORS_ORIGINS", "")))


def _google_settings(env: Mapping[str, str]) -> GoogleSettings:
    return GoogleSettings(project=env.get("GOOGLE_CLOUD_PROJECT") or None,
                          gemini_api_key=env.get("GEMINI_API_KEY") or None,
                          cloud_run_service=env.get("K_SERVICE"), cloud_run_revision=env.get("K_REVISION"),
                          secret_ids=_secret_ids(env))


class _SettingsHolder:
    """The process-wide current settings (loaded lazily, never at import time)."""

    current: Settings | None = None


def get_settings() -> Settings:
    """Return the current settings, reading the environment on first use.

    Returns:
        The process-wide settings.
    """
    with _lock:
        if _SettingsHolder.current is None:
            _SettingsHolder.current = Settings.from_env()
        return _SettingsHolder.current


def configure_settings(settings: Settings) -> Settings:
    """Make ``settings`` the process-wide settings (the app factory and tests use this).

    Args:
        settings: The settings to install.

    Returns:
        The installed settings.
    """
    with _lock:
        _SettingsHolder.current = settings
    return settings


def reload_settings() -> Settings:
    """Re-read the environment and install the result.

    Returns:
        The new settings.
    """
    return configure_settings(Settings.from_env())
