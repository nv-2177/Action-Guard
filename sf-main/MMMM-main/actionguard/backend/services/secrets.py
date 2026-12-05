"""Runtime secrets: Google Secret Manager first (when a project is set), else the environment.

* ``ACTIONGUARD_SECRET``: the HMAC key for intent anchors, bearer tokens and the signed ledger head. It must be
  at least 32 bytes. There is no built-in default: when it is unset the server generates a random 32-byte key
  at startup, so tokens and intent anchors do not survive a restart, and in production the server refuses to
  start.
* ``ACTIONGUARD_ADMIN_PASSWORD``: the bootstrap admin's password for ``POST /auth/token`` (grant ``password``).
* ``ACTIONGUARD_DEMO_PASSCODE``: optional; when set, demo sign-in (grant ``demo``) must present it.
"""

from __future__ import annotations

import secrets as random_bytes
import threading
from dataclasses import dataclass, field
from typing import ClassVar

from core.constants import EPHEMERAL_KEY_BYTES, ERROR_PREVIEW_CHARS, HMAC_SECRET_ENV, MIN_SECRET_BYTES, SECRET_IDS
from core.errors import SecretConfigError
from core.logging import get_logger
from core.settings import Settings, get_settings
from integrations import secret_manager

DISABLED_REASON = "secret manager disabled (GOOGLE_CLOUD_PROJECT not set)"
_log = get_logger("secrets")


@dataclass
class SecretStatus:
    """Where each secret came from, for ``/health`` (never the values)."""

    enabled: bool = False
    project: str | None = None
    loaded: list[str] = field(default_factory=list)
    errors: dict[str, str] = field(default_factory=dict)
    reason: str = DISABLED_REASON


class _SecretStore:
    """The loaded secret values, the per-process fallback key and the load status."""

    lock = threading.Lock()
    values: ClassVar[dict[str, str]] = {}
    ephemeral_key: bytes | None = None
    status = SecretStatus()


def _load_one(env_name: str, settings: Settings, status: SecretStatus) -> str | None:
    """One secret: Secret Manager first (recording a failure by exception type), then the environment."""
    project = settings.google.project
    if project:
        try:
            value = secret_manager.access_secret(project, settings.google.secret_ids[env_name])
        except secret_manager.read_errors() as e:
            status.errors[env_name] = f"{type(e).__name__}: {str(e)[:ERROR_PREVIEW_CHARS]}"
        else:
            status.loaded.append(env_name)
            return value
    return settings.env_secrets.get(env_name)


def load_secrets(settings: Settings | None = None) -> SecretStatus:
    """Load every secret. Never raises: a Secret Manager failure is recorded and the environment value is used.

    Args:
        settings: The settings to use; the current ones when None.

    Returns:
        The status shown by ``/health``.
    """
    settings = settings or get_settings()
    project = settings.google.project
    status = SecretStatus(enabled=bool(project), project=project)
    values = {name: value for name, _ in SECRET_IDS if (value := _load_one(name, settings, status)) is not None}
    if project:
        fallback = f"; env fallback for {sorted(status.errors)}" if status.errors else ""
        status.reason = f"secret manager on (project {project}): loaded {status.loaded or 'none'}{fallback}"
    with _SecretStore.lock:
        _SecretStore.values = values
        _SecretStore.status = status
    _log.info("secrets loaded", extra={"fields": {"secret_manager": status.enabled, "loaded": status.loaded,
                                                  "fallback": sorted(status.errors)}})
    return status


def secret_status() -> SecretStatus:
    """Return the last load status.

    Returns:
        The status.
    """
    return _SecretStore.status


def secret(name: str) -> str | None:
    """Return the current value of a secret: as loaded, else the environment fallback.

    Args:
        name: The environment variable name, e.g. ``ACTIONGUARD_ADMIN_PASSWORD``.

    Returns:
        The value, or None.
    """
    with _SecretStore.lock:
        if name in _SecretStore.values:
            return _SecretStore.values[name]
    return get_settings().env_secrets.get(name)


def _ephemeral_key() -> bytes:
    """A random per-process key, generated once (used only when the HMAC secret is unset)."""
    with _SecretStore.lock:
        if _SecretStore.ephemeral_key is None:
            _SecretStore.ephemeral_key = random_bytes.token_bytes(EPHEMERAL_KEY_BYTES)
            _log.warning("ACTIONGUARD_SECRET is not set: using a random key for this process; bearer tokens and "
                         "intent anchors will not survive a restart")
        return _SecretStore.ephemeral_key


def reset_ephemeral_key() -> None:
    """Forget the per-process key (tests)."""
    with _SecretStore.lock:
        _SecretStore.ephemeral_key = None


def hmac_key() -> bytes:
    """Return the HMAC key: the configured secret, else a random per-process key.

    Returns:
        The key.

    Raises:
        SecretConfigError: The configured secret is shorter than ``MIN_SECRET_BYTES``.
    """
    configured = secret(HMAC_SECRET_ENV)
    if configured is None:
        return _ephemeral_key()
    key = configured.encode()
    if len(key) < MIN_SECRET_BYTES:
        raise SecretConfigError(f"ACTIONGUARD_SECRET is {len(key)} bytes; at least {MIN_SECRET_BYTES} are required")
    return key


def check_secret() -> str:
    """Validate the HMAC secret at startup.

    Returns:
        A reason describing the key in use (never the key).

    Raises:
        SecretConfigError: Production without ``ACTIONGUARD_SECRET``, or a secret under 32 bytes.
    """
    if secret(HMAC_SECRET_ENV) is None:
        if get_settings().is_production:
            raise SecretConfigError("Refusing to start: ENV=production but ACTIONGUARD_SECRET is not set. Set it "
                                    "(32+ random bytes), or store it in Secret Manager as 'actionguard-secret'.")
        _ephemeral_key()
        return "HMAC key: random per-process key (ACTIONGUARD_SECRET not set; tokens end at restart)"
    hmac_key()          # raises if too short
    return "HMAC key: configured"
