"""Structured JSON logging: one object per line on stderr, the format Cloud Run and Cloud Logging parse.

Extra fields passed as ``extra={"fields": {...}}`` are merged into the JSON object. Never log secrets or raw
tool parameters: log identifiers and exception *types* only.
"""

from __future__ import annotations

import json
import logging
import sys
import time
from typing import Any, TextIO

ROOT_LOGGER = "actionguard"
FIELDS_KEY = "fields"
DEFAULT_LEVEL = "INFO"


class JsonFormatter(logging.Formatter):
    """Format a log record as one JSON line with ``severity`` (Cloud Logging's key) and ``message``."""

    def format(self, record: logging.LogRecord) -> str:
        """Render the record, its structured fields and any exception as JSON.

        Args:
            record: The record to format.

        Returns:
            One line of JSON.
        """
        payload: dict[str, Any] = {
            "time": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(record.created)) + f".{int(record.msecs):03d}Z",
            "severity": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        fields = getattr(record, FIELDS_KEY, None)
        if isinstance(fields, dict):
            payload.update(fields)
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str, ensure_ascii=False)


class JsonHandler(logging.StreamHandler[TextIO]):
    """The stderr handler ActionGuard installs (recognisable, so installing twice is a no-op)."""

    _actionguard = True


def configure_logging(level: str | None = None) -> logging.Logger:
    """Install the JSON handler on the ``actionguard`` logger (idempotent).

    Args:
        level: A logging level name; INFO when None or unknown.

    Returns:
        The configured ``actionguard`` logger.
    """
    name = (level or DEFAULT_LEVEL).upper()
    logger = logging.getLogger(ROOT_LOGGER)
    logger.setLevel(getattr(logging, name, logging.INFO))
    if not any(isinstance(handler, JsonHandler) for handler in logger.handlers):
        handler = JsonHandler(sys.stderr)
        handler.setFormatter(JsonFormatter())
        logger.addHandler(handler)
    logger.propagate = False
    return logger


def get_logger(name: str) -> logging.Logger:
    """Return a child of the ``actionguard`` logger.

    Args:
        name: The component, e.g. ``"audit"``.

    Returns:
        The ``actionguard.<name>`` logger.
    """
    return logging.getLogger(f"{ROOT_LOGGER}.{name}")
