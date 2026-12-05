"""ActionGuard API: the application factory.

Run: ``cd actionguard/backend && uvicorn --factory main:create_app``. Every tool call an agent wants to make goes
through ``POST /tool-call`` (``guard.pipeline.intercept``); the rest of the API is the evidence and the controls
around it: provenance graphs, the hash-chained audit ledger, approvals, containment, recovery, the Attack Lab,
incident summaries and the dashboard at ``/ui``. Every response carries a human-readable ``reason`` (Rule 7).
Every route except ``/health``, ``/auth/token`` and ``/ui`` needs a bearer token from ``POST /auth/token``.

``create_app`` only assembles the app: lifespan (secrets, database, canaries), CORS (same-origin unless
``ACTIONGUARD_CORS_ORIGINS`` lists exact origins; never a wildcard), compression, the security middleware,
one error shape, the routers in ``routes/`` and the static dashboard. Importing this module has no side
effects: nothing reads the environment or opens the database until ``create_app`` runs.

CSRF: the API authenticates with a bearer token in the ``Authorization`` header, never a cookie, so a page on
another origin cannot make the browser send a credential; with no CORS allow-list it cannot read responses
or send that header either.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from concurrent.futures import TimeoutError as FutureTimeout
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.staticfiles import StaticFiles

from core.constants import ADMIN_PASSWORD_ENV, CORS_HEADERS, CORS_METHODS, GZIP_MIN_BYTES, VERSION
from core.logging import configure_logging, get_logger
from core.settings import Settings, configure_settings, reload_settings
from routes import access, auth, defense, demos, incident, ledger, provenance, system, tasks
from routes.errors import install_handlers
from routes.middleware import SecurityMiddleware
from routes.rate_limit import SlidingWindowLimiter
from services import audit
from services.decoys import ensure_default_canaries
from services.secrets import check_secret, load_secrets, secret
from services.system import google_cloud_status, service_status
from storage.connection import close_all_connections, use_database
from storage.schema import init_db

__all__ = ["FRONTEND_DIR", "ROUTERS", "create_app"]

TITLE = "ActionGuard: Runtime Security Firewall for Autonomous AI Agents"
FRONTEND_DIR = str(Path(__file__).resolve().parent.parent / "frontend")
# Order is irrelevant for distinct paths; /provenance/day is declared before /provenance/{task_id} in its router.
ROUTERS = (system, auth, tasks, provenance, ledger, access, defense, demos, incident)
_log = get_logger("api")


def _log_startup(settings: Settings, key_reason: str) -> None:
    """Log what the server started with (never a secret)."""
    services = service_status()
    _log.info("startup complete", extra={"fields": {
        "version": VERSION, "hmac_key": key_reason, "demo_sign_in": settings.demo_auth_enabled,
        "admin_sign_in": bool(secret(ADMIN_PASSWORD_ENV)), "cors_origins": len(settings.http.cors_origins),
        "google_cloud": google_cloud_status(services)["summary"],
        "services": {name: status["enabled"] for name, status in services.items()}}})


def _start(settings: Settings) -> None:
    """Load secrets, prepare the database and plant canaries.

    Refuses to start without a usable HMAC key in production.
    """
    configure_logging(settings.log_level)
    load_secrets(settings)
    key_reason = check_secret()
    use_database(settings.db_path)
    _log.info(init_db())
    _log.info(audit.seal_unchained_events())
    if settings.plant_default_canaries:
        _log.info(ensure_default_canaries())
    _log_startup(settings, key_reason)


def _stop() -> None:
    """Send queued audit events before the container stops (Cloud Run sends SIGTERM), then close connections."""
    try:
        audit.flush_cloud_logging()
    except (FutureTimeout, RuntimeError) as e:     # a slow export, or the pool is already shut down
        _log.warning("Cloud Logging flush failed: %s", type(e).__name__)
    _log.info("shutdown: closed %d database connections", close_all_connections())


def _add_middleware(app: FastAPI, settings: Settings, limiter: SlidingWindowLimiter) -> None:
    """CORS (only for listed origins), compression and the security middleware."""
    if settings.http.cors_origins:   # the dashboard is same-origin; cross-origin callers must be listed
        app.add_middleware(CORSMiddleware, allow_origins=settings.http.cors_origins, allow_methods=CORS_METHODS,
                           allow_headers=CORS_HEADERS, allow_credentials=False)
    app.add_middleware(GZipMiddleware, minimum_size=GZIP_MIN_BYTES)
    app.add_middleware(SecurityMiddleware, limiter=limiter, max_body=settings.http.max_body)


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build the ActionGuard application.

    Args:
        settings: The configuration; read from the environment when None.

    Returns:
        The app. Its rate limiter is ``app.state.rate_limiter``.

    Raises:
        ValueError: ``ACTIONGUARD_CORS_ORIGINS`` holds a wildcard or an inexact origin.
    """
    settings = configure_settings(settings) if settings else reload_settings()

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        _start(settings)
        yield
        _stop()

    app = FastAPI(title=TITLE, version=VERSION, lifespan=lifespan, docs_url=None,
                  redoc_url=None)   # no CDN-hosted docs page: strict CSP
    app.state.rate_limiter = SlidingWindowLimiter(*settings.http.rate_limit)
    _add_middleware(app, settings, app.state.rate_limiter)
    install_handlers(app)
    for module in ROUTERS:
        app.include_router(module.router)
    if Path(FRONTEND_DIR).is_dir():   # mounted last so it can never shadow an API route
        app.mount("/ui", StaticFiles(directory=FRONTEND_DIR, html=True), name="ui")
    return app
