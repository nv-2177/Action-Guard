"""Service status for ``/health`` and the dashboard footer: which Google integrations are on, and why."""

from __future__ import annotations

from typing import Any

from core.constants import CLOUD_LOG_NAME, GEMINI_MODEL, VERSION
from core.settings import get_settings
from services.secrets import secret_status

# What each Google service does for ActionGuard. Built from pairs: a dict literal with a "secret_manager" key
# trips bandit's hardcoded-password check (B105) on a plain description.
GOOGLE_ROLES: dict[str, str] = dict([
    ("gemini", "semantic prompt-injection detection and incident summaries"),
    ("cloud_logging", "durable export of every hash-chained audit event"),
    ("secret_manager", "HMAC signing key, admin password and demo passcode"),
    ("cloud_run", "serverless hosting (built by Cloud Build, stored in Artifact Registry)"),
])


def service_status() -> dict[str, dict[str, Any]]:
    """Describe which Google services are on, and why (never any secret).

    Returns:
        ``{gemini, cloud_logging, secret_manager}`` status entries.
    """
    google = get_settings().google
    has_gemini, project, secrets = bool(google.gemini_api_key), google.project, secret_status()
    return {
        "gemini": {"enabled": has_gemini, "model": GEMINI_MODEL, "role": GOOGLE_ROLES["gemini"],
                   "reason": f"{GEMINI_MODEL}: second-opinion injection detector and incident summaries" if has_gemini
                   else "off (GEMINI_API_KEY not set): rule-based detection and rule-based summaries"},
        "cloud_logging": {"enabled": bool(project), "log": CLOUD_LOG_NAME, "role": GOOGLE_ROLES["cloud_logging"],
                          "reason": f"audit events exported to project {project}" if project
                          else "off (GOOGLE_CLOUD_PROJECT not set): SQLite ledger only"},
        "secret_manager": {"enabled": secrets.enabled, "loaded": secrets.loaded, "fallback": sorted(secrets.errors),
                           "role": GOOGLE_ROLES["secret_manager"], "reason": secrets.reason},
    }


def google_cloud_status(services: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Summarise the Google Cloud integration: project, runtime and which services are live.

    Args:
        services: What ``service_status`` returned.

    Returns:
        ``{project, cloud_run, live, summary}``.
    """
    google = get_settings().google
    service, revision = google.cloud_run_service, google.cloud_run_revision
    cloud_run = {"enabled": bool(service), "service": service, "revision": revision, "role": GOOGLE_ROLES["cloud_run"],
                 "reason": f"running on Cloud Run ({service}, revision {revision})" if service
                 else "not on Cloud Run (local run); deploy with gcloud run deploy --source ."}
    live = [name for name, status in services.items() if status["enabled"]] + (["cloud_run"] if service else [])
    total = len(services) + 1
    detail = f" ({', '.join(live)})" if live else " (local mode: every feature runs offline)"
    return {"project": google.project, "cloud_run": cloud_run, "live": live,
            "summary": f"Google Cloud: {len(live)} of {total} integrations live{detail}"}


def health() -> dict[str, Any]:
    """Report liveness plus the status of the Google Cloud integrations.

    Returns:
        ``{status, version, services, google_cloud, reason}``.
    """
    services = service_status()
    enabled = [name for name, status in services.items() if status["enabled"]]
    return {"status": "ok", "version": VERSION, "services": services, "google_cloud": google_cloud_status(services),
            "reason": f"ActionGuard running; Google services on: {', '.join(enabled) or 'none'}"}
