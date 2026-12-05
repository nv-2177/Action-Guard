"""Google Secret Manager: read the latest version of one secret (the SDK is an optional dependency)."""

from __future__ import annotations

from core.constants import SECRET_MANAGER_TIMEOUT_S


def read_errors() -> tuple[type[BaseException], ...]:
    """List the exceptions a Secret Manager read can raise: network, permission, auth, missing SDK, bad payload.

    Returns:
        The exception types.
    """
    errors: tuple[type[BaseException], ...] = (ImportError, OSError, ValueError, TimeoutError)
    try:
        from google.api_core.exceptions import GoogleAPIError
        from google.auth.exceptions import GoogleAuthError
    except ImportError:
        return errors
    return (*errors, GoogleAPIError, GoogleAuthError)


def access_secret(project: str, secret_id: str) -> str:
    """Read the latest version of one secret.

    Args:
        project: The Google Cloud project.
        secret_id: The secret's name.

    Returns:
        The value, stripped.
    """
    from google.cloud import secretmanager

    client = secretmanager.SecretManagerServiceClient()
    name = f"projects/{project}/secrets/{secret_id}/versions/latest"
    response = client.access_secret_version(request={"name": name}, timeout=SECRET_MANAGER_TIMEOUT_S)
    return str(response.payload.data.decode("utf-8")).strip()
