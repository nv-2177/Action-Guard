"""Shared fixtures and factories.

The backend's import root is ``actionguard/backend`` (``from services import audit``), so it goes on sys.path.
Every test gets its own empty SQLite file, freshly read settings, an empty mock outbox and a new app (so the
rate limiter starts clean). Settings are read once per test: a test that changes an environment variable uses
the ``setenv`` fixture, which re-reads them.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Callable, Iterator
from typing import Any

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BACKEND = os.path.join(ROOT, "actionguard", "backend")
sys.path.insert(0, BACKEND)
sys.path.insert(0, os.path.join(ROOT, "scripts"))     # scripts/demo_cli.py and bench.py are tested too

GOOGLE_ENV = ("GEMINI_API_KEY", "GOOGLE_CLOUD_PROJECT", "K_SERVICE", "K_REVISION")
DEFAULT_SCOPE = {
    "allowed_tools": ["read_file", "http_get", "send_email"],
    "allowed_paths": ["docs/"],
    "allowed_domains": ["example.com"],
    "allowed_recipients": ["team@company.com"],
}
TIER_MARKERS = ("unit", "api", "e2e")


@pytest.fixture
def setenv(monkeypatch: pytest.MonkeyPatch) -> Callable[..., None]:
    """Set (or, with None, unset) environment variables and re-read the settings."""
    from core.settings import reload_settings

    def _set(name: str, value: str | None) -> None:
        if value is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)
        reload_settings()
    return _set


@pytest.fixture(autouse=True)
def fresh_state(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Each test gets its own empty database, fresh settings and an empty mock outbox."""
    from core.settings import reload_settings
    from services import sandbox
    from storage.connection import close_all_connections, use_database
    from storage.schema import init_db
    for name in GOOGLE_ENV:        # never reach real Google services, whatever the developer's shell has set
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("ACTIONGUARD_DB", str(tmp_path / "test.db"))
    reload_settings()
    use_database(str(tmp_path / "test.db"))
    init_db()
    sandbox.OUTBOX.clear()
    yield
    sandbox.OUTBOX.clear()
    close_all_connections()        # worker threads' connections too: no ResourceWarnings, no leaked handles
    reload_settings()


@pytest.fixture
def app() -> Any:
    """A new application (its own rate limiter)."""
    from main import create_app
    return create_app()


@pytest.fixture
def client(app: Any) -> Iterator[Any]:
    """An HTTP client with the app's lifespan running."""
    from fastapi.testclient import TestClient
    with TestClient(app) as test_client:
        yield test_client


def token_for(role: str = "Operator", user: str = "test-user") -> str:
    """A real signed bearer token (the server verifies it like any other).

    An unknown role gets a token that can't verify, so the request is rejected with 401 exactly as a forged one
    would be.
    """
    from core.enums import Role
    from services import auth
    if role not in {r.value for r in Role}:
        return f"agt1.unknown-role-{role}.x"
    return auth.issue_token(user, Role(role))[0]


def headers(role: str = "Operator", user: str = "test-user") -> dict[str, str]:
    """The Authorization header for a role."""
    return {"Authorization": f"Bearer {token_for(role, user)}"}


def make_event(**fields: Any) -> Any:
    """An ``ActionEvent`` factory with sensible defaults (any field can be overridden)."""
    from domain.models import ActionEvent
    defaults: dict[str, Any] = {"task_id": "task_test", "agent_id": "agent-test", "user_id": "test-user",
                                "tool": "read_file", "params": {"path": "docs/a.txt"}}
    return ActionEvent(**{**defaults, **fields})


@pytest.fixture
def start_task(client: Any) -> Callable[..., str]:
    """Start a task over HTTP and return its id."""
    def _start(scope: dict[str, Any] | None = None, role: str = "Operator") -> str:
        response = client.post("/task/start", headers=headers(role),
                               json={"prompt": "test task", "scope": scope or DEFAULT_SCOPE})
        assert response.status_code == 200, response.text
        return str(response.json()["task_id"])
    return _start


@pytest.fixture
def tool_call(client: Any) -> Callable[..., dict[str, Any]]:
    """Make one tool call over HTTP and return the decision (asserting it has a reason)."""
    def _call(task_id: str, tool: str, params: dict[str, Any], taint: bool = False,
              role: str = "Operator") -> dict[str, Any]:
        response = client.post("/tool-call", headers=headers(role),
                               json={"task_id": task_id, "tool": tool, "params": params, "taint": taint})
        assert response.status_code == 200, response.text
        body: dict[str, Any] = response.json()
        assert body["reason"].strip(), f"empty reason for {tool} {params}"
        return body
    return _call


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    """Every test gets a tier marker: explicit ones win, then the folder (unit/api/e2e), then client use."""
    for item in items:
        if any(item.get_closest_marker(marker) for marker in TIER_MARKERS):
            continue
        path = str(item.fspath)
        folder = next((tier for tier in TIER_MARKERS if f"{os.sep}{tier}{os.sep}" in path), None)
        uses_client = "client" in getattr(item, "fixturenames", ())
        item.add_marker(getattr(pytest.mark, folder or ("api" if uses_client else "unit")))
