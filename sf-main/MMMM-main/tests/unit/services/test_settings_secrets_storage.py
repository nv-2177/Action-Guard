"""Settings and Secret Manager (mocked), production guard, /health services, logging, SQLite tuning, caches."""
import json
import logging
import os
import sqlite3
import sys
import threading
import types

import pytest

from conftest import BACKEND, headers
from core.constants import EPHEMERAL_KEY_BYTES, SECRET_IDS
from core.errors import SecretConfigError
from core.settings import get_settings
from integrations import secret_manager

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def restore_secrets():
    """Tests here load fake secrets and new per-process keys; put the previous state back afterwards."""
    from services.secrets import SecretStatus, _SecretStore
    process_key = _SecretStore.ephemeral_key
    yield
    with _SecretStore.lock:
        _SecretStore.values = {}
        _SecretStore.status = SecretStatus()
        _SecretStore.ephemeral_key = process_key


# ---------- Secret Manager ----------
ENV_KEY = "e" * 32            # secrets must be at least 32 bytes
SM_KEY = "s" * 40


def test_secrets_from_env_without_project(monkeypatch, setenv):
    from services import secrets as secret_store
    setenv("ACTIONGUARD_SECRET", ENV_KEY)
    setenv("ACTIONGUARD_ADMIN_PASSWORD", None)
    st = secret_store.load_secrets()
    assert not st.enabled and st.reason.startswith("secret manager disabled")
    assert secret_store.hmac_key() == ENV_KEY.encode() and secret_store.secret("ACTIONGUARD_ADMIN_PASSWORD") is None


def test_secrets_from_secret_manager(monkeypatch, setenv):
    from services import secrets as secret_store
    calls = []
    values = {"actionguard-secret": SM_KEY, "custom-admin-pw": "admin-pw", "actionguard-demo-passcode": "pc"}

    def fake(project, secret_id):
        calls.append((project, secret_id))
        return values[secret_id]

    setenv("GOOGLE_CLOUD_PROJECT", "demo-proj")
    setenv("ACTIONGUARD_ADMIN_PASSWORD_SECRET_ID", "custom-admin-pw")
    monkeypatch.setattr(secret_manager, "access_secret", fake)
    st = secret_store.load_secrets()
    assert calls == [("demo-proj", "actionguard-secret"), ("demo-proj", "custom-admin-pw"),
                     ("demo-proj", "actionguard-demo-passcode")]
    assert st.enabled and not st.errors
    assert st.loaded == ["ACTIONGUARD_SECRET", "ACTIONGUARD_ADMIN_PASSWORD", "ACTIONGUARD_DEMO_PASSCODE"]
    assert secret_store.hmac_key() == SM_KEY.encode()
    assert secret_store.secret("ACTIONGUARD_ADMIN_PASSWORD") == "admin-pw"
    assert "project demo-proj" in st.reason


def test_secret_manager_failure_falls_back_to_env(monkeypatch, setenv):
    from services import secrets as secret_store

    def broken(project, secret_id):
        raise PermissionError("403 caller lacks secretmanager.versions.access")

    setenv("GOOGLE_CLOUD_PROJECT", "demo-proj")
    setenv("ACTIONGUARD_SECRET", ENV_KEY)
    monkeypatch.setattr(secret_manager, "access_secret", broken)
    st = secret_store.load_secrets()
    assert st.loaded == [] and set(st.errors) == {name for name, _ in SECRET_IDS}
    assert st.errors["ACTIONGUARD_SECRET"].startswith("PermissionError: 403")
    assert "env fallback" in st.reason and secret_store.hmac_key() == ENV_KEY.encode()


def test_secret_manager_unexpected_error_is_not_swallowed(monkeypatch, setenv):
    """Only the errors a Secret Manager read can raise fall back to env; a bug still surfaces."""
    from services import secrets as secret_store

    def bug(project, secret_id):
        raise KeyError("programming error")

    setenv("GOOGLE_CLOUD_PROJECT", "demo-proj")
    monkeypatch.setattr(secret_manager, "access_secret", bug)
    with pytest.raises(KeyError):
        secret_store.load_secrets()


def test_secret_manager_client_call(monkeypatch):
    """The real accessor builds the right resource name (google.cloud.secretmanager is faked)."""
    seen = {}

    class Client:
        def access_secret_version(self, request, timeout):
            seen.update(request=request, timeout=timeout)
            return types.SimpleNamespace(payload=types.SimpleNamespace(data=b"  value\n"))

    fake = types.ModuleType("google.cloud.secretmanager")
    fake.SecretManagerServiceClient = Client
    monkeypatch.setitem(sys.modules, "google.cloud.secretmanager", fake)
    import google.cloud
    monkeypatch.setattr(google.cloud, "secretmanager", fake, raising=False)
    assert secret_manager.access_secret("p1", "s1") == "value"
    assert seen == {"request": {"name": "projects/p1/secrets/s1/versions/latest"}, "timeout": 5.0}


# ---------- secret bootstrap ----------
def test_no_hardcoded_default_secret():
    import pathlib

    from core import settings
    from services import secrets as secret_store
    for module in (secret_store, settings):
        assert not hasattr(module, "DEFAULT_SECRET")
        src = (pathlib.Path(module.__file__)).read_text()
        assert "dev-secret" not in src and "change-me" not in src


def test_missing_secret_means_random_per_process_key(monkeypatch, caplog, setenv):
    from services import secrets as secret_store
    setenv("ACTIONGUARD_SECRET", None)
    setenv("ENV", None)
    setenv("ACTIONGUARD_ENV", None)
    secret_store.reset_ephemeral_key()
    secret_store.load_secrets()
    with caplog.at_level("WARNING", logger="actionguard.secrets"):
        key = secret_store.hmac_key()
    assert len(key) == EPHEMERAL_KEY_BYTES and secret_store.hmac_key() == key, "generated once"
    assert "will not survive a restart" in caplog.text
    assert secret_store.check_secret().startswith("HMAC key: random per-process key")
    secret_store.reset_ephemeral_key()
    assert secret_store.hmac_key() != key, "a new process gets a new random key"


def test_production_refuses_to_start_without_secret(monkeypatch, setenv):
    from services import secrets as secret_store
    setenv("ENV", "production")
    setenv("ACTIONGUARD_SECRET", None)
    secret_store.load_secrets()
    assert get_settings().is_production
    with pytest.raises(SecretConfigError, match="Refusing to start"):
        secret_store.check_secret()


def test_production_server_will_not_start_without_secret(monkeypatch, setenv):
    from fastapi.testclient import TestClient

    from main import create_app
    setenv("ACTIONGUARD_ENV", "production")
    setenv("ENV", None)
    setenv("ACTIONGUARD_SECRET", None)
    with pytest.raises(RuntimeError, match="Refusing to start"), TestClient(create_app()):
        pass


@pytest.mark.parametrize("length", [1, 16, 31])
def test_short_secret_is_rejected_everywhere(monkeypatch, length, setenv):
    from services import secrets as secret_store
    setenv("ACTIONGUARD_SECRET", "k" * length)
    setenv("ENV", None)
    secret_store.load_secrets()
    with pytest.raises(SecretConfigError, match="at least 32"):
        secret_store.check_secret()
    with pytest.raises(SecretConfigError):
        secret_store.hmac_key()


def test_production_with_a_real_secret(monkeypatch, setenv):
    from services import secrets as secret_store
    setenv("ENV", "production")
    setenv("ACTIONGUARD_SECRET", "p" * 32)
    secret_store.load_secrets()
    assert secret_store.check_secret() == "HMAC key: configured"
    assert secret_store.hmac_key() == b"p" * 32


@pytest.mark.parametrize("env,raw,expected", [
    ("development", None, True), ("production", None, False), ("production", "1", True), ("development", "0", False),
    ("development", "off", False), ("production", "true", True)])
def test_demo_sign_in_switch(monkeypatch, env, raw, expected, setenv):
    setenv("ENV", env)
    if raw is None:
        setenv("ACTIONGUARD_DEMO_AUTH", None)
    else:
        setenv("ACTIONGUARD_DEMO_AUTH", raw)
    assert get_settings().demo_auth_enabled is expected


def test_env_int():
    from core.settings import env_int
    assert env_int({"X_INT": "7"}, "X_INT", 1) == 7
    assert env_int({"X_INT": "seven"}, "X_INT", 1) == 1
    assert env_int({}, "X_UNSET_INT", 3) == 3


# ---------- /health ----------
@pytest.mark.api
def test_health_reports_google_services_off(client):
    body = client.get("/health").json()
    assert body["status"] == "ok" and body["version"]
    assert set(body["services"]) == {"gemini", "cloud_logging", "secret_manager"}
    assert all(s["enabled"] is False and s["reason"] for s in body["services"].values())
    assert body["reason"].endswith("Google services on: none")


def test_service_status_when_configured(monkeypatch, setenv):
    from core.constants import GEMINI_MODEL
    from services import secrets as secret_store
    from services.system import service_status
    setenv("GEMINI_API_KEY", "g")
    setenv("GOOGLE_CLOUD_PROJECT", "demo-proj")
    monkeypatch.setattr(secret_manager, "access_secret", lambda p, s: "v" * 32)
    secret_store.load_secrets()
    s = service_status()
    assert s["gemini"]["enabled"] and GEMINI_MODEL in s["gemini"]["reason"]
    assert s["cloud_logging"]["enabled"] and "demo-proj" in s["cloud_logging"]["reason"]
    assert s["secret_manager"]["enabled"]
    assert s["secret_manager"]["loaded"] == ["ACTIONGUARD_SECRET", "ACTIONGUARD_ADMIN_PASSWORD",
                                             "ACTIONGUARD_DEMO_PASSCODE"]
    assert "v" * 32 not in json.dumps(s), "never the secret values"


# ---------- logging ----------
def test_json_log_format():
    from core.logging import JsonFormatter
    rec = logging.LogRecord("actionguard.x", logging.WARNING, __file__, 1, "hello %s", ("there",), None)
    rec.fields = {"task_id": "t1", "n": 2}
    out = json.loads(JsonFormatter().format(rec))
    assert out["severity"] == "WARNING" and out["message"] == "hello there" and out["logger"] == "actionguard.x"
    assert out["task_id"] == "t1" and out["n"] == 2 and out["time"].endswith("Z")
    try:
        raise ValueError("boom")
    except ValueError:
        rec2 = logging.LogRecord("a", logging.ERROR, __file__, 1, "failed", (), sys.exc_info())
    assert "ValueError: boom" in json.loads(JsonFormatter().format(rec2))["exception"]


def test_configure_logging_is_idempotent(monkeypatch, setenv):
    from core.logging import configure_logging, get_logger
    setenv("ACTIONGUARD_LOG_LEVEL", "debug")
    logger = configure_logging()
    configure_logging("warning")
    assert sum(getattr(h, "_actionguard", False) for h in logger.handlers) == 1
    assert logger.level == logging.WARNING and not logger.propagate
    assert get_logger("audit").name == "actionguard.audit"
    configure_logging("INFO")


def test_backend_never_prints():
    import pathlib
    import re
    backend = pathlib.Path(BACKEND)
    for path in backend.rglob("*.py"):
        assert not re.search(r"^\s*print\(", path.read_text(), flags=re.M), path


# ---------- SQLite tuning ----------
def test_sqlite_pragmas_and_indexes():
    from storage import connection as db
    assert db.fetch_all("PRAGMA journal_mode")[0]["journal_mode"] == "wal"
    assert db.fetch_all("PRAGMA synchronous")[0]["synchronous"] == 1          # NORMAL
    names = {r["name"] for r in db.fetch_all("SELECT name FROM sqlite_master WHERE type='index'")}
    assert {"idx_events_ts", "idx_events_decision", "idx_events_agent", "idx_checkpoints_task",
            "idx_approvals_status", "idx_pedges_ts"} <= names
    plan = " ".join(str(r) for r in db.fetch_all("EXPLAIN QUERY PLAN SELECT * FROM events WHERE task_id=?", ("t",)))
    assert "USING INDEX" in plan


def test_thread_local_connections(tmp_path, monkeypatch):
    from storage import connection as db
    first = db.thread_connection()
    assert db.thread_connection() is first, "one connection per thread, reused"
    other = []
    t = threading.Thread(target=lambda: (other.append(db.thread_connection()), db.close_thread_connection()))
    t.start()
    t.join()
    assert other[0] is not first, "each thread gets its own connection"
    db.use_database(str(tmp_path / "second.db"))
    assert db.thread_connection() is not first, "a new DB_PATH reopens"
    db.close_thread_connection()
    db.close_thread_connection()   # idempotent


def test_get_conn_rolls_back_on_error():
    from storage import connection as db
    with pytest.raises(ZeroDivisionError), db.get_conn() as c:
        c.execute("INSERT INTO approvals (id, event_id, status) VALUES ('apr_x', 'e', 'PENDING')")
        _ = 1 / 0
    assert db.fetch_all("SELECT id FROM approvals WHERE id='apr_x'") == []


# ---------- caches ----------
def test_rbac_cache_and_invalidation(monkeypatch, client):
    from domain.models import Role
    from domain.policy import ROLE_TOOLS
    from services.rbac import invalidate_rbac_cache, rbac_matrix
    first = rbac_matrix()
    assert rbac_matrix() is first, "built once"
    monkeypatch.setitem(ROLE_TOOLS, Role.AUDITOR, {"read_file"})
    invalidate_rbac_cache()
    assert rbac_matrix()["matrix"]["Auditor"]["tool:read_file"] is True
    assert client.get("/rbac", headers=headers()).json()["matrix"]["Auditor"]["tool:read_file"] is True
    monkeypatch.undo()
    invalidate_rbac_cache()
    assert rbac_matrix()["matrix"]["Auditor"]["tool:read_file"] is False


def test_intent_cache_still_detects_tampering(client, start_task):
    from services import intent
    tid = start_task()
    assert intent.verify_intent(tid, {"tool": "read_file", "params": {"path": "docs/a"}})[0].value == "MATCH"
    hits = intent._verified_scope.cache_info().hits
    intent.verify_intent(tid, {"tool": "read_file", "params": {"path": "docs/b"}})
    assert intent._verified_scope.cache_info().hits == hits + 1, "the verified anchor is cached"
    from storage.connection import run
    run("UPDATE intent_anchors SET scope_json=? WHERE task_id=?",
        (json.dumps({"allowed_tools": ["send_email"]}), tid))
    result, reason = intent.verify_intent(tid, {"tool": "read_file", "params": {"path": "docs/a"}})
    assert result.value == "VIOLATION" and "signature" in reason.lower()


# ---------- benchmark script ----------
@pytest.mark.api
def test_bench_script_reports_percentiles(monkeypatch, capsys, setenv):
    import bench
    for var in ("ACTIONGUARD_DB", "ACTIONGUARD_RATE_LIMIT", "ACTIONGUARD_LOG_LEVEL"):
        setenv(var, os.environ.get(var, ""))
    assert bench.percentile([5.0, 1.0, 3.0, 2.0, 4.0], 50) == 3.0
    assert bench.percentile([float(i) for i in range(1, 101)], 95) == 95.0
    assert bench.main(["--calls", "40", "--json"]) == 0
    out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert out["calls"] == 40 and 0 < out["p50_ms"] <= out["p95_ms"] <= out["max_ms"]
    assert sum(out["decisions"].values()) == 40 and out["decisions"]["ALLOW"] == 28


def test_close_all_connections_reaches_every_thread():
    from storage import connection as db
    mine = db.thread_connection()
    ready, done = threading.Event(), threading.Event()
    theirs = []

    def worker():
        theirs.append(db.thread_connection())
        ready.set()
        done.wait(5)
        theirs.append(db.thread_connection())        # after close_all: a fresh, working connection

    t = threading.Thread(target=worker)
    t.start()
    ready.wait(5)
    assert db.close_all_connections() >= 2
    with pytest.raises(sqlite3.ProgrammingError):
        theirs[0].execute("SELECT 1")
    done.set()
    t.join()
    assert theirs[1] is not theirs[0] and theirs[1].execute("SELECT 1").fetchone()[0] == 1
    assert db.thread_connection() is not mine and db.fetch_all("SELECT 1 AS one") == [{"one": 1}]
    db.close_all_connections()
