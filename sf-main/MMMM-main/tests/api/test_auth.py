"""Bearer-token authentication: POST /auth/token, token verification, and privilege-escalation attempts."""
import base64
import hashlib
import hmac
import json
import time

import pytest

from conftest import headers

pytestmark = pytest.mark.api

PROTECTED = [("GET", "/stats"), ("GET", "/audit"), ("GET", "/rbac"), ("POST", "/tool-call"), ("POST", "/demo/run"),
             ("GET", "/approvals"), ("PUT", "/policy/risk-budget"), ("GET", "/nope")]


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def forge(payload: dict, key: bytes | None = None) -> str:
    """A token with any payload, signed with ``key`` (default: the server's real token key)."""
    from domain import tokens
    from services import auth
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()
    signing_input = f"agt1.{body}"
    if key is None:
        return f"{signing_input}.{tokens.sign(auth.token_key(), signing_input)}"
    sig = base64.urlsafe_b64encode(hmac.new(key, signing_input.encode(), hashlib.sha256).digest()).rstrip(b"=")
    return f"{signing_input}.{sig.decode()}"


def claims(**over):
    now = int(time.time())
    return {"sub": "mallory", "role": "Operator", "iat": now, "exp": now + 300, "jti": "jti_x", **over}


# ---------- 401: missing, malformed, tampered, expired, wrong key ----------
@pytest.mark.parametrize("method,path", PROTECTED)
def test_every_api_route_needs_a_token(client, method, path):
    r = client.request(method, path, json={})
    assert r.status_code == 401
    assert r.json()["reason"].startswith("Missing Authorization header")
    assert r.headers["www-authenticate"].startswith("Bearer")


@pytest.mark.parametrize("value,reason", [
    ("Basic dXNlcjpwYXNz", "Malformed Authorization header"),
    ("Bearer", "Malformed Authorization header"),
    ("Bearer not-a-token", "Invalid token: expected agt1"),
    ("Bearer agt1.e30.", "Invalid token: signature check failed"),
])
def test_malformed_tokens(client, value, reason):
    r = client.get("/stats", headers={"Authorization": value})
    assert r.status_code == 401 and r.json()["reason"].startswith(reason)


def test_tampered_role_breaks_the_signature(client):
    """Re-encoding the payload with a better role keeps the old signature: it no longer verifies."""
    token = headers("Analyst")["Authorization"].split()[1]
    prefix, payload, sig = token.split(".")
    data = json.loads(base64.urlsafe_b64decode(payload + "=="))
    data["role"] = "Admin"
    evil = base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()
    r = client.get("/stats", headers=bearer(f"{prefix}.{evil}.{sig}"))
    assert r.status_code == 401 and "signature check failed" in r.json()["reason"]


def test_token_signed_with_another_key_is_rejected(client):
    r = client.get("/stats", headers=bearer(forge(claims(), key=b"x" * 32)))
    assert r.status_code == 401 and "signature check failed" in r.json()["reason"]


def test_expired_token(client):
    from domain.models import Role
    from services import auth
    token, _ = auth.issue_token("u1", Role.ADMIN, ttl=60, now=time.time() - 120)
    r = client.get("/stats", headers=bearer(token))
    assert r.status_code == 401 and r.json()["reason"].startswith("Token expired")


@pytest.mark.parametrize("payload,reason", [
    (claims(role="Root"), "unknown role 'Root'"),
    (claims(iat=int(time.time()) + 3600, exp=int(time.time()) + 3900), "issue time or lifetime out of range"),
    (claims(exp=int(time.time()) + 86400), "issue time or lifetime out of range"),
    (claims(sub="../../etc"), "malformed subject"),
    (claims(exp="soon"), "claim types are wrong"),
    ({"sub": "a", "role": "Admin"}, "claims must be exactly"),
    ({**claims(), "admin": True}, "claims must be exactly"),
])
def test_validly_signed_but_bad_claims(client, payload, reason):
    r = client.get("/stats", headers=bearer(forge(payload)))
    assert r.status_code == 401 and reason in r.json()["reason"]


def test_valid_token_identifies_the_caller(client, start_task, tool_call):
    """The ledger records the token's subject and role, whatever headers the client adds."""
    tid = start_task()
    r = client.post("/tool-call", headers={**headers("Operator", "alice"), "X-Role": "Admin", "X-User-Id": "root"},
                    json={"task_id": tid, "tool": "read_file", "params": {"path": "docs/a.txt"}})
    ev = client.get("/audit", headers=headers("Auditor"), params={"task_id": tid}).json()[0]
    assert r.status_code == 200 and (ev["user_id"], ev["role"]) == ("alice", "Operator")


# ---------- privilege escalation ----------
@pytest.mark.parametrize("method,path,body", [
    ("PUT", "/policy/risk-budget", {"escalate_at": "HIGH", "block_at": "CRITICAL"}),
    ("POST", "/recover/task_x", None),
    ("POST", "/containment/paths/release", {"path": "secrets/x"}),
    ("POST", "/containment/agents/agent-1/restore", None),
])
@pytest.mark.parametrize("role", ["Analyst", "Auditor", "Operator"])
def test_non_admin_tokens_cannot_use_admin_routes(client, method, path, body, role):
    r = client.request(method, path, headers=headers(role), json=body)
    assert r.status_code == 403 and r.json()["reason"].startswith(f"Role {role} may not")


def test_analyst_token_cannot_send_email_or_approve(client, start_task, tool_call):
    tid = start_task()
    assert tool_call(tid, "send_email", {"to": "team@company.com"}, role="Analyst")["decision"] == "BLOCK"
    apr = tool_call(tid, "read_file", {"path": "notes/a.txt"})["approval_id"]
    r = client.post(f"/approvals/{apr}", headers=headers("Analyst"), json={"approve": True, "reason": "ok"})
    assert r.status_code == 403


def test_auditor_token_is_read_only(client, start_task, tool_call):
    assert client.post("/task/start", headers=headers("Auditor"),
                       json={"prompt": "p", "scope": {}}).status_code == 403
    assert tool_call(start_task(), "read_file", {"path": "docs/a.txt"}, role="Auditor")["decision"] == "BLOCK"


# ---------- POST /auth/token ----------
def token_req(client, **body):
    return client.post("/auth/token", json=body)


def test_demo_grant_issues_a_short_lived_token(client):
    r = token_req(client, grant="demo", user_id="dash-1", role="Analyst")
    body = r.json()
    assert r.status_code == 200 and body["role"] == "Analyst" and body["sub"] == "dash-1"
    assert body["token_type"] == "Bearer" and body["expires_in"] == 900 and body["reason"]
    assert client.get("/stats", headers=bearer(body["access_token"])).status_code == 200


def test_demo_grant_is_off_in_production(client, monkeypatch, setenv):
    setenv("ACTIONGUARD_ENV", "production")
    setenv("ACTIONGUARD_DEMO_AUTH", None)
    r = token_req(client, grant="demo", user_id="u", role="Admin")
    assert r.status_code == 403 and "Demo sign-in is disabled" in r.json()["reason"]


def test_demo_passcode(client, monkeypatch):
    from services.secrets import _SecretStore
    monkeypatch.setitem(_SecretStore.values, "ACTIONGUARD_DEMO_PASSCODE", "open-sesame")
    assert token_req(client, grant="demo", user_id="u", role="Operator").status_code == 401
    assert token_req(client, grant="demo", user_id="u", role="Operator", password="nope").json()["reason"] == \
        "Invalid credentials."
    assert token_req(client, grant="demo", user_id="u", role="Operator", password="open-sesame").status_code == 200


def test_password_grant_for_the_bootstrap_admin(client, monkeypatch):
    from services.secrets import _SecretStore
    assert "not configured" in token_req(client, grant="password", user_id="admin", password="x").json()["reason"]
    monkeypatch.setitem(_SecretStore.values, "ACTIONGUARD_ADMIN_PASSWORD", "correct horse battery staple")
    for user, pw in (("admin", "wrong"), ("someone", "correct horse battery staple"), ("admin", None)):
        r = token_req(client, grant="password", user_id=user, password=pw)
        assert r.status_code == 401 and r.json()["reason"] == "Invalid credentials.", (user, pw)
    ok = token_req(client, grant="password", user_id="admin", password="correct horse battery staple").json()
    assert ok["role"] == "Admin"
    lower = token_req(client, grant="password", user_id="admin", password="correct horse battery staple",
                      role="Auditor").json()
    assert lower["role"] == "Auditor"


@pytest.mark.parametrize("body", [
    {"grant": "demo", "user_id": "u", "role": "Admin", "is_admin": True},       # unknown field
    {"grant": "magic", "user_id": "u"},                                          # unknown grant
    {"grant": "demo", "user_id": "bad id!", "role": "Admin"},                    # id pattern
    {"grant": "demo", "user_id": "u", "role": "Root"},                           # unknown role
    {"grant": "demo", "user_id": "u", "role": "Admin", "password": "x" * 300},   # too long
    {"grant": "demo", "user_id": "u"},                                           # demo needs a role
])
def test_token_request_validation(client, body):
    r = client.post("/auth/token", json=body)
    assert r.status_code == 422 and r.json()["reason"]


def test_token_endpoint_is_rate_limited(client, app, monkeypatch):
    monkeypatch.setattr(app.state.rate_limiter, "limit", 2)
    codes = [token_req(client, grant="password", user_id="admin", password="guess").status_code for _ in range(3)]
    assert codes == [401, 401, 429]


@pytest.mark.unit
def test_token_round_trip_and_claims():
    from core.constants import DEFAULT_TOKEN_TTL_S
    from domain.models import Role
    from services import auth
    token, c = auth.issue_token("u-1", Role.OPERATOR, now=1_000_000)
    assert token.startswith("agt1.") and c.exp - c.iat == DEFAULT_TOKEN_TTL_S
    got = auth.verify_token(token, now=1_000_100)
    assert (got.sub, got.role, got.jti) == ("u-1", Role.OPERATOR, c.jti)
    with pytest.raises(auth.AuthError, match="expired"):
        auth.verify_token(token, now=c.exp)
    assert auth.password_matches("a", "a") and not auth.password_matches("a", "b")


@pytest.mark.unit
def test_token_ttl_is_clamped(monkeypatch, setenv):
    from core.constants import MAX_TOKEN_TTL_S, MIN_TOKEN_TTL_S
    from services import auth
    setenv("ACTIONGUARD_TOKEN_TTL", "999999")
    assert auth.token_ttl() == MAX_TOKEN_TTL_S
    setenv("ACTIONGUARD_TOKEN_TTL", "1")
    assert auth.token_ttl() == MIN_TOKEN_TTL_S


def test_token_key_is_separate_from_the_intent_key():
    """A token signature is HMAC(derived key), never HMAC(ACTIONGUARD_SECRET) itself."""
    from services import auth
    from services.secrets import hmac_key
    assert auth.token_key() != hmac_key()


def test_demo_cli_signs_in_and_runs_the_demo(client, monkeypatch, capsys):
    """scripts/demo_cli.py gets a token first and sends only that token (the HTTP layer is the TestClient)."""
    import demo_cli
    sent = []

    def call(server, method, path, body=None):
        hdr = {"Authorization": f"Bearer {server.token}"} if server.token else {}
        sent.append((path, bool(server.token)))
        r = client.request(method, path, headers=hdr, json=body)
        if r.status_code >= 400:
            raise demo_cli.ApiError(r.json()["reason"])
        return r.json()

    monkeypatch.setattr(demo_cli, "call", call)
    assert demo_cli.main(["http://test", "--no-color", "--role", "Analyst", "--user", "cli-1"]) == 0
    out = capsys.readouterr().out
    assert "ATTACK STOPPED" in out and "as Analyst/cli-1" in out
    assert sent[0] == ("/auth/token", False) and all(t for _, t in sent[1:])
    assert demo_cli.main(["http://test", "--no-color", "--grant", "password", "--user", "admin"]) == 1


def test_logout_revokes_token(client):
    r = token_req(client, grant="demo", user_id="dash-logout", role="Operator")
    assert r.status_code == 200
    tok = r.json()["access_token"]
    assert client.get("/stats", headers=bearer(tok)).status_code == 200
    out = client.post("/auth/logout", headers=bearer(tok))
    assert out.status_code == 200 and out.json()["revoked"] is True
    again = client.get("/stats", headers=bearer(tok))
    assert again.status_code == 401 and "revoked" in again.json()["reason"].lower()
