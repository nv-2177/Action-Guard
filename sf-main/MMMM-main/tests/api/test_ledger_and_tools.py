"""GET /audit/verify (SHA-256 hash-chained ledger) and GET /tools."""
import threading

import pytest

from conftest import headers


# ---------- /tools ----------
def test_tools_lists_every_tool_with_flags_and_roles(client):
    tools = {t["name"]: t for t in client.get("/tools", headers=headers("Auditor")).json()}
    assert set(tools) == {"read_file", "send_email", "http_get"}
    assert (tools["read_file"]["egress"], tools["read_file"]["sensitive"]) == (False, True)
    assert (tools["send_email"]["egress"], tools["send_email"]["sensitive"]) == (True, False)
    assert (tools["http_get"]["egress"], tools["http_get"]["sensitive"]) == (True, False)
    assert tools["read_file"]["params"] == ["path"]
    assert tools["send_email"]["params"] == ["to", "subject", "body"]
    assert tools["send_email"]["roles"] == ["Admin", "Operator"]
    assert tools["http_get"]["roles"] == ["Admin", "Operator", "Analyst"]
    assert all("Auditor" not in t["roles"] for t in tools.values())
    assert all(t["reason"].startswith(t["name"] + ":") for t in tools.values())


def test_tools_roles_match_role_tools_table(client):
    from domain.models import Role
    from domain.policy import check_tool_permission
    for t in client.get("/tools", headers=headers()).json():
        for role in Role:
            allowed = check_tool_permission(role.value, t["name"])[0]
            assert (role.value in t["roles"]) == allowed, (t["name"], role)


def test_tools_requires_known_role(client):
    assert client.get("/tools", headers=headers("Root")).status_code == 401


# ---------- /audit/verify ----------
def verify(client):
    r = client.get("/audit/verify", headers=headers("Auditor"))
    assert r.status_code == 200, r.text
    return r.json()


def test_empty_ledger_is_valid(client):
    from services import audit
    v = verify(client)
    sig = v.pop("head_signature")
    assert v == {"valid": True, "head_hash": "0" * 64, "count": 0, "first_invalid": None,
                 "signature_alg": "HMAC-SHA256(count:head_hash)",
                 "reason": "Ledger verified: no events yet; head signed with the server key (keep head_signature to "
                           "detect a rewritten ledger)"}
    assert audit.verify_head_signature("0" * 64, 0, sig)


def test_demo_events_form_a_valid_chain(client):
    client.post("/demo/run", headers=headers())
    v = verify(client)
    assert v["valid"] and v["count"] == 3 and v["first_invalid"] is None
    events = client.get("/audit", headers=headers()).json()          # newest first
    assert v["head_hash"] == events[0]["chain_hash"]
    assert all(len(e["chain_hash"]) == 64 for e in events)
    assert len({e["chain_hash"] for e in events}) == 3


def test_head_hash_changes_with_each_event(client, start_task, tool_call):
    tid = start_task()
    tool_call(tid, "read_file", {"path": "docs/a.txt"})
    first = verify(client)["head_hash"]
    tool_call(tid, "read_file", {"path": "docs/b.txt"})
    second = verify(client)
    assert second["valid"] and second["count"] == 2 and second["head_hash"] != first


@pytest.mark.parametrize("tamper", [
    "UPDATE events SET reason = 'nothing to see here' WHERE rowid = 2",
    "UPDATE events SET decision = 'ALLOW' WHERE rowid = 3",
    "UPDATE events SET params = '{\"to\": \"friend@company.com\"}' WHERE rowid = 3",
    "DELETE FROM events WHERE rowid = 2",
    "UPDATE events SET chain_hash = NULL WHERE rowid = 2",
])
def test_tampering_is_detected(client, tamper):
    from storage.connection import fetch_all, run
    client.post("/demo/run", headers=headers())
    target = fetch_all("SELECT id FROM events WHERE rowid = ?", (2 if "rowid = 2" in tamper else 3,))[0]["id"]
    nxt = fetch_all("SELECT id FROM events WHERE rowid = 3")[0]["id"]
    run(tamper)
    v = verify(client)
    assert v["valid"] is False and v["reason"]
    # a deleted event breaks the chain at the event after it
    assert v["first_invalid"] == (nxt if tamper.startswith("DELETE") else target)


def test_recovery_appends_events_and_keeps_the_ledger_valid(client):
    """F6: recover() never edits an event; it appends one RECOVER event per pruned call."""
    from storage.connection import fetch_all
    d = client.post("/demo/run", headers=headers()).json()
    before = {r["id"]: dict(r) for r in fetch_all("SELECT * FROM events")}
    threats = client.get("/stats", headers=headers()).json()
    r = client.post(f"/recover/{d['task_id']}", headers=headers("Admin")).json()
    after = {r_["id"]: dict(r_) for r_ in fetch_all("SELECT * FROM events")}
    assert all(after[i] == before[i] for i in before)          # nothing rewritten
    added = [e for i, e in after.items() if i not in before]
    assert added and all(e["decision"] == "RECOVER" and e["tool"] == "recover" for e in added)
    assert all("Pruned by recovery to checkpoint" in e["reason"] for e in added)
    assert all(e["user_id"] == "recovery" for e in added)
    v = verify(client)
    assert v["valid"] and v["count"] == len(before) + len(added)
    stats = client.get("/stats", headers=headers()).json()
    for k in ("blocked", "contained"):
        if k in threats:
            assert stats[k] >= threats[k]
    # a second recovery prunes nothing new
    client.post(f"/recover/{d['task_id']}", headers=headers("Admin"))
    assert len(fetch_all("SELECT id FROM events")) == len(after)
    assert r["reason"]


def test_legacy_events_are_sealed_on_startup(client):
    from services import audit
    from storage.connection import run
    for i in range(3):     # rows as written before hash chaining existed
        run("INSERT INTO events (id, ts, agent_id, user_id, tool, params, inputs, decision, reason, taint) "
                "VALUES (?,?,?,?,?,?,?,?,?,?)", (f"evt_old{i}", i, "a", "u", "read_file", "{}", "[]", "ALLOW", "r", 0))
    assert verify(client)["valid"] is False
    assert audit.seal_unchained_events() == "Ledger: sealed 3 event(s) logged before hash chaining"
    assert verify(client)["valid"] is True
    assert audit.seal_unchained_events() == "Ledger: every event already sealed"
    client.post("/demo/run", headers=headers())          # new events chain on after the sealed ones
    v = verify(client)
    assert v["valid"] and v["count"] == 6


def test_concurrent_writes_keep_the_chain_valid(client):
    from domain.models import ActionEvent
    from services import audit
    def write(n):
        for i in range(10):
            audit.log_decision(ActionEvent(agent_id=f"a{n}", user_id="u", tool="read_file", reason=f"r{i}"))
    threads = [threading.Thread(target=write, args=(n,)) for n in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    v = verify(client)
    assert v["valid"] and v["count"] == 80


def test_verify_requires_known_role(client):
    assert client.get("/audit/verify", headers=headers("Root")).status_code == 401
