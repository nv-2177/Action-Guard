"""The database schema and its column migrations, applied once at startup (``init_db``)."""

from __future__ import annotations

from storage.connection import database_path, get_conn
from storage.migrations import apply_migrations

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY, ts REAL, task_id TEXT, agent_id TEXT, user_id TEXT,
    tool TEXT, params TEXT, inputs TEXT, provenance_ref TEXT,
    risk_score REAL, risk_level TEXT, intent_result TEXT,
    decision TEXT, reason TEXT, taint INTEGER, latency_ms REAL
);
CREATE INDEX IF NOT EXISTS idx_events_task ON events(task_id);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_decision ON events(decision);
CREATE INDEX IF NOT EXISTS idx_events_agent ON events(agent_id);
CREATE TABLE IF NOT EXISTS checkpoints (
    id TEXT PRIMARY KEY, ts REAL, task_id TEXT, agent_state_json TEXT, verified INTEGER
);
CREATE INDEX IF NOT EXISTS idx_checkpoints_task ON checkpoints(task_id);
CREATE TABLE IF NOT EXISTS containment_state (
    id TEXT PRIMARY KEY, ts REAL, type TEXT, target TEXT,
    before_state TEXT, after_state TEXT, reversible INTEGER, active INTEGER DEFAULT 1
);
CREATE TABLE IF NOT EXISTS canaries (
    id TEXT PRIMARY KEY, fingerprint TEXT UNIQUE, location TEXT, type TEXT
);
CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY, ts REAL, event_id TEXT, task_id TEXT,
    status TEXT DEFAULT 'PENDING', reviewer TEXT, reason TEXT, decided_ts REAL,
    expires_at REAL
);
CREATE INDEX IF NOT EXISTS idx_approvals_status ON approvals(status);
CREATE TABLE IF NOT EXISTS provenance_nodes (
    id TEXT PRIMARY KEY, ts REAL, task_id TEXT, type TEXT, label TEXT,
    tainted INTEGER, source TEXT, decision TEXT, reason TEXT
);
CREATE INDEX IF NOT EXISTS idx_pnodes_task ON provenance_nodes(task_id);
CREATE INDEX IF NOT EXISTS idx_pnodes_ts ON provenance_nodes(ts);
CREATE TABLE IF NOT EXISTS provenance_edges (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, task_id TEXT,
    from_id TEXT, to_id TEXT, relation TEXT
);
CREATE INDEX IF NOT EXISTS idx_pedges_task ON provenance_edges(task_id);
CREATE INDEX IF NOT EXISTS idx_pedges_ts ON provenance_edges(ts);
CREATE TABLE IF NOT EXISTS policy_settings (
    key TEXT PRIMARY KEY, value TEXT, updated_by TEXT, ts REAL
);
CREATE TABLE IF NOT EXISTS intent_anchors (
    task_id TEXT PRIMARY KEY, ts REAL, agent_id TEXT, user_id TEXT,
    prompt_hash TEXT, scope_json TEXT, signature TEXT
);
CREATE TABLE IF NOT EXISTS canary_details (
    id TEXT PRIMARY KEY, value TEXT NOT NULL, created_at REAL NOT NULL, active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS canary_detections (
    id TEXT PRIMARY KEY, ts REAL NOT NULL, canary_id TEXT NOT NULL, agent_id TEXT,
    task_id TEXT, detection_source TEXT, severity TEXT NOT NULL, explanation TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS canary_alerts (
    id TEXT PRIMARY KEY, ts REAL NOT NULL, canary_id TEXT NOT NULL, agent_id TEXT,
    task_id TEXT, severity TEXT NOT NULL, message TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS containment_paths (
    id TEXT PRIMARY KEY, ts REAL NOT NULL, task_id TEXT, path TEXT NOT NULL,
    reason TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS agent_privileges (
    agent_id TEXT PRIMARY KEY, original TEXT NOT NULL, current TEXT NOT NULL,
    status TEXT NOT NULL, updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS containment_details (
    id TEXT PRIMARY KEY, task_id TEXT, agent_id TEXT, reason TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS revoked_tokens (
    jti TEXT PRIMARY KEY, exp REAL NOT NULL
);
"""

def init_db() -> str:
    """Create tables and indexes and apply column migrations.

    Returns:
        A human-readable reason naming the database file.
    """
    with get_conn() as conn:
        conn.executescript(SCHEMA)
        apply_migrations(conn)
    return f"Database ready at {database_path()}"
