"""Column migrations: ``CREATE TABLE IF NOT EXISTS`` adds new tables to an old database file, not new columns."""

from __future__ import annotations

import sqlite3

# Columns added after a table was first created: (table, column, the literal ALTER statement).
# CREATE TABLE IF NOT EXISTS adds whole new tables to an existing database file, but not new columns.
MIGRATIONS: list[tuple[str, str, str]] = [
    ("approvals", "expires_at", "ALTER TABLE approvals ADD COLUMN expires_at REAL"),
    ("events", "latency_ms", "ALTER TABLE events ADD COLUMN latency_ms REAL"),
    ("events", "chain_hash", "ALTER TABLE events ADD COLUMN chain_hash TEXT"),
    ("events", "role", "ALTER TABLE events ADD COLUMN role TEXT"),
    ("events", "risk_factors", "ALTER TABLE events ADD COLUMN risk_factors TEXT"),
    ("events", "trace", "ALTER TABLE events ADD COLUMN trace TEXT"),
    ("events", "chain_v", "ALTER TABLE events ADD COLUMN chain_v INTEGER"),
]

TABLE_COLUMNS_SQL = "SELECT name FROM pragma_table_info(?)"


def apply_migrations(conn: sqlite3.Connection) -> int:
    """Add every missing column.

    Args:
        conn: An open connection (inside the caller's transaction).

    Returns:
        How many columns were added.
    """
    added = 0
    for table, column, statement in MIGRATIONS:
        existing = {row["name"] for row in conn.execute(TABLE_COLUMNS_SQL, (table,))}
        if column not in existing:
            conn.execute(statement)
            added += 1
    return added
