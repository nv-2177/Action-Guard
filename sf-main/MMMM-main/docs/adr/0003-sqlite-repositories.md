# 0003: SQLite with per-thread WAL connections; all SQL in repositories

**Status:** Accepted

## Context

ActionGuard runs as a single Cloud Run instance or on a laptop. It needs durable, transactional storage for the
ledger, the graph and the containment state. It does not need a separate database server.

## Decision

- Use SQLite in WAL mode with `synchronous=NORMAL` and one connection per thread (`storage/connection.py`). Readers
  never block the single ledger writer.
- Keep every SQL statement static, with `?` parameters, in a repository class under `storage/repositories/`, one
  per table. No other layer contains SQL.
- `use_database(path)` selects the file at startup. Nothing opens a connection at import time.

## Consequences

- The SQL injection surface is confined to one package of static strings. Bandit and a structural test check it.
- Tests give each test case its own database file.
- Scaling past one writer would mean replacing the repositories. Their callers would not change.
