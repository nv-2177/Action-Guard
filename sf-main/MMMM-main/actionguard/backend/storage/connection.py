"""SQLite connections: one per thread, WAL journal mode, ``synchronous=NORMAL``.

Readers never block the single ledger writer. The database file is chosen with ``use_database`` (the app
factory passes the configured path; tests pass a fresh file per test): nothing is opened at import time.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any, ClassVar

BUSY_TIMEOUT_S = 10.0
PRAGMAS = ("PRAGMA journal_mode=WAL", "PRAGMA synchronous=NORMAL", "PRAGMA foreign_keys=ON")
Row = dict[str, Any]


class _ConnectionState:
    """Process-wide connection bookkeeping.

    Each connection is used only by the thread that opened it; ``check_same_thread=False`` only allows the
    final ``close()`` from another thread at shutdown. ``generation`` is bumped by ``close_all_connections`` so
    threads reopen instead of using a closed handle.
    """

    path: str | None = None
    generation = 0
    registry: ClassVar[set[sqlite3.Connection]] = set()
    lock = threading.Lock()
    local = threading.local()


def use_database(path: str) -> str:
    """Point every later connection at a database file (threads reopen on their next query).

    Args:
        path: The SQLite file; its directory is created on first open.

    Returns:
        The absolute path.
    """
    _ConnectionState.path = os.path.abspath(path)
    return _ConnectionState.path


def database_path() -> str:
    """Return the database file in use.

    Returns:
        The absolute path.

    Raises:
        RuntimeError: ``use_database`` was never called.
    """
    if _ConnectionState.path is None:
        raise RuntimeError("no database configured: call storage.connection.use_database() first")
    return _ConnectionState.path


def _open(path: str) -> sqlite3.Connection:
    """Open a connection with the pragmas every ActionGuard connection uses."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    conn = sqlite3.connect(path, timeout=BUSY_TIMEOUT_S, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    for pragma in PRAGMAS:
        conn.execute(pragma)
    return conn


def _close(conn: sqlite3.Connection) -> None:
    with _ConnectionState.lock:
        _ConnectionState.registry.discard(conn)
    conn.close()


def thread_connection() -> sqlite3.Connection:
    """Return this thread's connection to the current database (reopened when the path changes).

    Returns:
        The connection.
    """
    path = database_path()
    cached: tuple[str, int, sqlite3.Connection] | None = getattr(_ConnectionState.local, "conn", None)
    if cached is not None and cached[0] == path and cached[1] == _ConnectionState.generation:
        return cached[2]
    if cached is not None:
        _close(cached[2])
    conn = _open(path)
    with _ConnectionState.lock:
        _ConnectionState.registry.add(conn)
    _ConnectionState.local.conn = (path, _ConnectionState.generation, conn)
    return conn


@contextmanager
def get_conn() -> Iterator[sqlite3.Connection]:
    """Yield this thread's connection; commit on success, roll back on error.

    Yields:
        The connection.
    """
    conn = thread_connection()
    try:
        yield conn
        conn.commit()
    except BaseException:       # roll back on anything (even KeyboardInterrupt), then re-raise it unchanged
        conn.rollback()
        raise


def close_thread_connection() -> None:
    """Close this thread's connection, if any (used on shutdown and by tests)."""
    cached: tuple[str, int, sqlite3.Connection] | None = getattr(_ConnectionState.local, "conn", None)
    if cached is not None:
        _close(cached[2])
        _ConnectionState.local.conn = None


def close_all_connections() -> int:
    """Close every connection of every thread (server shutdown, test teardown).

    Returns:
        How many were closed.
    """
    with _ConnectionState.lock:
        conns = list(_ConnectionState.registry)
        _ConnectionState.registry.clear()
        _ConnectionState.generation += 1
    for conn in conns:
        conn.close()
    _ConnectionState.local.conn = None
    return len(conns)


def fetch_all(sql: str, args: tuple[Any, ...] = ()) -> list[Row]:
    """Run one read statement.

    Args:
        sql: A static statement with ``?`` placeholders.
        args: The parameters.

    Returns:
        Every row as a dict.
    """
    with get_conn() as conn:
        return [dict(row) for row in conn.execute(sql, args).fetchall()]


def fetch_one(sql: str, args: tuple[Any, ...] = ()) -> Row | None:
    """Run one read statement and keep the first row.

    Args:
        sql: A static statement with ``?`` placeholders.
        args: The parameters.

    Returns:
        The first row as a dict, or None.
    """
    found = fetch_all(sql, args)
    return found[0] if found else None


def run(sql: str, args: tuple[Any, ...] = ()) -> int:
    """Run one write statement.

    Args:
        sql: A static statement with ``?`` placeholders.
        args: The parameters.

    Returns:
        The number of rows changed.
    """
    with get_conn() as conn:
        return conn.execute(sql, args).rowcount


def to_json(value: object) -> str:
    """JSON-encode a value for a TEXT column (non-JSON types become strings).

    Args:
        value: Any value.

    Returns:
        The JSON text.
    """
    return json.dumps(value, default=str)


def from_json(text: str | None, default: object) -> object:
    """Decode a JSON TEXT column.

    Args:
        text: The stored text (NULL or empty means ``default``).
        default: The value for an empty column.

    Returns:
        The decoded value.
    """
    return json.loads(text) if text else default
