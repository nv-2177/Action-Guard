"""The tamper-evident ledger's rules: the SHA-256 hash chain over events and the HMAC-signed head.

Each event stores ``chain_hash = sha256(previous chain_hash + canonical JSON of its fields)``, in insertion
order, so any later change to a logged event (or a deleted or reordered one) breaks the chain from that point.
Version 1 rows (logged before the role / explanation columns existed) hash the first 16 fields; version 2 rows
also hash role, risk_factors and trace, so the "why this decision" record is tamper-evident too.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Iterable, Mapping
from typing import Any

LEDGER_FIELDS_V1 = ("id", "ts", "task_id", "agent_id", "user_id", "tool", "params", "inputs", "provenance_ref",
                    "risk_score", "risk_level", "intent_result", "decision", "reason", "taint", "latency_ms")
LEDGER_FIELDS = (*LEDGER_FIELDS_V1, "role", "risk_factors", "trace")
LEDGER_VERSION = 2
FIELDS_BY_VERSION = {1: LEDGER_FIELDS_V1, 2: LEDGER_FIELDS}
GENESIS_HASH = "0" * 64
HEAD_KEY_LABEL = b"actionguard/ledger-head/v1"      # domain separation from tokens and intent anchors
SIGNATURE_ALG = "HMAC-SHA256(count:head_hash)"
Row = Mapping[str, Any]


def chain_hash(prev_hash: str, row: Row, version: int = LEDGER_VERSION) -> str:
    """Hash one row onto the chain.

    Args:
        prev_hash: The previous row's chain hash (``GENESIS_HASH`` for the first).
        row: The stored row (or the row about to be stored).
        version: Which field list to hash.

    Returns:
        ``sha256(prev_hash + canonical JSON of the row's ledger fields)``.
    """
    canonical = json.dumps([row[name] for name in FIELDS_BY_VERSION[version]], separators=(",", ":"),
                           ensure_ascii=False)
    return hashlib.sha256((prev_hash + canonical).encode()).hexdigest()


def _row_problem(row: Row, prev_hash: str, position: int) -> str | None:
    """Why this row breaks the chain, or None when it is intact."""
    if row["chain_hash"] is None:
        return f"Event {row['id']} has no chain hash (logged outside audit.log_decision)"
    version = row["chain_v"] or 1
    if version not in FIELDS_BY_VERSION:
        return f"Event {row['id']} has an unknown ledger version {version!r}"
    if chain_hash(prev_hash, row, version) != row["chain_hash"]:
        return (f"Event {row['id']} (event {position} in the ledger) was changed, removed or reordered after it "
                f"was logged; the chain breaks there")
    return None


def verify_rows(rows: Iterable[Row]) -> dict[str, Any]:
    """Recompute the chain over every row, in insertion order.

    Args:
        rows: The stored events, oldest first.

    Returns:
        ``{valid, head_hash, count, first_invalid, reason}``.
    """
    prev_hash, count = GENESIS_HASH, 0
    for row in rows:
        count += 1
        problem = _row_problem(row, prev_hash, count)
        if problem:
            return {"valid": False, "head_hash": prev_hash, "count": count, "first_invalid": row["id"],
                    "reason": problem}
        prev_hash = row["chain_hash"]
    reason = f"Ledger verified: {count} event(s), SHA-256 chain intact" if count else "Ledger verified: no events yet"
    return {"valid": True, "head_hash": prev_hash, "count": count, "first_invalid": None, "reason": reason}


def sign_head(key: bytes, head_hash: str, count: int) -> str:
    """Sign the ledger head and its length.

    Args:
        key: The server's HMAC key (a head-signing key is derived from it).
        head_hash: The last chain hash.
        count: The number of events.

    Returns:
        The hex HMAC-SHA256 signature.
    """
    head_key = hmac.new(key, HEAD_KEY_LABEL, hashlib.sha256).digest()
    return hmac.new(head_key, f"{count}:{head_hash}".encode(), hashlib.sha256).hexdigest()
