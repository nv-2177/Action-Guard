"""Bearer tokens and the hash-chained ledger as pure functions (keys and rows are passed in)."""

from __future__ import annotations

import pytest

from core.enums import Role
from core.errors import AuthError
from domain import ledger, tokens

KEY = tokens.derive_token_key(b"k" * 32)


def make_claims(sub: str = "u-1", role: Role = Role.OPERATOR) -> tokens.Claims:
    """A Claims factory: a 15-minute token issued at t=1000."""
    return tokens.Claims(sub=sub, role=role, iat=1000, exp=1900, jti="j1")


def test_token_round_trip_valid_token_returns_its_claims() -> None:
    claims = make_claims()
    assert tokens.decode(KEY, tokens.encode(KEY, claims), now=1500) == claims


def test_token_decode_other_key_is_rejected() -> None:
    token = tokens.encode(KEY, make_claims())
    with pytest.raises(AuthError, match="Invalid token"):
        tokens.decode(tokens.derive_token_key(b"x" * 32), token, now=1500)


def test_token_decode_after_expiry_is_rejected() -> None:
    with pytest.raises(AuthError, match="expired"):
        tokens.decode(KEY, tokens.encode(KEY, make_claims()), now=1900)


def test_token_key_is_derived_not_the_raw_secret() -> None:
    assert tokens.derive_token_key(b"k" * 32) != b"k" * 32


def test_password_matches_only_equal_strings() -> None:
    assert tokens.password_matches("pw", "pw") and not tokens.password_matches("pw", "pW")


def _chained(rows: list[dict[str, object]]) -> list[dict[str, object]]:
    prev = ledger.GENESIS_HASH
    for row in rows:
        row["chain_hash"] = prev = ledger.chain_hash(prev, row)
        row["chain_v"] = ledger.LEDGER_VERSION
    return rows


def _rows() -> list[dict[str, object]]:
    return _chained([{field: f"{field}-{i}" for field in ledger.LEDGER_FIELDS} for i in range(3)])


def test_ledger_verify_untouched_rows_is_valid() -> None:
    result = ledger.verify_rows(_rows())
    assert result["valid"] is True and result["count"] == 3


def test_ledger_verify_edited_row_reports_first_invalid() -> None:
    rows = _rows()
    rows[1]["reason"] = "rewritten"
    result = ledger.verify_rows(rows)
    assert result["valid"] is False and result["first_invalid"] is not None


def test_ledger_head_signature_depends_on_key_and_count() -> None:
    head = "0" * 64
    assert ledger.sign_head(b"a" * 32, head, 1) != ledger.sign_head(b"b" * 32, head, 1)
    assert ledger.sign_head(b"a" * 32, head, 1) != ledger.sign_head(b"a" * 32, head, 2)
