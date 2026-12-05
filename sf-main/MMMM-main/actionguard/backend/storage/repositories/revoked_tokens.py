"""The ``revoked_tokens`` table: bearer tokens signed out before they expired."""

from __future__ import annotations

import sqlite3

from storage.connection import fetch_one, run

REVOKE_SQL = "INSERT OR REPLACE INTO revoked_tokens (jti, exp) VALUES (?, ?)"
IS_REVOKED_SQL = "SELECT 1 FROM revoked_tokens WHERE jti=?"


class RevokedTokenRepository:
    """Records and checks revoked token ids."""

    def revoke(self, jti: str, expires_at: float) -> None:
        """Record a token id as revoked.

        Args:
            jti: The token id.
            expires_at: When the token would have expired.
        """
        run(REVOKE_SQL, (jti, expires_at))

    def is_revoked(self, jti: str) -> bool:
        """Tell whether a token id was revoked.

        Args:
            jti: The token id.

        Returns:
            True if revoked; False also when the table does not exist yet.
        """
        try:
            return fetch_one(IS_REVOKED_SQL, (jti,)) is not None
        except sqlite3.OperationalError:
            return False
