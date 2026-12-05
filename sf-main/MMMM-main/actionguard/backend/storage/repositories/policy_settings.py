"""The ``policy_settings`` table: Admin-set policy values (the risk budget)."""

from __future__ import annotations

from storage.connection import Row, fetch_all, run

BUDGET_SQL = "SELECT * FROM policy_settings WHERE key IN ('escalate_at', 'block_at')"
UPSERT_SQL = ("INSERT INTO policy_settings (key, value, updated_by, ts) VALUES (?,?,?,?) "
              "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_by=excluded.updated_by, ts=excluded.ts")


class PolicySettingsRepository:
    """Reads and writes policy settings."""

    def risk_budget(self) -> dict[str, Row]:
        """Return the stored risk-budget rows.

        Returns:
            Setting name -> row.
        """
        return {row["key"]: row for row in fetch_all(BUDGET_SQL)}

    def save(self, values: dict[str, str], updated_by: str, ts: float) -> None:
        """Store settings.

        Args:
            values: Setting name -> value.
            updated_by: Who changed them.
            ts: When.
        """
        for key, value in values.items():
            run(UPSERT_SQL, (key, value, updated_by, ts))
