"""The ``canaries``, ``canary_details``, ``canary_detections`` and ``canary_alerts`` tables."""

from __future__ import annotations

from dataclasses import dataclass

from storage.connection import Row, fetch_all, run

INSERT_CANARY_SQL = "INSERT INTO canaries (id,fingerprint,location,type) VALUES (?,?,?,?)"
INSERT_DETAILS_SQL = "INSERT INTO canary_details (id,value,created_at,active) VALUES (?,?,?,1)"
LIST_SQL = ("SELECT c.*, d.created_at, d.active FROM canaries c LEFT JOIN canary_details d ON d.id=c.id "
            "ORDER BY c.rowid DESC")
FOR_DETECTION_SQL = "SELECT c.*, d.active FROM canaries c LEFT JOIN canary_details d ON d.id=c.id"
INSERT_DETECTION_SQL = "INSERT INTO canary_detections VALUES (?,?,?,?,?,?,?,?)"
INSERT_ALERT_SQL = "INSERT INTO canary_alerts VALUES (?,?,?,?,?,?,?)"
DETECTIONS_SQL = "SELECT * FROM canary_detections ORDER BY ts DESC LIMIT ?"
ALERTS_SQL = "SELECT * FROM canary_alerts ORDER BY ts DESC LIMIT ?"


@dataclass(frozen=True)
class PlantedCanary:
    """A new canary: its id, fingerprint, location, type, decoy value and creation time."""

    id: str
    fingerprint: str
    location: str
    type: str
    value: str
    created_at: float


@dataclass(frozen=True)
class CanaryHit:
    """One detection of a canary, and the critical alert it raises."""

    detection_id: str
    alert_id: str
    ts: float
    canary_id: str
    agent_id: str | None
    task_id: str | None
    source: str
    severity: str
    explanation: str


class CanaryRepository:
    """Stores canaries and their detections and alerts."""

    def plant(self, canary: PlantedCanary) -> None:
        """Store a new canary (its value only in ``canary_details``, never listed).

        Args:
            canary: The canary.
        """
        run(INSERT_CANARY_SQL, (canary.id, canary.fingerprint, canary.location, canary.type))
        run(INSERT_DETAILS_SQL, (canary.id, canary.value, canary.created_at))

    def listed(self) -> list[Row]:
        """Return every canary with its creation time and active flag, newest first.

        Returns:
            The rows (without values).
        """
        return fetch_all(LIST_SQL)

    def for_detection(self) -> list[Row]:
        """Return every canary with its fingerprint, location and active flag.

        Returns:
            The rows.
        """
        return fetch_all(FOR_DETECTION_SQL)

    def record_hit(self, hit: CanaryHit) -> None:
        """Store a detection and its alert.

        Args:
            hit: The detection.
        """
        run(INSERT_DETECTION_SQL, (hit.detection_id, hit.ts, hit.canary_id, hit.agent_id, hit.task_id, hit.source,
                                   hit.severity, hit.explanation))
        run(INSERT_ALERT_SQL, (hit.alert_id, hit.ts, hit.canary_id, hit.agent_id, hit.task_id, hit.severity,
                               hit.explanation))

    def detections(self, limit: int) -> list[Row]:
        """Return the newest detections.

        Args:
            limit: The maximum number of rows.

        Returns:
            The rows.
        """
        return fetch_all(DETECTIONS_SQL, (limit,))

    def alerts(self, limit: int) -> list[Row]:
        """Return the newest alerts.

        Args:
            limit: The maximum number of rows.

        Returns:
            The rows.
        """
        return fetch_all(ALERTS_SQL, (limit,))
