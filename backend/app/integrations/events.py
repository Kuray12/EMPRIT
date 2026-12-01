"""Event outbox. Producers call ``emit`` inside their own transaction (so an event exists only if the
change committed); the worker dispatches events to webhooks and email notifications."""
from __future__ import annotations

import uuid
from typing import Any

from ..models.ops import IntegrationEvent

EVENTS: dict[str, str] = {
    "finding.created": "New critical or high finding",
    "finding.reopened": "Finding reopened (regression)",
    "finding.resolved": "Finding verified as fixed",
    "rating.changed": "Security rating changed by 3 points or more / grade change",
    "scan.completed": "Scan completed or failed",
    "brand.alert": "New high-risk look-alike domain",
    "ransomware.claim": "Organization named in a ransomware leak-site claim",
    "sla.overdue": "Findings passed their remediation deadline",
    "report.generated": "Report generated",
    "test": "Test event",
}


def emit(db, tenant_id: uuid.UUID, kind: str, payload: dict[str, Any]) -> None:
    db.add(IntegrationEvent(tenant_id=tenant_id, kind=kind, payload=payload))
