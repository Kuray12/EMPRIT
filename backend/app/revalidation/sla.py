"""Remediation SLA policy per organization (days to remediate by severity; tighter for CISA KEV)."""
from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy.orm import Session

from ..models.asm import TenantRemediationSettings


@dataclass(frozen=True)
class SlaPolicy:
    critical: int = 7
    high: int = 30
    medium: int = 90
    low: int = 180
    kev: int = 14
    regression_check_days: int = 7

    def days(self, severity: str, *, kev: bool = False) -> int | None:
        base = {"critical": self.critical, "high": self.high, "medium": self.medium, "low": self.low}.get(severity)
        if kev:
            return min(x for x in (base, self.kev) if x is not None)
        return base

    def due(self, severity: str, start: datetime, *, kev: bool = False) -> datetime | None:
        d = self.days(severity, kev=kev)
        return start + timedelta(days=d) if d else None

    @classmethod
    def of(cls, row: TenantRemediationSettings | None) -> "SlaPolicy":
        if row is None:
            return cls()
        return cls(row.sla_critical_days, row.sla_high_days, row.sla_medium_days, row.sla_low_days, row.kev_days,
                   row.regression_check_days)


def policy_for(db: Session, tenant_id: uuid.UUID) -> SlaPolicy:
    return SlaPolicy.of(db.get(TenantRemediationSettings, tenant_id))
