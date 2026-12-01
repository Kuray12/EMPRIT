"""Per-tenant scan controls: scan windows, concurrency and rate limits, and the queue claim that
enforces them."""
from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, time, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy import func, select, text

from ..db import system_tx
from ..models.asm import Scan, TenantScanSettings

DAY_NAMES = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]


@dataclass(frozen=True)
class Controls:
    window_enabled: bool = False
    window_days: tuple[int, ...] = (0, 1, 2, 3, 4, 5, 6)
    window_start: time = time(0, 0)
    window_end: time = time(23, 59)
    timezone: str = "UTC"
    port_rate: int = 150
    http_rps: int = 10
    max_concurrent: int = 1
    active_testing: bool = False

    @classmethod
    def of(cls, row: TenantScanSettings | None) -> "Controls":
        if row is None:
            return cls()
        return cls(row.window_enabled, tuple(row.window_days), row.window_start, row.window_end, row.timezone,
                   row.port_rate, row.http_rps, row.max_concurrent, row.active_testing)

    def describe_window(self) -> str:
        days = ", ".join(DAY_NAMES[d] for d in sorted(self.window_days))
        return f"{days} {self.window_start.strftime('%H:%M')}–{self.window_end.strftime('%H:%M')} {self.timezone}"


def in_window(c: Controls, now: datetime | None = None) -> bool:
    """True when scanning is allowed. Windows may cross midnight (e.g. 22:00–05:00); for such
    windows the configured day is the day the window *starts*."""
    if not c.window_enabled:
        return True
    try:
        tz = ZoneInfo(c.timezone)
    except ZoneInfoNotFoundError:
        tz = ZoneInfo("UTC")
    local = (now or datetime.now(timezone.utc)).astimezone(tz)
    t, day = local.time().replace(second=0, microsecond=0), local.weekday()
    if c.window_start <= c.window_end:
        return day in c.window_days and c.window_start <= t <= c.window_end
    if t >= c.window_start:
        return day in c.window_days
    return (day - 1) % 7 in c.window_days and t <= c.window_end


def claim_next(worker_id: str, now: datetime | None = None) -> uuid.UUID | None:
    """Claim the oldest queued scan whose tenant is inside its scan window and below its
    concurrency limit. Scans that must wait get a human-readable waiting_reason."""
    from ..models import Tenant

    with system_tx() as db:
        # Eligibility is per organization. Once an organization is found ineligible (window closed,
        # concurrency limit reached, suspended) all of its queued scans are skipped in SQL, so one
        # organization's backlog can never hide another organization's eligible scan.
        blocked: set[uuid.UUID] = set()
        settings_cache: dict[uuid.UUID, Controls] = {}
        while True:
            q = select(Scan).where(Scan.status == "queued")
            if blocked:
                q = q.where(Scan.tenant_id.not_in(blocked))
            candidates = db.scalars(q.order_by(Scan.created_at).with_for_update(skip_locked=True).limit(25)).all()
            if not candidates:
                return None
            for s in candidates:
                if s.tenant_id in blocked:
                    continue
                tenant = db.get(Tenant, s.tenant_id)
                if tenant is None or tenant.status != "active":
                    s.waiting_reason = "Waiting: the organization is suspended."
                    blocked.add(s.tenant_id)
                    continue
                if s.tenant_id not in settings_cache:
                    settings_cache[s.tenant_id] = Controls.of(db.get(TenantScanSettings, s.tenant_id))
                c = settings_cache[s.tenant_id]
                if not in_window(c, now):
                    s.waiting_reason = f"Waiting for the scan window ({c.describe_window()})."
                    blocked.add(s.tenant_id)
                    continue
                running = db.scalar(select(func.count()).select_from(Scan).where(Scan.tenant_id == s.tenant_id, Scan.status == "running")) or 0
                if running >= c.max_concurrent:
                    s.waiting_reason = f"Waiting: {running} scan(s) already running for this organization (limit {c.max_concurrent})."
                    blocked.add(s.tenant_id)
                    continue
                s.status, s.worker_id, s.waiting_reason, s.phase = "running", worker_id, None, "discovery"
                s.started_at = s.heartbeat_at = datetime.now(timezone.utc)
                return s.id


def controls_for(tenant_id: uuid.UUID) -> Controls:
    with system_tx() as db:
        return Controls.of(db.get(TenantScanSettings, tenant_id))


def fail_stale(minutes: int = 15) -> int:
    with system_tx() as db:
        return db.execute(text(
            "UPDATE scans SET status='failed', finished_at=now(), error='Worker stopped responding; re-run the scan.' "
            "WHERE status='running' AND heartbeat_at < now() - make_interval(mins => :m)"), {"m": minutes}).rowcount or 0
