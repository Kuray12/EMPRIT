"""Scan management: launch within verified scope, progress, emergency stop, schedules."""
from __future__ import annotations

import uuid
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from datetime import time as dtime
from typing import Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select

from ... import audit
from ... import ratelimit as rl
from ...auth.deps import actor_of, require, resolve_tenant_filter, tenant_for_write, tx
from ...auth.sessions import AuthContext, utcnow
from ...models import Tenant
from ...models.asm import Scan, ScanEvent, ScanSchedule, ScopeTarget, TenantScanSettings
from ...scanning.control import Controls, in_window
from ...permissions import P
from ...scanning import profiles

router = APIRouter(prefix="/api/v1", tags=["scans"])
MAX_QUEUED_PER_TENANT = 10  # a backlog must not grow without bound (fairness across organizations)


class ScanOptions(BaseModel):
    """Overrides for the Custom Scan Profile."""
    subdomains: bool = False
    web: bool = True
    tls: bool = True
    dns: bool = False
    exposure: bool = False
    udp: bool = False
    intel: bool = False
    software: bool = True
    api: bool = False
    nuclei: bool = False
    ports: Literal["none", "quick", "full"] | list[int] = "quick"

    @field_validator("ports")
    @classmethod
    def _ports(cls, v):
        if isinstance(v, list):
            if not v or len(v) > 500 or any(not (1 <= p <= 65535) for p in v):
                raise ValueError("Provide 1–500 TCP ports between 1 and 65535.")
        return v


class ScanIn(BaseModel):
    profile: str = Field(max_length=32)
    target_ids: list[uuid.UUID] = Field(min_length=1, max_length=50)
    tenant_id: uuid.UUID | None = None
    options: ScanOptions | None = None


class SettingsIn(BaseModel):
    window_enabled: bool = False
    window_days: list[int] = Field(default_factory=lambda: [0, 1, 2, 3, 4, 5, 6], min_length=1, max_length=7)
    window_start: dtime = dtime(0, 0)
    window_end: dtime = dtime(23, 59)
    timezone: str = Field(default="UTC", max_length=64)
    port_rate: int = Field(default=150, ge=10, le=1000)
    http_rps: int = Field(default=10, ge=1, le=50)
    max_concurrent: int = Field(default=1, ge=1, le=3)
    active_testing: bool = False

    @field_validator("window_days")
    @classmethod
    def _days(cls, v):
        if any(d not in range(7) for d in v):
            raise ValueError("Days are 0 (Monday) to 6 (Sunday).")
        return sorted(set(v))

    @field_validator("timezone")
    @classmethod
    def _tz(cls, v):
        try:
            ZoneInfo(v)
        except (ZoneInfoNotFoundError, ValueError) as exc:
            raise ValueError("Unknown IANA time zone (e.g. Asia/Jakarta).") from exc
        return v


class ScheduleIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    profile: str = Field(max_length=32)
    target_ids: list[uuid.UUID] = Field(min_length=1, max_length=50)
    interval_hours: int = Field(ge=6, le=720)
    tenant_id: uuid.UUID | None = None
    options: ScanOptions | None = None


class SchedulePatch(BaseModel):
    enabled: bool | None = None
    interval_hours: int | None = Field(default=None, ge=6, le=720)


def _validate(db, tenant_id: uuid.UUID, profile: str, target_ids: list[uuid.UUID]) -> list[ScopeTarget]:
    p = profiles.PROFILES.get(profile)
    if not p or not p["available"]:
        raise HTTPException(422, detail={"code": "profile_unavailable", "message": "This scan profile is not available yet."})
    rows = db.scalars(select(ScopeTarget).where(ScopeTarget.id.in_(target_ids), ScopeTarget.tenant_id == tenant_id)).all()
    if len(rows) != len(set(target_ids)):
        raise HTTPException(404, detail={"code": "not_found", "message": "One or more targets were not found in this organization's scope."})
    unverified = [r.value for r in rows if r.status != "verified"]
    if unverified:
        raise HTTPException(422, detail={"code": "unverified_target",
                                         "message": f"Only verified targets can be scanned. Not verified: {', '.join(unverified)}."})
    return rows


def scan_public(s: Scan, tenant_name: str | None = None, targets: dict[uuid.UUID, str] | None = None) -> dict:
    return {
        "id": str(s.id), "number": s.number, "tenant_id": str(s.tenant_id), "tenant_name": tenant_name,
        "profile": s.profile, "profile_name": profiles.PROFILES.get(s.profile, {}).get("name", s.profile),
        "targets": [{"id": str(t), "value": (targets or {}).get(t)} for t in s.target_ids],
        "status": s.status, "phase": s.phase, "stats": s.stats or {}, "error": s.error, "options": s.options or {},
        "waiting_reason": s.waiting_reason,
        "cancel_requested": s.cancel_requested, "schedule_id": str(s.schedule_id) if s.schedule_id else None,
        "created_at": s.created_at.isoformat(), "started_at": s.started_at.isoformat() if s.started_at else None,
        "finished_at": s.finished_at.isoformat() if s.finished_at else None,
    }


@router.get("/scan-profiles")
def list_profiles(ctx: AuthContext = Depends(require(P.ASSETS_READ))) -> dict:
    return {"items": profiles.public()}


@router.get("/scans")
def list_scans(request: Request, tenant_id: uuid.UUID | None = None, status: str | None = Query(default=None, max_length=16),
               limit: int = Query(default=50, ge=1, le=200), offset: int = Query(default=0, ge=0),
               ctx: AuthContext = Depends(require(P.ASSETS_READ))) -> dict:
    tf = resolve_tenant_filter(ctx, tenant_id, request)
    with tx(ctx) as db:
        q = select(Scan, Tenant.name).join(Tenant, Tenant.id == Scan.tenant_id)
        if tf:
            q = q.where(Scan.tenant_id == tf)
        if status:
            q = q.where(Scan.status == status)
        total = db.scalar(select(func.count()).select_from(q.subquery()))
        rows = db.execute(q.order_by(Scan.created_at.desc()).limit(limit).offset(offset)).all()
        ids = {t for s, _ in rows for t in s.target_ids}
        names = dict(db.execute(select(ScopeTarget.id, ScopeTarget.value).where(ScopeTarget.id.in_(ids))).all()) if ids else {}
        return {"items": [scan_public(s, n, names) for s, n in rows], "total": total}


@router.post("/scans", status_code=201)
def create_scan(body: ScanIn, request: Request, ctx: AuthContext = Depends(require(P.SCANS_RUN))) -> dict:
    tenant_id = tenant_for_write(ctx, body.tenant_id, request)
    rl.enforce(f"scan-create:{tenant_id}", 20, 3600)
    with tx(ctx) as db:
        targets = _validate(db, tenant_id, body.profile, body.target_ids)
        queued = db.scalar(select(func.count()).select_from(Scan).where(Scan.tenant_id == tenant_id, Scan.status == "queued")) or 0
        if queued >= MAX_QUEUED_PER_TENANT:
            raise HTTPException(429, detail={"code": "queue_full", "message":
                                             f"This organization already has {queued} scans waiting. Wait for them to start or cancel some."})
        options = body.options.model_dump() if (body.profile == "custom" and body.options) else {}
        if body.profile == "custom" and not options:
            options = ScanOptions().model_dump()
        if profiles.requires_active_testing(body.profile, options) and not Controls.of(db.get(TenantScanSettings, tenant_id)).active_testing:
            raise HTTPException(422, detail={"code": "active_testing_disabled",
                                             "message": "Active vulnerability verification is disabled for this organization. A Company Administrator can enable it under Scans → Scan controls."})
        s = Scan(tenant_id=tenant_id, profile=body.profile, target_ids=list(dict.fromkeys(body.target_ids)),
                 status="queued", requested_by=ctx.user_id, stats={}, options=options)
        db.add(s)
        db.flush()
        db.refresh(s)
        audit.record(db, actor_of(ctx, request), "scan.created", tenant_id=tenant_id, target_type="scan", target_id=s.id,
                     after={"profile": body.profile, "targets": [t.value for t in targets], "options": options or None})
        return scan_public(s, None, {t.id: t.value for t in targets})


@router.get("/scans/{scan_id}")
def get_scan(scan_id: uuid.UUID, ctx: AuthContext = Depends(require(P.ASSETS_READ))) -> dict:
    with tx(ctx) as db:
        s = db.get(Scan, scan_id)
        if s is None:
            raise HTTPException(404, detail={"code": "not_found", "message": "Scan not found."})
        names = dict(db.execute(select(ScopeTarget.id, ScopeTarget.value).where(ScopeTarget.id.in_(s.target_ids))).all())
        events = db.scalars(select(ScanEvent).where(ScanEvent.scan_id == s.id).order_by(ScanEvent.id)).all()
        out = scan_public(s, None, names)
        out["events"] = [{"at": e.at.isoformat(), "level": e.level, "phase": e.phase, "message": e.message} for e in events]
        return out


@router.post("/scans/{scan_id}/cancel")
def cancel_scan(scan_id: uuid.UUID, request: Request, ctx: AuthContext = Depends(require(P.SCANS_RUN))) -> dict:
    with tx(ctx) as db:
        s = db.get(Scan, scan_id, with_for_update=True)
        if s is None:
            raise HTTPException(404, detail={"code": "not_found", "message": "Scan not found."})
        if s.status not in ("queued", "running"):
            raise HTTPException(409, detail={"code": "invalid_state", "message": "Only queued or running scans can be stopped."})
        if s.status == "queued":
            s.status, s.finished_at = "cancelled", utcnow()
        s.cancel_requested = True
        audit.record(db, actor_of(ctx, request), "scan.stopped", tenant_id=s.tenant_id, target_type="scan", target_id=s.id,
                     metadata={"was": "queued" if s.status == "cancelled" else "running"})
        return scan_public(s)


# ------------------------------------------------------------------ schedules
def schedule_public(x: ScanSchedule) -> dict:
    return {"id": str(x.id), "tenant_id": str(x.tenant_id), "name": x.name, "profile": x.profile,
            "profile_name": profiles.PROFILES.get(x.profile, {}).get("name", x.profile),
            "target_ids": [str(t) for t in x.target_ids], "interval_hours": x.interval_hours, "enabled": x.enabled,
            "next_run_at": x.next_run_at.isoformat(), "last_scan_id": str(x.last_scan_id) if x.last_scan_id else None}


@router.get("/scan-schedules")
def list_schedules(request: Request, tenant_id: uuid.UUID | None = None, ctx: AuthContext = Depends(require(P.ASSETS_READ))) -> dict:
    tf = resolve_tenant_filter(ctx, tenant_id, request)
    with tx(ctx) as db:
        q = select(ScanSchedule)
        if tf:
            q = q.where(ScanSchedule.tenant_id == tf)
        return {"items": [schedule_public(x) for x in db.scalars(q.order_by(ScanSchedule.created_at.desc())).all()]}


@router.post("/scan-schedules", status_code=201)
def create_schedule(body: ScheduleIn, request: Request, ctx: AuthContext = Depends(require(P.SCHEDULES_MANAGE))) -> dict:
    tenant_id = tenant_for_write(ctx, body.tenant_id, request)
    with tx(ctx) as db:
        _validate(db, tenant_id, body.profile, body.target_ids)
        x = ScanSchedule(tenant_id=tenant_id, name=body.name.strip(), profile=body.profile,
                         options=body.options.model_dump() if (body.profile == "custom" and body.options) else {},
                         target_ids=list(dict.fromkeys(body.target_ids)), interval_hours=body.interval_hours,
                         enabled=True, next_run_at=utcnow() + timedelta(minutes=5), created_by=ctx.user_id)
        db.add(x)
        db.flush()
        audit.record(db, actor_of(ctx, request), "scan.schedule_created", tenant_id=tenant_id, target_type="scan_schedule",
                     target_id=x.id, after={"name": x.name, "profile": x.profile, "interval_hours": x.interval_hours})
        return schedule_public(x)


@router.patch("/scan-schedules/{schedule_id}")
def update_schedule(schedule_id: uuid.UUID, body: SchedulePatch, request: Request, ctx: AuthContext = Depends(require(P.SCHEDULES_MANAGE))) -> dict:
    with tx(ctx) as db:
        x = db.get(ScanSchedule, schedule_id, with_for_update=True)
        if x is None:
            raise HTTPException(404, detail={"code": "not_found", "message": "Schedule not found."})
        before = {"enabled": x.enabled, "interval_hours": x.interval_hours}
        if body.enabled is not None:
            x.enabled = body.enabled
        if body.interval_hours is not None:
            x.interval_hours = body.interval_hours
        audit.record(db, actor_of(ctx, request), "scan.schedule_updated", tenant_id=x.tenant_id, target_type="scan_schedule",
                     target_id=x.id, before=before, after={"enabled": x.enabled, "interval_hours": x.interval_hours})
        return schedule_public(x)


@router.delete("/scan-schedules/{schedule_id}")
def delete_schedule(schedule_id: uuid.UUID, request: Request, ctx: AuthContext = Depends(require(P.SCHEDULES_MANAGE))) -> dict:
    with tx(ctx) as db:
        x = db.get(ScanSchedule, schedule_id)
        if x is None:
            raise HTTPException(404, detail={"code": "not_found", "message": "Schedule not found."})
        tenant_id, name = x.tenant_id, x.name
        db.delete(x)
        audit.record(db, actor_of(ctx, request), "scan.schedule_deleted", tenant_id=tenant_id, target_type="scan_schedule",
                     target_id=schedule_id, before={"name": name})
    return {"status": "deleted"}


# ------------------------------------------------------------------ per-tenant scan controls
def settings_public(c: Controls, tenant_id: uuid.UUID) -> dict:
    return {"tenant_id": str(tenant_id), "window_enabled": c.window_enabled, "window_days": list(c.window_days),
            "window_start": c.window_start.strftime("%H:%M"), "window_end": c.window_end.strftime("%H:%M"),
            "timezone": c.timezone, "port_rate": c.port_rate, "http_rps": c.http_rps, "max_concurrent": c.max_concurrent,
            "active_testing": c.active_testing,
            "window_open_now": in_window(c), "window_description": c.describe_window() if c.window_enabled else "Any time"}


@router.get("/scan-settings")
def get_settings_(request: Request, tenant_id: uuid.UUID | None = None, ctx: AuthContext = Depends(require(P.ASSETS_READ))) -> dict:
    tid = tenant_for_write(ctx, tenant_id, request)
    with tx(ctx) as db:
        return settings_public(Controls.of(db.get(TenantScanSettings, tid)), tid)


@router.put("/scan-settings")
def put_settings(body: SettingsIn, request: Request, tenant_id: uuid.UUID | None = None,
                 ctx: AuthContext = Depends(require(P.SCHEDULES_MANAGE))) -> dict:
    tid = tenant_for_write(ctx, tenant_id, request)
    with tx(ctx) as db:
        if db.get(Tenant, tid) is None:
            raise HTTPException(404, detail={"code": "not_found", "message": "Organization not found."})
        row = db.get(TenantScanSettings, tid, with_for_update=True)
        before = settings_public(Controls.of(row), tid) if row else None
        if row is None:
            row = TenantScanSettings(tenant_id=tid)
            db.add(row)
        for k, v in body.model_dump().items():
            setattr(row, k, v)
        row.updated_by = ctx.user_id
        db.flush()
        after = settings_public(Controls.of(row), tid)
        audit.record(db, actor_of(ctx, request), "scan.settings_updated", tenant_id=tid, target_type="scan_settings",
                     target_id=tid, before=before, after={k: after[k] for k in after if k != "window_open_now"})
        return after
