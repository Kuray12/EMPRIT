"""Phase 4 API: Resolve & Revalidate (single, bulk), validation history, remediation ownership,
SLA policy and the remediation management view."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select

from ... import audit
from ...auth.deps import actor_of, require, resolve_tenant_filter, tenant_for_write, tx
from ...auth.sessions import AuthContext
from ...models import Tenant, User
from ...models.asm import Asset, Evidence, Finding, TenantRemediationSettings, Validation
from ...permissions import P
from ...scanning.findings_engine import ACTIVE
from ...revalidation import engine
from ...revalidation.registry import VALIDATORS
from ...revalidation.sla import SlaPolicy, policy_for

router = APIRouter(prefix="/api/v1", tags=["validation"])
BULK_LIMIT = 200


def validation_public(v: Validation, finding: Finding | None = None, requester: str | None = None) -> dict:
    return {
        "id": str(v.id), "number": v.number, "ref": f"V-{v.number:06d}", "finding_id": str(v.finding_id),
        "finding": {"ref": f"F-{finding.number:06d}", "title": finding.title, "severity": finding.severity,
                    "location": finding.location} if finding else None,
        "batch_id": str(v.batch_id) if v.batch_id else None, "trigger": v.trigger, "validator": v.validator,
        "validator_description": VALIDATORS[v.validator].description if v.validator in VALIDATORS else None,
        "status": v.status, "previous_status": v.previous_status, "resulting_status": v.resulting_status, "detail": v.detail,
        "comparison": v.comparison, "requested_by": requester,
        "before_evidence_id": str(v.before_evidence_id) if v.before_evidence_id else None,
        "after_evidence_id": str(v.after_evidence_id) if v.after_evidence_id else None,
        "created_at": v.created_at.isoformat(), "started_at": v.started_at.isoformat() if v.started_at else None,
        "finished_at": v.finished_at.isoformat() if v.finished_at else None,
    }


def _not_found() -> HTTPException:
    return HTTPException(404, detail={"code": "not_found", "message": "Finding not found."})


# ------------------------------------------------------------------ revalidation
@router.post("/findings/{finding_id}/revalidate", status_code=202)
def revalidate(finding_id: uuid.UUID, request: Request, ctx: AuthContext = Depends(require(P.FINDINGS_REVALIDATE))) -> dict:
    with tx(ctx) as db:
        f = db.get(Finding, finding_id, with_for_update=True)
        if f is None:
            raise _not_found()
        try:
            v = engine.enqueue(db, f, trigger="manual", requested_by=ctx.user_id)
        except engine.NotRevalidatable as exc:
            raise HTTPException(409, detail={"code": "not_revalidatable", "message": str(exc)}) from exc
        audit.record(db, actor_of(ctx, request), "finding.revalidation_requested", tenant_id=f.tenant_id,
                     target_type="finding", target_id=f.id, metadata={"validator": v.validator, "validation": v.number})
        return validation_public(v, f)


class BulkIn(BaseModel):
    finding_ids: list[uuid.UUID] = Field(min_length=1, max_length=BULK_LIMIT)


@router.post("/findings/revalidate", status_code=202)
def revalidate_bulk(body: BulkIn, request: Request, ctx: AuthContext = Depends(require(P.FINDINGS_REVALIDATE))) -> dict:
    batch = uuid.uuid4()
    queued, skipped = 0, []
    with tx(ctx) as db:
        rows = db.scalars(select(Finding).where(Finding.id.in_(body.finding_ids)).with_for_update()).all()
        tenants = {f.tenant_id for f in rows}
        if len(tenants) > 1:
            raise HTTPException(422, detail={"code": "multiple_tenants", "message": "Bulk revalidation works within one organization."})
        for f in rows:
            try:
                engine.enqueue(db, f, trigger="bulk", requested_by=ctx.user_id, batch_id=batch)
                queued += 1
            except engine.NotRevalidatable as exc:
                skipped.append({"ref": f"F-{f.number:06d}", "reason": str(exc)})
        missing = len(set(body.finding_ids)) - len(rows)
        if rows:
            audit.record(db, actor_of(ctx, request), "finding.bulk_revalidation_requested", tenant_id=rows[0].tenant_id,
                         target_type="validation_batch", target_id=batch, metadata={"queued": queued, "skipped": len(skipped)})
    return {"batch_id": str(batch), "queued": queued, "skipped": skipped, "not_found": missing}


@router.get("/findings/{finding_id}/validations")
def finding_validations(finding_id: uuid.UUID, ctx: AuthContext = Depends(require(P.FINDINGS_READ))) -> dict:
    with tx(ctx) as db:
        f = db.get(Finding, finding_id)
        if f is None:
            raise _not_found()
        rows = db.execute(select(Validation, User.email).outerjoin(User, User.id == Validation.requested_by)
                          .where(Validation.finding_id == f.id).order_by(Validation.created_at.desc()).limit(50)).all()
        ev_ids = {x for v, _ in rows for x in (v.before_evidence_id, v.after_evidence_id) if x}
        evidence = {e.id: e for e in db.scalars(select(Evidence).where(Evidence.id.in_(ev_ids))).all()} if ev_ids else {}

        def ev(i):
            e = evidence.get(i)
            return {"id": str(e.id), "captured_at": e.captured_at.isoformat(), "outcome": e.outcome, "kind": e.kind,
                    "data": e.data, "sha256": e.sha256} if e else None
        return {"items": [{**validation_public(v, None, email), "before": ev(v.before_evidence_id), "after": ev(v.after_evidence_id)}
                          for v, email in rows]}


@router.get("/validations")
def list_validations(request: Request, tenant_id: uuid.UUID | None = None, batch_id: uuid.UUID | None = None,
                     status: str | None = Query(default=None, max_length=80), limit: int = Query(default=50, ge=1, le=200),
                     ctx: AuthContext = Depends(require(P.FINDINGS_READ))) -> dict:
    tf = resolve_tenant_filter(ctx, tenant_id, request)
    with tx(ctx) as db:
        stmt = select(Validation, Finding, User.email).join(Finding, Finding.id == Validation.finding_id) \
            .outerjoin(User, User.id == Validation.requested_by)
        if tf:
            stmt = stmt.where(Validation.tenant_id == tf)
        if batch_id:
            stmt = stmt.where(Validation.batch_id == batch_id)
        if status:
            stmt = stmt.where(Validation.status.in_(status.split(",")))
        rows = db.execute(stmt.order_by(Validation.created_at.desc()).limit(limit)).all()
        counts = dict(db.execute(select(Validation.status, func.count()).where(*( [Validation.tenant_id == tf] if tf else []))
                                 .group_by(Validation.status)).all())
        return {"items": [validation_public(v, f, e) for v, f, e in rows], "counts": counts}


@router.get("/validators")
def list_validators(ctx: AuthContext = Depends(require(P.FINDINGS_READ))) -> dict:  # noqa: ARG001
    from ...scanning.rules import RULES

    used: dict[str, list[str]] = {}
    for r in RULES.values():
        used.setdefault(r.validator, []).append(r.id)
    used.setdefault("cve.version", []).append("cve")
    used.setdefault("nuclei.template", []).append("nuclei.*")
    return {"items": [{"key": k, "description": v.description, "active": v.active, "rules": sorted(used.get(k, []))}
                      for k, v in sorted(VALIDATORS.items())]}


# ------------------------------------------------------------------ ownership
class OwnerIn(BaseModel):
    owner_user_id: uuid.UUID | None = None
    owner_team: str | None = Field(default=None, max_length=120)
    due_at: datetime | None = None


@router.patch("/findings/{finding_id}/owner")
def set_owner(finding_id: uuid.UUID, body: OwnerIn, request: Request, ctx: AuthContext = Depends(require(P.FINDINGS_MANAGE))) -> dict:
    with tx(ctx) as db:
        f = db.get(Finding, finding_id, with_for_update=True)
        if f is None:
            raise _not_found()
        if body.owner_user_id is not None:
            u = db.get(User, body.owner_user_id)
            if u is None or u.tenant_id != f.tenant_id or u.status != "active":
                raise HTTPException(422, detail={"code": "invalid_owner", "message": "The owner must be an active user of this organization."})
        before = {"owner_user_id": str(f.owner_user_id) if f.owner_user_id else None, "owner_team": f.owner_team,
                  "due_at": f.due_at.isoformat() if f.due_at else None}
        f.owner_user_id = body.owner_user_id
        f.owner_team = (body.owner_team or "").strip() or None
        if "due_at" in body.model_fields_set:
            f.due_at = body.due_at
        after = {"owner_user_id": str(f.owner_user_id) if f.owner_user_id else None, "owner_team": f.owner_team,
                 "due_at": f.due_at.isoformat() if f.due_at else None}
        from ...models.asm import FindingEvent
        db.add(FindingEvent(tenant_id=f.tenant_id, finding_id=f.id, actor_user_id=ctx.user_id, kind="owner_changed",
                            note=f"Owner: {after['owner_team'] or '—'} / due {after['due_at'] or '—'}"))
        audit.record(db, actor_of(ctx, request), "finding.owner_changed", tenant_id=f.tenant_id, target_type="finding",
                     target_id=f.id, before=before, after=after)
        return after


# ------------------------------------------------------------------ SLA policy
def sla_public(p: SlaPolicy, tid: uuid.UUID) -> dict:
    return {"tenant_id": str(tid), "sla_critical_days": p.critical, "sla_high_days": p.high, "sla_medium_days": p.medium,
            "sla_low_days": p.low, "kev_days": p.kev, "regression_check_days": p.regression_check_days}


class SlaIn(BaseModel):
    sla_critical_days: int = Field(ge=1, le=365)
    sla_high_days: int = Field(ge=1, le=365)
    sla_medium_days: int = Field(ge=1, le=730)
    sla_low_days: int = Field(ge=1, le=730)
    kev_days: int = Field(ge=1, le=365)
    regression_check_days: int = Field(ge=0, le=90)
    recalculate_open: bool = False


@router.get("/remediation-settings")
def get_sla(request: Request, tenant_id: uuid.UUID | None = None, ctx: AuthContext = Depends(require(P.FINDINGS_READ))) -> dict:
    tid = tenant_for_write(ctx, tenant_id, request)
    with tx(ctx) as db:
        return sla_public(policy_for(db, tid), tid)


@router.put("/remediation-settings")
def put_sla(body: SlaIn, request: Request, tenant_id: uuid.UUID | None = None,
            ctx: AuthContext = Depends(require(P.FINDINGS_MANAGE))) -> dict:
    tid = tenant_for_write(ctx, tenant_id, request)
    with tx(ctx) as db:
        if db.get(Tenant, tid) is None:
            raise HTTPException(404, detail={"code": "not_found", "message": "Organization not found."})
        row = db.get(TenantRemediationSettings, tid, with_for_update=True)
        before = sla_public(SlaPolicy.of(row), tid)
        if row is None:
            row = TenantRemediationSettings(tenant_id=tid)
            db.add(row)
        data = body.model_dump()
        recalc = data.pop("recalculate_open")
        for k, v in data.items():
            setattr(row, k, v)
        row.updated_by = ctx.user_id
        db.flush()
        policy = SlaPolicy.of(row)
        updated = 0
        if recalc:
            for f in db.scalars(select(Finding).where(Finding.tenant_id == tid, Finding.status.in_(ACTIVE))).all():
                f.due_at = policy.due(f.severity, f.first_seen, kev=bool((f.details or {}).get("kev")))
                updated += 1
        after = sla_public(policy, tid)
        audit.record(db, actor_of(ctx, request), "remediation.settings_updated", tenant_id=tid, target_type="remediation_settings",
                     target_id=tid, before=before, after=after, metadata={"recalculated_findings": updated})
        return {**after, "recalculated_findings": updated}


# ------------------------------------------------------------------ remediation management
def sla_state(f: Finding, now: datetime) -> str | None:
    if f.status not in ACTIVE or f.due_at is None:
        return None
    days = (f.due_at - now).total_seconds() / 86400
    return "overdue" if days < 0 else "due_soon" if days <= 7 else "on_track"


@router.get("/remediation")
def remediation(request: Request, tenant_id: uuid.UUID | None = None,
                view: Literal["all", "overdue", "due_soon", "unassigned", "mine", "unable_to_verify", "pending_validation"] = "all",
                limit: int = Query(default=100, ge=1, le=200), ctx: AuthContext = Depends(require(P.FINDINGS_READ))) -> dict:
    tf = resolve_tenant_filter(ctx, tenant_id, request)
    now = datetime.now(timezone.utc)
    with tx(ctx) as db:
        w = [Finding.status.in_(ACTIVE)] + ([Finding.tenant_id == tf] if tf else [])
        soon = now.replace(microsecond=0)
        from datetime import timedelta
        stats = {
            "open": db.scalar(select(func.count()).select_from(Finding).where(*w)) or 0,
            "overdue": db.scalar(select(func.count()).select_from(Finding).where(*w, Finding.due_at < now)) or 0,
            "due_soon": db.scalar(select(func.count()).select_from(Finding).where(*w, Finding.due_at >= now, Finding.due_at <= soon + timedelta(days=7))) or 0,
            "unassigned": db.scalar(select(func.count()).select_from(Finding).where(*w, Finding.owner_user_id.is_(None), Finding.owner_team.is_(None))) or 0,
            "pending_validation": db.scalar(select(func.count()).select_from(Finding).where(*w, Finding.status == "pending_validation")) or 0,
            "unable_to_verify": db.scalar(select(func.count()).select_from(Finding).where(*w, Finding.status == "unable_to_verify")) or 0,
        }
        r30 = [Finding.status == "resolved", Finding.resolved_at >= now - timedelta(days=30)] + ([Finding.tenant_id == tf] if tf else [])
        resolved = db.scalars(select(Finding).where(*r30)).all()
        stats["resolved_30d"] = len(resolved)
        stats["resolved_within_sla_30d"] = sum(1 for f in resolved if f.due_at is None or f.resolved_at <= f.due_at)
        mttr = [(f.resolved_at - f.first_seen).total_seconds() / 86400 for f in resolved if f.resolved_at]
        stats["mttr_days_30d"] = round(sum(mttr) / len(mttr), 1) if mttr else None
        vw = list(w)
        if view == "overdue":
            vw.append(Finding.due_at < now)
        elif view == "due_soon":
            vw += [Finding.due_at >= now, Finding.due_at <= now + timedelta(days=7)]
        elif view == "unassigned":
            vw += [Finding.owner_user_id.is_(None), Finding.owner_team.is_(None)]
        elif view == "mine":
            vw.append(Finding.owner_user_id == ctx.user_id)
        elif view in ("unable_to_verify", "pending_validation"):
            vw.append(Finding.status == view)
        rows = db.execute(select(Finding, Asset, User.email, User.full_name).outerjoin(Asset, Asset.id == Finding.asset_id)
                          .outerjoin(User, User.id == Finding.owner_user_id).where(*vw)
                          .order_by(Finding.due_at.asc().nullslast(), func.coalesce(Finding.priority, Finding.risk_score).desc())
                          .limit(limit)).all()
        items = [{
            "id": str(f.id), "ref": f"F-{f.number:06d}", "title": f.title, "severity": f.severity, "status": f.status,
            "priority": f.priority, "risk_score": f.risk_score, "location": f.location,
            "asset": {"id": str(a.id), "kind": a.kind, "value": a.value} if a else None,
            "owner": {"id": str(f.owner_user_id), "email": email, "name": name} if f.owner_user_id else None,
            "owner_team": f.owner_team, "due_at": f.due_at.isoformat() if f.due_at else None, "sla_state": sla_state(f, now),
            "first_seen": f.first_seen.isoformat(), "last_validated_at": f.last_validated_at.isoformat() if f.last_validated_at else None,
            "status_reason": f.status_reason,
        } for f, a, email, name in rows]
        return {"stats": stats, "items": items}


@router.get("/remediation/assignees")
def assignees(request: Request, tenant_id: uuid.UUID | None = None, ctx: AuthContext = Depends(require(P.FINDINGS_READ))) -> dict:
    tid = tenant_for_write(ctx, tenant_id, request)
    with tx(ctx) as db:
        users = db.scalars(select(User).where(User.tenant_id == tid, User.status == "active").order_by(User.full_name)).all()
        teams = db.scalars(select(Finding.owner_team).where(Finding.tenant_id == tid, Finding.owner_team.is_not(None)).distinct()).all()
        return {"users": [{"id": str(u.id), "name": u.full_name, "email": u.email} for u in users], "teams": sorted(teams)}
