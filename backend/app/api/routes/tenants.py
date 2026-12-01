"""Tenant (organization) administration - Superadmin only."""
from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError

from ... import audit
from ...auth.deps import actor_of, require, require_recent_reauth, tx
from ...auth.sessions import AuthContext, utcnow
from ...models import AuthSession, Tenant, User
from ...permissions import P

router = APIRouter(prefix="/api/v1/tenants", tags=["tenants"])

SLUG = r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$"
NOT_FOUND = {"code": "not_found", "message": "Organization not found."}


class TenantIn(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    slug: str = Field(pattern=SLUG, max_length=63)
    industry: str | None = Field(default=None, max_length=100)
    country: str | None = Field(default=None, pattern=r"^[A-Z]{2}$")
    timezone: str = Field(default="UTC", max_length=64)


class TenantPatch(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=200)
    industry: str | None = Field(default=None, max_length=100)
    country: str | None = Field(default=None, pattern=r"^[A-Z]{2}$")
    timezone: str | None = Field(default=None, max_length=64)


class DeleteConfirm(BaseModel):
    confirm_slug: str


def tenant_public(t: Tenant, users: int | None = None) -> dict:
    return {
        "id": str(t.id), "name": t.name, "slug": t.slug, "industry": t.industry, "country": t.country,
        "timezone": t.timezone, "status": t.status, "created_at": t.created_at.isoformat() if t.created_at else None,
        "user_count": users,
    }


def _snap(t: Tenant) -> dict:
    return {"name": t.name, "industry": t.industry, "country": t.country, "timezone": t.timezone, "status": t.status}


@router.get("")
def list_tenants(
    q: str | None = Query(default=None, max_length=100),
    status: str | None = Query(default=None, pattern="^(active|suspended)$"),
    ctx: AuthContext = Depends(require(P.TENANTS_MANAGE)),
) -> dict:
    with tx(ctx) as db:
        counts = select(User.tenant_id, func.count().label("n")).group_by(User.tenant_id).subquery()
        stmt = select(Tenant, func.coalesce(counts.c.n, 0)).outerjoin(counts, counts.c.tenant_id == Tenant.id)
        if q:
            stmt = stmt.where(func.lower(Tenant.name).like(f"%{q.lower()}%") | Tenant.slug.like(f"%{q.lower()}%"))
        if status:
            stmt = stmt.where(Tenant.status == status)
        rows = db.execute(stmt.order_by(Tenant.name)).all()
        return {"items": [tenant_public(t, n) for t, n in rows], "total": len(rows)}


@router.post("", status_code=201)
def create_tenant(body: TenantIn, request: Request, ctx: AuthContext = Depends(require(P.TENANTS_MANAGE))) -> dict:
    with tx(ctx) as db:
        t = Tenant(name=body.name.strip(), slug=body.slug, industry=body.industry, country=body.country,
                   timezone=body.timezone, status="active", created_by=ctx.user_id)
        db.add(t)
        try:
            db.flush()
        except IntegrityError as exc:
            raise HTTPException(409, detail={"code": "slug_taken", "message": "That identifier is already in use."}) from exc
        audit.record(db, actor_of(ctx, request), "tenant.created", tenant_id=t.id, target_type="tenant", target_id=t.id,
                     after={"slug": t.slug, **_snap(t)})
        return tenant_public(t, 0)


@router.get("/{tenant_id}")
def get_tenant(tenant_id: uuid.UUID, request: Request, ctx: AuthContext = Depends(require(P.TENANTS_MANAGE))) -> dict:
    with tx(ctx) as db:
        t = db.get(Tenant, tenant_id)
        if t is None:
            raise HTTPException(404, detail=NOT_FOUND)
        n = db.scalar(select(func.count()).select_from(User).where(User.tenant_id == t.id))
        audit.record(db, actor_of(ctx, request), "platform.cross_tenant_access", tenant_id=t.id, target_type="tenant", target_id=t.id)
        return tenant_public(t, n)


@router.patch("/{tenant_id}")
def update_tenant(tenant_id: uuid.UUID, body: TenantPatch, request: Request, ctx: AuthContext = Depends(require(P.TENANTS_MANAGE))) -> dict:
    with tx(ctx) as db:
        t = db.get(Tenant, tenant_id, with_for_update=True)
        if t is None:
            raise HTTPException(404, detail=NOT_FOUND)
        before = _snap(t)
        for field, value in body.model_dump(exclude_unset=True).items():
            setattr(t, field, value.strip() if isinstance(value, str) else value)
        if _snap(t) != before:
            audit.record(db, actor_of(ctx, request), "tenant.updated", tenant_id=t.id, target_type="tenant", target_id=t.id,
                         before=before, after=_snap(t))
        return tenant_public(t)


def _set_status(tenant_id: uuid.UUID, status: str, request: Request, ctx: AuthContext) -> dict:
    with tx(ctx) as db:
        t = db.get(Tenant, tenant_id, with_for_update=True)
        if t is None:
            raise HTTPException(404, detail=NOT_FOUND)
        if t.status == status:
            raise HTTPException(409, detail={"code": "invalid_state", "message": f"Organization is already {status}."})
        before = _snap(t)
        t.status = status
        revoked = 0
        if status == "suspended":
            ids = select(User.id).where(User.tenant_id == t.id)
            revoked = db.execute(
                update(AuthSession).where(AuthSession.user_id.in_(ids), AuthSession.revoked_at.is_(None))
                .values(revoked_at=utcnow(), revoke_reason="tenant_suspended")
            ).rowcount or 0
        audit.record(db, actor_of(ctx, request), f"tenant.{'suspended' if status == 'suspended' else 'reactivated'}",
                     tenant_id=t.id, target_type="tenant", target_id=t.id, before=before, after=_snap(t),
                     metadata={"sessions_revoked": revoked})
        return tenant_public(t)


@router.post("/{tenant_id}/suspend")
def suspend_tenant(tenant_id: uuid.UUID, request: Request, ctx: AuthContext = Depends(require(P.TENANTS_MANAGE))) -> dict:
    require_recent_reauth(ctx)
    return _set_status(tenant_id, "suspended", request, ctx)


@router.post("/{tenant_id}/reactivate")
def reactivate_tenant(tenant_id: uuid.UUID, request: Request, ctx: AuthContext = Depends(require(P.TENANTS_MANAGE))) -> dict:
    return _set_status(tenant_id, "active", request, ctx)


@router.delete("/{tenant_id}")
def delete_tenant(tenant_id: uuid.UUID, body: DeleteConfirm, request: Request, ctx: AuthContext = Depends(require(P.TENANTS_MANAGE))) -> dict:
    require_recent_reauth(ctx)
    with tx(ctx) as db:
        t = db.get(Tenant, tenant_id, with_for_update=True)
        if t is None:
            raise HTTPException(404, detail=NOT_FOUND)
        if body.confirm_slug != t.slug:
            raise HTTPException(422, detail={"code": "confirmation_mismatch", "message": "Type the organization identifier to confirm."})
        users = db.scalar(select(func.count()).select_from(User).where(User.tenant_id == t.id))
        snap = {"slug": t.slug, **_snap(t), "user_count": users}
        # Stop in-flight work first: the scanner polls cancel_requested (and treats a vanished scan
        # row as cancelled), so running engines are killed instead of probing a deleted organization.
        from ...models.asm import Scan

        db.execute(update(Scan).where(Scan.tenant_id == t.id, Scan.status.in_(("queued", "running"))).values(cancel_requested=True))
        db.flush()
        db.delete(t)
        # Audit rows keep tenant_id (no FK) so the tenant's history survives its deletion.
        audit.record(db, actor_of(ctx, request), "tenant.deleted", tenant_id=tenant_id, target_type="tenant",
                     target_id=tenant_id, before=snap)
    return {"status": "deleted"}
