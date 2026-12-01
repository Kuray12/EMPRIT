"""The caller's own organization profile (tenant users only)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request

from ... import audit
from ...auth.deps import actor_of, require, tx
from ...auth.sessions import AuthContext
from ...models import Tenant
from ...permissions import P
from .tenants import TenantPatch, _snap, tenant_public

router = APIRouter(prefix="/api/v1/organization", tags=["organization"])


def _tenant_only(ctx: AuthContext) -> None:
    if ctx.tenant_id is None:
        raise HTTPException(400, detail={"code": "no_tenant", "message": "Platform administrators manage organizations under Organization Management."})


@router.get("")
def get_organization(ctx: AuthContext = Depends(require(P.ORG_READ))) -> dict:
    _tenant_only(ctx)
    with tx(ctx) as db:
        t = db.get(Tenant, ctx.tenant_id)
        if t is None:
            raise HTTPException(404, detail={"code": "not_found", "message": "Organization not found."})
        return tenant_public(t)


@router.patch("")
def update_organization(body: TenantPatch, request: Request, ctx: AuthContext = Depends(require(P.ORG_MANAGE))) -> dict:
    _tenant_only(ctx)
    with tx(ctx) as db:
        t = db.get(Tenant, ctx.tenant_id, with_for_update=True)
        if t is None:
            raise HTTPException(404, detail={"code": "not_found", "message": "Organization not found."})
        before = _snap(t)
        for field, value in body.model_dump(exclude_unset=True).items():
            setattr(t, field, value.strip() if isinstance(value, str) else value)
        if _snap(t) != before:
            audit.record(db, actor_of(ctx, request), "tenant.profile_updated", tenant_id=t.id, target_type="tenant",
                         target_id=t.id, before=before, after=_snap(t))
        return tenant_public(t)
