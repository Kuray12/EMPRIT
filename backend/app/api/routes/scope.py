"""Scope & asset authorisation. Only verified targets can be scanned (enforced again by the worker)."""
from __future__ import annotations

import secrets
import uuid
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from ... import audit
from ... import ratelimit as rl
from ...auth.deps import actor_of, require, resolve_tenant_filter, tenant_for_write, tx
from ...auth.sessions import AuthContext, utcnow
from ...models import Tenant
from ...models.asm import ScopeExclusion, ScopeTarget
from ...permissions import P, has_permission
from ...scanning import verification
from ...scanning.checks import SystemDns
from ...scanning.scope import ScopeError, normalise_exclusion, normalise_target

router = APIRouter(prefix="/api/v1/scope", tags=["scope"])
NOT_FOUND = {"code": "not_found", "message": "Scope target not found."}


class TargetIn(BaseModel):
    kind: Literal["domain", "ip", "cidr"]
    value: str = Field(min_length=1, max_length=255)
    include_subdomains: bool = True
    notes: str | None = Field(default=None, max_length=1000)
    tenant_id: uuid.UUID | None = None


class VerifyIn(BaseModel):
    method: Literal["dns_txt", "http_file"]


class AttestIn(BaseModel):
    note: str = Field(min_length=20, max_length=2000)


class ExclusionIn(BaseModel):
    value: str = Field(min_length=1, max_length=255)
    reason: str | None = Field(default=None, max_length=1000)
    tenant_id: uuid.UUID | None = None


def target_public(t: ScopeTarget, tenant_name: str | None = None, *, with_token: bool = True) -> dict:
    out = {
        "id": str(t.id), "tenant_id": str(t.tenant_id), "tenant_name": tenant_name, "kind": t.kind, "value": t.value,
        "include_subdomains": t.include_subdomains, "status": t.status, "verification_method": t.verification_method,
        "verified_at": t.verified_at.isoformat() if t.verified_at else None, "attestation_note": t.attestation_note,
        "notes": t.notes, "created_at": t.created_at.isoformat() if t.created_at else None,
    }
    if with_token and t.status == "pending_verification":
        out["verification"] = verification.instructions(t.kind, t.value, t.verification_token)
    return out


def _snap(t: ScopeTarget) -> dict:
    return {"kind": t.kind, "value": t.value, "status": t.status, "include_subdomains": t.include_subdomains,
            "verification_method": t.verification_method}


@router.get("")
def list_scope(request: Request, tenant_id: uuid.UUID | None = None, ctx: AuthContext = Depends(require(P.ASSETS_READ))) -> dict:
    tf = resolve_tenant_filter(ctx, tenant_id, request)
    with tx(ctx) as db:
        q = select(ScopeTarget, Tenant.name).join(Tenant, Tenant.id == ScopeTarget.tenant_id)
        e = select(ScopeExclusion)
        if tf:
            q, e = q.where(ScopeTarget.tenant_id == tf), e.where(ScopeExclusion.tenant_id == tf)
        targets = db.execute(q.order_by(ScopeTarget.created_at.desc())).all()
        excl = db.scalars(e.order_by(ScopeExclusion.created_at.desc())).all()
        can_manage = has_permission(ctx.role, P.SCOPE_MANAGE)
        return {
            "targets": [target_public(t, n, with_token=can_manage) for t, n in targets],
            "exclusions": [{"id": str(x.id), "tenant_id": str(x.tenant_id), "value": x.value, "reason": x.reason,
                            "created_at": x.created_at.isoformat()} for x in excl],
        }


@router.post("/targets", status_code=201)
def add_target(body: TargetIn, request: Request, ctx: AuthContext = Depends(require(P.SCOPE_MANAGE))) -> dict:
    tenant_id = tenant_for_write(ctx, body.tenant_id, request)
    try:
        value = normalise_target(body.kind, body.value)
    except ScopeError as exc:
        raise HTTPException(422, detail={"code": "invalid_target", "message": str(exc)}) from exc
    with tx(ctx) as db:
        if db.get(Tenant, tenant_id) is None:
            raise HTTPException(404, detail={"code": "not_found", "message": "Organization not found."})
        t = ScopeTarget(tenant_id=tenant_id, kind=body.kind, value=value,
                        include_subdomains=body.include_subdomains if body.kind == "domain" else False,
                        status="pending_verification", verification_token=secrets.token_hex(16),
                        notes=body.notes, created_by=ctx.user_id)
        db.add(t)
        try:
            db.flush()
        except IntegrityError as exc:
            raise HTTPException(409, detail={"code": "duplicate", "message": "This target is already in scope."}) from exc
        audit.record(db, actor_of(ctx, request), "scope.target_added", tenant_id=tenant_id, target_type="scope_target",
                     target_id=t.id, after=_snap(t))
        return target_public(t)


def _load(db, target_id: uuid.UUID) -> ScopeTarget:
    t = db.get(ScopeTarget, target_id, with_for_update=True)
    if t is None:
        raise HTTPException(404, detail=NOT_FOUND)
    return t


@router.post("/targets/{target_id}/verify")
def verify_target(target_id: uuid.UUID, body: VerifyIn, request: Request, ctx: AuthContext = Depends(require(P.SCOPE_MANAGE))) -> dict:
    rl.enforce(f"scope-verify:{ctx.user_id}", 20, 600)
    with tx(ctx) as db:
        t = _load(db, target_id)
        kind, value, token, status = t.kind, t.value, t.verification_token, t.status
    if status == "verified":
        raise HTTPException(409, detail={"code": "already_verified", "message": "Target is already verified."})
    if body.method == "dns_txt":
        if kind != "domain":
            raise HTTPException(422, detail={"code": "invalid_method", "message": "DNS verification applies to domains only."})
        ok, message = verification.verify_dns_txt(value, token, SystemDns())
    else:
        if kind == "cidr":
            raise HTTPException(422, detail={"code": "invalid_method", "message": "Ranges are verified by attestation."})
        ok, message = verification.verify_http_file(value, token)
    with tx(ctx) as db:
        t = _load(db, target_id)
        before = _snap(t)
        if ok:
            t.status, t.verification_method, t.verified_at, t.verified_by = "verified", body.method, utcnow(), ctx.user_id
        audit.record(db, actor_of(ctx, request), "scope.target_verified" if ok else "scope.verification_failed",
                     tenant_id=t.tenant_id, target_type="scope_target", target_id=t.id, result="success" if ok else "failure",
                     before=before, after=_snap(t), metadata={"method": body.method, "detail": message})
        return {"verified": ok, "message": message, "target": target_public(t)}


@router.post("/targets/{target_id}/attest")
def attest_target(target_id: uuid.UUID, body: AttestIn, request: Request, ctx: AuthContext = Depends(require(P.TENANTS_MANAGE))) -> dict:
    """Superadmin-only authorisation for assets that cannot be verified technically (IP ranges,
    third-party hosting). The note must reference the written authorisation (contract, LoA)."""
    with tx(ctx) as db:
        t = _load(db, target_id)
        before = _snap(t)
        t.status, t.verification_method, t.verified_at, t.verified_by = "verified", "attestation", utcnow(), ctx.user_id
        t.attestation_note = body.note.strip()
        audit.record(db, actor_of(ctx, request), "scope.target_attested", tenant_id=t.tenant_id, target_type="scope_target",
                     target_id=t.id, before=before, after=_snap(t), metadata={"attestation_note": t.attestation_note})
        return target_public(t)


@router.post("/targets/{target_id}/revoke")
def revoke_target(target_id: uuid.UUID, request: Request, ctx: AuthContext = Depends(require(P.SCOPE_MANAGE))) -> dict:
    with tx(ctx) as db:
        t = _load(db, target_id)
        before = _snap(t)
        t.status = "revoked"
        audit.record(db, actor_of(ctx, request), "scope.target_revoked", tenant_id=t.tenant_id, target_type="scope_target",
                     target_id=t.id, before=before, after=_snap(t))
        return target_public(t)


@router.delete("/targets/{target_id}")
def delete_target(target_id: uuid.UUID, request: Request, ctx: AuthContext = Depends(require(P.SCOPE_MANAGE))) -> dict:
    with tx(ctx) as db:
        t = _load(db, target_id)
        snap, tenant_id = _snap(t), t.tenant_id
        db.delete(t)
        audit.record(db, actor_of(ctx, request), "scope.target_deleted", tenant_id=tenant_id, target_type="scope_target",
                     target_id=target_id, before=snap)
    return {"status": "deleted"}


@router.post("/exclusions", status_code=201)
def add_exclusion(body: ExclusionIn, request: Request, ctx: AuthContext = Depends(require(P.SCOPE_MANAGE))) -> dict:
    tenant_id = tenant_for_write(ctx, body.tenant_id, request)
    try:
        value = normalise_exclusion(body.value)
    except ScopeError as exc:
        raise HTTPException(422, detail={"code": "invalid_exclusion", "message": str(exc)}) from exc
    with tx(ctx) as db:
        x = ScopeExclusion(tenant_id=tenant_id, value=value, reason=body.reason, created_by=ctx.user_id)
        db.add(x)
        try:
            db.flush()
        except IntegrityError as exc:
            raise HTTPException(409, detail={"code": "duplicate", "message": "Exclusion already exists."}) from exc
        audit.record(db, actor_of(ctx, request), "scope.exclusion_added", tenant_id=tenant_id, target_type="scope_exclusion",
                     target_id=x.id, after={"value": value, "reason": body.reason})
        return {"id": str(x.id), "value": value, "reason": x.reason}


@router.delete("/exclusions/{exclusion_id}")
def delete_exclusion(exclusion_id: uuid.UUID, request: Request, ctx: AuthContext = Depends(require(P.SCOPE_MANAGE))) -> dict:
    with tx(ctx) as db:
        x = db.get(ScopeExclusion, exclusion_id)
        if x is None:
            raise HTTPException(404, detail={"code": "not_found", "message": "Exclusion not found."})
        snap, tenant_id = {"value": x.value, "reason": x.reason}, x.tenant_id
        db.delete(x)
        audit.record(db, actor_of(ctx, request), "scope.exclusion_removed", tenant_id=tenant_id, target_type="scope_exclusion",
                     target_id=exclusion_id, before=snap)
    return {"status": "deleted"}
