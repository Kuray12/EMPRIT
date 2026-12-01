"""User management. Company Administrators manage their own tenant (enforced by RLS and by the
handlers); Superadmins manage any tenant, and every such access is audited as cross-tenant."""
from __future__ import annotations

import uuid
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError

from ... import audit, branding, emailer
from ...auth import accounts
from ...auth.deps import actor_of, require, require_recent_reauth, resolve_tenant_filter, tx
from ...auth.sessions import AuthContext, revoke_user_sessions
from ...config import get_settings
from ...models import Tenant, User
from ...permissions import P
from ...validation import Email

router = APIRouter(prefix="/api/v1/users", tags=["users"])

RoleName = Literal["superadmin", "company_admin", "security_analyst"]
NOT_FOUND = {"code": "not_found", "message": "User not found."}


class UserCreateIn(BaseModel):
    email: Email
    full_name: str = Field(min_length=1, max_length=200)
    role: RoleName
    tenant_id: uuid.UUID | None = None


class UserUpdateIn(BaseModel):
    full_name: str | None = Field(default=None, min_length=1, max_length=200)
    role: RoleName | None = None


def _load(db, user_id: uuid.UUID) -> tuple[User, Tenant | None]:
    user = db.get(User, user_id, with_for_update=True)  # RLS hides other tenants -> None
    if user is None:
        raise HTTPException(404, detail=NOT_FOUND)
    tenant = db.get(Tenant, user.tenant_id) if user.tenant_id else None
    return user, tenant


def _guard_not_self(ctx: AuthContext, user: User, what: str) -> None:
    if user.id == ctx.user_id:
        raise HTTPException(400, detail={"code": "self_action", "message": f"You cannot {what} your own account."})


def _guard_last_admin(db, user: User, *, losing_admin: bool) -> None:
    """Never leave a tenant without an active Company Administrator, or the platform without an
    active Superadmin."""
    if not losing_admin or user.status != "active":
        return
    if user.role == "superadmin":
        stmt = select(func.count()).select_from(User).where(User.role == "superadmin", User.status == "active", User.id != user.id)
    elif user.role == "company_admin":
        stmt = select(func.count()).select_from(User).where(
            User.tenant_id == user.tenant_id, User.role == "company_admin", User.status == "active", User.id != user.id)
    else:
        return
    if not db.scalar(stmt):
        raise HTTPException(409, detail={"code": "last_admin", "message": "This is the last active administrator; assign another first."})


def _snapshot(u: User) -> dict:
    return {"full_name": u.full_name, "role": u.role, "status": u.status, "mfa_enrolled": u.mfa_enrolled}


def _deliver(purpose: str, user: User, org: str | None, raw: str, expires) -> dict:
    s = get_settings()
    url = accounts.token_url(purpose, raw)
    if purpose == "activation":
        sent = emailer.send(user.email, f"Your {branding.product_name()} account invitation",
                            emailer.invitation_body(user.full_name, org, url, s.activation_ttl_hours))
    else:
        sent = emailer.send(user.email, f"{branding.product_name()} password reset",
                            emailer.reset_body(user.full_name, url, s.password_reset_ttl_minutes))
    # Without working SMTP the link is returned once to the administrator over this
    # authenticated response. It is not stored or logged anywhere.
    return {"delivery": "email" if sent else "manual", "url": None if sent else url, "expires_at": expires.isoformat()}


@router.get("")
def list_users(
    request: Request,
    tenant_id: uuid.UUID | None = None,
    q: str | None = Query(default=None, max_length=100),
    status: str | None = Query(default=None, pattern="^(pending_activation|active|suspended)$"),
    role: RoleName | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    ctx: AuthContext = Depends(require(P.USERS_READ)),
) -> dict:
    tenant_filter = resolve_tenant_filter(ctx, tenant_id, request)
    with tx(ctx) as db:
        stmt = select(User, Tenant.name).outerjoin(Tenant, Tenant.id == User.tenant_id)
        if tenant_filter is not None:
            stmt = stmt.where(User.tenant_id == tenant_filter)
        if q:
            like = f"%{q.lower()}%"
            stmt = stmt.where(or_(User.email.like(like), func.lower(User.full_name).like(like)))
        if status:
            stmt = stmt.where(User.status == status)
        if role:
            stmt = stmt.where(User.role == role)
        total = db.scalar(select(func.count()).select_from(stmt.subquery()))
        rows = db.execute(stmt.order_by(User.created_at.desc()).limit(limit).offset(offset)).all()
        if ctx.is_superadmin and offset == 0:
            audit.record(db, actor_of(ctx, request), "platform.cross_tenant_access", tenant_id=tenant_filter,
                         target_type="users", metadata={"scope": "tenant" if tenant_filter else "all_tenants"})
        return {"items": [accounts.user_public(u, tn) for u, tn in rows], "total": total, "limit": limit, "offset": offset}


@router.post("", status_code=201)
def create_user(body: UserCreateIn, request: Request, ctx: AuthContext = Depends(require(P.USERS_MANAGE))) -> dict:
    require_recent_reauth(ctx)  # issues an account credential (activation link), like a password reset
    if ctx.is_superadmin:
        if body.role == "superadmin" and ctx.acting_tenant_id is not None:
            raise HTTPException(422, detail={"code": "invalid", "message": "Leave the organization context to create platform administrators."})
        if body.role == "superadmin":
            if body.tenant_id is not None:
                raise HTTPException(422, detail={"code": "invalid", "message": "Superadmins do not belong to a tenant."})
            tenant_id = None
        else:
            if body.tenant_id is None and ctx.acting_tenant_id is None:
                raise HTTPException(422, detail={"code": "invalid", "message": "Select the organization for this user."})
            tenant_id = body.tenant_id or ctx.acting_tenant_id
    else:
        if body.role == "superadmin":
            raise HTTPException(403, detail={"code": "forbidden", "message": "You cannot create platform administrators."})
        tenant_id = resolve_tenant_filter(ctx, body.tenant_id, request)

    email = body.email.lower()
    with tx(ctx) as db:
        tenant = None
        if tenant_id is not None:
            tenant = db.get(Tenant, tenant_id)
            if tenant is None:
                raise HTTPException(404, detail={"code": "not_found", "message": "Organization not found."})
            if tenant.status != "active":
                raise HTTPException(409, detail={"code": "tenant_suspended", "message": "The organization is suspended."})
        # Uniqueness is global; this lookup must see all tenants, so it uses the DB constraint
        # instead of a SELECT that RLS would scope to the caller's tenant.
        user = User(tenant_id=tenant_id, email=email, full_name=body.full_name.strip(), role=body.role,
                    status="pending_activation", created_by=ctx.user_id)
        db.add(user)
        try:
            db.flush()
        except IntegrityError as exc:  # users_email_uq
            raise HTTPException(409, detail={"code": "email_taken", "message": "An account with this email already exists."}) from exc
        raw, expires = accounts.issue_user_token(db, user, "activation", created_by=ctx.user_id)
        audit.record(db, actor_of(ctx, request), "user.created", tenant_id=tenant_id, target_type="user", target_id=user.id,
                     after={"email": email, "full_name": user.full_name, "role": user.role, "status": user.status})
        result = accounts.user_public(user, tenant.name if tenant else None)
    return {"user": result, "activation": _deliver("activation", user, tenant.name if tenant else None, raw, expires)}


@router.get("/{user_id}")
def get_user(user_id: uuid.UUID, request: Request, ctx: AuthContext = Depends(require(P.USERS_READ))) -> dict:
    with tx(ctx) as db:
        user, tenant = _load(db, user_id)
        if ctx.is_superadmin and user.tenant_id:
            audit.record(db, actor_of(ctx, request), "platform.cross_tenant_access", tenant_id=user.tenant_id,
                         target_type="user", target_id=user.id)
        return accounts.user_public(user, tenant.name if tenant else None)


@router.patch("/{user_id}")
def update_user(user_id: uuid.UUID, body: UserUpdateIn, request: Request, ctx: AuthContext = Depends(require(P.USERS_MANAGE))) -> dict:
    with tx(ctx) as db:
        user, tenant = _load(db, user_id)
        before = _snapshot(user)
        if body.role and body.role != user.role:
            _guard_not_self(ctx, user, "change the role of")
            if "superadmin" in (body.role, user.role):
                raise HTTPException(422, detail={"code": "invalid", "message": "Platform and organization roles cannot be interchanged."})
            _guard_last_admin(db, user, losing_admin=user.role == "company_admin")
            user.role = body.role
            revoke_user_sessions(db, user.id, "role_changed")
        if body.full_name:
            user.full_name = body.full_name.strip()
        after = _snapshot(user)
        if after != before:
            action = "user.role_changed" if before["role"] != after["role"] else "user.updated"
            audit.record(db, actor_of(ctx, request), action, tenant_id=user.tenant_id, target_type="user",
                         target_id=user.id, before=before, after=after)
        return accounts.user_public(user, tenant.name if tenant else None)


@router.post("/{user_id}/suspend")
def suspend_user(user_id: uuid.UUID, request: Request, ctx: AuthContext = Depends(require(P.USERS_MANAGE))) -> dict:
    with tx(ctx) as db:
        user, tenant = _load(db, user_id)
        _guard_not_self(ctx, user, "suspend")
        _guard_last_admin(db, user, losing_admin=True)
        before = _snapshot(user)
        user.status = "suspended"
        revoked = revoke_user_sessions(db, user.id, "suspended")
        audit.record(db, actor_of(ctx, request), "user.suspended", tenant_id=user.tenant_id, target_type="user",
                     target_id=user.id, before=before, after=_snapshot(user), metadata={"sessions_revoked": revoked})
        return accounts.user_public(user, tenant.name if tenant else None)


@router.post("/{user_id}/reactivate")
def reactivate_user(user_id: uuid.UUID, request: Request, ctx: AuthContext = Depends(require(P.USERS_MANAGE))) -> dict:
    with tx(ctx) as db:
        user, tenant = _load(db, user_id)
        if user.status != "suspended":
            raise HTTPException(409, detail={"code": "invalid_state", "message": "Only suspended users can be reactivated."})
        before = _snapshot(user)
        user.status = "active" if user.password_hash and user.mfa_enrolled else "pending_activation"
        user.failed_login_count, user.locked_until = 0, None
        audit.record(db, actor_of(ctx, request), "user.reactivated", tenant_id=user.tenant_id, target_type="user",
                     target_id=user.id, before=before, after=_snapshot(user))
        return accounts.user_public(user, tenant.name if tenant else None)


@router.post("/{user_id}/unlock")
def unlock_user(user_id: uuid.UUID, request: Request, ctx: AuthContext = Depends(require(P.USERS_MANAGE))) -> dict:
    with tx(ctx) as db:
        user, tenant = _load(db, user_id)
        user.failed_login_count, user.locked_until = 0, None
        audit.record(db, actor_of(ctx, request), "user.unlocked", tenant_id=user.tenant_id, target_type="user", target_id=user.id)
        return accounts.user_public(user, tenant.name if tenant else None)


@router.post("/{user_id}/resend-invitation")
def resend_invitation(user_id: uuid.UUID, request: Request, ctx: AuthContext = Depends(require(P.USERS_MANAGE))) -> dict:
    require_recent_reauth(ctx)
    with tx(ctx) as db:
        user, tenant = _load(db, user_id)
        if user.status != "pending_activation":
            raise HTTPException(409, detail={"code": "invalid_state", "message": "The user has already activated their account."})
        raw, expires = accounts.issue_user_token(db, user, "activation", created_by=ctx.user_id)
        audit.record(db, actor_of(ctx, request), "user.invitation_reissued", tenant_id=user.tenant_id, target_type="user", target_id=user.id)
    return {"activation": _deliver("activation", user, tenant.name if tenant else None, raw, expires)}


@router.post("/{user_id}/password-reset")
def issue_password_reset(user_id: uuid.UUID, request: Request, ctx: AuthContext = Depends(require(P.USERS_MANAGE))) -> dict:
    require_recent_reauth(ctx)
    with tx(ctx) as db:
        user, tenant = _load(db, user_id)
        _guard_not_self(ctx, user, "issue a reset link for")
        if user.status != "active":
            raise HTTPException(409, detail={"code": "invalid_state", "message": "Only active users can receive a password reset."})
        raw, expires = accounts.issue_user_token(db, user, "password_reset", created_by=ctx.user_id)
        audit.record(db, actor_of(ctx, request), "user.password_reset_issued", tenant_id=user.tenant_id, target_type="user", target_id=user.id)
    return {"reset": _deliver("password_reset", user, tenant.name if tenant else None, raw, expires)}


@router.post("/{user_id}/reset-mfa")
def reset_user_mfa(user_id: uuid.UUID, request: Request, ctx: AuthContext = Depends(require(P.USERS_MANAGE))) -> dict:
    require_recent_reauth(ctx)
    with tx(ctx) as db:
        user, tenant = _load(db, user_id)
        _guard_not_self(ctx, user, "reset MFA for")
        accounts.reset_mfa(db, user)
        revoked = revoke_user_sessions(db, user.id, "mfa_reset")
        audit.record(db, actor_of(ctx, request), "auth.mfa.reset", tenant_id=user.tenant_id, target_type="user",
                     target_id=user.id, metadata={"sessions_revoked": revoked})
        return accounts.user_public(user, tenant.name if tenant else None)


@router.delete("/{user_id}")
def delete_user(user_id: uuid.UUID, request: Request, ctx: AuthContext = Depends(require(P.USERS_MANAGE))) -> dict:
    require_recent_reauth(ctx)
    with tx(ctx) as db:
        user, _ = _load(db, user_id)
        _guard_not_self(ctx, user, "delete")
        _guard_last_admin(db, user, losing_admin=True)
        snapshot = {"email": user.email, **_snapshot(user)}
        tenant_id = user.tenant_id
        db.delete(user)
        audit.record(db, actor_of(ctx, request), "user.deleted", tenant_id=tenant_id, target_type="user",
                     target_id=user_id, before=snapshot)
    return {"status": "deleted"}
