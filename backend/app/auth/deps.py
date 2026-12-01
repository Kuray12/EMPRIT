"""FastAPI dependencies that turn a request into an authorised security context.

Tenant identity is taken from the server-side session only. Endpoints open their transaction
with ``tx(ctx)``, which binds the database scope to that context."""
from __future__ import annotations

import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import timedelta

from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from .. import audit
from ..config import get_settings
from ..db import scoped_tx
from ..netutil import client_ip, user_agent
from ..permissions import P, has_permission
from .sessions import AuthContext, load_context, utcnow


def api_key_context(request: Request, raw_key: str) -> AuthContext:
    """Authenticate a tenant API key (``Authorization: Bearer emp_...``)."""
    from .. import ratelimit
    from ..db import system_tx
    from ..integrations import apikeys
    from ..models.ops import ApiKey
    from sqlalchemy import select

    prefix = apikeys.parse(raw_key)
    denied = HTTPException(401, detail={"code": "invalid_api_key", "message": "Invalid, expired or revoked API key."})
    if prefix is None or len(raw_key) > 120:
        raise denied
    ratelimit.enforce(f"apikey:{prefix}", get_settings().api_key_rate_per_minute, 60)
    with system_tx() as db:
        key = db.scalar(select(ApiKey).where(ApiKey.prefix == prefix))
        if key is None or not apikeys.matches(raw_key, key.key_hash) or not apikeys.usable(key):
            raise denied
        from ..models import Tenant

        tenant = db.get(Tenant, key.tenant_id)
        if tenant is None or tenant.status != "active":
            # suspension removes every access path of the organization, API keys included
            raise denied
        now = utcnow()
        if key.last_used_at is None or (now - key.last_used_at).total_seconds() > 60:
            key.last_used_at, key.last_used_ip = now, client_ip(request)
        ctx = AuthContext(session_id=key.id, session_state="active", user_id=key.id, email=f"api-key:{key.name}"[:320],
                          full_name=key.name, role="api_key", tenant_id=key.tenant_id, tenant_name=None, reauth_at=None,
                          user_status="active", scopes=frozenset(key.scopes))
    request.state.auth = ctx
    return ctx


def session_context(request: Request) -> AuthContext:
    authz = request.headers.get("authorization", "")
    if authz.startswith("Bearer emp_"):
        return api_key_context(request, authz[7:].strip())
    raw = request.cookies.get(get_settings().session_cookie_name)
    if not raw or len(raw) > 128:
        raise HTTPException(401, detail={"code": "unauthenticated", "message": "Sign in required."})
    ctx = load_context(raw)
    if ctx is None:
        raise HTTPException(401, detail={"code": "unauthenticated", "message": "Session expired or invalid."})
    request.state.auth = ctx
    return ctx


def _promote_dev_bypass(ctx: AuthContext, request: Request) -> AuthContext:
    """DEVELOPMENT ONLY (EMPRIT_DEV_SKIP_MFA): a session waiting for MFA enrolment - e.g. one
    created before the flag was switched on - is promoted to an active session."""
    from dataclasses import replace

    from ..db import system_tx
    from ..models import AuthSession, User

    now = utcnow()
    with system_tx() as db:
        sess = db.get(AuthSession, ctx.session_id, with_for_update=True)
        user = db.get(User, ctx.user_id, with_for_update=True)
        if sess is None or user is None or user.mfa_enrolled:
            return ctx
        sess.state, sess.mfa_method, sess.reauth_at = "active", "dev_bypass", now
        sess.expires_at = now + timedelta(hours=get_settings().session_absolute_hours)
        actor = actor_of(ctx, request)
        if user.status == "pending_activation":
            user.status = "active"
            audit.record(db, actor, "user.activated", tenant_id=user.tenant_id, target_type="user", target_id=user.id,
                         before={"status": "pending_activation"}, after={"status": "active"}, metadata={"mfa": "skipped_dev"})
        user.last_login_at = now
        audit.record(db, actor, "auth.mfa.bypassed_dev", tenant_id=user.tenant_id, target_type="user", target_id=user.id,
                     metadata={"warning": "EMPRIT_DEV_SKIP_MFA enabled", "promoted_session": True})
    return replace(ctx, session_state="active", reauth_at=now, user_status="active")


# Paths that stay platform-wide even while a superadmin is working inside an organization.
PLATFORM_PATHS = ("/api/v1/auth", "/api/v1/me", "/api/v1/tenants", "/api/v1/platform", "/api/v1/rating/config")


def _acting_tenant(request: Request, ctx: AuthContext) -> AuthContext:
    """Superadmin organization context (``X-Emprit-Tenant``): the request runs inside that organization,
    with tenant-scoped database access (RLS), exactly as the organization's own administrator would."""
    raw = request.headers.get("x-emprit-tenant", "").strip()
    if not raw or not ctx.is_superadmin or request.url.path.startswith(PLATFORM_PATHS):
        return ctx
    from dataclasses import replace

    from ..db import system_tx
    from ..models import Tenant

    try:
        tid = uuid.UUID(raw)
    except ValueError:
        raise HTTPException(400, detail={"code": "invalid_tenant", "message": "Invalid organization context."}) from None
    with system_tx() as db:
        t = db.get(Tenant, tid)
        if t is None:
            raise HTTPException(404, detail={"code": "not_found", "message": "Organization not found."})
        name = t.name
    request.state.acting_tenant = tid
    return replace(ctx, acting_tenant_id=tid, tenant_id=tid, tenant_name=name)


def current_user(request: Request, ctx: AuthContext = Depends(session_context)) -> AuthContext:
    if ctx.role == "api_key" and request.url.path.startswith(("/api/v1/me", "/api/v1/auth", "/api/v1/users", "/api/v1/tenants")):
        raise HTTPException(403, detail={"code": "forbidden", "message": "API keys cannot access account or administration endpoints."})
    if ctx.session_state == "mfa_enroll" and get_settings().dev_skip_mfa:
        ctx = _promote_dev_bypass(ctx, request)
    if ctx.session_state != "active":
        code = "mfa_enrollment_required" if ctx.session_state == "mfa_enroll" else "mfa_required"
        raise HTTPException(401, detail={"code": code, "message": "Multi-factor authentication is required."})
    if ctx.password_change_required and (request.method, request.url.path) not in PASSWORD_CHANGE_ALLOWED:
        # a temporary password (installer bootstrap) grants nothing until it is replaced
        raise HTTPException(403, detail={"code": "password_change_required",
                                         "message": "Set your own password before using the platform."})
    return _acting_tenant(request, ctx)


PASSWORD_CHANGE_ALLOWED = {("GET", "/api/v1/me"), ("POST", "/api/v1/me/password"), ("POST", "/api/v1/auth/logout")}


def actor_of(ctx: AuthContext, request: Request) -> audit.Actor:
    return audit.Actor(
        ctx.user_id, ctx.email, ctx.role, client_ip(request), user_agent(request), audit.correlation_id(request)
    )


def require(perm: P) -> Callable[..., AuthContext]:
    def dependency(request: Request, ctx: AuthContext = Depends(current_user)) -> AuthContext:
        if ctx.role == "api_key":
            from ..integrations.apikeys import SCOPE_PERMISSIONS

            allowed = set().union(*(SCOPE_PERMISSIONS.get(s, set()) for s in (ctx.scopes or ())))
            if perm.value not in allowed:
                audit.record_standalone(actor_of(ctx, request), "authz.denied", tenant_id=ctx.tenant_id, result="denied",
                                        metadata={"permission": perm.value, "path": request.url.path, "api_key": True})
                raise HTTPException(403, detail={"code": "forbidden", "message": "This API key's scopes do not allow this action."})
            return ctx
        if not has_permission(ctx.role, perm):
            audit.record_standalone(
                actor_of(ctx, request), "authz.denied", tenant_id=ctx.tenant_id, result="denied",
                metadata={"permission": perm.value, "path": request.url.path, "method": request.method},
            )
            raise HTTPException(403, detail={"code": "forbidden", "message": "You do not have permission for this action."})
        return ctx

    return dependency


def require_recent_reauth(ctx: AuthContext) -> None:
    window = timedelta(minutes=get_settings().reauth_window_minutes)
    if ctx.reauth_at is None or utcnow() - ctx.reauth_at > window:
        raise HTTPException(
            403, detail={"code": "reauth_required", "message": "Confirm your identity to continue."}
        )


@contextmanager
def tx(ctx: AuthContext) -> Iterator[Session]:
    """Transaction scoped to the caller: platform scope for superadmins, tenant scope otherwise."""
    if ctx.is_superadmin and ctx.acting_tenant_id is None:
        with scoped_tx("platform") as db:
            yield db
    elif ctx.is_superadmin:
        with scoped_tx("tenant", ctx.acting_tenant_id) as db:
            yield db
    else:
        if not (ctx.tenant_id is not None):
            raise RuntimeError("invariant violated: ctx.tenant_id is not None")
        with scoped_tx("tenant", ctx.tenant_id) as db:
            yield db


def resolve_tenant_filter(
    ctx: AuthContext, requested: uuid.UUID | None, request: Request
) -> uuid.UUID | None:
    """Superadmins may name a tenant explicitly. Anyone else asking for a tenant other than their
    own is denied and the attempt is audited; their own tenant is always enforced by RLS."""
    if ctx.is_superadmin:
        return requested or ctx.acting_tenant_id
    if requested is not None and requested != ctx.tenant_id:
        audit.record_standalone(
            actor_of(ctx, request), "authz.cross_tenant_denied", tenant_id=ctx.tenant_id, result="denied",
            metadata={"requested_tenant_id": str(requested), "path": request.url.path},
        )
        raise HTTPException(403, detail={"code": "forbidden", "message": "Access to another organization is not permitted."})
    return ctx.tenant_id


def tenant_for_write(ctx: AuthContext, requested: uuid.UUID | None, request: Request) -> uuid.UUID:
    """Tenant that a write operation targets. Tenant users always act on their own tenant;
    superadmins must name one explicitly (and the access is audited as cross-tenant)."""
    if ctx.is_superadmin:
        if requested is None and ctx.acting_tenant_id is None:
            raise HTTPException(422, detail={"code": "tenant_required", "message": "Select the organization for this action."})
        return requested or ctx.acting_tenant_id
    resolved = resolve_tenant_filter(ctx, requested, request)
    if not (resolved is not None):
        raise RuntimeError("invariant violated: resolved is not None")
    return resolved
