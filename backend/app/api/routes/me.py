"""The signed-in user's own account: profile, sessions, sign-in history, password, recovery codes."""
from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select

from ... import audit
from ... import ratelimit as rl
from ...auth import accounts
from ...auth.deps import actor_of, current_user, require_recent_reauth
from ...auth.sessions import AuthContext, revoke_session, revoke_user_sessions, utcnow
from ...config import get_settings
from ...db import system_tx
from ...models import AuthSession, LoginEvent, User
from ...permissions import permissions_for
from ...security import passwords

router = APIRouter(prefix="/api/v1/me", tags=["me"])


class PasswordChangeIn(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=1, max_length=256)


def _mfa_enrolled(ctx: AuthContext) -> bool:
    with system_tx() as db:
        user = db.get(User, ctx.user_id)
        return bool(user and user.mfa_enrolled)


@router.get("")
def me(ctx: AuthContext = Depends(current_user)) -> dict:
    s = get_settings()
    return {
        "user": {
            "id": str(ctx.user_id), "email": ctx.email, "full_name": ctx.full_name, "role": ctx.role,
            "tenant_id": str(ctx.tenant_id) if ctx.tenant_id else None, "tenant_name": ctx.tenant_name,
        },
        "permissions": permissions_for(ctx.role),
        "mfa_enrolled": _mfa_enrolled(ctx),
        "password_change_required": ctx.password_change_required,
        "dev_mfa_bypass": s.dev_skip_mfa,
        "session": {
            "id": str(ctx.session_id),
            "reauth_at": ctx.reauth_at.isoformat() if ctx.reauth_at else None,
            "idle_timeout_minutes": s.session_idle_minutes,
        },
    }


# The endpoints below touch only the caller's own rows, selected by the session's user id.
# They run in system scope because superadmins have no tenant; the WHERE clause is the guard.

@router.get("/sessions")
def my_sessions(ctx: AuthContext = Depends(current_user)) -> dict:
    with system_tx() as db:
        rows = db.scalars(
            select(AuthSession)
            .where(AuthSession.user_id == ctx.user_id, AuthSession.revoked_at.is_(None),
                   AuthSession.state == "active", AuthSession.expires_at > utcnow())
            .order_by(AuthSession.last_seen_at.desc())
        ).all()
        return {"items": [
            {"id": str(r.id), "created_at": r.created_at.isoformat(), "last_seen_at": r.last_seen_at.isoformat(),
             "expires_at": r.expires_at.isoformat(), "ip_address": str(r.ip_address) if r.ip_address else None, "user_agent": r.user_agent,
             "mfa_method": r.mfa_method, "current": r.id == ctx.session_id}
            for r in rows
        ]}


@router.delete("/sessions/{session_id}")
def revoke_my_session(session_id: uuid.UUID, request: Request, ctx: AuthContext = Depends(current_user)) -> dict:
    with system_tx() as db:
        row = db.get(AuthSession, session_id)
        if row is None or row.user_id != ctx.user_id or row.revoked_at is not None:
            raise HTTPException(404, detail={"code": "not_found", "message": "Session not found."})
        revoke_session(db, session_id, "user_revoked")
        audit.record(db, actor_of(ctx, request), "auth.session.revoked", tenant_id=ctx.tenant_id,
                     target_type="session", target_id=session_id)
    return {"status": "revoked"}


@router.get("/login-history")
def my_login_history(ctx: AuthContext = Depends(current_user)) -> dict:
    with system_tx() as db:
        rows = db.scalars(
            select(LoginEvent).where(LoginEvent.user_id == ctx.user_id).order_by(LoginEvent.id.desc()).limit(50)
        ).all()
        return {"items": [
            {"occurred_at": r.occurred_at.isoformat(), "result": r.result, "reason": r.reason,
             "ip_address": str(r.ip_address) if r.ip_address else None, "user_agent": r.user_agent, "new_device": r.new_device}
            for r in rows
        ]}


@router.post("/password")
def change_password(body: PasswordChangeIn, request: Request, ctx: AuthContext = Depends(current_user)) -> dict:
    rl.enforce(f"pwchange:{ctx.user_id}", 5, 900)
    with system_tx() as db:
        user = db.get(User, ctx.user_id, with_for_update=True)
        if not (user is not None):
            raise RuntimeError("invariant violated: user is not None")
        if not user.password_hash or not passwords.verify_password(user.password_hash, body.current_password):
            ok = False
        else:
            ok = True
            problems = passwords.policy_violations(body.new_password, email=user.email, full_name=user.full_name)
            if body.new_password == body.current_password:
                problems = [*problems, "Choose a password different from the current one."]
            if problems:
                raise HTTPException(422, detail={"code": "weak_password", "message": " ".join(problems)})
            was_temporary = user.password_change_required
            user.password_hash = passwords.hash_password(body.new_password)
            user.password_changed_at = utcnow()
            user.password_change_required, user.password_expires_at = False, None
            if was_temporary:
                audit.record(db, actor_of(ctx, request), "user.temporary_password_replaced", tenant_id=ctx.tenant_id,
                             target_type="user", target_id=user.id)
            revoked = revoke_user_sessions(db, user.id, "password_changed", keep=ctx.session_id)
            audit.record(db, actor_of(ctx, request), "user.password_changed", tenant_id=ctx.tenant_id,
                         target_type="user", target_id=user.id, metadata={"other_sessions_revoked": revoked})
    if not ok:
        audit.record_standalone(actor_of(ctx, request), "user.password_change_failed", tenant_id=ctx.tenant_id,
                                result="failure", target_type="user", target_id=ctx.user_id)
        raise HTTPException(400, detail={"code": "invalid_password", "message": "Current password is not correct."})
    return {"status": "password_updated"}


@router.get("/recovery-codes")
def recovery_status(ctx: AuthContext = Depends(current_user)) -> dict:
    with system_tx() as db:
        return {"remaining": accounts.remaining_recovery_codes(db, ctx.user_id)}


@router.post("/recovery-codes")
def regenerate_recovery_codes(request: Request, ctx: AuthContext = Depends(current_user)) -> dict:
    require_recent_reauth(ctx)
    with system_tx() as db:
        codes = accounts.replace_recovery_codes(db, ctx.user_id)
        audit.record(db, actor_of(ctx, request), "auth.mfa.recovery_codes_regenerated", tenant_id=ctx.tenant_id,
                     target_type="user", target_id=ctx.user_id)
    return {"recovery_codes": codes}
