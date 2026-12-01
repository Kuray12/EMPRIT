"""Server-side sessions. The browser holds only an opaque random token in an HttpOnly,
Secure, SameSite=Strict cookie; the database stores its keyed hash.

Session states:
  mfa_pending - password verified, MFA challenge outstanding (short-lived)
  mfa_enroll  - password verified, MFA enrolment required before any access (short-lived)
  active      - fully authenticated
Every state transition rotates the token to prevent session fixation."""
from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from fastapi import Response
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from ..config import get_settings
from ..db import system_tx
from ..models import AuthSession, Tenant, User
from ..security.tokens import keyed_hash, new_token

TOKEN_PURPOSE = "session"


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True)
class AuthContext:
    session_id: uuid.UUID
    session_state: str
    user_id: uuid.UUID
    email: str
    full_name: str
    role: str
    tenant_id: uuid.UUID | None
    tenant_name: str | None
    reauth_at: datetime | None
    user_status: str
    scopes: frozenset[str] | None = None    # set only for API-key contexts
    acting_tenant_id: uuid.UUID | None = None   # superadmin working inside one organization
    password_change_required: bool = False      # temporary password still in use

    @property
    def is_superadmin(self) -> bool:
        return self.role == "superadmin"


def create_session(
    db: Session, user: User, state: str, ip: str | None, ua: str | None, *, mfa_method: str | None = None
) -> str:
    s = get_settings()
    raw, token_hash = new_token(TOKEN_PURPOSE)
    lifetime = (
        timedelta(hours=s.session_absolute_hours) if state == "active" else timedelta(minutes=s.mfa_step_minutes)
    )
    now = utcnow()
    db.add(
        AuthSession(
            user_id=user.id, token_hash=token_hash, state=state, expires_at=now + lifetime,
            last_seen_at=now, ip_address=ip, user_agent=ua, mfa_method=mfa_method,
            reauth_at=now if state == "active" else None,
        )
    )
    return raw


def revoke_session(db: Session, session_id: uuid.UUID, reason: str) -> None:
    db.execute(
        update(AuthSession)
        .where(AuthSession.id == session_id, AuthSession.revoked_at.is_(None))
        .values(revoked_at=utcnow(), revoke_reason=reason)
    )


def revoke_user_sessions(db: Session, user_id: uuid.UUID, reason: str, *, keep: uuid.UUID | None = None) -> int:
    stmt = update(AuthSession).where(AuthSession.user_id == user_id, AuthSession.revoked_at.is_(None))
    if keep is not None:
        stmt = stmt.where(AuthSession.id != keep)
    return db.execute(stmt.values(revoked_at=utcnow(), revoke_reason=reason)).rowcount or 0


def set_session_cookie(response: Response, raw: str) -> None:
    s = get_settings()
    response.set_cookie(
        s.session_cookie_name, raw, httponly=True, secure=s.cookie_secure, samesite="strict", path="/"
    )


def clear_session_cookie(response: Response) -> None:
    s = get_settings()
    response.delete_cookie(s.session_cookie_name, path="/", secure=s.cookie_secure, httponly=True, samesite="strict")


def load_context(raw: str) -> AuthContext | None:
    """Resolve a raw cookie token to a context, enforcing expiry, idle timeout, user status
    and tenant status. Runs in system scope because the tenant is not yet known."""
    s = get_settings()
    token_hash = keyed_hash(raw, purpose=TOKEN_PURPOSE)
    now = utcnow()
    with system_tx() as db:
        row = db.execute(
            select(AuthSession, User, Tenant)
            .join(User, User.id == AuthSession.user_id)
            .outerjoin(Tenant, Tenant.id == User.tenant_id)
            .where(AuthSession.token_hash == token_hash, AuthSession.revoked_at.is_(None))
        ).first()
        if row is None:
            return None
        sess, user, tenant = row
        idle_limit = timedelta(minutes=s.session_idle_minutes)
        reason = None
        if sess.expires_at <= now:
            reason = "expired"
        elif sess.state == "active" and now - sess.last_seen_at > idle_limit:
            reason = "idle_timeout"
        elif user.status == "suspended":
            reason = "user_suspended"
        elif sess.state == "active" and user.status != "active":
            reason = "user_inactive"
        elif tenant is not None and tenant.status != "active":
            reason = "tenant_suspended"
        if reason:
            sess.revoked_at, sess.revoke_reason = now, reason
            return None
        if now - sess.last_seen_at > timedelta(seconds=60):
            sess.last_seen_at = now
        return AuthContext(
            session_id=sess.id, session_state=sess.state, user_id=user.id, email=user.email,
            full_name=user.full_name, role=user.role, tenant_id=user.tenant_id,
            tenant_name=tenant.name if tenant else None, reauth_at=sess.reauth_at, user_status=user.status,
            password_change_required=bool(user.password_change_required),
        )
