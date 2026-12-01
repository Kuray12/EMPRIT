"""Account lifecycle helpers shared by the auth and user-management APIs."""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta

from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import LoginEvent, MfaRecoveryCode, MfaTotp, User, UserToken
from ..security.tokens import hash_recovery_code, keyed_hash, new_recovery_codes, new_token
from .sessions import utcnow

TOKEN_PURPOSES = {"activation", "password_reset"}


def issue_user_token(db: Session, user: User, purpose: str, *, created_by: uuid.UUID | None) -> tuple[str, datetime]:
    """Invalidate outstanding tokens of the same purpose and issue a fresh single-use token.
    Only the keyed hash is stored; the raw value is returned once to the caller."""
    if not (purpose in TOKEN_PURPOSES):
        raise RuntimeError("invariant violated: purpose in TOKEN_PURPOSES")
    s = get_settings()
    now = utcnow()
    db.execute(
        update(UserToken)
        .where(UserToken.user_id == user.id, UserToken.purpose == purpose, UserToken.used_at.is_(None))
        .values(used_at=now)
    )
    ttl = timedelta(hours=s.activation_ttl_hours) if purpose == "activation" else timedelta(minutes=s.password_reset_ttl_minutes)
    raw, token_hash = new_token(purpose)
    expires = now + ttl
    db.add(UserToken(user_id=user.id, purpose=purpose, token_hash=token_hash, expires_at=expires, created_by=created_by))
    return raw, expires


def find_valid_token(db: Session, raw: str, purpose: str, *, lock: bool = False) -> tuple[UserToken, User] | None:
    stmt = (
        select(UserToken, User)
        .join(User, User.id == UserToken.user_id)
        .where(
            UserToken.token_hash == keyed_hash(raw, purpose=purpose),
            UserToken.purpose == purpose,
            UserToken.used_at.is_(None),
            UserToken.expires_at > utcnow(),
        )
    )
    if lock:
        stmt = stmt.with_for_update()
    row = db.execute(stmt).first()
    return (row[0], row[1]) if row else None


def token_url(purpose: str, raw: str) -> str:
    base = get_settings().public_url.rstrip("/")
    path = "activate" if purpose == "activation" else "reset-password"
    # Token travels in the URL fragment so it is never sent to servers or written to access logs.
    return f"{base}/{path}#token={raw}"


def replace_recovery_codes(db: Session, user_id: uuid.UUID) -> list[str]:
    db.execute(delete(MfaRecoveryCode).where(MfaRecoveryCode.user_id == user_id))
    codes = new_recovery_codes()
    for code in codes:
        db.add(MfaRecoveryCode(user_id=user_id, code_hash=hash_recovery_code(code)))
    return codes


def remaining_recovery_codes(db: Session, user_id: uuid.UUID) -> int:
    return db.scalar(
        select(func.count()).select_from(MfaRecoveryCode)
        .where(MfaRecoveryCode.user_id == user_id, MfaRecoveryCode.used_at.is_(None))
    ) or 0


def reset_mfa(db: Session, user: User) -> None:
    db.execute(delete(MfaTotp).where(MfaTotp.user_id == user.id))
    db.execute(delete(MfaRecoveryCode).where(MfaRecoveryCode.user_id == user.id))
    user.mfa_enrolled = False


def is_new_device(db: Session, user_id: uuid.UUID, ip: str | None, ua: str | None) -> bool:
    """Heuristic: a successful sign-in from an IP + user-agent pair not seen for this user in the
    last 90 days. Reported as 'new device or network', not as a compromise verdict."""
    since = utcnow() - timedelta(days=90)
    base = select(func.count()).select_from(LoginEvent).where(
        LoginEvent.user_id == user_id, LoginEvent.result == "success", LoginEvent.occurred_at > since
    )
    if not db.scalar(base):
        return False
    seen = db.scalar(base.where(LoginEvent.ip_address == ip, LoginEvent.user_agent == ua))
    return not seen


def log_login(
    db: Session, *, user: User | None, email: str, result: str, reason: str | None,
    ip: str | None, ua: str | None, new_device: bool = False,
) -> None:
    db.add(
        LoginEvent(
            user_id=user.id if user else None, tenant_id=user.tenant_id if user else None, email=email,
            result=result, reason=reason, ip_address=ip, user_agent=ua, new_device=new_device,
        )
    )


def user_public(user: User, tenant_name: str | None = None) -> dict:
    now = utcnow()
    return {
        "id": str(user.id),
        "email": user.email,
        "full_name": user.full_name,
        "role": user.role,
        "status": user.status,
        "tenant_id": str(user.tenant_id) if user.tenant_id else None,
        "tenant_name": tenant_name,
        "mfa_enrolled": user.mfa_enrolled,
        "locked": bool(user.locked_until and user.locked_until > now),
        "last_login_at": user.last_login_at.isoformat() if user.last_login_at else None,
        "created_at": user.created_at.isoformat() if user.created_at else None,
    }
