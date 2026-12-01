"""Authentication: password -> mandatory MFA -> session; activation; password reset; reauth."""
from __future__ import annotations

import secrets
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import select, update

from ... import audit, branding, emailer
from ... import ratelimit as rl
from ...auth import accounts
from ...auth.deps import actor_of, current_user, session_context
from ...auth.sessions import (
    AuthContext, clear_session_cookie, create_session, load_context, revoke_session, revoke_user_sessions,
    set_session_cookie, utcnow,
)
from ...config import get_settings
from ...db import system_tx
from ...models import AuthSession, MfaRecoveryCode, MfaTotp, Tenant, User
from ...netutil import client_ip, user_agent
from ...security import passwords, totp
from ...validation import LoginEmail
from ...security.tokens import decrypt_secret, encrypt_secret, hash_recovery_code, keyed_hash

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])

GENERIC_FAIL = {"code": "invalid_credentials", "message": "Sign-in failed. Check your credentials or contact your administrator."}


class LoginIn(BaseModel):
    email: LoginEmail
    password: str = Field(min_length=1, max_length=256)


class MfaIn(BaseModel):
    code: str | None = Field(default=None, max_length=12)
    recovery_code: str | None = Field(default=None, max_length=32)


class TokenIn(BaseModel):
    token: str = Field(min_length=20, max_length=128)


class TokenPasswordIn(TokenIn):
    password: str = Field(min_length=1, max_length=256)


class ForgotIn(BaseModel):
    email: LoginEmail


class ReauthIn(BaseModel):
    password: str = Field(min_length=1, max_length=256)
    code: str | None = Field(default=None, max_length=12)
    recovery_code: str | None = Field(default=None, max_length=32)


def _ip_key(request: Request) -> str:
    return client_ip(request) or "unknown"


@router.get("/csrf")
def csrf(request: Request, response: Response) -> dict:
    s = get_settings()
    token = request.cookies.get(s.csrf_cookie_name)
    if not token or len(token) < 32 or len(token) > 64:
        token = secrets.token_urlsafe(32)
    response.set_cookie(s.csrf_cookie_name, token, httponly=False, secure=s.cookie_secure, samesite="strict", path="/")
    return {"csrf_token": token}


@router.post("/login")
def login(body: LoginIn, request: Request, response: Response) -> dict:
    s = get_settings()
    ip, ua = client_ip(request), user_agent(request)
    email = body.email.lower()
    rl.enforce(f"login:ip:{_ip_key(request)}", 30, 300)
    rl.enforce(f"login:acct:{keyed_hash(email, purpose='rl-email')[:32]}", 10, 900)

    raw: str | None = None
    next_step: str | None = None
    with system_tx() as db:
        user = db.scalar(select(User).where(User.email == email).with_for_update())
        tenant = db.get(Tenant, user.tenant_id) if user and user.tenant_id else None
        now = utcnow()
        reason: str | None = None
        locked_now = False
        if user is None or user.password_hash is None:
            passwords.dummy_verify()
            reason = "unknown_account" if user is None else "not_activated"
        elif user.locked_until and user.locked_until > now:
            passwords.dummy_verify()
            reason = "locked"
        elif not passwords.verify_password(user.password_hash, body.password):
            reason = "bad_password"
            user.failed_login_count += 1
            if user.failed_login_count >= s.login_max_failures:
                user.locked_until = now + timedelta(minutes=s.lockout_minutes)
                user.failed_login_count = 0
                locked_now = True
        elif user.status == "suspended":
            reason = "suspended"
        elif user.password_change_required and user.password_expires_at and user.password_expires_at < now:
            reason = "temporary_password_expired"   # unused bootstrap password: create a new one with the CLI
        elif tenant is not None and tenant.status != "active":
            reason = "tenant_suspended"
        else:
            user.failed_login_count = 0
            user.locked_until = None
            if passwords.needs_rehash(user.password_hash):
                user.password_hash = passwords.hash_password(body.password)
            if not user.mfa_enrolled and s.dev_skip_mfa:
                # DEVELOPMENT ONLY - see Settings.dev_skip_mfa
                if user.status == "pending_activation":
                    user.status = "active"
                raw = create_session(db, user, "active", ip, ua, mfa_method="dev_bypass")
                user.last_login_at = now
                next_step = "done"
            else:
                state = "mfa_pending" if user.mfa_enrolled else "mfa_enroll"
                raw = create_session(db, user, state, ip, ua)
                next_step = "mfa" if user.mfa_enrolled else "mfa_enroll"

        actor = audit.Actor(user.id if user else None, email, user.role if user else None, ip, ua, audit.correlation_id(request))
        tenant_id = user.tenant_id if user else None
        if raw is None:
            accounts.log_login(db, user=user, email=email, result="failure", reason=reason, ip=ip, ua=ua)
            audit.record(db, actor, "auth.login.failure", tenant_id=tenant_id, result="failure",
                         target_type="user", target_id=user.id if user else None, metadata={"reason": reason})
            if locked_now:
                audit.record(db, actor, "auth.account.locked", tenant_id=tenant_id, result="success",
                             target_type="user", target_id=user.id, metadata={"minutes": s.lockout_minutes})
        else:
            audit.record(db, actor, "auth.login.password_verified", tenant_id=tenant_id,
                         target_type="user", target_id=user.id, metadata={"next": next_step})
            if next_step == "done":
                accounts.log_login(db, user=user, email=email, result="success", reason="dev_mfa_bypass", ip=ip, ua=ua)
                audit.record(db, actor, "auth.mfa.bypassed_dev", tenant_id=tenant_id, target_type="user",
                             target_id=user.id, metadata={"warning": "EMPRIT_DEV_SKIP_MFA enabled"})

    if raw is None:
        raise HTTPException(401, detail=GENERIC_FAIL)
    set_session_cookie(response, raw)
    return {"next": next_step}


def _verify_second_factor(db, user: User, code: str | None, recovery_code: str | None) -> str | None:
    """Return the method used ('totp' | 'recovery_code') or None. Consumes codes on success."""
    if code:
        row = db.get(MfaTotp, user.id, with_for_update=True)
        if row and row.confirmed_at:
            step = totp.verify(decrypt_secret(row.secret_enc, bound_to=user.id), code, row.last_used_step)
            if step is not None:
                row.last_used_step = step
                return "totp"
        return None
    if recovery_code:
        rc = db.scalar(
            select(MfaRecoveryCode).where(
                MfaRecoveryCode.user_id == user.id,
                MfaRecoveryCode.code_hash == hash_recovery_code(recovery_code),
                MfaRecoveryCode.used_at.is_(None),
            ).with_for_update()
        )
        if rc:
            rc.used_at = utcnow()
            return "recovery_code"
    return None


@router.post("/mfa/verify")
def mfa_verify(body: MfaIn, request: Request, response: Response, ctx: AuthContext = Depends(session_context)) -> dict:
    if ctx.session_state != "mfa_pending":
        raise HTTPException(409, detail={"code": "invalid_state", "message": "No MFA challenge is pending."})
    s = get_settings()
    ip, ua = client_ip(request), user_agent(request)
    rl.enforce(f"mfa:sess:{ctx.session_id}", 10, 300)

    new_raw: str | None = None
    terminated = False
    with system_tx() as db:
        user = db.get(User, ctx.user_id, with_for_update=True)
        if not (user is not None):
            raise RuntimeError("invariant violated: user is not None")
        method = _verify_second_factor(db, user, body.code, body.recovery_code)
        actor = actor_of(ctx, request)
        if method:
            revoke_session(db, ctx.session_id, "mfa_completed")
            new_raw = create_session(db, user, "active", ip, ua, mfa_method=method)
            new_device = accounts.is_new_device(db, user.id, ip, ua)
            user.last_login_at = utcnow()
            accounts.log_login(db, user=user, email=user.email, result="success", reason=method, ip=ip, ua=ua, new_device=new_device)
            meta = {"mfa_method": method, "new_device_or_network": new_device}
            if method == "recovery_code":
                meta["recovery_codes_remaining"] = accounts.remaining_recovery_codes(db, user.id)
            audit.record(db, actor, "auth.login.success", tenant_id=user.tenant_id, target_type="user", target_id=user.id, metadata=meta)
            if new_device:
                audit.record(db, actor, "auth.login.new_device", tenant_id=user.tenant_id, target_type="user", target_id=user.id)
            rl.reset(f"mfa:fail:{ctx.session_id}")
        else:
            failures, _ = rl.hit(f"mfa:fail:{ctx.session_id}", 600)
            accounts.log_login(db, user=user, email=user.email, result="failure", reason="mfa_failed", ip=ip, ua=ua)
            audit.record(db, actor, "auth.mfa.failure", tenant_id=user.tenant_id, result="failure",
                         target_type="user", target_id=user.id, metadata={"attempt": failures})
            if failures >= s.mfa_max_failures:
                revoke_session(db, ctx.session_id, "mfa_failures")
                terminated = True

    if new_raw is None:
        if terminated:
            clear_session_cookie(response)
            raise HTTPException(401, detail={"code": "mfa_locked", "message": "Too many failed attempts. Sign in again."})
        raise HTTPException(401, detail={"code": "mfa_failed", "message": "The verification code is not valid."})
    set_session_cookie(response, new_raw)
    return {"status": "authenticated"}


@router.post("/mfa/enroll/start")
def mfa_enroll_start(request: Request, ctx: AuthContext = Depends(session_context)) -> dict:
    if ctx.session_state != "mfa_enroll":
        raise HTTPException(409, detail={"code": "invalid_state", "message": "MFA enrolment is not pending."})
    rl.enforce(f"mfa-enroll:{ctx.session_id}", 10, 600)
    secret = totp.new_secret()
    already = False
    with system_tx() as db:
        user = db.get(User, ctx.user_id, with_for_update=True)
        row = db.get(MfaTotp, ctx.user_id, with_for_update=True)
        if user is None or user.mfa_enrolled or (row is not None and row.confirmed_at is not None):
            # A password-only session must never replace a confirmed second factor (e.g. a sibling
            # enrolment session that outlived the user's own enrolment).
            revoke_session(db, ctx.session_id, "mfa_already_enrolled")
            already = True
        else:
            enc = encrypt_secret(secret, bound_to=ctx.user_id)
            if row is None:
                db.add(MfaTotp(user_id=ctx.user_id, secret_enc=enc, last_used_step=0))
            else:
                row.secret_enc, row.confirmed_at, row.last_used_step = enc, None, 0
    if already:  # raised outside the transaction so the revocation is committed
        raise HTTPException(409, detail={"code": "invalid_state", "message": "MFA enrolment is not pending."})
    uri = totp.provisioning_uri(secret, ctx.email)
    # The secret is shown once for manual entry and is never logged.
    return {"otpauth_uri": uri, "secret": secret, "qr_svg_data_uri": totp.qr_data_uri(uri), "issuer": totp.issuer()}


@router.post("/mfa/enroll/confirm")
def mfa_enroll_confirm(body: MfaIn, request: Request, response: Response, ctx: AuthContext = Depends(session_context)) -> dict:
    if ctx.session_state != "mfa_enroll":
        raise HTTPException(409, detail={"code": "invalid_state", "message": "MFA enrolment is not pending."})
    rl.enforce(f"mfa-confirm:{ctx.session_id}", 10, 600)
    ip, ua = client_ip(request), user_agent(request)
    codes: list[str] | None = None
    new_raw: str | None = None
    with system_tx() as db:
        user = db.get(User, ctx.user_id, with_for_update=True)
        row = db.get(MfaTotp, ctx.user_id, with_for_update=True)
        if not (user is not None):
            raise RuntimeError("invariant violated: user is not None")
        step = None
        if user.mfa_enrolled:
            row = None  # enrolment already completed by another session: nothing to confirm
        if row is not None and row.confirmed_at is None and body.code:
            step = totp.verify(decrypt_secret(row.secret_enc, bound_to=user.id), body.code, 0)
        actor = actor_of(ctx, request)
        if step is None:
            audit.record(db, actor, "auth.mfa.enroll_failure", tenant_id=user.tenant_id, result="failure", target_type="user", target_id=user.id)
        else:
            row.confirmed_at, row.last_used_step = utcnow(), step
            user.mfa_enrolled = True
            codes = accounts.replace_recovery_codes(db, user.id)
            audit.record(db, actor, "auth.mfa.enrolled", tenant_id=user.tenant_id, target_type="user", target_id=user.id, metadata={"method": "totp"})
            if user.status == "pending_activation":
                user.status = "active"
                audit.record(db, actor, "user.activated", tenant_id=user.tenant_id, target_type="user", target_id=user.id,
                             before={"status": "pending_activation"}, after={"status": "active"})
            revoke_session(db, ctx.session_id, "mfa_enrolled")
            # every other pre-MFA session of this user (e.g. an enrolment session opened by someone
            # else who knew the password) becomes invalid once a factor is confirmed
            db.execute(update(AuthSession).where(AuthSession.user_id == user.id, AuthSession.revoked_at.is_(None),
                                                 AuthSession.state.in_(("mfa_enroll", "mfa_pending")))
                       .values(revoked_at=utcnow(), revoke_reason="mfa_enrolled"))
            new_raw = create_session(db, user, "active", ip, ua, mfa_method="totp")
            user.last_login_at = utcnow()
            accounts.log_login(db, user=user, email=user.email, result="success", reason="mfa_enrolled", ip=ip, ua=ua)
    if new_raw is None or codes is None:
        raise HTTPException(400, detail={"code": "mfa_failed", "message": "The verification code is not valid. Check your authenticator's clock."})
    set_session_cookie(response, new_raw)
    return {"status": "authenticated", "recovery_codes": codes}


@router.post("/logout")
def logout(request: Request, response: Response) -> dict:
    s = get_settings()
    raw = request.cookies.get(s.session_cookie_name)
    if raw:
        ctx = load_context(raw)
        if ctx is not None:
            with system_tx() as db:
                revoke_session(db, ctx.session_id, "logout")
                audit.record(db, actor_of(ctx, request), "auth.logout", tenant_id=ctx.tenant_id, target_type="user", target_id=ctx.user_id)
    clear_session_cookie(response)
    return {"status": "signed_out"}


@router.post("/activation/inspect")
def activation_inspect(body: TokenIn, request: Request) -> dict:
    rl.enforce(f"token:ip:{_ip_key(request)}", 30, 300)
    with system_tx() as db:
        found = accounts.find_valid_token(db, body.token, "activation")
        if not found or found[1].status != "pending_activation":
            raise HTTPException(404, detail={"code": "invalid_token", "message": "This activation link is invalid or has expired."})
        _, user = found
        tenant = db.get(Tenant, user.tenant_id) if user.tenant_id else None
        return {"email": user.email, "full_name": user.full_name, "organization": tenant.name if tenant else "Platform administration"}


@router.post("/activation/complete")
def activation_complete(body: TokenPasswordIn, request: Request, response: Response) -> dict:
    rl.enforce(f"token:ip:{_ip_key(request)}", 30, 300)
    ip, ua = client_ip(request), user_agent(request)
    raw: str | None = None
    with system_tx() as db:
        found = accounts.find_valid_token(db, body.token, "activation", lock=True)
        if not found or found[1].status != "pending_activation":
            raise HTTPException(404, detail={"code": "invalid_token", "message": "This activation link is invalid or has expired."})
        token, user = found
        problems = passwords.policy_violations(body.password, email=user.email, full_name=user.full_name)
        if problems:
            raise HTTPException(422, detail={"code": "weak_password", "message": " ".join(problems)})
        token.used_at = utcnow()
        user.password_hash = passwords.hash_password(body.password)
        user.password_change_required, user.password_expires_at = False, None   # the user chose this password
        user.password_changed_at = utcnow()
        accounts.reset_mfa(db, user)  # enrolment always starts fresh at activation
        revoke_user_sessions(db, user.id, "activation")
        actor = audit.Actor(user.id, user.email, user.role, ip, ua, audit.correlation_id(request))
        audit.record(db, actor, "user.password_set", tenant_id=user.tenant_id, target_type="user", target_id=user.id, metadata={"via": "activation"})
        if get_settings().dev_skip_mfa:  # DEVELOPMENT ONLY
            user.status = "active"
            raw = create_session(db, user, "active", ip, ua, mfa_method="dev_bypass")
            audit.record(db, actor, "user.activated", tenant_id=user.tenant_id, target_type="user", target_id=user.id,
                         before={"status": "pending_activation"}, after={"status": "active"}, metadata={"mfa": "skipped_dev"})
            audit.record(db, actor, "auth.mfa.bypassed_dev", tenant_id=user.tenant_id, target_type="user",
                         target_id=user.id, metadata={"warning": "EMPRIT_DEV_SKIP_MFA enabled"})
            next_step = "done"
        else:
            raw = create_session(db, user, "mfa_enroll", ip, ua)
            next_step = "mfa_enroll"
    set_session_cookie(response, raw)
    return {"next": next_step}


@router.post("/password/forgot", status_code=202)
def password_forgot(body: ForgotIn, request: Request) -> dict:
    """Always answers 202 so account existence is not disclosed."""
    rl.enforce(f"forgot:ip:{_ip_key(request)}", 5, 900)
    s = get_settings()
    email = body.email.lower()
    to_send: tuple[str, str] | None = None
    with system_tx() as db:
        user = db.scalar(select(User).where(User.email == email))
        actor = audit.Actor.anonymous(request, email)
        eligible = user is not None and user.status == "active" and s.smtp_configured
        if eligible:
            raw, _ = accounts.issue_user_token(db, user, "password_reset", created_by=None)
            to_send = (user.full_name, accounts.token_url("password_reset", raw))
        audit.record(db, actor, "auth.password_reset.requested", tenant_id=user.tenant_id if user else None,
                     target_type="user", target_id=user.id if user else None,
                     result="success" if eligible else "failure",
                     metadata={"delivered_by": "email" if eligible else None})
    if to_send:
        emailer.send(email, f"{branding.product_name()} password reset", emailer.reset_body(to_send[0], to_send[1], s.password_reset_ttl_minutes))
    return {"status": "accepted"}


@router.post("/password/reset")
def password_reset(body: TokenPasswordIn, request: Request) -> dict:
    rl.enforce(f"token:ip:{_ip_key(request)}", 30, 300)
    with system_tx() as db:
        found = accounts.find_valid_token(db, body.token, "password_reset", lock=True)
        if not found or found[1].status != "active":
            raise HTTPException(404, detail={"code": "invalid_token", "message": "This reset link is invalid or has expired."})
        token, user = found
        problems = passwords.policy_violations(body.password, email=user.email, full_name=user.full_name)
        if problems:
            raise HTTPException(422, detail={"code": "weak_password", "message": " ".join(problems)})
        token.used_at = utcnow()
        user.password_hash = passwords.hash_password(body.password)
        user.password_change_required, user.password_expires_at = False, None   # the user chose this password
        user.password_changed_at = utcnow()
        user.failed_login_count, user.locked_until = 0, None
        revoked = revoke_user_sessions(db, user.id, "password_reset")
        actor = audit.Actor(user.id, user.email, user.role, client_ip(request), user_agent(request), audit.correlation_id(request))
        audit.record(db, actor, "user.password_reset", tenant_id=user.tenant_id, target_type="user", target_id=user.id,
                     metadata={"sessions_revoked": revoked})
    return {"status": "password_updated"}


@router.post("/reauth")
def reauth(body: ReauthIn, request: Request, ctx: AuthContext = Depends(current_user)) -> dict:
    rl.enforce(f"reauth:{ctx.user_id}", 10, 600)
    ok = False
    with system_tx() as db:
        user = db.get(User, ctx.user_id, with_for_update=True)
        if not (user is not None):
            raise RuntimeError("invariant violated: user is not None")
        if user.password_hash and passwords.verify_password(user.password_hash, body.password):
            if not user.mfa_enrolled and get_settings().dev_skip_mfa:
                ok = True  # DEVELOPMENT ONLY: no second factor exists to check
            else:
                ok = _verify_second_factor(db, user, body.code, body.recovery_code) is not None
        else:
            passwords.dummy_verify()
        if ok:
            sess = db.get(AuthSession, ctx.session_id)
            if sess is not None:
                sess.reauth_at = utcnow()
            audit.record(db, actor_of(ctx, request), "auth.reauth.success", tenant_id=ctx.tenant_id, target_type="user", target_id=ctx.user_id)
    if not ok:
        audit.record_standalone(actor_of(ctx, request), "auth.reauth.failure", tenant_id=ctx.tenant_id, result="failure",
                                target_type="user", target_id=ctx.user_id)
        raise HTTPException(401, detail={"code": "reauth_failed", "message": "Password or verification code is not valid."})
    return {"status": "confirmed", "valid_minutes": get_settings().reauth_window_minutes}
