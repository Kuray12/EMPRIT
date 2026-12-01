"""Operator CLI, run inside the api container:

    docker compose exec api python -m app.cli create-superadmin --email you@example.com --name "Your Name"
    docker compose exec api python -m app.cli create-superadmin --email you@example.com --name "Your Name" --temporary-password
    docker compose exec api python -m app.cli verify-audit

By default an activation link is printed. With ``--temporary-password`` (used by the installer) a random
temporary password is generated instead: it must be replaced at first sign-in, MFA enrolment is still
mandatory, and it expires unused after ``--valid-hours`` (default 24). Links and passwords are printed to
this terminal only — never to container logs, files or the database (only an Argon2id hash is stored).
"""
from __future__ import annotations

import argparse
import secrets
import sys
from datetime import timedelta

from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError

from . import audit
from .auth import accounts
from .auth.sessions import utcnow
from .db import system_tx
from .models import User
from .security import passwords
from .validation import normalise_email

# unambiguous characters (no 0/O, 1/l/I) so the password can be read off a terminal and typed reliably
_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"


def temporary_password(email: str, name: str) -> str:
    """4 groups of 5 random characters (~117 bits), e.g. ``Kx7mQ-p3Rta-...``."""
    while True:
        pw = "-".join("".join(secrets.choice(_ALPHABET) for _ in range(5)) for _ in range(4))
        if not passwords.policy_violations(pw, email=email, full_name=name):
            return pw


def create_superadmin(email: str, name: str, *, temporary: bool = False, valid_hours: int = 24, if_none: bool = False) -> int:
    try:
        email = normalise_email(email.strip())
    except ValueError as exc:
        print(f"Invalid email: {exc}", file=sys.stderr)
        return 2
    name = name.strip()
    if not name:
        print("A name is required.", file=sys.stderr)
        return 2
    if not 1 <= valid_hours <= 168:
        print("--valid-hours must be between 1 and 168.", file=sys.stderr)
        return 2
    actor = audit.Actor.system("cli")
    password = temporary_password(email, name) if temporary else None
    try:
        with system_tx() as db:
            existing = db.scalar(select(func.count()).select_from(User).where(User.role == "superadmin"))
            if if_none and existing:
                print(f"A Superadmin already exists ({existing}); nothing created.")
                return 0
            user = User(email=email, full_name=name, role="superadmin", tenant_id=None, status="pending_activation")
            if password:
                user.password_hash = passwords.hash_password(password)
                user.password_change_required = True
                user.password_expires_at = utcnow() + timedelta(hours=valid_hours)
            db.add(user)
            db.flush()
            raw = expires = None
            if not password:
                raw, expires = accounts.issue_user_token(db, user, "activation", created_by=None)
            audit.record(db, actor, "platform.superadmin_bootstrapped", target_type="user", target_id=user.id,
                         after={"email": email, "role": "superadmin"},
                         metadata={"existing_superadmins": existing, "method": "temporary_password" if password else "activation_link",
                                   "valid_hours": valid_hours if password else None})
            pw_expires = user.password_expires_at
    except IntegrityError:
        print("An account with this email already exists.", file=sys.stderr)
        return 1
    if password:
        print("Superadmin created with a TEMPORARY password.\n")
        print(f"  Email:              {email}")
        print(f"  Temporary password: {password}")
        print(f"  Valid until:        {pw_expires.isoformat()} (unused temporary passwords expire)\n")
        print("At first sign-in you must enrol multi-factor authentication and then set your own password.")
        print("This password is shown only once and is not stored anywhere in plain text.")
    else:
        print("Superadmin created in Pending Activation state.")
        print(f"One-time activation link (expires {expires.isoformat()}):\n\n  {accounts.token_url('activation', raw)}\n")
        print("Open it in a browser to set a password and enrol MFA. The link is shown only once.")
    return 0


def verify_audit() -> int:
    with system_tx() as db:
        checked, bad = db.execute(text("SELECT checked, first_invalid_id FROM audit_verify_chain()")).one()
        audit.record(db, audit.Actor.system("cli"), "audit.integrity_verified", result="success" if bad is None else "failure",
                     target_type="audit_log", metadata={"checked": checked, "first_invalid_id": bad})
    if bad is None:
        print(f"Audit chain intact: {checked} events verified.")
        return 0
    print(f"AUDIT CHAIN BROKEN at event id {bad} (after {checked} events).", file=sys.stderr)
    return 3


def main() -> int:
    parser = argparse.ArgumentParser(prog="emprit")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("create-superadmin")
    p.add_argument("--email", required=True)
    p.add_argument("--name", required=True)
    p.add_argument("--temporary-password", action="store_true",
                   help="generate a temporary password instead of an activation link (installer)")
    p.add_argument("--valid-hours", type=int, default=24, help="validity of the temporary password (1-168, default 24)")
    p.add_argument("--if-none", action="store_true", help="do nothing when a Superadmin already exists")
    sub.add_parser("verify-audit")
    args = parser.parse_args()
    if args.cmd == "create-superadmin":
        return create_superadmin(args.email, args.name, temporary=args.temporary_password,
                                 valid_hours=args.valid_hours, if_none=args.if_none)
    return verify_audit()


if __name__ == "__main__":
    raise SystemExit(main())
