"""Installer bootstrap: first Superadmin with a temporary password (must change, expires unused)."""
import re

import pyotp
from sqlalchemy import text

from conftest import audit_rows, new_client, owner_engine


def _create(capsys, email, hours=24, if_none=False):
    from app.cli import create_superadmin

    rc = create_superadmin(email, "Install Admin", temporary=True, valid_hours=hours, if_none=if_none)
    out = capsys.readouterr().out
    m = re.search(r"Temporary password: (\S+)", out)
    return rc, out, m.group(1) if m else None


def test_temporary_password_flow(capsys):
    email = "bootstrap.admin@example.test"
    rc, out, pw = _create(capsys, email)
    assert rc == 0 and pw and len(pw) >= 20
    with owner_engine.connect() as c:
        row = c.execute(text("SELECT password_hash, password_change_required, password_expires_at, status FROM users WHERE email=:e"),
                        {"e": email}).one()
    assert pw not in row.password_hash and row.password_change_required and row.password_expires_at is not None
    assert row.status == "pending_activation"
    assert not any(pw in str(a) for a in audit_rows())          # never recorded anywhere

    c = new_client()
    r = c.post("/api/v1/auth/login", json={"email": email, "password": pw})
    assert r.status_code == 200 and r.json()["next"] == "mfa_enroll"   # MFA enrolment is still mandatory
    setup = c.post("/api/v1/auth/mfa/enroll/start").json()
    assert c.post("/api/v1/auth/mfa/enroll/confirm", json={"code": pyotp.TOTP(setup["secret"]).now()}).status_code == 200

    me = c.get("/api/v1/me")
    assert me.status_code == 200 and me.json()["password_change_required"] is True
    blocked = c.get("/api/v1/users")
    assert blocked.status_code == 403 and blocked.json()["detail"]["code"] == "password_change_required"
    assert c.post("/api/v1/me/password", json={"current_password": pw, "new_password": pw}).status_code == 422   # must differ
    assert c.post("/api/v1/me/password", json={"current_password": pw, "new_password": "Copper-Atlas-Window-93"}).status_code == 200
    assert c.get("/api/v1/me").json()["password_change_required"] is False
    assert c.get("/api/v1/users").status_code == 200
    with owner_engine.connect() as conn:
        row = conn.execute(text("SELECT password_change_required, password_expires_at, status FROM users WHERE email=:e"), {"e": email}).one()
    assert row.password_change_required is False and row.password_expires_at is None and row.status == "active"
    assert any(a["action"] == "user.temporary_password_replaced" for a in audit_rows())


def test_expired_temporary_password_is_refused(capsys):
    email = "expired.admin@example.test"
    _, _, pw = _create(capsys, email)
    with owner_engine.connect() as c:
        c.execute(text("UPDATE users SET password_expires_at = now() - interval '1 minute' WHERE email=:e"), {"e": email})
    r = new_client().post("/api/v1/auth/login", json={"email": email, "password": pw})
    assert r.status_code == 401
    assert any(a["action"] == "auth.login.failure" and (a.get("metadata") or {}).get("reason") == "temporary_password_expired"
               for a in audit_rows())


def test_if_none_keeps_existing_superadmins(capsys):
    from conftest import make_user

    make_user(None, "superadmin")
    rc, out, pw = _create(capsys, "second.admin@example.test", if_none=True)
    assert rc == 0 and pw is None and "already exists" in out
    with owner_engine.connect() as c:
        assert c.execute(text("SELECT count(*) FROM users WHERE email='second.admin@example.test'")).scalar() == 0


def test_generated_passwords_are_unique_and_policy_compliant():
    from app.cli import temporary_password
    from app.security import passwords

    pws = {temporary_password("a@example.test", "Install Admin") for _ in range(50)}
    assert len(pws) == 50
    assert all(not passwords.policy_violations(p, email="a@example.test", full_name="Install Admin") for p in pws)
